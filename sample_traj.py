#!/usr/bin/env python3
"""sample_traj.py -- record the trajectory of ONE simulated shot, on clones.

The shot runs on 16 MALLOC'd copies of the ball structs, so the real table is never
written.  The copies are CONTIGUOUS (16 * 0x180 = 0x1800 bytes at one address), so the
whole rack comes back in ONE read instead of sixteen.

Sampling happens ON THE DEVICE, with /data/local/tmp/readsnap, which opens
/proc/PID/mem once and preads the range in a loop -- ~10.9 kHz, against 7 Hz for a
host-side adb poll.  A SLOW sampler cross-checks the fast one afterwards; a
disagreement is reported, not hidden.

--forked is the exact fast path used for pot decisions: the engine's own step() is
run on the clones inside a forked copy-on-write child, so collisions are the
engine's, nothing in this process is written, and the pot's scene side effects die
with the child.  --zero-write remains as a ptrace fallback.

    freeze -> build the rack in the clones -> redirect the array -> fire (velocity at
    +0x30, state 1) -> release (confirmed) -> sample -> restore the REAL pointers.

Safety: only the heap is written -- the clones and the pointer array.  The engine's
.text is never touched, ball offset +0x18 is never written, and a clone's state is only
ever 1.  The array is restored in a finally, whatever happens.
"""
import argparse
import atexit
import bisect
import json
import math
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time

# predict_shot reads ADB_DEV at IMPORT time and every one of its device calls goes
# through it, so the serial has to be in the environment before the first import.
# The device serial is NOT hard-coded here.  It used to be "172.32.1.94:5555", a TCP address that went away in a reboot; the
# stale value then made every root() call return empty with "device not found" on
# stderr, which reads as a broken probe rather than a broken address.  predict_shot
# resolves the serial the same way hooker.Device does -- the configured one if it is
# attached, otherwise the one device that is -- so the environment is left alone
# and the default is the USB serial that is actually there.
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import hooker                        # noqa: E402
import predict_shot as P             # noqa: E402
from hooker import Call              # noqa: E402
from game.shot_state import TABLE_CLASS_OFF   # noqa: E402

BALL = 0x180                         # one ball struct
N = 16                               # balls in the array
BLOCK = BALL * N                     # 0x1800 -- the clones are contiguous
HL, HW = 127.0, 63.5                 # the table's half-length / half-width
POCKETS = [[-HL, -HW], [HL, -HW], [-HL, HW], [HL, HW], [0.0, -HW], [0.0, HW]]
REST_V = 0.5                         # |v| under this counts as "at rest"
MOVE_EPS = 0.05                      # a ball must move this far to earn a sample row
# The step() timestep.  NOT a free choice: step() substeps internally, so a
# coarse dt runs a slightly different game and the balls rest elsewhere.
# probes/dt_sensitivity.py measured 0.05 settling ~0.5 s early vs 1/30 and
# 1/60, which agree with each other -- so 1/60 is the converged default.
DT = 1.0 / 60.0
DEFAULT_OUT = "/home/bld/.claude/jobs/0042286c/tmp/traj.json"
READSNAP = "/data/local/tmp/readsnap"
STEP_LOOP_SRC = os.path.join(HERE, "src", "step_loop_payload.c")
STEP_LOOP_SO = "/tmp/step_loop_payload.so"
STEP_LOOP_CC = os.environ.get(
    "STEP_LOOP_CC",
    "/home/bld/android-ndk-r27c/toolchains/llvm/prebuilt/linux-x86_64/bin/"
    "aarch64-linux-android33-clang")

_scratch = None
_read_n = 0
_pid = 0

def log(msg):
    print(msg, flush=True)

def build_step_loop():
    """The fork-loop payload, rebuilt when its source changes.

    It imports nothing, so load_so has no relocations to resolve.  Rebuilding on
    mtime matters for the same reason every other probe is rebuilt: a stale .so
    runs the old loop and its answer looks like a physics result.
    """
    if (os.path.exists(STEP_LOOP_SO) and
            os.path.getmtime(STEP_LOOP_SO) >= os.path.getmtime(STEP_LOOP_SRC)):
        return STEP_LOOP_SO
    r = subprocess.run(
        [STEP_LOOP_CC, "-O2", "-g", "-Wall", "-fPIC", "-shared",
         "-fno-stack-protector", "-ffreestanding", "-fno-builtin", "-nostdlib",
         "-o", STEP_LOOP_SO, STEP_LOOP_SRC],
        capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit("the step-loop payload did not build:\n" + r.stderr[-1200:])
    return STEP_LOOP_SO

def fresh_read(pid, dev, addr, n, with_clock=False):
    """n bytes at addr, or None if the read did not happen.

    P.read_mem uses a FIXED remote path and a FIXED local path, so a failed pull
    leaves the PREVIOUS read's bytes sitting there -- and since every read here is
    the same size, that stale buffer is indistinguishable from this one's data.  So
    every read gets its own remote AND local path.  with_clock also returns the
    device's uptime, in the SAME adb call as the data.
    """
    global _read_n
    _read_n += 1
    remote = "/data/local/tmp/tj_%d_%d.bin" % (pid, _read_n)
    local = os.path.join(_scratch, "r%d.bin" % _read_n)
    clock = None
    if with_clock:
        # CLOCK_MONOTONIC, because that is what readsnap timestamps with -- and there
        # is no /proc file for it. This used to read /proc/uptime, which is
        # CLOCK_BOOTTIME; on this device those differ by 51,825 s (~14.4 h) of
        # accumulated suspend: measured MONOTONIC 167832.071 vs BOOTTIME 219657.010.
        # cross_check then tried to align two streams that were 14 h apart and searched
        # only +-2000 s, so it could never find the offset -- it reported "same instant:
        # worst 181.4 units" beside "path match: 0.000". The path match (clock-free)
        # was right; the same-instant number was a clock bug wearing a sampler's face.
        out = P.root("/data/local/tmp/procread --clock; "
                     "/data/local/tmp/procread %d %x 0x%x %s"
                     % (pid, addr, n, remote))
        m = re.search(r"^(\d{6,})\s*$", out or "", re.MULTILINE)
        clock = float(m.group(1)) if m else None      # already microseconds
    else:
        P.root("/data/local/tmp/procread %d %x 0x%x %s" % (pid, addr, n, remote))
    dev.pull(remote, local)
    try:
        data = open(local, "rb").read()
    except OSError:
        data = None
    if data is None or len(data) != n:
        return None, clock
    return data, clock

def fresh_read_many(pid, dev, addrs, n):
    """n bytes at each of `addrs`, in TWO adb calls instead of 2 per address.

    Reading 16 ball structs one at a time was 32 round trips and measured 10.7 s
    -- more than the rest of a shot put together.  `procread a b c` already takes
    several ranges in one process, so the reads batch into one `su` call, and the
    files come back in one `adb pull` of a tar.  Returns a list aligned with
    `addrs`, each entry bytes or None.
    """
    global _read_n, _scratch
    if _scratch is None:
        _scratch = tempfile.mkdtemp(prefix="traj_")
    _read_n += 1
    tag = "tm_%d_%d" % (pid, _read_n)
    remote_dir = "/data/local/tmp/%s" % tag
    paths = ["%s/%d.bin" % (remote_dir, i) for i in range(len(addrs))]
    reads = "; ".join("/data/local/tmp/procread %d %x 0x%x %s"
                      % (pid, a, n, pth) for a, pth in zip(addrs, paths))
    P.root("mkdir -p %s; %s; tar -cf %s.tar -C %s ."
           % (remote_dir, reads, remote_dir, remote_dir))
    local_dir = os.path.join(_scratch, tag)
    os.makedirs(local_dir, exist_ok=True)
    dev.pull(remote_dir + ".tar", local_dir + ".tar")
    subprocess.run(["tar", "-xf", local_dir + ".tar", "-C", local_dir],
                   capture_output=True)
    P.sh("rm -rf %s %s.tar" % (remote_dir, remote_dir))
    out = []
    for i in range(len(addrs)):
        try:
            data = open(os.path.join(local_dir, "%d.bin" % i), "rb").read()
        except OSError:
            data = None
        out.append(data if data is not None and len(data) == n else None)
    return out


def mem_read(pid, dev, addr, n):
    """n bytes at addr, from hookerd first and the tar/pull path second.

    P.read_mem goes over the hookerd socket (~0.1 s for a whole rack), while
    fresh_read launches procread and pulls a file per call. The fallback keeps a
    hookerd hiccup from turning into a missing ball.
    """
    try:
        data = P.read_mem(pid, addr, n)
    except Exception:
        data = None
    if data is not None and len(data) == n:
        return data
    data, _ = fresh_read(pid, dev, addr, n)
    return data


def fast_ball_read(pid, dev, ptrs, span=BALL, gap=0x100):
    """All ball structs in a few coalesced hookerd reads.

    The engine allocates most balls contiguously, so a rack is typically a handful
    of spans rather than sixteen separate reads. This mirrors
    game/live_radar.py's fast_ball_read, with a tar fallback per missed span.
    """
    spans = []
    for p, i in sorted((p, i) for i, p in enumerate(ptrs) if p):
        if spans and p <= spans[-1][1] + gap:
            spans[-1][1] = max(spans[-1][1], p + span)
            spans[-1][2].append((p, i))
        else:
            spans.append([p, p + span, [(p, i)]])
    blobs = [None] * len(ptrs)
    for lo, hi, members in spans:
        chunk = mem_read(pid, dev, lo, hi - lo)
        if chunk is None or len(chunk) != hi - lo:
            for p, i in members:
                blobs[i] = mem_read(pid, dev, p, span)
            continue
        for p, i in members:
            blobs[i] = chunk[p - lo:p - lo + span]
    return blobs


def mem_read_many(pid, dev, ptrs):
    """Every ball struct, coalesced first and tar-pulled only for what was missed."""
    blobs = fast_ball_read(pid, dev, ptrs)
    missing = [i for i, b in enumerate(blobs) if b is None]
    if missing:
        got = fresh_read_many(pid, dev, [ptrs[i] for i in missing], BALL)
        for i, blob in zip(missing, got):
            blobs[i] = blob
    return blobs


def parse_ball(blob, off=0):
    """The fields this script reads, out of one ball struct."""
    return {
        "x": struct.unpack_from("<d", blob, off + P.BALL_POS)[0],
        "y": struct.unpack_from("<d", blob, off + P.BALL_POS + 8)[0],
        "vx": struct.unpack_from("<d", blob, off + P.BALL_VEL)[0],
        "vy": struct.unpack_from("<d", blob, off + P.BALL_VEL + 8)[0],
        "type": struct.unpack_from("<i", blob, off + 0xA0)[0],
        "state": struct.unpack_from("<i", blob, off + P.BALL_STATE)[0],
        "id": struct.unpack_from("<i", blob, off + P.BALL_ID)[0],
        "instance": struct.unpack_from("<Q", blob, off + P.BALL_INSTANCE)[0],
    }

def sane(b):
    """Is this a ball, or is this garbage?  The check that keeps a bad read from
    turning into a trajectory."""
    for v in (b["x"], b["y"], b["vx"], b["vy"]):
        if not math.isfinite(v):
            return False
    return (abs(b["x"]) <= 200.0 and abs(b["y"]) <= 200.0
            and abs(b["vx"]) < 5000.0 and abs(b["vy"]) < 5000.0)


def instance_alive(b):
    """Is this ball's engine instance still alive?

    The instance at ball+0x18 is the ball's per-ball engine object, and the ENGINE
    free()s it when it takes the ball out of play.  A freed instance is a glibc
    chunk whose first word is the free-chunk poison -- so the class pointer the
    resolver reads is NULL, and the next physics step on that ball faults in
    MCRenderer.  That is exactly how the game died on 2026-10-20 (see
    CRASH-LOCATED.md).

    A clone copies the instance POINTER, so the clone shares the real ball's
    instance: if the engine frees the real ball's instance while the clone is in
    play, the clone is the thing that faults.

    So this is not a validity check on the struct -- it is a check on whether the
    thing the struct points at has been recycled.  A NULL instance is the state
    that precedes the crash; reading it is what this exists to catch.
    """
    return b.get("instance", 0) != 0

def at_rest(balls):
    """Every ball has stopped moving.  A pocketed ball is skipped: it travels down the
    pocket line at (0, -35) forever, so it never satisfies a velocity test."""
    for b in balls:
        if b["state"] != 4 and (abs(b["vx"]) > REST_V or abs(b["vy"]) > REST_V):
            return False
    return True

def two_floats(text):
    parts = [p for p in str(text).replace(",", " ").split() if p]
    if len(parts) != 2:
        raise argparse.ArgumentTypeError("expected two numbers, got %r" % text)
    return float(parts[0]), float(parts[1])

_EXPORT_CACHE_FILE = "/tmp/hooker_export_cache.json"


def resolve_export(dev, pid, dso, symbol):
    """The runtime address of an exported symbol, from the device's own library.

    The ST_VALUE of the symbol is a property of the library file, not of this
    launch, so it is cached on disk and only the module BIAS is re-derived.  The
    uncached path copies the whole of libc.so to /data/local/tmp and pulls it back
    on EVERY call -- 5 s per shot for a number that has not changed since the
    build, and which was previously mangled by several simultaneous pulls racing
    on one shared remote path.
    """
    path = bias = None
    for line in dev.sh("grep '%s' /proc/%d/maps" % (dso, pid)).splitlines():
        parts = line.split()
        if len(parts) < 6:
            continue
        lo = int(parts[0].split("-")[0], 16)
        foff = int(parts[2], 16)
        if path is None and dso in parts[-1]:
            path = parts[-1]
        if bias is None:
            bias = lo - foff
    if not path or bias is None:
        return None
    cached = None
    try:
        cached = json.load(open(_EXPORT_CACHE_FILE)).get("%s:%s" % (dso, symbol))
    except (OSError, ValueError):
        pass
    if cached is not None:
        return bias + int(cached)
    remote = "/data/local/tmp/tj_libc.so"
    local = os.path.join(_scratch, "libc.so")
    dev.sh("cp %s %s 2>/dev/null; chmod 644 %s" % (path, remote, remote))
    dev.pull(remote, local)
    if not os.path.exists(local):
        return None
    for line in subprocess.run(["readelf", "-sW", local], capture_output=True,
                               text=True, timeout=300).stdout.splitlines():
        f = line.split()
        if len(f) >= 8 and f[-1] == symbol:
            st = int(f[1], 16)
            try:
                d = json.load(open(_EXPORT_CACHE_FILE))
            except (OSError, ValueError):
                d = {}
            d["%s:%s" % (dso, symbol)] = st
            try:
                json.dump(d, open(_EXPORT_CACHE_FILE, "w"))
            except OSError:
                pass
            return bias + st
    return None

def unpack_block(data):
    """16 balls out of one 0x1800-byte block, or None if any of them is garbage."""
    out = []
    for i in range(N):
        b = parse_ball(data, i * BALL)
        if not sane(b):
            return None
        out.append(b)
    return out

def parse_readsnap(path, max_records=4000):
    """The readsnap file -> [(t_us, [16 ball dicts])].

    Record layout, little endian, repeated to EOF:
        uint64 t_us ; uint32 len ; uint8 data[len]
    The file can hold tens of thousands of records, so it is thinned to at most
    `max_records`; the stride comes from the file's own size, because a fixed
    thinning factor either throws away a slow file's resolution or keeps a useless
    pile of a fast one.  A short pread is skipped; a torn tail ends the file.
    """
    out = []
    try:
        data = open(path, "rb").read()
    except OSError:
        return out
    n = len(data)
    stride = max(1, (n // (BLOCK + 12)) // max_records)
    off = idx = 0
    while off + 12 <= n:
        t_us, ln = struct.unpack_from("<QI", data, off)
        off += 12
        if ln == 0 or off + ln > n:
            break                              # torn tail
        blob = data[off:off + ln]
        off += ln
        idx += 1
        if ln != BLOCK or idx % stride:
            continue                           # a short pread is not usable
        balls = unpack_block(blob)
        if balls:
            out.append((t_us, balls))
    return out

SWAPARR = "/data/local/tmp/pt_swaparr"


def start_swaparr(tid, fetch, blk, secs, fetch2=0, fetch3=0):
    """Start pt_swaparr and wait until it reports ARMED.  Returns the host-side handle.

    pt_swaparr programs hardware breakpoints on the base loads through the KERNEL
    (PTRACE_SETREGSET, NT_ARM_HW_BREAK) and, at each trap, sets x8 to the clone block
    and skips to the engine's own fetch.  Nothing in the game's memory is written.

    The liveness check is the probe's own "armed" line, not `pidof`: a probe that
    started but never armed would look identical to one that is working, and the run
    would then record a frozen table and report it as NO SHOT.
    """
    P.sh("pkill -9 -f pt_swaparr 2>/dev/null; true")
    remote_log = "/data/local/tmp/pt_swaparr.log"
    P.root("rm -f %s" % remote_log)
    cmd = ("exec timeout %d %s %d %x %x %.1f %x %x"
           % (int(secs) + 2, SWAPARR, int(tid), fetch, blk, secs, fetch2, fetch3))
    proc = subprocess.Popen(
        P._adb() + ["shell", f"su -c '{cmd}' > /data/local/tmp/pt_swaparr.out 2>&1"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(40):
        time.sleep(0.25)
        out = P.sh("cat /data/local/tmp/pt_swaparr.out 2>/dev/null")
        if "armed tid=" in out:
            log("  pt_swaparr armed: %s" % out.strip().splitlines()[0])
            return proc
        if "SETREGSET" in out or "SEIZE" in out:
            log("  pt_swaparr refused: %s" % out.strip()[:300])
            return None
    log("  pt_swaparr did not report armed within 10 s: %r"
        % P.sh("cat /data/local/tmp/pt_swaparr.out 2>/dev/null")[:300])
    return None


def stop_swaparr(proc):
    P.sh("pkill -TERM -f pt_swaparr 2>/dev/null; true")
    try:
        proc.wait(timeout=6)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass
    log("  pt_swaparr: %s"
        % (P.sh("tail -1 /data/local/tmp/pt_swaparr.out 2>/dev/null").strip() or "no summary"))


def start_readsnap(pid, blk, secs, interval_us, remote, errlog):
    """Start readsnap on the device, in the background.  True if it is running.

    The launch and the liveness check go in ONE call: a backgrounded command
    returns immediately, so there is no reason to spend a second adb round trip
    asking whether it started.  `kill -0` right after the fork proves the process
    exists without a separate `pidof`.
    """
    P.root("pkill -9 -f readsnap; %s %d %x %x %s %.3f %d >/dev/null 2>%s & "
           "sleep 0.3; pidof readsnap"
           % (READSNAP, pid, blk, BLOCK, remote, secs, interval_us, errlog))
    return bool(P.sh("pidof readsnap").strip())

def stop_readsnap():
    """End readsnap.  SIGTERM, not SIGKILL: it writes through a stdio FILE*, and a
    SIGKILL would drop the buffer instead of flushing it."""
    P.sh("pkill -f readsnap")
    time.sleep(0.5)

def wait_readsnap(max_wait):
    """Wait for readsnap to finish.  Seconds spent, or None on timeout."""
    t0 = time.time()
    while time.time() - t0 < max_wait:
        if not P.sh("pidof readsnap").strip():
            return time.time() - t0
        time.sleep(0.3)
    return None

def cross_check(fast, slow, ball_idx):
    """Compare the fast samples against the slow ones, for the given clone indices.

    PATH MATCH is the one that flags: for every slow sample, the distance to the
    nearest point the fast sampler ever recorded.  It is clock-free, so it catches a
    fast sampler reading the wrong address, a truncated block, stale bytes or a
    perpendicular shift.  It CANNOT catch a shift ALONG the direction of travel --
    a ball on a straight line passes through the same space, so an along-track error
    is indistinguishable from a timing error.
    SAME INSTANT compares the two at identical instants after ONE common time offset
    is fitted across ALL the tracked balls; informational only, because the slow
    sampler's own timing jitter is tens of ms.

    BOTH STREAMS MUST BE ON THE SAME CLOCK for this to mean anything, and they were
    not: readsnap writes CLOCK_MONOTONIC, the host sampler read /proc/uptime
    (CLOCK_BOOTTIME), and on this device those are 51,825 s apart. The offset search
    below spans +-2000 s, so it could not bridge the gap and reported a 181-unit
    "same instant" deviation beside a 0.000 path deviation -- the clock-free half was
    right and the clock-dependent half was measuring the clock. fresh_read's
    with_clock now reads CLOCK_MONOTONIC too.
    """
    if not fast or not slow:
        return None
    times = [t for t, _ in fast]
    out = {}
    for bi in ball_idx:
        path_dev = 0.0
        for _t_dev, sb in slow:
            s = sb[bi]
            path_dev = max(path_dev, min(
                math.hypot(s["x"] - fb[bi]["x"], s["y"] - fb[bi]["y"])
                for _t, fb in fast))
        out[bi] = {"path_max_dev": path_dev, "samples": len(slow)}

    def worst_at(step_us):
        w = 0.0
        for t_dev, sb in slow:
            for bi in ball_idx:
                s = sb[bi]
                i = bisect.bisect_left(times, int(t_dev) + step_us)
                j = max(0, min(len(fast) - 1, i))
                fb = fast[j][1][bi]
                w = max(w, math.hypot(s["x"] - fb["x"], s["y"] - fb["y"]))
        return w

    best_off, best_worst = 0, worst_at(0)
    for span, step in ((2_000_000, 20_000), (40_000, 2_000)):
        for step_us in range(best_off - span, best_off + span + 1, step):
            w = worst_at(step_us)
            if w < best_worst:
                best_off, best_worst = step_us, w

    for bi in ball_idx:
        devs = []
        for t_dev, sb in slow:
            s = sb[bi]
            i = bisect.bisect_left(times, int(t_dev) + best_off)
            j = max(0, min(len(fast) - 1, i))
            fb = fast[j][1][bi]
            devs.append(math.hypot(s["x"] - fb["x"], s["y"] - fb["y"]))
        devs.sort()
        out[bi]["offset_us"] = best_off
        out[bi]["same_instant_max_dev"] = devs[-1] if devs else 0.0
        out[bi]["same_instant_median_dev"] = devs[len(devs) // 2] if devs else 0.0
    return out

def parse_rate(msg):
    """The (samples, seconds, hz) readsnap reports on stderr, or None.

    readsnap prints `readsnap: <n> samples in <s> s (<hz> Hz), <bytes>` when it exits
    cleanly. That line is the instrument's own account of what it achieved, and it was
    being logged and thrown away -- the trajectory file then carried no sample count and
    no rate, so a 2.5 Hz adb-poll run was byte-for-byte indistinguishable from a
    10.9 kHz one.
    """
    m = re.search(r"(\d+) samples in ([\d.]+) s \(([\d.]+) Hz\)", msg or "")
    if not m:
        return None
    return int(m.group(1)), float(m.group(2)), float(m.group(3))

def build_rows(samples):
    """[(t_ms, balls)] -> per-ball rows, thinned by movement: a row is kept when the
    ball moved more than MOVE_EPS or its state changed; the first and last row of
    every ball are always kept."""
    rows = [[] for _ in range(N)]
    for bi in range(N):
        last = tail = None
        for t_ms, balls in samples:
            b = balls[bi]
            row = [round(t_ms, 3), round(b["x"], 4), round(b["y"], 4),
                   round(b["vx"], 4), round(b["vy"], 4), int(b["state"])]
            if last is None:
                rows[bi].append(row)
                last = row
            elif (abs(row[1] - last[1]) > MOVE_EPS or abs(row[2] - last[2]) > MOVE_EPS
                    or row[5] != last[5]):
                rows[bi].append(row)
                last = row
            tail = row
        if tail is not None and rows[bi] and tail is not rows[bi][-1]:
            rows[bi].append(tail)
    return rows


def engine_is_table(pid, dev, base, addr):
    """Is `addr` the live Table that step() takes in x0?

    A cached Table outlived a rack change once: the value was 13 minutes old, its
    array had already been replaced, and step() dereferenced the freed object -- a
    NULL at +0x206 -- and killed MCRenderer on tick 0. The cache is keyed by the
    verified array now, but a pointer from anywhere still has to BE the right kind
    of object, so its class descriptor is walked to the Table class exactly as
    shot_state validates a discovered Table.
    """
    if not addr:
        return False
    want = base + TABLE_CLASS_OFF
    blob = mem_read(pid, dev, addr, 8)
    cls = struct.unpack("<Q", blob)[0] if blob else 0
    seen = set()
    while (0x100000000 <= cls < 0x1000000000000 and not (cls & 7)
           and cls not in seen and len(seen) < 8):
        if cls == want:
            return True
        seen.add(cls)
        parent = mem_read(pid, dev, cls + 0x08, 8)
        cls = struct.unpack("<Q", parent)[0] if parent else 0
    return False


def live_step_args(pid, tid, step):
    mask = (1 << 20) | (1 << 22)        # x20 (engine), x22 (shot block)
    out = P.sh("timeout 20 /data/local/tmp/rdwatch %d %x %x 6 1 2>&1"
               % (tid, step + 0x7c, mask))
    for line in out.splitlines():
        if "ip=" not in line:
            continue
        g = dict(re.findall(r"(x\d+)=(0x[0-9a-f]+)", line))
        if "x20" in g and "x22" in g:
            return int(g["x20"], 16), int(g["x22"], 16)
    return None, None

def release_detached(dev, pid, tid, base, so, hdr, timeout=10.0):
    """Reap the detached child and free its shared page. Returns the payload's code.

    The header lives in our own block, so this works even though the payload
    image that spawned the child is a different load (and its statics died
    with that page). -1 means the header was already clear.
    """
    try:
        with Call(dev, pid, tid) as c:
            c.gadget_in(region=(base, base + 0x42F2000))
            addrs = c.load_so(so)
            sym = addrs.get("step_loop_release")
            if not sym:
                return -98
            r = c.call(sym, [hdr], timeout=timeout)
    except Exception as exc:            # noqa: BLE001 - cleanup must not mask a verdict
        log("  forked: release failed: %s" % (exc,))
        return -99
    if r is not None and r >= 1 << 63:  # x0 is reported unsigned
        r -= 1 << 64
    return r


def run(args):
    global _pid
    hook = hooker.Hook(P.PKG)
    dev = hook.device
    pid = int(args.pid) if args.pid else int(hook.pid)
    # device.engine_base is what Hook.base resolves, so a supplied pid uses the same
    # base -- the fetch2/fetch3 offsets below stay correct either way.
    base = dev.engine_base(pid)
    _pid = pid
    log("pid=%d base=%#x" % (pid, base))

    def put(addr, fmt, *vals):
        hook.device.write_mem(pid, addr, struct.pack(fmt, *vals))

    def put_many(items):
        """[(addr, fmt, *vals)] in ONE procwrite -- one launch, one round trip."""
        P.root("/data/local/tmp/procwrite %d %s"
               % (pid, " ".join("%x %s" % (a, struct.pack(f, *v).hex())
                                for a, f, *v in items)))

    def alive():
        return str(pid) in P.sh("pidof %s" % P.PKG).split()

    def freeze():
        """Stop the physics step.  The game keeps running; it stops integrating.

        One call, not two with 0.65 s of sleeps around them: kill the holder and
        write the byte in the SAME su shell, then confirm the byte reads 0.  The
        sleeps were covering a race that the confirmation settles directly.
        """
        try:
            P.root("pkill -9 -f holdbyte; /data/local/tmp/procwrite %d %x 00"
                   % (pid, x22))
        except Exception:
            pass
        for _ in range(6):
            try:
                if P.read_mem(pid, x22, 1)[0] == 0:
                    return
            except Exception:
                pass
            time.sleep(0.1)

    def release():
        """Let it run again, and CONFIRM it: a release that did not take leaves the
        engine frozen and the trial reports 'did not move'."""
        P.root("nohup /data/local/tmp/holdbyte %s %X 01 900 >/dev/null 2>&1 &"
               % (pid, x22))
        for _ in range(25):
            time.sleep(0.15)
            b, _ = fresh_read(pid, dev, x22, 1)
            if b is None:
                return False
            if b[0] == 1:
                return True
        return False

    # The restore has to happen even if the run dies before the sampling block's own
    # finally -- otherwise the game is left frozen with the array still pointing at
    # the clones.  atexit covers the abnormal path; the normal path calls it too,
    # and the flag makes the second call a no-op.
    array = None
    real_ptrs = []
    restored = {"done": False}
    zero_write = {"on": bool(args.zero_write), "proc": None}
    forked = {"on": bool(args.forked or args.detached),
              "detach": bool(args.detached)}
    # Both native-loop modes run the clone loop themselves: the game's own step is
    # not the one integrating, so the rack never needs freezing and the parent's
    # array must never be redirected.
    native = zero_write["on"] or forked["on"]

    def restore():
        if native or restored["done"]:
            return
        try:
            freeze()
            if array and real_ptrs and alive():
                # ONE procwrite for the whole array.  One at a time this was sixteen
                # round trips measured at 3.2 s, spent with the table frozen.
                put_many([(array + i * 8, "<Q", p) for i, p in enumerate(real_ptrs)])
            log("  array restored to the real balls")
            restored["done"] = True      # only now is a retry pointless
        except Exception as exc:
            log("  cleanup: %s" % exc)
        try:
            release()
        except Exception as exc:
            log("  cleanup: %s" % exc)
        log("  gate released")

    if not native:
        atexit.register(restore)
    # atexit does NOT run on SIGTERM/SIGINT -- Python's default handler for those
    # is to die immediately.  A killed clear_table (SIGTERM) therefore left the
    # array pointing at the clone block, and the GAME kept rendering copies of
    # balls in a malloc'd block while the real rack fell off it.  Turn both into
    # a normal exit so the restore above runs.
    import signal

    def _bye(signum, _frame):
        if not native:
            log("  signal %d -- restoring before exit" % signum)
            restore()
        raise SystemExit(128 + signum)

    for _sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        try:
            signal.signal(_sig, _bye)
        except (ValueError, OSError):
            pass

    malloc_addr = resolve_export(dev, pid, "libc.so", "malloc")
    if not malloc_addr:
        raise SystemExit("cannot resolve malloc in the device's libc")
    log("  malloc @ %#x" % malloc_addr)

    if args.step is not None and args.fetch is not None:
        step, fetch = args.step, args.fetch
    else:
        step, fetch = P.find_step_and_fetch(pid, base)
    fetch2 = base + 0x3a951bc
    fetch3 = base + 0x3a953b0
    if args.tid:
        tid, hits = int(args.tid), None
    else:
        tid, hits = P.pick_physics_tid(pid, base, step)
    if not tid:
        raise SystemExit("no thread reaches the physics step -- is the game in the lobby?")
    log("  physics tid %s (%s)   step %#x   ball fetch %#x"
        % (tid, "supplied" if hits is None else "%d hits" % hits, step, fetch))

    # ---- the ball-pointer array ----
    # A supplied or cached array is checked BEFORE any probe. It is VERIFIED, not
    # trusted: sixteen plausible heap pointers, each reading a struct whose
    # halfwidth is 136.0.  A stale entry therefore costs one read, not a wrong
    # answer -- and a relaunch misses the cache because the key is the pid.
    def valid_array(addr):
        raw = mem_read(pid, dev, addr, 8 * N)
        if raw is None or len(raw) != 8 * N:
            return False
        ptrs = struct.unpack("<%dQ" % N, raw)
        probe = mem_read_many(pid, dev, list(ptrs))
        return (sum(b is not None for b in probe) == N and
                all(abs(struct.unpack_from("<d", b, P.BALL_HALFWIDTH)[0] - 136.0) < 1e-6
                    for b in probe))

    array = None
    if args.array and valid_array(args.array):
        array = args.array
        log("  ball array %#x (supplied, verified)" % array)
    cand = P.cached_array(pid, step)
    if array is None and cand and valid_array(cand):
        array = cand
        log("  ball array %#x (cached, verified)" % array)

    # The gate byte is x22 at step+0x40, BEFORE the accumulator test at step+0x7c,
    # so it traps even on a table at rest. It is needed to freeze a non-zero-write
    # run and to discover an unknown array; with a verified array in a native-loop
    # mode there is nothing left to ask it, and the probe (~1.8 s) is skipped.
    #
    # The probe is retried with the raw output logged: rdwatch occasionally comes
    # back with no trap at all (the physics thread was mid-shot), and the run then
    # died at "no x22" without saying what the probe actually printed.  A silent
    # probe failure is indistinguishable from a wrong address, and only one of
    # those is real.
    x22 = None
    if array is None or not native:
        for attempt in range(5):
            # The probe writes to a FILE, not to the pipe: rdwatch's stdout is
            # block-buffered when it is not a tty, so a probe killed by `timeout`
            # loses its whole buffer and the caller sees an EMPTY result.  That
            # empty result reads exactly like "the probe found no x22", which is
            # how this failed five times in a row on a probe that works by hand.
            P.sh("timeout 20 /data/local/tmp/rdwatch %d %x %x 8 1"
                 " >/data/local/tmp/x22.txt 2>&1" % (tid, step + 0x40, 1 << 22))
            o = P.sh("cat /data/local/tmp/x22.txt 2>&1", must=True)
            x22 = next((int(l.split("x22=")[1].split()[0], 16)
                        for l in o.splitlines() if "x22=" in l), None)
            if x22:
                break
            log("  x22 probe attempt %d found nothing: %r  (file: %r)"
                % (attempt + 1, o[:300],
                   P.sh("wc -c /data/local/tmp/x22.txt 2>&1")))
            time.sleep(1.0)
        if not x22:
            raise SystemExit("no x22 (the gate byte) at step+0x40")
        log("  gate byte %#x" % x22)

    if array is None:
        P.root("nohup /data/local/tmp/holdbyte %s %X 01 900 >/dev/null 2>&1 &" % (pid, x22))
        time.sleep(1.2)
        for _ in range(12):
            # The probe writes to a FILE: rdwatch's stdout is block-buffered when
            # it is not a tty, so `timeout` killing it discards the buffer and the
            # caller reads an EMPTY result -- which reads exactly like "the ball
            # loop never ran".  Twelve of those is a five-minute hang that ends in
            # "could not read the ball-pointer array".
            P.sh("timeout 25 /data/local/tmp/rdwatch %d %x %x 12 1"
                 " >/data/local/tmp/rdwatch_array.txt 2>&1" % (tid, fetch, 1 << 8))
            o = P.sh("cat /data/local/tmp/rdwatch_array.txt", must=True)
            a, _, _traps = P.parse_probe(o)
            if a:
                array = a
                break
            time.sleep(0.8)
        if array:
            P.cache_array(pid, step, array)
        if not native:
            freeze()
        else:
            P.sh("pkill -9 -f holdbyte; true")
    elif not native:
        freeze()
    if not array:
        raise SystemExit("could not read the ball-pointer array")
    log("  ball array %#x" % array)

    # ---- the real rack ----
    # Coalesced hookerd reads: the pointer array plus all sixteen structs is ~0.1 s.
    # The tar/procread path measured 1.9 s per rack and was the largest single cost
    # in a verification; it stays only as the per-span fallback in mem_read_many.
    raw = mem_read(pid, dev, array, 8 * N)
    if raw is None:
        raise SystemExit("cannot read the ball pointer array")
    real_ptrs = list(struct.unpack("<%dQ" % N, raw))
    pristine = mem_read_many(pid, dev, real_ptrs)
    for i, blob in enumerate(pristine):
        if blob is None:
            raise SystemExit("cannot read the ball struct at slot %d (%#x)"
                             % (i, real_ptrs[i]))

    cue_i = obj_i = None
    for i, blob in enumerate(pristine):
        b = parse_ball(blob)
        if b["id"] == 0 and cue_i is None:
            cue_i = i
        elif b["id"] != 0 and obj_i is None:
            obj_i = i
    if cue_i is None or obj_i is None:
        raise SystemExit("no cue (id 0) or no object ball in the rack")
    log("  cue slot %d   target slot %d (id %d)"
        % (cue_i, obj_i, parse_ball(pristine[obj_i])["id"]))

    # ---- refuse to clone a rack with a DEAD engine instance ----
    #
    # The clone copies the instance POINTER, so the clone and the real ball
    # share one engine object.  If the engine has already free()d that object --
    # which is what it does to a ball it takes out of play -- then the clone is
    # pointing at a recycled chunk, and the physics step on that clone
    # dereferences a NULL class pointer and kills MCRenderer.  That is the
    # crash of 2026-10-20, exactly (CRASH-LOCATED.md).
    #
    # So this is checked BEFORE anything is built, and the run stops.  A dead
    # instance is a fact about the table, not something to work around.
    dead = [i for i, blob in enumerate(pristine)
            if not instance_alive(parse_ball(blob))]
    if dead:
        raise SystemExit(
            "ball(s) %s have a freed engine instance (ball+0x18 is NULL). The engine "
            "has already released them, so a clone would point at a recycled chunk "
            "and crash the physics thread. Restart the table." % (dead,))

    # ---- the clones ----
    PTRS_OFF = BLOCK                    # 0x1800
    SHOT_OFF = PTRS_OFF + N * 8         # 0x1880
    TOTAL = SHOT_OFF + 0x20             # 0x18a0
    alloc_size = TOTAL if native else BLOCK
    with Call(dev, pid, tid) as c:
        c.gadget_in(region=(base, base + 0x42F2000))
        blk = c.call(malloc_addr, [alloc_size])
    if not blk:
        raise SystemExit("malloc returned NULL")
    copies = [blk + i * BALL for i in range(N)]
    log("  clone block %#x (%d bytes, contiguous)" % (blk, alloc_size))

    # ---- build the rack in the clones: each clone sits where its real ball sits,
    #      at rest, on the table; then the shooter is moved.  The three fields are
    #      patched into the copied blob and written ONCE per clone, so the clone is
    #      never briefly half-built, and +0x18 is never touched ----
    #
    #      A ball in state 4 is OFF THE TABLE.  Copying its stale position into a
    #      clone puts a live ball outside the cloth, and the engine is then free to
    #      do something with it that is not the shot being asked about -- one run
    #      moved such a ball 4.8 units while the cue never moved at all.  An
    #      already-potted ball is parked on the cushion and pinned there, so it
    #      cannot influence the shot and the ask is a function of the rack.
    # PARK used to be the SINGLE point (HL - 1.0, 0.0) for every potted ball.  Two
    # things were wrong with it, both measured: it sits one unit inside the cushion
    # line while a ball's radius is 3.8, so the engine starts each parked ball 2.8
    # units INSIDE the rail and pushes it out; and thirteen balls were placed on the
    # same point, so they overlapped each other thirteen times.  The result was a
    # clump that slid from x=126.0 to x=130.5 -- off the cloth -- during a shot in
    # which nothing had touched it.  Every trajectory carried thirteen phantom balls
    # drifting off the table, and every animation drew them.
    #
    # Outside the rail on the right, one per ball, spaced wider than a diameter so
    # they cannot touch each other.  x stays under sane()'s 200 bound, or the block
    # read is rejected and the whole sample silently falls back to per-ball mode.
    def park_slot(i):
        return (HL + 12.0, -60.0 + 10.0 * i)
    start = []
    # ONE procwrite for all sixteen clones.  Sixteen separate write_mem calls are
    # sixteen process launches plus sixteen adb round trips -- measured at 3.9 s
    # with the table frozen for every one of them.
    parked = []
    writes = []
    for i in range(N):
        blob = bytearray(pristine[i])
        b = parse_ball(pristine[i])
        if b["state"] == 1:
            px, py = b["x"], b["y"]
        else:
            px, py = park_slot(len(parked))
            parked.append(b["id"])
        struct.pack_into("<dd", blob, P.BALL_POS, px, py)
        struct.pack_into("<dd", blob, P.BALL_VEL, 0.0, 0.0)
        struct.pack_into("<i", blob, P.BALL_STATE, 1)
        writes.append((copies[i], bytes(blob).hex()))
        start.append([px, py])

    if zero_write["on"]:
        for i in range(N):
            writes.append((blk + PTRS_OFF + i * 8, struct.pack("<Q", copies[i]).hex()))
    if native:
        # pt_call reads this ctx; the fork loop re-arms gate and dt itself, but
        # the block has to exist at SHOT_OFF either way.
        shot_data = struct.pack("<B7xdd", 1, DT, 0.0)
        writes.append((blk + SHOT_OFF, shot_data.hex()))

    # ---- fire: a velocity at +0x30, with the state left at 1 ----
    vel = ((args.power, 0.0) if args.vx is None and args.vy is None
           else (args.vx or 0.0, args.vy or 0.0))
    writes.append((copies[cue_i] + P.BALL_POS, struct.pack("<dd", args.shooter[0], args.shooter[1]).hex()))
    writes.append((copies[cue_i] + P.BALL_VEL, struct.pack("<dd", vel[0], vel[1]).hex()))
    if args.spin != (0.0, 0.0):
        writes.append((copies[cue_i] + P.BALL_SPIN, struct.pack("<dd", args.spin[0], args.spin[1]).hex()))

    P.root("/data/local/tmp/procwrite %d %s"
           % (pid, " ".join("%x %s" % w for w in writes)))
    if parked:
        log("  %d already-potted ball(s) parked outside the right rail: %s"
            % (len(parked), parked))
    start[cue_i] = [args.shooter[0], args.shooter[1]]

    # ---- redirect the array at the clones (still frozen), in one write ----
    #
    # NOT in the native-loop modes.  --zero-write makes the engine index OUR block by
    # setting x8 at the fetch; --forked does it with copy-on-write in a child.  Either
    # way the game's array is never touched -- in the normal path the sixteen pointer
    # writes are the only thing changed in game STATE.
    if not native:
        put_many([(array + i * 8, "<Q", copies[i]) for i in range(N)])

    log("  shooter (%9.3f, %9.3f)   velocity (%.3f, %.3f)   spin (%.3f, %.3f)"
        % (args.shooter[0], args.shooter[1], vel[0], vel[1],
           args.spin[0], args.spin[1]))
    check = mem_read(pid, dev, copies[cue_i], BALL)
    if check is None:
        raise SystemExit("the clone block is unreadable")
    cb = parse_ball(check)
    log("  readback: pos (%.3f, %.3f)  vel (%.3f, %.3f)  state %d"
        % (cb["x"], cb["y"], cb["vx"], cb["vy"], cb["state"]))
    if abs(cb["vx"] - vel[0]) > 1e-6 or abs(cb["vy"] - vel[1]) > 1e-6:
        raise SystemExit("the velocity write did not land -- refusing to fire")
    # SAME GUARD FOR SPIN. A spin write that did not land produces a path that is a
    # perfectly good shot and answers a different question, so it is refused here rather
    # than reported as a spin result.
    if args.spin != (0.0, 0.0):
        sx, sy = struct.unpack_from("<2d", check, P.BALL_SPIN)
        if abs(sx - args.spin[0]) > 1e-6 or abs(sy - args.spin[1]) > 1e-6:
            raise SystemExit(
                "the spin write did not land (wrote %s, read back (%.6f, %.6f)) -- "
                "refusing to fire: the path would be a shot with no spin on it, "
                "reported as a spin result" % (args.spin, sx, sy))

    # ---- the fast sampler starts AFTER the shot is written but BEFORE the release,
    #      so the first samples are the pre-shot rack ----
    snap_file = "/data/local/tmp/traj_%d.bin" % pid
    snap_err = "/data/local/tmp/traj_%d.log" % pid
    snap_local = os.path.join(_scratch, "traj.bin")
    # The cap is only a backstop: readsnap is SIGTERMed the moment the host
    # sampler sees rest, so this number is the longest a shot can cost, not the
    # cost of every shot.  It used to be timeout+8, which is 22 s of sampling for
    # a 2 s break.
    # --quick is for the DECISION (does this shot pot?) rather than for a
    # drawing.  The file is the cost: 10 s at 1 ms is ~62 MB pulled back over
    # adb, and none of it changes the yes/no, since a pot is read off the final
    # state.  Sampling at 20 ms still gives ~380 samples across a 7 s shot.
    readsnap_secs = min(args.timeout + 8.0, 10.0)
    if args.quick:
        args.interval = max(args.interval, 20000)
    interval = max(1, args.interval)
    if readsnap_secs * 1e6 / interval * (BLOCK + 12) / 1e6 > args.max_mb:
        interval = int(readsnap_secs * (BLOCK + 12) / args.max_mb) + 1
        log("  raising the device-side interval to %d us to keep the file under %d MB"
            % (interval, args.max_mb))
    fast_mode = False
    rate = None          # readsnap's own (samples, secs, hz), when it reported one
    if not native:
        if P.sh("ls %s 2>/dev/null" % READSNAP).strip():
            log("  starting readsnap: %.1f s at %d us (about %.0f MB on the device)"
                % (readsnap_secs, interval, readsnap_secs * 1e6 / interval * (BLOCK + 12) / 1e6))
            if start_readsnap(pid, blk, readsnap_secs, interval, snap_file, snap_err):
                fast_mode = True
                time.sleep(0.4)
            else:
                log("  readsnap did not start -- falling back to the adb poll")
        else:
            log("  *** %s is NOT on the device ***" % READSNAP)
            log("  *** falling back to the adb poll at ~2.5 Hz. This is a POT DECISION, not")
            log("  *** a trajectory. Install it with: make readsnap (or device.deploy(\"readsnap\"))")

    # without the fast sampler the slow one IS the trajectory, so it has to be fast
    # The host loop only decides WHEN TO STOP; the trajectory itself comes from
    # readsnap at 720 Hz.  So it can poll slowly -- at 0.4 s it was costing up to
    # a second of dead time at each end of the shot.
    poll_sleep = args.sleep if fast_mode else 0.04

    def resolve_engine():
        """step()'s x0: the per-rack Table, validated against the class chain."""
        eng = args.engine
        if eng is not None:
            if engine_is_table(pid, dev, base, eng):
                log("  step x0 (Table) %#x (supplied, verified)" % eng)
            else:
                log("  *** supplied step x0 %#x does not chain to the "
                    "Table class -- ignoring it" % eng)
                eng = None
        if not eng:
            cached = P.cached_engine(pid, step, array)
            if cached and engine_is_table(pid, dev, base, cached):
                eng = cached
                log("  step x0 (Table) %#x (cached for this array)" % eng)
            elif cached:
                log("  cached step x0 %#x is no longer a Table -- re-reading"
                    % cached)
        if not eng:
            eng, _ = live_step_args(pid, tid, step)
            if eng:
                P.cache_engine(pid, step, eng, array)
        return eng

    # ---- sample: the fast stream runs on the device, the slow one here ----
    mode = "block"
    probe = mem_read(pid, dev, blk, BLOCK)
    if probe is None or unpack_block(probe) is None:
        mode = "per-ball"
    log("  [read mode] %s" % ("ONE read of 0x1800 bytes for all 16 balls"
                              if mode == "block" else
                              "16 reads of 0x180 (the block read did not come back clean)"))
    slow, fast, died = [], [], False
    t_release = time.time()
    fired = False                # did the cue clone actually LEAVE its start position?
    try:
        if zero_write["on"]:
            # Zero-write: direct native step() invocation via pt_call.
            # No game memory writes: no gate byte, no array, no structs.
            ticks = int(args.timeout / DT)
            eng = resolve_engine()
            if not eng:
                raise SystemExit("could not read engine argument (x20 at step+0x7c)")
            log("  zero-write: driving step() natively via pt_call (engine %#x, max %d ticks)..." % (eng, ticks))
            with Call(dev, pid, tid) as c:
                c.gadget_in(region=(base, base + 0x42F2000))
                c.call(step, [eng, blk + SHOT_OFF, 0], timeout=args.timeout + ticks * 0.1,
                       func_name="step",
                       swap_fetch=fetch, swap_blk=blk + PTRS_OFF,
                       swap_fetch2=fetch2, swap_fetch3=fetch3,
                       ticks=ticks, shot_blk=blk + SHOT_OFF, clones_blk=blk, snap_out=snap_file)
            final = None
            if args.verdict_only:
                # The malloc'd block outlives the call -- Call only frees pages it
                # loaded -- so the final ball states are still right there. The
                # snapshot on the device is deleted unread: its only job in this
                # mode was to let pt_call's early-rest check run.
                data = mem_read(pid, dev, blk, BLOCK)
                final = unpack_block(data) if data else None
                if final is not None:
                    P.sh("rm -f %s" % snap_file)
                    log("  zero-write: verdict from final clone states "
                        "(snapshot not pulled)")
            if final is None:
                dev.pull(snap_file, snap_local)
                P.sh("rm -f %s" % snap_file)
                fast = parse_readsnap(snap_local)
                log("  zero-write: %d records parsed from native loop" % len(fast))
            else:
                slow.append((0.0, final))
            fast_mode = True
            rate = ((len(fast), len(fast) * DT, 1.0 / DT) if fast else None)
            if final is None:
                data, clock = fresh_read(pid, dev, blk, BLOCK, with_clock=True)
                cur_balls = unpack_block(data) if data else None
                if cur_balls:
                    slow.append((clock if clock is not None else 0.0, cur_balls))
        elif forked["on"]:
            # Forked CoW engine loop: the array swap and every one of the engine's
            # own step() calls run in a child.  Nothing in this process is written
            # -- not the array, not a gate byte, not a ball struct -- so the pot's
            # scene side effects (node re-parenting, setVertexZ:) die with the
            # child, and ball-ball collisions are the engine's, not a model's.
            #
            # --detached returns from the call right after the clone and polls the
            # child's shared page from here, so the physics thread is stopped for
            # microseconds rather than the whole integration.  The header lives in
            # the block's unused pointer-array slot; the shm page must be read
            # BEFORE the release, because the release unmaps it.
            ticks = int(args.timeout / DT)
            eng = resolve_engine()
            if not eng:
                raise SystemExit("could not read engine argument (x20 at step+0x7c)")
            dt_bits = struct.unpack("<Q", struct.pack("<d", DT))[0]
            detach = forked["detach"]
            hdr = blk + PTRS_OFF
            log("  forked: driving the engine's step() loop on clones inside a "
                "%s child (engine %#x, max %d ticks)..."
                % ("detached" if detach else "forked", eng, ticks))
            so = build_step_loop()
            t0 = time.time()
            with Call(dev, pid, tid) as c:
                c.gadget_in(region=(base, base + 0x42F2000))
                addrs = c.load_so(so)
                sym_name = ("step_loop_forked_detached" if detach
                            else "step_loop_forked")
                sym = addrs.get(sym_name)
                if not sym:
                    raise SystemExit("%s is not exported by %s" % (sym_name, so))
                t1 = time.time()
                ran = c.call(sym, [eng, step, blk + SHOT_OFF, blk, array,
                                   ticks, dt_bits, hdr if detach else blk],
                             timeout=(10.0 if detach else args.timeout + 25.0))
                t_ret = time.time() - t1
            t_exit = time.time() - t0
            if ran is not None and ran >= 1 << 63:      # x0 is reported unsigned
                ran -= 1 << 64
            if detach:
                shm = cpid = 0
                if ran == 0:
                    hb = mem_read(pid, dev, hdr, 16)
                    if hb:
                        shm, cpid = struct.unpack("<QQ", hb)
                if ran != 0 or not shm or not cpid:
                    raise SystemExit("the detached fork refused: %r" % (ran,))
                log("  forked: setup %.3f s, call %.3f s, teardown %.3f s; "
                    "child %d integrates %#x"
                    % (t1 - t0, t_ret, t_exit - t_ret, cpid, shm))
                deadline = time.time() + args.timeout + 10.0
                state = -1
                while time.time() < deadline:
                    blob = mem_read(pid, dev, shm, 4)
                    if blob:
                        state = struct.unpack("<i", blob)[0]
                    if state != -1:
                        break
                    time.sleep(0.03)
                if state <= 0:               # child_step always runs >= 1 tick
                    rel = release_detached(dev, pid, tid, base, so, hdr)
                    raise SystemExit("the detached child produced no result "
                                     "(released: %r)" % (rel,))
                ran = state
                elapsed = time.time() - t0
                data = mem_read(pid, dev, shm + 16, BLOCK)
                rel = release_detached(dev, pid, tid, base, so, hdr)
                if rel < 0:
                    log("  forked: release returned %r (header already clear)" % (rel,))
            else:
                elapsed = t_ret
                if ran == -4:
                    raise SystemExit("the forked child never finished (killed); the "
                                     "game is untouched")
                if ran == -5:
                    raise SystemExit("the forked child exited without writing a result")
                if ran is not None and ran <= -100:
                    raise SystemExit("the forked child died on signal %d; the game is "
                                     "untouched" % ((-ran) - 100))
                if ran is None or ran < 0:
                    raise SystemExit("the fork loop refused: %r" % (ran,))
                # The payload copied the child's final clones into the block, so
                # the same read the verdict-only path uses answers the pot question.
                data = mem_read(pid, dev, blk, BLOCK)
            log("  forked: %d tick(s) in %.3f s (%.2f ms/tick)"
                % (ran, elapsed, elapsed / max(ran, 1) * 1000.0))
            final = unpack_block(data) if data else None
            if final is None:
                raise SystemExit("could not read the clone block back")
            slow.append((0.0, final))
            fast_mode = True
            rate = None
        else:
            if not release():
                raise SystemExit("release failed -- the gate byte never came back as 1")
            log("  gate released (the byte reads 1)")
            deadline = t_release + args.timeout
            rest_streak = 0
            seen_motion = False
            while time.time() < deadline:
                if not alive():
                    died = True
                    log("  GAME DIED")
                    break
                data, clock = fresh_read(pid, dev, blk, BLOCK, with_clock=True)
                balls = unpack_block(data) if data else None
                if balls is None:      # the block read will not come back clean
                    mode = "per-ball"
                    balls = []
                    for c in copies:
                        d2, _ = fresh_read(pid, dev, c, BALL)
                        if d2 is None:
                            balls = None
                            break
                        b2 = parse_ball(d2, 0)
                        if not sane(b2):
                            balls = None
                            break
                        balls.append(b2)
                if balls is not None:
                    slow.append((clock if clock is not None else 0.0, balls))
                    c0 = balls[cue_i]
                    if math.hypot(c0["x"] - start[cue_i][0],
                                  c0["y"] - start[cue_i][1]) > 0.5:
                        fired = True
                    if at_rest(balls):
                        rest_streak += 1
                    else:
                        rest_streak = 0
                        seen_motion = True
                    if seen_motion and rest_streak >= 2 and time.time() - t_release > 1.0:
                        log("  everything is at rest -- stopping the host sampler")
                        break
                time.sleep(poll_sleep)
            log("  slow sampler: %d samples over %.1f s"
                % (len(slow), time.time() - t_release))
            if fast_mode:
                log("  stopping readsnap at rest (it would have run %.1f s)"
                    % readsnap_secs)
                stop_readsnap()
                dev.pull(snap_file, snap_local)
                try:
                    dev.pull(snap_err, os.path.join(_scratch, "readsnap.log"))
                except Exception:
                    pass
                P.sh("rm -f %s %s" % (snap_file, snap_err))
                fast = parse_readsnap(snap_local)
                log("  fast sampler: %d records parsed" % len(fast))
                try:
                    msg = open(os.path.join(_scratch, "readsnap.log")).read().strip()
                    if msg:
                        log("  device says: %s" % msg)
                        rate = parse_rate(msg)
                        if rate:
                            log("  achieved %.1f Hz (%d samples over %.2f s)"
                                % (rate[2], rate[0], rate[1]))
                except OSError:
                    pass
    finally:
        if zero_write["proc"] is not None:
            stop_swaparr(zero_write["proc"])
        if not native:
            restore()

    # ---- did the REAL balls move? ----
    moved_real = worst_real = 0
    real_now = mem_read_many(pid, dev, real_ptrs)
    for i, b in enumerate(real_now):
        if b is None:
            continue
        now, was = parse_ball(b), parse_ball(pristine[i])
        d = math.hypot(now["x"] - was["x"], now["y"] - was["y"])
        worst_real = max(worst_real, d)
        if d > 0.01:
            moved_real += 1

    # ---- the output ----
    if fast:
        t0 = fast[0][0]
        samples = [((t - t0) / 1000.0, balls) for t, balls in fast]
        source = "readsnap"
    elif forked["on"]:
        samples = [(0.0, balls) for _, balls in slow]
        source = "fork-loop"
    elif args.verdict_only:
        samples = [(0.0, balls) for _, balls in slow]
        source = "final-state"
    else:
        t0 = slow[0][0] if slow else 0.0
        # slow times are CLOCK_MONOTONIC microseconds (procread --clock), the same unit
        # and clock as the readsnap records, so this is us -> ms.
        samples = [((t - t0) / 1000.0, balls) for t, balls in slow]
        source = "adb-poll"
    # DID THE CUE MOVE? Ask the stream that is actually being reported, not the host
    # sampler. `fired` was set only inside the host loop, so when that loop came back
    # empty -- which it does under load at a 1 ms device interval, where readsnap is
    # writing 40 MB and the adb reads lose every round -- a run that captured 1368
    # records with 14/16 balls moving was reported as NO SHOT and exit 4. A caller that
    # trusts the exit code then retried a shot that had already been simulated.
    if fast or slow:
        used = fast if fast else slow
        fired = any(math.hypot(b[cue_i]["x"] - start[cue_i][0],
                               b[cue_i]["y"] - start[cue_i][1]) > 0.5
                    for _, b in used)
    rows = build_rows(samples)

    moved, first_move, last_move = [], None, None
    for i in range(N):
        # The same test the cue check above uses: POSITION, not velocity. A clone whose
        # velocity field was written but never integrated is not a ball that moved.
        if any(math.hypot(r[1] - start[i][0], r[2] - start[i][1]) > 0.5
               for r in rows[i]):
            moved.append(i)
        for r in rows[i]:
            if first_move is None or r[0] < first_move:
                first_move = r[0]
            if last_move is None or r[0] > last_move:
                last_move = r[0]
    duration_ms = 0.0 if first_move is None else max(0.0, last_move - first_move)

    balls_out = []
    for i in range(N):
        head = parse_ball(pristine[i])
        balls_out.append({"id": head["id"], "type": head["type"],
                          "start": [round(start[i][0], 4), round(start[i][1], 4)],
                          "samples": rows[i]})
    # The pot is reported for the ball that was AIMED at.  Without --target this
    # falls back to the first non-cue in array order, which is the slot the shot
    # primitive happens to use and has nothing to do with the aim -- a ball that
    # fell in the same shot then reads "not potted".
    if args.target is not None:
        target_id = args.target
    else:
        target_id = parse_ball(pristine[obj_i])["id"]
    target_potted = any(b["id"] == target_id and b["samples"]
                         and b["samples"][-1][5] == 4 for b in balls_out)

    out = {"pid": pid, "array": hex(array),
           "table": {"xmin": -HL, "xmax": HL, "ymin": -HW, "ymax": HW,
                     "pockets": [list(p) for p in POCKETS]},
           # WHAT PRODUCED THIS. It was absent, so a 2.5 Hz adb-poll file and a 10.9 kHz
           # readsnap file were indistinguishable once written -- and every downstream
           # reader (ask_traj, draw_paths, compare_runs) drew them the same way.
           "source": source,
           "engine_loop": ("forked" if forked["on"] else
                           "zero-write" if zero_write["on"] else None),
           "verdict_only": bool(args.verdict_only),
           "samples": len(samples),
           "sample_hz": round(rate[2], 1) if rate else None,
           "shot": {"vx": vel[0], "vy": vel[1],
                    "spin": [args.spin[0], args.spin[1]],
                    "shooter": [args.shooter[0], args.shooter[1]]},
           # Balls that were already potted and are parked outside the rail: they are
           # not part of this shot.  Without this the report lists thirteen balls
           # "on table" at x~144 drifting a few units, which reads as physics and is
           # really the engine pushing back a ball that is not in the game.
           "parked": sorted(parked),
           "duration_ms": round(duration_ms, 1), "balls": balls_out}
    if not fast and not args.verdict_only and not native:
        out["warning"] = (
            "sampled by the adb poll, not readsnap: read this as a pot decision, not a "
            "trajectory. readsnap is not installed on the device.")
    # THE SHOT DID NOT HAPPEN. The gate can read 1 while the engine never integrates the
    # clones -- measured here at roughly one run in three under memory pressure. The
    # samples then hold the velocity that was written and a position that never left the
    # start, which is a perfect-looking echo of the requested shot. Exit non-zero and say
    # so: the caller's retry is cheap, a fabricated path is not.
    if not fired and not died:
        out["warning"] = ((out.get("warning") + " ") if out.get("warning") else "") + (
            "THE CUE NEVER LEFT ITS START POSITION. The engine did not step the clones, "
            "so this file records no shot -- every ball is at its start, and any "
            "velocity in the samples is the one that was written, not one the engine "
            "integrated. Re-run.")
    with open(args.out, "w") as f:
        json.dump(out, f, indent=1)
    log("  wrote %s" % args.out)

    # ---- the cross-check ----
    if fast and slow and not args.verdict_only:
        cc = cross_check(fast, slow, [cue_i, obj_i])
        if cc:
            log("\n=== cross-check: fast (readsnap) vs slow (adb poll) ===")
            for bi in (cue_i, obj_i):
                r = cc.get(bi)
                if not r:
                    continue
                nm = "cue" if bi == cue_i else "target"
                log("  %-6s path match: worst %.3f units   same instant: worst %.3f,"
                    " median %.3f   (clock offset %+.0f us, %d slow samples)"
                    % (nm, r["path_max_dev"], r["same_instant_max_dev"],
                       r["same_instant_median_dev"], r["offset_us"], r["samples"]))
                if r["path_max_dev"] > 0.5:
                    log("  *** THE FAST AND THE SLOW SAMPLER DISAGREE (%.3f units) "
                        "-- TRUST NEITHER ***" % r["path_max_dev"])
    elif not fast and not native:
        log("  (no fast sampler: the adb poll is the only source)")

    log("\nballs that moved: %d/16  duration: %dms  target potted: %s"
        "  real balls moved: %d/16"
        % (len(moved), int(duration_ms), "yes" if target_potted else "no", moved_real))
    log("sample source: %s   read mode: %s   samples: %d%s"
        % (source, mode, len(samples),
           "   achieved: %.1f Hz" % rate[2] if rate else ""))
    if not fast and not args.verdict_only and not native:
        log("*** NOT A TRAJECTORY: the adb poll was the only sampler (readsnap absent). "
            "The %d points in this file are a pot decision, not a path. ***"
            % len(samples))
    if forked["on"]:
        log("fork-loop: final clone states came back from the forked child -- no "
            "trajectory, and no game memory was written")
    elif args.verdict_only:
        log("verdict-only: final clone states read after the call -- no trajectory, "
            "no snapshot transfer")
    if moved_real:
        log("*** %d REAL BALLS MOVED (worst %.3f units) -- the clones were supposed "
            "to contain this ***" % (moved_real, worst_real))
    if died:
        log("GAME DIED")
        return 3
    if not fired:
        log("*** NO SHOT: the cue never left its start position -- the engine did not "
            "step the clones. This run produced no trajectory; re-run. ***")
        return 4
    return 0

def main():
    ap = argparse.ArgumentParser(description="record one simulated shot's trajectory")
    ap.add_argument("--out", default=DEFAULT_OUT, help="JSON output path")
    ap.add_argument("--shooter", type=two_floats, default=(-63.5, 0.0),
                    help="where the cue clone is placed, X,Y")
    ap.add_argument("--power", type=float, default=600.0, help="shot power (default 600)")
    ap.add_argument("--vx", type=float, default=None,
                    help="shot velocity x (overrides --power)")
    ap.add_argument("--vy", type=float, default=None,
                    help="shot velocity y (overrides --power)")
    ap.add_argument("--spin", type=two_floats, default=(0.0, 0.0),
                    help="cue spin SX,SY written at ball+0x48 (default 0,0). Only two "
                         "components: +0x58 is dead on this build")
    ap.add_argument("--forked", action="store_true",
                    help="run the engine's own step() loop on the clones inside a "
                         "forked copy-on-write child. Nothing in this process is "
                         "written -- not the array, not a gate byte, not a ball struct "
                         "-- and the pot's scene side effects die with the child. This "
                         "is the exact fast path; about a second per shot.")
    ap.add_argument("--detached", action="store_true",
                    help="with --forked: return from the ptrace call as soon as the "
                         "child is cloned, then poll its shared result page from here. "
                         "The physics thread is stopped for microseconds instead of "
                         "the whole integration, so repeated runs do not freeze the "
                         "game. Implies --forked.")
    ap.add_argument("--zero-write", action="store_true",
                    help="fallback: run the ball loop over the clone block by "
                         "ptrace-injecting the array BASE at the fetch, instead of "
                         "writing the game's ball array. Nothing in game memory is "
                         "written -- not the array, not the gate byte. Slower (one "
                         "ptrace stop per ball per step) and collision-blind on this "
                         "build.")
    ap.add_argument("--quick", action="store_true",
                    help="coarse sampling (20 ms) for a yes/no pot decision; "
                         "the default is fine enough to draw")
    ap.add_argument("--target", type=int, default=None,
                    help="ball id to report a pot for; default is the first non-cue "
                         "in array order, which is almost never the ball aimed at")
    ap.add_argument("--timeout", type=float, default=8.0,
                    help="cap on sampling seconds; the sampler stops at rest, so "
                         "this is a backstop, not the usual cost")
    ap.add_argument("--sleep", type=float, default=0.2,
                    help="slow cross-check sampler interval, seconds; only the "
                         "stop decision uses it, the trajectory is readsnap's")
    ap.add_argument("--interval", type=int, default=1000,
                    help="readsnap interval floor, microseconds (default 1000)")
    ap.add_argument("--max-mb", type=float, default=120.0,
                    help="cap on the device-side sample file, MB")
    ap.add_argument("--pid", type=int, default=None,
                    help="known target pid; skips the pidof")
    ap.add_argument("--tid", type=int, default=None,
                    help="known physics tid; skips the thread scan")
    ap.add_argument("--step", type=lambda s: int(s, 0), default=None,
                    help="known step address; skips the disassembly scan")
    ap.add_argument("--fetch", type=lambda s: int(s, 0), default=None,
                    help="known ball-fetch address; skips the disassembly scan")
    ap.add_argument("--array", type=lambda s: int(s, 0), default=None,
                    help="known ball-pointer array; still verified before use, and "
                         "skips the gate probe + rdwatch discovery in --zero-write")
    ap.add_argument("--engine", type=lambda s: int(s, 0), default=None,
                    help="known step() x0 (the Table); checked against the live Table "
                         "class before use, and skips the cached/live rdwatch re-read")
    ap.add_argument("--verdict-only", action="store_true",
                    help="read the final clone states after the native call instead "
                         "of pulling and parsing the whole snapshot stream")
    args = ap.parse_args()
    if args.forked and args.zero_write:
        ap.error("--forked and --zero-write are two answers to the same question; "
                 "pick one")
    if args.detached and args.zero_write:
        ap.error("--detached is a --forked modifier; it cannot be used with "
                 "--zero-write")
    global _scratch
    _scratch = tempfile.mkdtemp(prefix="traj_")
    try:
        return run(args)
    finally:
        try:
            P.sh("rm -f /data/local/tmp/tj_%d_*.bin" % _pid)
        except Exception:
            pass
        shutil.rmtree(_scratch, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
