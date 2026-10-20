#!/usr/bin/env python3
"""sample_traj.py -- record the trajectory of ONE simulated shot, on clones.

The shot runs on 16 MALLOC'd copies of the ball structs, so the real table is never
written.  The copies are CONTIGUOUS (16 * 0x180 = 0x1800 bytes at one address), so the
whole rack comes back in ONE read instead of sixteen.

Sampling happens ON THE DEVICE, with /data/local/tmp/readsnap, which opens
/proc/PID/mem once and preads the range in a loop -- ~10.9 kHz, against 7 Hz for a
host-side adb poll.  A SLOW sampler cross-checks the fast one afterwards; a
disagreement is reported, not hidden.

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
os.environ.setdefault("ADB_DEV", "172.32.1.94:5555")
sys.path.insert(0, "/home/bld/fridaHooker/.claude/worktrees/engine-hunt")

import hooker                        # noqa: E402
import predict_shot as P             # noqa: E402
from hooker import Call              # noqa: E402

BALL = 0x180                         # one ball struct
N = 16                               # balls in the array
BLOCK = BALL * N                     # 0x1800 -- the clones are contiguous
HL, HW = 127.0, 63.5                 # the table's half-length / half-width
POCKETS = [[-HL, -HW], [HL, -HW], [-HL, HW], [HL, HW], [0.0, -HW], [0.0, HW]]
REST_V = 0.5                         # |v| under this counts as "at rest"
MOVE_EPS = 0.05                      # a ball must move this far to earn a sample row
DEFAULT_OUT = "/home/bld/.claude/jobs/0042286c/tmp/traj.json"
READSNAP = "/data/local/tmp/readsnap"

_scratch = None
_read_n = 0
_pid = 0

def log(msg):
    print(msg, flush=True)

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
        out = P.root("/data/local/tmp/procread %d %x 0x%x %s; "
                     "printf 'T %%s' $(cut -d' ' -f1 /proc/uptime)"
                     % (pid, addr, n, remote))
        m = re.search(r"T\s+([0-9]+\.[0-9]+)", out or "")
        clock = float(m.group(1)) if m else None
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
    }

def sane(b):
    """Is this a ball, or is this garbage?  The check that keeps a bad read from
    turning into a trajectory."""
    for v in (b["x"], b["y"], b["vx"], b["vy"]):
        if not math.isfinite(v):
            return False
    return (abs(b["x"]) <= 200.0 and abs(b["y"]) <= 200.0
            and abs(b["vx"]) < 5000.0 and abs(b["vy"]) < 5000.0)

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

def resolve_export(dev, pid, dso, symbol):
    """The runtime address of an exported symbol, from the device's own library."""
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
            return bias + int(f[1], 16)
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

def start_readsnap(pid, blk, secs, interval_us, remote, errlog):
    """Start readsnap on the device, in the background.  True if it is running."""
    P.sh("pkill -9 -f readsnap")
    time.sleep(0.25)
    P.root("nohup %s %d %x %x %s %.3f %d >/dev/null 2>%s &"
           % (READSNAP, pid, blk, BLOCK, remote, secs, interval_us, errlog))
    for _ in range(10):
        time.sleep(0.2)
        if P.sh("pidof readsnap").strip():
            return True
    return False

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
                i = bisect.bisect_left(times, int(t_dev * 1e6) + step_us)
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
            i = bisect.bisect_left(times, int(t_dev * 1e6) + best_off)
            j = max(0, min(len(fast) - 1, i))
            fb = fast[j][1][bi]
            devs.append(math.hypot(s["x"] - fb["x"], s["y"] - fb["y"]))
        devs.sort()
        out[bi]["offset_us"] = best_off
        out[bi]["same_instant_max_dev"] = devs[-1] if devs else 0.0
        out[bi]["same_instant_median_dev"] = devs[len(devs) // 2] if devs else 0.0
    return out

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

def run(args):
    global _pid
    hook = hooker.Hook(P.PKG)
    dev = hook.device
    pid = int(hook.pid)
    base = hook.base
    _pid = pid
    log("pid=%d base=%#x" % (pid, base))

    def put(addr, fmt, *vals):
        hook.device.write_mem(pid, addr, struct.pack(fmt, *vals))

    def alive():
        return str(pid) in P.sh("pidof %s" % P.PKG).split()

    def freeze():
        """Stop the physics step.  The game keeps running; it stops integrating."""
        P.sh("pkill -9 -f holdbyte")
        time.sleep(0.35)
        try:
            P.write_mem(pid, x22, b"\x00")
        except Exception:
            pass
        time.sleep(0.3)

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

    def restore():
        if restored["done"]:
            return
        try:
            freeze()
            if array and real_ptrs and alive():
                for i, p in enumerate(real_ptrs):
                    put(array + i * 8, "<Q", p)
            log("  array restored to the real balls")
            restored["done"] = True      # only now is a retry pointless
        except Exception as exc:
            log("  cleanup: %s" % exc)
        try:
            release()
        except Exception as exc:
            log("  cleanup: %s" % exc)
        log("  gate released")

    atexit.register(restore)

    malloc_addr = resolve_export(dev, pid, "libc.so", "malloc")
    if not malloc_addr:
        raise SystemExit("cannot resolve malloc in the device's libc")
    log("  malloc @ %#x" % malloc_addr)

    step, fetch = P.find_step_and_fetch(pid, base)
    tid, hits = P.pick_physics_tid(pid, base, step)
    if not tid:
        raise SystemExit("no thread reaches the physics step -- is the game in the lobby?")
    log("  physics tid %s (%d hits)   step %#x   ball fetch %#x"
        % (tid, hits, step, fetch))

    # The gate byte is x22 at step+0x40, BEFORE the accumulator test at step+0x7c,
    # so it traps even on a table at rest.
    x22 = None
    for _ in range(3):
        o = P.sh("timeout 20 /data/local/tmp/rdwatch %d %x %x 8 1 2>&1"
                 % (tid, step + 0x40, 1 << 22))
        x22 = next((int(l.split("x22=")[1].split()[0], 16)
                    for l in o.splitlines() if "x22=" in l), None)
        if x22:
            break
        time.sleep(1.0)
    if not x22:
        raise SystemExit("no x22 (the gate byte) at step+0x40")
    log("  gate byte %#x" % x22)

    # ---- the ball-pointer array: only reachable while the ball loop runs ----
    P.root("nohup /data/local/tmp/holdbyte %s %X 01 900 >/dev/null 2>&1 &" % (pid, x22))
    time.sleep(1.2)
    array = None
    for _ in range(12):
        o = P.sh("timeout 25 /data/local/tmp/rdwatch %d %x %x 12 1 2>&1"
                 % (tid, fetch, 1 << 8))
        a, _, _traps = P.parse_probe(o)
        if a:
            array = a
            break
        time.sleep(0.8)
    freeze()
    if not array:
        raise SystemExit("could not read the ball-pointer array")
    log("  ball array %#x" % array)

    # ---- the real rack ----
    real_ptrs = []
    for i in range(N):
        b, _ = fresh_read(pid, dev, array + i * 8, 8)
        if b is None:
            raise SystemExit("cannot read the ball pointer at slot %d" % i)
        real_ptrs.append(struct.unpack("<Q", b)[0])
    pristine = []
    for i, p in enumerate(real_ptrs):
        blob, _ = fresh_read(pid, dev, p, BALL)
        if blob is None:
            raise SystemExit("cannot read the ball struct at slot %d (%#x)" % (i, p))
        pristine.append(blob)

    slot_of = {addr: i for i, addr in enumerate(real_ptrs)}
    cue_i = obj_i = None
    for addr, _blob, b in P.snapshot(pid, array):
        i = slot_of.get(addr)
        if i is None:
            continue
        if b["id"] == 0 and cue_i is None:
            cue_i = i
        elif b["id"] != 0 and obj_i is None:
            obj_i = i
    if cue_i is None or obj_i is None:
        raise SystemExit("no cue (id 0) or no object ball in the rack")
    log("  cue slot %d   target slot %d (id %d)"
        % (cue_i, obj_i, parse_ball(pristine[obj_i])["id"]))

    # ---- the clones ----
    with Call(dev, pid, tid) as c:
        c.gadget_in(region=(base, base + 0x42F2000))
        blk = c.call(malloc_addr, [BLOCK])
    if not blk:
        raise SystemExit("malloc returned NULL")
    copies = [blk + i * BALL for i in range(N)]
    log("  clone block %#x (%d bytes, contiguous)" % (blk, BLOCK))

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
    PARK = (HL - 1.0, 0.0)
    start = []
    parked = []
    for i in range(N):
        blob = bytearray(pristine[i])
        b = parse_ball(pristine[i])
        if b["state"] == 1:
            px, py = b["x"], b["y"]
        else:
            px, py = PARK
            parked.append(b["id"])
        struct.pack_into("<dd", blob, P.BALL_POS, px, py)
        struct.pack_into("<dd", blob, P.BALL_VEL, 0.0, 0.0)
        struct.pack_into("<i", blob, P.BALL_STATE, 1)
        hook.device.write_mem(pid, copies[i], bytes(blob))
        start.append([px, py])
    if parked:
        log("  %d already-potted ball(s) parked at (%g, %g): %s"
            % (len(parked), PARK[0], PARK[1], parked))
    put(copies[cue_i] + P.BALL_POS, "<dd", args.shooter[0], args.shooter[1])
    start[cue_i] = [args.shooter[0], args.shooter[1]]

    # ---- redirect the array at the clones (still frozen) ----
    for i in range(N):
        put(array + i * 8, "<Q", copies[i])

    # ---- fire: a velocity at +0x30, with the state left at 1 ----
    vel = ((args.power, 0.0) if args.vx is None and args.vy is None
           else (args.vx or 0.0, args.vy or 0.0))
    put(copies[cue_i] + P.BALL_VEL, "<dd", vel[0], vel[1])
    log("  shooter (%9.3f, %9.3f)   velocity (%.3f, %.3f)"
        % (args.shooter[0], args.shooter[1], vel[0], vel[1]))
    check, _ = fresh_read(pid, dev, copies[cue_i], BALL)
    if check is None:
        raise SystemExit("the clone block is unreadable")
    cb = parse_ball(check)
    log("  readback: pos (%.3f, %.3f)  vel (%.3f, %.3f)  state %d"
        % (cb["x"], cb["y"], cb["vx"], cb["vy"], cb["state"]))
    if abs(cb["vx"] - vel[0]) > 1e-6 or abs(cb["vy"] - vel[1]) > 1e-6:
        raise SystemExit("the velocity write did not land -- refusing to fire")

    # ---- the fast sampler starts AFTER the shot is written but BEFORE the release,
    #      so the first samples are the pre-shot rack ----
    snap_file = "/data/local/tmp/traj_%d.bin" % pid
    snap_err = "/data/local/tmp/traj_%d.log" % pid
    snap_local = os.path.join(_scratch, "traj.bin")
    readsnap_secs = args.timeout + 8.0
    interval = max(1, args.interval)
    if readsnap_secs * 1e6 / interval * (BLOCK + 12) / 1e6 > args.max_mb:
        interval = int(readsnap_secs * (BLOCK + 12) / args.max_mb) + 1
        log("  raising the device-side interval to %d us to keep the file under %d MB"
            % (interval, args.max_mb))
    fast_mode = False
    if P.sh("ls %s 2>/dev/null" % READSNAP).strip():
        log("  starting readsnap: %.1f s at %d us (about %.0f MB on the device)"
            % (readsnap_secs, interval, readsnap_secs * 1e6 / interval * (BLOCK + 12) / 1e6))
        if start_readsnap(pid, blk, readsnap_secs, interval, snap_file, snap_err):
            fast_mode = True
            time.sleep(0.4)
        else:
            log("  readsnap did not start -- falling back to the adb poll")
    else:
        log("  %s is not on the device -- falling back to the adb poll" % READSNAP)
    # without the fast sampler the slow one IS the trajectory, so it has to be fast
    poll_sleep = args.sleep if fast_mode else 0.04

    # ---- sample: the fast stream runs on the device, the slow one here ----
    mode = "block"
    probe, _ = fresh_read(pid, dev, blk, BLOCK)
    if probe is None or unpack_block(probe) is None:
        mode = "per-ball"
    log("  [read mode] %s" % ("ONE read of 0x1800 bytes for all 16 balls"
                              if mode == "block" else
                              "16 reads of 0x180 (the block read did not come back clean)"))
    slow, fast, died = [], [], False
    t_release = time.time()
    try:
        if not release():
            raise SystemExit("release failed -- the gate byte never came back as 1")
        log("  gate released (the byte reads 1)")
        deadline = t_release + args.timeout
        rest_streak = 0
        # The engine can take a moment to start stepping after the gate opens.  A
        # rest streak that begins before ANY motion would end the sample, and the
        # finally then restores the array -- so the clone never moves at all and
        # the run reports 0/16.  That is a sampler bug, not a velocity limit.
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
                if at_rest(balls):
                    rest_streak += 1
                else:
                    rest_streak = 0
                    seen_motion = True
                if seen_motion and rest_streak >= 3 and time.time() - t_release > 1.0:
                    # The HOST sampler stops here.  readsnap is NOT killed: it writes
                    # through a stdio FILE*, and a SIGKILL would drop whatever the
                    # buffer still holds.  It is left to finish its own duration,
                    # which flushes and closes the file cleanly.
                    log("  everything is at rest -- stopping the host sampler")
                    break
            time.sleep(poll_sleep)
        log("  slow sampler: %d samples over %.1f s"
            % (len(slow), time.time() - t_release))
        if fast_mode:
            log("  waiting for readsnap to finish")
            wait_readsnap(readsnap_secs + 15)
            if P.sh("pidof readsnap").strip():
                log("  readsnap is still running -- stopping it (SIGTERM, so it flushes)")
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
            except OSError:
                pass
    finally:
        # restore the REAL pointers and release the gate, whatever happened
        restore()

    # ---- did the REAL balls move? ----
    moved_real = worst_real = 0
    for i, p in enumerate(real_ptrs):
        b, _ = fresh_read(pid, dev, p, BALL)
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
    else:
        t0 = slow[0][0] if slow else 0.0
        samples = [((t - t0) * 1000.0, balls) for t, balls in slow]
        source = "adb-poll"
    rows = build_rows(samples)

    moved, first_move, last_move = [], None, None
    for i in range(N):
        seen = None
        for r in rows[i]:
            if seen is None and math.hypot(r[1] - start[i][0],
                                           r[2] - start[i][1]) > 0.5:
                seen = r[0]
                moved.append(i)
                first_move = r[0] if first_move is None else min(first_move, r[0])
            last_move = r[0] if last_move is None else max(last_move, r[0])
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
           "duration_ms": round(duration_ms, 1), "balls": balls_out}
    with open(args.out, "w") as f:
        json.dump(out, f, indent=1)
    log("  wrote %s" % args.out)

    # ---- the cross-check ----
    if fast and slow:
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
    elif not fast:
        log("  (no fast sampler: the adb poll is the only source)")

    log("\nballs that moved: %d/16  duration: %dms  target potted: %s"
        "  real balls moved: %d/16"
        % (len(moved), int(duration_ms), "yes" if target_potted else "no", moved_real))
    log("sample source: %s   read mode: %s" % (source, mode))
    if moved_real:
        log("*** %d REAL BALLS MOVED (worst %.3f units) -- the clones were supposed "
            "to contain this ***" % (moved_real, worst_real))
    if died:
        log("GAME DIED")
        return 3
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
    ap.add_argument("--target", type=int, default=None,
                    help="ball id to report a pot for; default is the first non-cue "
                         "in array order, which is almost never the ball aimed at")
    ap.add_argument("--timeout", type=float, default=15.0, help="seconds to sample for")
    ap.add_argument("--sleep", type=float, default=0.4,
                    help="slow cross-check sampler interval, seconds")
    ap.add_argument("--interval", type=int, default=1000,
                    help="readsnap interval floor, microseconds (default 1000)")
    ap.add_argument("--max-mb", type=float, default=120.0,
                    help="cap on the device-side sample file, MB")
    args = ap.parse_args()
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
