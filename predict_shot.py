#!/usr/bin/env python3
"""predict_shot.py — predict where the rack ends up, using the game's own physics.

The mechanism is the hardware-breakpoint one already proven on this device
(hbscan / rdwatch / velcap): `perf_event_open` with PERF_TYPE_BREAKPOINT programs
only the arm64 debug registers, so nothing is written to the game's `.text` and
no signal reaches its userspace. A software breakpoint would be a real code
patch, and AppDome SIGKILLs the process while one sits there, so this deliberately
never uses ptrace.

How a prediction is produced:

  1. Arm a hw execute breakpoint on the step's ball fetch
     (`ldr x28, [x8, x25, lsl #3]`). Every trap hands us x8, the ball-pointer
     array, and x2, the dt pointer. Both are plain pointers into the game's heap.
  2. Snapshot every ball's full struct out of /proc/<pid>/mem.
  3. Set the cue ball's velocity to the candidate shot.
  4. Let the game run its own integrator for a while -- no injection, no
     reimplementation of physics. The snapshot is taken again afterwards.
  5. Report the new positions, then restore the snapshot byte for byte so the
     real game is left exactly as it was found.

The catch that shapes the whole design: the step early-outs unless the timestep
advances, so the ball loop only runs while balls are actually moving. The window
therefore has to be opened by firing a shot, which is what --gesture does.
"""
import argparse
import json
import os
import struct
import subprocess
import sys
import time

PKG = "com.miniclip.eightballpool"

# Offsets inside the ball struct, all confirmed live on this build.
BALL_HALFWIDTH = 0x10     # double, reads 136.0 -- used to validate a ball
BALL_INSTANCE = 0x18      # uint64, the ball's engine instance (see CRASH-LOCATED.md)
BALL_POS = 0x20           # double x, double y
BALL_VEL = 0x30           # double vx, double vy
BALL_RADIUS = 0x40        # double, reads 3.8005
BALL_SPIN = 0x48          # double sx, double sy -- two LIVE spin inputs (device-verified:
                          # +0x48 bends the path, +0x50 changes distance); +0x58 is dead
BALL_GROUP = 0xA8         # int32: 0 cue, 1 solids, 2 stripes, 4 the eight
BALL_STATE = 0xAC         # int32, 1 = on table, 4 = pocketed
BALL_ID = 0xB0            # int32 ball number, confirmed by slot i -> id i (0 = white cue)
BALL_SNAP = 0x180         # bytes snapshotted per ball (the whole struct)

STATE_ONTABLE = 1
MIN_POS = 0x7000000000    # plausible heap pointers on this device
MAX_POS = 0x8000000000

# The step is located by SIGNATURE, not by offset.  Build 56.34.0 (versionCode
# 4064, 2026-11-07) moved it to 0x3b5fa1c from 0x3A94DD4 -- a +0xcac48 shift
# that silently broke every derived address, because find_step_and_fetch fell
# back to the old constant when its prologue scan missed.  The prologue changed
# too (frame 0x30 -> 0x70, and the first instruction is now `stp d9,d8`), which
# is why the old `fd7bbda9` scan found nothing at all.
#
# This signature is unique in 67.9 MB of text at 9 instructions, because
# `stp d9, d8, [sp, #-0x70]!` (two doubles pushed as a frame) is rare. It was
# verified to resolve to the same offset in a second, freshly-started process.
STEP_SIG = ("E9 23 B9 6D FD 7B 01 A9 FC 6F 02 A9 FA 67 03 A9 F8 5F 04 A9 "
            "F6 57 05 A9 F4 4F 06 A9 FD 43 00 91 FF 03 09 D1")
STEP_SIG_HINT = 0x3b5fa1c  # where it was on build 4064; only a scan hint
STEP_OFF = 0x3A94DD4      # last-resort fallback, build 4035 only
FETCH_FROM_STEP = 0x17C   # ball fetch inside the step; held across the update
BALL_SIZE = 0x180         # one ball struct; the array's pointers are this far apart
# arm64 perf user-register indices; x0..x30 are 0..30, sp is 31
R_X8, R_X22, R_X26, R_X27 = 8, 22, 26, 27
N_SAMPLES = 8         # rdwatch's n_want; it clamps at 8

SUKEY = "bouloud2006"   # KernelPatch/APatch superkey; adb has no cached su credential

# Which device to talk to. Two can be attached at once -- a second handset with no root
# and no game on it -- and bare `adb` then fails with "more than one device", which
# surfaces as an empty pid and looks like the game not running. Override with ADB_DEV.
ADB_DEV = os.environ.get("ADB_DEV", "R9YRB07CKZH")

_ADB = None          # the resolved adb argv, cached after the first call
_DEV = None          # the hookerd-backed Device, cached after the first use


def _dev():
    """The hookerd-backed Device, or None if there is no daemon to talk to.

    THIS MODULE USED TO TALK ONLY TO adb. Every read was a `procread` fork+pull and
    every write a `procwrite`: ~140 ms each, against ~0.03 s for one request over the
    daemon's socket. The game loop is built almost entirely out of these calls -- a
    single shot re-reads 16 ball structs several times -- so the shot cost was dominated
    by process spawns, not by the engine.

    Absence of the daemon is not an error: hookerd is started by hooker.Device's "auto"
    transport and this module must keep working on a device where it is not running. So
    a failure to build the Device returns None and every caller falls back to adb, which
    is exactly the behaviour this module had before.

    Imported inside the function, not at module scope: hooker imports predict_shot, so a
    top-level import would be circular.
    """
    global _DEV
    if _DEV is not None:
        return _DEV if _DEV is not False else None
    try:
        from hooker import Device
        d = Device(serial=ADB_DEV, sukey=SUKEY, check_device=False,
                   transport_mode="auto")
        # Force the transport to be built now, so a daemon that is not there is caught
        # here rather than in the middle of a shot.
        if type(d.transport).__name__ != "SocketTransport":
            _DEV = False
            return None
        _DEV = d
        return d
    except Exception:
        _DEV = False
        return None



def _adb():
    """The adb command for THIS module.

    hooker.Device falls back to whichever device is actually attached when the
    configured serial is not reachable, and prints a notice when it does. This
    module kept the configured serial, so the two disagreed: Device talked to
    the phone, predict_shot talked to a serial adb no longer knows, and every
    root() call came back empty with "device not found" on stderr. The empty
    return was the visible symptom -- an empty read of a file that has content,
    an empty pid, and a probe that "found nothing".

    So the two now agree: if the configured serial is not attached and exactly
    one device is, use that one.  The answer is cached -- this is on the path of
    every single memory read.
    """
    global _ADB
    if _ADB is not None:
        return _ADB
    if ADB_DEV and _reachable(ADB_DEV):
        _ADB = ["adb", "-s", ADB_DEV]
    elif ADB_DEV:
        attached = _attached()
        if len(attached) == 1:
            _ADB = ["adb", "-s", attached[0]]
        elif len(attached) > 1:
            raise RuntimeError(
                f"ADB_DEV={ADB_DEV} is not attached and {len(attached)} devices are: "
                f"{', '.join(attached)}. Set ADB_DEV -- picking one would be a guess.")
        else:
            _ADB = ["adb"]
    else:
        _ADB = ["adb"]
    return _ADB


def _attached():
    r = subprocess.run(["adb", "devices"], capture_output=True, text=True, timeout=30)
    return [ln.split()[0] for ln in r.stdout.splitlines()[1:]
            if len(ln.split()) >= 2 and ln.split()[1] == "device"]


def _reachable(serial):
    try:
        r = subprocess.run(["adb", "-s", serial, "get-state"],
                           capture_output=True, text=True, timeout=20)
        return r.stdout.strip() == "device"
    except (OSError, subprocess.SubprocessError):
        return False


def root(cmd, timeout=60, tries=3):
    """Run a shell command as root on the device.

    The password goes on stdin, ahead of the command: `su -c 'sh -s'` runs
    whatever arrives on stdin as shell input, and this device's su does NOT
    consume the key. So the first stdin line is executed as a command and fails
    with "sh: <stdin>[1]: <key>: inaccessible or not found" on stderr -- every
    single time, and harmlessly, because the command is on the NEXT line and
    still runs. That noise is expected and is why stderr is not inspected.

    The retry is the valuable part: this device intermittently drops the su
    shell and returns EMPTY stdout, which is indistinguishable from a command
    that legitimately printed nothing. An empty read of a file that has content
    then looks like "the probe found nothing", and the caller goes looking for a
    bug in the probe instead of in the transport. So an empty result is retried.
    """
    out = ""
    # The daemon first: one socket request instead of an adb shell, an su handshake
    # and a process spawn. It keeps the caller's timeout; a command that legitimately
    # takes longer than the socket's default 15 s must not be reported as a drop.
    d = _dev()
    if d is not None:
        try:
            out = d.sh(cmd, timeout=timeout)
            if out:
                return out
        except Exception:
            # Deliberately swallowed and retried below: a daemon that died mid-session
            # must not make every shell command fail. The adb path is the fallback and
            # is what this module did unconditionally before the daemon was used here.
            pass
    for attempt in range(tries):
        r = subprocess.run(_adb() + ["shell", "su -c 'sh -s'"],
                           input=f"{SUKEY}\n{cmd}\n", capture_output=True,
                           text=True, timeout=timeout)
        out = (r.stdout or "").strip()
        if out:
            return out
        time.sleep(0.4)
    return out


def sh(cmd, timeout=60, must=False):
    """Run a shell command as root. Alias of root(), kept because every call site
    already says sh() and the distinction is rarely what you care about.

    `must=True` turns an empty result into an error. It is for reading a file
    whose content is known to be there: an empty read of a non-empty file means
    the transport dropped the su shell, and treating that as "the file is empty"
    sends the caller looking for a bug in the wrong place. Commands whose output
    is legitimately empty -- `pidof` on a dead process -- must not use it.
    """
    out = root(cmd, timeout)
    if must and not out:
        raise RuntimeError(f"root({cmd!r}) returned no output")
    return out


def read_mem(pid, addr, n, tries=3):
    """Read n bytes from the game.

    The size must keep its 0x prefix: procread parses it with strtoul(.., 0), so
    a bare "b0" reads as invalid decimal, becomes 0, and yields an empty read that
    looks exactly like a block of zeros. That masquerade cost real time here.

    The remote file is REMOVED before each read. It is a fixed path, so a read
    that fails leaves the PREVIOUS read's bytes sitting there -- and the caller
    gets a perfectly well-formed block of data belonging to a different address.
    That is a wrong answer about a live object, delivered as bytes, and nothing
    downstream can tell it from a good read. hooker.Device.read_mem removes its
    file for the same reason.

    The pull is retried because it fails silently and intermittently on this
    device -- under load the pull returns nothing, and the caller sees a short
    read. A short read of .text is reported as "cannot read .text", which sent
    the shot pipeline looking for a mapping that was there all along.
    """
    tmp = "/data/local/tmp/ps.bin"
    d = _dev()
    if d is not None:
        try:
            got = d.read_mem(pid, addr, n)
            # None means NOT MAPPED here too, so it is returned as-is. Any other
            # failure raises and falls through to the adb path below.
            return got
        except Exception:
            pass
    for attempt in range(tries):
        root(f"rm -f {tmp}; /data/local/tmp/procread {pid} {addr:x} 0x{n:x} {tmp}")
        # The LOCAL file goes too. Removing the remote one is not enough: a pull
        # that fails leaves the previous pull's bytes in /tmp/ps.bin, and when
        # the two reads asked for the same number of bytes the length check
        # passes and the caller is handed a previous address's data as if it
        # were this one. Nothing downstream can tell that apart.
        try:
            os.remove("/tmp/ps.bin")
        except OSError:
            pass
        subprocess.run(_adb() + ["pull", tmp, "/tmp/ps.bin"], capture_output=True)
        try:
            data = open("/tmp/ps.bin", "rb").read()
        except OSError:
            data = b""
        if len(data) == n:
            return data
        time.sleep(0.3)
    # A short read means the address is not mapped, not that the read failed.
    # Callers walking a pointer array need to see that as "no ball here" and
    # stop; raising turned one dead slot into a lost prediction.
    return None


def write_mem(pid, addr, data):
    """Write bytes into the game.

    Rejects a dict outright. snapshot() returns (addr, bytes, parsed) triples and the
    parsed element is a dict -- passing that here raised AttributeError on .hex() AFTER
    the test had already mutated the game, which stranded the cue at x=100.883 for the
    rest of a session. A restore path that fails on a type is not a restore path, so
    this fails loudly at the call instead of quietly at the end.

    CHUNKED at 4096 bytes, because procwrite parses into a fixed 4096-byte buffer and
    the parse loop STOPS at the buffer's end: a longer payload is silently truncated,
    the process exits 0, and the caller sees success. hooker.Device.write_mem chunks
    for the same reason.
    """
    if isinstance(data, dict):
        raise TypeError(
            f"write_mem got a dict at {addr:#x} -- this is a parsed ball, not bytes. "
            "snapshot() returns (addr, blob, parsed); pass the blob (element 1), "
            "not the parsed dict (element 2)."
        )
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError(f"write_mem expects bytes at {addr:#x}, got {type(data).__name__}")
    raw = bytes(data)
    d = _dev()
    if d is not None:
        try:
            # Device.write_mem does its own chunking and raises on a short write, which
            # procwrite cannot -- a truncated payload there still exits 0.
            d.write_mem(pid, addr, raw)
            return
        except Exception:
            pass                      # fall through to the adb path
    CHUNK = 4096
    for off in range(0, len(raw), CHUNK):
        piece = raw[off:off + CHUNK]
        root(f"/data/local/tmp/procwrite {pid} {addr + off:x} {piece.hex()}")


def parse_ball(blob):
    px, py = struct.unpack_from("<dd", blob, BALL_POS)
    vx, vy = struct.unpack_from("<dd", blob, BALL_VEL)
    return {
        "halfw": struct.unpack_from("<d", blob, BALL_HALFWIDTH)[0],
        "x": px, "y": py, "vx": vx, "vy": vy,
        "r": struct.unpack_from("<d", blob, BALL_RADIUS)[0],
        "id": struct.unpack_from("<i", blob, BALL_ID)[0],
        "state": struct.unpack_from("<i", blob, BALL_STATE)[0],
    }


def is_ball(b):
    return abs(b["halfw"] - 136.0) < 1e-6 and 3.0 < b["r"] < 4.5


def engine_base(pid):
    """Start of the engine's executable mapping.

    This used to grep for the AppDome-decrypted file's name (`VHx1KJM...`), but
    that name is a per-launch random string: on 2026-11-07 the module came back
    as `5f2QisAfHJBtXuwRMV0I1KzxlecKRo5YUpvtehcGQZXTR0d1Y5` and the grep
    matched nothing, so every address derived from it was silently wrong (it
    surfaced as `int('', 16)` rather than as a wrong base).

    hooker.Device._pick_engine already finds it by SHAPE -- the largest r-xp
    deleted mapping over a size floor, with the name only as a tiebreaker -- so
    use that, and keep the name grep only as a last resort for the adb-only path
    where no Device can be built.
    """
    d = _dev()
    if d is not None:
        try:
            return d.engine_base(pid)
        except Exception:                      # noqa: BLE001 -- fall through
            pass
    # No daemon: ask the maps directly, by shape, without trusting the name.
    maps = sh(f"cat /proc/{pid}/maps")
    best, best_sz = 0, 0
    for line in maps.splitlines():
        f = line.split()
        if len(f) < 6 or "r-xp" not in f[1] or "deleted" not in f[-1]:
            continue
        if "eightballpool" not in line or ".apk" in line:
            continue
        lo, hi = (int(x, 16) for x in f[0].split("-"))
        if hi - lo > best_sz:
            best_sz, best = hi - lo, lo
    return best


def _sig_regex(sig):
    """AOB string -> compiled regex. '??' matches any byte."""
    import re
    parts = []
    for tok in sig.split():
        parts.append(b"." if tok in ("??", "?") else re.escape(bytes([int(tok, 16)])))
    return re.compile(b"".join(parts), re.DOTALL)


def find_step_and_fetch(pid, base):
    """Locate the step and the ball loop that actually walks the rack.

    THE STEP IS FOUND BY SIGNATURE.  This used to scan a 0x600 window at a fixed
    offset for a fixed prologue and, when that missed, fall back to the offset
    anyway -- with no warning.  Build 4064 moved the step by +0xcac48 and
    changed its prologue (frame 0x30 -> 0x70, opening `stp d9,d8`), so the scan
    found nothing, the fallback returned a stale address that disassembles as a
    bare `ret`, the fetch came back None, and the failure surfaced as
    "capture: no physics thread (0 hits)" -- which reads as a dead physics
    thread rather than a wrong address.  A silent fallback to a stale constant
    is not a fallback; it is a wrong answer with no error path.

    So: resolve STEP_SIG over the whole text. It must match exactly once. If it
    does not, that is an error the caller must see, not something to paper over.

    Inside the step, the ball fetch is the indexed load that runs:

      ldr x26, [x8, x27, lsl #3]      <- the loop that runs
      ldr x28, [x8, x25, lsl #3]      <- a second load that is never reached

    The step's body is skipped entirely whenever the timestep has not advanced
    (`ldr d0,[x22,#8]; fcmp; b.le`), so on an idle table the fetch traps zero
    times and that is correct -- it needs a shot in flight, not a live thread.
    """
    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    rx = _sig_regex(STEP_SIG)

    # Scan the text in chunks so a 68 MB module does not have to be resident.
    step = None
    chunk = 1 << 20
    off = 0
    text_len = 0x4400000
    while off < text_len:
        blob = read_mem(pid, base + off, chunk)
        if not blob:
            break
        for m in rx.finditer(blob):
            if step is not None:
                raise RuntimeError(
                    f"step signature is ambiguous: matched at {step:#x} and "
                    f"{base + off + m.start():#x}. Refusing to guess which one "
                    f"is the physics step -- refine STEP_SIG.")
            step = base + off + m.start()
        off += len(blob)

    if step is None:
        raise RuntimeError(
            "step signature not found in the engine text. The build changed "
            "enough that STEP_SIG no longer matches. Do NOT fall back to a "
            "fixed offset: re-derive the step and regenerate the signature "
            "with hooker.sigmaker.SigMaker. (The previous silent fallback to "
            "STEP_OFF is what made this look like a dead physics thread.)")

    body = read_mem(pid, step, 0x1800)
    if body is None:
        raise RuntimeError(f"cannot read .text at {step:#x}")
    fetch = None
    for ins in md.disasm(body, step):
        if (ins.mnemonic == "ldr" and "x26" in ins.op_str.split(",")[0]
                and "x8" in ins.op_str and "x27" in ins.op_str
                and "lsl #3" in ins.op_str):
            fetch = ins.address
            break
    if fetch is None:
        raise RuntimeError(
            f"step found at {step:#x} but it contains no "
            f"'ldr x26,[x8,x27,lsl #3]' ball fetch. The step body changed; "
            f"re-derive the fetch offset rather than trusting FETCH_FROM_STEP.")
    return step, fetch


def physics_tid(pid):
    """Which thread runs the physics.

    Found by hit count rather than by name: two threads are called MCRenderer and
    only one of them ever reaches the step, and which one changes between
    launches. Anything scoring zero across several candidate addresses is not it.
    """
    cands = []
    for t in sh(f"ls /proc/{pid}/task").split():
        comm = sh(f"cat /proc/{pid}/task/{t}/comm")
        if comm in ("MCRenderer", "RenderThread", "GLThread"):
            cands.append(t)
    return cands


def renderer_tids(pid):
    """The MCRenderer tids, by NAME, in one root call.

    WHY THIS EXISTS, and it cost a game.  Scanning ALL of a process's threads with
    `tidscan` armed a hardware breakpoint on every one of them -- 322 of them --
    and the game froze and then died with `am_proc_died`, no tombstone.  The freeze
    is the point: arming a breakpoint on the UI thread's context stops it, and the
    game's main-thread watchdog kills the process after ~3.5 s.  That is the
    documented failure of freezing the main thread, reached by a different route.

    The physics runs on a thread named MCRenderer, and there are only two or three
    of those, so the scan is over those and nothing else.  Measured on the live
    game: 235 hits on one MCRenderer thread and 0 on the other, with the game still
    running afterwards.

    ONE root call, not one `cat` per thread: the per-thread version costs an adb
    round trip each, and there are 322 threads.
    """
    out = root(f"for t in /proc/{pid}/task/*; do "
               f"  if [ \"$(cat $t/comm 2>/dev/null)\" = MCRenderer ]; then "
               f"    basename $t; fi; done; echo DONE")
    return [t for t in out.split() if t.isdigit()]


_TID_CACHE = {}
_TID_CACHE_FILE = "/tmp/physics_tid_cache.json"
_ARRAY_CACHE_FILE = "/tmp/ball_array_cache.json"
_ENGINE_CACHE_FILE = "/tmp/engine_ptr_cache.json"


def cached_array(pid, step):
    """The ball-pointer array, if it was found for THIS pid and step already."""
    try:
        d = json.load(open(_ARRAY_CACHE_FILE))
    except (OSError, ValueError):
        return None
    v = d.get("%d:%x" % (pid, step))
    return int(v, 16) if v else None


def cache_array(pid, step, array):
    try:
        d = json.load(open(_ARRAY_CACHE_FILE))
    except (OSError, ValueError):
        d = {}
    d["%d:%x" % (pid, step)] = "%x" % array
    try:
        with open(_ARRAY_CACHE_FILE, "w") as f:
            json.dump(d, f)
    except OSError:
        pass


# step()'s x0 is the TABLE, and a table is per-RACK, not per-pid: a new game
# allocates a new Table and frees the old one.  Keying only on pid+step reused a
# 13-minute-old Table after the ball array had changed; step() dereferenced the
# freed object and MCRenderer died on tick 0 (SIGSEGV, fault addr 0x206).  The
# verified array is the table's identity, so the cache is keyed on it and ages out
# even if malloc hands the same array address to a later table.
ENGINE_CACHE_SECS = 300.0


def _engine_key(pid, step, array):
    return "%d:%x:%x" % (pid, step, array)


def cached_engine(pid, step, array, max_age=ENGINE_CACHE_SECS):
    """The Table for THIS verified array, if one was found recently enough.

    None when the array is unknown: without it there is no way to tell one
    table's Table from another's, and guessing is what crashed the game.
    """
    if array is None:
        return None
    try:
        d = json.load(open(_ENGINE_CACHE_FILE))
    except (OSError, ValueError):
        return None
    v = d.get(_engine_key(pid, step, array))
    if not isinstance(v, dict):
        return None
    if time.time() - v.get("ts", 0.0) > max_age:
        return None
    return int(v["engine"], 16) if v.get("engine") else None


def cache_engine(pid, step, eng, array):
    if array is None:
        return
    try:
        d = json.load(open(_ENGINE_CACHE_FILE))
    except (OSError, ValueError):
        d = {}
    d[_engine_key(pid, step, array)] = {"engine": "%x" % eng, "ts": time.time()}
    try:
        with open(_ENGINE_CACHE_FILE, "w") as f:
            json.dump(d, f)
    except OSError:
        pass


def _tid_from_disk(pid, step, cache_secs):
    """The cache has to live on DISK, not in this module.

    Each shot is three separate processes -- aim_predict, sample_traj and
    fire_real -- so a module-level dict is emptied before it is ever reused and
    the 8.5 s all-thread scan is paid three times per shot.  Keyed on the pid
    AND the step address, so a relaunch or a rebase cannot hit a stale entry.
    """
    if not cache_secs:
        return None
    try:
        d = json.load(open(_TID_CACHE_FILE))
    except (OSError, ValueError):
        return None
    v = d.get("%d:%x" % (pid, step))
    if not v:
        return None
    return int(v[0]), int(v[1]), float(v[2])


def _tid_to_disk(tid, hits, when, pid, step):
    try:
        d = json.load(open(_TID_CACHE_FILE))
    except (OSError, ValueError):
        d = {}
    d["%d:%x" % (pid, step)] = [tid, hits, when]
    try:
        with open(_TID_CACHE_FILE, "w") as f:
            json.dump(d, f)
    except OSError:
        pass


def pick_physics_tid(pid, base, step, cache_secs=600):
    """The thread that reaches the step entry, found by hit count.

    The answer is cached for this pid: the scan arms a breakpoint on every one of
    ~290 threads and takes 8.5 s, and it is asked the same question three times per
    shot (scan, clone ask, fire).  A thread does not change identity while the
    process lives, and the cache is keyed on the pid, so a relaunch re-scans.
    Set cache_secs=0 to force a fresh scan.

    Every thread in the process is armed at once and counted, rather than being narrowed
    by name and then probed one at a time. The name filter was never the answer -- two
    threads here are both called MCRenderer and only one ever reaches the physics, and
    which one changes between launches -- so it was paying a round trip per thread to
    narrow a list whose wrong members had to be discarded anyway.

    Measured on this game: ~290 threads, and the name-filtered version spent 42 s in
    per-thread `cat /proc/<tid>/comm` before probing its 3 survivors. Scanning all of them
    at once costs one round trip and is not limited by the six-comparator per-thread
    ceiling, because one breakpoint on each of 290 DIFFERENT threads is one comparator
    each -- that ceiling is per thread, not global.
    """
    # Imported here, not at module scope: hooker imports predict_shot, so a top-level
    # `from hooker import Device` would be circular.
    from hooker import Device
    # This module carries its own ADB_DEV/SUKEY, and a default-constructed Device would
    # re-derive them from the environment -- a second, possibly different, definition of
    # "the device". Pass them in explicitly so a scan can never land on the wrong serial.
    key = (pid, step)
    hit = _TID_CACHE.get(key) or _tid_from_disk(pid, step, cache_secs)
    if hit and cache_secs and time.time() - hit[2] < cache_secs:
        _TID_CACHE[key] = hit
        return hit[0], hit[1]
    dev = Device(serial=ADB_DEV, sukey=SUKEY)
    counts = dev.tid_scan(pid, step)
    live = [(t, c) for t, c in counts.items() if c > 0]
    if not live:
        return None, 0
    live.sort(key=lambda kv: -kv[1])
    _TID_CACHE[key] = (live[0][0], live[0][1], time.time())
    _tid_to_disk(*_TID_CACHE[key], pid=pid, step=step)
    return live[0][0], live[0][1]


def capture_array(pid, fetch_addr, secs, gesture):
    """Trap the live ball loop once and return the probe's sample lines.

    MEASURED register roles at the ball fetch (step+0x17c):
      x8   the ball-pointer array base -- what snapshot() walks for all 16 balls.
           Verified directly: reading 0x744b4ee008 yields live ball pointers.
      x22  the timestep struct; its accumulator at +8 is what the step's gate
           branches on, so x22 is also the reason the loop is skipped at rest.
      x26  the live per-ball struct pointer for this iteration.

    Exactly three slots, in bit order, because rdwatch captures one slot per set
    bit and only the first few are shown. Asking for more does not give more.

    The step early-outs unless the timestep advances, so the loop is only reachable
    while balls are moving -- hence the gesture, or a shot the user fires by hand.

    The trailing n_want is rdwatch's sample cap. The fetch runs ~700/s, so staying
    armed for the whole window would put thousands of traps on the render thread and
    kill the game in a vendor GL teardown race.
    """
    mask = (1 << R_X8) | (1 << R_X22) | (1 << R_X26)
    # The probe writes to a FILE: rdwatch's stdout is block-buffered when it is not
    # a tty, so `timeout` killing it discards the buffer and the caller reads an
    # EMPTY result -- indistinguishable from "the loop never ran".
    sh(f"timeout {secs + 10} /data/local/tmp/rdwatch {PHYS_TID} "
       f"{fetch_addr:x} {mask:#x} {secs} {N_SAMPLES} "
       f">/data/local/tmp/rdwatch_out.txt 2>&1", timeout=secs + 30)
    return sh("cat /data/local/tmp/rdwatch_out.txt", timeout=60)


def parse_probe(out):
    """Pull the ball-array base and timestep pointer out of the sample lines.

    Returns (array, dt, traps). `array` is x8, the ball-pointer array base.
    `traps` is rdwatch's summary count, which is the honest signal that the loop
    ran: a run with zero traps means the gesture never fired, and must not be
    mistaken for a bad address.
    """
    array = dt = None
    traps = 0
    for line in out.splitlines():
        if line.startswith("traps="):
            try:
                traps = int(line.split("traps=")[1].split()[0])
            except (IndexError, ValueError):
                pass
            continue
        if "x8=" not in line:
            continue
        d = {}
        for part in line.split():
            if "=" in part and part.startswith("x"):
                k, v = part.split("=", 1)
                try:
                    d[k] = int(v, 16)
                except ValueError:
                    pass
        if d.get(f"x{R_X8}") and array is None:
            array, dt = d[f"x{R_X8}"], d.get(f"x{R_X22}")
    return array, dt, traps


def wait_rest(pid, array, timeout=60.0):
    """Block until every ball is stationary.

    Used for both ends of the comparison. The array can only be captured while the
    table is moving -- the step's gate skips the loop at rest -- so the shot that
    opened the window is still in flight when the first snapshot would otherwise be
    taken, and a fixed --settle sleep leaves the last snapshot mid-flight too.
    Snapshotting either end mid-motion makes every reported delta a blend of that
    break and the injected impulse, and the cue appears to start 74 units from the
    rack for no reason. Poll instead.
    """
    deadline = time.time() + timeout
    settle_at = time.time() + 3.0        # a shot runs ~3 s; after that, back off
    balls = []
    while True:
        balls = snapshot(pid, array)
        if balls and all(abs(b["vx"]) < 1e-3 and abs(b["vy"]) < 1e-3
                         for _, _, b in balls):
            return balls
        if time.time() >= deadline:
            return balls
        # Poll flat out while the shot is likely still running: each snapshot is 16 adb
        # round-trips, so a fixed 1 s sleep between attempts can spend the whole window
        # waiting for a table that has already come to rest. The read latency is the
        # interval there. Once the window has passed, sleep long enough that the
        # backoff actually bites -- sleep(0.0) here just spins a million adb calls.
        time.sleep(0.0 if time.time() < settle_at else 1.0)


def snapshot(pid, array):
    """Read every ball out of the pointer array, validating each as a ball.

    The fetch is `ldr x26, [x8, x27, lsl #3]`, so the array is 8 bytes per slot --
    one pointer each -- and is NOT BALL_SIZE long. Reading BALL_SIZE bytes here read
    48 slots instead of the 16 balls, and the extras were only discarded because they
    failed the validator below. That made the ball count a side effect of the filter
    rather than something known, so the slot count is now bounded by the scan.

    The walk itself is Memory.read_pointer_array, which stops at the first slot that is
    not a plausible heap address. It used to be inlined here as `for slot in range(16)`
    with the same test written out, which meant the array-reading rule existed twice --
    and once is how it drifted into reading BALL_SIZE per slot in the first place.

    Validation is on values, not on count: tableHalfWidth reads 136.0 and the radius
    3.800 for a real ball, which nothing else in the heap does by accident. The walker
    decides how far to go; the validator decides which of those are balls. Keeping them
    separate is the point -- neither one tells you the ball count.
    """
    # Imported here, not at module scope: hooker imports predict_shot, so a top-level
    # import would be circular. Serial and key are passed explicitly -- this module has
    # its own, and letting Memory re-derive them from the environment would give the
    # process a second, possibly different, idea of which device it is on.
    from hooker import Memory
    from hooker.device import Device
    # bind(), not merely constructed. Memory's pointer range is otherwise the hardcoded
    # default, and this game's heap does not always sit inside it: on a launch whose heap
    # was at 0x6c.../0x6e... rather than 0x7..., read_pointer_array returned ZERO elements
    # from the sixteen-ball rack and raised nothing, because the first pointer read as a
    # null slot and the walk stopped there. bind() takes the range from /proc/<pid>/maps.
    mem = Memory(Device(serial=ADB_DEV, sukey=SUKEY)).bind(pid)
    balls = []
    for p in mem.read_pointer_array(array, limit=16, pid=pid):
        blob = read_mem(pid, p, BALL_SIZE)
        if blob is None:            # in range but unmapped -- not a ball
            continue
        b = parse_ball(blob)
        if is_ball(b):
            balls.append((p, blob, b))
    return balls


def wait_for_break(pid, fetch_addr, timeout=10.0):
    """Block until the physics thread has actually entered the gated ball loop.

    This replaces the fixed sleep that used to sit between the shot gesture and the
    impulse injection, and it is what makes the prediction reproducible.

    Measured: with no impulse at all, a fixed rack fired by the same gesture settles
    bit-for-bit identically run to run -- 16/16 balls, worst divergence 0.000000. The
    engine is deterministic. But injecting the impulse after a wall-clock sleep gives
    2/16 balls identical and the rest scattered up to 165 units apart, with several
    agreeing to 1e-5. That pattern is not chaos: it is a deterministic engine whose
    collision outcome is seeded by frame timing. The balls that agreed are the ones the
    cue never reached; everything downstream of the first collision split because the
    impulse landed a fraction of a tick earlier or later and the cue met a different
    ball. Chaos cannot produce exact agreement on some balls and 165-unit disagreement
    on others.

    So the impulse has to go in at a position the engine defines, not the clock. The
    physics thread entering this loop IS that position: it is the loop's own entry, it
    fires once per break, and it is what `capture_array` already arms. Probing it with
    rdwatch and injecting on its first sample puts the write at a repeatable point in
    the break.

    One sample is all this needs, so rdwatch is told `n_want=1` and disarms itself the
    moment the loop is reached. Leaving it armed was not free: the fetch runs ~700/s,
    so an armed-for-the-window probe put thousands of traps on MCRenderer, which is the
    game's render thread, and starving that thread is what killed the process on 19:36
    -- see docs/CALLING-GAME-PHYSICS.md "Trap #7".

    Returns True if the loop was entered, False on timeout (the gesture may have
    missed, in which case the caller must not inject).
    """
    if PHYS_TID is None:
        return False
    out = sh(f"timeout {int(timeout) + 5} /data/local/tmp/rdwatch {PHYS_TID} "
             f"{fetch_addr:x} {1 << R_X8:#x} {int(timeout)} 1 2>&1", timeout=timeout + 20)
    return "x8=" in out


def main():
    global PHYS_TID
    ap = argparse.ArgumentParser()
    ap.add_argument("--cue", type=int, default=0,
                    help="ball id to launch: 0 = white cue, 1..15 = object balls")
    ap.add_argument("--vx", type=float, default=0.0, help="cue velocity x")
    ap.add_argument("--vy", type=float, default=0.0, help="cue velocity y")
    ap.add_argument("--settle", type=float, default=4.0,
                    help="seconds to let the real physics run after the impulse")
    ap.add_argument("--no-gesture", action="store_true")
    ap.add_argument("--no-restore", action="store_true")
    args = ap.parse_args()

    # pidof prints nothing when the game is not running, so guard before indexing.
    pids = sh(f"pidof {PKG}").split()
    if not pids:
        print("game is not running")
        return 1
    pid = pids[0]

    base = engine_base(pid)
    step, fetch = find_step_and_fetch(pid, base)
    print(f"pid={pid} base={base:#x}\n  step={step:#x}  ball_fetch={fetch:#x}")

    PHYS_TID, hits = pick_physics_tid(pid, base, step)
    if PHYS_TID is None:
        print("no thread reaches the physics step")
        return 1
    print(f"  physics thread {PHYS_TID} ({hits} hits)")

    out = capture_array(pid, fetch, 30, not args.no_gesture)
    array, dt, traps = parse_probe(out)
    # Gate on the trap COUNT, not on whether an address came back. Those are
    # different failures and conflating them is what made every miss look like a
    # bad address: zero traps means the ball loop never ran (no shot), while a
    # nonzero count with no usable x8 means the loop ran and the register capture
    # needs looking at. Say which one it is.
    if not traps:
        print(f"no traps at the ball fetch in {30}s -- the physics loop never ran.\n"
              "The address is proven good (it traps on a moving table); the shot\n"
              "did not fire. Take the shot by hand and re-run with --no-gesture.")
        return 1
    if not array:
        print(f"{traps} traps but no usable x8 -- loop ran, register capture wrong\n"
              + out)
        return 1
    print(f"  traps={traps}  ball array={array:#x}  dt={dt and hex(dt)}")

    before = wait_rest(pid, array)
    print(f"\nBEFORE  {len(before)} balls (at rest)")
    for i, (p, blob, b) in enumerate(before):
        print(f"  id={b['id']:2d} {p:#018x} pos=({b['x']:9.3f},{b['y']:9.3f}) "
              f"vel=({b['vx']:7.3f},{b['vy']:7.3f}) state={b['state']}")

    # The cue is picked by ball id, not by "first resting ball": that heuristic was
    # picking an arbitrary object ball whenever the cue had been pocketed, and a
    # prediction aimed from the wrong ball is worse than no prediction.
    cue = None
    for i, (p, blob, b) in enumerate(before):
        if b["id"] == args.cue and b["state"] == STATE_ONTABLE:
            cue = i
            break
    if cue is None:
        ids = sorted(b["id"] for _, _, b in before if b["state"] == STATE_ONTABLE)
        print(f"\nno ball with id {args.cue} on the table; on-table ids: {ids}\n"
              "pass --cue <id>")
        return 1

    save = {p: blob for p, blob, _ in before}
    cue_addr = before[cue][0]
    print(f"\nimpulse: ball id {args.cue} at {cue_addr:#x} -> "
          f"v=({args.vx:.3f},{args.vy:.3f})")

    try:
        if not args.no_gesture:
            # Order matters and it is the opposite of the obvious one. The loop is
            # gated on the timestep accumulator (step+0x7c: ldr d0,[x22,#8] / fcmp /
            # b.le), so a ball only integrates while the table is moving -- but the
            # game also rewrites every ball's velocity as it consumes the shot. So:
            # the shot has to be underway before the impulse lands, or the write is
            # silently discarded and the run reports "0 balls moved" against a
            # perfectly healthy engine.
            #
            # There is no fire_shot.sh call here any more. That script needs the cue's
            # position and the aim direction, which live in the game's shot state and
            # change after every break -- the caller cannot know them, and passing
            # stale ones produces a rejected touch (a red circle, no shot). Ask for
            # the shot instead of synthesising one:
            #
            #   predict_shot.py --shot-by-hand
            #
            # and re-run with --no-gesture to skip this gate entirely, injecting into a
            # table already in motion.
            print("\nThe gated loop must be open before an impulse can integrate.")
            print("Fire the shot by hand, then re-run with --no-gesture -- the")
            print("impulse is injected into the moving table directly.")
            return 1

        write_mem(pid, cue_addr + BALL_VEL,
                  struct.pack("<dd", args.vx, args.vy))
        # Read it straight back. A write into a struct field the integrator does
        # not consume is silently discarded the next time the game touches the
        # ball, and the prediction then reports "0 balls moved" against a
        # perfectly healthy engine -- so the round trip is checked, not assumed.
        back = parse_ball(read_mem(pid, cue_addr, BALL_SIZE))
        print(f"  readback vel=({back['vx']:.3f},{back['vy']:.3f})")

        time.sleep(args.settle)
        after = wait_rest(pid, array)
        print(f"\nAFTER   {len(after)} balls (at rest)")
        for i, (p, blob, b) in enumerate(after):
            print(f"  id={b['id']:2d} {p:#018x} pos=({b['x']:9.3f},{b['y']:9.3f}) "
                  f"vel=({b['vx']:7.3f},{b['vy']:7.3f}) state={b['state']}")

        moved = [(b0["id"], b0, b1) for (_, _, b0), (_, _, b1) in zip(before, after)
                 if abs(b0["x"] - b1["x"]) > 1e-6 or abs(b0["y"] - b1["y"]) > 1e-6]
        print(f"\nPREDICTED MOVEMENT  ({len(moved)} balls)")
        for bid, b0, b1 in sorted(moved):
            print(f"  id={bid:2d} ({b0['x']:9.3f},{b0['y']:9.3f}) -> "
                  f"({b1['x']:9.3f},{b1['y']:9.3f})  "
                  f"d=({b1['x'] - b0['x']:8.3f},{b1['y'] - b0['y']:8.3f})")
    finally:
        if not args.no_restore:
            for p, blob, _ in before:
                write_mem(pid, p, blob)
            print(f"\nrestored {len(before)} balls byte for byte")
    return 0


class Gate:
    """Hold the gate byte for the duration of a block, and restore everything after.

    Every mutating test needs the same four things, and getting them wrong is expensive:
    the gate up before the array is captured (the array is only reachable while the body
    runs), the flag verified rather than assumed, the flag released even if the body
    raises, and the balls restored byte for byte.

    A plain try/finally in each script is exactly the shape that failed -- in whoowns.py
    the restore itself raised on a wrong type, so the cleanup never happened. Here the
    cleanup cannot depend on the caller passing the right thing, because it keeps its
    own bytes and never re-derives them.

    with Gate(pid, base, step):
        ...            # the gate is held for the whole block

    On exit: holdbyte is killed, the flag byte and dt are put back, and every ball is
    restored from the snapshot taken on entry.
    """

    def __init__(self, pid, secs=600, verbose=True, tid=None):
        self.pid, self.secs, self.verbose = pid, secs, verbose
        # An explicit tid skips pick_physics_tid, which probes ~280 threads one at a time
        # and costs about two minutes. That delay is long enough that a real shot lands
        # and finishes before the watcher is armed, which has happened twice and made it
        # look like the shot went unregistered.
        self._tid = tid
        self.x22 = None
        self._flag = None
        self._dt = None
        self._gold = {}

    def __enter__(self):
        # The game can exit under us -- it did, cleanly, at 01:31 with
        # "scheduleCrash for 'can't deliver broadcast' failed" -- and a stale pid then
        # reads as "step did not trap", which looks like a probe failure and is not.
        # Fail with the real reason instead.
        live = sh(f"pidof {PKG}").split()
        if not live or self.pid not in live:
            raise RuntimeError(
                f"the game is not running (pidof {PKG} -> {live or 'nothing'}). "
                f"Gate was asked for pid {self.pid}. Relaunch the app and retry -- every "
                "address in this project is per-process, so a restart invalidates them."
            )

        base = engine_base(self.pid)
        step, fetch = find_step_and_fetch(self.pid, base)
        self.step, self.fetch = step, fetch

        if self._tid is not None:
            if not sh(f"ls /proc/{self.pid}/task/{self._tid}").strip():
                raise RuntimeError(
                    f"tid {self._tid} is not in pid {self.pid} -- the game relaunched "
                    "and the tid is stale. Drop the tid argument to rediscover it.")
            self.PHYS_TID = self._tid
        else:
            self.PHYS_TID, _ = pick_physics_tid(self.pid, base, step)

        # x22 from step, which fires even at rest -- only the BODY is gated.
        out = sh(f"timeout 20 /data/local/tmp/rdwatch {self.PHYS_TID} {step:x} "
                 f"{(1 << 1):#x} 15 1 2>&1", timeout=40)
        for line in out.splitlines():
            if "x1=" in line:
                self.x22 = int(line.split("x1=")[1].split()[0], 16)
                break
        if self.x22 is None:
            if not sh(f"pidof {PKG}").split():
                raise RuntimeError(
                    "the game exited during Gate.__enter__ -- addresses are per-process "
                    "and a restart invalidates every one of them. Relaunch and retry.")
            raise RuntimeError(
                f"step did not trap on a live game (tid {self.PHYS_TID}, "
                f"{step:#x}). Either the physics thread changed -- there are two threads "
                "named MCRenderer and which one reaches step varies between launches, so "
                "it must be picked by hit count -- or the engine is idle this instant. "
                "Retry before concluding anything from a single miss.")

        self._flag = read_mem(self.pid, self.x22, 1)
        self._dt = read_mem(self.pid, self.x22 + 8, 8)

        # Hold FIRST: the array is only reachable while the body runs.
        sh(f"rm -f /data/local/tmp/gate.stop")
        root(f"nohup /data/local/tmp/holdbyte {self.pid} {self.x22:X} 01 {self.secs} "
             f">/dev/null 2>&1 &")
        time.sleep(1.2)
        if read_mem(self.pid, self.x22, 1)[0] != 1:
            raise RuntimeError(f"the gate byte at {self.x22:#x} did not stick -- "
                               "refusing to touch the table without a verified gate")

        self.arr = self.capture_array()
        self._gold = {p: blob for p, blob, _ in snapshot(self.pid, self.arr)}
        if self.verbose:
            print(f"gate open at {self.x22:#x}, array {self.arr:#x}, "
                  f"{len(self._gold)} balls snapshotted")
        return self

    def capture_array(self):
        out = sh(f"timeout 25 /data/local/tmp/rdwatch {self.PHYS_TID} {self.fetch:x} "
                 f"{(1 << 8):#x} 15 1 2>&1", timeout=45)
        arr, _, traps = parse_probe(out)
        if not traps or not arr:
            raise RuntimeError("fetch did not trap even with the gate held")
        return arr

    def cue(self):
        """The cue ball's address.

        Identified as the leftmost ball on the table, not by id: assuming slot order ==
        ball id was disproved when the captured array turned out to hold stale integers,
        and a selector built on it silently picked nothing.
        """
        cur = [e for e in snapshot(self.pid, self.arr)
               if e[2]["state"] == STATE_ONTABLE]
        if not cur:
            raise RuntimeError("no balls on the table")
        return min(cur, key=lambda e: e[2]["x"])[0]

    def verify_restored(self):
        """True only if every ball is bit-identical to the entry snapshot."""
        bad = [p for p, blob in self._gold.items()
               if read_mem(self.pid, p, BALL_SIZE) != blob]
        return not bad, bad

    def check_gate(self):
        """Is the gate still held?

        __enter__ checks once, on entry. That is not enough: holdbyte is SIGALRM-bounded
        and any interruption -- a killed process, a device-side stop -- drops the flag
        silently. Every result measured after that point is then a measurement of a
        closed gate, which is how "traps=0" read as physics for six sessions.

        Call this between phases. Cheap, and it is the difference between a real zero and
        a fabricated one.
        """
        if self.x22 is None:
            return False
        b = read_mem(self.pid, self.x22, 1)
        return b is not None and b[0] == 1

    def require_gate(self):
        """Raise unless the gate is still up. For use before a measurement."""
        if not self.check_gate():
            raise RuntimeError(
                f"the gate byte at {self.x22:#x} is no longer held -- results measured "
                "from here would be meaningless. Re-enter the with-block."
            )

    def __exit__(self, exc_type, exc, tb):
        # Nothing here may raise. A cleanup that can fail is a cleanup that will.
        try:
            sh("pkill -9 -f holdbyte")
            time.sleep(0.4)
        except Exception:
            pass
        for p, blob in self._gold.items():
            try:
                write_mem(self.pid, p, blob)
            except Exception:
                pass
        try:
            if self._flag is not None:
                write_mem(self.pid, self.x22, self._flag)
            if self._dt is not None:
                write_mem(self.pid, self.x22 + 8, self._dt)
        except Exception:
            pass
        ok, bad = (True, [])
        if self._gold:
            try:
                ok, bad = self.verify_restored()
            except Exception:
                ok, bad = False, []
        if self.verbose:
            if ok:
                print(f"restored {len(self._gold)} balls, the flag byte and the dt")
            else:
                print(f"WARNING: {len(bad)} balls NOT restored: "
                      + ", ".join(hex(p) for p in bad[:8]))
        return False        # never swallow the exception that caused this


if __name__ == "__main__":
    sys.exit(main())