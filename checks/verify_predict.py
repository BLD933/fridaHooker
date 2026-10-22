#!/usr/bin/env python3
"""Does the clone simulator reproduce a REAL shot?

The clone route predicts a shot on copies of the balls.  This puts the prediction and a
real shot side by side under identical conditions:

  1. freeze the engine, snapshot the 16 real ball structs (the pristine rack)
  2. REAL RUN   -- write velocity V into the real cue, release, sample the 16 real
                   structs at ~700 Hz with readsnap16
  3. CLONE RUN  -- malloc a fresh block, copy the SAVED PRISTINE blobs in (so the clone
                   starts from exactly the rack the real shot started from), write the
                   same velocity V, release, sample the contiguous block with readsnap
  4. compare, per ball, path against path

Both runs use the same engine, the same table and the same initial velocity.  If the
clone is faithful the two paths are the same curve; the residual is the number that says
whether a prediction can be trusted.

    python3 verify_predict.py --vx -150 --vy 0 [--out verify.json]
"""
import argparse
import atexit
import json
import math
import os
import struct
import shutil
import subprocess
import sys
import tempfile
import time

# The device serial is NOT hard-coded here.  It used to be "172.32.1.94:5555", a TCP address that went away in a reboot; the
# stale value then made every root() call return empty with "device not found" on
# stderr, which reads as a broken probe rather than a broken address.  predict_shot
# resolves the serial the same way hooker.Device does -- the configured one if it is
# attached, otherwise the one device that is -- so the environment is left alone
# and the default is the USB serial that is actually there.
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)

import hooker                        # noqa: E402
import predict_shot as P             # noqa: E402

import sample_traj as ST             # noqa: E402
from hooker import Call              # noqa: E402

N = 16
BALL = ST.BALL
BLOCK = ST.BLOCK

_scratch = tempfile.mkdtemp(prefix="verify_")
# sample_traj only creates its scratch dir inside its own main(); the import path
# leaves it None and every fresh_read then dies on os.path.join.
ST._scratch = _scratch


def log(msg):
    print(msg, flush=True)


def free(dev, pid, blk, copies, array, real_ptrs):
    """Put the real balls back and hand the memory to the game.  Safe to call twice."""
    if not real_ptrs:
        return
    for i, p in enumerate(real_ptrs):
        P.write_mem(pid, array + i * 8, struct.pack("<Q", p))
    log("  array restored to the real balls")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="/tmp/verify.json")
    ap.add_argument("--vx", type=float, default=-150.0)
    ap.add_argument("--vy", type=float, default=0.0)
    ap.add_argument("--timeout", type=float, default=20.0)
    ap.add_argument("--interval", type=int, default=1000)
    ap.add_argument("--no-real", action="store_true",
                    help="skip the real run (clone prediction only)")
    args = ap.parse_args()

    hook = hooker.Hook(P.PKG)
    dev = hook.device
    pid = int(hook.pid)
    # P.engine_base, not hook.base: the hooker's own picker uses a name filter that
    # this build's mappings do not satisfy, and it raises instead of falling back.
    base = P.engine_base(pid)
    log("pid=%d base=%#x" % (pid, base))

    step, fetch = P.find_step_and_fetch(pid, base)
    tid, hits = P.pick_physics_tid(pid, base, step)
    if not tid:
        raise SystemExit("no physics thread -- is the game at a table?")
    log("  physics tid %s (%d hits)  step %#x  fetch %#x" % (tid, hits, step, fetch))

    # the gate byte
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
        raise SystemExit("no gate byte")
    log("  gate byte %#x" % x22)

    def freeze():
        P.sh("pkill -9 -f holdbyte")
        time.sleep(0.35)
        try:
            P.write_mem(pid, x22, b"\x00")
        except Exception:
            pass
        time.sleep(0.3)

    def release():
        P.root("nohup /data/local/tmp/holdbyte %s %X 01 900 >/dev/null 2>&1 &" % (pid, x22))
        for _ in range(25):
            time.sleep(0.15)
            b, _ = ST.fresh_read(pid, dev, x22, 1)
            if b is None:
                return False
            if b[0] == 1:
                return True
        return False

    # ---- the array ----
    P.root("nohup /data/local/tmp/holdbyte %s %X 01 900 >/dev/null 2>&1 &" % (pid, x22))
    time.sleep(1.2)
    array = None
    for _ in range(12):
        o = P.sh("timeout 25 /data/local/tmp/rdwatch %d %x %x 12 1 2>&1"
                 % (tid, fetch, 1 << 8))
        a, _, _ = P.parse_probe(o)
        if a:
            array = a
            break
        time.sleep(0.8)
    freeze()
    if not array:
        raise SystemExit("no ball array")
    log("  ball array %#x" % array)

    # ---- the pristine rack ----
    real_ptrs = []
    for i in range(N):
        b, _ = ST.fresh_read(pid, dev, array + i * 8, 8)
        real_ptrs.append(struct.unpack("<Q", b)[0])
    pristine = []
    for p in real_ptrs:
        blob, _ = ST.fresh_read(pid, dev, p, BALL)
        if blob is None:
            raise SystemExit("cannot read a ball struct")
        pristine.append(blob)
    start = []
    for blob in pristine:
        b = ST.parse_ball(blob)
        start.append((b["x"], b["y"]))
    cue_i = next(i for i, blob in enumerate(pristine) if ST.parse_ball(blob)["id"] == 0)
    log("  %d balls read; cue slot %d at (%.3f, %.3f)"
        % (len(pristine), cue_i, start[cue_i][0], start[cue_i][1]))
    if any(ST.parse_ball(b)["state"] != 1 for b in pristine):
        raise SystemExit("the rack is not clean -- restart the game")

    atexit.register(lambda: free(dev, pid, 0, None, array, real_ptrs))

    # ================= REAL RUN =================
    real_samples = []
    if not args.no_real:
        log("\n=== REAL RUN: velocity (%.1f, %.1f) into the real cue" % (args.vx, args.vy))
        freeze()
        P.write_mem(pid, real_ptrs[cue_i] + P.BALL_VEL,
                    struct.pack("<dd", args.vx, args.vy))
        back = ST.parse_ball(P.read_mem(pid, real_ptrs[cue_i], BALL))
        log("  readback: vel (%.3f, %.3f)  state %d"
            % (back["vx"], back["vy"], back["state"]))

        remote = "/data/local/tmp/vreal_%d.bin" % pid
        remote_log = "/data/local/tmp/vreal_%d.log" % pid
        P.sh("rm -f %s %s" % (remote, remote_log))
        P.root("nohup /data/local/tmp/readsnap16 %d %s %.3f %d %s >/dev/null 2>%s &"
               % (pid, remote, args.timeout, args.interval,
                  " ".join("%x" % p for p in real_ptrs), remote_log), timeout=20)
        time.sleep(0.4)
        if not P.sh("pidof readsnap16").strip():
            raise SystemExit("readsnap16 did not start")
        if not release():
            raise SystemExit("release failed")
        log("  gate released")
        t0 = time.time()
        while time.time() - t0 < args.timeout + 6:
            if not P.sh("pidof readsnap16").strip():
                break
            time.sleep(0.3)
        P.sh("pkill -f readsnap16")
        local = os.path.join(_scratch, "real.bin")
        subprocess.run(P._adb() + ["pull", remote, local],
                       capture_output=True)
        loglocal = os.path.join(_scratch, "real.log")
        subprocess.run(P._adb() + ["pull", remote_log, loglocal],
                       capture_output=True)
        try:
            log("  device: " + open(loglocal).read().strip())
        except OSError:
            pass
        import capture_real
        real_samples = capture_real.parse(local)
        log("  real: %d samples" % len(real_samples))
        if not real_samples:
            raise SystemExit("no real samples")

    # ================= CLONE RUN =================
    log("\n=== CLONE RUN: the same rack, the same velocity, on copies")
    freeze()
    malloc_addr = ST.resolve_export(dev, pid, "libc.so", "malloc")
    if not malloc_addr:
        raise SystemExit("no malloc")
    with Call(dev, pid, tid) as c:
        c.gadget_in(region=(base, base + 0x42F2000))
        blk = c.call(malloc_addr, [BLOCK])
    if not blk:
        raise SystemExit("malloc failed")
    copies = [blk + i * BALL for i in range(N)]
    log("  clone block %#x" % blk)

    for i in range(N):
        blob = bytearray(pristine[i])
        b = ST.parse_ball(pristine[i])
        struct.pack_into("<dd", blob, P.BALL_POS, b["x"], b["y"])
        struct.pack_into("<dd", blob, P.BALL_VEL, 0.0, 0.0)
        struct.pack_into("<i", blob, P.BALL_STATE, 1)
        P.write_mem(pid, copies[i], bytes(blob))
    P.write_mem(pid, copies[cue_i] + P.BALL_VEL,
                struct.pack("<dd", args.vx, args.vy))
    cb = ST.parse_ball(P.read_mem(pid, copies[cue_i], BALL))
    log("  clone cue readback: vel (%.3f, %.3f)  state %d"
        % (cb["vx"], cb["vy"], cb["state"]))
    if abs(cb["vx"] - args.vx) > 1e-6 or abs(cb["vy"] - args.vy) > 1e-6:
        raise SystemExit("the clone velocity did not land -- refusing to fire")

    for i in range(N):
        P.write_mem(pid, array + i * 8, struct.pack("<Q", copies[i]))

    remote = "/data/local/tmp/vclone_%d.bin" % pid
    remote_log = "/data/local/tmp/vclone_%d.log" % pid
    P.sh("rm -f %s %s" % (remote, remote_log))
    ST.start_readsnap(pid, blk, args.timeout, args.interval, remote, remote_log)
    time.sleep(0.4)
    if not release():
        raise SystemExit("release failed")
    log("  gate released")
    t0 = time.time()
    while time.time() - t0 < args.timeout + 10:
        if not P.sh("pidof readsnap").strip():
            break
        time.sleep(0.3)
    ST.stop_readsnap()
    local = os.path.join(_scratch, "clone.bin")
    subprocess.run(P._adb() + ["pull", remote, local],
                   capture_output=True)
    P.sh("rm -f %s %s" % (remote, remote_log))
    clone_samples = ST.parse_readsnap(local, max_records=20000)
    log("  clone: %d samples" % len(clone_samples))

    # restore the real balls -- always
    freeze()
    for i, p in enumerate(real_ptrs):
        P.write_mem(pid, array + i * 8, struct.pack("<Q", p))
    log("  array restored to the real balls")
    if not release():
        log("  WARNING: the gate did not come back")

    if not clone_samples:
        raise SystemExit("no clone samples")

    # ================= COMPARE =================
    # The raw captures are kept and handed to compare_runs.py: the inline version
    # did a pure-Python nearest-point search over ~16k samples per ball and never
    # finished.  compare_runs.py uses a spatial hash and can be re-run on the
    # saved files without touching the device.
    saved = os.path.join(_scratch, "..",
                         "verify_data_%d" % pid)
    os.makedirs(saved, exist_ok=True)
    real_path = os.path.join(saved, "real.bin")
    clone_path = os.path.join(saved, "clone.bin")
    if not args.no_real:
        shutil.copy(os.path.join(_scratch, "real.bin"), real_path)
    shutil.copy(os.path.join(_scratch, "clone.bin"), clone_path)
    log("\n  captures kept in %s" % os.path.abspath(saved))

    metadata = {"pid": pid, "vx": args.vx, "vy": args.vy,
                "array": hex(array), "real": real_path if not args.no_real else None,
                "clone": clone_path}
    json.dump(metadata, open(args.out, "w"))
    log("  wrote %s" % args.out)

    if not args.no_real:
        cmp = os.path.join(SELF, "compare_runs.py")
        subprocess.run([sys.executable, cmp, real_path, clone_path,
                        "--out", args.out.replace(".json", ".cmp.json")])


if __name__ == "__main__":
    main()
