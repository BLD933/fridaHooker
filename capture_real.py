#!/usr/bin/env python3
"""Capture a REAL shot: sample the 16 real ball structs at high rate while the
player fires a gesture-driven shot.

The clone route predicts what the engine will do.  This measures what it actually
does, on the same table, in the same frame, so the two can be compared ball by ball.

    python3 capture_real.py --out real.json [--secs 12] [--interval 1000]
                            [--before-shot] [--shot "tx ty"]

With --before-shot the script only samples (the shot is fired by something else, e.g.
a concurrently running gesture); with --shot it fires the gesture itself at
--shot-delay seconds in.
"""
import argparse
import json
import os
import re
import struct
import subprocess
import sys
import time

# The device serial is NOT hard-coded here.  It used to be "172.32.1.94:5555", a TCP address that went away in a reboot; the
# stale value then made every root() call return empty with "device not found" on
# stderr, which reads as a broken probe rather than a broken address.  predict_shot
# resolves the serial the same way hooker.Device does -- the configured one if it is
# attached, otherwise the one device that is -- so the environment is left alone
# and the default is the USB serial that is actually there.
sys.path.insert(0, "/home/bld/fridaHooker/.claude/worktrees/engine-hunt")

import predict_shot as P   # noqa: E402


N = 16
READSNAP16 = "/data/local/tmp/readsnap16"
RECSZ = 48 * N


def device_shoot(delay, script):
    """Fire the gesture in the background, on the device, after `delay` seconds."""
    P.root("( sleep %s ; %s ) >/dev/null 2>&1 &" % (delay, script), timeout=20)


def drag_script(fx, fy, tx, ty, steps=10):
    """The held drag the game needs: DOWN, MOVEs, a pause, UP.

    `input swipe` is a flick -- the game reads it as a direction change and never
    fires.  Power is the pull-back DISTANCE, so the MOVEs have to be a real drag.
    """
    cmds = ["input motionevent DOWN %d %d" % (fx, fy)]
    for i in range(1, steps + 1):
        cmds.append("input motionevent MOVE %d %d"
                    % (fx + (tx - fx) * i // steps, fy + (ty - fy) * i // steps))
    cmds.append("sleep 0.2")
    cmds.append("input motionevent UP %d %d" % (tx, ty))
    return " ; ".join(cmds)


def parse(path):
    """The readsnap16 file -> [(t_us, [16 ball dicts])]."""
    out = []
    try:
        data = open(path, "rb").read()
    except OSError:
        return out
    off = 0
    n = len(data)
    while off + 12 <= n:
        t_us, ln = struct.unpack_from("<QI", data, off)
        off += 12
        if ln != RECSZ or off + ln > n:
            break
        blob = data[off:off + ln]
        off += ln
        balls = []
        for i in range(N):
            p = i * 48
            x, y, vx, vy, spin = struct.unpack_from("<ddddd", blob, p)
            state, bid = struct.unpack_from("<ii", blob, p + 40)
            balls.append({"x": x, "y": y, "vx": vx, "vy": vy, "spin": spin,
                          "state": state, "id": bid})
        out.append((t_us, balls))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--secs", type=float, default=12.0)
    ap.add_argument("--interval", type=int, default=1000, help="microseconds")
    ap.add_argument("--shot", default=None, help="script to fire on the device")
    ap.add_argument("--shot-delay", type=float, default=1.0)
    ap.add_argument("--array", default=None, help="ball pointer array (hex)")
    args = ap.parse_args()

    pid = int(P.sh("pidof %s" % P.PKG).strip().split()[0])
    base = P.engine_base(pid)
    step, fetch = P.find_step_and_fetch(pid, base)
    tid, hits = P.pick_physics_tid(pid, base, step)
    print("pid=%d tid=%s hits=%d" % (pid, tid, hits), flush=True)
    if not tid:
        raise SystemExit("no physics thread -- is the game at a table?")

    array = int(args.array, 16) if args.array else None
    if array is None:
        o = P.sh("timeout 20 /data/local/tmp/rdwatch %d %x %x 8 1 2>&1"
                 % (tid, step + 0x40, 1 << 22))
        x22 = next((int(l.split("x22=")[1].split()[0], 16)
                    for l in o.splitlines() if "x22=" in l), None)
        P.root("nohup /data/local/tmp/holdbyte %s %X 01 900 >/dev/null 2>&1 &" % (pid, x22))
        time.sleep(1.2)
        for _ in range(12):
            out = P.sh("timeout 25 /data/local/tmp/rdwatch %d %x %x 12 1 2>&1"
                       % (tid, fetch, 1 << 8))
            a, _, _ = P.parse_probe(out)
            if a:
                array = a
                break
            time.sleep(0.8)
        P.sh("pkill -9 -f holdbyte")
    if not array:
        raise SystemExit("no ball array")
    print("array %#x" % array, flush=True)

    ptrs = []
    for i in range(N):
        ptrs.append(struct.unpack("<Q", P.read_mem(pid, array + i * 8, 8))[0])
    print("ball ptrs:", " ".join("%x" % p for p in ptrs), flush=True)

    remote = "/data/local/tmp/real_%d.bin" % pid
    remote_log = "/data/local/tmp/real_%d.log" % pid
    P.sh("rm -f %s %s" % (remote, remote_log))
    P.root("nohup %s %d %s %.3f %d %s >/dev/null 2>%s &"
           % (READSNAP16, pid, remote, args.secs, args.interval,
              " ".join("%x" % p for p in ptrs), remote_log), timeout=20)
    time.sleep(0.5)
    if not P.sh("pidof readsnap16").strip():
        raise SystemExit("readsnap16 did not start")
    print("readsnap16 running", flush=True)

    if args.shot:
        device_shoot(args.shot_delay, args.shot)
        print("shot fired at t+%.1fs" % args.shot_delay, flush=True)

    t0 = time.time()
    while time.time() - t0 < args.secs + 8:
        if not P.sh("pidof readsnap16").strip():
            break
        time.sleep(0.4)
    P.sh("pkill -f readsnap16")
    local = "/tmp/real_%d.bin" % pid
    subprocess.run(P._adb() + ["pull", remote, local],
                   capture_output=True)
    try:
        print(open(remote_log.replace(remote, remote_log)).read().strip())
    except OSError:
        pass
    P.sh("rm -f %s %s" % (remote, remote_log))

    recs = parse(local)
    print("records: %d" % len(recs))
    if not recs:
        raise SystemExit("no records")

    t_ref = recs[0][0]
    samples = [{"t": round((t - t_ref) / 1000.0, 3), "balls": b} for t, b in recs]
    json.dump({"pid": pid, "array": hex(array), "samples": samples},
              open(args.out, "w"))
    print("wrote %s" % args.out)

    # a quick summary
    first, last = samples[0]["balls"], samples[-1]["balls"]
    for i in range(N):
        d = ((last[i]["x"] - first[i]["x"]) ** 2 + (last[i]["y"] - first[i]["y"]) ** 2) ** 0.5
        print("  id %2d  moved %8.3f  state %d -> %d"
              % (first[i]["id"], d, first[i]["state"], last[i]["state"]))


if __name__ == "__main__":
    main()
