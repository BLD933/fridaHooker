#!/usr/bin/env python3
"""Fire ONE real break into the real rack, and restore nothing.

    python3 fire_real.py --vx 600 --vy 0

Every other script here restores the rack afterwards.  That is right for a clone
simulation and wrong for a break: the whole-rack restore is what killed the
process on a fired shot (see WHY-RESTORE-CRASHES.md), and it also puts the balls
back, which is the opposite of what a break is for.  Only the gate byte is
touched on the way out -- it is the one thing that must not be left high.

The rack is read back after the balls settle so the caller can aim at a table
that is actually open.
"""
import argparse
import os
import struct
import sys
import time

os.environ.setdefault("ADB_DEV", "172.32.1.94:5555")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import predict_shot as P            # noqa: E402
import sample_traj as ST            # noqa: E402
import tempfile                     # noqa: E402

ST._scratch = tempfile.mkdtemp(prefix="fire_")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--vx", type=float, default=600.0)
    ap.add_argument("--vy", type=float, default=0.0)
    ap.add_argument("--settle", type=float, default=14.0)
    args = ap.parse_args()

    pid = int(P.sh("pidof %s" % P.PKG).split()[0])
    dev = os.environ["ADB_DEV"]
    base = P.engine_base(pid)
    step, fetch = P.find_step_and_fetch(pid, base)
    tid, _ = P.pick_physics_tid(pid, base, step)
    if not tid:
        raise SystemExit("no physics thread -- not at a table")

    o = P.sh("timeout 20 /data/local/tmp/rdwatch %d %x %x 8 1 2>&1"
             % (tid, step + 0x40, 1 << 22))
    x22 = next((int(l.split("x22=")[1].split()[0], 16)
                for l in o.splitlines() if "x22=" in l), None)
    if not x22:
        raise SystemExit("no gate byte")

    def freeze():
        P.root("nohup /data/local/tmp/holdbyte %s %X 01 900 >/dev/null 2>&1 &"
               % (pid, x22))
        time.sleep(1.2)

    freeze()
    array = None
    for _ in range(12):
        o = P.sh("timeout 25 /data/local/tmp/rdwatch %d %x %x 12 1 2>&1"
                 % (tid, fetch, 1 << 8))
        a, _, _ = P.parse_probe(o)
        if a:
            array = a
            break
        time.sleep(0.8)
    if not array:
        raise SystemExit("no ball array")

    ptrs = []
    for i in range(16):
        ptrs.append(struct.unpack("<Q", P.read_mem(pid, array + i * 8, 8))[0])
    cue_addr = None
    for p in ptrs:
        b = ST.parse_ball(P.read_mem(pid, p, ST.BALL))
        if b["id"] == 0:
            cue_addr = p
            print("cue at (%.2f, %.2f) state %d" % (b["x"], b["y"], b["state"]))
    if cue_addr is None:
        raise SystemExit("no cue ball")

    P.write_mem(pid, cue_addr + P.BALL_VEL, struct.pack("<dd", args.vx, args.vy))
    back = ST.parse_ball(P.read_mem(pid, cue_addr, ST.BALL))
    print("wrote velocity; readback (%.2f, %.2f) state %d"
          % (back["vx"], back["vy"], back["state"]))

    P.sh("pkill -9 -f holdbyte")
    print("released")
    time.sleep(args.settle)

    print("\nafter the break:")
    for p in ptrs:
        b = ST.parse_ball(P.read_mem(pid, p, ST.BALL))
        print("  ball %2d  (%7.2f,%7.2f)  state %d" % (b["id"], b["x"], b["y"], b["state"]))
    P.sh("pkill -9 -f holdbyte")


if __name__ == "__main__":
    main()
