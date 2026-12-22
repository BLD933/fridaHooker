#!/usr/bin/env python3
"""Keep /data/local/tmp/hud.array current, using a hardware breakpoint.

The array is the one the engine dereferences: x8 at physics_step+0x17C.  rdwatch
programs the arm64 debug registers, the kernel copies the register into a ring
buffer, and no byte of the engine module changes -- so unlike an inline branch
there is nothing for the app's integrity check to find.

The payload polls the file once a second and adopts the address only after
read_balls finds 16 live ball pointers, so a stale line costs a second, not a
wrong snapshot.

    python3 game/hud_array.py            # loop until Ctrl-C
    python3 game/hud_array.py --once     # one capture

Run it while a match is up.  The engine's gate skips the ball loop on an idle
table, so the fetch only traps while a shot is moving: take one and this prints
the address it wrote.
"""
import argparse
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import predict_shot as P  # noqa: E402
from hooker import Device  # noqa: E402

PKG = "com.miniclip.eightballpool"
ARRAY_FILE = "/data/local/tmp/hud.array"


def write_addr(dev, addr):
    # root writes it; 0644 so the app can read it by name (/data/local/tmp is
    # 0771, traversable but not listable for the app's uid).
    dev.sh("su -c 'echo %x > %s; chmod 644 %s'" % (addr, ARRAY_FILE, ARRAY_FILE))


def resolve(dev, pid):
    base = P.engine_base(pid)
    step, fetch = P.find_step_and_fetch(pid, base)
    tid, hits = P.pick_physics_tid(pid, base, step)
    return base, step, fetch, tid, hits


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--serial")
    ap.add_argument("--transport", choices=("adb", "socket", "auto"), default="adb")
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--wait", type=int, default=8,
                    help="seconds each capture waits for a shot")
    args = ap.parse_args()

    dev = Device(serial=args.serial, transport_mode=args.transport)
    pid = int(dev.pid_of(PKG))
    base, step, fetch, tid, hits = resolve(dev, pid)
    if tid is None:
        print("no physics thread (%d hits at step entry)" % hits)
        return 1
    P.PHYS_TID = tid
    print("pid=%d base=%#x step=%#x fetch=%#x tid=%d"
          % (pid, base, step, fetch, tid))

    last = 0
    while True:
        out = P.capture_array(pid, fetch, args.wait, False)
        arr, _dt, traps = P.parse_probe(out)
        if arr and arr != last:
            write_addr(dev, arr)
            print("array=%#x written to %s (traps=%d)" % (arr, ARRAY_FILE, traps))
            last = arr
        elif not traps:
            print("no trap in %ds -- the table is at rest; take a shot" % args.wait)
        if args.once:
            return 0 if arr else 3
        # A relaunch moves every address; trapping the old ones would report
        # "no traps" forever, which looks like an idle table.
        # pidof lists every process of the package (the game spawns helpers),
        # in no fixed order -- compare membership, not the first entry, or the
        # loop quits with "the game restarted" while it is still running.
        try:
            pids = {int(x) for x in dev.pid_of(PKG).split()}
            if pid not in pids:
                print("the game restarted; re-run this script")
                return 1
        except Exception:                      # noqa: BLE001
            print("the game is gone")
            return 1
        time.sleep(0.5)


if __name__ == "__main__":
    sys.exit(main())
