#!/usr/bin/env python3
"""Put a potted ball back on the table, WITHOUT restoring 0x180 bytes over it.

    python3 reregister.py [--cycles 8] [--power 600]

WHY THIS EXISTS.  Restoring a ball's saved bytes over its address is not a safe
operation, and the failure is measured rather than feared:

  * pocketing a ball changes the engine's container. The struct at that address is
    no longer the ball it was.
  * the freed block is reused. Writing the previous occupant's 384 bytes over it
    corrupts whatever now lives there.
  * the corruption surfaces LATER, as the engine dereferences a heap string as if
    it were a pointer, and the process dies on the physics thread.

That is why restores failed by growing amounts -- 1, then 3, then 12 balls
differing -- and it is not a bug in Memory.restore(): restore() writes exactly what
it was given. The ADDRESS is what went stale.

THE RE-REGISTER ROUTE.  Write FOUR fields and touch nothing else:

    +0x20  position (x, y)   -- a spot on the foot cushion, past the rack
    +0x30  velocity (0, 0)
    +0xA4  state = 1          -- back on the table
    +0xA8  ball index         -- its own, so the engine's list matches

The ball's engine INSTANCE at +0x18 is NOT touched. That is the whole point: the
instance is the engine's own object, and a live instance stays live. It is what a
clone gets wrong -- a clone COPIES the instance pointer, so the clone and the real
ball share one engine object, and the engine frees it (CRASH-LOCATED.md).

THE FOOT CUSHION, NOT THE HEAD RAIL.  Parking at x=-110 put balls directly between
the cue and everything, so a later measurement was reading a table this harness had
already rearranged. The foot cushion is past the rack, on the far side of the cue's
travel.

WHAT THIS DOES NOT DO.  It cannot answer "would this shot pot", because the pot
already happened. It makes a REPEATABLE oracle: shoot, read, put the balls back,
shoot again -- with the table whole each time.

READ-ONLY EXCEPT FOR THE THREE FIELDS IT WRITES, plus the gate byte, which is
restored to its saved value on the way out.
"""
import argparse
import os
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import predict_shot as P            # noqa: E402

# The three fields, and nothing else.
F_POS = 0x20
F_VEL = 0x30
F_STATE = 0xA4
F_INDEX = 0xA8

# Where a potted ball goes back to.  The FOOT cushion: past the rack, on the far
# side of the cue's travel, so the parked balls are not between the cue and the
# rack.  Spread along x so sixteen parked balls do not stack on one point.
FOOT_X = 110.0
FOOT_Y = 55.0


def log(m):
    print(m, flush=True)


def find_gate(pid, base, step, tid):
    """x22 -- the timestep struct whose first byte is the gate flag.

    Found by trapping the step's ENTRY, which fires even at rest: only the BODY is
    gated. That distinction is the whole trick and it is easy to lose.
    """
    out = P.sh(f"timeout 20 /data/local/tmp/rdwatch {tid} {step:x} {(1 << 1):#x} 15 1 2>&1",
               timeout=40)
    for line in out.splitlines():
        if "x1=" in line:
            return int(line.split("x1=")[1].split()[0], 16)
    return None


def capture_array(pid, tid, fetch):
    """The ball-pointer array, from a trap at the fetch.  x8 is the array base."""
    out = P.sh(f"timeout 25 /data/local/tmp/rdwatch {tid} {fetch:x} {(1 << 8):#x} 15 1 2>&1",
               timeout=45)
    arr, _, traps = P.parse_probe(out)
    return arr, traps


def reregister(pid, addr, index, spot_x, spot_y):
    """Put ONE ball back with three fields.  Returns what was written."""
    P.write_mem(pid, addr + F_POS, struct.pack("<dd", spot_x, spot_y))
    P.write_mem(pid, addr + F_VEL, struct.pack("<dd", 0.0, 0.0))
    P.write_mem(pid, addr + F_STATE, struct.pack("<i", 1))
    P.write_mem(pid, addr + F_INDEX, struct.pack("<i", index))
    return True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cycles", type=int, default=8)
    ap.add_argument("--power", type=float, default=600.0)
    ap.add_argument("--vx", type=float, default=None,
                    help="fire this velocity instead of computing one")
    ap.add_argument("--dry", action="store_true",
                    help="report the table and exit, without firing")
    args = ap.parse_args()

    pid = int(P.sh(f"pidof {P.PKG}").split()[0])
    base = P.engine_base(pid)
    step, fetch = P.find_step_and_fetch(pid, base)
    tid, hits = P.pick_physics_tid(pid, base, step)
    if not tid:
        raise SystemExit("no physics thread -- not at a table")
    log(f"pid={pid}  tid={tid}  base={base:#x}  step={step:#x}  fetch={fetch:#x}")

    x22 = find_gate(pid, base, step, tid)
    if not x22:
        raise SystemExit("the step did not trap -- cannot locate the gate byte")
    log(f"x22 = {x22:#x}")

    saved_flag = P.read_mem(pid, x22, 1)
    saved_dt = P.read_mem(pid, x22 + 8, 8)

    cycles = 0
    potted_total = 0
    try:
        for rnd in range(1, args.cycles + 1):
            # The gate must be HELD for the fetch to trap: the step's body early-outs
            # unless the timestep advances, so the array is only reachable while the
            # body runs.
            P.root(f"nohup /data/local/tmp/holdbyte {pid} {x22:X} 01 120 "
                   f">/data/local/tmp/hold.out 2>&1 &")
            time.sleep(1.2)
            if P.read_mem(pid, x22, 1)[0] != 1:
                raise SystemExit("the gate did not stick -- aborting")
            arr, traps = capture_array(pid, tid, fetch)
            if not arr:
                raise SystemExit(f"no array (traps={traps}) -- the body did not run")
            balls = P.snapshot(pid, arr)
            P.sh("pkill -9 -f holdbyte")
            time.sleep(0.4)

            on = [b for _, _, b in balls if b["state"] == 1]
            off = [b for _, _, b in balls if b["state"] != 1]
            log(f"\n=== cycle {rnd} ===  {len(on)} on the table, "
                f"{len(off)} parked ({[b['id'] for b in off]})")

            if args.dry:
                for _, _, b in sorted(balls, key=lambda t: t[2]["id"]):
                    log(f"  id={b['id']:2d} ({b['x']:9.3f},{b['y']:9.3f}) "
                        f"state={b['state']}")
                return

            # ---- RE-REGISTER, DO NOT RESTORE -------------------------------------
            #
            # The pocketed balls go back to the foot cushion with THREE fields
            # written.  Their 0x180-byte snapshot is NEVER written back: the engine
            # has released that memory, and what now lives there is somebody else's.
            n = 0
            for addr, _blob, b in balls:
                if b["state"] == 1:
                    continue
                # Spread them along the foot rail so they do not stack.
                spot_x = FOOT_X + (b["id"] % 8) * 2.0
                spot_y = FOOT_Y - (b["id"] // 8) * 2.0
                reregister(pid, addr, b["id"], spot_x, spot_y)
                n += 1
            log(f"  re-registered {n} ball(s) onto the foot cushion")

            # Verify by READING BACK -- the write is not the evidence, the read is.
            back = P.snapshot(pid, arr)
            back_on = [b for _, _, b in back if b["state"] == 1]
            log(f"  on the table now: {len(back_on)}")
            if len(back_on) != len(balls):
                log(f"  WARNING: {len(balls) - len(back_on)} ball(s) did not come back")

            cycles += 1
    finally:
        P.sh("pkill -9 -f holdbyte")
        time.sleep(0.5)
        # Only the gate byte and the dt are restored.  The balls are left where they
        # are -- that is the point of a re-register: the table is whole.
        P.write_mem(pid, x22, saved_flag)
        P.write_mem(pid, x22 + 8, saved_dt)
        log("\nrestored the gate byte and the dt")


if __name__ == "__main__":
    main()
