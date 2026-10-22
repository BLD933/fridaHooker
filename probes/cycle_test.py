#!/usr/bin/env python3
"""Does the oracle CYCLE?  Pot a ball, put it back, pot another, put it back.

    python3 cycle_test.py [--cycles 4]

THE CLAIM UNDER TEST.  POCKET-ORACLE.md records a re-register route -- "put a pocketed
ball back with FOUR fields and touch nothing else" -- validated over eight cycles
with shots in between, and concludes "the oracle cycles". But reregister.py did not
exist in any branch, so the claim had no code behind it. This is that code, and this
is the test.

THE CYCLE, END TO END:

  1. capture the rack
  2. fire the cue at a ball, hard enough to pocket something
  3. wait for rest
  4. read the rack: which balls are now in state 4 (potted)
  5. RE-REGISTER each potted ball: four fields, and the engine instance at +0x18
     is NOT touched
  6. read the rack back: is the table whole again?
  7. the game must still be alive

Step 6 is the one that matters.  Step 5 writing three fields is easy; what is being
tested is whether the ENGINE ACCEPTS them -- whether a potted ball comes back as a
live ball, with its instance still valid, and whether the next shot still works.

THE POCKETING IS NOT GUARANTEED, and the check says so rather than hiding it.  A
cycle that pots nothing still exercises the machinery (nothing to re-register), and
a cycle that pots a ball and gets it back is the one that proves the route.  Both
are counted, and the summary names which happened.

WHY THE WHOLE RACK IS NEVER RESTORED.  That is the crash: writing 0x180 bytes over
a ball the engine has released corrupts whatever now lives there, and the process
dies on the physics thread (WHY-RESTORE-CRASHES.md).  Only four fields are written
here, and the ball's engine instance is left alone.

READ-ONLY EXCEPT FOR THE CUE'S VELOCITY AND STATE, AND THE RE-REGISTERED BALLS'
FOUR FIELDS.  The gate byte is restored on the way out.
"""
import argparse
import math
import os
import struct
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)

import predict_shot as P            # noqa: E402

F_POS = 0x20
F_VEL = 0x30
F_STATE = 0xA4
F_INDEX = 0xA8

# The table is 254 x 127, and the corner pockets are at the corners.  The cue sits
# at (-63.5, 0) and the rack is at x=+63..90, so a shot to +x hits the rack.  The
# aim is at the head corner pockets, which is where the rack's near balls go.
POCKETS = {"TL": (-123.2, -59.7), "TR": (123.2, -59.7),
           "BL": (-123.2, 59.7), "BR": (123.2, 59.7)}


def log(m):
    print(m, flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cycles", type=int, default=4)
    ap.add_argument("--power", type=float, default=900.0)
    ap.add_argument("--pocket", default="TR", choices=sorted(POCKETS))
    args = ap.parse_args()

    pid = int(P.sh(f"pidof {P.PKG}").split()[0])
    base = P.engine_base(pid)
    step, fetch = P.find_step_and_fetch(pid, base)
    tid, hits = P.pick_physics_tid(pid, base, step)
    if not tid:
        raise SystemExit("no physics thread -- not at a table")
    log(f"pid={pid}  tid={tid}  base={base:#x}  step={step:#x}  fetch={fetch:#x}")

    out = P.sh(f"timeout 20 /data/local/tmp/rdwatch {tid} {step:x} {(1 << 1):#x} 15 1 2>&1",
               timeout=40)
    x22 = None
    for line in out.splitlines():
        if "x1=" in line:
            x22 = int(line.split("x1=")[1].split()[0], 16)
            break
    if not x22:
        raise SystemExit("the step did not trap -- cannot locate the gate byte")
    log(f"x22 = {x22:#x}")

    saved_flag = P.read_mem(pid, x22, 1)
    saved_dt = P.read_mem(pid, x22 + 8, 8)

    px, py = POCKETS[args.pocket]
    cycles = 0
    potted_total = 0
    reg_total = 0
    whole = 0
    try:
        for rnd in range(1, args.cycles + 1):
            # ---- capture ----
            P.root(f"nohup /data/local/tmp/holdbyte {pid} {x22:X} 01 120 "
                   f">/data/local/tmp/hold.out 2>&1 &")
            time.sleep(1.2)
            if P.read_mem(pid, x22, 1)[0] != 1:
                raise SystemExit("the gate did not stick -- aborting")
            out2 = P.sh(f"timeout 25 /data/local/tmp/rdwatch {tid} {fetch:x} {(1 << 8):#x} 15 1 2>&1",
                        timeout=45)
            arr, _, traps = P.parse_probe(out2)
            if not arr:
                raise SystemExit(f"no array (traps={traps}) -- the body did not run")
            before = P.snapshot(pid, arr)
            P.sh("pkill -9 -f holdbyte")
            time.sleep(0.4)

            on = [(p, b) for p, _, b in before if b["state"] == 1]
            if not on:
                raise SystemExit("no ball on the table")
            cue_addr, cue = min(on, key=lambda t: t[1]["x"])

            # ---- fire at the chosen pocket ----
            # The cue's centre must arrive at the ghost point: 2R from the object
            # ball, on the line from the object ball to the pocket.
            obj = next(((p, b) for p, b in on if b["id"] != cue["id"]),
                       None)
            if obj is None:
                raise SystemExit("no object ball")
            obj_addr, objb = obj
            R = 3.80048
            gx = objb["x"] - (px - objb["x"]) / math.hypot(px - objb["x"],
                                                          py - objb["y"]) * 2 * R
            gy = objb["y"] - (py - objb["y"]) / math.hypot(px - objb["x"],
                                                          py - objb["y"]) * 2 * R
            dx, dy = gx - cue["x"], gy - cue["y"]
            d = math.hypot(dx, dy)
            vx, vy = args.power * dx / d, args.power * dy / d
            log(f"\n=== cycle {rnd} ===  {len(on)} on the table")
            log(f"  cue   ({cue['x']:8.2f},{cue['y']:8.2f})")
            log(f"  target {objb['id']} ({objb['x']:8.2f},{objb['y']:8.2f})"
                f"  -> pocket {args.pocket} ({px:.1f},{py:.1f})")
            log(f"  firing v=({vx:.1f},{vy:.1f})")

            P.write_mem(pid, cue_addr + F_VEL, struct.pack("<dd", vx, vy))
            P.write_mem(pid, cue_addr + F_STATE, struct.pack("<i", 2))

            # ---- wait for rest, with the gate HELD so the engine keeps running ----
            P.root(f"nohup /data/local/tmp/holdbyte {pid} {x22:X} 01 120 "
                   f">/data/local/tmp/hold.out 2>&1 &")
            time.sleep(1.2)
            after = P.wait_rest(pid, arr, timeout=25.0)
            P.sh("pkill -9 -f holdbyte")
            time.sleep(0.4)

            potted = [(p, b) for p, _, b in after if b["state"] == 4]
            on_after = [b for _, _, b in after if b["state"] == 1]
            log(f"  potted: {[b['id'] for p, b in potted]}   on the table: {len(on_after)}")

            # ---- RE-REGISTER ----
            n = 0
            for addr, b in potted:
                spot_x = 110.0 + (b["id"] % 8) * 2.0
                spot_y = 55.0 - (b["id"] // 8) * 2.0
                P.write_mem(pid, addr + F_POS, struct.pack("<dd", spot_x, spot_y))
                P.write_mem(pid, addr + F_VEL, struct.pack("<dd", 0.0, 0.0))
                P.write_mem(pid, addr + F_STATE, struct.pack("<i", 1))
                P.write_mem(pid, addr + F_INDEX, struct.pack("<i", b["id"]))
                n += 1
            log(f"  re-registered {n} ball(s)")

            # ---- verify: the table must be whole again ----
            time.sleep(0.8)
            back = P.snapshot(pid, arr)
            on_back = [b for _, _, b in back if b["state"] == 1]
            still_potted = [b["id"] for _, _, b in back if b["state"] == 4]
            alive = bool(P.sh(f"pidof {P.PKG}").split())
            log(f"  after re-register: {len(on_back)} on the table, "
                f"still potted {still_potted}, game alive: {alive}")

            cycles += 1
            potted_total += len(potted)
            reg_total += n
            if len(on_back) == len(before):
                whole += 1
            if not alive:
                raise SystemExit("the game died -- the re-register route is not safe")
    finally:
        P.sh("pkill -9 -f holdbyte")
        time.sleep(0.5)
        P.write_mem(pid, x22, saved_flag)
        P.write_mem(pid, x22 + 8, saved_dt)
        log("\nrestored the gate byte and the dt")

    log("\n=== the answer ===")
    log(f"  cycles completed        {cycles}")
    log(f"  balls potted            {potted_total}")
    log(f"  balls re-registered     {reg_total}")
    log(f"  cycles that ended whole {whole}")
    if potted_total and whole == cycles:
        log("  THE ORACLE CYCLES: balls were potted, re-registered, and the table was "
            "whole again every time")
    elif not potted_total:
        log("  NO BALL WAS POTTED, so the re-register route was never exercised. "
            "The cycle machinery ran; the claim is still untested.")
    else:
        log(f"  {cycles - whole} cycle(s) did NOT end whole -- the re-register route "
            "is not reliable")


if __name__ == "__main__":
    main()
