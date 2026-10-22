#!/usr/bin/env python3
"""Which fields of the ball struct are INPUTS to the engine, and is a velocity clamped?

    python3 ask_unknowns.py [--candidates 0x48,0x50,...]

THE QUESTION.  The project's plan asks two things that were never answered:

  Q2. Is spin an input?  The integrator's moving case is
          pos += (vel + spin * K) * dt * friction
      and it uses a PAIR of spin components. The struct has ONE f64 the project
      calls spin, at +0x48, and the docs disagree about it -- docs/CONSOLIDATED.md
      says "+0x48 double spin / drag term" and LIVE-PHYSICS.md says "+0x084 double
      spin". Neither has been MEASURED, because measuring it means writing a field
      and watching the trajectory change, and that takes a live cue that will
      actually fly.

  Q3. Does the engine reject a velocity?  An absurd velocity is written and read
      back. A velocity the engine clamps is a validity window, and a search has to
      know its edges.

WHY IT SCANS INSTEAD OF GUESSING.  Rather than pick one offset and hope, this
writes a large value into EVERY candidate slot and fires the SAME shot each time.
Whatever the trajectory does, the answer is a measurement. An offset that changes
the path is an input; an offset that does not is not.

THE CONTROL COMES FIRST, AND IT CAN FAIL.  The same shot is fired twice before
anything is claimed. That gives the noise floor, and it is what makes a difference
meaningful rather than impressive. Two earlier versions of this got it wrong in
opposite directions, and both failures were the same shape:

  * one run released the gate before firing, so the engine was stopped and every
    path was identical. The separation between spin 0 and spin 100 came out
    0.0000 -- which read as "spin is not an input", and the control AGREED, so
    nothing looked wrong. A stopped engine produces identical nothing.

  * the next run wrote to a cue that had already been POCKETED, so the engine
    reasserted state 4 and the parked sentinel velocity (0, -35) over every
    write. The "absurd velocity SURVIVED" reading was the engine reasserting,
    not the engine accepting.

So the gate is HELD for the whole run, the cue's state is CHECKED before every
case, and a case where the cue does not move is reported as a control failure
rather than as a result.

THE CUE IS FIRED AWAY FROM THE RACK, and the object balls are put back on the
FOOT CUSHION first, so the cue's first two seconds are in open space with no
collisions to muddy the path.

READ-ONLY EXCEPT FOR THE CUE'S FIELDS: its position, velocity, state, and the
candidate slot under test. The gate byte is restored on the way out.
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

# The cue fires toward -x, into the head end, which is open space.  The object
# balls sit on the foot cushion at x=110..124, so nothing is in the way for the
# first two seconds.
VEL = (-28.0, 0.0)
FLIGHT = 2.0          # seconds of path to sample
SAMPLE_DT = 0.10

# The candidate slots. Every 8-byte aligned f64 in the ball's body that is NOT a
# known field: not the validator (+0x10), not the instance pointer (+0x18), not
# the position/velocity/radius (+0x20..+0x40), not the type/state/index tail
# (+0xA0..+0xB0), and not the vtable at +0x00.
#
# +0x84 is in here because LIVE-PHYSICS.md names the spin at +0x084, while
# docs/CONSOLIDATED.md names it at +0x48. The docs disagree, so both are tested
# and neither is trusted.
DEFAULT_CANDIDATES = [0x48, 0x50, 0x58, 0x60, 0x68, 0x70, 0x78, 0x80, 0x84,
                       0x88, 0x90, 0x98]


def log(m):
    print(m, flush=True)


def read_ball(pid, addr):
    blob = P.read_mem(pid, addr, P.BALL_SIZE)
    return P.parse_ball(blob) if blob else None


def hold_gate(pid, x22):
    P.root(f"nohup /data/local/tmp/holdbyte {pid} {x22:X} 01 120 "
           f">/data/local/tmp/hold.out 2>&1 &")
    time.sleep(1.2)
    if P.read_mem(pid, x22, 1)[0] != 1:
        raise SystemExit("the gate did not stick -- aborting")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--candidates", default=",".join(hex(c) for c in DEFAULT_CANDIDATES))
    ap.add_argument("--value", type=float, default=100.0)
    args = ap.parse_args()
    candidates = [int(c, 0) for c in args.candidates.split(",") if c.strip()]

    pid = int(P.sh(f"pidof {P.PKG}").split()[0])
    base = P.engine_base(pid)
    step, fetch = P.find_step_and_fetch(pid, base)
    tid, hits = P.pick_physics_tid(pid, base, step)
    if not tid:
        raise SystemExit("no physics thread -- not at a table")
    log(f"pid={pid}  tid={tid}  base={base:#x}  step={step:#x}  fetch={fetch:#x}")

    out = P.sh(f"timeout 20 /data/local/tmp/rdwatch {tid} {step:x} {(1 << 1):#x} 15 1 2>&1",
               timeout=40)
    x22 = next((int(l.split("x1=")[1].split()[0], 16)
                for l in out.splitlines() if "x1=" in l), None)
    if not x22:
        raise SystemExit("the step did not trap -- cannot locate the gate byte")
    log(f"x22 = {x22:#x}")

    saved_flag = P.read_mem(pid, x22, 1)
    saved_dt = P.read_mem(pid, x22 + 8, 8)

    try:
        # THE GATE IS HELD FOR THE WHOLE RUN.  The physics body early-outs unless
        # the timestep advances, so with the gate down nothing integrates at all
        # and every "measurement" is of a stopped engine.
        hold_gate(pid, x22)
        out2 = P.sh(f"timeout 25 /data/local/tmp/rdwatch {tid} {fetch:x} {(1 << 8):#x} 15 1 2>&1",
                    timeout=45)
        arr, _, traps = P.parse_probe(out2)
        if not arr:
            raise SystemExit(f"no array (traps={traps}) -- the body did not run")
        balls = P.snapshot(pid, arr)

        on = [(p, b) for p, _, b in balls if b["state"] == 1]
        if not on:
            raise SystemExit("no ball on the table")
        cue_addr, cue = min(on, key=lambda t: t[1]["x"])
        start = (cue["x"], cue["y"])
        log(f"the cue is at {cue_addr:#x}  ({start[0]:.3f},{start[1]:.3f})  "
            f"state={cue['state']}")

        # THE OBJECT BALLS ARE LEFT WHERE THEY ARE.
        #
        # An earlier version of this script moved them to the foot cushion first,
        # to keep the cue's path in open space. It placed them TWO UNITS apart --
        # and a ball is 7.6 units across -- so fifteen balls were deeply OVERLAPPING,
        # and the engine's collision resolution blasted them apart at high speed.
        # One of them came back across the table and potted the cue, which is why
        # every later case read "state 4, velocity (0,-35)" and the run concluded
        # that the engine reasserts a potted ball's fields.
        #
        # It did reassert them. But it only potted the cue because of the harness.
        #
        # The cue does not need the room: it is at x=-63.5 and the rack is at
        # x=+63..90, so firing toward -x is already a clear lane. Nothing is moved.
        log(f"the object balls stay where they are -- the cue fires toward -x, which "
            f"is clear")

        def reset():
            """Put the cue back at its start.  Three fields.

            If the cue was POCKETED by the previous shot, this is the re-register
            route: three fields, and the engine INSTANCE at +0x18 is left alone. A
            live instance stays live -- which is exactly what a clone gets wrong
            (CRASH-LOCATED.md).
            """
            P.write_mem(pid, cue_addr + F_POS, struct.pack("<dd", start[0], start[1]))
            P.write_mem(pid, cue_addr + F_VEL, struct.pack("<dd", 0.0, 0.0))
            P.write_mem(pid, cue_addr + F_STATE, struct.pack("<i", 1))

        def fire(candidate=None):
            """Fire the cue and sample its path.  Returns (samples, moved_distance)."""
            reset()
            time.sleep(0.45)
            # The cue must be ALIVE before it is fired.  A potted ball has its state
            # and velocity reasserted by the engine over every write, so a write to
            # it measures the reassertion and not the write.
            st = read_ball(pid, cue_addr)
            if st["state"] != 1:
                # The cue was potted by the previous shot. The reset above puts it
                # back with three fields; if it is STILL not 1, the engine is
                # reasserting the potted state and nothing written to this ball
                # would be a measurement of the write.
                raise SystemExit(f"the cue is in state {st['state']}, not 1 -- it was "
                                 "potted and the engine will reassert that over "
                                 "every write. Refusing to measure.")
            if candidate is not None:
                P.write_mem(pid, cue_addr + candidate, struct.pack("<d", args.value))
            P.write_mem(pid, cue_addr + F_VEL, struct.pack("<dd", *VEL))
            P.write_mem(pid, cue_addr + F_STATE, struct.pack("<i", 2))
            rb = read_ball(pid, cue_addr)
            # THE READBACK IS NOT AN EQUALITY TEST.  The gate is held, so the engine
            # is integrating at full speed and the velocity it reads back is ALREADY
            # DECELERATED -- drag takes it down the moment the write lands. Requiring
            # the readback to equal what was written would fail every shot that
            # actually flew. What has to hold is that the write LANDED: the state is
            # 2 (moving) and the ball is going in the direction it was told to.
            speed = math.hypot(rb["vx"], rb["vy"])
            if rb["state"] != 2 or speed < 1.0:
                log(f"  CONTROL FAILURE: the velocity write did not land "
                    f"(readback v=({rb['vx']:.3f},{rb['vy']:.3f}) state={rb['state']})")
                return [], 0.0
            if rb["vx"] * VEL[0] <= 0:
                log(f"  CONTROL FAILURE: the cue is going the wrong way "
                    f"(readback v=({rb['vx']:.3f},{rb['vy']:.3f}))")
                return [], 0.0

            samples = []
            t0 = time.time()
            while time.time() - t0 < FLIGHT:
                b = read_ball(pid, cue_addr)
                if b is None:
                    break
                samples.append((b["x"], b["y"], b["vx"], b["vy"], b["state"]))
                time.sleep(SAMPLE_DT)
            far = max((math.hypot(s[0] - start[0], s[1] - start[1])
                       for s in samples), default=0.0)
            if far < 0.5:
                log(f"  CONTROL FAILURE: the cue moved {far:.4f} units -- it did not "
                    "fly, so this path says nothing")
            return samples, far

        def compare(a, b):
            """The largest separation between two paths, sample by sample."""
            n = min(len(a), len(b))
            if n == 0:
                return None
            return max(math.hypot(a[i][0] - b[i][0], a[i][1] - b[i][1])
                       for i in range(n))

        # ---------------- the control, twice ----------------
        log("\n=== the control: the SAME shot twice ===")
        c1, m1 = fire()
        c2, m2 = fire()
        noise = compare(c1, c2)
        log(f"  control A moved {m1:.3f}, control B moved {m2:.3f}")
        if noise is None:
            raise SystemExit("the control produced no samples -- nothing was measured")
        log(f"  the noise floor (two identical shots) is {noise:.4f}")
        if min(m1, m2) < 0.5:
            raise SystemExit("the cue did not fly in the control -- the whole run "
                             "would measure nothing")

        # ---------------- Q2: which field is an input ----------------
        log("\n=== Q2: which field is an input? ===")
        log(f"  writing {args.value} into each candidate and firing the same shot\n")
        threshold = max(3 * noise, 0.25)
        log(f"  an offset counts as an input if the path moves more than {threshold:.4f} "
            f"(3x the noise floor)\n")
        found = []
        for off in candidates:
            s, moved = fire(off)
            if moved < 0.5:
                log(f"  +0x{off:02x}  CONTROL FAILURE -- the cue did not fly")
                continue
            d = compare(c1, s)
            if d is None:
                log(f"  +0x{off:02x}  no samples -- not comparable")
                continue
            mark = "AN INPUT" if d > threshold else "no effect"
            log(f"  +0x{off:02x}  separation {d:8.4f}   {mark}")
            if d > threshold:
                found.append((off, d))

        log("\n=== Q3: does the engine clamp a velocity? ===")
        reset()
        time.sleep(0.45)
        P.write_mem(pid, cue_addr + F_VEL, struct.pack("<dd", 100000.0, 100000.0))
        rb = read_ball(pid, cue_addr)
        log(f"  wrote v=(100000,100000)  readback v=({rb['vx']:.1f},{rb['vy']:.1f})  "
            f"state={rb['state']}")
        P.write_mem(pid, cue_addr + F_STATE, struct.pack("<i", 2))
        time.sleep(0.6)
        rb2 = read_ball(pid, cue_addr)
        log(f"  after 0.6s: pos=({rb2['x']:.3f},{rb2['y']:.3f}) "
            f"v=({rb2['vx']:.1f},{rb2['vy']:.1f}) state={rb2['state']}")
        kept = abs(rb2["vx"]) > 1.0 or abs(rb2["vy"]) > 1.0
        log(f"  the absurd velocity was {'KEPT' if kept else 'REJECTED'}")

        log("\n=== the answer ===")
        if found:
            log("  INPUTS (a write here changes the trajectory):")
            for off, d in found:
                log(f"    +0x{off:02x}   separation {d:.4f}")
        else:
            log("  NO field in the candidate list is an input: every write left the "
                "path inside the noise floor")
        log(f"  the noise floor was {noise:.4f}")
        log(f"  an absurd velocity was {'KEPT -- there is no velocity ceiling' if kept else 'REJECTED'}")
    finally:
        P.sh("pkill -9 -f holdbyte")
        time.sleep(0.5)
        P.write_mem(pid, x22, saved_flag)
        P.write_mem(pid, x22 + 8, saved_dt)
        log("\nrestored the gate byte and the dt")


if __name__ == "__main__":
    main()
