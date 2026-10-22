#!/usr/bin/env python3
"""Is SPIN an input?  And is VELOCITY an input?  Measured, with a control.

    python3 spin_test.py [--spin 100] [--power 120]

THE OFFSETS ARE KNOWN NOW, from the engine's own accessors (probe_getters.py):

    velocity   +0x30, +0x38          (2 x f64)
    spin       +0x48, +0x50, +0x58   (3 x f64)     <- the vec3d, as archive/predict.py said
    mass       +0x60

So there is no scan to run.  The question is not WHERE spin is; it is whether the
engine READS what we write.  Two ways to ask:

  1. write a spin and see the trajectory change;
  2. watch the engine's own `spin` getter run.

THIS SCRIPT DOES (1), and it is built to survive the two failures that have already
produced wrong answers in this project:

  * THE GATE MUST STAY HELD FOR THE WHOLE RUN.  An earlier version released the
    gate before firing; the engine was stopped, every path was identical, and the
    separation between spin 0 and spin 100 came out 0.0000 -- which read as "spin
    is not an input".  The control agreed, so nothing looked wrong.  A stopped
    engine produces identical nothing.

  * THE CUE MUST NOT BE POTTED.  A potted ball has its state and velocity
    reasserted by the engine over every write, so a write to it measures the
    reassertion.  The cue is re-registered between cases (reregister.py's three
    fields), and its state is asserted == 1 before every case.

  * A CASE WHERE THE CUE DOES NOT MOVE IS A CONTROL FAILURE, not a result.  The
    script says so and stops.

THE MEASUREMENT IS THE PATH, not the resting point.  The resting point is a weak
signal: a ball decelerates to zero whatever the spin did, so two different spins can
end in the same place.

THE CUE IS FIRED AWAY FROM THE RACK (toward -x, into open space), and the shot is
mild enough that the cue hits no ball.  So the path is the cue's alone, and any
difference between two cases is the spin and nothing else.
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
F_SPIN = 0x48
F_STATE = 0xA4
F_INDEX = 0xA8

# The cue's own start, read from the table -- not assumed.
START = None
VEL = (-24.0, 0.0)
FLIGHT = 1.6
SAMPLE_DT = 0.08

# The spin is a 3-VECTOR.  Which component is which is not documented, so all three
# are written and the component that matters is whichever the engine reads.  The
# third is the Z-ish component; the integrator adds spin_x*K to the x velocity and
# spin_y*K to the y one, so the first two are the ones that can bend the path.
SPIN_VEC = (100.0, -100.0, 0.0)


def log(m):
    print(m, flush=True)


def read_ball(pid, addr):
    blob = P.read_mem(pid, addr, P.BALL_SIZE)
    return P.parse_ball(blob) if blob else None


def fresh_cue(pid, base):
    """The cue's address and blob, derived FRESH (a hardcoded one goes stale)."""
    step, fetch = P.find_step_and_fetch(pid, base)
    out = P.sh(f"timeout 20 /data/local/tmp/rdwatch {P.PHYS_TID} {step:x} "
               f"{(1 << 1):#x} 15 1 2>&1", timeout=40)
    x22 = None
    for line in out.splitlines():
        if "x1=" in line:
            x22 = int(line.split("x1=")[1].split()[0], 16)
            break
    if x22 is None:
        raise SystemExit("the step did not trap")
    return x22, step, fetch


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--spin", type=float, default=100.0)
    ap.add_argument("--power", type=float, default=24.0)
    ap.add_argument("--cycles", type=int, default=2)
    args = ap.parse_args()

    pid = int(P.sh(f"pidof {P.PKG}").split()[0])
    base = P.engine_base(pid)
    step, fetch = P.find_step_and_fetch(pid, base)
    P.PHYS_TID, hits = P.pick_physics_tid(pid, base, step)
    log(f"pid={pid}  tid={P.PHYS_TID}  base={base:#x}")

    out = P.sh(f"timeout 20 /data/local/tmp/rdwatch {P.PHYS_TID} {step:x} "
               f"{(1 << 1):#x} 15 1 2>&1", timeout=40)
    x22 = None
    for line in out.splitlines():
        if "x1=" in line:
            x22 = int(line.split("x1=")[1].split()[0], 16)
            break
    if x22 is None:
        raise SystemExit("the step did not trap -- cannot locate the gate byte")
    log(f"x22 = {x22:#x}")

    saved_flag = P.read_mem(pid, x22, 1)
    saved_dt = P.read_mem(pid, x22 + 8, 8)

    global START
    try:
        # THE GATE IS HELD FOR THE WHOLE RUN.
        P.root(f"nohup /data/local/tmp/holdbyte {pid} {x22:X} 01 120 "
               f">/data/local/tmp/hold.out 2>&1 &")
        time.sleep(1.4)
        if P.read_mem(pid, x22, 1)[0] != 1:
            raise SystemExit("the gate did not stick -- aborting")
        out2 = P.sh(f"timeout 25 /data/local/tmp/rdwatch {P.PHYS_TID} {fetch:x} "
                    f"{(1 << 8):#x} 15 1 2>&1", timeout=45)
        arr, _, traps = P.parse_probe(out2)
        if not arr:
            raise SystemExit(f"no array (traps={traps}) -- the body did not run")
        balls = P.snapshot(pid, arr)
        if not balls:
            raise SystemExit("no ball decoded")
        on = [(p, b) for p, _, b in balls if b["state"] == 1]
        if not on:
            raise SystemExit("no ball on the table")
        # THE CUE IS THE BALL AT THE BAULK SPOT, at (-63.5, 0).
        #
        # "Leftmost on the table" is WRONG and this script paid for it: it selected
        # a ball parked at (-113.246, 59.018) -- a POCKET position, which is a ball
        # the harness had re-registered in an earlier run.  A potted ball has state 4
        # and its state and velocity are reasserted by the engine over every write,
        # so every case read "state 4, velocity (0,-35)" and the run concluded
        # nothing.
        #
        # The cue is the one at the head spot.  Its position is a known constant
        # (baulk line is at -HL/2, and HL is 127), so the selection is by POSITION
        # and not by "smallest x".
        cue_addr, cue = min(on, key=lambda t: abs(t[1]["x"] + 63.5) + abs(t[1]["y"]))
        START = (cue["x"], cue["y"])
        log(f"the cue is at {cue_addr:#x}  ({START[0]:.3f},{START[1]:.3f})  "
            f"id={cue['id']}")
        log(f"  its spin at +0x48 is "
            f"{struct.unpack('<d', P.read_mem(pid, cue_addr + F_SPIN, 8))[0]}")
        if abs(START[0] + 63.5) > 1.0 or abs(START[1]) > 1.0:
            raise SystemExit(f"no ball is at the baulk spot (-63.5, 0) -- the closest "
                             f"is ({START[0]:.2f},{START[1]:.2f}). The table is not in "
                             "the state this test assumes.")
    finally:
        pass

    def reset():
        """Put the cue back at its start: position, velocity, state, spin.

        FOUR fields, and the engine INSTANCE at +0x18 is left alone -- a live
        instance stays live, which is what a clone gets wrong (CRASH-LOCATED.md).
        """
        P.write_mem(pid, cue_addr + F_POS, struct.pack("<dd", START[0], START[1]))
        P.write_mem(pid, cue_addr + F_VEL, struct.pack("<dd", 0.0, 0.0))
        P.write_mem(pid, cue_addr + F_STATE, struct.pack("<i", 1))
        for k in range(3):
            P.write_mem(pid, cue_addr + F_SPIN + 8 * k, struct.pack("<d", 0.0))

    def fire(spin_vec, label):
        """Fire the cue and sample its path.  Returns (samples, how far it went).

        THE GUARD.  The write is confirmed by READBACK, not by launching: a write
        that did not land must be a failure, not a measurement.  The velocity is
        read back through the engine's OWN field (+0x30) rather than by trusting
        the write, because a potted ball has the parked sentinel (0, -35) reasserted
        over it and that reads as "the write did not land" on a ball that was never
        potted.
        """
        reset()
        time.sleep(0.5)
        st = read_ball(pid, cue_addr)
        if st["state"] != 1:
            raise SystemExit(f"the cue is in state {st['state']}, not 1 -- it was "
                             "potted, and the engine reasserts that over every write. "
                             "Refusing to measure.")
        for k, v in enumerate(spin_vec):
            P.write_mem(pid, cue_addr + F_SPIN + 8 * k, struct.pack("<d", v))
        rb_spin = struct.unpack("<3d", P.read_mem(pid, cue_addr + F_SPIN, 24))
        P.write_mem(pid, cue_addr + F_VEL, struct.pack("<dd", *VEL))
        P.write_mem(pid, cue_addr + F_STATE, struct.pack("<i", 2))
        b = read_ball(pid, cue_addr)
        rb_vel = (b["vx"], b["vy"])
        log(f"  [{label}] spin {spin_vec} -> readback ({rb_spin[0]:.3f},"
            f"{rb_spin[1]:.3f},{rb_spin[2]:.3f})")
        log(f"            vel {VEL} -> readback ({rb_vel[0]:.3f},{rb_vel[1]:.3f})"
            f"  state={b['state']}")
        # THE GUARD, and it can fail.  The state must be 2 (moving) and the
        # velocity must have LANDED in the direction asked.  A write that lands
        # already-decayed is fine (drag); a write that did not land is not.
        if b["state"] != 2:
            log("  CONTROL FAILURE: the state is not 2 -- the ball is not integrating")
            return [], 0.0
        if math.hypot(b["vx"], b["vy"]) < 1.0:
            log("  CONTROL FAILURE: the velocity did not land")
            return [], 0.0
        if b["vx"] * VEL[0] <= 0:
            log("  CONTROL FAILURE: the ball went the wrong way")
            return [], 0.0

        samples = []
        t0 = time.time()
        while time.time() - t0 < FLIGHT:
            bb = read_ball(pid, cue_addr)
            if bb is None:
                break
            samples.append((bb["x"], bb["y"]))
            time.sleep(SAMPLE_DT)
        far = max((math.hypot(s[0] - START[0], s[1] - START[1])
                   for s in samples), default=0.0)
        log(f"            went {far:.3f} units")
        return samples, far

    def sep(a, b):
        """The largest separation between two paths, sample by sample."""
        n = min(len(a), len(b))
        if n == 0:
            return None
        return max(math.hypot(a[i][0] - b[i][0], a[i][1] - b[i][1])
                   for i in range(n))

    try:
        log("\n=== the control: the SAME shot twice, no spin ===")
        c1, m1 = fire((0.0, 0.0, 0.0), "control A")
        c2, m2 = fire((0.0, 0.0, 0.0), "control B")
        noise = sep(c1, c2)
        log(f"  control A went {m1:.3f}, control B went {m2:.3f}")
        if noise is None:
            raise SystemExit("the control produced no samples -- nothing was measured")
        log(f"  the noise floor is {noise:.4f}")
        if min(m1, m2) < 0.5:
            raise SystemExit("the cue did not fly in the control -- the whole run "
                             "would measure nothing")

        log("\n=== the same shot, with spin ===")
        vec = (args.spin, -args.spin, 0.0)
        s1, m3 = fire(vec, "spin")
        if m3 < 0.5:
            raise SystemExit("the cue did not fly in the spin case -- control failure")
        d = sep(c1, s1)
        log(f"  spin {vec} vs no spin: separation {d:.4f}")

        log("\n=== the answer ===")
        thr = max(3 * noise, 0.25)
        log(f"  the threshold is {thr:.4f} (3x the noise floor)")
        if d > thr:
            log(f"  SPIN IS AN INPUT: the path bent {d:.4f} units, far beyond the "
                f"control's own {noise:.4f}")
        else:
            log(f"  SPIN IS NOT AN INPUT at +0x48/+0x50/+0x58: the separation "
                f"({d:.4f}) is inside the control's noise ({noise:.4f})")
    finally:
        P.sh("pkill -9 -f holdbyte")
        time.sleep(0.5)
        P.write_mem(pid, x22, saved_flag)
        P.write_mem(pid, x22 + 8, saved_dt)
        log("\nreleased the gate and restored the flag and the dt")


if __name__ == "__main__":
    main()
