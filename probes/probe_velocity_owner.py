"""Who owns the velocity the integrator reads: the BALL or the TABLE?

    python3 probe_velocity_owner.py

THE DISCREPANCY THIS SETTLES.

  The BALL's class (ball+0x00) has `velocity` at +0x30 and `spin` at +0x48,+0x50,
  +0x58.  But the LIVE call site says:

      0x77cb714f80  add  x2, sp, #0x68      <- the dt pointer
      0x77cb714f84  and  w3, w21, #1        <- the flags
      0x77cb714f88  mov  x0, x20            <- the out parameter
      0x77cb714f8c  mov  x1, x26            <- x26 = the BALL, just fetched
      0x77cb714f90  bl   IntegrateBall

  so x1 IS the ball, and `ldr q0,[x0,#0x30]` on it is +0x30 -- consistent.

  But the project ALSO has a documented measurement that contradicts the whole
  picture: writing v=(200,0) moved the cue to (-8.458,-48.785).  +x AND -y.  The
  written vector said nothing about -y, so SOMETHING ELSE supplied the direction.

  If the integrator read `velocity` from the ball, the write would have set it.
  It did not.  So either the integrator reads velocity from a DIFFERENT object
  (a table/shot object, whose own class is not the ball's), or something overwrites
  the ball's +0x30 before the integrator runs.

THIS SCRIPT ASKS WHICH, by chasing the objects the integrator is given.

  At the call site:  x0 = out,  x1 = ball,  x2 = dt ptr,  x3 = flags.
  So the only candidates are the ball and the OUT parameter.  The out parameter is
  written by the function (the integrator's first instruction stores to it), so it
  cannot be the velocity source.

  The chase reads, at the integrator's entry:
      x1  the ball     -> +0x30 velocity, +0x48 spin
      x0  the out      -> what the integrator will write back

  and prints both.  If the ball's +0x30 already holds the velocity the shot needs,
  then the ball owns it and the (200,0) result was a harness artifact.  If the
  ball's +0x30 is ZERO at the integrator while the cue still moves, the engine
  reads velocity from somewhere else -- and the out parameter or the table is the
  only remaining candidate.

READ-ONLY.  The gate is held only for the arming.
"""
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)

import predict_shot as P                       # noqa: E402
from hooker import Hook                        # noqa: E402
from hooker.watch import Chase, ChaseField     # noqa: E402

PKG = "com.miniclip.eightballpool"
MASK = ["x0", "x1", "x2", "x3", "x4", "x8", "x19", "x29", "x30", "sp"]

INTEGRATE_OFF = 0x3A941D0


def log(m):
    print(m, flush=True)


def main():
    pid = int(P.sh(f"pidof {PKG}").split()[0])
    base = P.engine_base(pid)
    step, fetch = P.find_step_and_fetch(pid, base)
    entry = base + INTEGRATE_OFF
    log(f"pid={pid}  base={base:#x}  step={step:#x}  IntegrateBall={entry:#x}")

    # Find the physics tid by scanning the STEP while the gate is held.
    out = P.sh(f"timeout 20 /data/local/tmp/rdwatch 0 {step:x} {(1 << 1):#x} 15 1 2>&1",
               timeout=40)
    log("step did not trap with a placeholder tid -- scanning for the real one")

    # ONLY the MCRenderer threads.  Scanning ALL of them arms a breakpoint on
    # the UI thread too, and that freezes the game until its watchdog kills it
    # (measured: am_proc_died, no tombstone -- 2026-10-21).
    tids = P.renderer_tids(pid)
    hit = P.sh(f"/data/local/tmp/tidscan {step:x} 4 {' '.join(tids)} 2>&1")
    rows = [(int(t), int(h)) for t, h in re.findall(r"^TID (\d+) HITS (\d+)$", hit, re.M)]
    fired = sorted((r for r in rows if r[1] > 0), key=lambda x: -x[1])
    if not fired:
        raise SystemExit("no thread reaches the step -- the app is not on a table, "
                         "or the physics is idle. A control failure.")
    tid = fired[0][0]
    log(f"physics tid = {tid} ({fired[0][1]} hits)")

    # x22 at the step entry.
    out = P.sh(f"timeout 20 /data/local/tmp/rdwatch {tid} {step:x} {(1 << 1):#x} 15 1 2>&1",
               timeout=40)
    x22 = None
    for line in out.splitlines():
        if "x1=" in line:
            x22 = int(line.split("x1=")[1].split()[0], 16)
            break
    if x22 is None:
        raise SystemExit("the step did not trap -- cannot locate the gate byte")
    log(f"x22 = {x22:#x}")

    # Hold the gate so the integrator runs.
    P.root(f"nohup /data/local/tmp/holdbyte {pid} {x22:X} 01 120 "
           f">/data/local/tmp/hold.out 2>&1 &")
    time.sleep(1.4)
    try:
        # THE CHASE.  At the integrator's entry, x1 is the ball (x26 at the call
        # site) and x0 is the out parameter.
        BALL = Chase("x1", [ChaseField(0x10, "f64"),   # halfwidth -- the validator
                            ChaseField(0x20, "f64"),   # pos_x
                            ChaseField(0x30, "f64"),   # vel_x
                            ChaseField(0x38, "f64"),   # vel_y
                            ChaseField(0x48, "f64"),   # spin x
                            ChaseField(0x50, "f64"),   # spin y
                            ChaseField(0xA4, "u32")])  # state
        OUT = Chase("x0", [ChaseField(0x00, "u64"),    # what the integrator stores
                            ChaseField(0x08, "u64"),
                            ChaseField(0x10, "u64"),
                            ChaseField(0x18, "u64")])

        hook = Hook(PKG, serial="R9YRB07CKZH")
        log("\n=== arming the integrator: what does the ball hold at that instant? ===\n")
        res = hook.watcher.bt_trap(tid, entry, regs=MASK, secs=15, n_want=1, depth=4,
                                   chase=[BALL, OUT], n_chase=1)
        log(f"traps={res.traps}")
        if res.traps == 0:
            raise SystemExit("no traps -- a control failure, not a chase failure")

        for reg, ptr, fields in res.chase:
            log(f"\n--- {reg} = {ptr:#x} ---")
            for off, typ, val, via in fields:
                log(f"    +{off:#06x} {typ:4s} {val}")

        log("\n=== the raw device output ===")
        for line in res.raw.splitlines():
            s = line.strip()
            if s.startswith("chase") or s.startswith("via ") or s.startswith("+"):
                log("  " + s)

        # The verdict: is the ball's velocity NON-ZERO at the integrator?  If it is
        # zero while the table is at rest, that is expected (nothing is moving).
        # If it is zero while a ball is mid-flight, the engine gets velocity
        # elsewhere.
        log("\n=== the verdict ===")
        for reg, ptr, fields in res.chase:
            if reg != "x1":
                continue
            by = {f[0]: f[2] for f in fields}
            vx, vy = by.get(0x30), by.get(0x38)
            sx, sy = by.get(0x48), by.get(0x50)
            st = by.get(0xA4)
            log(f"  ball state = {st}")
            log(f"  ball velocity = ({vx}, {vy})")
            log(f"  ball spin     = ({sx}, {sy})")
            if st == 1 and vx == 0 and vy == 0:
                log("  The table is at rest, so zero velocity is CORRECT here. This "
                    "run says nothing about a moving ball.")
            elif vx or vy:
                log("  The ball's +0x30 HOLDS the velocity -- the ball owns it, and "
                    "the (200,0) result was a harness artifact.")
            else:
                log("  The ball's +0x30 is zero while the ball is moving. The engine "
                    "reads velocity from somewhere ELSE -- the out parameter or the "
                    "table. That is the lead.")
    finally:
        P.sh("pkill -9 -f holdbyte")
        time.sleep(0.4)
        log("\nreleased the gate")


if __name__ == "__main__":
    main()
