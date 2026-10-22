"""Is x19 at the velocity dispatch the same ball as x20?

    python3 probe_x19.py

THE QUESTION.  The live integrator dispatches the `velocity` getter on x19, but the
ball it was given is x20 (the fetch: `ldr x26, [x8, x27, lsl #3]`).  Two things
could be true and they mean opposite things:

  * x19 == x20   -- the engine reads the ball's OWN +0x30, and a write there is the
                   input.  The project's original guess was right.
  * x19 != x20   -- the integrator reads velocity from a DIFFERENT object (one
                   fetched from the TABLE by objectAtIndex:), and the ball's +0x30
                   is a copy or a cache.  A write to the ball would then never
                   reach the integrator, which is exactly what was measured.

The static disassembly says x19 comes from `objectAtIndex:` on the table (x21), so
x19 != x20 is likely -- but "likely" is not a measurement, and this project has
been wrong that way repeatedly.

THE METHOD.  Arm at the `blr x9` that dispatches the velocity getter, and chase
BOTH x19 and x20 in the same trap window.  The halfwidth validator decides whether
a pointer is a ball at all: 136.0 means it is.

READ-ONLY.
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
INTEGRATE_OFF = 0x3A941D0
# the `blr x9` that dispatches the velocity getter, relative to the integrator
VEL_DISPATCH_OFF = 0x2BC

F = [ChaseField(0x10, "f64"),    # halfwidth -- the validator
     ChaseField(0x20, "f64"),    # pos_x
     ChaseField(0x28, "f64"),    # pos_y
     ChaseField(0x30, "f64"),    # vel_x
     ChaseField(0x38, "f64"),    # vel_y
     ChaseField(0x48, "f64"),    # spin x
     ChaseField(0x50, "f64"),    # spin y
     ChaseField(0xA4, "u32")]    # state


def log(m):
    print(m, flush=True)


def main():
    pid = int(P.sh(f"pidof {PKG}").split()[0])
    base = P.engine_base(pid)
    step, fetch = P.find_step_and_fetch(pid, base)
    log(f"pid={pid}  base={base:#x}  step={step:#x}")

    # ONLY the MCRenderer threads.  Scanning ALL of them arms a breakpoint on
    # the UI thread too, and that freezes the game until its watchdog kills it
    # (measured: am_proc_died, no tombstone -- 2026-10-21).
    tids = P.renderer_tids(pid)
    hit = P.sh(f"/data/local/tmp/tidscan {step:x} 4 {' '.join(tids)} 2>&1")
    rows = [(int(t), int(h)) for t, h in re.findall(r"^TID (\d+) HITS (\d+)$", hit, re.M)]
    fired = sorted((r for r in rows if r[1] > 0), key=lambda x: -x[1])
    if not fired:
        raise SystemExit("no thread reaches the step -- not on a table")
    tid = fired[0][0]
    log(f"physics tid = {tid}")

    out = P.sh(f"timeout 20 /data/local/tmp/rdwatch {tid} {step:x} {(1 << 1):#x} 15 1 2>&1",
               timeout=40)
    x22 = None
    for line in out.splitlines():
        if "x1=" in line:
            x22 = int(line.split("x1=")[1].split()[0], 16)
            break
    if x22 is None:
        raise SystemExit("the step did not trap -- cannot locate the gate byte")
    saved_flag = P.read_mem(pid, x22, 1)
    saved_dt = P.read_mem(pid, x22 + 8, 8)

    hook = Hook(PKG, serial="R9YRB07CKZH")
    try:
        P.root(f"nohup /data/local/tmp/holdbyte {pid} {x22:X} 01 120 "
               f">/data/local/tmp/hold.out 2>&1 &")
        time.sleep(1.4)
        disp = base + INTEGRATE_OFF + VEL_DISPATCH_OFF
        log(f"arming the velocity dispatch at {disp:#x}")
        res = hook.watcher.bt_trap(
            tid, disp, regs=["x19", "x20", "x21", "x23", "x0", "x1", "sp"],
            secs=12, n_want=1, depth=4,
            chase=[Chase("x19", F), Chase("x20", F)], n_chase=1)
        log(f"traps={res.traps}")
        if res.traps == 0:
            raise SystemExit("no traps -- a control failure")

        seen = {}
        for reg, ptr, fields in res.chase:
            by = {f[0]: f[2] for f in fields}
            seen[reg] = (ptr, by)
            log(f"\n--- {reg} = {ptr:#x} ---")
            log(f"    halfwidth {by.get(0x10)}   (136.0 = a ball)")
            log(f"    pos  ({by.get(0x20)}, {by.get(0x28)})")
            log(f"    VEL  ({by.get(0x30)}, {by.get(0x38)})")
            log(f"    SPIN ({by.get(0x48)}, {by.get(0x50)})")
            log(f"    state {by.get(0xA4)}")

        log("\n=== the verdict ===")
        if "x19" in seen and "x20" in seen:
            p19, b19 = seen["x19"]
            p20, b20 = seen["x20"]
            if p19 == p20:
                log(f"  x19 == x20 == {p19:#x}: the engine reads velocity from the "
                    "BALL's own +0x30.")
            else:
                log(f"  x19 = {p19:#x}  and  x20 = {p20:#x}  -- DIFFERENT objects.")
                log(f"    x19 halfwidth {b19.get(0x10)}  VEL "
                    f"({b19.get(0x30)}, {b19.get(0x38)})  state {b19.get(0xA4)}")
                log(f"    x20 halfwidth {b20.get(0x10)}  VEL "
                    f"({b20.get(0x30)}, {b20.get(0x38)})  state {b20.get(0xA4)}")
                log("    So the integrator reads velocity from a DIFFERENT object than "
                    "the ball it was given.")
                if b19.get(0x30) or b19.get(0x38):
                    log("    And x19's +0x30 is NON-ZERO: that is where the shot's "
                        "velocity lives, and the ball's own +0x30 is not it.")
    finally:
        P.sh("pkill -9 -f holdbyte")
        time.sleep(0.4)
        P.write_mem(pid, x22, saved_flag)
        P.write_mem(pid, x22 + 8, saved_dt)
        log("\nreleased the gate and restored the flag and the dt")


if __name__ == "__main__":
    main()
