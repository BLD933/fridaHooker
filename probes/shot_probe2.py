"""Find the SHOT OBJECT, with a control that must fire.

    python3 shot_probe2.py

THE PROBLEM.  The aim dispatch is at engine offset 0x30721a4.  A breakpoint there
returned traps=0, and there are two possible reasons: the aim was not dragged, or
the site is not reached the way it was assumed to be.  A probe that cannot tell
those apart is worthless.

THE CONTROL.  The step at 0x3a94dd4 is reached by the physics thread every single
frame -- measured at 239 hits in 4 seconds -- and it is in the SAME function as the
`setAimAngle:` dispatch.  So arming both at once settles it:

  * the step fires and the dispatch does not  -> the dispatch is a different code
    path, and the aim was not dragged;
  * the step does not fire                    -> the PROBE is broken, and the
    dispatch's silence means nothing.

Either way the answer is unambiguous, and the shot object's address comes out of x0
at the dispatch when it does fire.

THE AIM MIGHT NOT BE DRAGGED.  The game's aim is set by pulling the CUE BACK (the
power bar), not by dragging a line, so the dispatch fires on a pull.

READ-ONLY.
"""
import os
import re
import struct
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)

import predict_shot as P                       # noqa: E402
from hooker import Hook                        # noqa: E402

PKG = "com.miniclip.eightballpool"

STEP_OFF = 0x3A94DD4           # the physics step -- fires every frame
SET_AIM_OFF = 0x30721A4        # the setAimAngle: dispatch
SET_ENGLISH_OFF = 0x30722B8    # the setEnglish: dispatch


def log(m):
    print(m, flush=True)


def main():
    pid = int(P.sh(f"pidof {PKG}").split()[0])
    base = P.engine_base(pid)
    step, fetch = P.find_step_and_fetch(pid, base)
    log(f"pid={pid}  base={base:#x}  step={step:#x}")

    tids = P.renderer_tids(pid)
    hit = P.sh(f"/data/local/tmp/tidscan {step:x} 4 {' '.join(tids)} 2>&1")
    rows = [(int(t), int(h)) for t, h in re.findall(r"^TID (\d+) HITS (\d+)$", hit, re.M)]
    fired = sorted((r for r in rows if r[1] > 0), key=lambda x: -x[1])
    if not fired:
        raise SystemExit("no thread reaches the step -- not on a table")
    tid = fired[0][0]
    log(f"physics tid = {tid} ({fired[0][1]} hits)")

    hook = Hook(PKG, serial="R9YRB07CKZH")
    sites = [base + STEP_OFF, base + SET_AIM_OFF, base + SET_ENGLISH_OFF]
    log(f"\n=== ARMED on three sites ===")
    log(f"  the step        {sites[0]:#x}   (a CONTROL: it fires every frame)")
    log(f"  setAimAngle:    {sites[1]:#x}")
    log(f"  setEnglish:     {sites[2]:#x}")
    log("=== PULL THE CUE BACK (the power bar) -- or drag the aim ===")

    res = {}

    def watcher():
        res["r"] = hook.watcher.trap_multi(
            tid, sites, regs=["x0", "x1", "x2", "x19", "x20", "x29"],
            secs=45, n_want=1)

    import threading
    th = threading.Thread(target=watcher)
    th.start()
    time.sleep(5)
    log("  the breakpoints are up; FIREING THE SHOT")
    P.sh(f"input swipe 95 260 95 480 900")
    th.join(timeout=70)
    res = res.get("r", {})
    log("")
    shot = None
    for a in sites:
        r = res.get(a)
        if r is None:
            log(f"  {a:#x}  -- NOT PRESENT in the result")
            continue
        log(f"  {a:#x}  traps={r.traps}  armed={r.armed}")
        for line in r.raw.splitlines()[:8]:
            log("      " + line)
        if a == sites[0]:
            log("      ^^ the CONTROL.  traps=0 here means the PROBE is broken.")
        if r.traps and a != sites[0]:
            x0 = (r.regs[0] or {}).get("x0")
            if x0:
                log(f"      the object passed to it: x0 = {x0:#x}")
                if shot is None:
                    shot = x0

    if shot is None:
        log("\nno shot object yet -- the aim/power was not changed.")
        return

    log(f"\n=== the shot object at {shot:#x} ===")
    blob = P.read_mem(pid, shot, 0x120)
    if not blob:
        raise SystemExit("the shot object did not read back")
    log("  doubles (finite, non-zero):")
    for off in range(0, 0x120, 8):
        d = struct.unpack_from("<d", blob, off)[0]
        if d == d and 1e-9 < abs(d) < 1e7:
            log(f"    +{off:03x}  {d!r}")
    log("  raw:")
    for base_off in range(0, 0x120, 0x20):
        line = "  "
        for k in range(0, 0x20, 8):
            line += f"{struct.unpack_from('<Q', blob, base_off + k)[0]:016x} "
        log(f"  +{base_off:03x}  {line}")


if __name__ == "__main__":
    main()
