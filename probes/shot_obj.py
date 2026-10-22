"""Find the SHOT OBJECT and read the aim, the power and the English off it.

    python3 shot_obj.py [--swipe 95 260 95 480 900]

WHY.  The shot's inputs are not on the ball.  They are on a shot object:

    setAimAngle:   &double   the aim, in radians
    setPower:      &double   the power
    setEnglish:    &double   the spin

and the shot object lives at `controller + 0x4d0` -- the offset the engine's own code
reads it from.

THE CHAIN, and each link is measured rather than assumed:

  1. the physics step's x0 is the controller  (the step's prologue does `mov x20,x0`)
  2. controller + 0x4d0 is the shot object  (the engine's `ldr x27,[x20,#0x4d0]`)
  3. the shot object's fields hold the aim, the power and the English

Step 1 is read out of a trap on the step -- the site that fires 1797 times in 30 s,
so it needs no cooperation from anyone.

Then the script fires a shot and dumps the shot object's memory before and after, so
the aim and the power are read off the live object instead of guessed from the
decompiler.

READ-ONLY apart from firing the game's own shot.
"""
import argparse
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
SHOT_OFF = 0x4D0           # the shot object, at controller + this


def log(m):
    print(m, flush=True)


def doubles(blob):
    out = {}
    for off in range(0, len(blob) - 7, 8):
        d = struct.unpack_from("<d", blob, off)[0]
        if d == d and 1e-6 < abs(d) < 1e5:
            out[off] = d
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--swipe", nargs=4, type=int, default=[95, 260, 95, 480])
    ap.add_argument("--swipe-ms", type=int, default=900)
    args = ap.parse_args()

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

    # ---- 1. the controller, out of a trap on the step ----------------------
    log("\n=== trapping the physics step for its x0 (the controller) ===")
    res = hook.watcher.trap(tid, step, regs=["x0", "x1", "x2", "x20", "x29"],
                            secs=12, n_want=1)
    log(f"  traps={res.traps}")
    if not res.traps:
        raise SystemExit("the step did not trap -- cannot locate the controller")
    r0 = res.regs[0] or {}
    controller = r0.get("x0")
    log(f"  x0 = {controller:#x}   x1 = {r0.get('x1')}   x2 = {r0.get('x2')}")
    for line in res.raw.splitlines()[:10]:
        log("    " + line)

    # ---- 2. the shot object -----------------------------------------------
    shot = controller + SHOT_OFF
    log(f"\n=== the shot object: controller + 0x{SHOT_OFF:x} = {shot:#x} ===")
    before = P.read_mem(pid, shot, 0x100)
    if not before:
        raise SystemExit("the shot object did not read back")
    d0 = doubles(before)
    log("  doubles in it now:")
    for off, d in sorted(d0.items()):
        log(f"    +{off:03x}  {d!r}")

    # ---- 3. fire a shot and see what changes -------------------------------
    log("\n=== firing a shot ===")
    P.sh(f"input swipe {args.swipe[0]} {args.swipe[1]} "
         f"{args.swipe[2]} {args.swipe[3]} {args.swipe_ms}")
    time.sleep(1.5)
    after = P.read_mem(pid, shot, 0x100)
    d1 = doubles(after) if after else {}
    log("  doubles that CHANGED:")
    for off in sorted(set(d0) | set(d1)):
        a, b = d0.get(off), d1.get(off)
        if a != b:
            log(f"    +{off:03x}  {a!r}  ->  {b!r}")

    log("\n  the raw object:")
    for base_off in range(0, 0x100, 0x20):
        line = "  "
        for k in range(0, 0x20, 8):
            line += f"{struct.unpack_from('<Q', after, base_off + k)[0]:016x} "
        log(f"  +{base_off:03x}  {line}")


if __name__ == "__main__":
    main()
