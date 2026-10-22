"""Find the SHOT OBJECT -- the thing that owns the aim, the power and the English.

    python3 shot_probe.py

WHY.  The shot's inputs live on an object, not on the ball:

    setAimAngle:   &double   the aim, in radians
    setPower:      &double   the power
    setEnglish:    &double   the spin

on the object at `controller + 0x4d0`.  Nothing the project has found so far points
at that object, and every write to the ball's own velocity and spin fields failed
because they are the integrator's OUTPUTS, not the inputs.

THE METHOD.  The `setAimAngle:` dispatch is at engine offset 0x30721a4, and the
dispatch passes the shot object as x0 to the resolver:

    mov  x0, x27            ; the shot object
    adrp x1, #...           ; 'setAimAngle:'
    add  x1, x1, #0x750
    bl   resolver

So an EXECUTE breakpoint there, armed on the physics thread, and a drag of the aim
gives the shot object's address in x0 directly.  No heap scan, no class walking.

Then the object's memory is dumped around the aim field, so the offsets of the aim,
the power and the English can be read off rather than guessed.

YOU HAVE TO DRAG THE AIM.  The game is in a state where the aim line is drawn;
dragging it (or pulling it back and re-aiming) calls setAimAngle:.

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

# The `setAimAngle:` dispatch, as an ENGINE OFFSET.  Ghidra 0x31721a4.
SET_AIM_DISPATCH = 0x30721A4
# The `setEnglish:` dispatch, as an ENGINE OFFSET.  Ghidra 0x31722b8.
SET_ENGLISH_DISPATCH = 0x30722B8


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
    site = base + SET_AIM_DISPATCH
    log(f"\n=== ARMED on the setAimAngle: dispatch at {site:#x} ===")
    log("=== DRAG THE AIM LINE NOW ===")

    res = hook.watcher.trap(tid, site, regs=["x0", "x1", "x2", "x19", "x20", "x29"],
                             secs=90, n_want=1)
    log(f"\ntraps={res.traps}")
    if not res.traps:
        log("  the dispatch never ran -- the aim was not dragged.")
        return

    shot = (res.regs[0] or {}).get("x0")
    log(f"  the shot object is x0 = {shot:#x}" if shot else "  no x0 in the sample")
    if not shot:
        for line in res.raw.splitlines()[:20]:
            log("    " + line)
        return

    # The shot object's memory.  The aim, the power and the English are doubles on
    # this object; their offsets come out of the dump, not out of a guess.
    log(f"\n=== the shot object's memory at {shot:#x} ===")
    blob = P.read_mem(pid, shot, 0x100)
    if not blob:
        raise SystemExit("the shot object did not read back")
    for base_off in range(0, 0x100, 0x20):
        line = "  "
        for k in range(0, 0x20, 8):
            v = struct.unpack_from("<Q", blob, base_off + k)[0]
            line += f"{v:016x} "
        log(f"  +{base_off:03x}  {line}")
    log("\n  doubles:")
    for off in range(0, 0x100, 8):
        d = struct.unpack_from("<d", blob, off)[0]
        if d == d and (abs(d) > 1e-9 and abs(d) < 1e7):
            log(f"    +{off:03x}  {d!r}")
    log("\n  raw:")
    for line in res.raw.splitlines()[:20]:
        log("    " + line)


if __name__ == "__main__":
    main()
