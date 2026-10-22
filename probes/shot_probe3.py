"""Arm EVERY dispatch of the shot's three inputs, and fire a shot.

    python3 shot_probe3.py

WHY.  Each of `setAimAngle:`, `setPower:` and `setEnglish:` is dispatched from SEVERAL
places in the engine -- four for `setAimAngle:`, four for `setPower:`, two for
`setEnglish:`.  One of those sites is the live shot path; arming a single one and
seeing nothing only rules out that one.

So: arm all ten dispatch sites at once, plus the physics step as a control, and fire
the shot with a swipe.  Whichever sites fire are the live path, and the shot object
comes out of x0 at the first of them.

THE SITES, as engine offsets (Ghidra address = engine offset + 0x100000):

    setAimAngle:  0x30721a4  0x30721bc  0x3095a1c  0x3095a30
    setPower:     0x30721e0  0x30721f8  0x308a330  0x308a344
    setEnglish:   0x30722b8  0x30722d0

THE CONTROL IS THE PHYSICS STEP, which fires 2700 times in 45 s.  If it does not
fire, the probe is broken and the silence of the others means nothing.

READ-ONLY apart from firing the game's own shot.
"""
import os
import re
import struct
import sys
import threading
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)

import predict_shot as P                       # noqa: E402
from hooker import Hook                        # noqa: E402

PKG = "com.miniclip.eightballpool"

STEP_OFF = 0x3A94DD4
SITES = [
    ("setAimAngle:", 0x30721A4), ("setAimAngle:", 0x30721BC),
    ("setAimAngle:", 0x3095A1C), ("setAimAngle:", 0x3095A30),
    ("setPower:",    0x30721E0), ("setPower:",    0x30721F8),
    ("setPower:",    0x308A330), ("setPower:",    0x308A344),
    ("setEnglish:",  0x30722B8), ("setEnglish:",  0x30722D0),
]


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
    by_off = {off: nm for nm, off in SITES}
    shots = {}

    # THE DEVICE'S BREAKPOINT POOL IS SIX SITES.  Ten dispatches plus a control is
    # eleven, and `rdmulti` refuses the excess with ENOSPC -- which is a refusal,
    # not a silent drop, so the request is split instead: five dispatches and the
    # control, then the other five and the control.
    CHUNK = 5
    for rnd in range(0, len(SITES), CHUNK):
        group = SITES[rnd:rnd + CHUNK]
        addrs = [base + STEP_OFF] + [base + off for _, off in group]
        log(f"\n=== round {rnd // CHUNK + 1}: armed on {len(addrs)} sites ===")
        for nm, off in group:
            log(f"    {nm:14s} {base + off:#x}")
        log("  === firing a shot ===")

        res = {}

        def watcher():
            res["r"] = hook.watcher.trap_multi(tid, addrs,
                                               regs=["x0", "x1", "x2", "x19", "x20", "x29"],
                                               secs=40, n_want=1)

        th = threading.Thread(target=watcher)
        th.start()
        time.sleep(6)
        P.sh("input swipe 95 260 95 480 900")
        log("  >>> swiped")
        th.join(timeout=75)
        res = res.get("r", {})

        for site in addrs:
            r = res.get(site)
            n = r.traps if r else -1
            if site == base + STEP_OFF:
                log(f"  the step (CONTROL)  traps={n}")
                if n <= 0:
                    log("  THE CONTROL DID NOT FIRE -- the probe is broken, and the "
                        "silence of the others means nothing.")
                continue
            nm = by_off.get(site - base, "?")
            log(f"  {nm:16s} traps={n}")
            if r and r.traps:
                x0 = (r.regs[0] or {}).get("x0")
                if x0:
                    shots.setdefault(x0, []).append(f"{nm}@{site - base:#x}")
                    log(f"        the object: x0 = {x0:#x}")
        time.sleep(3)

    if not shots:
        log("\nno dispatch fired -- the swipe did not reach the shot inputs.")
        return
    log(f"\n=== the shot object(s): {len(shots)} ===")
    for obj, names in shots.items():
        log(f"  {obj:#x}  via {', '.join(names)}")
        blob = P.read_mem(pid, obj, 0x120)
        if not blob:
            continue
        log("    doubles:")
        for off in range(0, 0x120, 8):
            d = struct.unpack_from("<d", blob, off)[0]
            if d == d and 1e-6 < abs(d) < 1e5:
                log(f"      +{off:03x}  {d!r}")


if __name__ == "__main__":
    main()
