"""Trap the live aim/power/English dispatch and read the shot object.

    python3 probes/aim_trap.py [--tid 25176] [--secs 25] [--swipe]

Arms the engine's shot-input dispatch sites (engine offsets from SHOT-INPUT.md)
on one thread, optionally nudges the aim with an adb swipe, and prints the
registers at each trap plus the candidate shot object's contents.

READ-ONLY apart from the optional swipe.
"""
import argparse
import os
import struct
import sys
import threading
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

import predict_shot as P                       # noqa: E402
from hooker import Hook                        # noqa: E402

PKG = "com.miniclip.eightballpool"
STEP_OFF = 0x3A94DD4
SITES = {
    "aim": [0x30721A4, 0x30721BC, 0x3095A1C, 0x3095A30],
    "power": [0x30721E0, 0x30721F8, 0x308A330, 0x308A344],
    "english": [0x30722B8, 0x30722D0],
}


def log(m):
    print(m, flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tid", type=int, default=0)
    ap.add_argument("--secs", type=int, default=25)
    ap.add_argument("--swipe", action="store_true")
    ap.add_argument("--swipe-xy", default="300,700,300,800")
    args = ap.parse_args()

    pid = int(P.sh("pidof %s" % PKG).split()[0])
    base = P.engine_base(pid)
    step, _ = P.find_step_and_fetch(pid, base)
    tid = args.tid or P.pick_physics_tid(pid, base, step)[0]
    log("pid=%d base=%#x tid=%s" % (pid, base, tid))
    if not tid:
        raise SystemExit("no thread given")

    addrs = []
    for group in ("aim", "power", "english"):
        addrs.extend(base + off for off in SITES[group])
    addrs = addrs[:5]
    addrs.append(base + STEP_OFF)  # control: the physics step fires every frame
    log("armed: " + " ".join("%#x" % a for a in addrs))

    hook = Hook(PKG, serial="R9YRB07CKZH")

    if args.swipe:
        def nudge():
            time.sleep(4)
            x1, y1, x2, y2 = args.swipe_xy.split(",")
            log("swipe %s,%s -> %s,%s" % (x1, y1, x2, y2))
            P.sh("input swipe %s %s %s %s 350" % (x1, y1, x2, y2))
        threading.Thread(target=nudge, daemon=True).start()

    res = hook.watcher.trap_multi(tid, addrs,
                                  regs=["x0", "x1", "x2", "x19", "x20", "x29"],
                                  secs=args.secs, n_want=2)
    by_off = {base + off: (g, off) for g, offs in SITES.items() for off in offs}
    for a in addrs:
        r = res.get(a)
        if not r:
            log("%#x  no result" % a)
            continue
        tag = "STEP CONTROL" if a == base + STEP_OFF else "%s %#x" % by_off.get(a, ("?", 0))
        log("\n%#x  %s  traps=%s mapped=%s" % (a, tag, r.traps, r.mapped))
        for line in r.raw.splitlines()[:6]:
            log("   " + line.strip())
        if a == base + STEP_OFF or not r.traps:
            continue
        for regs in r.regs[:2]:
            if not regs:
                continue
            log("   regs: " + " ".join("%s=%#x" % (k, v) for k, v in sorted(regs.items())))
            shot = regs.get("x0")
            if shot and shot > 0x100000000:
                blob = P.read_mem(pid, shot, 0x60)
                if blob:
                    log("   x0 object %#x doubles:" % shot)
                    for off in range(0, 0x60, 8):
                        d = struct.unpack_from("<d", blob, off)[0]
                        u = struct.unpack_from("<Q", blob, off)[0]
                        if d == d and 1e-9 < abs(d) < 1e7:
                            log("     +%#04x  %r" % (off, d))
                        elif u > 0x100000000:
                            log("     +%#04x  <ptr> %#x" % (off, u))
            val = regs.get("x2")
            if val and val > 0x100000000:
                blob = P.read_mem(pid, val, 8)
                if blob:
                    log("   *x2 = %r" % struct.unpack("<d", blob)[0])


if __name__ == "__main__":
    main()
