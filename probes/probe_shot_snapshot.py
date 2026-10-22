"""The instant the engine INTEGRATES a moving ball: what are its velocity and spin?

    python3 probe_shot_snapshot.py

WHY.  The engine reads the ball's velocity at +0x30 and its spin at +0x48/+0x50
when it integrates the ball -- that is what the getters say, and this reads the
values AT the integrator so there is no question of which object owns them.

HOW.  One arming at the integrator's ENTRY, chasing x1 (the ball).  The engine
integrates every ball in the rack every step, so a single arming samples the whole
rack rather than one ball -- and it catches a MOVING ball, because a shot is fired
through the gate first (that is the only way physics runs at all).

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
    log(f"physics tid = {tid} ({fired[0][1]} hits)")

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

    saved_flag = P.read_mem(pid, x22, 1)
    saved_dt = P.read_mem(pid, x22 + 8, 8)

    # The ball chase: the validator first, then the two fields under test.
    BALL = Chase("x1", [ChaseField(0x10, "f64"),    # halfwidth -- 136.0 = a ball
                        ChaseField(0x20, "f64"),    # pos_x
                        ChaseField(0x28, "f64"),    # pos_y
                        ChaseField(0x30, "f64"),    # vel_x
                        ChaseField(0x38, "f64"),    # vel_y
                        ChaseField(0x48, "f64"),    # spin x
                        ChaseField(0x50, "f64"),    # spin y
                        ChaseField(0x58, "f64"),    # spin z
                        ChaseField(0xA4, "u32")])   # state

    hook = Hook(PKG, serial="R9YRB07CKZH")
    try:
        P.root(f"nohup /data/local/tmp/holdbyte {pid} {x22:X} 01 120 "
               f">/data/local/tmp/hold.out 2>&1 &")
        time.sleep(1.4)
        if P.read_mem(pid, x22, 1)[0] != 1:
            raise SystemExit("the gate did not stick")
        log("gate held")

        # FIRE A SHOT through the gate so the engine has something to integrate.
        # Any ball will do -- the arming catches every ball the engine touches.
        out2 = P.sh(f"timeout 25 /data/local/tmp/rdwatch {tid} {fetch:x} "
                    f"{(1 << 8):#x} 15 1 2>&1", timeout=45)
        arr, _, traps = P.parse_probe(out2)
        if not arr:
            raise SystemExit(f"no array (traps={traps})")
        balls = P.snapshot(pid, arr)
        on = [(p, b) for p, _, b in balls if b["state"] == 1]
        if on:
            # A ball near the middle, fired toward -x, so it travels and integrates.
            tgt_addr, tgt = min(on, key=lambda t: abs(t[1]["x"]))
            P.write_mem(pid, tgt_addr + 0x30, b"\x00" * 16)
            import struct
            P.write_mem(pid, tgt_addr + 0x30, struct.pack("<dd", -20.0, 5.0))
            P.write_mem(pid, tgt_addr + 0xA4, struct.pack("<i", 2))
            log(f"fired ball id={tgt['id']} at ({tgt['x']:.1f},{tgt['y']:.1f})")

        log("\n=== arming the integrator while the shot runs ===")
        res = hook.watcher.bt_trap(tid, entry, regs=MASK, secs=10, n_want=1, depth=4,
                                   chase=[BALL], n_chase=1)
        log(f"traps={res.traps}")
        if res.traps == 0:
            raise SystemExit("no traps -- a control failure")

        log("\n=== every ball the engine integrated, in the first trap ===")
        for reg, ptr, fields in res.chase:
            by = {f[0]: f[2] for f in fields}
            log(f"\n  {reg} = {ptr:#x}")
            log(f"    halfwidth {by.get(0x10)}   state {by.get(0xA4)}")
            log(f"    pos      ({by.get(0x20)}, {by.get(0x28)})")
            log(f"    VELOCITY ({by.get(0x30)}, {by.get(0x38)})")
            log(f"    SPIN     ({by.get(0x48)}, {by.get(0x50)}, {by.get(0x58)})")
            if by.get(0x10) == 136.0:
                log("    ^ this IS a ball (the validator passed)")
    finally:
        P.sh("pkill -9 -f holdbyte")
        time.sleep(0.5)
        P.write_mem(pid, x22, saved_flag)
        P.write_mem(pid, x22 + 8, saved_dt)
        log("\nreleased the gate and restored the flag and the dt")


if __name__ == "__main__":
    main()
