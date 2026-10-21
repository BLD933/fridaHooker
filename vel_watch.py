"""Catch the instruction that gives the cue ball its velocity, during a REAL shot.

    python3 vel_watch.py

WHY THIS ONE.  The selector census (see SHOT-INPUT.md) settled the structure:

  * the integrator reads `velocity` and writes `setVelocity:` -- it is the OUTPUT side;
  * `spin` is dispatched in exactly one place, and only as a zero test before `rotate:`,
    which is visual;
  * `setSpin:` is dispatched NOWHERE -- dead in this build;
  * `setAimAngle:` and `setPower:` exist, are dispatched four times each, and take a
    POINTER TO A DOUBLE.

So the shot's inputs are (aim, power, English) on a shot object, and some function
turns them into the velocity the integrator reads.  THAT function is the real input
path, and this script names it.

THE METHOD.  A write watchpoint on the cue ball's +0x30, armed on the physics thread.
The engine writes the velocity when the shot is fired, and the watchpoint reports the
instruction that did it.  That address is inside the function that computes the shot,
and it can be disassembled and named.

A WATCHPOINT AND NOT A WRITE-AND-READ.  The engine reasserts a ball's fields, so a
host-side read after a write measures the reassertion.  The watchpoint catches the
engine's OWN write, which is unambiguous.

YOU HAVE TO FIRE THE SHOT.  The script arms the watchpoint and then waits; you aim,
set the power, and fire.  It prints the writer's address when it fires.

READ-ONLY: the ball is not written by this script.
"""
import os
import re
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import predict_shot as P                       # noqa: E402
from hooker import Hook                        # noqa: E402

PKG = "com.miniclip.eightballpool"
F_VEL = 0x30
WATCH_SECS = 60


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
    saved_flag = P.read_mem(pid, x22, 1)
    saved_dt = P.read_mem(pid, x22 + 8, 8)

    hook = Hook(PKG, serial="R9YRB07CKZH")
    try:
        P.root(f"nohup /data/local/tmp/holdbyte {pid} {x22:X} 01 120 "
               f">/data/local/tmp/hold.out 2>&1 &")
        time.sleep(1.4)
        o = P.sh(f"timeout 25 /data/local/tmp/rdwatch {tid} {fetch:x} "
                 f"{(1 << 8):#x} 15 1 2>&1", timeout=45)
        arr, _, traps = P.parse_probe(o)
        if not arr:
            raise SystemExit(f"no array (traps={traps})")
        balls = P.snapshot(pid, arr)
        on = [(p, b) for p, _, b in balls if b["state"] == 1]
        if not on:
            raise SystemExit("no ball on the table")
        # The cue: the ball at the baulk spot (-63.5, 0).  "Leftmost on the table"
        # picks a ball parked at a POCKET position, which is what broke an earlier
        # run.
        cue_addr, cue = min(on, key=lambda t: abs(t[1]["x"] + 63.5) + abs(t[1]["y"]))
        log(f"the cue is {cue_addr:#x}  id={cue['id']}  ({cue['x']:.3f},{cue['y']:.3f})")
        assert abs(cue["x"] + 63.5) < 6 and abs(cue["y"]) < 6, \
            f"that is not the cue ball: {cue}"
        P.sh("pkill -9 -f holdbyte")
        time.sleep(0.4)

        log(f"\n=== ARMED on the cue's velocity {cue_addr + F_VEL:#x} ===")
        log(f"=== {WATCH_SECS}s -- AIM, SET THE POWER, AND FIRE ===")

        res = hook.watcher.watch_data(tid, cue_addr + F_VEL, length=8, mode="w",
                                      secs=WATCH_SECS, n_want=1)
        log(f"\ntraps={res.traps}")
        if not res.traps:
            log("  NOTHING wrote the cue's velocity in the window.")
            log("  That is a real answer: the shot did not happen, or the velocity is "
                "not written to the ball.")
            return
        for reg in ("x0", "x1", "x2", "x3", "x8", "x19", "x20", "x29", "x30", "sp"):
            v = (res.regs[0] or {}).get(reg)
            if v:
                log(f"  {reg} = {v:#x}")
        w = res.writer()
        if w:
            log(f"\n  WRITER ip = {w:#x}   (engine offset {w - base:#x}, "
                f"Ghidra {w - base + 0x100000:#x})")
            log(f"  the velocity after the write: "
                f"{struct.unpack('<2d', P.read_mem(pid, cue_addr + F_VEL, 16))}")
        log("\n  raw:")
        for line in res.raw.splitlines()[:20]:
            log("    " + line)
    finally:
        P.sh("pkill -9 -f holdbyte")
        time.sleep(0.4)
        P.write_mem(pid, x22, saved_flag)
        P.write_mem(pid, x22 + 8, saved_dt)
        log("\nreleased the gate and restored the flag and the dt")


if __name__ == "__main__":
    main()
