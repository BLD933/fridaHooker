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

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)

import predict_shot as P                       # noqa: E402
from hooker import Hook                        # noqa: E402

PKG = "com.miniclip.eightballpool"
F_VEL = 0x30
WATCH_SECS = 150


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
        # THE CUE IS THE BALL WITH NUMBER 0, wherever it is.  Selecting it by POSITION
        # -- "the ball nearest the baulk spot" -- breaks the moment a break scatters
        # the table, which is exactly when a shot is worth watching.  The number lives
        # at +0xA8 (and +0xAC) in the ball struct; `parse_ball` reads it as `id`.
        cues = [(p, b) for p, b in on if b["id"] == 0]
        if not cues:
            raise SystemExit(f"no ball with number 0 among {[b['id'] for _, b in on]}")
        cue_addr, cue = cues[0]
        log(f"the cue is {cue_addr:#x}  id={cue['id']}  ({cue['x']:.3f},{cue['y']:.3f})")
        P.sh("pkill -9 -f holdbyte")
        time.sleep(0.4)

        log(f"\n=== ARMED on the cue's velocity {cue_addr + F_VEL:#x} ===")
        log("=== FIRE A SHOT -- ANY TIME.  The watchpoint re-arms itself. ===")

        # MANY SAMPLES, NOT ONE.  The first run caught the engine's `stop` -- which
        # ZEROES the velocity and the spin -- because the shot resets the ball before
        # it launches it.  The write that actually gives the ball its velocity comes
        # AFTER, so n_want=1 reads the reset and nothing else.
        #
        # The samples are separated by the parser's own `ip=` lines, and every
        # DISTINCT writer is what matters: the reset and the launch are different
        # instructions, and only the second one answers the question.
        #
        # THE REGISTER MASK STAYS AT THE DEFAULT FOUR.  The ring carries one 8-byte
        # slot per set bit, and the first run -- the one that caught a writer -- used
        # four.  The mask does not matter here: `ip` is captured in every sample
        # whatever the mask is, and `ip` is the answer.
        #
        # RE-ARMING IN A LOOP.  A single 150 s window needs the shot to land inside
        # it, and two windows in a row elapsed with no shot fired.  A loop of short
        # windows removes the timing entirely: arm, wait, report, arm again.
        deadline = time.time() + WATCH_SECS
        writers = []
        while time.time() < deadline:
            res = hook.watcher.watch_data(tid, cue_addr + F_VEL, length=8, mode="w",
                                          secs=20, n_want=64)
            if res.traps:
                for line in res.raw.splitlines():
                    if "ip=" in line and "tid=" not in line:
                        parts = dict(p.split("=", 1) for p in line.split() if "=" in p)
                        ip = int(parts.get("ip", "0"), 16)
                        if ip and ip not in writers:
                            writers.append(ip)
                log(f"  [traps={res.traps}]  writers so far: "
                    + ", ".join(f"{w:#x}" for w in writers))
                # Keep going: the launch write comes after the reset, and the run that
                # matters is the one with BOTH.
                if len(writers) > 1:
                    break
            else:
                log(f"  [no write in 20s]  still armed; "
                    f"{int(deadline - time.time())}s left")

        log(f"\n=== {len(writers)} distinct writer(s) ===")
        for ip in writers:
            log(f"    {ip:#x}   (engine offset {ip - base:#x}, "
                f"Ghidra {ip - base + 0x100000:#x})")
        log(f"  the velocity now: "
            f"{struct.unpack('<2d', P.read_mem(pid, cue_addr + F_VEL, 16))}")
    finally:
        P.sh("pkill -9 -f holdbyte")
        time.sleep(0.4)
        P.write_mem(pid, x22, saved_flag)
        P.write_mem(pid, x22 + 8, saved_dt)
        log("\nreleased the gate and restored the flag and the dt")


if __name__ == "__main__":
    main()
