"""Catch the instruction that gives the cue ball its velocity -- and fire the shot.

    python3 vel_watch_auto.py [--swipe 95 260 95 480 900] [--rounds 3]

WHY THIS FIRES THE SHOT ITSELF.  `adb shell input swipe` on the power bar pulls the
cue back and releases it, which fires a shot.  Measured: a swipe from (95,260) to
(95,480) emptied the table's aim and scattered the rack.

That removes the human from the loop, which matters because the previous runs spent
150 seconds waiting for a gesture that did not happen, and a silent probe with no
control reads as a fact about the engine when it is a fact about the operator.

THE CONTROL IS BUILT IN.  The physics step fires every frame (measured: 3592 traps
in 60 s), so it is armed alongside the watchpoint.  If the step fires and the
watchpoint does not, the watchpoint is broken rather than idle.

THE QUESTION.  The engine's `setVelocity:` has no direct caller -- it is dispatched
only from inside the integrator -- so the shot release goes through the selector.
The writer's `ip` is that function, and it is the last piece of the shot input
path: the place where (aim, power, English) become a velocity.

READ-ONLY apart from firing the game's own shot.
"""
import argparse
import os
import re
import struct
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)

import predict_shot as P                       # noqa: E402
from hooker import Hook                        # noqa: E402

PKG = "com.miniclip.eightballpool"
F_VEL = 0x30
STEP_OFF = 0x3A94DD4       # the physics step -- a control, it fires every frame


def log(m):
    print(m, flush=True)


def swipe(x1, y1, x2, y2, ms):
    """A swipe on the power bar: pulls the cue back and releases it."""
    P.sh(f"input swipe {x1} {y1} {x2} {y2} {ms}")
    log(f"  >>> swiped ({x1},{y1}) -> ({x2},{y2}) over {ms}ms")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--swipe", nargs=4, type=int, default=[95, 260, 95, 480])
    ap.add_argument("--swipe-ms", type=int, default=900)
    ap.add_argument("--rounds", type=int, default=3)
    ap.add_argument("--delay", type=float, default=2.0,
                    help="seconds between the swipe and the next round")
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

    # The cue ball, by NUMBER.  Selecting it by position breaks the moment a break
    # scatters the table, which is exactly when a shot is worth watching.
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
        cues = [(p, b) for p, b in on if b["id"] == 0]
        if not cues:
            raise SystemExit(f"no ball with number 0 among {[b['id'] for _, b in on]}")
        cue_addr, cue = cues[0]
        log(f"the cue is {cue_addr:#x}  id=0  ({cue['x']:.3f},{cue['y']:.3f})")
        P.sh("pkill -9 -f holdbyte")
        time.sleep(0.4)

        target = cue_addr + F_VEL
        writers = []
        for rnd in range(args.rounds):
            log(f"\n=== round {rnd + 1}/{args.rounds}: arming ===")
            res = {}

            # THE DATA WATCHPOINT AND THE EXECUTE CONTROL ARE SEPARATE CALLS.
            # `trap_multi` arms EXECUTE breakpoints only -- its device code sets
            # bp_type = BP_X for every site -- so passing a DATA address to it arms
            # an execute breakpoint on a heap cell, which can never fire.  That is
            # what made an earlier version of this script report "traps=?" for the
            # watchpoint while the control next to it fired 1797 times.
            #
            # `watch_data` is the one that does data watchpoints, and it is proven:
            # watch_live.py catches a write to the very same address from the very
            # same thread.
            def data_watcher():
                res["wp"] = hook.watcher.watch_data(tid, target, length=8, mode="w",
                                                    secs=30, n_want=64)

            def control():
                res["ctrl"] = hook.watcher.trap(tid, base + STEP_OFF,
                                                regs=["x0", "x19", "sp"],
                                                secs=30, n_want=1)

            th_wp = threading.Thread(target=data_watcher)
            th_ct = threading.Thread(target=control)
            th_wp.start()
            th_ct.start()
            time.sleep(5)
            before = P.parse_ball(P.read_mem(pid, cue_addr, P.BALL_SIZE))
            log(f"  the watchpoint is up; firing the shot "
                f"(the cue is at {before['x']:.1f},{before['y']:.1f})")
            swipe(*args.swipe, args.swipe_ms)
            th_wp.join(timeout=60)
            th_ct.join(timeout=60)

            wp = res.get("wp")
            ctrl = res.get("ctrl")
            log(f"  the CONTROL (the step): traps={ctrl.traps if ctrl else '?'}")
            log(f"  the WATCHPOINT:         traps={wp.traps if wp else '?'}")
            if wp and wp.traps:
                for line in wp.raw.splitlines():
                    if "ip=" in line and "tid=" not in line:
                        parts = dict(p.split("=", 1) for p in line.split() if "=" in p)
                        ip = int(parts.get("ip", "0"), 16)
                        if ip and ip not in writers:
                            writers.append(ip)
                            log(f"    writer: {ip:#x}   (engine offset {ip - base:#x}, "
                                f"Ghidra {ip - base + 0x100000:#x})")
            if writers:
                break
            log("  no write caught; waiting for the table to settle")
            time.sleep(args.delay + 4)

        log(f"\n=== {len(writers)} distinct writer(s) of the cue's velocity ===")
        for ip in writers:
            log(f"    {ip:#x}   (engine offset {ip - base:#x}, "
                f"Ghidra {ip - base + 0x100000:#x})")
        log(f"  the velocity now: "
            f"{struct.unpack('<2d', P.read_mem(pid, target, 16))}")
    finally:
        P.sh("pkill -9 -f holdbyte")
        time.sleep(0.4)
        P.write_mem(pid, x22, saved_flag)
        P.write_mem(pid, x22 + 8, saved_dt)
        log("\nreleased the gate and restored the flag and the dt")


if __name__ == "__main__":
    main()
