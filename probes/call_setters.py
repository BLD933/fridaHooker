"""Call the engine's OWN setters on a ball, in the live game.

    python3 call_setters.py [--spin 100] [--vx -30] [--vy 0]

WHY THIS AND NOT A MEMORY WRITE.  A raw write to +0x30 and +0xA4 was tried and the
engine IGNORED it: the state came back as 1 and the velocity as zero, so the ball
never integrated.  The engine has its own setters, and they do more than store:

    setState:  (x0=ball, x1=sel, x2=state)
        ldr  w8, [x0, #0xa4]      ; the CURRENT state
        cmp  w8, w2              ; already this state?
        b.ne  do_the_work        ; if not, do the work
        ret                      ; otherwise: NOTHING HAPPENS
      do_the_work:
        str  w2, [x0, #0xa4]      ; store the state
        ldr  x20, [x0, #0x18]    ; and notify the SPRITE (ball+0x18)

    setVelocity:  ldr d0,[x2] ; str d0,[x0,#0x30] ; ldr d0,[x2,#8] ; str d0,[x0,#0x38]
    setSpin:      ldr d0,[x2] ; str d0,[x0,#0x48] ; ... #0x50 ; ... #0x58

So setState: is not a store -- it short-circuits when the state already matches, and
it also pokes the sprite.  A raw write skips both.  That is the whole difference
between "the write was ignored" and "the write was ignored because it was the wrong
write".

THE ARGUMENT MAPPING, and it is the thing that killed the game last time:

    x0 = self (the ball)
    x1 = the selector -- UNUSED by these three; they read their argument from x2
    x2 = the argument (a POINTER to the doubles for the two vec setters)

THE GETTERS ARE NOT SAFE TO CALL, and this is why.  `spin` and `velocity` return
their result through the AAPCS64 INDIRECT-RESULT REGISTER, which is x8 for a
struct:

    spin       ldur q0, [x0, #0x48]  ; ldr d1, [x0, #0x58]  ; str q0, [x8]  ; str d1, [x8,#0x10]
    velocity   ldr  q0, [x0, #0x30]                          ; str q0, [x8]

pt_call sets x0..x7 and NOT x8, so the engine wrote its result to whatever x8
happened to be -- 0x8 -- and the process died with a fault at 0x8 on MCRenderer.
That was the crash of 2026-10-20 23:12.  The SETTERS never touch x8, so they are
safe; the getters need x8 pointed at a real buffer, and pt_call cannot do that.

THE THREAD.  The physics thread (MCRenderer), because the main thread has a ~3.5 s
watchdog that kills the game, and a call freezes the thread it is given.

READ-ONLY apart from the ball's own three fields, which is the point.
"""
import argparse
import math
import os
import re
import struct
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)

import predict_shot as P                       # noqa: E402
from hooker import Call, Hook                  # noqa: E402

PKG = "com.miniclip.eightballpool"

# The setters, as ENGINE OFFSETS.  Ghidra address = offset + 0x100000.
SET_VELOCITY = 0x2C49968
SET_SPIN = 0x2C49918
SET_STATE = 0x2C47FB8

F_VEL = 0x30
F_SPIN = 0x48
F_STATE = 0xA4


def log(m):
    print(m, flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--spin", type=float, default=100.0)
    ap.add_argument("--vx", type=float, default=-30.0)
    ap.add_argument("--vy", type=float, default=0.0)
    ap.add_argument("--state", type=int, default=2)
    ap.add_argument("--secs", type=float, default=2.0)
    args = ap.parse_args()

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
    log(f"x22 = {x22:#x}")

    hook = Hook(PKG, serial="R9YRB07CKZH")
    try:
        # The gate: the physics body only runs when the timestep advances, and the
        # array is only reachable from the fetch inside that body.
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
        # The cue: the ball at the baulk spot.
        cue_addr, cue = min(on, key=lambda t: abs(t[1]["x"] + 63.5) + abs(t[1]["y"]))
        log(f"the cue is {cue_addr:#x}  id={cue['id']}  ({cue['x']:.3f},{cue['y']:.3f})")
        log(f"  before: state={cue['state']}  "
            f"v=({cue['vx']:.3f},{cue['vy']:.3f})  "
            f"spin={struct.unpack('<3d', P.read_mem(pid, cue_addr + F_SPIN, 24))}")

        # ---- the call machinery ----------------------------------------------
        c = Call(device=hook.device, pid=pid, tid=tid)
        # The engine's mapping is (deleted), so it has no name to match: the gadget
        # scan needs the region explicitly.
        g = c.gadget_in(region=(base, base + 0x4302000))
        log(f"gadget {g:#x}")
        scratch = c._map_rwx(0x1000)
        if not scratch:
            raise SystemExit("no scratch page")
        log(f"scratch {scratch:#x}")

        # ---- call the engine's own setters ----------------------------------
        # The two vector setters take a POINTER to the doubles.
        P.write_mem(pid, scratch, struct.pack("<3d", args.vx, args.vy, 0.0))
        log(f"\ncalling setVelocity:  ball={cue_addr:#x} vec=({args.vx},{args.vy}) "
            f"at {scratch:#x}")
        c.call(base + SET_VELOCITY, [cue_addr, 0, scratch])

        P.write_mem(pid, scratch, struct.pack("<3d", args.spin, -args.spin, 0.0))
        log(f"calling setSpin:      ball={cue_addr:#x} vec=({args.spin},{-args.spin},0) "
            f"at {scratch:#x}")
        c.call(base + SET_SPIN, [cue_addr, 0, scratch])

        log(f"calling setState:     ball={cue_addr:#x} state={args.state}")
        c.call(base + SET_STATE, [cue_addr, 0, args.state])

        # ---- read back -------------------------------------------------------
        b = P.parse_ball(P.read_mem(pid, cue_addr, P.BALL_SIZE))
        spin = struct.unpack("<3d", P.read_mem(pid, cue_addr + F_SPIN, 24))
        log(f"\n  after: state={b['state']}  v=({b['vx']:.3f},{b['vy']:.3f})  "
            f"spin={spin}")
        log(f"  pos=({b['x']:.3f},{b['y']:.3f})")

        # ---- watch it fly ----------------------------------------------------
        t0 = time.time()
        path = []
        while time.time() - t0 < args.secs:
            bb = P.parse_ball(P.read_mem(pid, cue_addr, P.BALL_SIZE))
            path.append((round(time.time() - t0, 2), bb["x"], bb["y"],
                         bb["vx"], bb["vy"], bb["state"]))
            time.sleep(0.1)
        log(f"\n  the path:")
        for t, x, y, vx, vy, st in path:
            log(f"    t+{t:.2f}s  pos=({x:9.3f},{y:9.3f})  "
                f"v=({vx:8.3f},{vy:8.3f})  state={st}")
        moved = max((math.hypot(x - cue["x"], y - cue["y"]) for _, x, y, _, _, _ in path),
                    default=0.0)
        log(f"\n  it moved {moved:.3f} units")
        if moved < 0.5:
            log("  CONTROL FAILURE: the ball did not move -- the setters did not take")
        c.free()
    finally:
        P.sh("pkill -9 -f holdbyte")
        time.sleep(0.4)
        P.write_mem(pid, x22, saved_flag)
        P.write_mem(pid, x22 + 8, saved_dt)
        log("\nreleased the gate and restored the flag and the dt")


if __name__ == "__main__":
    main()
