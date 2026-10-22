"""Drive a ball through the engine's OWN setters, in ONE call, and read it back.

    python3 call_payload.py [--spin 100] [--vx -30] [--vy 0]

WHAT THIS DOES.  It loads a small payload into the live game with Call.load_so and
calls it once.  The payload, running INSIDE the target, does:

    read the ball's fields              -> BEFORE
    call setVelocity: (ball, 0, &vec)
    call setSpin:     (ball, 0, &spin)
    call setState:    (ball, 0, 2)
    read the ball's fields              -> AFTER

all in one instruction stream.  The AFTER values are read in the same instant the
setters returned, so the engine cannot reassert the fields in between.

WHY THAT MATTERS.  The host-side version of this -- write +0x30, write +0xA4, then
read back over adb -- measured "state=1, v=(0,0)" every time, and the obvious
conclusion was "the engine ignores the write".  It does not: the adb round trip
takes ~1.8 s, and the engine puts the ball back to rest inside that window.  The
measurement was of the reassertion.

THE PAYLOAD IMPORTS NOTHING, so the loader has no relocation to resolve and no GOT
slot to get wrong.

THE SETTERS ARE SAFE AND THE GETTERS ARE NOT.  The setters take their value in x2
and write to [x0+off]; they never touch x8.  The getters return their result
through x8 (the AAPCS64 indirect-result register), and pt_call does not set x8 --
so calling a getter wrote the result to 0x8 and killed the game with a fault at
0x8 on MCRenderer.  The payload reads the fields directly instead of asking.

THE THREAD is the physics one (MCRenderer): a call freezes the thread it is
given, and the main thread has a ~3.5 s watchdog that kills the game.
"""
import argparse
import math
import os
import re
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)

import predict_shot as P                       # noqa: E402
from hooker import Call, Hook                  # noqa: E402

PKG = "com.miniclip.eightballpool"
NDK = "/home/bld/android-ndk-r27c/toolchains/llvm/prebuilt/linux-x86_64/bin"
CC = f"{NDK}/aarch64-linux-android33-clang"

SET_VELOCITY = 0x2C49968
SET_SPIN = 0x2C49918
SET_STATE = 0x2C47FB8

F_VEL = 0x30
F_SPIN = 0x48
F_STATE = 0xA4

# out[] indices, matching spin_payload.c
NAMES = ["before_vx", "before_vy", "before_sx", "before_sy", "before_sz",
         "before_state", "before_px", "before_py",
         "after_vx", "after_vy", "after_sx", "after_sy", "after_sz", "after_state"]


def log(m):
    print(m, flush=True)


def build_payload():
    src = os.path.join(HERE, "spin_payload.c")
    so = "/tmp/spin_payload.so"
    r = subprocess.run([CC, "-O1", "-g", "-Wall", "-fPIC", "-shared", "-o", so, src],
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit(f"the payload did not build:\n{r.stderr[-800:]}")
    if r.stderr.strip():
        log(f"  (build warnings: {r.stderr.strip()[:200]})")
    return so


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--spin", type=float, default=100.0)
    ap.add_argument("--vx", type=float, default=-30.0)
    ap.add_argument("--vy", type=float, default=0.0)
    ap.add_argument("--secs", type=float, default=2.5)
    ap.add_argument("--state", type=int, default=2,
                    help="the state to set. 1 makes setState: a NO-OP (it compares "
                         "the current state and returns without storing when they "
                         "match), so the ball keeps its resting state and only the "
                         "velocity and spin are written. 2 is what the earlier runs "
                         "used, and it appears to mean something else in this build.")
    ap.add_argument("--skip-build", action="store_true")
    args = ap.parse_args()

    so = "/tmp/spin_payload.so"
    if not args.skip_build:
        log("building the payload ...")
        so = build_payload()
    log(f"payload {so}")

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
    log(f"physics tid = {tid}")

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
        cue_addr, cue = min(on, key=lambda t: abs(t[1]["x"] + 63.5) + abs(t[1]["y"]))
        log(f"the cue is {cue_addr:#x}  id={cue['id']}  ({cue['x']:.3f},{cue['y']:.3f})")

        c = Call(device=hook.device, pid=pid, tid=tid)
        g = c.gadget_in(region=(base, base + 0x4302000))
        log(f"gadget {g:#x}")
        addrs = c.load_so(so)
        log(f"loaded: {addrs}")
        scratch = c._map_rwx(0x1000)
        log(f"scratch {scratch:#x}")

        # vecbuf: [vx, vy, spin_x, spin_y, spin_z]
        P.write_mem(pid, scratch, struct.pack("<5d", args.vx, args.vy,
                                              args.spin, -args.spin, 0.0))
        # outbuf: 14 doubles
        outbuf = scratch + 0x100
        P.write_mem(pid, outbuf, b"\x00" * (14 * 8))

        log(f"\ncalling the payload: ball={cue_addr:#x} "
            f"v=({args.vx},{args.vy}) spin=({args.spin},{-args.spin},0)")
        n = c.call(addrs["spin_payload"],
                   [cue_addr, scratch, outbuf,
                    base + SET_VELOCITY, base + SET_SPIN, base + SET_STATE,
                    args.state])
        log(f"  the payload returned {n}")

        blob = P.read_mem(pid, outbuf, 14 * 8)
        if not blob or len(blob) < 14 * 8:
            raise SystemExit("the payload's output buffer did not come back")
        vals = struct.unpack("<14d", blob[:14 * 8])
        log("\n=== what the ENGINE saw, read inside the target ===")
        for name, v in zip(NAMES, vals):
            log(f"  {name:14s} {v}")

        log("\n=== the verdict ===")
        vx0, vx1 = vals[0], vals[8]
        st0, st1 = vals[5], vals[13]
        sx0, sx1 = vals[2], vals[10]
        if abs(vx1 - vx0) > 1e-9 or st1 != st0:
            log(f"  the setters TOOK: state {st0} -> {st1}, "
                f"vel_x {vx0} -> {vx1}, spin_x {sx0} -> {sx1}")
        else:
            log("  the setters did NOT take, read in the same instant -- so the "
                "engine is refusing the values for a reason other than a reassertion")
            log("  (or the payload's calling convention is wrong)")

        # Now watch it fly.
        log("\n=== does it move? ===")
        t0 = time.time()
        path = []
        while time.time() - t0 < args.secs:
            b = P.parse_ball(P.read_mem(pid, cue_addr, P.BALL_SIZE))
            path.append((round(time.time() - t0, 2), b["x"], b["y"], b["vx"], b["vy"],
                         b["state"]))
            time.sleep(0.1)
        for t, x, y, vx, vy, st in path:
            log(f"    t+{t:.2f}s  pos=({x:9.3f},{y:9.3f})  "
                f"v=({vx:8.3f},{vy:8.3f})  state={st}")
        moved = max((math.hypot(x - cue["x"], y - cue["y"]) for _, x, y, _, _, _ in path),
                    default=0.0)
        log(f"  it moved {moved:.3f} units")
        c.free()
    finally:
        P.sh("pkill -9 -f holdbyte")
        time.sleep(0.4)
        P.write_mem(pid, x22, saved_flag)
        P.write_mem(pid, x22 + 8, saved_dt)
        log("\nreleased the gate and restored the flag and the dt")


if __name__ == "__main__":
    main()
