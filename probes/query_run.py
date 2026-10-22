"""Ask the engine's OWN getters what a ball holds -- and whether it sees our write.

    python3 query_run.py [--value 123.5]

THE TEST.  Three things are measured in one call, in the target:

  1. the ball's fields, read DIRECTLY
  2. the engine's OWN getters, called with x8 pointed at a real buffer
  3. `isMovingOrSpinning` -- the predicate that decides whether the integrator
     takes the MOVING case, and whose disassembly reads +0x30, +0x48 and +0x50

Then the same is done with a DISTINCTIVE value written into the spin field, and
the getter is asked again.

  * getter == raw field, and getter == the value we wrote  -> the field is LIVE:
    the engine reads it, and a write to it is an input.
  * getter == 0 while raw == our value                      -> the field is DEAD to
    the engine: the getter reads something else, or the engine reasserted it in
    the same breath.  The spin lives somewhere else.
  * getter == raw field, but neither is our value          -> the engine reasserted
    the field before the getter ran, and the write does not survive.

THE PAYLOAD IMPORTS NOTHING, so the loader has no relocation to resolve and no GOT
slot to get wrong.

THE THREAD is the physics one (MCRenderer): a call freezes the thread it is given,
and the main thread has a ~3.5 s watchdog that kills the game.
"""
import argparse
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

# The accessors, as ENGINE OFFSETS (Ghidra address = offset + 0x100000).
GET_POSITION = 0x2C4995C
GET_VELOCITY = 0x2C4997C
GET_SPIN = 0x2C49934
GET_MASS = 0x2C49994
IS_MOVING = 0x2C48524

F_SPIN = 0x48

NAMES = ["raw_halfwidth", "raw_pos_x", "raw_pos_y", "raw_vel_x", "raw_vel_y",
         "raw_spin_x", "raw_spin_y", "raw_spin_z", "raw_state",
         "get_pos_x", "get_pos_y", "get_vel_x", "get_vel_y",
         "get_spin_x", "get_spin_y", "get_spin_z", "is_moving", "get_mass"]
COUNT = len(NAMES)


def log(m):
    print(m, flush=True)


def build_payload():
    so = "/tmp/query_payload.so"
    r = subprocess.run([CC, "-O1", "-g", "-Wall", "-fPIC", "-shared", "-o", so,
                        os.path.join(HERE, "src", "query_payload.c"),
                        os.path.join(HERE, "query_call.S")],
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit(f"the payload did not build:\n{r.stderr[-900:]}")
    if r.stderr.strip():
        log(f"  (build warnings: {r.stderr.strip()[:300]})")
    return so


def show(tag, vals):
    log(f"  --- {tag} ---")
    for name, v in zip(NAMES, vals):
        log(f"    {name:14s} {v!r}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--value", type=float, default=123.5)
    ap.add_argument("--skip-build", action="store_true")
    args = ap.parse_args()

    so = "/tmp/query_payload.so"
    if not args.skip_build:
        log("building the payload ...")
        so = build_payload()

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
        outbuf = scratch + 0x200
        log(f"scratch {scratch:#x}")

        def query():
            P.write_mem(pid, outbuf, b"\x00" * (COUNT * 8))
            n = c.call(addrs["query_ball"],
                       [cue_addr, outbuf,
                        base + GET_POSITION, base + GET_VELOCITY, base + GET_SPIN,
                        base + GET_MASS, base + IS_MOVING])
            blob = P.read_mem(pid, outbuf, COUNT * 8)
            if not blob or len(blob) < COUNT * 8:
                raise SystemExit("the payload's output did not come back")
            return n, struct.unpack("<%dd" % COUNT, blob[:COUNT * 8])

        # ---- 1. the control: the ball as it is -----------------------------
        log("\n=== 1. THE CONTROL: the ball as it is ===")
        n, vals = query()
        show("control", vals)
        raw = dict(zip(NAMES, vals))
        log(f"\n  the getter and the raw field AGREE?")
        for gname, rname in (("get_pos_x", "raw_pos_x"), ("get_vel_x", "raw_vel_x"),
                             ("get_spin_x", "raw_spin_x"), ("get_spin_y", "raw_spin_y"),
                             ("get_spin_z", "raw_spin_z")):
            same = abs(raw[gname] - raw[rname]) < 1e-12
            log(f"    {gname:12s} {raw[gname]!r:24s} vs {rname:12s} "
                f"{raw[rname]!r:24s}  {'AGREE' if same else 'DIFFER'}")
        log(f"  isMovingOrSpinning = {raw['is_moving']!r}")

        # ---- 2. the write --------------------------------------------------
        log(f"\n=== 2. THE WRITE: spin = ({args.value}, {-args.value}, 0) ===")
        P.write_mem(pid, cue_addr + F_SPIN, struct.pack("<3d", args.value, -args.value, 0.0))
        P.write_mem(pid, cue_addr + F_SPIN + 8, struct.pack("<d", args.value))
        P.write_mem(pid, cue_addr + F_SPIN + 16, struct.pack("<d", args.value))
        log(f"  raw memory now: {struct.unpack('<3d', P.read_mem(pid, cue_addr + F_SPIN, 24))}")
        n, vals2 = query()
        show("after the write", vals2)
        raw2 = dict(zip(NAMES, vals2))

        log("\n=== the verdict ===")
        got_spin = raw2["get_spin_x"]
        if abs(got_spin - args.value) < 1e-9:
            log(f"  THE ENGINE SEES THE WRITE: its own spin getter returned "
                f"{got_spin!r}, the value that was written.")
            log("  So +0x48 IS live -- the engine reads it, and a write there is an input.")
        elif abs(raw2["raw_spin_x"] - args.value) < 1e-9:
            log(f"  the field still HOLDS {raw2['raw_spin_x']!r} but the engine's getter "
                f"returned {got_spin!r}.")
            log("  So the engine reasserted it, or the getter reads a different "
                "object. The field is not a live input as it stands.")
        else:
            log(f"  the field was reasserted: raw spin is {raw2['raw_spin_x']!r}, "
                f"not {args.value!r}. The engine overwrote it.")
        if raw2["is_moving"]:
            log("  isMovingOrSpinning is TRUE: the integrator would take the MOVING case "
                "for this ball.")
        c.free()
    finally:
        P.sh("pkill -9 -f holdbyte")
        time.sleep(0.4)
        P.write_mem(pid, x22, saved_flag)
        P.write_mem(pid, x22 + 8, saved_dt)
        log("\nreleased the gate and restored the flag and the dt")


if __name__ == "__main__":
    main()
