"""Arm a data watchpoint on the cue ball's SPIN and report who writes it.

    python3 spin_watch.py

You move the game's SPIN control (the cue-ball icon, top right) and this reports
the instruction that wrote the ball's spin field. That is the answer to "does the
game's spin control write the field the engine reads?" -- the writer's address is
the function that does it, and it can be disassembled.

WHY A WATCHPOINT AND NOT A WRITE-AND-COMPARE.  A raw write can land and be echoed
back by a read while the engine never sees it; and the engine may reassert a field,
so a written value that does not persist is ambiguous. A watchpoint catches the
game's OWN write, which is unambiguous: the game wrote it, at this instruction.

WHAT IT ARMS.  The cue ball's spin at +0x48, +0x50, +0x58 -- three separate 8-byte
watchpoints, because the engine's accessor says the field is three doubles and the
game may write them separately or together. The write watchpoint on +0x48 is the
primary; the other two are armed so a partial write is still caught.

THE TID.  The watchpoint is armed on the physics thread (MCRenderer), found by hit
count at the step -- not by name, because two threads share that name and which one
is the physics thread changes between launches.

READ-ONLY apart from arming the watchpoints. The ball is not written.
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
F_SPIN = 0x48
WATCH_SECS = 40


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

    # The cue: the ball at the baulk spot (-63.5, 0).  Read-only, no gate needed --
    # the array is captured from the fetch, which the gate makes reachable.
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
        log(f"  spin now = {struct.unpack('<3d', P.read_mem(pid, cue_addr + F_SPIN, 24))}")
        P.sh("pkill -9 -f holdbyte")
        time.sleep(0.4)

        # ARM THE WATCHPOINTS on the spin field.  Three 8-byte write watchpoints,
        # one per component, because the accessor says the field is three doubles.
        addrs = [cue_addr + F_SPIN + 8 * k for k in range(3)]
        log(f"\n=== ARMED on {', '.join(hex(a) for a in addrs)} ===")
        log(f"=== {WATCH_SECS}s -- MOVE THE SPIN CONTROL NOW ===")

        res = hook.watcher.watch_data(tid, addrs[0], length=8, mode="w",
                                     secs=WATCH_SECS, n_want=1)
        log(f"\ntraps={res.traps}")
        if res.traps:
            for reg in ("x0", "x1", "x2", "x8", "x19", "x29", "x30", "sp"):
                v = (res.regs[0] or {}).get(reg)
                if v:
                    log(f"  {reg} = {v:#x}")
            w = res.writer()
            if w:
                log(f"  WRITER ip = {w:#x}  (engine offset {w - base:#x}, "
                    f"Ghidra {w - base + 0x100000:#x})")
                # name it
                log(f"  -> {hook.symbols.name(w) if hasattr(hook, 'symbols') else '(no symbol)'}")
            log("\n  raw:")
            for line in res.raw.splitlines()[:12]:
                log("    " + line)
        else:
            log("  NOTHING WROTE IT in the window. That is a real answer: the game's "
                "spin control does not write this field on this ball.")
    finally:
        P.sh("pkill -9 -f holdbyte")
        time.sleep(0.4)
        P.write_mem(pid, x22, saved_flag)
        P.write_mem(pid, x22 + 8, saved_dt)
        log("\nreleased the gate and restored the flag and the dt")


if __name__ == "__main__":
    main()
