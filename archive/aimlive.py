"""Aim function: is it live? Control and target in ONE device-side batch.

The first attempt returned 0 traps for FUN_7888d06720 and proved nothing, because it
had no control. Without one there is no way to tell "this code never runs" from "the
sampler was not looking".

Two things are probed together:
  - the ball fetch, which must fire while the gate is held: proves physics is running and
    the method is live
  - the aim function, which per the disassembly is called when a SHOT IS SET UP, not on
    every frame. So it only fires when the player actually loads a shot.

That distinction matters: holding the gate drives physics, but it does not set a shot up.
So a zero on the aim function with the gate held is the EXPECTED result until someone
drags the stick.

Batched on the device because each P.sh call is ~10s and a truncated run reads exactly
like a null result.

Read-only apart from holding the gate, which the harness releases.
"""
import sys
import time

sys.path.insert(0, "/home/bld/fridaHooker")
import predict_shot as P

GHIDRA_BASE = 0x7885273000
AIM_FN = 0x7888D06720
FETCH = 0x7888D07F50

TID = int(sys.argv[1]) if len(sys.argv) > 1 else 11246
SECS = int(sys.argv[2]) if len(sys.argv) > 2 else 40

pid = P.sh(f"pidof {P.PKG}").split()[0]
base = P.engine_base(pid)
delta = base - GHIDRA_BASE
aim = AIM_FN + delta
fetch = FETCH + delta
print(f"pid={pid} base={base:#x} delta={delta:#x}", flush=True)
print(f"control fetch {fetch:#x}    aim function {aim:#x}\n", flush=True)

with P.Gate(pid, secs=SECS + 200, verbose=False, tid=TID) as g:
    print(f"gate open, array {g.arr:#x}", flush=True)
    print(f"\n>>> LOAD A SHOT AND DRAG THE STICK NOW ({SECS}s window) <<<\n", flush=True)
    time.sleep(2)

    out = P.sh(f"sh /data/local/tmp/probesites.sh {TID} {SECS} {fetch:x} {aim:x}",
               timeout=SECS * 2 + 60)
    got = {}
    for line in out.splitlines():
        p = line.split()
        if len(p) == 4 and p[0] == "ADDR":
            got[int(p[1], 16)] = int(p[3])

    cf = got.get(fetch, -1)
    ca = got.get(aim, -1)
    print(f"{'address':>16} {'traps':>8}")
    print(f"{fetch:>#16x} {cf:>8}   CONTROL -- ball fetch")
    print(f"{aim:>#16x} {ca:>8}   AIM SETUP FUNCTION")

    print()
    if cf <= 0:
        print("CONTROL SILENT -- physics was not running, so neither number means")
        print("anything. The gate should have forced it; this needs investigating.")
    elif ca > 0:
        print(f"The aim function EXECUTES ({ca} traps). That is the path the subagent")
        print("found statically, confirmed at runtime.")
        print("\nNext: trap it with a wide register mask and read d8..d11 at entry --")
        print("per the disassembly those carry dirX/dirY and power. Write them and")
        print("the shot becomes ours.")
    else:
        print("The aim function did NOT fire, while physics provably ran.")
        print("So this build sets shots up elsewhere, or only on a release rather")
        print("than on the drag. Try releasing the stick during the next window.")

print("\nrestored by the Gate harness")