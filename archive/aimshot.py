"""Re-test the aim function with an actual shot fired, not just a drag.

aimlive.py returned control=32, aim=0. Two explanations, and this separates them:
the function may run only on RELEASE rather than on the drag, or it may be dead code
in this build.

Firing a real shot covers both. If the aim function still shows zero with the shot
actually taken, it is not this build's setup path.

Read-only apart from holding the gate.
"""
import sys, time
sys.path.insert(0, "/home/bld/fridaHooker")
import predict_shot as P

GHIDRA_BASE = 0x7885273000
AIM_FN = 0x7888D06720
FETCH = 0x7888D07F50
TID = int(sys.argv[1]) if len(sys.argv) > 1 else 11246
SECS = int(sys.argv[2]) if len(sys.argv) > 2 else 45

pid = P.sh(f"pidof {P.PKG}").split()[0]
base = P.engine_base(pid)
delta = base - GHIDRA_BASE
aim, fetch = AIM_FN + delta, FETCH + delta
print(f"pid={pid} delta={delta:#x}  aim={aim:#x} fetch={fetch:#x}", flush=True)

with P.Gate(pid, secs=SECS + 200, verbose=False, tid=TID) as g:
    print(f"gate open, array {g.arr:#x}", flush=True)
    print(f"\n>>> FIRE A REAL SHOT NOW ({SECS}s window) <<<\n", flush=True)
    time.sleep(2)
    out = P.sh(f"sh /data/local/tmp/probesites.sh {TID} {SECS} {fetch:x} {aim:x}",
               timeout=SECS * 2 + 60)
    got = {}
    for line in out.splitlines():
        p = line.split()
        if len(p) == 4 and p[0] == "ADDR":
            got[int(p[1], 16)] = int(p[3])
    cf, ca = got.get(fetch, -1), got.get(aim, -1)
    print(f"  control {fetch:#x}: {cf}")
    print(f"  aim     {aim:#x}: {ca}")
    if cf > 0 and ca == 0:
        print("\nAim function is dead in this build even with a real shot.")
        print("The static find is real code, but not this game's shot path.")
    elif ca > 0:
        print(f"\nAim function EXECUTES on a real shot ({ca} traps).")
print("\nrestored by the Gate harness")
