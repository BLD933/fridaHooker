"""Is BALL_VEL really at +0x30? Trap the READS, not the writes.

Five double-stores to +0x30 were found by Ghidra and all five were dead on arrival:
the control (the ball fetch) fired 64 times while every candidate fired 0. Decoding
proves a field is written by SOME code; only a trap says whether THIS build runs it.

So test the field from the other side. If the integrator reads a ball's velocity, it must
load a double from that ball's +0x30. Probe a spread of the 40+ `ldr d0, [x20, #0x30]`
sites Ghidra reported, clustered around 0x78889b..-0x7888a4.

  a read site fires  -> +0x30 IS the velocity field, and this is the exact instruction
                        that reads it. Follow it to see who supplies the value.
  no read fires      -> +0x30 is NOT velocity. Every conclusion built on it is wrong,
                        and that would explain a week of writes being discarded in 3 ms.

Read-only. The control proves the method.
"""
import sys
import time

sys.path.insert(0, "/home/bld/fridaHooker")
import predict_shot as P

TID = int(sys.argv[1]) if len(sys.argv) > 1 else 16774
FETCH = 0x7888D07F50

READS = [
    0x78889B8E34,   # same function FUN_78889b8d48 as the dead write 0x...8e48
    0x78889B782C,
    0x78889B7F40,
    0x78889BC43C,
    0x78889C17FC,
    0x78889E2A88,
    0x78889F3B0C,
    0x7888A0A98C,
    0x7888A15FF8,
    0x7888A2B050,
    0x7888A348A0,
    0x7888A41D88,
]

pid = P.sh(f"pidof {P.PKG}").split()[0]
base = P.engine_base(pid)
print(f"pid={pid} tid={TID} base={base:#x}", flush=True)
if not P.sh(f"ls /proc/{pid}/task/{TID}").strip():
    raise SystemExit(f"tid {TID} gone -- the game relaunched")

alladdrs = [FETCH] + READS

with P.Gate(pid, secs=500, verbose=False) as g:
    print(f"gate open, array {g.arr:#x}", flush=True)
    print(">>> FIRE A SHOT NOW <<<\n", flush=True)
    time.sleep(3)

    args = " ".join(hex(a) for a in alladdrs)
    out = P.sh(f"sh /data/local/tmp/probesites.sh {TID} 7 {args}",
               timeout=len(alladdrs) * 13 + 40)

    got = {}
    for line in out.splitlines():
        p = line.split()
        if len(p) == 4 and p[0] == "ADDR":
            got[int(p[1], 16)] = int(p[3])

    ctrl = got.get(FETCH, -1)
    print(f"{'address':>14} {'traps':>7}")
    print(f"{FETCH:>#14x} {ctrl:>7}   CONTROL (ball fetch)")
    for a in READS:
        print(f"{a:>#14x} {got.get(a, -1):>7}")

    live = [a for a in READS if got.get(a, -1) > 0]

    print()
    if ctrl <= 0:
        print("CONTROL SILENT -- the integrator did not run; results are meaningless.")
    elif live:
        print(f"{len(live)} of {len(READS)} +0x30 READ sites fire:")
        for a in live:
            print(f"  {a:#x}")
        print("\n+0x30 IS read as a velocity. Trap one of these with a wide register")
        print("mask and read the ball it loads from -- that ball is the one being")
        print("launched, and the registers at the trap are the shot's actual inputs.")
    else:
        print(f"NOT ONE of {len(READS)} read sites fires, while the control fired {ctrl}")
        print("times. The integrator never loads a double from +0x30.")
        print()
        print("So +0x30 is NOT the velocity field. Every write this project has made to")
        print("'velocity' went to some other double -- which is why they were all")
        print("discarded within 3 ms. The field has to be re-derived from what actually")
        print("moves during a real shot, not from the struct offsets guessed at the start.")

print("\nrestored by the Gate harness")