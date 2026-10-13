"""Hook the shot-setup function and read the aim inputs while a drag happens.

FUN_7888D06720 (file offset 0x3A93720) is the function that turns a shot setup into an
actual launch:

    fmul  d0, d10, d0     ; power * cos(angle)
    fmul  d1, d10, d1     ; power * sin(angle)
    fnmul d1, d9, d10     ; -dirY * power
    fdiv  d1, d1, d0      ; (-dirY*P)/cueRadius
    fdiv  d0, d2, d0      ; ( dirX*P)/cueRadius
    stp   d2, d1, [sp,#0x40]   ; the aim vector
    strb  w8, [x0,#0x18]       ; and the gate byte

All of that is STATIC analysis. Decoding proves the code exists; it does not prove this
build runs it, and five earlier Ghidra-found sites turned out to be dead on arrival
while a control fired 64 times. So the first job is liveness: trap it and see.

If it fires, the second job is reading its arguments. x1 is a pointer to the power and
x2 to the aim pair, per the call chain. If those move while a drag is in progress, the
aim has been located, and we can write them instead of dragging.

Read-only. Nothing is written to the game.
"""
import os
import struct
import sys
import time

sys.path.insert(0, "/home/bld/fridaHooker")
import predict_shot as P

GHIDRA_BASE = 0x7885273000
AIM_FN = 0x7888D06720          # file offset of FUN_7888d06720

# Two devices can be attached at once, and the other one has no root and no game. Pin
# the serial explicitly rather than letting adb fail with "more than one device".
SERIAL = os.environ.get("ADB_DEV", "R9YRB07CKZH")

TID = int(sys.argv[1]) if len(sys.argv) > 1 else 11246
pid = P.sh(f"pidof {P.PKG}").split()[0]
base = P.engine_base(pid)
delta = base - GHIDRA_BASE
target = AIM_FN + delta
print(f"pid={pid} base={base:#x} delta={delta:#x}")
print(f"aim function: file {AIM_FN:#x} -> live {target:#x}\n", flush=True)

if not P.sh(f"ls /proc/{pid}/task/{TID}").strip():
    raise SystemExit(f"tid {TID} is not in pid {pid} -- the game relaunched")

# x0..x7 plus d8..d11, which are the registers the disassembly reads
MASK = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 4) | (1 << 5) | (1 << 6) \
    | (1 << 7) | (1 << 8) | (1 << 9) | (1 << 10) | (1 << 11)

print("=== LIVENESS: does this build run it at all? ===\n", flush=True)
print(">>> DRAG THE STICK NOW (load a shot and hold) <<<\n", flush=True)

with P.Gate(pid, secs=400, verbose=False, tid=TID) as g:
    out = P.sh(f"timeout 45 /data/local/tmp/rdwatch {TID} {target:x} {MASK:#x} 40 6 2>&1",
               timeout=80)
    if "traps=" not in out:
        raise SystemExit("probe produced no output at all")
    n = int(out.split("traps=")[1].split()[0])
    print(f"traps in 40 s: {n}", flush=True)

    samples = []
    for line in out.splitlines():
        if "ip=" not in line:
            continue
        row = {}
        for k in ("x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"):
            if f"{k}=" in line:
                try:
                    row[k] = int(line.split(f"{k}=")[1].split()[0], 16)
                except ValueError:
                    pass
        if row:
            samples.append(row)

    if not samples:
        raise SystemExit("no register samples")

    print(f"\n{len(samples)} samples")
    for i, row in enumerate(samples):
        print(f"  sample {i}: " + "  ".join(f"{k}={row[k]:#x}"
                                           for k in sorted(row, key=lambda s: int(s[1:]))))

    print("\n=== reading the argument pointers as the disassembly describes ===")
    for i, row in enumerate(samples[:4]):
        x1 = row.get("x1")
        x2 = row.get("x2")
        if x1 and P.MIN_POS <= x1 <= P.MAX_POS:
            b = P.read_mem(pid, x1, 16)
            if b:
                a, c = struct.unpack("<dd", b)
                print(f"  sample {i}: *(x1) at {x1:#x} = ({a:.6f}, {c:.6f})")
        if x2 and P.MIN_POS <= x2 <= P.MAX_POS:
            b = P.read_mem(pid, x2, 16)
            if b:
                a, c = struct.unpack("<dd", b)
                print(f"  sample {i}: *(x2) at {x2:#x} = ({a:.6f}, {c:.6f})"
                      f"   magnitude {(a * a + c * c) ** 0.5:.6f}")

    if n == 0:
        print("\nZERO traps. The function is not executed by this build.")
        print("That would not be a surprise -- five other Ghidra-found sites were dead")
        print("on arrival -- and it would mean the aim is set up somewhere else.")
    else:
        print("\nIt fires. That is the aim path, and the next step is reading d8..d11")
        print("at entry: per the disassembly those carry dirX/dirY and power.")

print("\nrestored by the Gate harness")
print("read-only: nothing was written")