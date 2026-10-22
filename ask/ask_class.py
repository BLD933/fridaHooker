"""The ball's engine instance and the CLASS POINTER behind it.

ball + 0x18 is a per-ball engine object. Its FIRST WORD is a class pointer shared by
all sixteen balls -- the type descriptor the resolver walks (its +0x40 is the lookup
cache, its +0x38 the child table, its +8 the parent link).

Two things this script is for:

  1. Printing the class pointer's address in the ENGINE'S OWN ADDRESS SPACE, and in
     the Ghidra image's space. Ghidra's address for this build is the runtime offset
     plus 0x100000 -- the same half-digit mistake that put 0x3c482cc in an earlier
     version of CRASH-LOCATED.md is the reason to compute it rather than assume it.

  2. Printing the instance's SIZE, which is what a fresh instance needs: the
     allocator's chunk header sits 8 bytes BELOW the instance, so the chunk's size
     word is at instance - 8 and the block runs from there to the next chunk.

READ-ONLY. The gate is held only for the array capture and released immediately.
"""
import os
import struct
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)
import predict_shot as P

pid = int(P.sh(f"pidof {P.PKG}").split()[0])
base = P.engine_base(pid)
step, fetch = P.find_step_and_fetch(pid, base)
P.PHYS_TID, hits = P.pick_physics_tid(pid, base, step)
print(f"pid={pid}  tid={P.PHYS_TID}  base={base:#x}")

out = P.sh(f"timeout 20 /data/local/tmp/rdwatch {P.PHYS_TID} {step:x} {(1 << 1):#x} 15 1 2>&1",
           timeout=40)
X22 = None
for line in out.splitlines():
    if "x1=" in line:
        X22 = int(line.split("x1=")[1].split()[0], 16)
        break
if X22 is None:
    raise SystemExit("the step did not trap -- cannot locate x22")

saved_flag = P.read_mem(pid, X22, 1)
saved_dt = P.read_mem(pid, X22 + 8, 8)
try:
    P.root(f"nohup /data/local/tmp/holdbyte {pid} {X22:X} 01 120 "
           f">/data/local/tmp/hold.out 2>&1 &")
    time.sleep(1.2)
    if P.read_mem(pid, X22, 1)[0] != 1:
        raise SystemExit("the flag did not stick -- aborting")
    out2 = P.sh(f"timeout 25 /data/local/tmp/rdwatch {P.PHYS_TID} {fetch:x} {(1 << 8):#x} 15 1 2>&1",
                timeout=45)
    arr, _, traps = P.parse_probe(out2)
    if not arr:
        raise SystemExit("no array -- the body did not run")
    balls = P.snapshot(pid, arr)

    print(f"\n{'ball':>4}  {'instance':>18}  {'class ptr':>18}  class offset")
    classes = {}
    for p, blob, b in balls:
        inst = struct.unpack_from("<Q", blob, 0x18)[0]
        if not inst:
            print(f"{b['id']:>4}  {inst:#018x}  (no instance)")
            continue
        cls = struct.unpack("<Q", P.read_mem(pid, inst, 8))[0]
        off = cls - base
        classes.setdefault(cls, []).append(b["id"])
        print(f"{b['id']:>4}  {inst:#018x}  {cls:#018x}  {off:#x}")

    print()
    for cls, ids in classes.items():
        off = cls - base
        print(f"class pointer {cls:#x}")
        print(f"  engine offset      {off:#x}")
        print(f"  GHIDRA address     {off + 0x100000:#x}   (runtime offset + 0x100000)")
        print(f"  shared by balls    {sorted(ids)}")

    # The instance's chunk header: glibc puts the size word 8 bytes BELOW the user
    # pointer, and the low 3 bits of a size word carry the flags.
    p, blob, b = balls[0]
    inst = struct.unpack_from("<Q", blob, 0x18)[0]
    hdr = P.read_mem(pid, inst - 16, 16)
    print(f"\nthe instance {inst:#x} and its chunk header")
    for i in range(0, 16, 8):
        v = struct.unpack_from("<Q", hdr, i)[0]
        print(f"  {inst - 16 + i:#x}  {v:#018x}")
    size_word = struct.unpack_from("<Q", hdr, 8)[0]
    print(f"  size word {size_word:#x}  -> block size {size_word & ~7:#x} "
          f"({(size_word & ~7) // 8} words)")
finally:
    P.sh("pkill -9 -f holdbyte")
    time.sleep(0.5)
    P.write_mem(pid, X22, saved_flag)
    P.write_mem(pid, X22 + 8, saved_dt)
    print("\nrestored the flag and the dt")
