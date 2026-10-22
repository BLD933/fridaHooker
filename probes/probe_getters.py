"""Disassemble the four getters that answer the spin/velocity question.

    python3 probe_getters.py

The ball's PHYSICS class is at ball+0x00 (the resolver reads the class pointer from
the object's FIRST WORD).  That class has:

    velocity        impl 0x2c4997c (Ghidra 0x2d4997c)
    setVelocity:    impl 0x2c49968 (Ghidra 0x2d49968)
    spin            impl 0x2c49934 (Ghidra 0x2d49934)
    setSpin:        impl 0x2c49918 (Ghidra 0x2d49918)

These are the engine's OWN accessors.  A getter's `ldr d0, [x0, #imm]` names the
offset the engine reads -- that is the answer, and it cannot be argued with, because
it is the engine's own code saying where the field lives.

The same goes for the setters, which name the offset the engine WRITES, and for
`position`/`setPosition:`/`radius`/`mass`/`state`, which are the already-known
fields and therefore the CONTROLS: if a getter for a known field reads +0x20, then
a getter reading +0x48 is a real field and not a coincidence.

READ-ONLY.
"""
import os
import struct
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)

import predict_shot as P                       # noqa: E402
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

PKG = "com.miniclip.eightballpool"

# The implementations, as ENGINE OFFSETS, taken from the class's method list.
IMPLS = {
    "velocity":     0x2C4997C,
    "setVelocity:": 0x2C49968,
    "spin":         0x2C49934,
    "setSpin:":     0x2C49918,
    # CONTROLS -- the fields the project already believes in.
    "position":     0x2C4995C,
    "setPosition:": 0x2C49948,
    "radius":       0x2C499AC,
    "mass":         0x2C49994,
    "state":        None,      # resolved by name below
}

pid = int(P.sh(f"pidof {PKG}").split()[0])
base = P.engine_base(pid)
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
print(f"pid={pid}  base={base:#x}\n")

for name, off in IMPLS.items():
    if off is None:
        continue
    addr = base + off
    print(f"=== {name:14s} impl {addr:#x}  (engine offset {off:#x}, "
          f"Ghidra {off + 0x100000:#x}) ===")
    blob = P.read_mem(pid, addr, 0x40)
    if not blob:
        print("    UNREADABLE -- the read failed, not the method absent\n")
        continue
    for ins in md.disasm(blob, addr):
        print(f"    {ins.address:#x}  {ins.mnemonic:8s} {ins.op_str}")
        if ins.mnemonic in ("ret", "b"):
            break
    print()
