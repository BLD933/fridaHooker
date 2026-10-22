"""Disassemble the LIVE integrator and find which register holds what.

The Ghidra dump and the live process disagree.  Ghidra's FUN_03b941d0 has the
signature (out, param_2, param_3, dt_ptr, flags) and uses param_3 for the ball
(`*(int *)(param_3 + 0xa4)` is the state) and param_2 for the table.  The live
instruction stream at the same offset says:

    0x77cb714f88  mov  x0, x20
    0x77cb714f8c  mov  x1, x26
    0x77cb714f90  bl   IntegrateBall

x26 is the BALL -- it was just loaded by `ldr x26, [x8, x27, lsl #3]`.  So in the
live build x1 is the ball, while Ghidra's decompile puts the ball in param_3 (x2).
One of them is wrong, and everything downstream -- which object owns velocity,
where spin lives -- depends on which.

So: read the live bytes and find the instruction that reads the STATE, which is
unambiguous (offset 0xa4 in the ball struct).  Whichever register it reads from
IS the ball.

The state read is `ldr w?, [x?, #0xa4]`, and the ball TYPE is `+0xa0`.  Both are
offsets nothing else in the function uses.

READ-ONLY.
"""
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)

import predict_shot as P                       # noqa: E402
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

INTEGRATE_OFF = 0x3A941D0
CALLSITE_OFF = 0x3A94F80
STEP_OFF = 0x3A94DD4

pid = int(P.sh(f"pidof {P.PKG}").split()[0])
base = P.engine_base(pid)
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
md.detail = True

print(f"pid={pid}  base={base:#x}\n")


def dis(off, count, label):
    print(f"=== {label}  (engine offset {off:#x}, runtime {base + off:#x}) ===")
    blob = P.read_mem(pid, base + off, 0x900)
    if not blob:
        print("  UNREADABLE\n")
        return []
    out = []
    for ins in md.disasm(blob, base + off):
        out.append(ins)
        if len(out) >= count:
            break
    return out


# ---- the integrator: find the reads of the ball struct's own offsets ----
print("=== the live integrator: every instruction naming a ball-struct offset ===")
ins = dis(INTEGRATE_OFF, 400, "IntegrateBall")
STRUCT_OFFS = {0x10: "halfwidth", 0x18: "instance", 0x20: "pos_x", 0x28: "pos_y",
                0x30: "vel_x", 0x38: "vel_y", 0x40: "radius", 0x48: "spin?",
                0x50: "spin?+1", 0x58: "spin?+2", 0x70: "path_len",
                0xA0: "ball_type", 0xA4: "state", 0xA8: "ball_index"}
for i in ins:
    op = i.op_str
    for off, name in STRUCT_OFFS.items():
        if f"#0x{off:x}]" in op or f"#{off}]" in op:
            print(f"  {i.address:#x}  {i.mnemonic:8s} {op:38s}   <- {name} (+{off:#x})")
            break

print("\n=== the call site's register setup ===")
for i in dis(CALLSITE_OFF, 12, "just before the call"):
    print(f"  {i.address:#x}  {i.mnemonic:8s} {i.op_str}")

print("\n=== the step's prologue: which register holds the step's arguments ===")
for i in dis(STEP_OFF, 22, "the step's prologue"):
    print(f"  {i.address:#x}  {i.mnemonic:8s} {i.op_str}")
