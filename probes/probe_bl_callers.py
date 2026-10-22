"""Find every caller of a known engine function, by scanning for BL to it.

    python3 probe_bl_callers.py 0x2c49968
    python3 probe_bl_callers.py 0x2c49968 --disasm

WHAT IT DOES.  The engine's own accessors are known by their implementation
addresses -- `setVelocity:` at engine offset 0x2c49968, `setSpin:` at 0x2c49918,
`setState:` at 0x2c47fb8.  The callers of those are the code that actually drives
the game, and they are the only way to find the shot-release path without guessing.

THE METHOD.  A direct call is `BL #imm26`, and imm26 is (target - pc) / 4, a SIGNED
21-bit field in units of instructions.  So for a candidate pc, the expected word is
`0x94000000 | ((target - pc) >> 2) & 0x03FFFFFF`.  The scan is one pass over the
66 MB code mapping with a 4-byte-stride comparison -- no disassembly, no adb round
trip per candidate.

THE ADDR IS AN ENGINE OFFSET, not a Ghidra address.  Ghidra address = engine offset
+ 0x100000.

READ-ONLY.
"""
import argparse
import os
import struct
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)

import predict_shot as P                       # noqa: E402
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

PKG = "com.miniclip.eightballpool"


def log(m):
    print(m, flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("target", help="engine offset of the target function, hex")
    ap.add_argument("--disasm", action="store_true",
                    help="disassemble a window around each caller")
    ap.add_argument("--context", type=int, default=0x30)
    args = ap.parse_args()

    target_off = int(args.target, 16)
    pid = int(P.sh(f"pidof {PKG}").split()[0])
    base = P.engine_base(pid)

    maps = P.sh(f"cat /proc/{pid}/maps")
    lo = hi = None
    for line in maps.splitlines():
        p = line.split()
        if len(p) < 2 or "x" not in p[1]:
            continue
        a, b = (int(x, 16) for x in p[0].split("-"))
        if a <= base + 0x3A941D0 < b:
            lo, hi = a, b
            break
    if lo is None:
        raise SystemExit("the engine's code mapping was not found")

    code = P.read_mem(pid, lo, hi - lo)
    if not code or len(code) < hi - lo:
        raise SystemExit("the code mapping did not come back")
    log(f"pid={pid}  base={base:#x}  code {lo:#x}..{hi:#x} ({len(code)} bytes)")

    target = base + target_off
    log(f"looking for BL to {target:#x}  (engine offset {target_off:#x}, "
        f"Ghidra {target_off + 0x100000:#x})")

    # One pass over the code, 4 bytes at a time.  The BL's imm26 is relative, so the
    # word depends on the pc -- which means a plain bytes.find cannot be used, and the
    # loop has to compute the expected word per candidate.
    hits = []
    for off in range(0, len(code) - 4, 4):
        w = struct.unpack_from("<I", code, off)[0]
        if (w & 0xFC000000) != 0x94000000:
            continue
        imm = w & 0x03FFFFFF
        if imm & (1 << 25):
            imm -= 1 << 26
        pc = lo + off
        if pc + (imm << 2) == target:
            hits.append(pc)
    log(f"{len(hits)} caller(s)")

    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    for pc in hits:
        log(f"\n--- {pc:#x}  (engine offset {pc - base:#x}, "
            f"Ghidra {pc - base + 0x100000:#x}) ---")
        if not args.disasm:
            continue
        start = pc - args.context
        blob = P.read_mem(pid, start, args.context * 3)
        if not blob:
            continue
        for ins in md.disasm(blob, start):
            mark = "   <<<<" if ins.address == pc else ""
            log(f"    {ins.address:#x}  {ins.mnemonic:8s} {ins.op_str}{mark}")
            if ins.address > pc + args.context:
                break


if __name__ == "__main__":
    main()
