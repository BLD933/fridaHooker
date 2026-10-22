"""Name the selectors in a window of engine code.

    python3 probe_selref_names.py 0x3072140 0x3072440
    python3 probe_selref_names.py --func 0x30721a4      # one dispatch, with context

WHAT IT DOES.  The engine dispatches on selectors, and each dispatch is
`adrp x1, #page` + `add x1, x1, #off`, where page+off is a SELREF -- a pointer slot
holding the address of the selector STRING.  Naming a function's selectors turns a
wall of `bl #0x...` into a wall of `setAimAngle:` / `setPower:` / `setSpin:`, which is
the difference between a disassembly and an explanation.

THE SELREF TABLE IS NOT ONE PAGE.  The physics code uses the page at 0x77d18a2000 and
the shot code uses 0x77d1205000, so the table is several pages and the page has to come
from each adrp rather than being assumed.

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
    ap.add_argument("lo", nargs="?", help="engine offset, hex, of the start")
    ap.add_argument("hi", nargs="?", help="engine offset, hex, of the end")
    ap.add_argument("--func", help="engine offset of one dispatch to annotate")
    args = ap.parse_args()

    pid = int(P.sh(f"pidof {PKG}").split()[0])
    base = P.engine_base(pid)

    if args.func:
        lo_off = int(args.func, 16) - 0x60
        hi_off = int(args.func, 16) + 0x80
    else:
        lo_off = int(args.lo, 16)
        hi_off = int(args.hi, 16)

    lo = base + lo_off
    hi = base + hi_off
    blob = P.read_mem(pid, lo, hi - lo)
    if not blob:
        raise SystemExit("the code did not come back")
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    ins = list(md.disasm(blob, lo))

    # Collect the selref slots the window names, then name them in ONE pass.
    #
    # THE ADRP IMMEDIATE, decoded from the 32-bit WORD and not from the bytes.  The
    # ADRP immediate is immhi = bits[23:5] and immlo = bits[30:29], which straddle
    # FOUR bytes; reading it out of `ins.bytes` the obvious way silently produces a
    # different page, and every slot then resolves to garbage.  The census
    # (probe_selref_census.py) decodes it from the word and gets the right answer.
    def adrp_page(a):
        w = struct.unpack_from("<I", blob, a.address - lo)[0]
        imm = (((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 0x3)
        if imm & (1 << 20):
            imm -= 1 << 21
        return (a.address & ~0xFFF) + (imm << 12)

    slots = set()
    for i, a in enumerate(ins[:-1]):
        if a.mnemonic == "adrp" and a.op_str.startswith("x1,"):
            page = adrp_page(a)
            b = ins[i + 1]
            if b.mnemonic == "add" and b.op_str.startswith("x1, x1,"):
                slots.add(page + int(b.op_str.split("#")[1], 16))
    log(f"{len(slots)} selref slots named by this window")

    names = {}
    for slot in sorted(slots):
        b = P.read_mem(pid, slot, 8)
        if not b or len(b) < 8:
            continue
        ptr = struct.unpack("<Q", b)[0]
        s = P.read_mem(pid, ptr, 48)
        nm = s.split(b"\x00")[0].decode(errors="replace") if s else f"<{ptr:#x}>"
        names[slot] = nm

    log("")
    for idx, i in enumerate(ins):
        mark = ""
        if i.mnemonic == "adrp" and i.op_str.startswith("x1,"):
            page = adrp_page(i)
            b = ins[idx + 1] if idx + 1 < len(ins) else None
            if b is not None and b.mnemonic == "add" and b.op_str.startswith("x1, x1,"):
                slot = page + int(b.op_str.split("#")[1], 16)
                nm = names.get(slot)
                if nm:
                    mark = f"    <- {nm}"
        log(f"  {i.address:#x}  {i.mnemonic:8s} {i.op_str}{mark}")


if __name__ == "__main__":
    main()
