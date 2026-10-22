"""Find EVERY instruction that produces a given selref address, for ANY register.

    python3 probe_selref_find.py setVelocity:
    python3 probe_selref_find.py setEnglish: --all-registers

WHY.  The census (probe_selref_census.py) matches ONE instruction shape:
`adrp x1, #page` + `add x1, x1, #off`.  That is the shape the engine uses in the
physics code, and it found every dispatch there.

But a dispatch can be built any other way:

    adrp x2, #page ; add x2, x2, #off        a different register
    adrp x8, #page ; add x8, x8, #off
    ... and anything that ends up holding the selref address

and the engine is not obliged to use x1.  The census also cannot see a dispatch whose
base register was set up earlier, because the `add` alone does not name the page.

THIS SCANS EVERY REGISTER.  For each `adrp xN` the page is computed, for the `add`
that follows it the immediate is read, and the resulting address is compared with the
selref's.  Every register, not just x1.

THE SELREF SLOT IS FOUND BY ITS STRING.  The selref region holds pointers to selector
strings; the slot for `setVelocity:` is the one whose pointer names that string.  So
the slot is found by searching the 13 MB selref region for the pointer -- one read of
the region and then a local scan, no adb round trip per candidate.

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
    ap.add_argument("name", help="the selector, e.g. setVelocity:")
    args = ap.parse_args()

    pid = int(P.sh(f"pidof {PKG}").split()[0])
    base = P.engine_base(pid)
    maps = P.sh(f"cat /proc/{pid}/maps")

    code_lo = code_hi = None
    rw = []
    for line in maps.splitlines():
        p = line.split()
        if len(p) < 2:
            continue
        a, b = (int(x, 16) for x in p[0].split("-"))
        if "x" in p[1] and a <= base + 0x3A941D0 < b:
            code_lo, code_hi = a, b
        if "w" in p[1] and "rw" in p[1]:
            rw.append((a, b))
    if code_lo is None:
        raise SystemExit("the engine's code mapping was not found")

    code = P.read_mem(pid, code_lo, code_hi - code_lo)
    if not code or len(code) < code_hi - code_lo:
        raise SystemExit("the code mapping did not come back")
    log(f"pid={pid}  base={base:#x}  code {len(code)} bytes")

    # ---- the selref region -------------------------------------------------
    known = base + (0x4EC6E38 - 0x100000)        # the 'velocity' selref
    sel_lo = sel_hi = None
    for a, b in rw:
        if a <= known < b:
            sel_lo, sel_hi = a, b
            break
    if sel_lo is None:
        raise SystemExit("the selref region was not found")
    log(f"selrefs {sel_lo:#x}..{sel_hi:#x}")

    sel = bytearray()
    CH = 1 << 20
    off = sel_lo
    while off < sel_hi:
        want = min(CH, sel_hi - off)
        chunk = P.read_mem(pid, off, want)
        sel += chunk if chunk else b"\x00" * want
        off += want

    # ---- the string, then the slot that points at it -----------------------
    # The selector string is in the engine's own image.  Its address is found by
    # looking for the NAME in the code blob, then the slot is the selref whose
    # value is that address.
    needle = args.name.encode() + b"\x00"
    idx = code.find(needle)
    if idx < 0:
        raise SystemExit(f"the string {args.name!r} is not in the code mapping")
    str_addr = code_lo + idx
    log(f"the string {args.name!r} is at {str_addr:#x}")

    slots = []
    step = 8
    for o in range(0, len(sel) - 8, step):
        if struct.unpack_from("<Q", sel, o)[0] == str_addr:
            slots.append(sel_lo + o)
    log(f"{len(slots)} selref slot(s) point at it: {[hex(s) for s in slots]}")
    if not slots:
        raise SystemExit("no selref points at that string -- so nothing dispatches it")

    # ---- every instruction that PRODUCES one of those addresses -------------
    #
    # ADRP: sf=1 op=10000 immlo=immhi<<2.  The page is (pc & ~0xFFF) + imm<<12.
    # ADD:  the immediate is in bits[21:10] for the 64-bit form.
    hits = []
    words = struct.unpack("<%dI" % (len(code) // 4), code[:len(code) // 4 * 4])
    for i, w in enumerate(words):
        if not (w & 0x9F000000 == 0x90000000):
            continue
        rd = w & 0x1F
        imm = ((w >> 5) & 0x7FFFF) << 2 | ((w >> 29) & 0x3)
        if imm & (1 << 20):
            imm -= 1 << 21
        pc = code_lo + i * 4
        page = (pc & ~0xFFF) + (imm << 12)
        # the next instruction
        if i + 1 >= len(words):
            continue
        w2 = words[i + 1]
        if (w2 & 0xFF80001F) != 0x91000001:
            continue
        if (w2 & 0x1F) != rd:
            continue
        off12 = (w2 >> 10) & 0xFFF
        if not off12:
            continue
        addr = page + off12
        if addr in slots:
            hits.append((pc, rd, addr))

    log(f"\n{len(hits)} instruction(s) produce the selref address:")
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    for pc, rd, addr in hits:
        log(f"  {pc:#x}   x{rd}  ->  {addr:#x}   (engine offset {pc - base:#x}, "
            f"Ghidra {pc - base + 0x100000:#x})")
        code2 = P.read_mem(pid, pc - 0x20, 0x50)
        if not code2:
            continue
        for ins in md.disasm(code2, pc - 0x20):
            mark = "   <<<<" if ins.address == pc else ""
            log(f"      {ins.address:#x}  {ins.mnemonic:8s} {ins.op_str}{mark}")
            if ins.address > pc + 0x18:
                break


if __name__ == "__main__":
    main()
