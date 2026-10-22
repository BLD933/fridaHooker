"""Find every place in the engine that dispatches `spin` or `setSpin:`.

    python3 probe_spin_callers.py

THE QUESTION.  The integrator -- the function that actually moves the balls -- dispatches
seventeen selectors and `spin` is NOT one of them.  `isMovingOrSpinning` reads +0x48 and
+0x50, but only as a threshold test, and it never hands the value to the integrator.

So the spin is turned into a VELOCITY somewhere upstream, by a function this project has
never looked at.  That function is the real shot input: it is where (aim, power, spin)
become the velocity the integrator reads.  Finding it is worth more than any further
measurement of the ball's fields.

THE METHOD.  A dispatch is an `adrp x1, #page` + `add x1, x1, #off` pair, where
page+off is the address of a SELREF -- a pointer slot holding the address of the selector
STRING.  The `spin` selref is at base+0x1B22DE8, and its string is 'spin'.

So: find every adrp in the engine's 66MB of .text that lands on the selref's PAGE, and
report the ones whose paired add names the spin selref's offset.  Each hit is a caller,
and each caller's address is a function that can be disassembled.

This is a BYTE SCAN, not a disassembly, and that matters: capstone on 16.5 million
instructions takes minutes, while the filter below is a handful of `bytes.find` calls.
The ADRP encoding is fixed enough to filter on: bits[4:0] = Rd, bits[28:24] = 10000,
bit[31] = 1.  With Rd = x1 the low byte is one of eight values, and `bytes.find` over
the whole 66MB for each of them is fast.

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

# The selref slot for `spin`, as a RUNTIME OFFSET from the engine base.  It is
# resolved live below, because the selref lives in a DATA mapping whose offset
# from the code base is nothing like a code offset -- and a wrong page makes the
# scan report zero callers, which reads as "the engine never reads the spin".
SELREF_OFFS = {
    "spin": 0x4EC6DE8 - 0x100000,
    "setSpin:": 0x4EC6EC8 - 0x100000 - 0x40,   # the neighbouring slot
    "velocity": 0x4EC6E38 - 0x100000,
    "setVelocity:": 0x4EC6EC8 - 0x100000,
}


def log(m):
    print(m, flush=True)


def main():
    pid = int(P.sh(f"pidof {PKG}").split()[0])
    base = P.engine_base(pid)

    # the code mapping: the one the engine's code lives in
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
    log(f"pid={pid}  base={base:#x}")
    log(f"code mapping {lo:#x}..{hi:#x}  ({(hi - lo) // 1024 // 1024} MB)")

    blob = P.read_mem(pid, lo, hi - lo)
    if not blob or len(blob) < hi - lo:
        raise SystemExit(f"could not read the code mapping "
                         f"({len(blob) if blob else 0} of {hi - lo} bytes)")
    log(f"read {len(blob)} bytes")

    # ---- resolve the selrefs live ----------------------------------------
    # A selref slot holds a POINTER to the selector string.  The slot's address is
    # what the code names; the string is what identifies it.  Both are read from
    # the running process, because the selref table lives in a data mapping and
    # its offset from the code base is not a code offset.
    srefs = {}
    for nm, off in SELREF_OFFS.items():
        a = base + off
        b = P.read_mem(pid, a, 8)
        if not b or len(b) < 8:
            log(f"  the {nm} selref at {a:#x} is UNREADABLE")
            continue
        ptr = struct.unpack("<Q", b)[0]
        s = P.read_mem(pid, ptr, 40)
        real = s.split(b"\x00")[0].decode(errors="replace") if s else "?"
        srefs[a] = (nm, real)
        log(f"  selref {nm:14s} {a:#x} -> {ptr:#x} -> {real!r}")
    if not srefs:
        raise SystemExit("no selref could be resolved")

    pages = {a & ~0xFFF for a in srefs}
    target_page = min(pages)
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    # ---- every adrp that lands on the selref page -------------------------
    cands = []
    for lowbyte in (0x01, 0x21, 0x41, 0x61, 0x81, 0xA1, 0xC1, 0xE1):
        i = blob.find(bytes([lowbyte]))
        while i >= 0:
            if i + 4 <= len(blob):
                w = struct.unpack_from("<I", blob, i)[0]
                if (w >> 31) & 1 and ((w >> 24) & 0x1F) == 0x10 and (w & 0x1F) == 1:
                    pc = lo + i
                    immhi = (w >> 5) & 0x7FFFF
                    immlo = (w >> 29) & 0x3
                    imm = (immhi << 2) | immlo
                    if imm & (1 << 20):
                        imm -= 1 << 21
                    page = (pc & ~0xFFF) + (imm << 12)
                    if page in pages:
                        cands.append(i)
            i = blob.find(bytes([lowbyte]), i + 1)
    cands.sort()
    log(f"\n{len(cands)} adrp instructions land on the selref pages "
        + ", ".join(hex(p) for p in sorted(pages)))

    # ---- the paired add names the selref ----------------------------------
    # The selref table is ONE page of slots, so every slot is read in one go and
    # the add's immediate is looked up in that table.  One read, not one per
    # candidate: a read per candidate is what made the first version time out.
    hits = []
    for page in sorted(pages):
        tab = P.read_mem(pid, page, 0x1000)
        if not tab or len(tab) < 0x1000:
            continue
        for i in cands:
            if i + 8 > len(blob):
                continue
            w = struct.unpack_from("<I", blob, i + 4)[0]
            # add x1, x1, #imm12  ->  0x91000000 | imm12<<10 | (1<<5) | 1
            if (w & 0xFF80001F) != 0x91000001 or not ((w >> 10) & 0xFFF):
                continue
            off = (w >> 10) & 0xFFF
            sref = page + off
            if sref - page + 8 > len(tab):
                continue
            ptr = struct.unpack_from("<Q", tab, sref - page)[0]
            s = P.read_mem(pid, ptr, 40)
            nm = s.split(b"\x00")[0].decode(errors="replace") if s else "?"
            hits.append((lo + i, sref, nm, off))
    log(f"{len(hits)} dispatches on that page:")
    tally = {}
    for at, sref, nm, off in hits:
        tally.setdefault(nm, []).append((at, sref))
    for nm, lst in sorted(tally.items(), key=lambda kv: -len(kv[1])):
        print(f"  {nm:26s} x{len(lst)}")
        for at, sref in lst:
            print(f"      {at:#x}   selref {sref:#x}   (engine offset {at - base:#x}, "
                  f"Ghidra {at - base + 0x100000:#x})")

    # ---- the spin callers, disassembled -----------------------------------
    spin = [(at, sref) for at, sref, nm, off in hits if nm == "spin"]
    if not spin:
        log("\nNO CALLER DISPATCHES `spin` -- the spin is never READ by the engine.")
        return
    log(f"\n=== the {len(spin)} call(s) that dispatch `spin` ===")
    for at, sref in spin:
        log(f"\n--- at {at:#x} (engine offset {at - base:#x}) ---")
        start = at - 0x40
        code = P.read_mem(pid, start, 0x100)
        if not code:
            continue
        for ins in md.disasm(code, start):
            mark = "  <<<<" if ins.address == at else ""
            log(f"    {ins.address:#x}  {ins.mnemonic:8s} {ins.op_str}{mark}")
            if ins.address > at + 0x40:
                break


if __name__ == "__main__":
    main()
