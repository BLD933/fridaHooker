"""Census EVERY selector the engine dispatches, and find who touches the spin.

    python3 probe_selref_census.py [--name spin] [--name setSpin:]

THE QUESTION.  The integrator -- the function that moves the balls -- dispatches
seventeen selectors, and `spin` is NOT one of them.  `isMovingOrSpinning` reads +0x48
and +0x50, but only as a threshold test.  So the spin is turned into a VELOCITY
somewhere upstream, by a function this project has never looked at.  That function is
the real shot input: it is where (aim, power, spin) become the velocity the integrator
reads.

THE METHOD.  A dispatch is `adrp x1, #page` + `add x1, x1, #off`, where page+off is
the address of a SELREF -- a pointer slot holding the address of the selector STRING.
The selref table is a 16MB rw region; the strings are in the 66MB code mapping.

So the census is entirely LOCAL once two regions are in hand:

  1. the code mapping, scanned for every `adrp x1` whose page lands in the selref
     region -- a byte scan, not a disassembly, because 16.5M instructions take minutes
     while `bytes.find` takes seconds;
  2. the selref region, read once, giving every slot's string pointer;
  3. the string pointers resolved against the code blob already in memory.

No adb round trip per selector: the first version made one, and it timed out.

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
    ap.add_argument("--name", action="append", default=[],
                    help="only report callers of this selector (repeatable)")
    args = ap.parse_args()

    pid = int(P.sh(f"pidof {PKG}").split()[0])
    base = P.engine_base(pid)
    maps = P.sh(f"cat /proc/{pid}/maps")

    # ---- the regions ------------------------------------------------------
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
            rw.append((a, b, line))
    if code_lo is None:
        raise SystemExit("the engine's code mapping was not found")
    log(f"pid={pid}  base={base:#x}")
    log(f"code      {code_lo:#x}..{code_hi:#x}  ({(code_hi - code_lo) // 1024 // 1024} MB)")

    # The selref region is the writable mapping that contains the known selrefs.
    known = base + (0x4EC6E38 - 0x100000)          # 'velocity'
    sel_lo = sel_hi = None
    for a, b, line in rw:
        if a <= known < b:
            sel_lo, sel_hi = a, b
            break
    if sel_lo is None:
        raise SystemExit("the selref region was not found")
    log(f"selrefs   {sel_lo:#x}..{sel_hi:#x}  ({(sel_hi - sel_lo) // 1024 // 1024} MB)")

    code = P.read_mem(pid, code_lo, code_hi - code_lo)
    if not code or len(code) < code_hi - code_lo:
        raise SystemExit("the code mapping did not come back")
    log(f"read {len(code)} bytes of code")

    sel = bytearray()
    CH = 1 << 20
    off = sel_lo
    while off < sel_hi:
        want = min(CH, sel_hi - off)
        chunk = P.read_mem(pid, off, want)
        sel += chunk if chunk else b"\x00" * want
        off += want
    log(f"read {len(sel)} bytes of selrefs")

    # ---- every adrp that lands in the selref region -----------------------
    cands = []
    for lowbyte in (0x01, 0x21, 0x41, 0x61, 0x81, 0xA1, 0xC1, 0xE1):
        i = code.find(bytes([lowbyte]))
        while i >= 0:
            if i + 4 <= len(code):
                w = struct.unpack_from("<I", code, i)[0]
                if (w >> 31) & 1 and ((w >> 24) & 0x1F) == 0x10 and (w & 0x1F) == 1:
                    pc = code_lo + i
                    imm = (((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 0x3)
                    if imm & (1 << 20):
                        imm -= 1 << 21
                    page = (pc & ~0xFFF) + (imm << 12)
                    if sel_lo <= page < sel_hi:
                        # THE PAGE GOES IN THE LIST.  Recomputing it from the ADD word
                        # -- which is what the first version did -- makes the slot a
                        # random address, so the census reports garbage names and drops
                        # the real ones.
                        cands.append((i, page))
            i = code.find(bytes([lowbyte]), i + 1)
    cands.sort()
    log(f"\n{len(cands)} adrp instructions land in the selref region")

    # ---- the paired add gives the slot; the slot gives the name -----------
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

    def name_of(ptr):
        """The selector string at a virtual address, read from the blobs already in hand.

        The strings live in the engine's own image -- usually the code mapping, but
        some are in the writable one -- so both are searched.  No adb round trip: the
        first version made one read per candidate and timed out.
        """
        for lo, blob in ((code_lo, code), (sel_lo, bytes(sel))):
            if not (lo <= ptr < lo + len(blob)):
                continue
            o = ptr - lo
            e = blob.find(b"\x00", o, o + 64)
            if e < 0:
                continue
            try:
                return blob[o:e].decode(errors="replace")
            except Exception:
                return None
        return None

    hits = []
    for i, page in cands:
        if i + 8 > len(code):
            continue
        w = struct.unpack_from("<I", code, i + 4)[0]
        if (w & 0xFF80001F) != 0x91000001:
            continue
        off12 = (w >> 10) & 0xFFF
        if not off12:
            continue
        pc = code_lo + i
        slot = page + off12
        if not (sel_lo <= slot < sel_hi):
            continue
        ptr = struct.unpack_from("<Q", sel, slot - sel_lo)[0]
        nm = name_of(ptr)
        if nm is None:
            nm = f"<{ptr:#x}>"
        hits.append((pc, slot, nm))

    tally = {}
    for pc, slot, nm in hits:
        tally.setdefault(nm, []).append((pc, slot))
    log(f"{len(hits)} dispatches, {len(tally)} distinct selectors\n")
    for nm, lst in sorted(tally.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        print(f"  {nm:34s} x{len(lst)}")

    # ---- the ones the caller asked about ---------------------------------
    want = args.name or ["spin", "setSpin:"]
    for nm in want:
        lst = tally.get(nm)
        if not lst:
            log(f"\nNO CALLER DISPATCHES {nm!r} in the whole engine.")
            continue
        log(f"\n=== the {len(lst)} dispatch(es) of {nm!r} ===")
        for pc, slot in lst:
            log(f"\n--- {nm}  {pc:#x}  (engine offset {pc - base:#x}, "
                f"Ghidra {pc - base + 0x100000:#x}) ---")
            start = pc - 0x50
            blob = P.read_mem(pid, start, 0x100)
            if not blob:
                continue
            for ins in md.disasm(blob, start):
                mark = "   <<<<" if ins.address in (pc,) else ""
                log(f"    {ins.address:#x}  {ins.mnemonic:8s} {ins.op_str}{mark}")
                if ins.address > pc + 0x60:
                    break


if __name__ == "__main__":
    main()
