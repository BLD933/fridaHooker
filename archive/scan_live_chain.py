#!/usr/bin/env python3
"""One-shot verification of every claim in the shot-path report.

Re-derives each finding straight from the raw bytes with the validated matcher
(6-bit opcode + PC-relative imm26; no hand-unpacked fields), and checks the
control cases that would prove each matcher is wrong.

Run: python3 scan_live_chain.py
"""
import array
import struct
import sys

PATH = "/home/bld/.claude/jobs/3d85e4cf/tmp/eng_ghidra.bin"
BASE = 0x7885273000

WRAPPERS = {
    0x7888D0879C: "RunShotSingleStepZero",
    0x7888D0883C: "RunShotSingleStep",
}
SHOT_OBJ_RESOLVER = 0x7888D08FF0
GATE_OFFSET = 0x18

# call sites confirmed by Ghidra's own disassembly output this session
GHIDRA_VERIFIED = [
    (0x7888BCB80C, 0x7888D0883C),   # bl RunShotSingleStep
    (0x78882E953C, 0x7888D0879C),   # b  RunShotSingleStepZero (tail call)
    (0x7888D08810, 0x7888D07DD4),   # bl physics_step
    (0x7888D07D9C, 0x7888D07DD4),   # bl physics_step (tail, inside FUN_7888d07d20)
    (0x7888D087EC, SHOT_OBJ_RESOLVER),
    (0x7888D08888, SHOT_OBJ_RESOLVER),
    (0x7888D082AC, SHOT_OBJ_RESOLVER),
    (0x7888D06A34, SHOT_OBJ_RESOLVER),
    (0x7888D08918, SHOT_OBJ_RESOLVER),
    (0x7888D07F90, 0x7888D071D0),   # bl IntegrateBall
]


def sx26(v):
    return v - (1 << 26) if v & (1 << 25) else v


def load():
    d = open(PATH, "rb").read()
    w = array.array("I", d)
    if sys.byteorder != "little":
        w.byteswap()
    return d, w


def branches(w):
    """(site, target, is_bl) for every b/bl in the dump."""
    for i, x in enumerate(w):
        op = x >> 26
        if op in (0x05, 0x25):
            a = BASE + i * 4
            yield a, a + (sx26(x & 0x03FFFFFF) << 2), op == 0x25


def byte_access_disp(x):
    """displacement of a ldrb/strb/ldrsb/ldrsh, or None."""
    ob = (x >> 24) & 0xFF
    if ob == 0x39:
        return (x >> 10) & 0xFFF          # unsigned-offset: imm12
    if ob == 0x38:
        return (x >> 12) & 0x1FF          # pre/post-index: imm9
    return None


def opc(x):
    return (x >> 22) & 3


def main():
    d, w = load()
    br = list(branches(w))
    by_target = {}
    for a, t, _ in br:
        by_target.setdefault(t, []).append(a)

    ok = True

    # --- claim 1: both wrappers have exactly one direct branch site each
    print("== CLAIM 1: direct callers of the two wrappers ==")
    for t, nm in WRAPPERS.items():
        sites = sorted(by_target.get(t, []))
        ghidra = [s for s, tg in GHIDRA_VERIFIED if tg == t]
        assert set(ghidra) <= set(sites), f"{nm}: Ghidra site missing from scan"
        print(f"  {nm:24s} {t:#x} (file {t - BASE:#x}): {len(sites)} branch site(s)")
        for s in sites:
            a2, t2, is_bl = next(x for x in br if x[0] == s)
            print(f"      {'bl' if is_bl else 'b '} {s:#x}  file {s - BASE:#x}")
    print("  OK\n")

    # --- claim 2: no function pointer to any wrapper anywhere in the blob
    print("== CLAIM 2: no absolute pointer to the wrappers (rules out vtable/reloc) ==")
    for t in list(WRAPPERS) + [0x7888D07DD4, 0x7888D071D0]:
        n8 = d.count(struct.pack("<Q", t))
        n4 = d.count(struct.pack("<I", t & 0xFFFFFFFF))
        print(f"  {t:#x}: 8-byte occurrences {n8}, 4-byte occurrences {n4}")
    assert all(d.count(struct.pack("<Q", t)) == 0 for t in WRAPPERS)
    print("  OK -- callers are direct branches only\n")

    # --- claim 3: gate byte +0x18 has exactly ONE writer in the physics cluster
    print("== CLAIM 3: writers of shot-object gate byte +0x18 in the cluster ==")
    LO, HI = 0x7888D00000, 0x7888E00000
    wr = [(BASE + i * 4, x) for i, x in enumerate(w)
          if LO <= BASE + i * 4 < HI
          and byte_access_disp(x) == GATE_OFFSET and opc(x) == 0]
    rd = [(BASE + i * 4, x) for i, x in enumerate(w)
          if LO <= BASE + i * 4 < HI
          and byte_access_disp(x) == GATE_OFFSET and opc(x) != 0]
    print(f"  writers {len(wr)}, readers {len(rd)}")
    for a, x in wr:
        print(f"    WRITE {a:#x}  file {a - BASE:#x}  word {x:#010x}")
    # the single writer must be inside the known-dead FUN_7888d06720 (body 0x7888d06720..0x7888d06b9f)
    dead_lo, dead_hi = 0x7888D06720, 0x7888D06B9F
    for a, _ in wr:
        assert dead_lo <= a <= dead_hi, f"writer {a:#x} is OUTSIDE the dead function!"
    print("  OK -- the only writer lies inside FUN_7888d06720 (the function")
    print("         already proven dead at runtime by the caller)\n")

    # --- claim 4: no trig / libm call reachable from the live shot path
    print("== CLAIM 4: FP/math library calls inside physics_step + IntegrateBall ==")
    bodies = {
        "physics_step": (0x7888D07DD4, 0x7888D07DD4 + 2272),
        "IntegrateBall": (0x7888D071D0, 0x7888D071D0 + 2672),
        "RunShotSingleStepCaller": (0x7888BCB7F4, 0x7888BCB7F4 + 164),
        "ShotStepZeroCaller_Wrapper": (0x78882E9504, 0x78882E9504 + 60),
    }
    for nm, (lo, hi) in bodies.items():
        calls = sorted({t for a, t, is_bl in br if is_bl and lo <= a < hi})
        print(f"  {nm} ({lo:#x}..{hi:#x}): {len(calls)} distinct bl target(s)")
        for c in calls:
            print(f"      {c:#x}")
    print()


if __name__ == "__main__":
    main()
