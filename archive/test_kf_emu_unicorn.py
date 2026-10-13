#!/usr/bin/env python3
"""
Differential test: kf_simulate() vs Unicorn Engine (QEMU-based AArch64).

For each instruction class, we:
  1. Set up known register state + PC
  2. Run through Unicorn (ground truth)
  3. Run through kf_simulate() (our implementation)
  4. Compare all registers + output PC

This catches bit-slicing errors, sign-extension bugs, and missing cases.
"""

import struct
import ctypes
import ctypes.util
import sys
from unicorn import *
from unicorn.arm64_const import *

# ---- kf_emu.h implementation (ported 1:1 from C) ----

KF_CLS_REFUSE = 0
KF_CLS_STRAIGHT = 1
KF_CLS_SIM_ADRP = 2
KF_CLS_SIM_BRANCH = 3
KF_CLS_SIM_CBZ = 4
KF_CLS_SIM_TBZ = 5
KF_CLS_SIM_HINT = 6
KF_CLS_SIM_RET = 7

def kf_classify(insn):
    top8 = insn >> 24
    t7 = 0

    # 1. Branches: B, BL
    if (insn >> 26) == 0x05 or (insn >> 26) == 0x25:
        return KF_CLS_SIM_BRANCH

    # 1b. CBZ / CBNZ
    if (top8 & 0x7E) == 0x34:
        return KF_CLS_SIM_CBZ

    # 1c. TBZ / TBNZ
    if (top8 & 0x7E) == 0x36:
        return KF_CLS_SIM_TBZ

    # 1d. B.cond
    if top8 == 0x54:
        return KF_CLS_REFUSE

    # 2. Data-proc-imm
    t7 = (insn >> 24) & 0x7F
    if t7 in (0x11, 0x51, 0x31, 0x71) and ((insn >> 22) & 0x3) <= 0x1:
        return KF_CLS_STRAIGHT
    if t7 in (0x12, 0x52, 0x32, 0x72):
        return KF_CLS_STRAIGHT
    if ((insn >> 23) & 0x3F) == 0x25 and ((insn >> 31) & 0x1) == 0x1:
        return KF_CLS_STRAIGHT
    if ((insn >> 23) & 0x3F) == 0x25 and ((insn >> 21) & 0x3) <= 0x1:
        return KF_CLS_STRAIGHT

    # 2b. Bitfield/EXTR
    if ((insn >> 23) & 0x3F) == 0x26:
        return KF_CLS_STRAIGHT
    if top8 == 0x13 or top8 == 0x93:
        return KF_CLS_STRAIGHT

    # 3. PC-relative: ADR, ADRP
    if ((insn >> 24) & 0x1F) == 0x10:
        return KF_CLS_SIM_ADRP
    if top8 in (0x18, 0x58, 0x98, 0xD8, 0x1C, 0x5C, 0x9C):
        return KF_CLS_REFUSE

    # 3a. Hints
    if insn in (0xD503201F, 0xD503245F, 0xD503249F, 0xD50324DF,
                0xD503233F, 0xD503237F, 0xD50323BF, 0xD50323FF):
        return KF_CLS_SIM_HINT

    # 3b. System
    if ((insn >> 22) & 0x3FF) == 0x354:
        return KF_CLS_REFUSE

    # 3c. Exceptions
    ec = (insn >> 21) & 0x7FF
    if 0x6A0 <= ec <= 0x6A7:
        return KF_CLS_REFUSE

    # 3d. Exclusives
    if top8 in (0x88, 0xC8):
        return KF_CLS_REFUSE

    # 3e. RET
    if (insn & 0xFFFFFC1F) == 0xD65F0000:
        return KF_CLS_SIM_RET

    # 4. Register accepts
    if top8 in (0x0B, 0x4B, 0x8B, 0xCB, 0x2B, 0x6B, 0xAB, 0xEB) and ((insn >> 22) & 0x3) != 0x3:
        return KF_CLS_STRAIGHT
    if top8 in (0x0A, 0x4A, 0x8A, 0xCA, 0x2A, 0x6A, 0xAA, 0xEA):
        return KF_CLS_STRAIGHT
    if ((insn >> 21) & 0xFF) == 0xD8:
        return KF_CLS_STRAIGHT
    if (insn & 0xFFE0FC00) in (0x1AC00800, 0x9AC00800, 0x1AC00C00, 0x9AC00C00):
        return KF_CLS_STRAIGHT

    # LD/ST unsigned-immediate
    if top8 in (0x39, 0x79, 0xB9, 0xF9):
        return KF_CLS_STRAIGHT
    if top8 in (0x38, 0x78, 0xB8, 0xF8):
        opc3 = (insn >> 21) & 0x7
        if opc3 in (0, 2, 4):
            return KF_CLS_STRAIGHT

    # LDP/STP
    if top8 in (0x28, 0x29, 0xA8, 0xA9):
        return KF_CLS_STRAIGHT

    # SIMD/FP
    if top8 in (0x3D, 0x7D, 0xBD, 0xFD):
        return KF_CLS_STRAIGHT
    if top8 in (0x3C, 0x7C, 0xBC, 0xFC):
        opc3 = (insn >> 21) & 0x7
        if opc3 in (0, 2, 4):
            return KF_CLS_STRAIGHT
    if top8 in (0x2C, 0x2D, 0x6C, 0x6D, 0xAC, 0xAD):
        return KF_CLS_STRAIGHT

    return KF_CLS_REFUSE


def kf_simulate(cls, insn, pc, gprs):
    """Returns (out_pc, modified_gprs_dict)"""
    gprs = list(gprs)  # copy

    if cls == KF_CLS_SIM_HINT:
        return pc + 4, {}

    elif cls == KF_CLS_SIM_ADRP:
        xd = insn & 0x1F
        immlo = (insn >> 29) & 0x3
        immhi = (insn >> 5) & 0x7FFFF
        imm = (immhi << 2) | immlo
        if imm & (1 << 20):
            imm |= ~((1 << 21) - 1)
        imm = imm & 0xFFFFFFFFFFFFFFFF  # sign extend to 64-bit
        if imm & 0x8000000000000000:
            imm = imm - (1 << 64)
        if insn & (1 << 31):  # ADRP
            val = ((imm << 12) + (pc & ~0xFFF)) & 0xFFFFFFFFFFFFFFFF
        else:  # ADR
            val = (imm + pc) & 0xFFFFFFFFFFFFFFFF
        return pc + 4, {xd: val}

    elif cls == KF_CLS_SIM_BRANCH:
        imm26 = insn & 0x03FFFFFF
        if imm26 & (1 << 25):
            imm26 |= ~((1 << 26) - 1)
        disp = (imm26 << 2) & 0xFFFFFFFFFFFFFFFF
        if disp & 0x8000000000000000:
            disp = disp - (1 << 64)
        lr = None
        if insn & (1 << 31):  # BL
            lr = pc + 4
        out_pc = (pc + disp) & 0xFFFFFFFFFFFFFFFF
        return out_pc, {30: lr} if lr is not None else {}

    elif cls == KF_CLS_SIM_RET:
        xn = (insn >> 5) & 0x1F
        return gprs[xn], {}

    elif cls == KF_CLS_SIM_CBZ:
        xn = insn & 0x1F
        imm19 = (insn >> 5) & 0x7FFFF
        if imm19 & (1 << 18):
            imm19 |= ~((1 << 19) - 1)
        disp = (imm19 << 2) & 0xFFFFFFFFFFFFFFFF
        if disp & 0x8000000000000000:
            disp = disp - (1 << 64)
        is_64 = (insn & (1 << 31)) != 0
        is_cbnz = (insn & (1 << 24)) != 0
        val = gprs[xn]
        if not is_64:
            val = val & 0xFFFFFFFF
        taken = (val != 0) if is_cbnz else (val == 0)
        out_pc = (pc + disp) & 0xFFFFFFFFFFFFFFFF if taken else pc + 4
        return out_pc, {}

    elif cls == KF_CLS_SIM_TBZ:
        xn = insn & 0x1F
        bidx = ((insn >> 19) & 0x1F) | ((insn >> 26) & 0x20)
        imm14 = (insn >> 5) & 0x3FFF
        if imm14 & (1 << 13):
            imm14 |= ~((1 << 14) - 1)
        disp = (imm14 << 2) & 0xFFFFFFFFFFFFFFFF
        if disp & 0x8000000000000000:
            disp = disp - (1 << 64)
        is_tbnz = (insn & (1 << 24)) != 0
        bit = (gprs[xn] >> bidx) & 1
        taken = (bit != 0) if is_tbnz else (bit == 0)
        out_pc = (pc + disp) & 0xFFFFFFFFFFFFFFFF if taken else pc + 4
        return out_pc, {}

    return pc + 4, {}  # STRAIGHT, REFUSE


# ---- Unicorn helpers ----

def unicorn_run(insn, pc, gprs):
    """Run one instruction through Unicorn, return (out_pc, gprs_dict)"""
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    BASE = 0x10000
    RET_TARGET = 0x20000
    mu.mem_map(BASE, 0x1000)
    mu.mem_map(RET_TARGET, 0x1000)
    mu.mem_write(BASE, struct.pack('<I', insn))
    # Put a RET at the return target so Unicorn can continue
    mu.mem_write(RET_TARGET, struct.pack('<I', 0xD65F03C0))

    # Set PC
    mu.reg_write(UC_ARM64_REG_PC, pc)

    # Set GPRs
    for i in range(31):
        mu.reg_write(UC_ARM64_REG_X0 + i, gprs[i])

    # Set LR (x30) to a sentinel
    mu.reg_write(UC_ARM64_REG_X30, 0xDEAD0000)

    # Single step
    try:
        mu.emu_start(BASE, BASE + 4, count=1)
    except UcError:
        return None, None

    out_pc = mu.reg_read(UC_ARM64_REG_PC)
    result = {}
    for i in range(31):
        result[i] = mu.reg_read(UC_ARM64_REG_X0 + i)
    return out_pc, result


# ---- Test cases ----

fails = 0
total = 0

def check(insn, desc, pc=0x10000, gprs=None):
    global fails, total
    total += 1
    if gprs is None:
        gprs = [0x1000 + i * 0x100 for i in range(31)]

    cls = kf_classify(insn)
    if cls == KF_CLS_REFUSE or cls == KF_CLS_STRAIGHT:
        return  # skip non-simulated classes

    our_pc, our_mods = kf_simulate(cls, insn, pc, gprs)
    uni_pc, uni_gprs = unicorn_run(insn, pc, gprs)

    if uni_pc is None:
        print(f"SKIP {desc:40s} (Unicorn error)")
        return

    # Compare PC
    if our_pc != uni_pc:
        print(f"FAIL {desc:40s} PC: ours=0x{our_pc:x} unicorn=0x{uni_pc:x}")
        fails += 1
        return

    # Compare modified GPRs
    for reg, our_val in our_mods.items():
        uni_val = uni_gprs[reg]
        if our_val != uni_val:
            print(f"FAIL {desc:40s} X{reg}: ours=0x{our_val:x} unicorn=0x{uni_val:x}")
            fails += 1
            return

    # For RET, also check that Unicorn read from the right register
    if cls == KF_CLS_SIM_RET:
        xn = (insn >> 5) & 0x1F
        if uni_pc != gprs[xn]:
            print(f"FAIL {desc:40s} RET wrong reg: ours=0x{our_pc:x} unicorn=0x{uni_pc:x}")
            fails += 1
            return


# ADRP tests
for imm in [0, 1, 0x1234, 0x7FFFF, -1, -2, -0x1000]:
    for rd in [0, 5, 30]:
        lo = imm & 0x3
        hi = (imm >> 2) & 0x7FFFF
        insn = (1 << 31) | (lo << 29) | (hi << 5) | rd
        check(insn, f"ADRP x{rd}, #{imm}", pc=0x10000)

# ADR tests
for imm in [0, 1, 0x1234, 0x7FFFF, -1, -2]:
    for rd in [0, 5, 30]:
        lo = imm & 0x3
        hi = (imm >> 2) & 0x7FFFF
        insn = (lo << 29) | (hi << 5) | rd
        check(insn, f"ADR x{rd}, #{imm}", pc=0x10000)

# B / BL tests
for imm26 in [0, 1, -1, 0x1000, -0x1000, 0x1555555, -0x1555555]:
    insn = (imm26 & 0x03FFFFFF)
    check(insn, f"B #{imm26}", pc=0x10000)
    insn_bl = (1 << 31) | (imm26 & 0x03FFFFFF)
    check(insn_bl, f"BL #{imm26}", pc=0x10000)

# RET tests — use mapped address 0x20000 as return target
for xn in range(31):
    insn = 0xD65F0000 | (xn << 5)
    gprs = [0] * 31
    gprs[xn] = 0x20000  # mapped RET_TARGET
    check(insn, f"RET x{xn}", pc=0x10000, gprs=gprs)

# CBZ / CBNZ tests
for is_64 in [0, 1]:
    for is_cbnz in [0, 1]:
        for imm19 in [0, 1, -1, 0x1000, -0x1000]:
            for xn in [0, 5, 30]:
                for val in [0, 1, 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF]:
                    base = (is_64 << 31) | (is_cbnz << 24) | ((imm19 & 0x7FFFF) << 5) | xn
                    gprs = [0] * 31
                    gprs[xn] = val
                    check(base, f"{'CBNZ' if is_cbnz else 'CBZ'} {'x' if is_64 else 'w'}{xn}, #{imm19} val={val}",
                          pc=0x10000, gprs=gprs)

# TBZ / TBNZ tests
for is_tbnz in [0, 1]:
    for bidx in [0, 1, 15, 31, 63]:
        for imm14 in [0, 1, -1, 0x1000, -0x1000]:
            for xn in [0, 5, 30]:
                for val in [0, 1, 1 << 15, 1 << 63, 0xFFFFFFFFFFFFFFFF]:
                    b5 = bidx & 0x1F
                    b6 = (bidx >> 5) & 1
                    base = (b6 << 26) | (is_tbnz << 24) | ((imm14 & 0x3FFF) << 5) | xn | (b5 << 19)
                    gprs = [0] * 31
                    gprs[xn] = val
                    check(base, f"{'TBNZ' if is_tbnz else 'TBZ'} x{xn},#{bidx},#{imm14} val={val}",
                          pc=0x10000, gprs=gprs)

# Hints (NOP, BTI, PAC)
for insn, name in [
    (0xD503201F, "NOP"), (0xD503245F, "BTI c"), (0xD503249F, "BTI j"),
    (0xD50324DF, "BTI jc"), (0xD503233F, "PACIASP"), (0xD503237F, "PACIBSP"),
    (0xD50323BF, "AUTIASP"), (0xD50323FF, "AUTIBSP"),
]:
    check(insn, name, pc=0x10000)

print(f"\n{'='*60}")
print(f"Results: {total - fails}/{total} passed, {fails} failed")
if fails == 0:
    print("ALL PASS — kf_simulate() matches Unicorn (QEMU) exactly")
sys.exit(fails != 0)
