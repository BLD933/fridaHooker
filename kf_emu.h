/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * kf_emu.h: AArch64 first-instruction CLASSIFIER for kFrida XOL hooks.
 *
 * Kernel-compatible C (stdint.h only): included by kfrida.c and by the
 * host unit test. Classifies (never emulates — XOL executes for real):
 *
 *   KF_CLS_STRAIGHT - executes correctly at a different address with no
 *                     fixup (ALU/mov, plain loads/stores, ret, hints).
 *   KF_CLS_BRANCH   - control flow, needs FIX_IP/FIX_CALL (v2).
 *   KF_CLS_MEMPC    - pc-relative, needs fixup (v2).
 *   KF_CLS_REFUSE   - PAC/atomics/SIMD/system/everything else.
 *
 * SAFETY ORDER: refuse-patterns (branches, pc-rel, system, exclusives)
 * run FIRST; accept-patterns only see what survives; default is REFUSE.
 * An accept-mask typo can therefore only cause over-refusal (a loud,
 * bounded hook refusal), never silent acceptance of something exotic.
 */

#ifndef KF_EMU_H
#define KF_EMU_H

#include <stdint.h>

enum kf_cls {
    KF_CLS_REFUSE = 0,
    KF_CLS_STRAIGHT,      /* Runs out-of-line in XOL slot via single-step */
    KF_CLS_SIM_ADRP,      /* ADR, ADRP: simulated directly in regs */
    KF_CLS_SIM_BRANCH,    /* B, BL: simulated directly in regs */
    KF_CLS_SIM_CBZ,       /* CBZ, CBNZ: simulated directly in regs */
    KF_CLS_SIM_TBZ,       /* TBZ, TBNZ: simulated directly in regs */
    KF_CLS_SIM_HINT,      /* NOP, BTI, PACIASP, PACIBSP, AUTIASP: pc += 4 */
    KF_CLS_SIM_RET        /* RET: pc = Xn (usually LR) */
};

static inline int kf_is_simulated(enum kf_cls cls)
{
    return cls >= KF_CLS_SIM_ADRP;
}

static inline int kf_is_hookable(enum kf_cls cls)
{
    return cls == KF_CLS_STRAIGHT || kf_is_simulated(cls);
}

static inline void kf_simulate(enum kf_cls cls, uint32_t insn, uint64_t pc,
                               uint64_t *gprs, uint64_t *out_pc)
{
    switch (cls) {
    case KF_CLS_SIM_HINT:
        *out_pc = pc + 4;
        break;

    case KF_CLS_SIM_ADRP: {
        int xd = (int)(insn & 0x1fu);
        uint64_t immlo = (insn >> 29) & 0x3u;
        uint64_t immhi = (insn >> 5) & 0x7ffffu;
        int64_t imm = (int64_t)((immhi << 2) | immlo);
        if (imm & (1L << 20))
            imm |= ~((1L << 21) - 1L);
        if (insn & (1U << 31)) /* ADRP */
            gprs[xd] = (uint64_t)((imm << 12) + (int64_t)(pc & ~0xfffULL));
        else /* ADR */
            gprs[xd] = (uint64_t)(imm + (int64_t)pc);
        *out_pc = pc + 4;
        break;
    }

    case KF_CLS_SIM_BRANCH: {
        int64_t imm26 = (int64_t)(insn & 0x03ffffffu);
        if (imm26 & (1L << 25))
            imm26 |= ~((1L << 26) - 1L);
        int64_t disp = imm26 << 2;
        if (insn & (1U << 31)) /* BL */
            gprs[30] = pc + 4;
        *out_pc = (uint64_t)((int64_t)pc + disp);
        break;
    }

    case KF_CLS_SIM_RET: {
        int xn = (int)((insn >> 5) & 0x1fu);
        *out_pc = gprs[xn];
        break;
    }

    case KF_CLS_SIM_CBZ: {
        int xn = (int)(insn & 0x1fu);
        int64_t imm19 = (int64_t)((insn >> 5) & 0x7ffffu);
        if (imm19 & (1L << 18))
            imm19 |= ~((1L << 19) - 1L);
        int64_t disp = imm19 << 2;
        int is_64 = (insn & (1U << 31)) != 0;
        int is_cbnz = (insn & (1U << 24)) != 0;
        uint64_t val = gprs[xn];
        if (!is_64)
            val = (uint32_t)val;
        int taken = is_cbnz ? (val != 0) : (val == 0);
        *out_pc = taken ? (uint64_t)((int64_t)pc + disp) : (pc + 4);
        break;
    }

    case KF_CLS_SIM_TBZ: {
        int xn = (int)(insn & 0x1fu);
        uint32_t bidx = ((insn >> 19) & 0x1fu) | ((insn >> 26) & 0x20u);
        int64_t imm14 = (int64_t)((insn >> 5) & 0x3fffu);
        if (imm14 & (1L << 13))
            imm14 |= ~((1L << 14) - 1L);
        int64_t disp = imm14 << 2;
        int is_tbnz = (insn & (1U << 24)) != 0;
        int bit = (int)((gprs[xn] >> bidx) & 1ULL);
        int taken = is_tbnz ? (bit != 0) : (bit == 0);
        *out_pc = taken ? (uint64_t)((int64_t)pc + disp) : (pc + 4);
        break;
    }

    default:
        break;
    }
}

static inline enum kf_cls kf_classify(uint32_t insn)
{
    uint32_t top8 = insn >> 24;
    uint32_t t7;

    /* --- 1. Branches: B, BL (simulated) --- */
    if ((insn >> 26) == 0x05u || (insn >> 26) == 0x25u)
        return KF_CLS_SIM_BRANCH;

    /* --- 1b. CBZ / CBNZ (simulated, covers 32-bit 0x34 and 64-bit 0xB4) --- */
    if ((top8 & 0x7Eu) == 0x34u)
        return KF_CLS_SIM_CBZ;

    /* --- 1c. TBZ / TBNZ (simulated, covers 32-bit 0x36 and 64-bit 0xB6) --- */
    if ((top8 & 0x7Eu) == 0x36u)
        return KF_CLS_SIM_TBZ;

    /* --- 1d. B.cond: refuse for now (unlikely as insn #1) --- */
    if (top8 == 0x54u)
        return KF_CLS_REFUSE;

    /* --- 2. Exact data-proc-imm accepts, BEFORE pc-rel --- */

    /* ADD/SUB (imm): t7 + shift(lsl/#12 only; 10/11 are UNALLOCATED,
     * i.e. ADR-shaped). With the shift check this is EXACT. */
    t7 = (insn >> 24) & 0x7Fu;
    if ((t7 == 0x11u || t7 == 0x51u || t7 == 0x31u || t7 == 0x71u) &&
        ((insn >> 22) & 0x3u) <= 0x1u)
        return KF_CLS_STRAIGHT;

    /* Logical (imm): AND/ORR/EOR/ANDS (imm) 32+64 */
    if (t7 == 0x12u || t7 == 0x52u || t7 == 0x32u || t7 == 0x72u)
        return KF_CLS_STRAIGHT;

    /* MOVN/MOVZ/MOVK (32+64): field + hw-validity (sf==0 rejects
     * hw>=2, which is UNALLOCATED). With this the rule is EXACT. */
    if (((insn >> 23) & 0x3Fu) == 0x25u &&
        ((insn >> 31) & 0x1u) == 0x1u)
        return KF_CLS_STRAIGHT; /* 64-bit MOVW */
    if (((insn >> 23) & 0x3Fu) == 0x25u &&
        ((insn >> 21) & 0x3u) <= 0x1u)
        return KF_CLS_STRAIGHT; /* 32-bit MOVW, hw 0..1 */

    /* --- 2b. Exact bitfield/EXTR accepts, BEFORE pc-rel: their tops
     * (0x13/0x93) sit inside ADR/ADRP bit-ranges, and decode priority
     * gives them the win (0x13000000 -> sbfx, 0x13810C20 -> ror, never
     * adr). Both families are EXACT (no reserved combos), and any
     * ADR-shaped word matching them is architecturally bitfield/EXTR,
     * so this ordering mirrors hardware. --- */
    if (((insn >> 23) & 0x3Fu) == 0x26u)
        return KF_CLS_STRAIGHT; /* SBFM/BFM/UBFM x 32/64 (entire class) */
    if (top8 == 0x13u || top8 == 0x93u)
        return KF_CLS_STRAIGHT; /* EXTR (ror-imm alias; all combos valid) */

    /* --- 3. PC-relative: ADR, ADRP (simulated directly in regs).
     * Bits [28:24] are architecturally 10000 (0x10) for ADR/ADRP. --- */
    if (((insn >> 24) & 0x1Fu) == 0x10u)
        return KF_CLS_SIM_ADRP;
    if (top8 == 0x18u || top8 == 0x58u || top8 == 0x98u || top8 == 0xD8u ||
        top8 == 0x1Cu || top8 == 0x5Cu || top8 == 0x9Cu)
        return KF_CLS_REFUSE; /* Literal loads: refuse */

    /* --- 3a. Exact safe hints: NOP, BTI, PAC/AUT (simulated as pc += 4) --- */
    if (insn == 0xD503201Fu || insn == 0xD503245Fu ||
        insn == 0xD503249Fu || insn == 0xD50324DFu ||
        insn == 0xD503233Fu || insn == 0xD503237Fu ||
        insn == 0xD50323BFu || insn == 0xD50323FFu)
        return KF_CLS_SIM_HINT;

    /* --- 3b. Rest of system class: MRS/MSR/SYS/PAC/AUT/... --- */
    if (((insn >> 22) & 0x3FFu) == 0x354u)
        return KF_CLS_REFUSE;

    /* --- 3c. Exception-generating: SVC/HVC/SMC/BRK/HLT/DCPS --- */
    {
        uint32_t ec = (insn >> 21) & 0x7FFu;
        if (ec >= 0x6A0u && ec <= 0x6A7u)
            return KF_CLS_REFUSE;
    }

    /* --- 3d. Exclusives STXR/LDXR/LDAXR/STLXR, 32+64: EXACT tops
     * {0x88,0xC8} (assembler-verified). A 5-bit mask here once ate
     * AND-reg (0x0A) and ADD-reg (0x0B); exact tops only. v8.1+ atomics
     * (CAS/LSE/LDAPR) cannot come from baseline codegen and fall into
     * default-REFUSE (or MEMPC for the 0x18/0xD8 LSE tops) anyway. */
    if (top8 == 0x88u || top8 == 0xC8u)
        return KF_CLS_REFUSE;

    /* --- 3e. RET: simulated directly as pc = Xn (usually LR/x30) --- */
    if ((insn & 0xFFFFFC1Fu) == 0xD65F0000u)
        return KF_CLS_SIM_RET;

    /* --- 4. Remaining accepts (refuse-first above, default REFUSE) --- */

    /* ADD/SUB/ADDS/SUBS (register, incl shifted/extended: same tops,
     * pure reg ops; flags compute identically in XOL). All 8 tops
     * verified. shift==11 (ROR) is UNALLOCATED for add/sub, excluded
     * (extended-reg forms like uxtx pass: their option field differs,
     * verified 0x8B226020/0xCB22C020 still accept). */
    if ((top8 == 0x0Bu || top8 == 0x4Bu || top8 == 0x8Bu || top8 == 0xCBu ||
         top8 == 0x2Bu || top8 == 0x6Bu || top8 == 0xABu || top8 == 0xEBu) &&
        ((insn >> 22) & 0x3u) != 0x3u)
        return KF_CLS_STRAIGHT;
    /* Logical (register) AND/ORR/EOR/ANDS x 32/64: all 8 tops verified. */
    if (top8 == 0x0Au || top8 == 0x4Au || top8 == 0x8Au || top8 == 0xCAu ||
        top8 == 0x2Au || top8 == 0x6Au || top8 == 0xAAu || top8 == 0xEAu)
        return KF_CLS_STRAIGHT;

    /* MADD/MSUB (MUL/MLS aliases included): bits[28:21] == 0xD8 both sf.
     * Verified 0x1B002020/0x9B028C20/0x1B027C20. */
    if (((insn >> 21) & 0xFFu) == 0xD8u)
        return KF_CLS_STRAIGHT;
    /* UDIV/SDIV 32+64. Verified 0x9AC20820/0x1AC20C20. LSLV shares the
     * top (0x9A) but differs at bits[15:10], so it still refuses. */
    if ((insn & 0xFFE0FC00u) == 0x1AC00800u ||
        (insn & 0xFFE0FC00u) == 0x9AC00800u ||
        (insn & 0xFFE0FC00u) == 0x1AC00C00u ||
        (insn & 0xFFE0FC00u) == 0x9AC00C00u)
        return KF_CLS_STRAIGHT;

    /* LD/ST unsigned-immediate, GPR only (SIMD tops have bit26 set).
     * Odd tops ([25:24]==01) are pure LD/ST-U: accept by top.
     * Even tops ([25:24]==00) share encodings with LSE atomics AND
     * STUR/LDUR/PRFUM: require opc3=={STR,LDR,PRFM} ([23:21] in
     * {0,2,4}). LSE uses opc3 1/5 (fuzz-proven over 10 mnemonics);
     * unallocated opc3 (3,6,7) also refuses. Verified: STUR/LDUR/
     * PRFUM of every size pass; ldadd/swp/cas/ldapr/stlr refuse.
     * Documented harmless collisions, all side-effect-free in XOL:
     * LDRSW-imm (0xB9), PRFM-imm (0xF9, cannot fault). Register-offset
     * LDR (even tops, opc3=3) REFUSES in v1: no LSE uses opc3=3 today,
     * but refusal is the safe default for a shared encoding space. */
    if (top8 == 0x39u || top8 == 0x79u ||
        top8 == 0xB9u || top8 == 0xF9u)
        return KF_CLS_STRAIGHT;
    if (top8 == 0x38u || top8 == 0x78u ||
        top8 == 0xB8u || top8 == 0xF8u) {
        uint32_t opc3 = (insn >> 21) & 0x7u;
        if (opc3 == 0u || opc3 == 2u || opc3 == 4u)
            return KF_CLS_STRAIGHT;
    }

    /* LDP/STP GPR pre/post/offset, 32+64. Verified tops only:
     * {0x28,0x29,0xA8,0xA9}. LDPSW (0x68/0x69) refuses in v1 (rare). */
    if (top8 == 0x28u || top8 == 0x29u ||
        top8 == 0xA8u || top8 == 0xA9u)
        return KF_CLS_STRAIGHT;

    /* LD/ST SIMD/FP (registers/stack saves, e.g. str d8, [sp, #-32]!):
     * Odd tops ([25:24]==01) are pure LD/ST-U: accept by top.
     * Even tops ([25:24]==00) share encodings with ARMv8.7+ FP atomics
     * (ldfadd/ldfmax/stfadd): gate on opc3 in {0,2,4} (STR, LDR, PRFM).
     * Pair: {0x2C, 0x2D, 0x6C, 0x6D, 0xAC, 0xAD} (LDP/STP/LDNP/STNP).
     * Literal SIMD loads (0x1C/0x5C/0x9C) are caught by Rule 3. */
    if (top8 == 0x3Du || top8 == 0x7Du ||
        top8 == 0xBDu || top8 == 0xFDu)
        return KF_CLS_STRAIGHT;
    if (top8 == 0x3Cu || top8 == 0x7Cu ||
        top8 == 0xBCu || top8 == 0xFCu) {
        uint32_t opc3 = (insn >> 21) & 0x7u;
        if (opc3 == 0u || opc3 == 2u || opc3 == 4u)
            return KF_CLS_STRAIGHT;
    }
    if (top8 == 0x2Cu || top8 == 0x2Du ||
        top8 == 0x6Cu || top8 == 0x6Du ||
        top8 == 0xACu || top8 == 0xADu)
        return KF_CLS_STRAIGHT;

    return KF_CLS_REFUSE;
}

#endif /* KF_EMU_H */
