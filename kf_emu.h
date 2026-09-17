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
    KF_CLS_STRAIGHT,
    KF_CLS_BRANCH,
    KF_CLS_MEMPC
};

static inline enum kf_cls kf_classify(uint32_t insn)
{
    uint32_t top8 = insn >> 24;
    uint32_t t7;

    /* --- 1. Branches: need FIX_IP/FIX_CALL ---
     * (top & 0x7C) == 0x34 unions {0x34..0x37,0xB4..0xB7} (bit7 ignored):
     * CBZ/CBNZ/TBZ/TBNZ 32+64. A narrower mask here once MISSED the
     * 64-bit forms; the unit test pins 0xB5. Tops 0x14-0x17/0x94-0x97
     * are all B/BL. No straight-accept below shares these tops. */
    if ((insn >> 26) == 0x05u || (insn >> 26) == 0x25u)
        return KF_CLS_BRANCH; /* B, BL */
    if (top8 == 0x54u || (top8 & 0x7Cu) == 0x34u)
        return KF_CLS_BRANCH; /* B.cond, CBZ/CBNZ/TBZ/TBNZ */

    /* --- 2. Exact data-proc-imm accepts, BEFORE pc-rel (decode priority:
     * hardware/objdump resolve overlap words like 0x91000000 as ADD,
     * 0x12903C00 as MOV, never as ADR/ADRP - verified in emu_test). --- */

    /* ADD/SUB (imm): t7 + shift(lsl/#12 only; 10/11 are UNALLOCATED,
     * i.e. ADR-shaped). With the shift check this is EXACT. */
    t7 = (insn >> 24) & 0x7Fu;
    if ((t7 == 0x11u || t7 == 0x51u || t7 == 0x31u || t7 == 0x71u) &&
        ((insn >> 22) & 0x3u) <= 0x1u)
        return KF_CLS_STRAIGHT;
    /* Logical (imm) deliberately NOT accepted in v1: AND-imm32 tops
     * collide with ADR range and the N/immr/imms reserved-combo
     * predicate is not worth porting yet (rare at function entry;
     * refusal is safe). Valid-logical words fall into MEMPC/REFUSE. */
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

    /* --- 3. PC-relative: needs fixup (v2). Reached only by words that
     * failed the exact imm/bitfield-accepts above, mirroring priority. */
    if ((insn >> 27) == 0x02u || (insn >> 27) == 0x12u)
        return KF_CLS_MEMPC; /* ADR, ADRP */
    if (top8 == 0x18u || top8 == 0x58u || top8 == 0x98u || top8 == 0xD8u)
        return KF_CLS_MEMPC; /* LDR/PRFM literal (GPR; SIMD lits refuse) */

    /* --- 3a. Exact safe hints --- */
    if (insn == 0xD503201Fu || insn == 0xD503245Fu ||
        insn == 0xD503249Fu || insn == 0xD50324DFu)
        return KF_CLS_STRAIGHT; /* NOP, BTI c/j/jc */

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

    /* --- 3e. RET: REFUSE. It jumps to LR, so the XOL step would land
     * on LR instead of xol_slot+4: the step check misses, SS stays
     * set, and the target eats a SIGTRAP. Hooking a ret-first function
     * is pointless anyway. (BR/BLR/BRAAx never matched this mask.) --- */
    if ((insn & 0xFFFFFC1Fu) == 0xD65F0000u)
        return KF_CLS_REFUSE;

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

    return KF_CLS_REFUSE;
}

#endif /* KF_EMU_H */
