/* kf_emu unit test: every vector below is an objdump-verified machine word
 * from /tmp/corpus.s, /tmp/corpus2.s, /tmp/c3.s, /tmp/c4.s assembled with
 * aarch64-linux-gnu-gcc (baseline ARMv8.0). If you touch kf_emu.h masks,
 * this test is the authority — not mental bit-slicing. */
#include <stdio.h>
#include "kf_emu.h"

static int fails = 0;
static void check(uint32_t w, enum kf_cls want, const char *asm_)
{
    enum kf_cls got = kf_classify(w);
    if (got != want) {
        printf("FAIL %08x %-28s want %d got %d\n", w, asm_, want, got);
        fails++;
    }
}

int main(void)
{
    /* STRAIGHT: prologue/ALU/load-store corpus */
    check(0x0B000020, KF_CLS_STRAIGHT, "add w0,w1,w0");
    check(0x8B020020, KF_CLS_STRAIGHT, "add x0,x1,x2");
    check(0xD10043FF, KF_CLS_STRAIGHT, "sub sp,sp,#0x10");
    check(0x31000420, KF_CLS_STRAIGHT, "adds w0,w1,#1");
    check(0x0A020020, KF_CLS_STRAIGHT, "and w0,w1,w2 (atomics-mask reg)");
    check(0xAA020C20, KF_CLS_STRAIGHT, "orr x0,x1,x2,lsl#3");
    check(0x910003FD, KF_CLS_STRAIGHT, "mov x29,sp");
    check(0x52800548, KF_CLS_STRAIGHT, "mov w8,#42");
    check(0xD2A24680, KF_CLS_STRAIGHT, "movz x0,#0x1234,lsl#16");
    check(0x12800020, KF_CLS_STRAIGHT, "movn w0,#1");
    check(0xF2C01560, KF_CLS_STRAIGHT, "movk x0,#0xab,lsl#32");
    check(0x8B020C20, KF_CLS_STRAIGHT, "add x0,x1,x2,lsl#3");
    check(0x93407C00, KF_CLS_STRAIGHT, "sxtw x0,w0");
    check(0x93401C00, KF_CLS_STRAIGHT, "sxtb x0,w0");
    check(0x53001C00, KF_CLS_STRAIGHT, "uxtb w0,w0");
    check(0x531E7420, KF_CLS_STRAIGHT, "lsl w0,w1,#2");
    check(0xD345FC20, KF_CLS_STRAIGHT, "lsr x0,x1,#5");
    check(0xD3431C20, KF_CLS_STRAIGHT, "ubfx x0,x1,#3,#5");
    check(0x1B002020, KF_CLS_STRAIGHT, "madd (LoadLit-range reg)");
    check(0x9B028C20, KF_CLS_STRAIGHT, "msub x0,x1,x2,x3");
    check(0x1B027C20, KF_CLS_STRAIGHT, "mul w0,w1,w2");
    check(0x9AC20820, KF_CLS_STRAIGHT, "udiv x0,x1,x2");
    check(0x1AC20C20, KF_CLS_STRAIGHT, "sdiv w0,w1,w2");
    check(0xB9000FE0, KF_CLS_STRAIGHT, "str w0,[sp,#12]");
    check(0xF94007E0, KF_CLS_STRAIGHT, "ldr x0,[sp,#8]");
    check(0x39400020, KF_CLS_STRAIGHT, "ldrb w0,[x1]");
    check(0x79000822, KF_CLS_STRAIGHT, "strh w2,[x1,#4]");
    check(0xA9BF7BFD, KF_CLS_STRAIGHT, "stp x29,x30,[sp,#-16]!");
    check(0xA8C17BFD, KF_CLS_STRAIGHT, "ldp x29,x30,[sp],#16");
    check(0x29000440, KF_CLS_STRAIGHT, "stp w0,w1,[x2]");
    check(0xA9420440, KF_CLS_STRAIGHT, "ldp x0,x1,[x2,#32]");
    check(0xD65F03C0, KF_CLS_SIM_RET, "ret");
    check(0xD503201F, KF_CLS_SIM_HINT, "nop");
    check(0xD503245F, KF_CLS_SIM_HINT, "bti c");
    check(0x4B020020, KF_CLS_STRAIGHT, "sub w0,w1,w2");
    check(0xCB020020, KF_CLS_STRAIGHT, "sub x0,x1,x2");
    check(0x2A020020, KF_CLS_STRAIGHT, "orr w0,w1,w2");
    check(0x4A020020, KF_CLS_STRAIGHT, "eor w0,w1,w2");
    check(0xCA020020, KF_CLS_STRAIGHT, "eor x0,x1,x2");
    check(0xEA020020, KF_CLS_STRAIGHT, "ands x0,x1,x2");
    check(0x29BF0440, KF_CLS_STRAIGHT, "stp w pre");
    check(0x28810440, KF_CLS_STRAIGHT, "stp w post");
    check(0x29400440, KF_CLS_STRAIGHT, "ldp w offset");
    check(0x29FF0440, KF_CLS_STRAIGHT, "ldp w pre");
    check(0xA9010440, KF_CLS_STRAIGHT, "stp x offset");
    check(0x8B226020, KF_CLS_STRAIGHT, "add x0,x1,w2,uxtx");
    check(0xCB22C020, KF_CLS_STRAIGHT, "sub x0,x1,w2,sxtw");
    check(0x13037C20, KF_CLS_STRAIGHT, "asr w0,w1,#3");
    check(0x93431C20, KF_CLS_STRAIGHT, "sbfx");
    check(0xB3401C20, KF_CLS_STRAIGHT, "bfxil");
    check(0xB9800840, KF_CLS_STRAIGHT, "ldrsw x0,[x2,#8]");
    check(0x8A020020, KF_CLS_STRAIGHT, "and x0,x1,x2");
    check(0x6A020020, KF_CLS_STRAIGHT, "ands w0,w1,w2");
    check(0x2A1F03E0, KF_CLS_STRAIGHT, "mov w0,wzr");
    check(0xAA1F03E0, KF_CLS_STRAIGHT, "mov x0,xzr");
    check(0xA9BE53F3, KF_CLS_STRAIGHT, "stp x19,x20 pre");
    check(0x294253F3, KF_CLS_STRAIGHT, "ldp w19,w20");
    check(0xB862C820, KF_CLS_REFUSE, "ldr reg-offset (opc3=3, v1 gap)");
    check(0xF9800400, KF_CLS_STRAIGHT, "prfm (cannot fault)");
    check(0x2B020020, KF_CLS_STRAIGHT, "adds w0,w1,w2");
    check(0x6B020020, KF_CLS_STRAIGHT, "subs w0,w1,w2");
    check(0xEB020020, KF_CLS_STRAIGHT, "subs x0,x1,x2");
    check(0xAB020020, KF_CLS_STRAIGHT, "adds x0,x1,x2");

    /* SIMULATE: Branches (B, BL, CBZ, CBNZ, TBZ, TBNZ, RET) */
    check(0x14000000, KF_CLS_SIM_BRANCH, "b .");
    check(0x94000000, KF_CLS_SIM_BRANCH, "bl .");
    check(0x34000000, KF_CLS_SIM_CBZ, "cbz w0,.");
    check(0xB5000000, KF_CLS_SIM_CBZ, "cbnz x0,.");
    check(0x36180000, KF_CLS_SIM_TBZ, "tbz w0,#3,.");
    check(0x17FFFFFF, KF_CLS_SIM_BRANCH, "b max-fwd (top 0x17)");
    check(0x97FFFFFF, KF_CLS_SIM_BRANCH, "bl (top 0x97)");
    check(0xB7FFFFFF, KF_CLS_SIM_TBZ, "tbnz x (top 0xB7)");
    check(0xD65F03C0, KF_CLS_SIM_RET, "ret");

    /* SIMULATE: PC-relative (ADR, ADRP) */
    check(0x10000000, KF_CLS_SIM_ADRP, "adr");
    check(0x90000000, KF_CLS_SIM_ADRP, "adrp");

    /* SIMULATE: Safe hints (NOP, BTI, PAC/AUT) */
    check(0xD503201F, KF_CLS_SIM_HINT, "nop");
    check(0xD503245F, KF_CLS_SIM_HINT, "bti c");
    check(0xD503233F, KF_CLS_SIM_HINT, "paciasp");
    check(0xD503237F, KF_CLS_SIM_HINT, "pacibsp");
    check(0xD50323BF, KF_CLS_SIM_HINT, "autiasp");
    check(0xD50323FF, KF_CLS_SIM_HINT, "autibsp");

    /* REFUSE: literal loads, b.cond, exceptions, exclusives */
    check(0x54000000, KF_CLS_REFUSE, "b.eq");
    check(0x58000000, KF_CLS_REFUSE, "ldr x0,.");
    check(0x18000000, KF_CLS_REFUSE, "ldr w literal");
    check(0x98000000, KF_CLS_REFUSE, "ldrsw literal");
    check(0xD8000000, KF_CLS_REFUSE, "prfm literal");
    check(0x1C000000, KF_CLS_REFUSE, "ldr s0, . (SIMD lit)");
    check(0x5C000000, KF_CLS_REFUSE, "ldr d0, . (SIMD lit)");
    check(0x9C000000, KF_CLS_REFUSE, "ldr q0, . (SIMD lit)");

    /* SIMD prologue saves (e.g. simulateShot) */
    check(0xFC1E0FE8, KF_CLS_STRAIGHT, "str d8, [sp, #-32]! (simulateShot)");
    check(0x6DBE27E8, KF_CLS_STRAIGHT, "stp d8, d9, [sp, #-32]!");
    check(0xFD000BE8, KF_CLS_STRAIGHT, "str d8, [sp, #16]");
    check(0xFC4207E8, KF_CLS_STRAIGHT, "ldr d8, [sp], #32");
    check(0x3DC00000, KF_CLS_STRAIGHT, "ldr q0,[x0]");

    /* REFUSE */
    check(0xD4000001, KF_CLS_REFUSE, "svc");
    check(0xD4200020, KF_CLS_REFUSE, "brk");
    check(0xD4000002, KF_CLS_REFUSE, "hvc");
    check(0xC85FFC20, KF_CLS_REFUSE, "ldaxr");
    check(0x8802FC20, KF_CLS_REFUSE, "stlxr");
    check(0x88027C20, KF_CLS_REFUSE, "stxr w");
    check(0xC8027C20, KF_CLS_REFUSE, "stxr x");
    check(0x885F7C20, KF_CLS_REFUSE, "ldxr w");
    check(0xC85F7C20, KF_CLS_REFUSE, "ldxr x");
    check(0x885FFC20, KF_CLS_REFUSE, "ldaxr w");
    check(0xC802FC20, KF_CLS_REFUSE, "stlxr x");
    check(0xD5033FBF, KF_CLS_REFUSE, "dmb sy");
    check(0xD53BD040, KF_CLS_REFUSE, "mrs x0,tpidr_el0");
    check(0x1E622820, KF_CLS_REFUSE, "fadd d0,d1,d2 (ALU-SIMD, v1)");
    check(0x9AC22020, KF_CLS_REFUSE, "lslv (reg shift)");
    check(0x69400440, KF_CLS_REFUSE, "ldpsw (v1)");
    check(0x13810C20, KF_CLS_STRAIGHT, "ror (extr, exact)");
    check(0x13000000, KF_CLS_STRAIGHT, "sbfx (bitfield beats adr)");

    /* Logical-imm accepted in v2: */
    check(0x12000000, KF_CLS_STRAIGHT, "and-imm32");
    check(0x12000020, KF_CLS_STRAIGHT, "and-imm32 with reg");
    check(0xB2000000, KF_CLS_STRAIGHT, "orr-imm64");

    /* LSE atomics refuse; plain STUR/LDUR/PRFUM accept (opc3 gate): */
    check(0xB8220020, KF_CLS_REFUSE, "ldadd w2,w0,[x1]");
    check(0xB8208041, KF_CLS_REFUSE, "swp w0,w1,[x2]");
    check(0x88A07C41, KF_CLS_REFUSE, "cas w0,w1,[x2]");
    check(0xB8BFC020, KF_CLS_REFUSE, "ldapr w0,[x1]");
    check(0x889FFC20, KF_CLS_REFUSE, "stlr w0,[x1]");
    check(0xF8000020, KF_CLS_STRAIGHT, "stur x0,[x1]");
    check(0xB8400020, KF_CLS_STRAIGHT, "ldur w0,[x1]");
    check(0xF8800020, KF_CLS_STRAIGHT, "prfum");
    check(0x38400020, KF_CLS_STRAIGHT, "ldurb w0,[x1]");
    check(0x78000020, KF_CLS_STRAIGHT, "sturh w0,[x1]");
    check(0xB8011062, KF_CLS_STRAIGHT, "stur w2,[x3,#17]");

    /* --- Simulation Verifications --- */
    {
        uint64_t gprs[31] = {0};
        uint64_t pc = 0x50000008;
        uint64_t out_pc = 0;

        /* ADRP test: b0000082 at 0x50000008 writes 0x50011000 to x2 */
        kf_simulate(KF_CLS_SIM_ADRP, 0xb0000082, pc, gprs, &out_pc);
        if (gprs[2] != 0x50011000 || out_pc != 0x5000000c) {
            printf("FAIL sim_adrp: gprs[2]=0x%lx out_pc=0x%lx\n", gprs[2], out_pc);
            fails++;
        }

        /* BL test: 94000104 at 0x40000004 jumps to 0x40000414 and sets LR */
        pc = 0x40000004;
        kf_simulate(KF_CLS_SIM_BRANCH, 0x94000104, pc, gprs, &out_pc);
        if (out_pc != 0x40000414 || gprs[30] != 0x40000008) {
            printf("FAIL sim_bl: out_pc=0x%lx lr=0x%lx\n", out_pc, gprs[30]);
            fails++;
        }

        /* RET test: d65f03c0 at 0x40000414 with LR=0x40000008 */
        pc = 0x40000414;
        kf_simulate(KF_CLS_SIM_RET, 0xd65f03c0, pc, gprs, &out_pc);
        if (out_pc != 0x40000008) {
            printf("FAIL sim_ret: out_pc=0x%lx\n", out_pc);
            fails++;
        }

        /* PACIASP test: d503233f advances pc by 4 */
        pc = 0x7a800000;
        kf_simulate(KF_CLS_SIM_HINT, 0xd503233f, pc, gprs, &out_pc);
        if (out_pc != 0x7a800004) {
            printf("FAIL sim_paciasp: out_pc=0x%lx\n", out_pc);
            fails++;
        }

        /* CBZ test: 34000480 at 0x20000000 with w0=0 branches to 0x20000090 */
        pc = 0x20000000;
        gprs[0] = 0;
        kf_simulate(KF_CLS_SIM_CBZ, 0x34000480, pc, gprs, &out_pc);
        if (out_pc != 0x20000090) {
            printf("FAIL sim_cbz taken: out_pc=0x%lx\n", out_pc);
            fails++;
        }
        gprs[0] = 1;
        kf_simulate(KF_CLS_SIM_CBZ, 0x34000480, pc, gprs, &out_pc);
        if (out_pc != 0x20000004) {
            printf("FAIL sim_cbz not taken: out_pc=0x%lx\n", out_pc);
            fails++;
        }
    }

    if (fails == 0)
        printf("emu_test: ALL PASS\n");
    return fails != 0;
}
