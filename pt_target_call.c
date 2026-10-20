/* pt_target_call.c -- a benign target with functions whose answers are known in advance.
 *
 * pt_call needs a target to be proven against before it is pointed at anything real, and
 * pt_spin is the wrong shape: it calls one function in a tight loop and its value is a
 * sentinel, so it cannot tell "the call returned the right answer" from "the call happened".
 *
 * This exposes four functions whose correct results are arithmetic, prints its own BASE and
 * each function's offset, and then spins so a tracer can attach and call them. Spinning
 * matters: pt_call steers the thread's PC, so the thread must be somewhere known and must
 * not be blocked in a syscall (a blocked thread cannot be stepped, per ONLEAVE-PTRACE.md,
 * and this device will not resume one out of a blocking read).
 *
 * The float pair is deliberate. A call that returns in d0 exercises NT_PRFPREG, which is the
 * register file a called function clobbers and which no other probe here has had to save.
 * If the tracer only saves NT_PRSTATUS, CALL_FMUL will still return the right number -- and
 * the caller's d-registers will be silently destroyed, which is the bug that would not show
 * up until it corrupted a real target mid-computation.
 *
 * usage: pt_target_call           (no args; prints BASE=/CALL_x= and spins)
 */
#define _GNU_SOURCE
#include <inttypes.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

/* Nothing here is static: a static function may be inlined or dropped, and the tracer needs
 * a real address per function. noinline is belt-and-braces on top of that. */
#define KEEP __attribute__((noinline, used))

KEEP int64_t call_add(int64_t a, int64_t b) { return a + b; }

/* A calibration constant, not a magic number: 1.5 * 4.0 = 6.0 exactly in binary floating
 * point, so a correct float return is checkable without a tolerance. */
KEEP double call_fmul(double a, double b) { return a * b; }

/* Eight arguments, so the x0-x7 window is exercised end to end. EVERY argument contributes:
 * the first version ended in `h * 0`, which meant x7 was never read -- a tracer that dropped
 * the eighth argument entirely would have passed. The weights are coprime-ish and ordered so
 * that swapping any two arguments changes the result, which is what makes a shifted register
 * window show up as a wrong number rather than a plausible one. */
KEEP int64_t call_sum8(int64_t a, int64_t b, int64_t c, int64_t d,
                       int64_t e, int64_t f, int64_t g, int64_t h)
{
    return a * 10000000 + b * 1000000 + c * 100000 + d * 10000
         + e * 1000 + f * 100 + g * 10 + h;
}

/* Deliberately deep and float-heavy: 64 doubles on the stack and a loop. A call that
 * returns correctly from here proves the tracer restored SP and the FP registers, which a
 * shallow integer function would not. */
KEEP double call_deep(int64_t n)
{
    volatile double acc[64];
    int i, j;
    for (i = 0; i < 64; i++) acc[i] = (double)i;
    for (j = 0; j < (int)n; j++)
        for (i = 0; i < 64; i++) acc[i] = acc[i] * 1.000001 + 0.5;
    {
        double s = 0;
        for (i = 0; i < 64; i++) s += acc[i];
        return s;
    }
}

/* The park gadget. x30 has to point at a branch-to-self INSIDE the target's address space,
 * and this one is the target's own -- so it prints its absolute address and no rebasing or
 * file scanning is needed. The alternative (scanning the binary for a `b .` and rebasing to
 * the load address) is how an unaligned byte-pattern gets mistaken for an instruction: a
 * scan of one engine dump found 6982 hits for the word and only 4 were real. */
__attribute__((noinline, used, naked)) void call_gadget(void)
{
    __asm__ volatile("b .\n" ::: "memory");
}

int main(void)
{
    volatile int spin = 0;
    uintptr_t base = (uintptr_t)&main;
    setvbuf(stdout, NULL, _IONBF, 0);

    printf("READY\n");
    /* ABSOLUTE addresses, not offsets. The caller should not have to add a load address to
     * an offset: this device's shell is toybox, whose awk has no strtonum(), so the
     * addition silently produced an empty string and the tracer was handed func=0. Printing
     * what the linker already resolved removes the arithmetic entirely. */
    printf("BASE=%#" PRIxPTR "\n", base);
    printf("CALL_ADD=%#" PRIxPTR "\n",  (uintptr_t)&call_add  - base);
    printf("CALL_FMUL=%#" PRIxPTR "\n", (uintptr_t)&call_fmul - base);
    printf("CALL_SUM8=%#" PRIxPTR "\n", (uintptr_t)&call_sum8 - base);
    printf("CALL_DEEP=%#" PRIxPTR "\n", (uintptr_t)&call_deep - base);
    printf("ABS_ADD=%#" PRIxPTR "\n",  (uintptr_t)&call_add);
    printf("ABS_FMUL=%#" PRIxPTR "\n", (uintptr_t)&call_fmul);
    printf("ABS_SUM8=%#" PRIxPTR "\n", (uintptr_t)&call_sum8);
    printf("ABS_DEEP=%#" PRIxPTR "\n", (uintptr_t)&call_deep);
    printf("GADGET=%#" PRIxPTR "\n", (uintptr_t)&call_gadget);
    printf("PID=%d\n", (int)getpid());
    printf("SPINNING\n");

    /* No syscall in the loop. A tracer steers PC here, so the thread must be RUNNING --
     * a thread parked in a syscall is the state this device cannot step out of, and the
     * loop body having no syscall is what keeps that true. */
    for (;;) {
        spin++;
        if (spin == 0) printf("spin wrapped\n");   /* unreachable; keeps spin live */
    }
    return 0;
}
