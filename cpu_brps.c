/* Is POOL_SIZE=6 right for THIS cpu, read from the architecture register?
 *
 * The review claims 6 matches ID_AA64DFR0_EL1.BRPs, and that pinning POOL_SIZE to the
 * measured value rather than assuming 4 or 8 is right. Both are checkable: ID_AA64DFR0_EL1
 * is readable from EL0 on arm64, and BRPs is bits [15:12].
 *
 * TWO S ASSEMBLY FORMS WERE WRONG BEFORE THIS ONE, and both errors are informative:
 *
 *   1. "mrs %0, " with the register number as an inline-asm OPERAND:
 *
 *          unknown token in expression
 *            __asm__ volatile("mrs %0, " : "=r"(v) : "r"(op) : "memory");
 *          mrs x20,
 *
 *      op0/op1/op2/CRn/CRm are encoded in the instruction's fixed fields; they cannot be
 *      registers.
 *
 *   2. "mrs %0, 3, 0, 0, 4" with the numbers inline:
 *
 *          expected readable system register
 *            __asm__ volatile("mrs %0, 3, 0, 0, 4" : "=r"(v) : : "memory");
 *          mrs x19, 3, 0, 0, 4
 *
 *      The accepted spelling uses the REGISTER NAME: "mrs %0, ID_AA64DFR0_EL1", which
 *      the assembler expands to the encoding itself. Anything the preprocessor can
 *      paste into the string works, and nothing else does.
 */
#include <stdio.h>
#include <stdint.h>

static inline uint64_t read_id_aarch64(void)
{
    uint64_t v;
    __asm__ volatile("mrs %0, ID_AA64DFR0_EL1" : "=r"(v) : : "memory");
    return v;
}

int main(void)
{
    uint64_t dfr0 = read_id_aarch64();
    unsigned brps = (unsigned)((dfr0 >> 12) & 0xF);
    unsigned wrps = (unsigned)((dfr0 >> 20) & 0xF);
    unsigned ctx  = (unsigned)((dfr0 >> 28) & 0xF);

    printf("ID_AA64DFR0_EL1 = %#018lx\n", dfr0);
    printf("  BRPs (breakpoint slots) = %u  -> POOL_SIZE should be %u\n",
           brps, brps ? brps : 1);
    printf("  WRPs (watchpoint slots) = %u\n", wrps);
    printf("  context size            = %u\n", ctx);
    printf("\nmeasured on this device  = 6 armed, 2 refused at 8\n");
    printf("%s\n", brps == 6
           ? "MATCH -- the architecture register agrees with the measurement."
           : "MISMATCH -- the register disagrees with the measurement.");
    return brps == 6 ? 0 : 1;
}
