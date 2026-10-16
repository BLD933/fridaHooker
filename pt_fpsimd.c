/* Is FP/SIMD reachable on the ptrace path?
 *
 * A REVIEW CLAIM, and it is checkable, so it gets checked rather than believed.
 *
 * What I wrote in three places and in the memory file:
 *
 *     struct pt_regs is regs[31] + sp + pc + pstate, so d0/s0 is unreachable through
 *     ANY mechanism here. A property of the handle, not a gap.
 *
 * That is true of perf_event_open and of the KPM's pt_regs -- perf_reg_value() caps at
 * PERF_REG_ARM64_MAX (33) and there is no d0 in it. It is NOT obviously true of ptrace,
 * because PTRACE_GETREGSET takes a note-type argument and NT_PRFPREG is a DIFFERENT one
 * from NT_PRSTATUS: the kernel serves it from fpsimd_get(), which hands back
 *
 *     struct user_fpsimd_state { __uint128_t vregs[32]; __u32 fpsr; __u32 fpcr; }
 *
 * -- d0-d31, s0-s31 and q0-q31 all in vregs. If so, the limit I stated is a limit of the
 * perf path, and saying "any mechanism" makes it false now that a ptrace backend exists.
 *
 * The ball's position is a double in MEMORY (ball+0x20), which Memory can write without
 * any of this -- so the practical question is whether a float ARGUMENT or a float
 * RETURN can be intercepted, which is a different capability and the one worth answering.
 *
 * What this does: read and write vregs[0] through NT_PRFPREG, on a thread parked in a
 * syscall, and report what came back. A register full of zeroes and a register that
 * refuses are different results and only one of them is the answer.
 */
#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <inttypes.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef NT_PRSTATUS
#define NT_PRSTATUS 1
#endif
/* NT_PRFPREG is 2 on every Linux arch. Named here rather than taken from <elf.h>, which
 * guards it behind __USE_GNU and this is built -std=c11 -- and the same shadowing that
 * hid PTRACE_GETREGS earlier would hide this. */
#ifndef NT_PRFPREG
#define NT_PRFPREG 2
#endif

/* struct user_fpsimd_state: 32 x 16 bytes, then fpsr, fpcr. 528 bytes. */
#define FPSIMD_BYTES (32 * 16 + 8)

int main(int argc, char **argv) {
    pid_t pid = (pid_t)atoi(argv[1]);
    /* A distinctive d0 to write: 0x4000_0000_0000_0000 is 2.0 as a double and 0x40000000
     * as a float, so a caller that prints either one shows the change. */
    unsigned __int128 want = ((unsigned __int128)0x40000000ULL << 64) | 0x40000000ULL;
    unsigned char buf[FPSIMD_BYTES + 64];
    struct iovec iov;
    int status = 0, i;
    int got_written = 0;

    setvbuf(stdout, NULL, _IONBF, 0);

    if (ptrace(PTRACE_SEIZE, pid, NULL, (void *)(long)0) == -1) {
        printf("SEIZE: %s\n", strerror(errno));
        return 1;
    }
    ptrace(PTRACE_INTERRUPT, pid, NULL, NULL);
    waitpid(pid, &status, 0);

    /* GET, so we know the note type is served at all before writing to it. */
    memset(buf, 0, sizeof(buf));
    iov.iov_base = buf;
    iov.iov_len = sizeof(buf);
    if (ptrace(PTRACE_GETREGSET, pid, (void *)(long)NT_PRFPREG, &iov) == -1) {
        printf("GETREGSET(NT_PRFPREG=%d): %s\n", NT_PRFPREG, strerror(errno));
        printf("=> FP/SIMD is NOT reachable over ptrace here either.\n");
        ptrace(PTRACE_DETACH, pid, NULL, NULL);
        return 1;
    }
    printf("GETREGSET(NT_PRFPREG=%d) ok: kernel took %zu bytes\n", NT_PRFPREG, iov.iov_len);
    printf("  (a full user_fpsimd_state is %d bytes)\n", FPSIMD_BYTES);
    printf("  d0 before = %016" PRIx64 "%016" PRIx64 "\n",
           (uint64_t)(*(unsigned __int128 *)buf >> 64), (uint64_t)*(unsigned __int128 *)buf);
    printf("  fpsr      = %08x  fpcr = %08x\n",
           *(uint32_t *)(buf + 32 * 16), *(uint32_t *)(buf + 32 * 16 + 4));

    if (iov.iov_len < (unsigned long)FPSIMD_BYTES) {
        printf("=> only %zu bytes returned, short of the %d a vregs[32] needs.\n",
               iov.iov_len, FPSIMD_BYTES);
        ptrace(PTRACE_DETACH, pid, NULL, NULL);
        return 1;
    }

    /* WRITE d0, then read it back through a second GET. Reading back matters: a SET that
     * answers 0 has not necessarily written anything, and that is exactly the kind of
     * success this project has been taken in by. */
    *(unsigned __int128 *)buf = want;
    iov.iov_base = buf;
    iov.iov_len = FPSIMD_BYTES;
    if (ptrace(PTRACE_SETREGSET, pid, (void *)(long)NT_PRFPREG, &iov) == -1) {
        printf("SETREGSET(NT_PRFPREG): %s\n", strerror(errno));
        ptrace(PTRACE_DETACH, pid, NULL, NULL);
        return 1;
    }
    got_written = 1;
    printf("SETREGSET ok\n");

    memset(buf, 0, sizeof(buf));
    iov.iov_base = buf;
    iov.iov_len = sizeof(buf);
    if (ptrace(PTRACE_GETREGSET, pid, (void *)(long)NT_PRFPREG, &iov) == -1) {
        printf("read-back GETREGSET: %s\n", strerror(errno));
    } else {
        unsigned __int128 back = *(unsigned __int128 *)buf;
        printf("  d0 after  = %016" PRIx64 "%016" PRIx64 "  %s\n",
               (uint64_t)(back >> 64), (uint64_t)back,
               back == want ? "READ BACK IDENTICAL -- FP/SIMD WRITES WORK"
                            : "read-back differs (set reported OK but did not stick)");
    }
    /* Also confirm the GPRs still work, so a claim about FP is not a claim about a probe
     * that has stopped functioning. */
    {
        unsigned __int128 scratch;
        memset(buf, 0, sizeof(buf));
        iov.iov_base = buf;
        iov.iov_len = sizeof(buf);
        if (ptrace(PTRACE_GETREGSET, pid, (void *)(long)NT_PRSTATUS, &iov) == 0) {
            uint64_t *g = (uint64_t *)buf;
            printf("  GPR path still fine: pc=%#" PRIx64 " x30=%#" PRIx64 "\n", g[32], g[30]);
        } else {
            printf("  GPR path: %s\n", strerror(errno));
        }
        (void)scratch;
    }
    (void)i;
    ptrace(PTRACE_DETACH, pid, NULL, NULL);
    return got_written ? 0 : 1;
}
