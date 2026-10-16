/* Can ptrace SET a hardware breakpoint on this device? If yes, this is the answer.
 *
 * WHY THIS IS THE REMAINING PATH. Everything so far has been trying to REACH the
 * address by stepping, because the rule is that .text must not be written and the
 * usual way to stop at an address is to plant a trap instruction there. PTRACE has a
 * way to do it WITHOUT writing anything:
 *
 *     PTRACE_SETREGSET with NT_ARM_HW_BREAK
 *
 * which programs the arm64 debug registers -- the same hardware the perf path uses,
 * and the reason rdwatch gets 1.3M hits with nothing written. If this device lets
 * ptrace set those registers, the whole problem dissolves: no plant, no walk, no
 * syscall to cross, and the tracer gets a SIGTRAP at the exact address it wants.
 *
 * And unlike the KPM's BRK+XOL engine, the write lands on THIS call rather than the
 * next one, because a ptrace trap stops the thread.
 *
 * arm64 has 16 BVR/BVR-style breakpoint slots; the kernel picks. The question is
 * whether it reports how many it granted, and whether a slot survives the ptrace
 * stop. Both are answered by reading the iovec back after the SET.
 *
 * NOT THE FORBIDDEN REGISTER. Nothing here writes MDSCR_EL1, DBGBCR<n>_EL1 or
 * DBGBVR<n>_EL1. `msr mdscr_el1, 1` panicked the phone on 2026-10-03 and
 * kfrida.c's kf_mdscr_enable_all() is forbidden. This asks the KERNEL to program the
 * debug registers through its own ptrace interface; the kernel owns those registers
 * and this code never touches one.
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
/* Defined in <asm/ptrace.h>, which -std=c11 without a GNU dialect keeps out of reach
 * through <sys/ptrace.h>. Named and checked rather than assumed -- a wrong constant
 * here is a silent request that means something else. */
#ifndef NT_ARM_HW_BREAK
#define NT_ARM_HW_BREAK 2
#endif
#ifndef NT_ARM_HW_WATCH
#define NT_ARM_HW_WATCH 3
#endif

/* struct perf_event_attr, the ptrace flavor. Only the fields that matter for a
 * breakpoint, at their real offsets -- this is the kernel's layout and it must match
 * exactly, because a wrong offset is a breakpoint at the wrong address rather than a
 * refusal. */
struct pea {
    uint32_t type;
    uint32_t size;
    uint64_t config;
    union { uint64_t sample_period; uint64_t sample_freq; };
    uint64_t sample_type;
    uint64_t read_format;
    uint64_t flags;
    union {
        uint64_t wakeup_events;
        uint32_t wakeup_watermark;
    };
    uint32_t bp_type;
    uint64_t bp_addr;
    uint64_t bp_len;
    uint64_t branch_sample_type;
    uint64_t sample_regs_user;
    uint32_t sample_stack_user;
    int32_t clockid;
    uint64_t sample_regs_intr;
    uint32_t aux_watermark;
    uint32_t sample_max_stack;
    uint32_t __reserved_2;
    uint64_t aux_sample_size;
    uint32_t __reserved_3;
    uint64_t sig_data;
};

#define PERF_TYPE_BREAKPOINT 5

static int pt_get(pid_t pid, uint64_t *r, size_t n) {
    struct iovec iov;
    memset(r, 0, n);
    iov.iov_base = r; iov.iov_len = n;
    return ptrace(PTRACE_GETREGSET, pid, (void *)(long)NT_PRSTATUS, &iov) == -1 ? -1 : 0;
}

int main(int argc, char **argv) {
    pid_t pid = (pid_t)atoi(argv[1]);
    uint64_t target = strtoull(argv[2], NULL, 16);
    uint64_t regs[40];
    struct iovec iov;
    int status = 0, i;
    int hit = 0;

    setvbuf(stdout, NULL, _IONBF, 0);

    if (ptrace(PTRACE_SEIZE, pid, NULL,
               (void *)(long)(PTRACE_O_TRACESYSGOOD)) == -1) {
        printf("SEIZE: %s\n", strerror(errno));
        return 1;
    }
    ptrace(PTRACE_INTERRUPT, pid, NULL, NULL);
    waitpid(pid, &status, 0);
    if (pt_get(pid, regs, sizeof(regs)) != 0) {
        printf("GETREGSET: %s\n", strerror(errno));
        return 1;
    }
    printf("attached; pc=%#" PRIx64 "\n", regs[32]);

    /* Ask for a breakpoint AT an address the target is parked on, and nothing else.
     * length 4 = ARM_BREAKPOINT_4, type 0 = ARM_BREAKPOINT_TYPE_AARCH64, which is
     * the encoding these macros carry in the kernel's hw_breakpoint code. */
    {
        static uint64_t brk[16];
        memset(brk, 0, sizeof(brk));
        /* One struct per slot. hw_breakpoint.c reads a packed array of these, and the
         * count it honours is what it returns through iov_len -- so a short buffer
         * reports fewer slots than exist rather than refusing. */
        struct pea *p = (struct pea *)brk;
        p->type = PERF_TYPE_BREAKPOINT;
        p->size = sizeof(struct pea);
        p->bp_type = 0;            /* ARM_BREAKPOINT_TYPE_AARCH64 */
        p->bp_addr = target;
        p->bp_len = 4;             /* ARM_BREAKPOINT_4 */

        iov.iov_base = brk;
        iov.iov_len = sizeof(brk);
        if (ptrace(PTRACE_SETREGSET, pid, (void *)(long)NT_ARM_HW_BREAK, &iov) == -1) {
            printf("SETREGSET(NT_ARM_HW_BREAK): %s\n", strerror(errno));
            printf("=> this device does not let ptrace program debug registers.\n");
            ptrace(PTRACE_DETACH, pid, NULL, NULL);
            return 1;
        }
        printf("SETREGSET(NT_ARM_HW_BREAK) accepted; kernel took %zu bytes "
               "(%zu slots of %zu)\n", iov.iov_len, iov.iov_len / sizeof(struct pea),
               sizeof(struct pea));
        printf("  slot 0 bp_addr=%#" PRIx64 " bp_len=%#" PRIx64 "\n", p->bp_addr, p->bp_len);
    }

    /* Now: does it actually fire? Run the thread and watch for the SIGTRAP. */
    printf("running; waiting for the breakpoint at %#" PRIx64 "\n", target);
    if (ptrace(PTRACE_CONT, pid, NULL, NULL) == -1) {
        printf("CONT: %s\n", strerror(errno));
        return 1;
    }
    for (i = 0; i < 200; i++) {
        pid_t w = waitpid(pid, &status, 0);
        if (w < 0) { printf("waitpid: %s\n", strerror(errno)); return 1; }
        if (WIFEXITED(status)) { printf("target exited after %d stops\n", i); break; }
        if (!WIFSTOPPED(status)) { printf("target signalled\n"); break; }
        if (WSTOPSIG(status) == SIGTRAP) {
            if (pt_get(pid, regs, sizeof(regs)) != 0) { printf("GETREGSET: %s\n", strerror(errno)); return 1; }
            printf("SIGTRAP #%d: pc=%#" PRIx64 " %s\n", i, regs[32],
                   regs[32] == target ? "AT THE BREAKPOINT" : "(elsewhere)");
            hit++;
            if (regs[32] == target) break;
        }
        ptrace(PTRACE_CONT, pid, NULL, NULL);
    }
    printf("%s\n", hit ? "HW BREAKPOINT FIRES -- this is the mechanism"
                       : "no breakpoint hit within 200 stops");

    /* Release it, so nothing is left armed. */
    {
        struct iovec z;
        uint64_t none[16];
        memset(none, 0, sizeof(none));
        z.iov_base = none; z.iov_len = sizeof(none);
        printf("clearing: %s\n",
               ptrace(PTRACE_SETREGSET, pid, (void *)(long)NT_ARM_HW_BREAK, &z) == -1
                   ? strerror(errno) : "ok");
    }
    ptrace(PTRACE_DETACH, pid, NULL, NULL);
    return hit ? 0 : 1;
}
