/* Which arm64 debug slots does this device actually grant, and who holds them?
 *
 * ENOSPC, not EINVAL. PTRACE_SETREGSET(NT_ARM_HW_BREAK) with a well-formed
 * perf_event_attr came back ENOSPC on 2026-10-16, which is the kernel saying "I
 * understand the request and I have no slot" -- not "I do not support this". Those
 * are different answers and they point at different fixes.
 *
 * arm64 splits its debug registers: 6 BAS, 6 BVR and 4 SSR slots, so SIX execute
 * breakpoints should be available. Getting ENOSPC on the first one means something
 * already holds them -- most likely the KPM, which owns the engine's BRK+XOL rules
 * and programs the debug registers through its own path. If so, the two mechanisms
 * are in direct competition for one set of registers, which is worth knowing rather
 * than guessing at.
 *
 * This asks the question three ways, because the answer decides which route is even
 * possible:
 *   1. one breakpoint          -- the plainest request
 *   2. the same with the count returned -- does iov_len report what was granted?
 *   3. with a deliberately bad address -- EINVAL proves the request is parsed at all
 *      rather than refused wholesale, which is what makes ENOSPC meaningful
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
#ifndef NT_ARM_HW_BREAK
#define NT_ARM_HW_BREAK 2
#endif

struct pea {
    uint32_t type;
    uint32_t size;
    uint64_t config;
    uint64_t sample_period;
    uint64_t sample_type;
    uint64_t read_format;
    uint64_t flags;
    uint64_t wakeup_events;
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

static int try_brk(pid_t pid, uint64_t addr, uint64_t len, int nslots,
                   const char *label) {
    static uint64_t brk[64];
    struct iovec iov;
    struct pea *p = (struct pea *)brk;
    int i;

    memset(brk, 0, sizeof(brk));
    for (i = 0; i < nslots && i < 16; i++) {
        p[i].type = PERF_TYPE_BREAKPOINT;
        p[i].size = sizeof(struct pea);
        p[i].bp_type = 0;
        p[i].bp_addr = addr;
        p[i].bp_len = len;
    }
    iov.iov_base = brk;
    iov.iov_len = (size_t)nslots * sizeof(struct pea);
    if (ptrace(PTRACE_SETREGSET, pid, (void *)(long)NT_ARM_HW_BREAK, &iov) == -1) {
        printf("%-34s -> ERR %s\n", label, strerror(errno));
        return -1;
    }
    printf("%-34s -> OK, kernel took %zu bytes = %zu slots\n",
           label, iov.iov_len, iov.iov_len / sizeof(struct pea));
    return 0;
}

int main(int argc, char **argv) {
    pid_t pid = (pid_t)atoi(argv[1]);
    uint64_t addr = strtoull(argv[2], NULL, 16);
    uint64_t regs[40];
    int status = 0;

    setvbuf(stdout, NULL, _IONBF, 0);

    if (ptrace(PTRACE_SEIZE, pid, NULL, (void *)(long)0) == -1) {
        printf("SEIZE: %s\n", strerror(errno));
        return 1;
    }
    ptrace(PTRACE_INTERRUPT, pid, NULL, NULL);
    waitpid(pid, &status, 0);
    pt_get(pid, regs, sizeof(regs));
    printf("attached; pc=%#" PRIx64 "\n", regs[32]);
    printf("(target address %#" PRIx64 ")\n\n", addr);

    /* 1: the plainest request. */
    try_brk(pid, addr, 4, 1, "1 breakpoint, len 4");
    /* 2: ask for several, to see whether the count is reported back. */
    try_brk(pid, addr, 4, 4, "4 breakpoints, len 4");
    /* 3: a deliberately impossible request. EINVAL here proves the request is parsed
     * rather than refused wholesale, which is what makes the ENOSPC above meaningful
     * instead of "this interface is not supported". */
    try_brk(pid, addr, 99, 1, "1 breakpoint, len 99 (invalid)");
    try_brk(pid, 1, 4, 1, "1 breakpoint at address 1");

    /* 4: a DATA watchpoint instead. A different register file (WVR), so a different
     * answer here localises the exhaustion to execute breakpoints specifically. */
    {
        struct iovec iov;
        static uint64_t w[64];
        struct pea *p = (struct pea *)w;
        memset(w, 0, sizeof(w));
        p->type = PERF_TYPE_BREAKPOINT;
        p->size = sizeof(struct pea);
        p->bp_type = 3;            /* ARM_BREAKPOINT_TYPE_AARCH64_WATCH */
        p->bp_addr = addr & ~7ULL;
        p->bp_len = 8;             /* watch 8 bytes */
        iov.iov_base = w;
        iov.iov_len = sizeof(struct pea);
        printf("%-34s -> %s\n", "1 data watchpoint, len 8",
               ptrace(PTRACE_SETREGSET, pid, (void *)(long)3, &iov) == -1
                   ? strerror(errno) : "OK");
    }

    /* Clear anything that landed, so nothing is left armed on the target. */
    {
        struct iovec iov;
        uint64_t none[64];
        memset(none, 0, sizeof(none));
        iov.iov_base = none; iov.iov_len = sizeof(none);
        ptrace(PTRACE_SETREGSET, pid, (void *)(long)NT_ARM_HW_BREAK, &iov);
        ptrace(PTRACE_SETREGSET, pid, (void *)(long)3, &iov);
    }
    ptrace(PTRACE_DETACH, pid, NULL, NULL);
    return 0;
}
