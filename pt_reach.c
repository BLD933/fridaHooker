/* Does SINGLESTEP stop at the instruction AFTER a blr? If it does, the hook is
 * reachable in a handful of steps and nothing else is needed.
 *
 * WHY THIS IS THE QUESTION THAT DECIDES EVERYTHING. Everything so far has tried to get
 * a tracer to a place where it can step, and this device defeats that: a thread blocked
 * in a syscall is stepped through endlessly (16.89M stops at one libc pc) or not at all
 * (400 stops, none received). Both are the same fact -- this kernel does not hand a
 * single-step tracer back from a blocked syscall.
 *
 * So the tracer must attach to a thread that is NOT in a syscall, and the only moment
 * guaranteed to be true is INSIDE the call loop between the syscall boundaries. The
 * target calls victim() then usleep(1000); the usleep blocks, so a tracer that attaches
 * mid-loop is attached to a blocked thread, which is the wall again.
 *
 * WHICH SUGGESTS THE OBVIOUS TEST: does single-stepping get through usleep? It should,
 * because usleep RETURNS -- the thread is not blocked forever, only briefly, and the
 * question is whether the kernel reports the return. btshape's gate read() never returns
 * until a host writes to a FIFO, and that one hangs. A 1ms sleep that returns on its own
 * is a different case, and it is the case that matters.
 *
 * So: attach, then single-step for a bounded number of stops, reporting whether pc ever
 * reaches the target's own address range. If it does, the walk out of libc is short in
 * practice even though it looked infinite before, and onleave2.c works with a sleep-loop
 * target. If it does not, the conclusion is that this device cannot single-step out of a
 * syscall at all, and only PTRACE_SYSCALL's syscall boundaries are available as
 * waypoints -- in which case the hook has to be built around those, not around stepping.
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
#define REGS_BYTES 272
#define W 34

static int pt_get(pid_t pid, uint64_t *r) {
    struct iovec iov;
    memset(r, 0, REGS_BYTES);
    iov.iov_base = r; iov.iov_len = REGS_BYTES;
    return ptrace(PTRACE_GETREGSET, pid, (void *)(long)NT_PRSTATUS, &iov) == -1 ? -1 : 0;
}

int main(int argc, char **argv) {
    pid_t pid = (pid_t)atoi(argv[1]);
    uint64_t lo = strtoull(argv[2], NULL, 16);
    uint64_t hi = strtoull(argv[3], NULL, 16);
    int budget = argc > 4 ? atoi(argv[4]) : 20000;
    uint64_t regs[W], first_pc = 0;
    int status = 0, i;
    int reached = 0, first_reach = -1;

    setvbuf(stdout, NULL, _IONBF, 0);

    if (ptrace(PTRACE_SEIZE, pid, NULL, (void *)(long)0) == -1) {
        printf("SEIZE: %s\n", strerror(errno));
        return 1;
    }
    ptrace(PTRACE_INTERRUPT, pid, NULL, NULL);
    waitpid(pid, &status, 0);
    if (pt_get(pid, regs) != 0) { printf("GETREGSET: %s\n", strerror(errno)); return 1; }
    first_pc = regs[32];
    printf("attached pc=%#" PRIx64 "; target=[%#" PRIx64 ",%#" PRIx64 ")\n",
           first_pc, lo, hi);
    printf("single-stepping up to %d times, watching for pc inside the target\n\n", budget);

    for (i = 1; i <= budget; i++) {
        if (ptrace(PTRACE_SINGLESTEP, pid, NULL, NULL) == -1) {
            printf("%d SINGLESTEP: %s\n", i, strerror(errno));
            break;
        }
        if (waitpid(pid, &status, 0) < 0) { printf("%d waitpid: %s\n", i, strerror(errno)); break; }
        if (!WIFSTOPPED(status)) {
            printf("%d target %s\n", i, WIFEXITED(status) ? "exited" : "signalled");
            break;
        }
        if (pt_get(pid, regs) != 0) { printf("%d GETREGSET: %s\n", i, strerror(errno)); break; }

        if (regs[32] >= lo && regs[32] < hi) {
            reached = 1;
            first_reach = i;
            printf("\n*** REACHED THE TARGET at stop %d: pc=%#" PRIx64 "\n", i, regs[32]);
            printf("*** so the walk out of libc is %d steps, not millions.\n", i);
            break;
        }
        if (i <= 3 || i % 2000 == 0) {
            printf("  %6d pc=%#" PRIx64 " x8=%#" PRIx64 "\n", i, regs[32], regs[8]);
        }
    }
    if (!reached) {
        printf("\n=> never reached [%#" PRIx64 ",%#" PRIx64 ") in %d steps "
               "(last pc=%#" PRIx64 ", started at %#" PRIx64 ")\n",
               lo, hi, budget, regs[32], first_pc);
        printf("   => this kernel does not hand a single-step tracer back from a\n"
               "      blocked syscall. Only PTRACE_SYSCALL boundaries are waypoints.\n");
    }
    ptrace(PTRACE_DETACH, pid, NULL, NULL);
    (void)first_reach;
    return reached ? 0 : 1;
}
