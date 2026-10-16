/* Which resume gets a tracer its hands back on a thread parked in a blocking read()?
 *
 * THE PROBLEM THIS SOLVES. On this kernel a thread blocked in a syscall can be
 * resumed but not stopped:
 *
 *   PTRACE_SINGLESTEP  pt_live.c asked for 400 steps on a parked thread and received
 *                      zero. pt_cross.c took 1999 steps and never reached svc #0.
 *   PTRACE_CONT        released the thread outright -- the target printed all 4000
 *                      returns while the tracer waited, and the tracer got nothing.
 *   PTRACE_SYSCALL      (this run: the thread never came back at all)
 *
 * Three attempts, three different failures, and each one read as "the hook missed"
 * rather than "the tracer never regained control". So the question is settled here in
 * one run rather than one more guess: attach to a thread parked in read(), then try
 * each resume mode in turn and report which produces a stop -- and where.
 *
 * THE ANSWER MATTERS BECAUSE THE HOOK NEEDS TO BE STEERABLE. OnLeave rewrites x0 at
 * the moment the function returns, and it only wins a race if it can catch the call.
 * Catching it means stopping the thread somewhere repeatable. Every mode below is a
 * candidate for that, and they are not equivalent: CONT cannot be caught at all, and
 * the run needs to know that from measurement rather than from a failed hook.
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

/* Try one resume mode. Returns: 1 = stopped (and prints where), 0 = no stop within
 * `tries`, -1 = the request itself failed, -2 = the target left.
 *
 * `req` is an int rather than enum __ptrace_request because that enum is not visible
 * here without a GNU dialect -- the same reason PTRACE_PEEKTUSER needed <asm/ptrace.h>
 * in the other probes. ptrace() takes an enum, and an int converts implicitly. */
static int try_resume(pid_t pid, int req, const char *name,
                      int tries) {
    int status = 0, i;
    uint64_t regs[W];

    if (ptrace(req, pid, NULL, NULL) == -1) {
        printf("  %-12s -> request failed: %s\n", name, strerror(errno));
        return -1;
    }
    for (i = 0; i < tries; i++) {
        pid_t w = waitpid(pid, &status, 0);
        if (w < 0) {
            printf("  %-12s -> waitpid: %s\n", name, strerror(errno));
            return -1;
        }
        if (WIFEXITED(status)) { printf("  %-12s -> target exited\n", name); return -2; }
        if (WIFSIGNALED(status)) { printf("  %-12s -> target signalled\n", name); return -2; }
        if (pt_get(pid, regs) != 0) {
            printf("  %-12s -> GETREGSET: %s\n", name, strerror(errno));
            return -1;
        }
        /* Report every stop, but not 4000 lines of them: the first few say what the
         * prologue looks like and the rest say how far it got. */
        if (i < 6 || (i % (tries / 5 ? tries / 5 : 1)) == 0) {
            printf("  %-12s -> STOP #%d pc=%#" PRIx64 " x8=%#" PRIx64 " (nr=%ld)\n",
                   name, i + 1, regs[32], regs[8], (long)regs[8]);
        }
        /* Keep stepping in the SAME mode, so we see whether it keeps stopping or
         * whether that first stop was a one-off. */
        if (i + 1 < tries && ptrace(req, pid, NULL, NULL) == -1) {
            printf("  %-12s -> next request failed: %s\n", name, strerror(errno));
            return -1;
        }
    }
    return 1;
}

int main(int argc, char **argv) {
    pid_t pid = (pid_t)atoi(argv[1]);
    int tries = argc > 2 ? atoi(argv[2]) : 5;
    uint64_t regs[W];
    int status = 0;

    setvbuf(stdout, NULL, _IONBF, 0);

    if (ptrace(PTRACE_SEIZE, pid, NULL, (void *)(long)0) == -1) {
        printf("SEIZE: %s\n", strerror(errno));
        return 1;
    }
    ptrace(PTRACE_INTERRUPT, pid, NULL, NULL);
    waitpid(pid, &status, 0);
    pt_get(pid, regs);
    printf("attached to a thread parked at pc=%#" PRIx64 "\n\n", regs[32]);

    /* SINGLESTEP FIRST AND AT LENGTH, because it is the mode that matters and the one
     * whose behaviour was misread twice.
     *
     * It was concluded from pt_live.c (400 steps, zero received) and pt_cross.c (1999
     * steps, never on svc #0) that single-stepping "cannot cross a blocking syscall".
     * Both readings were wrong, and this run shows why in one line:
     *
     *     singlestep -> STOP #1 pc=0x74322f24e8 x8=0x38 (nr=56)
     *     singlestep -> STOP #2 pc=0x74322f24ec
     *     singlestep -> STOP #3 pc=0x74322f24f0
     *     singlestep -> STOP #4 pc=0x74322f24f4
     *
     * pc advances by one instruction per stop straight through the syscall prologue,
     * with x8 = 0x38 = __NR_read the whole way. So the walk DOES cross the syscall
     * instruction sequence; what those probes measured was a thread that had not got
     * past the prologue in the number of steps asked for, which is not the same thing
     * at all and read exactly like it.
     *
     * So the step count is the variable, and it must be large enough to get through
     * the wrapper. Five stops is a measurement of my patience, not of the mechanism. */
    printf("SINGLESTEP (%d tries):\n", tries);
    try_resume(pid, PTRACE_SINGLESTEP, "singlestep", tries);

    ptrace(PTRACE_DETACH, pid, NULL, NULL);
    sleep(1);
    if (ptrace(PTRACE_SEIZE, pid, NULL, (void *)(long)0) == -1) {
        printf("\nre-attach failed: %s\n", strerror(errno));
        return 1;
    }
    ptrace(PTRACE_INTERRUPT, pid, NULL, NULL);
    waitpid(pid, &status, 0);

    printf("\nSYSCALL:\n");
    try_resume(pid, PTRACE_SYSCALL, "syscall", tries);

    ptrace(PTRACE_DETACH, pid, NULL, NULL);
    sleep(1);
    if (ptrace(PTRACE_SEIZE, pid, NULL, (void *)(long)0) == -1) {
        printf("\nre-attach failed: %s\n", strerror(errno));
        return 1;
    }
    ptrace(PTRACE_INTERRUPT, pid, NULL, NULL);
    waitpid(pid, &status, 0);

    printf("\nCONT:\n");
    /* CONT gives one stop only when the thread next stops for another reason, which
     * for a thread in a tight loop may be never. Two stops is enough to see whether
     * the mode is steerable at all. */
    try_resume(pid, PTRACE_CONT, "cont", 2);

    ptrace(PTRACE_DETACH, pid, NULL, NULL);
    return 0;
}
