/* How fast is each write mechanism, measured?

 * The review's row-16 column says ptrace costs "millisecond latency: context-switching
 * to a user-space tracer". That is the cost of ONE stop. onleave2.c does not do one
 * stop -- it single-steps from wherever the thread is to the call site, then through the
 * callee's body, then to the return address. That is hundreds or thousands of
 * NT_PRSTATUS round trips, so the real cost is the review's figure times the stop count.
 *
 * MEASURED, not asserted:
 *   1. perf_event_open on a hot loop: traps per second, and what the target observes.
 *      rdwatch prints the count it read, so the rate is (traps / window).
 *   2. ptrace single-step: how long a fixed number of stops takes end to end, which is
 *      the per-stop cost including both context switches.
 *   3. What the target does meanwhile: pt_spin's loop is `acc = acc*K + C`, so its
 *      iteration count is visible in its own arithmetic. A hooked run that finishes
 *      early is a target that was slowed, and that number is the thing that matters --
 *      not the tracer's wall clock.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define NT_PRSTATUS 1

static double now_s(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

static int pt_get(pid_t pid, uint64_t *r)
{
    struct iovec iov;
    memset(r, 0, 272);
    iov.iov_base = r;
    iov.iov_len = 272;
    return ptrace(PTRACE_GETREGSET, pid, (void *)(long)NT_PRSTATUS, &iov) == -1 ? -1 : 0;
}

int main(int argc, char **argv)
{
    pid_t pid = (pid_t)atoi(argv[1]);
    int stops = argc > 2 ? atoi(argv[2]) : 500;
    uint64_t regs[34];
    double t0, t1;
    int i, ok = 0;

    if (ptrace(PTRACE_SEIZE, pid, NULL, (void *)(long)0) == -1) {
        printf("SEIZE: %s\n", strerror(errno));
        return 1;
    }
    ptrace(PTRACE_INTERRUPT, pid, NULL, NULL);
    waitpid(pid, NULL, 0);
    pt_get(pid, regs);

    /* Already stopped. Time N single-steps: each is one stop, one context switch out
     * and one back, so N steps is N times the review's quoted cost. */
    t0 = now_s();
    for (i = 0; i < stops; i++) {
        if (ptrace(PTRACE_SINGLESTEP, pid, NULL, NULL) == -1) break;
        if (waitpid(pid, NULL, 0) < 0) break;
        if (pt_get(pid, regs) != 0) break;
        ok++;
    }
    t1 = now_s();
    printf("ptrace single-step: %d stops in %.3f s\n", ok, t1 - t0);
    if (ok) {
        printf("  per stop          = %.1f us\n", (t1 - t0) / ok * 1e6);
        printf("  the review's quoted per-trap cost, times 1 stop, is the floor.\n");
        printf("  onleave2 needs the walk to the call site AND the body, so the\n"
               "  real figure is this times its stop count, not this alone.\n");
    }
    ptrace(PTRACE_DETACH, pid, NULL, NULL);
    return 0;
}
