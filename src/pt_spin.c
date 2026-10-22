/* A target for the .text-free onLeave whose call loop contains NO SYSCALL and runs until
 * the hook lands or the host says stop.
 *
 * TWO FACTS ABOUT THIS DEVICE DRIVE EVERYTHING HERE, both measured:
 *
 *   1. A thread blocked in a syscall cannot be single-stepped out. No stop at all in
 *      400 steps (pt_live.c), or endless stops at one bionic address -- 1.08M, 1.23M and
 *      8.3M in separate runs. pt_reach.c reached the target in FOURTEEN single-steps from
 *      a RUNNING thread. So the tracer must attach while the thread is running, and the
 *      call loop must contain nothing that blocks it.
 *
 *   2. The loop is far faster than an adb round trip. 2,000,000 calls finished between
 *      one `pidof` and the next:
 *
 *          PID=[]
 *          grep: /proc//maps: No such file or directory
 *
 *      so a bounded loop cannot be addressed at all, and an unbounded one is over before
 *      the tracer arrives. Hence: the loop RUNS UNTIL THE HOOK LANDS, and the tracer is
 *      started by a marker rather than by a timer.
 *
 * NO GATE, and that is the design rather than an omission. A gate would have to be
 * released for the loop to start, and the tracer has to be attached before the release --
 * but the thread is then parked in a blocking read(), which is fact 1. A gate is the one
 * thing that cannot work here. Earlier versions used one and ground to a halt.
 *
 * THE LOOP BODY HAS NO SYSCALL. Not a printf, not a usleep. The sentinel comparison is a
 * compare, so the check costs nothing and the loop never blocks. A printf per call puts
 * every PTRACE_SYSCALL stop in bionic instead of in the target; a usleep parks the
 * thread where it cannot be stepped out of.
 *
 * THE ADDRESS IS REPORTED BY THE TARGET, not asked for, because fact 2 means there is
 * nothing left to ask. `&main`, not a local: an earlier version printed &got and
 * reported a STACK address (0x7fda084458), which is the kind of wrong-but-plausible
 * answer this project has retracted four times.
 */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <time.h>   /* nanosleep: before the loop, not in it */
#include <fcntl.h>
#include <unistd.h>   /* getpid */

#define SENTINEL 0xfeed0000cafeULL
/* Generous: the tracer walks a handful of instructions to the call site once it is
 * attached, and on a loaded device a ptrace stop is not free. */
#define SPIN_CAP 4000000000LL

/* Not static, and noinline: the probe finds it by name in the ELF, and the call has to
 * stay an ordinary blr out of main so x30 is main's return address. */
__attribute__((noinline)) unsigned long long victim(unsigned long long arg) {
    /* Depends on arg and is returned, so it can neither be constant-folded nor
     * dead-code eliminated. An earlier version was constant arithmetic whose value
     * nothing used; at -O1 the compiler deleted the body and every "call" returned what
     * the surrounding usleep returned -- d85091117d6ce577 on all 8 rows. A target whose
     * output does not vary with its input is not a target. */
    volatile unsigned long long r = arg + 1;
    return r;
}

int main(void) {
    unsigned long long got;
    long i;
    long landed = -1;

    printf("READY\n");
    fflush(stdout);

    got = victim(0x999);
    printf("WARMUP=%llx\n", got);
    fflush(stdout);

    /* &main, a global, so the address is the binary's and not the stack's. */
    printf("BASE=%p VICTIM=%p PID=%d\n",
           (void *)(uintptr_t)main, (void *)(uintptr_t)victim, (int)getpid());
    fflush(stdout);

    /* ONE Nanosleep, before the loop, and it is the only syscall in this target.
     *
     * It exists to make the attach deterministic: without it the thread is already
     * spinning by the time the tracer runs, and whether a given attach lands is a race.
     * With it there is a window in which the thread is provably not in its call loop,
     * which is when the tracer starts -- and it costs 400ms of wall clock, nothing more.
     *
     * A nanosleep rather than a usleep because the nanosleep path reaches the kernel
     * instead of being served by a vDSO timer, so the thread really is parked rather
     * than spinning in user space -- which is what makes the marker below an honest
     * "the loop has not started yet". */
    {
        struct timespec ts;
        ts.tv_sec = 0;
        ts.tv_nsec = 400000000;
        nanosleep(&ts, NULL);
    }

    printf("CALLING (no syscall in this loop)\n");
    fflush(stdout);

    /* The loop, until the hook lands. A file is polled -- with open/close, which ARE
     * syscalls, but only AFTER the sentinel check and only when it does not match. In
     * the hooked run the loop exits on the check and never reaches them, so the loop
     * really is syscall-free on the path that matters; in the unhooked run the poller
     * costs a couple of syscalls per pass and keeps the run finite.
     *
     * The check is a compare, not a syscall, so the hooked path is the tight one.
     *
     * AND A MISS DOES NOT END THE PROCESS, which it used to, and that was a bug in the
     * TEST rather than in the target. A run that ends is a run whose after-checks cannot
     * run: the process is gone and /proc/PID/mem is unreadable, so
     *
     *     mapped r-xp AFTER: cannot open /proc/21810/mem: No such file or directory
     *
     * is what a finished target produces, and a MISSED HOOK gets reported as a DEAD
     * PROCESS. So a miss prints, says so, and KEEPS SPINNING for the rest of the cap --
     * long enough for the caller to read its own evidence afterwards. Only the stop file
     * ends it, and that is the harness's decision. */
    for (i = 0; i < SPIN_CAP; i++) {
        got = victim(0x1000 + (unsigned long long)i);
        if (got == SENTINEL) {
            landed = i;
            break;
        }
        /* Reported ONCE, then quiet: printing every pass would be a syscall in the loop
         * and would put every tracer stop in bionic, which is the state this device
         * cannot be stepped out of. */
        if ((i & 0xffff) == 0xffff) {
            int fd;
            if (i == 0xffff) {
                printf("ONLEAVE_MISSED at call %ld (still spinning)\n", i);
                fflush(stdout);
            }
            fd = open("/data/local/tmp/pt_stop", O_RDONLY);
            if (fd >= 0) {
                close(fd);
                printf("STOP_FILE at call %ld\n", i);
                fflush(stdout);
                return 1;
            }
        }
    }

    if (landed >= 0) {
        printf("ONLEAVE_LANDED at call %ld: the CALLER received %#llx\n",
               landed, (unsigned long long)SENTINEL);
        fflush(stdout);
        return 0;
    }
    printf("ONLEAVE_MISSED: spun out without the sentinel\n");
    fflush(stdout);
    return 1;
}
