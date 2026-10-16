/* A target that stays alive long enough for a slow ptrace walk to reach its entry.
 *
 * WHY THIS EXISTS. The first version of this target ran 8 calls with a 1.5s usleep
 * and finished in ~12s. The probe walks from libc start-up to the entry at ONE
 * PTRACE_STOP PER INSTRUCTION -- there is no hardware breakpoint available and
 * nothing may be planted in .text -- so on this device it gets ~4 stops per second
 * and had covered 38 of the thousands needed when the target exited. The probe then
 * reported:
 *
 *     GETREGSET at 34 stops: No such process
 *
 * which reads like a register-access failure and is actually the target finishing on
 * schedule. Measured directly: with the probe attached, TracerPid was live for 8s and
 * the target advanced one line per 2s; untraced it printed all 8 lines at once.
 *
 * So the target has to outlast the walk, not just be interesting. A gate the HOST
 * controls does that without the fake cost of a long sleep:
 *
 *   READY                     the walk starts here
 *   <waits on a FIFO for GO>   however long the walk needs
 *   the calls                 now, while the probe is already in position
 *   DONE
 *
 * btshape's gate could not be used here for the opposite reason: it blocks in read()
 * with no exit stop on this kernel, which strands the tracer. This one blocks too --
 * it is the same device limitation -- so the probe must attach while the target is
 * ALREADY parked, and the gate is released only after the probe says it is in
 * position. pt_run4.sh does exactly that: it waits for the probe's own output, not a
 * fixed sleep.
 *
 * That ordering is the whole point and is what makes this a test rather than a
 * coincidence. A fixed sleep would be a race: fast enough on an idle device, and a
 * flake on a loaded one.
 */
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#define SENTINEL 0xfeed0000cafeULL
#define GATE "/data/local/tmp/pt_gate"

/* Not static, and noinline: the probe finds it by name in the ELF, and the call has
 * to stay an ordinary blr out of main so x30 is main's return address. */
__attribute__((noinline)) unsigned long long victim(unsigned long long arg) {
    /* Depends on arg and is returned, so it can neither be constant-folded nor
     * dead-code eliminated. An earlier version was pure arithmetic whose value nothing
     * used; at -O1 the compiler deleted the body and every "call" returned what the
     * surrounding usleep returned. A target whose output does not vary with its input
     * is not a target. */
    return arg + 1;
}

int main(int argc, char **argv) {
    unsigned long long got;
    unsigned long long *rets;
    int n = argc > 1 ? atoi(argv[1]) : 3;
    int fd, i;

    /* Returns are buffered rather than printed as they happen, so the call loop holds
     * no syscall at all. See the loop for why that is the whole point. */
    rets = calloc((size_t)(n > 0 ? n : 1), sizeof(*rets));
    if (!rets) {
        printf("OOM\n");
        return 1;
    }

    /* The gate is a WARM-UP CALL, not a gate in front of the hooked one, and the
     * difference is the whole design.
     *
     * A gate in front of the hooked call cannot work here. The tracer has to ATTACH
     * to a thread it can single-step, and a thread parked in read() cannot be
     * stepped at all: PTRACE_SINGLESTEP reports nothing until the syscall returns.
     * Measured -- pt_live.c attaches to the parked thread and asks for 400 steps and
     * gets nothing, and pt_cross.c takes 1999 steps without ever reaching svc #0. A
     * tracer on a blocked syscall is not slow, it is inert.
     *
     * So the target does its warm-up, opens the gate, and then calls victim() in a
     * LOOP with nothing between the calls: no sleep, no I/O, no syscall. The thread is
     * therefore never blocked again, so a tracer that attaches during the loop is
     * attached to something it can step, and there is always another call coming.
     *
     * The loop is long (the host passes n) for the same reason: one call and the thread
     * has come round again by the time the tracer finishes attaching, so a short loop
     * is a race. 200 calls is long enough that attaching loses the race in the other
     * direction.
     *
     * Only the walk from the call site into the callee is ever executed by the tracer,
     * and that is a handful of instructions inside this file's own .text. */
    printf("READY\n");
    fflush(stdout);

    /* Warm-up: one call before the gate, with nothing attached. */
    got = victim(0x999);
    printf("WARMUP=%llx\n", got);
    fflush(stdout);

    fd = open(GATE, O_RDONLY);
    if (fd < 0) {
        printf("GATE_OPEN_FAILED\n");
        return 1;
    }
    {
        char c;
        if (read(fd, &c, 1) != 1) {
            printf("GATE_READ_FAILED\n");
            return 1;
        }
    }
    close(fd);
    printf("GATE_RELEASED\n");
    fflush(stdout);

    for (i = 0; i < n; i++) {
        got = victim(0x1000 + (unsigned long long)i);
        /* ONE printf, at the END of the loop. Not one per call: every printf is a
         * syscall, and a syscall in the loop is a place the tracer could be stranded.
         *
         * The values are accumulated in memory and printed once, so the whole run is
         * still observable -- how many calls, what each returned, and whether any
         * returned the sentinel -- without the loop containing a single syscall. The
         * variant that printed every 50th call put one there on purpose, and that is
         * what the tracer now uses to get its hands back after the gate
         * (PTRACE_SYSCALL -> the printf's entry -> the loop runs syscall-free).
         */
        rets[i] = got;
    }

    printf("CALLS=%d\n", n);
    for (i = 0; i < n; i++) {
        printf("RET[%d]=%llx (want %llx)%s\n", i, rets[i],
               0x1000ULL + (unsigned long long)i + 1,
               rets[i] == SENTINEL ? " ONLEAVE_LANDED" : "");
    }
    printf("DONE\n");
    fflush(stdout);
    free(rets);
    return 0;
}
