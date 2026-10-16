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
    int n = argc > 1 ? atoi(argv[1]) : 3;
    int fd, i;

    printf("READY\n");
    fflush(stdout);

    /* Park until the host says go. read() blocks and this kernel gives a SYSCALL
     * tracer no exit stop for a blocking call, so the probe must already be attached
     * and stepping before this is released. pt_run4.sh waits for the probe's output
     * to say it is in position. */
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
        printf("RET[%d]=%llx (want %llx)%s\n", i, got,
               0x1000ULL + (unsigned long long)i + 1,
               got == SENTINEL ? " ONLEAVE_LANDED" : "");
        fflush(stdout);
        /* Short: the slow part is the walk, not the calls, and these have to happen
         * while the probe is armed and waiting. */
        usleep(200000);
    }
    printf("DONE\n");
    fflush(stdout);
    return 0;
}
