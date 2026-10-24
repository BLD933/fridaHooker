/* pt_swaparr -- run the engine's ball loop over OUR array, without writing game memory.
 *
 * THE PROBLEM.  Every existing simulator redirects the engine's ball-pointer array:
 * sixteen 8-byte writes into the game's heap, then put back.  The clones and the shot
 * velocity are already in a block this project mallocs, but those sixteen pointers
 * live in the game, and the restore is the fragile part (atexit + signal + a freeze).
 *
 * THE INSIGHT.  The fetch is
 *
 *     step+0x14c   ldur x8, [x29, #-0x58]        ; base  (out-struct, stack)
 *     step+0x150   ldr  x26, [x8, x27, lsl #3]   ; the ball
 *
 * The base is not a global -- the engine fills a stack struct by calling its own
 * accessor, then loads the base from it.  So the base it uses is a REGISTER, and a
 * register is not memory.  Break at +0x14c, set x8 to our block, set PC to +0x150 so
 * the engine's own ldr does the indexing, continue.  Nothing in the game's memory is
 * written: no gate byte, no array, no struct -- the engine just reads a different
 * array for the duration of the trace.
 *
 * WHY +0x150 AND NOT "+4" FROM THE TRAP PC.  A hardware breakpoint reports the address
 * it is armed on, so the trap fires with PC == +0x14c, before the `ldur`.  Resuming at
 * +0x150 skips exactly that one instruction, which would clobber x8 -- the register
 * just set.  Every other instruction in the step still runs, including the gate check
 * itself, so this is not a bypass of the engine's own logic; it only changes WHICH
 * ARRAY the loop indexes.
 *
 * ONE TRAP PER STEP, NOT PER BALL.  The fetch sits inside the ball loop, but a hardware
 * breakpoint is armed on the instruction, so it fires once per iteration -- sixteen
 * times per step.  That is why the count is reported: if it comes back at ~16x the
 * tick rate the design is doing sixteen stops a tick and should stop after the first.
 * The loop is: trap, set x8, skip, continue -- so the sixteen stops in one tick all
 * land on the same x8 and the cost is ptrace round trips, not correctness.
 *
 * THE TID IS NOT THE PID.  The engine runs on MCRenderer's thread and that tid changes
 * per launch.  Arming the pid is silently silent: SEIZE succeeds, the breakpoint is
 * programmed, and it never fires because the main thread never reaches the step.
 *
 * usage: pt_swaparr <tid> <fetch_hex> <clone_block_hex> [seconds]
 *   prints "armed" once the breakpoint is programmed and the thread is running,
 *   then a summary on exit.  SIGTERM/SIGINT disarm and detach.
 *
 * SAFETY.  The debug registers are programmed THROUGH THE KERNEL (PTRACE_SETREGSET,
 * NT_ARM_HW_BREAK).  Nothing here writes MDSCR_EL1, DBGBCR<n>_EL1 or DBGBVR<n>_EL1;
 * `msr mdscr_el1, 1` panicked this phone on 2026-10-03 and remains forbidden.
 */
#define _GNU_SOURCE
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
#include <time.h>
#include <unistd.h>
#include <linux/elf.h>
#include <asm/ptrace.h>

#ifndef NT_PRSTATUS
#define NT_PRSTATUS 1
#endif
#ifndef NT_ARM_HW_BREAK
#define NT_ARM_HW_BREAK 0x402
#endif

/* struct user_pt_regs, NT_PRSTATUS layout on arm64: x0..x30, sp, pc, pstate.
 * Indexed rather than named because the kernel's offsets are the contract. */
#define REG_PC 32

/* The caller passes the FETCH address it scanned for (the `ldr x26, [x8, x27, lsl #3]`),
 * not a compiled-in offset: the step moves between builds and find_step_and_fetch
 * already finds it.  The base load is the instruction immediately before it.
 *
 * A note on why the two are adjacent: they were verified on this build as
 *   +0x178  ldur x8, [x29, #-0x58]
 *   +0x17c  ldr  x26, [x8, x27, lsl #3]
 * The caller (sample_traj.py) derives it from the fetch it scanned for, so a moved step
 * follows automatically.  A breakpoint on a wrong opcode shows up as swapped=0, which is
 * reported rather than inferred. */
#define LD_BEFORE_FETCH 4

static pid_t g_tid;
static volatile sig_atomic_t g_stop = 0;
static long g_traps = 0, g_swapped = 0, g_wrongpid = 0;

static void on_term(int sig) { (void)sig; g_stop = 1; }

/* Is this tid the PROCESS MAIN THREAD?
 *
 * On Linux /proc/<tid>/status exists ONLY for the main thread; a non-main thread's
 * status lives under /proc/<pid>/task/<tid>/status.  So "the file opens" is the test,
 * and no Tgid parse is needed.  It matters because the caller may have taken the tid
 * from `pidof`, which is the PID -- i.e. the main thread -- and a traced main thread
 * trips the Android watchdog, which killed the app (signal 9) during development. */
static int is_main_thread(pid_t tid) {
    char path[64], line[128];
    snprintf(path, sizeof path, "/proc/%d/status", (int)tid);
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    int tgid = 0;
    while (fgets(line, sizeof line, f)) {
        if (sscanf(line, "Tgid:\t%d", &tgid) == 1) break;
    }
    fclose(f);
    return tgid == (int)tid;
}

static int pt_get(pid_t t, uint64_t *r, size_t n) {
    struct iovec iov;
    iov.iov_base = r; iov.iov_len = n;
    return ptrace(PTRACE_GETREGSET, t, (void *)(long)NT_PRSTATUS, &iov) == -1 ? -1 : 0;
}
static int pt_set(pid_t t, uint64_t *r, size_t n) {
    struct iovec iov;
    iov.iov_base = r; iov.iov_len = n;
    return ptrace(PTRACE_SETREGSET, t, (void *)(long)NT_PRSTATUS, &iov) == -1 ? -1 : 0;
}
static int arm3(pid_t t, uint64_t a0, uint64_t a1, uint64_t a2) {
    struct user_hwdebug_state hs;
    memset(&hs, 0, sizeof(hs));
    uint64_t want[3] = { a0, a1, a2 };
    int n = 0;
    for (int i = 0; i < 3; i++) {
        if (!want[i]) continue;
        hs.dbg_regs[n].addr = want[i];
        /* 0x1e5: len 4 bytes (0xf<<5), privilege EL0 (2<<1), execute (0<<3), enable (1) */
        hs.dbg_regs[n].ctrl = (0xf << 5) | (2 << 1) | 1;
        n++;
    }
    if (!n) return 0;
    struct iovec iov;
    iov.iov_base = &hs;
    iov.iov_len = offsetof(struct user_hwdebug_state, dbg_regs) + n * sizeof(hs.dbg_regs[0]);
    return ptrace(PTRACE_SETREGSET, t, (void *)(long)NT_ARM_HW_BREAK, &iov) == -1 ? -1 : 0;
}
static void disarm(pid_t t) {
    struct user_hwdebug_state hs;
    memset(&hs, 0, sizeof(hs));
    struct iovec iov;
    iov.iov_base = &hs;
    iov.iov_len = offsetof(struct user_hwdebug_state, dbg_regs) + 4 * sizeof(hs.dbg_regs[0]);
    ptrace(PTRACE_SETREGSET, t, (void *)(long)NT_ARM_HW_BREAK, &iov);
}

int main(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr, "usage: %s <tid> <fetch_hex> <clone_block_hex> [seconds] [fetch2_hex] [fetch3_hex]\n", argv[0]);
        return 2;
    }
    setvbuf(stdout, NULL, _IONBF, 0);
    g_tid = (pid_t)atoi(argv[1]);
    uint64_t fetch = strtoull(argv[2], NULL, 16);
    uint64_t blk = strtoull(argv[3], NULL, 16);
    double secs = argc > 4 ? atof(argv[4]) : 8.0;
    uint64_t fetch2 = argc > 5 ? strtoull(argv[5], NULL, 16) : 0;
    uint64_t fetch3 = argc > 6 ? strtoull(argv[6], NULL, 16) : 0;

    /* REFUSE A MISSING ADDRESS.  `fetch - 4` with fetch == 0 is 0xfffffffffffffffc, and
     * a SEIZE+arm on that leaves the thread stopped at a place it cannot return from.
     * Ran exactly that once by hand: the app was SIGKILLed by the system (signal 9, not
     * a segfault -- "Process exited due to signal 9"), because a thread parked in a
     * ptrace stop that never completes trips the watchdog.  An address this code cannot
     * use must be refused before SEIZE, not diagnosed after the crash. */
    if (fetch < 0x1000) {
        fprintf(stderr, "pt_swaparr: fetch address %#" PRIx64 " is not a code address "
                        "-- refusing (this would park the thread and get the app killed)\n",
                fetch);
        return 2;
    }
    uint64_t ld_at = fetch - LD_BEFORE_FETCH;
    uint64_t ld_at2 = fetch2 ? (fetch2 - LD_BEFORE_FETCH) : 0;
    uint64_t ld_at3 = fetch3 ? (fetch3 - LD_BEFORE_FETCH) : 0;

    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_term;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);

    if (ptrace(PTRACE_SEIZE, g_tid, NULL, NULL) == -1) {
        printf("SEIZE %d: %s\n", (int)g_tid, strerror(errno));
        return 1;
    }
    ptrace(PTRACE_INTERRUPT, g_tid, NULL, NULL);
    int status = 0;
    if (waitpid(g_tid, &status, __WALL) < 0) {
        printf("waitpid: %s\n", strerror(errno));
        return 1;
    }
    uint64_t regs[40];
    if (pt_get(g_tid, regs, sizeof(regs))) {
        printf("GETREGSET: %s\n", strerror(errno));
        return 1;
    }
    /* NEVER ARM THE MAIN THREAD.  The Android watchdog kills the app when the UI thread
     * is stopped for more than a few seconds, and a traced main thread is exactly that.
     * It is checked here rather than left to the caller: the mistake looks like a
     * plausible command (`$(pidof <pkg>)` is the main thread, not the physics one) and
     * its result is a dead game that reads as "the probe crashed the engine". */
    {
        char path[64], comm[32] = {0};
        snprintf(path, sizeof path, "/proc/%d/comm", (int)g_tid);
        FILE *f = fopen(path, "r");
        if (f) { if (fgets(comm, sizeof comm, f)) comm[strcspn(comm, "\n")] = 0; fclose(f); }
        /* tid == pid IS the main thread, and parking it trips the Android watchdog --
         * that is what killed the app during this probe's development (signal 9, not a
         * segfault).  Tested by identity, not by name: the render thread's name is a
         * build detail, "this is the main thread" is not. */
        if (is_main_thread(g_tid)) {
            printf("refusing: %d is the PROCESS main thread; stopping it trips the "
                   "watchdog and the app is killed\n", (int)g_tid);
            return 2;
        }
        printf("thread %d is \"%s\"\n", (int)g_tid, comm);
    }

    /* The tid MIGHT have exited between the caller reading it and this running.  A
     * reused pid would put a breakpoint in a thread that never runs the step, and the
     * silence would read as "the mechanism does not work". */
    if (regs[REG_PC] == 0) {
        printf("tid %d has no pc -- it is gone\n", (int)g_tid);
        ptrace(PTRACE_DETACH, g_tid, NULL, NULL);
        return 1;
    }

    if (arm3(g_tid, ld_at, ld_at2, ld_at3)) {
        printf("SETREGSET(NT_ARM_HW_BREAK): %s\n", strerror(errno));
        ptrace(PTRACE_DETACH, g_tid, NULL, NULL);
        return 1;
    }
    printf("armed tid=%d at %#" PRIx64 " (pc now %#" PRIx64 ")\n",
           (int)g_tid, ld_at, regs[REG_PC]);

    if (ptrace(PTRACE_CONT, g_tid, NULL, NULL) == -1) {
        printf("CONT: %s\n", strerror(errno));
        return 1;
    }

    double deadline = (double)time(NULL) + secs;
    int death_logged = 0;
    while (!g_stop && (double)time(NULL) < deadline) {
        pid_t w = waitpid(g_tid, &status, __WALL);
        if (w < 0) {
            if (errno == EINTR) continue;
            /* ECHILD with zero traps is the signature of a thread that was never
             * actually attached: SEIZE succeeded on a tid the caller had taken FROM
             * THE FILE SYSTEM, and by the time this ran the thread was gone.  Saying
             * so is the difference between "the mechanism does not work" and "you
             * armed a dead tid" -- the same shape as `bounded-checks-report-nothing`. */
            if (!death_logged) {
                printf("waitpid %d: %s (traps=%ld)\n", (int)g_tid, strerror(errno), g_traps);
                death_logged = 1;
            }
            break;
        }
        if (WIFEXITED(status)) { printf("thread exited\n"); break; }
        if (!WIFSTOPPED(status)) break;
        int sig = WSTOPSIG(status);
        if (sig == SIGTRAP) {
            g_traps++;
            if (pt_get(g_tid, regs, sizeof(regs)) == 0) {
                if (regs[REG_PC] == ld_at) {
                    regs[8] = blk;          /* the array base the loop will index */
                    regs[REG_PC] = fetch;   /* let the engine's own ldr run */
                    if (pt_set(g_tid, regs, sizeof(regs)) == 0) g_swapped++;
                } else if (ld_at2 && regs[REG_PC] == ld_at2) {
                    regs[8] = blk;
                    regs[REG_PC] = fetch2;
                    if (pt_set(g_tid, regs, sizeof(regs)) == 0) g_swapped++;
                } else if (ld_at3 && regs[REG_PC] == ld_at3) {
                    regs[8] = blk;
                    regs[REG_PC] = fetch3;
                    if (pt_set(g_tid, regs, sizeof(regs)) == 0) g_swapped++;
                } else {
                    /* Some OTHER stop arrived (a signal delivered to the thread).
                     * Forward it, do not swallow it: swallowing a signal here is how a
                     * tracer turns a recoverable condition into a hang. */
                    g_wrongpid++;
                }
            }
        }
        if (ptrace(PTRACE_CONT, g_tid, NULL, (void *)(long)(sig == SIGTRAP ? 0 : sig)) == -1) {
            printf("CONT: %s\n", strerror(errno));
            break;
        }
        if (g_traps && g_swapped && g_traps % 200 == 0)
            printf("traps=%ld swapped=%ld\n", g_traps, g_swapped);
    }

    disarm(g_tid);
    ptrace(PTRACE_DETACH, g_tid, NULL, NULL);
    printf("done: traps=%ld swapped=%ld other_stops=%ld%s\n",
           g_traps, g_swapped, g_wrongpid, g_stop ? " [stopped by signal]" : "");
    return (g_swapped > 0) ? 0 : 3;
}
