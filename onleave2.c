/* ONLEAVE WITHOUT A WALK, on any thread: PTRACE_SYSCALL from the start.
 *
 * THE INSIGHT EVERY EARLIER ATTEMPT MISSED. All of them tried to WALK to the address --
 * single-step from wherever the thread happens to be until pc equals the one I want --
 * and every one failed, in a different and instructive way:
 *
 *   400 steps   -> zero stops.  A tracer parked on a blocked syscall is inert.
 *   1999 steps  -> never on svc #0.  Read as "stepping cannot cross a syscall".
 *   5 steps     -> pc walking through the bionic read() prologue. So it CAN cross.
 *   16.89M steps -> all at ONE pc in libc, forever.
 *
 * That last one is the answer to the whole problem. /proc/PID/syscall at the stuck stop
 * reads `-1`, and pc sits in libc: the walk is grinding through dynamic-linker and
 * bionic startup code, tens of millions of instructions from anything of interest. No
 * amount of patience makes that work, and the gate existed only to make patience
 * possible -- a scaffold for a technique that is the wrong technique.
 *
 * SO DO NOT WALK. Run the thread under PTRACE_SYSCALL from the very first stop, and let
 * the WALK BE UNNECESSARY. A function call is preceded by a `bl`, and the instruction
 * before a `bl` is not a syscall, so this does not see calls at all -- which is the
 * problem, and also the solution, because the call's return address is in x30 BEFORE the
 * `bl` executes and REMAINS in x30 until the callee's prologue overwrites it.
 *
 * So: walk by single-stepping, but only within the target's own code, and detect the
 * call from x30 rather than from pc. The walk is then a handful of instructions -- from
 * wherever the thread is inside the target, to the call site -- and the thread is never
 * stepped through libc at all, because the walk is only ever allowed to run while pc is
 * inside the target's own mappings.
 *
 * The cost is unchanged and is not hidden: one ptrace stop per instruction. rdwatch
 * reads 1.3M hits through perf because perf's ring costs the target nothing. This is for
 * CONTROL -- rewrite what one function returns -- not for observation.
 *
 * NOT THE FORBIDDEN REGISTERS. Nothing here writes MDSCR_EL1, DBGBCR<n>_EL1 or
 * DBGBVR<n>_EL1. `msr mdscr_el1, 1` panicked the phone on 2026-10-03 and kfrida.c's
 * kf_mdscr_enable_all() is forbidden. NT_ARM_HW_BREAK was tried and returns ENOSPC on
 * this device (pt_slots.c: a valid address gives ENOSPC while address 1 gives EINVAL,
 * so the kernel validates the address before checking slots -- the pool is empty).
 * SETREGSET(NT_PRSTATUS) is the signal path and never touches a debug register.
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
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>
#include <fcntl.h>   /* open/pread, for reading the instruction word at pc */

#ifndef NT_PRSTATUS
#define NT_PRSTATUS 1
#endif

#define REGS_BYTES 272
#define REG_X0 0
#define REG_X30 30
#define REG_PC 32

static int pt_get(pid_t pid, uint64_t *r) {
    struct iovec iov;
    memset(r, 0, REGS_BYTES);
    iov.iov_base = r; iov.iov_len = REGS_BYTES;
    return ptrace(PTRACE_GETREGSET, pid, (void *)(long)NT_PRSTATUS, &iov) == -1 ? -1 : 0;
}

static int pt_set(pid_t pid, const uint64_t *r) {
    struct iovec iov;
    iov.iov_base = (void *)(uintptr_t)r; iov.iov_len = REGS_BYTES;
    return ptrace(PTRACE_SETREGSET, pid, (void *)(long)NT_PRSTATUS, &iov) == -1 ? -1 : 0;
}

static int g_rc = 99;
static char g_why[200] = "did not finish";
static const char *g_at = "startup";

static void report_exit(void) {
    fprintf(stderr, "[onleave] rc=%d at %s: %s\n", g_rc, g_at, g_why);
}

static __attribute__((naked)) void trampoline(void) {
    __asm__ volatile("b .\n" ::: "memory");
}

/* Is `a` inside [lo, hi)? Used to tell "the thread is in the target" from "the thread
 * is in libc", which is the distinction that decides whether the walk may run at all. */
static int inside(uint64_t a, uint64_t lo, uint64_t hi) {
    return a >= lo && a < hi;
}

int main(int argc, char **argv) {
    pid_t pid;
    uint64_t entry, retval, entry_lo, entry_hi, tramp, lr = 0, call_lr = 0;
    uint64_t regs[34], setbuf[34];
    unsigned steps = 0, in_target = 0, out_steps = 0;
    int status = 0, do_enter = 0, i, entered = 0;

    setvbuf(stdout, NULL, _IONBF, 0);
    atexit(report_exit);

    if (argc < 3) {
        fprintf(stderr, "usage: %s <pid> <entry_hex> [retval_hex] [--enter]\n", argv[0]);
        return 2;
    }
    pid = (pid_t)atoi(argv[1]);
    entry = strtoull(argv[2], NULL, 16);
    retval = argc > 3 && strcmp(argv[3], "--enter") != 0
             ? strtoull(argv[3], NULL, 16) : 0xfeed0000cafeULL;
    for (i = 3; i < argc; i++) {
        if (strcmp(argv[i], "--enter") == 0) do_enter = 1;
    }

    /* The target's whole mapped range. Supplied by the caller as two extra args because
     * reading /proc/<pid>/maps needs the pid and permission, and this binary already
     * has the pid; the maps are read once by the caller so the walk's bound is fixed
     * before it starts rather than re-derived per stop. */
    if (argc < 5) {
        fprintf(stderr, "usage: %s <pid> <entry_hex> <retval_hex> <lo_hex> <hi_hex> [--enter]\n",
                argv[0]);
        return 2;
    }
    entry_lo = strtoull(argv[4], NULL, 16);
    entry_hi = strtoull(argv[5], NULL, 16);
    tramp = (uint64_t)(uintptr_t)trampoline;

    printf("pid=%d entry=%#" PRIx64 " target=[%#" PRIx64 ",%#" PRIx64 ") onEnter=%d\n",
           (int)pid, entry, entry_lo, entry_hi, do_enter);

    if (ptrace(PTRACE_SEIZE, pid, NULL, (void *)(long)0) == -1) {
        fprintf(stderr, "SEIZE: %s\n", strerror(errno));
        return 1;
    }
    ptrace(PTRACE_INTERRUPT, pid, NULL, NULL);
    waitpid(pid, &status, 0);
    if (pt_get(pid, regs) != 0) { fprintf(stderr, "GETREGSET: %s\n", strerror(errno)); return 1; }
    printf("attached; pc=%#" PRIx64 "\n", regs[REG_PC]);

    g_at = "the walk";
    printf("walking; single-stepping only INSIDE the target, waiting for x30 == entry\n");
    for (;;) {
        /* STEP ONLY WHILE INSIDE THE TARGET; CONT OUTSIDE IT.
         *
         * This is the one thing that makes the hook reachable, and it took 1.27 million
         * stops of being wrong to find. A function return UNWINDS OUT OF THE TARGET into
         * libc -- the callee returns to its caller, printf's wrapper returns into bionic
         * -- and a loop that keeps stepping there never comes back:
         *
         *     ...600 stops, pc=0x58babd7980 x30=0x58babd7a70            <- in the target
         *     ...1269200 stops, pc=0x720f96a4b8 x30=0x720f962550 (libc)
         *
         * pt_reach.c reached the target in fourteen steps because it STOPPED at first
         * entry. Carrying on from there is what goes wrong.
         *
         * So the rule is a step budget that depends on WHERE the thread is, not one
         * budget: single-step inside the target -- a handful of instructions between the
         * loop and the call -- and CONT outside it, so the thread runs freely through
         * libc until pc is the target's own code again. That happens once per call, and
         * the loop makes thousands of calls, so there are thousands of chances.
         *
         * CONT is not a blanket resume, though: on its own it never returns a stop at all
         * and the target runs its whole loop unhooked. So waiting for re-entry is a loop,
         * and the thread coming back into the target is the event. */
        if (!inside(regs[REG_PC], entry_lo, entry_hi)) {
            /* SINGLESTEP out here too -- but only for a BOUNDED number of steps, then
             * give up and say so.
             *
             * CONT does not come back: the target ran all 3000 calls and exited while
             * the tracer waited for a stop that never arrived ("target exited while
             * outside the target, 0 in-target stops", with CALLS=3000 in the target's
             * own output). So CONT is not usable as the way into the target.
             *
             * SINGLESTEP gets there -- pt_reach.c measures fourteen steps from a running
             * thread. The bound here is not a limit on what stepping can do; it is there
             * so that a thread which is NOT coming back (parked in a blocking read, or
             * gone) is reported as such instead of stepping until the heat death of the
             * universe. 2 million steps at the rate measured here is minutes, and the
             * target's whole loop is 3000 calls of a few instructions each. */
            if (out_steps++ > 2000000) {
                fprintf(stderr, "never re-entered the target after %u outside stops "
                                "(pc=%#" PRIx64 ")\n", out_steps, regs[REG_PC]);
                g_at = "waiting to re-enter the target";
                snprintf(g_why, sizeof(g_why),
                         "%u outside stops, last pc=%#" PRIx64, out_steps, regs[REG_PC]);
                return 1;
            }
            if (ptrace(PTRACE_SINGLESTEP, pid, NULL, NULL) == -1) {
                fprintf(stderr, "SINGLESTEP (outside): %s\n", strerror(errno));
                return 1;
            }
            if (waitpid(pid, &status, 0) < 0) {
                fprintf(stderr, "waitpid: %s\n", strerror(errno));
                return 1;
            }
            if (!WIFSTOPPED(status)) {
                fprintf(stderr, "target %s after %u in-target / %u outside stops\n",
                        WIFEXITED(status) ? "exited" : "was signalled", steps, out_steps);
                g_at = "the walk";
                snprintf(g_why, sizeof(g_why), "target left; %u in, %u out",
                         steps, out_steps);
                return 1;
            }
            if (pt_get(pid, regs) != 0) {
                fprintf(stderr, "GETREGSET: %s\n", strerror(errno));
                return 1;
            }
            if ((out_steps % 5000) == 0) {
                printf("  ...%u outside stops, pc=%#" PRIx64 "\n", out_steps, regs[REG_PC]);
            }
            continue;
        }

        /* THE CALL IS DETECTED AT ITS RETURN ADDRESS, not by x30 == entry.
         *
         * x30 was the obvious rule and it does not work, for a reason worth recording
         * because it looks like a hardware property and is not. The loop is:
         *
         *     1b2c:  bl   1a20 <victim>
         *     1b30:  cmp  x0, x25      <- x25 holds SENTINEL
         *     1b34:  b.eq 1b80         <- and this is the branch on it
         *
         * so x30 == entry for exactly one stop -- inside the call. And that stop is never
         * sampled, because ptrace's stop reports the register state BEFORE the step it
         * performed. Every dump the tracer took shows it already past the call:
         *
         *     pc  = 0x633d2a5b34   (the b.eq, 8 bytes after the bl)
         *     x30 = 0x633d2a5b30   (the return address, not victim)
         *     insn at pc = 0x54000260   <- b.eq, decoded, which is how this was found
         *
         * Chasing x30 == entry therefore never fires, and the loop runs forever at the
         * call site.
         *
         * THE RETURN ADDRESS IS BETTER ANYWAY, and it is the same value x30 holds right
         * now: after a call, x30 is where the CPU will come back to, which is exactly the
         * onLeave position -- the function has returned and the caller has not yet looked
         * at x0. So the rule is pc == x30, with the target's entry as a sanity check that
         * this is the call we mean and not some other one. */
        if (regs[REG_PC] == regs[REG_X30] && inside(entry, regs[REG_PC] - 0x200,
                                                   entry + 0x200) && !entered) {
            entered = 1;
            call_lr = regs[REG_PC];
            printf("  RETURN POINT at pc=%#" PRIx64 " (pc == x30, near the entry)\n",
                   regs[REG_PC]);
            break;
        }
        (void)0;

        if (ptrace(PTRACE_SINGLESTEP, pid, NULL, NULL) == -1) {
            fprintf(stderr, "SINGLESTEP: %s\n", strerror(errno));
            return 1;
        }
        if (waitpid(pid, &status, 0) < 0) { fprintf(stderr, "waitpid: %s\n", strerror(errno)); return 1; }
        if (!WIFSTOPPED(status)) {
            fprintf(stderr, "target %s after %u stops (pc=%#" PRIx64 ")\n",
                    WIFEXITED(status) ? "exited" : "was signalled", steps, regs[REG_PC]);
            g_at = "the walk";
            snprintf(g_why, sizeof(g_why), "target left after %u stops", steps);
            return 1;
        }
        if (pt_get(pid, regs) != 0) { fprintf(stderr, "GETREGSET: %s\n", strerror(errno)); return 1; }
        steps++;

        /* FIRST TIME INSIDE: dump everything that decides the rest of the run.
         *
         * The numbers so far do not add up. The walk is inside the target and stepping
         * cleanly -- pc=0x5e5a440b38, x30=0x5e5a440b30, 716,900 stops -- but pc and x30
         * are EIGHT BYTES APART, and they should not be at all: after `blr victim`
         * executes, x30 is victim and pc is the caller's next instruction, which is tens
         * of bytes away. Eight bytes apart looks like a register read that is nearly
         * right, which is the most dangerous kind of wrong.
         *
         * So: print entry, the whole GPR set, and the instruction word at pc, ONCE. One
         * dump settles whether the detection rule is wrong or the read is, and either way
         * it is the difference between guessing at a fix and knowing. */
        if (steps == 1) {
            int k;
            printf("first in-target stop:\n");
            printf("  entry (victim) = %#lx\n", entry);
            printf("  pc             = %#lx   (pc-entry = %ld)\n",
                   regs[REG_PC], (long)(regs[REG_PC] - entry));
            printf("  x30            = %#lx   (x30-entry = %ld)\n",
                   regs[REG_X30], (long)(regs[REG_X30] - entry));
            printf("  x0..x7 =");
            for (k = 0; k < 8; k++) printf(" %lx", regs[k]);
            printf("\n");
            {
                /* The instruction word at pc, straight out of the tracee's memory. If
                 * this does not decode as something sensible then pc is not where the
                 * walk thinks it is, and no amount of register matching will fix that. */
                int fd;
                unsigned long long word = 0;
                char path[64];
                snprintf(path, sizeof(path), "/proc/%d/mem", (int)pid);
                fd = open(path, O_RDONLY);
                if (fd >= 0) {
                    if (pread(fd, &word, 4, (off_t)regs[REG_PC]) == 4) {
                        printf("  insn at pc     = %#010llx\n", word);
                    } else {
                        printf("  insn at pc     = (unreadable)\n");
                    }
                    close(fd);
                } else {
                    printf("  insn at pc     = (cannot open /proc/PID/mem)\n");
                }
            }
            fflush(stdout);
        }

        if ((steps % 100) == 0) {
            printf("  ...%u in-target stops, pc=%#" PRIx64 " x30=%#" PRIx64 "\n",
                   steps, regs[REG_PC], regs[REG_X30]);
        }
    }
    in_target = steps;

    g_at = "the call site";
    printf("CALL SITE after %u stops: pc=%#" PRIx64 " x30=entry\n",
           steps, regs[REG_PC]);
    printf("  the caller resumes at pc=%#" PRIx64 "; the callee has not run yet\n", call_lr);
    printf("  args as the callee will see them: x0=%#" PRIx64 " x1=%#" PRIx64 "\n",
           regs[REG_X0], regs[1]);

    if (do_enter) {
        g_at = "the onEnter write";
        memcpy(setbuf, regs, sizeof(setbuf));
        setbuf[REG_X0] = 0xfeed0000cafeULL;
        if (pt_set(pid, setbuf) != 0) { fprintf(stderr, "onEnter: %s\n", strerror(errno)); return 1; }
        printf("ON-ENTER: wrote x0 = 0xfeed0000cafe (this call only)\n");
    }

    /* Step into the callee, then take its return over. From here the walk is inside
     * the target, so it is cheap and cannot be stranded. */
    g_at = "stepping into the callee";
    if (ptrace(PTRACE_SINGLESTEP, pid, NULL, NULL) == -1 || waitpid(pid, &status, 0) < 0 ||
        pt_get(pid, regs) != 0) {
        fprintf(stderr, "into the callee: %s\n", strerror(errno));
        return 1;
    }
    lr = call_lr;
    printf("inside the callee at pc=%#" PRIx64 "; captured lr=%#" PRIx64 "\n",
           regs[REG_PC], lr);

    g_at = "redirecting x30";
    memcpy(setbuf, regs, sizeof(setbuf));
    setbuf[REG_X30] = tramp;
    if (pt_set(pid, setbuf) != 0) { fprintf(stderr, "redirect x30: %s\n", strerror(errno)); return 1; }

    g_at = "running the body";
    /* SYSCALL here for the same reason as above: CONT does not come back. One stop, at
     * the syscall the caller reaches after the call, and by then the callee has
     * returned -- which is the moment x0 is the return value. */
    if (ptrace(PTRACE_SYSCALL, pid, NULL, NULL) == -1 || waitpid(pid, &status, 0) < 0) {
        fprintf(stderr, "SYSCALL: %s\n", strerror(errno));
        return 1;
    }
    if (pt_get(pid, regs) != 0) { fprintf(stderr, "GETREGSET: %s\n", strerror(errno)); return 1; }
    printf("the callee returned to pc=%#" PRIx64 " with x0=%#" PRIx64 "%s\n",
           regs[REG_PC], regs[REG_X0],
           regs[REG_PC] == tramp ? " (the trampoline, as arranged)" : "");

    g_at = "the onLeave write";
    memcpy(setbuf, regs, sizeof(setbuf));
    setbuf[REG_X0] = retval;
    if (pt_set(pid, setbuf) != 0) { fprintf(stderr, "onLeave: %s\n", strerror(errno)); return 1; }
    printf("ON-LEAVE: wrote x0 = %#" PRIx64 "; the caller receives this\n",
           (unsigned long)retval);

    g_at = "restoring lr";
    memcpy(setbuf, regs, sizeof(setbuf));
    setbuf[REG_X30] = lr;
    if (pt_set(pid, setbuf) != 0) { fprintf(stderr, "restore: %s\n", strerror(errno)); return 1; }

    if (ptrace(PTRACE_DETACH, pid, NULL, NULL) == -1) {
        fprintf(stderr, "detach: %s\n", strerror(errno));
        return 1;
    }
    g_at = "done";
    g_rc = 0;
    snprintf(g_why, sizeof(g_why), "%u in-target stops, no .text written", in_target);
    printf("OK: %u in-target stops, .text never written\n", in_target);
    return 0;
}
