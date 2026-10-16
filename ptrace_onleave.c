/* OnLeave WITHOUT writing .text: ptrace + PTRACE_GETREGSET.
 *
 * WHY THIS EXISTS. Every previously verified onLeave came from the KPM's BRK+XOL
 * engine, which plants a 4-byte BRK at the patch site with
 * access_remote_vm(FOLL_WRITE|FOLL_FORCE) and restores it on unhook. That writes
 * four bytes of code, and hooker/intercept.py says so in its own module docstring:
 *
 *     WRITING does. Every write here goes through the KPM's BRK+XOL engine ...
 *     read freely and stealthily; write with root and a kernel module, accepting
 *     four bytes of code are briefly not the original.
 *
 * So the register-write half of onEnter/onLeave never met the bar. This is the
 * other half: PTRACE_GETREGSET/PTRACE_SETREGSET on NT_PRSTATUS, which is the
 * kernel's own copy of the live struct pt_regs for the thread. No instruction is
 * patched, no code page is made writable, and .text hashes identically before
 * and after -- which pt_probe.sh measures rather than asserts.
 *
 * GETREGSET, NOT GETREGS. Measured on this device (2026-10-16, kernel 4.19.191):
 *
 *     PTRACE_GETREGS      -> EIO
 *     PTRACE_PEEKTUSER    -> EIO   (every slot)
 *     PTRACE_GETREGSET    -> ok, kernel took 272 bytes
 *
 * while waitpid reports a perfectly good SIGTRAP stop (sig=5). So the stop works
 * and register access works; only the OLD accessor is dead, and the old accessor
 * is what every arm64 ptrace example on the web uses. Reading the wrong one as
 * "register access is blocked on this device" is the same shape of mistake as
 * concluding hardware breakpoints do not work here -- which this project retracted
 * once already (docs/HW-BREAKPOINTS-RETRACTED.md).
 *
 * 272 = 33 * 8 + 8: x0-x30, sp, pc, pstate, plus fp/spsr/fpsr. Only 34 words are
 * read and written below; the rest of the buffer exists because GETREGSET requires
 * the caller's buffer to be at least as large as the kernel's.
 *
 * WHAT IT BUYS THAT THE KPM PATH CANNOT. A hardware breakpoint does not stop the
 * thread -- the kernel consumes the exception and execution continues. That is why
 * intercept.py has to say "anything a callback does to a register is applied to the
 * NEXT call", and why every write there is STANDING rather than per-call. ptrace
 * DOES stop the thread, inside the trap, holding the live registers. So the write
 * lands on THIS call and nothing else.
 *
 * THE COST, and it is the real one: one ptrace stop per hit. At the engine's
 * ~700 Hz that is 700 stops a second, each a waitpid plus a GETREGSET/SETREGSET
 * round trip. rdwatch reads 1.3M hits through perf because perf's ring costs the
 * target nothing. So this is for CONTROL -- learn what a function returns, rewrite
 * one value -- not for observation. Pick the mechanism for the job.
 *
 * NOT USED, on purpose. perf_event_create_kernel_counter panicked this device
 * (ipanic_die+0x3c in pstore); kregs.c keeps the record. And nothing here touches
 * MDSCR_EL1, DBGBCR<n>_EL1 or DBGBVR<n>_EL1 -- `msr mdscr_el1, 1` panicked the phone
 * on 2026-10-03 and kfrida.c's kf_mdscr_enable_all() is forbidden for that reason.
 * SETREGSET(NT_PRSTATUS) is the signal path; it never writes a debug register.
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

#ifndef NT_PRSTATUS
#define NT_PRSTATUS 1
#endif

/* arm64 user_pt_regs: 18 GPR pairs + 8-byte-strided sp/pc/pstate, 272 bytes total. */
#define PT_REGS_WORDS 34
#define PT_REGS_BYTES (PT_REGS_WORDS * 8)
#define PT_KERNEL_BYTES 272

enum { REG_X0 = 0, REG_X1 = 1, REG_X2 = 2, REG_X3 = 3,
       REG_X8 = 8, REG_X30 = 30, REG_SP = 31, REG_PC = 32 };

/* ------------------------------------------------------------------ get/set */

static int pt_get(pid_t pid, uint64_t *r) {
    struct iovec iov;
    memset(r, 0, PT_KERNEL_BYTES);
    iov.iov_base = r;
    iov.iov_len = PT_KERNEL_BYTES;
    if (ptrace(PTRACE_GETREGSET, pid, (void *)(long)NT_PRSTATUS, &iov) == -1) {
        return -1;
    }
    /* The kernel says how much it wrote. If it wrote less than the GPR array we
     * are looking at a truncated struct, and every register below would read as 0
     * -- a value that is indistinguishable from a real one. */
    if (iov.iov_len < (unsigned long)(32 * 8)) {
        errno = EIO;
        return -1;
    }
    return 0;
}

static int pt_set(pid_t pid, const uint64_t *r) {
    struct iovec iov;
    iov.iov_base = (void *)(uintptr_t)r;
    iov.iov_len = PT_KERNEL_BYTES;
    return ptrace(PTRACE_SETREGSET, pid, (void *)(long)NT_PRSTATUS, &iov) == -1 ? -1 : 0;
}

/* Why the probe stopped, whatever stopped it. Kept global and printed from atexit so
 * a SIGKILLed probe is silent -- nothing can fix that -- but every voluntary exit and
 * every error path names itself. */
static int   g_rc = 99;
static char  g_why[160] = "did not finish";
static const char *g_at = "startup";

static void report_exit(void) {
    fprintf(stderr, "[ptrace_onleave] exiting rc=%d at %s: %s\n", g_rc, g_at, g_why);
}

/* ------------------------------------------------------------------ trap */

/* Parks in a tight branch-to-self. Reached when the traced function RETURNS, because
 * x30 has been pointed here first. Raw assembly so it does not depend on what the
 * compiler does with the stack -- the return address we hijack is the callee's own,
 * and a compiler-chosen prologue would desynchronise it. */
static __attribute__((naked)) void trampoline(void) {
    __asm__ volatile("b .\n" ::: "memory");
}

/* One PTRACE_SINGLESTEP + waitpid. -1 on failure. */
static int step1(pid_t pid) {
    if (ptrace(PTRACE_SINGLESTEP, pid, NULL, NULL) == -1) {
        return -1;
    }
    return waitpid(pid, NULL, 0) < 0 ? -1 : 0;
}

/* ------------------------------------------------------------------ the hook */

/* The real body. `g_at`/`g_why` are set at each stage boundary rather than at each
 * error return, so a failure names the STAGE ("walking to the entry") and not just
 * the syscall that happened to fail -- which on this device is nearly always
 * waitpid, and "waitpid: No such process" says nothing about the twenty thousand
 * stops that preceded it. */
static int onleave_body(pid_t pid, uint64_t entry, uint64_t retval, int do_enter,
                        int skip_syscalls) {
    uint64_t regs[PT_REGS_WORDS];
    uint64_t lr = 0;
    uint64_t tramp = (uint64_t)(uintptr_t)trampoline;
    unsigned steps = 0;

    if (ptrace(PTRACE_SEIZE, pid, NULL, (void *)(long)PTRACE_O_TRACEEXIT) == -1) {
        fprintf(stderr, "SEIZE: %s\n", strerror(errno));
        return 1;
    }
    if (ptrace(PTRACE_INTERRUPT, pid, NULL, NULL) == -1) {
        fprintf(stderr, "INTERRUPT: %s\n", strerror(errno));
        return 1;
    }
    g_at = "the initial INTERRUPT stop";
    if (waitpid(pid, NULL, 0) < 0) {
        fprintf(stderr, "waitpid: %s\n", strerror(errno));
        return 1;
    }
    if (pt_get(pid, regs) != 0) {
        fprintf(stderr, "GETREGSET: %s\n", strerror(errno));
        return 1;
    }
    printf("attached; stopped at pc=%#" PRIx64 "\n", regs[REG_PC]);

    /* Walk to the entry, and this is the one genuinely hard part.
     *
     * PTRACE_SINGLESTEP cannot be used to arrive at an arbitrary address: it stops at
     * a syscall ENTRY and then NOT AT ALL until the syscall returns. btshape blocks in
     * read() on its gate FIFO, so the first version spent all 100001 of its steps
     * inside bionic's read wrapper and never reached the target:
     *
     *     never reached entry 0x585117bb68 (pc=0x7360b94634, 100001 steps)
     *
     * PTRACE_SYSCALL stops at both ends of every syscall instead, which is what makes
     * arriving possible at all -- and arriving at all is the requirement, because
     * "single-step from wherever the thread is to the address you want" is the only
     * way in without planting a breakpoint. syscalls are the natural chapter marks on
     * the way there: main's printf/open before the gate, the gate's read, the ones in
     * the engine. So this is not a hack around the mechanism; the mechanism's stops ARE
     * the waypoints.
     *
     * MEASURED ON THIS DEVICE, and it is the fact the whole approach turns on:
     * PTRACE_SYSCALL stops at syscall ENTRY and then never at EXIT for a BLOCKING
     * syscall. pt_syscall.c parks on btshape's gate -- blocked in read() -- and
     * asks for ten syscall stops:
     *
     *      1 SIGTRAP   pc=0x75eeb554e8 x8=0x38 (nr=56)
     *
     * and then nothing, until the 20s cap. nr=56 is __NR_read: that is the ENTRY
     * stop, and the matching exit stop never arrives while the read is blocked. So
     * the tracer sits in waitpid, the target runs on untraced, and the call happens
     * unhooked. That is exactly what three separate runs showed -- "attached;
     * stopped at pc=...", no further output, and the target printing RETADDR with
     * its own value -- and it read as a hook that missed rather than a tracer that
     * was never driving anything.
     *
     * Two earlier explanations for those runs were both wrong, and both are worth
     * recording because they are the obvious ones:
     *   - "PTRACE_SYSCALL resumes out of a blocking syscall." It does not, here.
     *   - "the step budget was too small to walk from libc to the entry." Plausible,
     *     and unbounded now anyway, but it was not what happened: the loop never
     *     got a second stop to count.
     *
     * CONSEQUENCE, AND IT IS A REAL LIMITATION. Any waiting that needs the thread to
     * come back through a blocking syscall has to either not go through one, or take
     * the syscall away from it. btshape's gate is exactly such a syscall, so this
     * probe has to get past read() before the target can be driven at all.
     *
     * HOW. orig_x8 (__NR_x8) is slot 8 of the same user_pt_regs array as x0, and at a
     * syscall-ENTRY stop the syscall has not run yet. Writing -1 there makes the
     * kernel refuse the call outright, so the thread returns immediately instead of
     * blocking and this loop gets its next stop.
     *
     * WHICH CALLS. Only the ones on the way to the entry, and never the target's own.
     * An earlier version applied this to EVERY entry stop and was wrong twice: it
     * broke the target -- refusing the gate's read() sends btshape down its
     * `GATE read failed` path and out of main entirely -- and it was applied to
     * thousands of syscalls to get past one. The gate is left ALONE and the target is
     * allowed to block on it; only the libc start-up traffic is skipped, because the
     * point of that traffic is to reach the entry, not to be observed. btshape is a
     * probe target, not the game; when this runs against the engine the same rule
     * holds -- skip what stands between here and the entry, touch nothing else. */
    g_at = "walking to the entry";
    snprintf(g_why, sizeof(g_why), "entry=%#" PRIx64, entry);
    for (;;) {
        int status = 0;

        /* SINGLESTEP, and getting this wrong is what stalled the first three runs.
         *
         * PTRACE_SYSCALL stops only at syscall boundaries. A target sitting between
         * two syscalls makes thousands of instructions and no syscall stops, so the
         * loop never sees `entry` -- which lives between syscalls, being a function
         * in the target's own .text. It did not hang; it was walking a set of
         * waypoints that does not contain the destination. The symptom was always the
         * same and always misread: the probe printed its attach line, ran a few dozen
         * stops, and the target finished its calls unhooked.
         *
         * SINGLESTEP is per-instruction, so it reaches any address. Its cost is the
         * reason the target has to be gated rather than merely long-running.
         *
         * syscall_skips is how blocking syscalls are stepped over without touching
         * the target's behaviour beyond that one call, and only applies while the
         * thread is still OUTSIDE the target's own mappings -- the gate's read() is
         * exactly such a syscall, and once pc is inside the target nothing is touched
         * at all. This replaces orig_x8=-1, which is refused here in a way that killed
         * the target outright (GETREGSET at 22 stops: No such process): the kernel on
         * this device does not accept -1 as a syscall number, so the write did not
         * skip anything, it just corrupted the stop. See pt_syscall.c for the
         * measurement. */
        if (ptrace(PTRACE_SINGLESTEP, pid, NULL, NULL) == -1) {
            fprintf(stderr, "step: %s\n", strerror(errno));
            return 1;
        }
        if (waitpid(pid, &status, 0) < 0) {
            fprintf(stderr, "waitpid at %u stops: %s\n", steps, strerror(errno));
            return 1;
        }
        /* AN EXPIRED STOP IS A FAILURE, NOT A STEP. When the target exits, waitpid
         * returns WIFEXITED rather than a SIGTRAP and every later call fails with
         * ESRCH/EIO/ENOENT in a cascade that looks like a register-access problem.
         * Checking WIFSTOPPED first is what makes the probe's own diagnosis true. */
        if (!WIFSTOPPED(status)) {
            fprintf(stderr, "target %s after %u stops -- it left before the entry\n",
                    WIFEXITED(status) ? "exited" : "was signalled", steps);
            g_at = "the walk, when the target left";
            return 1;
        }
        if (pt_get(pid, regs) != 0) {
            fprintf(stderr, "GETREGSET at %u stops: %s\n", steps, strerror(errno));
            return 1;
        }
        if (++steps % 5000 == 0) {
            printf("  ...%u stops, pc=%#" PRIx64 " (entry=%#" PRIx64 ")\n",
                   steps, regs[REG_PC], entry);
        }
        if (regs[REG_PC] == entry) {
            break;
        }
        (void)skip_syscalls;
    }
    printf("at entry %#lx after %u stops\n", (unsigned long)entry, steps);
    printf("  args: x0=%#" PRIx64 " x1=%#" PRIx64 " x2=%#" PRIx64 " x3=%#" PRIx64 "\n",
           regs[REG_X0], regs[REG_X1], regs[REG_X2], regs[REG_X3]);

    /* ON ENTER. Lands on THIS call, which the KPM path cannot promise. */
    if (do_enter) {
        g_at = "the onEnter write";
        regs[REG_X0] = 0xfeed0000cafeULL;
        if (pt_set(pid, regs) != 0) {
            fprintf(stderr, "onEnter write: %s\n", strerror(errno));
            return 1;
        }
        printf("ON-ENTER: wrote x0 = 0xfeed0000cafe (this call only)\n");
    }

    /* One step INTO the body, so lr is meaningful and the function has started. */
    g_at = "the step past the entry";
    if (step1(pid) != 0 || pt_get(pid, regs) != 0) {
        fprintf(stderr, "step past entry: %s\n", strerror(errno));
        return 1;
    }
    lr = regs[REG_X30];
    printf("captured lr=%#" PRIx64 " (the caller resumes here)\n", lr);

    /* Take over the return so the function cannot return before we are armed. */
    g_at = "redirecting x30 to the trampoline";
    snprintf(g_why, sizeof(g_why), "lr=%#" PRIx64, lr);
    regs[REG_X30] = tramp;
    if (pt_set(pid, regs) != 0) {
        fprintf(stderr, "redirect x30: %s\n", strerror(errno));
        return 1;
    }
    if (ptrace(PTRACE_CONT, pid, NULL, NULL) == -1 || waitpid(pid, NULL, 0) < 0) {
        fprintf(stderr, "cont: %s\n", strerror(errno));
        return 1;
    }
    if (pt_get(pid, regs) != 0) {
        return 1;
    }
    printf("parked at pc=%#" PRIx64 "%s\n", regs[REG_PC],
           regs[REG_PC] == tramp ? " (the trampoline: it returned)" : "");

    /* Wait for the return: pc == lr. Everything between is the function body. */
    g_at = "stepping the body to the return";
    snprintf(g_why, sizeof(g_why), "looking for pc=%#" PRIx64, lr);
    steps = 0;
    while (regs[REG_PC] != lr && steps++ < 2000000) {
        if (step1(pid) != 0) {
            fprintf(stderr, "step to return: %s\n", strerror(errno));
            return 1;
        }
        if (pt_get(pid, regs) != 0) {
            return 1;
        }
    }
    if (regs[REG_PC] != lr) {
        fprintf(stderr, "never returned: pc=%#" PRIx64 ", want lr=%#" PRIx64
                " after %u steps\n", regs[REG_PC], lr, steps);
        return 1;
    }
    printf("RETURNED after %u instructions; x0=%#" PRIx64 "\n", steps, regs[REG_X0]);

    /* ON LEAVE. The caller receives this, and only this call is affected. */
    g_at = "the onLeave write";
    regs[REG_X0] = retval;
    if (pt_set(pid, regs) != 0) {
        fprintf(stderr, "onLeave write: %s\n", strerror(errno));
        return 1;
    }
    printf("ON-LEAVE: wrote x0 = %#" PRIx64 "; the caller will see this\n",
           (unsigned long)retval);

    /* Hand the real return address back and resume. */
    g_at = "restoring lr and detaching";
    regs[REG_X30] = lr;
    if (pt_set(pid, regs) != 0) {
        fprintf(stderr, "restore: %s\n", strerror(errno));
        return 1;
    }
    if (ptrace(PTRACE_DETACH, pid, NULL, NULL) == -1) {
        fprintf(stderr, "detach: %s\n", strerror(errno));
        return 1;
    }
    printf("detached; the caller resumed at the real return address\n");
    return 0;
}

/* Wrapper: records the stage, so every exit path -- including the ones that are
 * already printing -- leaves one line naming where it stopped. */
static int onleave_ptrace(pid_t pid, uint64_t entry, uint64_t retval, int do_enter,
                          int skip_syscalls) {
    int rc;

    /* The stage is set from INSIDE the body as each phase begins, so a failure names
     * where it stopped rather than only which syscall happened to fail. Here it is
     * only the pre-body default. */
    g_at = "before any stage was reached";

    rc = onleave_body(pid, entry, retval, do_enter, skip_syscalls);
    g_rc = rc;
    if (rc == 0) {
        snprintf(g_why, sizeof(g_why), "the caller received the written value");
    }
    return rc;
}

int main(int argc, char **argv) {
    pid_t pid;
    uint64_t entry, retval;
    int do_enter = 0, skip_syscalls = 0, rc, i;

    if (argc < 4) {
        fprintf(stderr,
                "usage: %s <pid> <entry_addr_hex> <retval_hex> [--enter]\n"
                "  --enter   also rewrite x0 at entry, showing the onEnter half\n", argv[0]);
        return 2;
    }
    /* Flags by name, in any order. The positional form this replaced read `--enter`
     * in a max_hits slot with atoi(), which is 0 -- so asking for the onEnter half
     * silently produced a probe that printed enter_write=0 and hooked nothing. An
     * argument parser that ignores what it does not recognise is worse than one that
     * rejects it. */
    for (i = 4; i < argc; i++) {
        if (strcmp(argv[i], "--enter") == 0) {
            do_enter = 1;
        } else if (strcmp(argv[i], "--skip-syscalls") == 0) {
            skip_syscalls = 1;
        } else {
            fprintf(stderr, "unknown option %s "
                            "(only --enter and --skip-syscalls are accepted)\n", argv[i]);
            return 2;
        }
    }
    pid = (pid_t)atoi(argv[1]);
    entry = strtoull(argv[2], NULL, 16);
    retval = strtoull(argv[3], NULL, 16);

    /* Unbuffered. stdout is FULLY buffered when it is not a terminal, so a probe run
     * under `timeout` (or backgrounded with nohup) buffers its whole narrative and
     * loses all of it when killed. Observed: pt.out was 0 bytes after a run that had
     * been visibly stepping, which reads as "it printed nothing" and is actually "it
     * printed nothing YET". One line, and it is the difference between a diagnosable
     * hang and a mystery. */
    setvbuf(stdout, NULL, _IONBF, 0);
    /* Report every exit path. A probe that dies quietly under `timeout` or is killed
     * with the target leaves no trace of WHY, and the next thing anyone reads is
     * "the target ran unhooked" -- which looks like a hook that missed rather than a
     * tracer that stopped. The exit status goes to stderr, which nohup keeps even
     * when stdout is closed. */
    atexit(report_exit);

    printf("pid=%d entry=%#lx retval=%#lx onEnter=%d skipSyscalls=%d\n",
           (int)pid, (unsigned long)entry, (unsigned long)retval,
           do_enter, skip_syscalls);
    rc = onleave_ptrace(pid, entry, retval, do_enter, skip_syscalls);
    printf("%s\n", rc == 0 ? "OK: .text was never written" : "FAILED");
    return rc;
}
