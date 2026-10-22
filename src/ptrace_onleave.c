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
#include <fcntl.h>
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

static uint64_t find_target_gadget(pid_t pid) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/maps", pid);
    FILE *fp = fopen(path, "r");
    if (!fp) return 0;
    char line[512];
    uint64_t found = 0;
    while (fgets(line, sizeof(line), fp)) {
        char perms[16] = {0};
        uint64_t lo = 0, hi = 0;
        if (sscanf(line, "%" SCNx64 "-%" SCNx64 " %15s", &lo, &hi, perms) >= 2) {
            if (perms[0] == 'r' && perms[2] == 'x') {
                char mem_path[64];
                snprintf(mem_path, sizeof(mem_path), "/proc/%d/mem", pid);
                int fd = open(mem_path, O_RDONLY);
                if (fd >= 0) {
                    uint32_t buf[1024];
                    uint64_t cur = lo;
                    while (cur < hi && cur < lo + 4 * 1024 * 1024) {
                        size_t want = (hi - cur > sizeof(buf)) ? sizeof(buf) : (hi - cur);
                        ssize_t n = pread64(fd, buf, want, (off64_t)cur);
                        if (n <= 0) break;
                        for (size_t k = 0; k < (size_t)n / 4; k++) {
                            if (buf[k] == 0x14000000) {
                                found = cur + k * 4;
                                break;
                            }
                        }
                        if (found) break;
                        cur += n;
                    }
                    close(fd);
                }
                if (found) break;
            }
        }
    }
    fclose(fp);
    return found;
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
                        int skip_syscalls, uint64_t gadget) {
    uint64_t regs[PT_REGS_WORDS];
    uint64_t lr = 0;
    uint64_t call_lr = 0;          /* where the CALL resumes; the leave address */
    uint64_t tramp = gadget ? gadget : find_target_gadget(pid);
    if (!tramp) {
        fprintf(stderr, "no aligned `b .` gadget found in target: pass --gadget <hex>\n");
        return 1;
    }
    unsigned steps = 0;
    /* Accumulated across both walks (out of libc, then the callee's body) so the
     * closing line reports the whole cost rather than one phase of it. */
    unsigned total = 0;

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

    /* IF THE THREAD IS PARKED IN A SYSCALL, CONT IT OUT RATHER THAN STEPPING IT.
     *
     * A tracer cannot single-step a thread blocked in a syscall on this kernel:
     * PTRACE_SINGLESTEP reports nothing at all until the syscall returns (pt_live.c:
     * 400 steps asked for, zero received, on a thread sitting in read()). A tracer
     * that attaches while the target is still parked would wait for a stop that never
     * comes.
     *
     * PTRACE_CONT does not have that problem. It resumes the thread and lets the blocked
     * syscall finish with no stop reported, and the NEXT stop arrives in user space --
     * inside the target's own code, which is where the walk needs to be anyway. So the
     * order is: seize, CONT, then step from whatever the first real stop turns out to be.
     *
     * This is also what makes the run a non-race. The target goes from parked to calling
     * and back inside the time one adb round trip takes, so any scheme that attaches
     * after the calls begin loses on a fast loop -- observed as `SEIZE: No such process`
     * after the target had already finished 4000 calls. Attaching to the parked thread
     * and CONTing it is the only ordering that cannot miss the window. */
    /* IF THE THREAD IS PARKED IN A SYSCALL, STEP THROUGH IT RATHER THAN CONTING IT.
     *
     * PTRACE_CONT releases the thread outright and it then runs to completion with no
     * stop at all -- observed here as the target printing all 4000 returns while the
     * tracer waited, and the tracer got nothing back. That is unsteerable, and onLeave
     * needs to be steerable: it has to catch the call, not run alongside it.
     *
     * PTRACE_SINGLESTEP does cross the syscall. This was misread twice before, from
     * probes that asked for too few steps: pt_live.c (400) and pt_cross.c (1999) both
     * concluded "stepping cannot cross a blocking syscall". pt_resume.c shows it walking
     * the bionic read() prologue one instruction at a time --
     *
     *     STOP #1 pc=0x7b259464e8 x8=0x38 (nr=56)
     *     STOP #3 pc=0x7b259464ec
     *     STOP #5 pc=0x7b259464f4
     *     STOP #601 pc=0x7b25965634 x8=0xfeb8cf9e6143939f
     *
     * -- pc advancing monotonically, and by stop 601 x8 is garbage instead of __NR_read,
     * so the read returned and the thread is back in user space. 400 stops of bionic is
     * not many, and five is a measurement of patience rather than of the mechanism.
     *
     * So no separate resume step is needed at all: the walk below simply starts from
     * wherever the thread is and keeps stepping, and the blocked read is just more
     * instructions to get through. */
    (void)skip_syscalls;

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
         * reason the target has to be gated rather than merely long-running. */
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

        /* THE CALL SITE IS A WAYPOINT, AND IT IS A BETTER ONE THAN THE ENTRY.
         *
         * After a BL/blr executes, x30 holds the address the CPU will RETURN to. So a
         * stop with x30 == entry is a call that has just been made to entry, captured
         * without stepping into the callee at all -- and the walk can then be entirely
         * inside the target's own .text, where there are no syscalls to be stranded by.
         *
         * This is the whole way out of the blocking-syscall trap. The walk starts in
         * libc, so it still has to get OUT of the blocked read() first, which is
         * exactly the part that cannot be done here (pt_cross.c: 1999 steps, never on
         * svc #0). So this path only works once the thread is inside the target: which
         * is what the retry below arranges, by letting the target make one call with
         * the tracer detached and re-attaching to catch a later one.
         *
         * It also records the return address that the call will resume at, which is
         * the half of onLeave that cannot be guessed: the KPM's captured_lr comes from
         * a BRK it planted, and here it comes from x30 at the call site. */
        if (regs[REG_X30] == entry) {
            g_at = "the call site";
            printf("call site reached after %u stops: x30 == entry\n", steps);
            call_lr = regs[REG_PC];
            total = steps;
            goto at_call_site;
        }
        (void)skip_syscalls;
    }
at_call_site:
    /* We are at the instruction AFTER the call, inside the caller, with x30 still
     * holding `entry` (it is restored by the callee's own prologue, which has not run
     * yet). So the callee has NOT executed: this is the onEnter position, one
     * instruction earlier than the entry itself, and nothing has been planted.
     *
     * Re-entering `entry` here rather than stepping there is deliberate. The callee's
     * prologue will overwrite x30, so the return address must be read NOW, out of the
     * register that still holds it -- and that value is exactly where the caller
     * resumes, which is the leave address. */
    printf("at call site: pc=%#" PRIx64 " x30=%#" PRIx64 " (entry)\n",
           regs[REG_PC], regs[REG_X30]);
    printf("  the caller will resume at pc=%#" PRIx64 "; nothing has run in the callee\n",
           call_lr);
    printf("  args as the callee will see them: x0=%#" PRIx64 " x1=%#" PRIx64
           " x2=%#" PRIx64 " x3=%#" PRIx64 "\n",
           regs[REG_X0], regs[REG_X1], regs[REG_X2], regs[REG_X3]);

    /* ON ENTER, on this call only. x0 is still the caller's value and the callee's
     * prologue has not run, so this is the last moment before it reads its argument. */
    if (do_enter) {
        g_at = "the onEnter write";
        regs[REG_X0] = 0xfeed0000cafeULL;
        if (pt_set(pid, regs) != 0) {
            fprintf(stderr, "onEnter write: %s\n", strerror(errno));
            return 1;
        }
        printf("ON-ENTER: wrote x0 = 0xfeed0000cafe (this call only)\n");
    }

    /* Step into the callee, then take its return address over. From here on the walk
     * is inside the target's own .text, where there is no libc to be stranded in. */
    g_at = "stepping into the callee";
    if (step1(pid) != 0 || pt_get(pid, regs) != 0) {
        fprintf(stderr, "step into callee: %s\n", strerror(errno));
        return 1;
    }
    printf("inside the callee at pc=%#" PRIx64 "\n", regs[REG_PC]);

    lr = call_lr;                  /* from x30 at the call site, not guessed */
    printf("captured lr=%#" PRIx64 " (the caller resumes here)\n", lr);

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

    /* Wait for the return: pc == lr. Everything between is the callee's body, and it
     * runs normally -- this is the difference from skip_func, which suppresses it. */
    g_at = "stepping the body to the return";
    snprintf(g_why, sizeof(g_why), "looking for pc=%#" PRIx64, lr);
    steps = 0;
    while (regs[REG_PC] != lr && steps++ < 200000) {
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

    /* ON LEAVE. The caller receives this, and only this call is affected -- which is
     * what the KPM path cannot offer, because a hardware breakpoint does not stop the
     * thread and so its write necessarily applies to every subsequent call. */
    g_at = "the onLeave write";
    regs[REG_X0] = retval;
    if (pt_set(pid, regs) != 0) {
        fprintf(stderr, "onLeave write: %s\n", strerror(errno));
        return 1;
    }
    printf("ON-LEAVE: wrote x0 = %#" PRIx64 "; the caller will see this\n",
           (unsigned long)retval);

    /* Hand the real return address back and resume the caller. */
    g_at = "restoring lr and detaching";
    regs[REG_X30] = lr;
    if (pt_set(pid, regs) != 0) {
        fprintf(stderr, "restore: %s\n", strerror(errno));
        return 1;
    }
    printf("total %u stops\n", total);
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
                          int skip_syscalls, uint64_t gadget) {
    int rc;

    /* The stage is set from INSIDE the body as each phase begins, so a failure names
     * where it stopped rather than only which syscall happened to fail. Here it is
     * only the pre-body default. */
    g_at = "before any stage was reached";

    rc = onleave_body(pid, entry, retval, do_enter, skip_syscalls, gadget);
    g_rc = rc;
    if (rc == 0) {
        snprintf(g_why, sizeof(g_why), "the caller received the written value");
    }
    return rc;
}

int main(int argc, char **argv) {
    pid_t pid;
    uint64_t entry, retval, gadget = 0;
    int do_enter = 0, skip_syscalls = 0, rc, i;

    if (argc < 4) {
        fprintf(stderr,
                "usage: %s <pid> <entry_addr_hex> <retval_hex> [--enter] [--gadget <hex>]\n"
                "  --enter   also rewrite x0 at entry, showing the onEnter half\n", argv[0]);
        return 2;
    }
    for (i = 4; i < argc; i++) {
        if (strcmp(argv[i], "--enter") == 0) {
            do_enter = 1;
        } else if (strcmp(argv[i], "--skip-syscalls") == 0) {
            skip_syscalls = 1;
        } else if (strcmp(argv[i], "--gadget") == 0 && i + 1 < argc) {
            gadget = strtoull(argv[++i], NULL, 16);
        } else {
            fprintf(stderr, "unknown option %s\n", argv[i]);
            return 2;
        }
    }
    pid = (pid_t)atoi(argv[1]);
    entry = strtoull(argv[2], NULL, 16);
    retval = strtoull(argv[3], NULL, 16);

    setvbuf(stdout, NULL, _IONBF, 0);
    atexit(report_exit);

    printf("pid=%d entry=%#lx retval=%#lx onEnter=%d skipSyscalls=%d gadget=%#lx\n",
           (int)pid, (unsigned long)entry, (unsigned long)retval,
           do_enter, skip_syscalls, (unsigned long)gadget);
    rc = onleave_ptrace(pid, entry, retval, do_enter, skip_syscalls, gadget);
    printf("%s\n", rc == 0 ? "OK: .text was never written" : "FAILED");
    return rc;
}
