/* pt_call.c -- NativeFunction, via ptrace, without writing a byte of .text.
 *
 * Calls an arbitrary function in a running process with caller-supplied arguments and
 * returns its result. This is the capability Frida's NativeFunction provides, built on the
 * one primitive this project has already device-verified: PTRACE_SETREGSET(NT_PRSTATUS) on
 * a thread the tracer owns (ONLEAVE-PTRACE.md).
 *
 * WHY THERE IS NO FRIDA. Frida's agent is a JS runtime injected into the target -- megabytes
 * of .text. Appdome's integrity check byte-compares executable mappings against the file on
 * disk (see SURVIVES-TRACING.md), so an injection dies on the code check, not on a tracer
 * check. A register call writes no code at all, which is the whole point.
 *
 * WHY THIS IS NOT A VM. The function runs FOR REAL, in-process, with the real heap, the real
 * TLS and the real globals. Its side effects are real. The only thing redirected is where it
 * returns to.
 *
 * ---------------------------------------------------------------------------------------
 * THE MECHANISM
 *
 *   1. attach, INTERRUPT, wait           the thread is now stopped with regs readable
 *   2. save NT_PRSTATUS and NT_PRFPREG   BOTH -- see the FP note below
 *   3. x0..x7 = args
 *      x30    = a branch-to-self gadget  so `ret` parks instead of returning into the caller
 *      PC     = the function
 *   4. CONT, then wait for pc == gadget  the real function ran and returned
 *   5. x0 (or d0) is the result
 *   6. restore both regsets, DETACH
 *
 * THE PARK GADGET MUST BE IN THE TARGET. x30 has to point at something in the tracee's
 * address space; the tracer's own code is a different process. `--gadget <hex>` is required
 * for that reason -- there is no safe default, and four verified 4-byte-aligned `b .`
 * gadgets exist in the eight-ball-pool engine at engine+0x31374, +0x2560E48, +0x26A9954,
 * +0x26AA2A4. Alignment is not cosmetic: a scan for the `b .` WORD with no alignment check
 * finds 6982 hits in that dump and only 4 are instructions, so `--gadget 0x2d1` would jump
 * into the middle of an instruction and fault.
 *
 * WHY FP IS SAVED. A called function is free to clobber d0-d31 and it will -- call_deep()
 * on the test target is float-heavy. A tracer that restores only NT_PRSTATUS returns the
 * correct answer AND silently destroys the caller's FP state, which corrupts the target's
 * own arithmetic. That failure is invisible at the call site and shows up later as wrong
 * numbers, so both regsets are saved and restored, and `--no-fp` exists to DEMONSTRATE the
 * damage rather than to be used.
 *
 * WHY THIS CAN HANG. The target must not be blocked in a syscall: a thread parked in read()
 * cannot be stepped out of on this device (measured, ONLEAVE-PTRACE.md), and stepping is how
 * the walk reaches the gadget. --reach-steps bounds the walk and --timeout bounds the whole
 * call, because a wedged tracer holding a stopped thread is a wedged target.
 *
 * usage:
 *   pt_call <pid> --gadget <hex> --func <hex> [--func-name SYM] [--args a,b,c,...] [--fp] [--reach-steps N]
 *           [--timeout SECS] [--no-fp] [--dry-run]
 *
 *   --func-name  the SYMBOL the address was resolved from. Required for anything in libc:
 *            fork/vfork/clone are refused by name (see call_is_fork).
 *   --args   up to 8 integers, decimal or 0x-hex. --fp passes the first two as doubles in
 *            d0/d1 (AAPCS: a double arg goes in a v-register, not an x-register).
 *   --dry-run  walk to the gadget and read the result register WITHOUT calling anything.
 *            Used by call_check.sh to prove the harness can complete a full round trip
 *            before a real function is called.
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
#include <fcntl.h>

#include <linux/elf.h>
#include <asm/ptrace.h>

#ifndef NT_PRSTATUS
#define NT_PRSTATUS 1
#endif
#ifndef NT_PRFPREG
#define NT_PRFPREG 2
#endif

#define REGS_BYTES 272          /* measured: GETREGSET(NT_PRSTATUS) returns this here */
#define FPSIMD_BYTES (32 * 16 + 8)   /* user_fpsimd_state: vregs[32] then fpsr, fpcr */
#define REG_X0 0
#define REG_X8 8
#define REG_X30 30
#define REG_PC 32

#ifndef NT_ARM_HW_BREAK
#define NT_ARM_HW_BREAK 0x402
#endif

/* Optional array redirect, applied INSIDE the call.
 *
 * The ball loop loads its base with `ldur x8, [x29, #-0x58]` and then indexes it with
 * `ldr x26, [x8, x27, lsl #3]`. The base is a register, not a global, so a breakpoint on
 * the load plus an x8 write makes the loop index OUR block while nothing in the game's
 * memory changes -- no array, no gate byte, no struct. That is the whole point: the
 * restore-the-array dance is the fragile part of the existing simulator.
 *
 * It only makes sense together with a call (the loop only runs inside step), which is why
 * it lives here rather than as a second trace. --swap-at is the base LOAD; the fetch is
 * the instruction after it. */

static const char *g_func_name = NULL;
static const char *g_at = "startup";
static char g_why[220] = "did not finish";
static int g_rc = 99;

/* Array-redirect state, off unless --swap-at is given. Zero means "no redirect", which
 * is also the safe default: an unarmed swap must not silently write x8. */
static uint64_t g_swap_at = 0, g_swap_at2 = 0, g_swap_at3 = 0, g_swap_blk = 0;
static long g_swaps = 0;

/* Peek: report x8 at an address and change NOTHING.
 *
 * This is how the real ball-pointer array is discovered without a gesture. The base the
 * loop indexes is built by the engine into a STACK struct on every step, then loaded into
 * x8 -- so it is readable from a call we make ourselves, no shot required. Before this,
 * learning the array meant trapping the fetch during a real break (and the game rewrites
 * the rack when that break lands). A peek reads the same register and leaves the table
 * alone. */
static uint64_t g_peek_at = 0;
static long g_peeks = 0;

/* The caller passes the SYMBOL NAME it resolved (--func-name fork). Comparing the name
 * is exact and costs nothing; resolving an address back to a symbol inside the target
 * would mean parsing ELF dynsym on the device. A caller that omits --func-name gets no
 * fork protection, which is why the usage line names it. */
static int call_is_fork(uint64_t func)
{
    (void)func;
    return g_func_name && (!strcmp(g_func_name, "fork") || !strcmp(g_func_name, "vfork") ||
                           !strcmp(g_func_name, "clone") || !strcmp(g_func_name, "fork64"));
}

static void report_exit(void)
{
    fprintf(stderr, "[pt_call] rc=%d at %s: %s\n", g_rc, g_at, g_why);
}

static int pt_get(pid_t pid, uint64_t *r)
{
    struct iovec iov;
    memset(r, 0, REGS_BYTES);
    iov.iov_base = r;
    iov.iov_len = REGS_BYTES;
    return ptrace(PTRACE_GETREGSET, pid, (void *)(long)NT_PRSTATUS, &iov) == -1 ? -1 : 0;
}

static int pt_set(pid_t pid, const uint64_t *r)
{
    struct iovec iov;
    iov.iov_base = (void *)(uintptr_t)r;
    iov.iov_len = REGS_BYTES;
    return ptrace(PTRACE_SETREGSET, pid, (void *)(long)NT_PRSTATUS, &iov) == -1 ? -1 : 0;
}

static int fp_get(pid_t pid, unsigned char *buf, size_t *got)
{
    struct iovec iov;
    memset(buf, 0, FPSIMD_BYTES);
    iov.iov_base = buf;
    iov.iov_len = FPSIMD_BYTES;
    if (ptrace(PTRACE_GETREGSET, pid, (void *)(long)NT_PRFPREG, &iov) == -1) return -1;
    *got = iov.iov_len;
    return 0;
}

static int fp_set(pid_t pid, unsigned char *buf, size_t len)
{
    struct iovec iov;
    iov.iov_base = buf;
    iov.iov_len = len;
    return ptrace(PTRACE_SETREGSET, pid, (void *)(long)NT_PRFPREG, &iov) == -1 ? -1 : 0;
}

static uint64_t parse_int(const char *s)
{
    return strtoull(s, NULL, 0);
}

static double now_s(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

/* Program the execute breakpoints through the KERNEL (NT_ARM_HW_BREAK).
 *
 * Nothing here writes MDSCR_EL1/DBGBCR/DBGBVR: `msr mdscr_el1, 1` panicked this phone on
 * 2026-10-03 and stays forbidden. The kernel owns those registers; this asks it to load
 * them, which is the same path perf_event uses and is device-verified (pt_swaparr).
 *
 * ONE regset, one SETREGSET, up to two slots. Arming them separately would mean two
 * arm/disarm cycles on a thread that is running; the array of slot structs is the unit
 * the kernel takes. */
static int hwbreak_arm(pid_t pid, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3)
{
    struct user_hwdebug_state hs;
    memset(&hs, 0, sizeof(hs));
    int n = 0;
    uint64_t want[4] = { a0, a1, a2, a3 };
    for (int i = 0; i < 4; i++) {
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
    return ptrace(PTRACE_SETREGSET, pid, (void *)(long)NT_ARM_HW_BREAK, &iov) == -1 ? -1 : 0;
}
static void hwbreak_clear(pid_t pid)
{
    struct user_hwdebug_state hs;
    memset(&hs, 0, sizeof(hs));
    struct iovec iov;
    iov.iov_base = &hs;
    iov.iov_len = offsetof(struct user_hwdebug_state, dbg_regs) + 4 * sizeof(hs.dbg_regs[0]);
    ptrace(PTRACE_SETREGSET, pid, (void *)(long)NT_ARM_HW_BREAK, &iov);
}

/* Poll for the gadget instead of waiting for an event.
 *
 * WHY NOT PTRACE_CONT + waitpid. A running thread that executes no syscalls generates no
 * event at all, so waitpid blocks forever -- measured here: the first version of this file
 * hung with zero output. PTRACE_CONT does not deliver a stop when the tracee reaches an
 * address; only a breakpoint or a signal does.
 *
 * WHY POLLING CANNOT MISS THE GADGET. The gadget is `b .`, a branch to itself. Once entered
 * the thread never leaves, so however coarsely we poll, the stop lands with pc exactly at
 * the gadget. This would NOT be sound for an arbitrary return address -- there, a poll
 * could miss the window between arrival and the next branch. Here the target parks.
 *
 * This is also why the --dry-run case cannot use the gadget as a completion signal: PC is
 * never redirected, so there is nothing to park on. Dry-run proves the write path instead,
 * by reading the argument registers back. */
static int poll_for_gadget(pid_t pid, uint64_t gadget, uint64_t *out,
                           unsigned long max_polls, double timeout, uint64_t *steps_used)
{
    struct timespec tick = {0, 2000000};   /* 2ms; the gadget is permanent, so this is slack */
    double t0 = now_s();
    unsigned long n = 0;
    int status;

    /* The thread is stopped from the attach and its regs are already armed, so the first
     * job is to RELEASE it -- without this the function never starts and the poll would
     * spin forever reporting the pre-call pc. */
    if (ptrace(PTRACE_CONT, pid, NULL, NULL) == -1) return -2;

    for (;;) {
        /* Spin briefly for immediate breakpoint traps before falling back to sleep/interrupt */
        pid_t w = 0;
        for (int spin = 0; spin < 100; spin++) {
            w = waitpid(pid, &status, WNOHANG);
            if (w != 0) break;
        }
        if (w == 0) {
            nanosleep(&tick, NULL);
            w = waitpid(pid, &status, WNOHANG);
            if (w == 0) {
                if (ptrace(PTRACE_INTERRUPT, pid, NULL, NULL) == -1) return -2;
                w = waitpid(pid, &status, 0);
            }
        }
        if (w < 0) return -2;
        if (WIFEXITED(status) || WIFSIGNALED(status)) return -3;

        int fwd_sig = 0;
        if (WIFSTOPPED(status)) {
            int sig = WSTOPSIG(status);
            /* A signal stop is FORWARDED, not swallowed: PTRACE_CONT(pid, NULL, NULL) passes
             * signal 0, which discards the pending signal so the tracee's own handler never
             * runs. Measured on the live game, on the main thread: swallowing turned an
             * ordinary fault into a once-per-second SIGSEGV storm. Group-stops are the
             * exception (re-delivering those wedges the tracee), and SIGTRAP here is our own
             * INTERRUPT or our own breakpoint, which must not be re-delivered or it loops.
             *
             * The signal is CARRIED to the single CONT below rather than resumed here: a
             * resume here left the thread running, and the tail's CONT then returned -1
             * (ESRCH), which this function reports as "INTERRUPT/waitpid failed mid-call".
             * A forwarded signal would have looked like a broken tracer. */
            if (sig != SIGTRAP && sig != SIGSTOP && sig != SIGTSTP
                && sig != SIGTTIN && sig != SIGTTOU)
                fwd_sig = sig;
        }

        if (pt_get(pid, out) != 0) return -2;
        n++;
        if (out[REG_PC] == gadget) { *steps_used = n; return 0; }

        /* THE REDIRECT. Resuming at swap_at+4 skips exactly the one instruction that would
         * clobber x8 (`ldur x8, [x29, #-0x58]`), so the engine's own indexed load runs with
         * OUR base. Every other instruction of the step still executes: this changes which
         * ARRAY the loop indexes, nothing else. */
        if (g_swap_at && out[REG_PC] == g_swap_at) {
            out[REG_X8] = g_swap_blk;
            out[REG_PC] = g_swap_at + 4;
            if (pt_set(pid, out) == 0) g_swaps++;
        } else if (g_swap_at2 && out[REG_PC] == g_swap_at2) {
            out[REG_X8] = g_swap_blk;
            out[REG_PC] = g_swap_at2 + 4;
            if (pt_set(pid, out) == 0) g_swaps++;
        } else if (g_swap_at3 && out[REG_PC] == g_swap_at3) {
            out[REG_X8] = g_swap_blk;
            out[REG_PC] = g_swap_at3 + 4;
            if (pt_set(pid, out) == 0) g_swaps++;
        } else if (g_peek_at && out[REG_PC] == g_peek_at && out[REG_X8] >= 0x7000000000ULL) {
            /* The base load has already run (this address is the FETCH), so x8 is the array
             * the loop is about to index. Print it and resume untouched -- no write, no
             * signal, nothing changed. The sanity floor is a heap-pointer check: a value
             * below it is not an array and reporting it would invent one. */
            printf("  PEEK  array=%#" PRIx64 "\n", out[REG_X8]);
            g_peeks++;
        }

        if (n > max_polls || now_s() - t0 > timeout) { *steps_used = n; return -1; }
        if (ptrace(PTRACE_CONT, pid, NULL, (void *)(long)fwd_sig) == -1) return -2;
    }
}

int main(int argc, char **argv)
{
    pid_t pid = 0;
    uint64_t gadget = 0, func = 0;
    uint64_t args[8] = {0};
    int nargs = 0, use_fp = 0, no_fp = 0, dry = 0;
    unsigned long reach_steps = 2000000;
    double timeout = 25.0;
    uint64_t regs[34], saved[34], setbuf[34];
    unsigned char fp_before[FPSIMD_BYTES], fp_scratch[FPSIMD_BYTES], fp_after[FPSIMD_BYTES];
    size_t fp_len = 0;
    double fp_args[2] = {0, 0};
    const char *args_text = NULL;
    int n_ticks = 1;
    uint64_t shot_blk = 0, clones_blk = 0;
    const char *snap_out = NULL;
    int i, status = 0, have_fp = 0, rc;
    double t0;

    setvbuf(stdout, NULL, _IONBF, 0);
    atexit(report_exit);

    /* Minimum is `pt_call <pid> --gadget <hex>` = 4 entries. The old check demanded 6,
     * which rejected the dry-run form the whole check suite starts with. */
    if (argc < 4) {
        fprintf(stderr,
            "usage: %s <pid> --gadget <hex> --func <hex> [--args a,b,...] [--fp] [--no-fp]\n"
            "          [--reach-steps N] [--timeout SECS] [--dry-run]\n"
            "          [--swap-at <ld_hex> --swap-blk <block_hex>] [--peek-at <fetch_hex>]\n", argv[0]);
        return 2;
    }
    pid = (pid_t)atoi(argv[1]);
    for (i = 2; i < argc; i++) {
        if (!strcmp(argv[i], "--gadget") && i + 1 < argc)      gadget = parse_int(argv[++i]);
        else if (!strcmp(argv[i], "--func") && i + 1 < argc)   func = parse_int(argv[++i]);
        else if (!strcmp(argv[i], "--func-name") && i + 1 < argc) g_func_name = argv[++i];
        else if (!strcmp(argv[i], "--swap-at") && i + 1 < argc)  g_swap_at = parse_int(argv[++i]);
        else if (!strcmp(argv[i], "--swap-at2") && i + 1 < argc) g_swap_at2 = parse_int(argv[++i]);
        else if (!strcmp(argv[i], "--swap-at3") && i + 1 < argc) g_swap_at3 = parse_int(argv[++i]);
        else if (!strcmp(argv[i], "--swap-blk") && i + 1 < argc) g_swap_blk = parse_int(argv[++i]);
        else if (!strcmp(argv[i], "--peek-at") && i + 1 < argc)  g_peek_at = parse_int(argv[++i]);
        else if (!strcmp(argv[i], "--ticks") && i + 1 < argc)    n_ticks = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--shot-blk") && i + 1 < argc) shot_blk = parse_int(argv[++i]);
        else if (!strcmp(argv[i], "--clones-blk") && i + 1 < argc) clones_blk = parse_int(argv[++i]);
        else if (!strcmp(argv[i], "--snap-out") && i + 1 < argc) snap_out = argv[++i];
        else if (!strcmp(argv[i], "--reach-steps") && i + 1 < argc)
            reach_steps = strtoul(argv[++i], NULL, 0);
        else if (!strcmp(argv[i], "--timeout") && i + 1 < argc) timeout = atof(argv[++i]);
        else if (!strcmp(argv[i], "--fp"))                      use_fp = 1;
        else if (!strcmp(argv[i], "--no-fp"))                   no_fp = 1;
        else if (!strcmp(argv[i], "--dry-run"))                 dry = 1;
        else if (!strcmp(argv[i], "--args") && i + 1 < argc) {
            /* Parsed ONCE, after every flag is known. The first version split the token list
             * while iterating and re-parsed it afterwards for the float case, which made
             * --fp's effect depend on whether --fp appeared before or after --args -- a
             * caller writing `--fp --args 1.5,4` silently got integers. */
            args_text = argv[++i];
        } else {
            fprintf(stderr, "unrecognised argument: %s\n", argv[i]);
            return 2;
        }
    }
    if (args_text) {
        char tmp[512], *tok;
        snprintf(tmp, sizeof tmp, "%s", args_text);
        for (tok = strtok(tmp, ","); tok && nargs < 8; tok = strtok(NULL, ",")) {
            args[nargs] = parse_int(tok);
            if (nargs < 2) fp_args[nargs] = atof(tok);
            nargs++;
        }
    }

    printf("pt_call pid=%d func=%#" PRIx64 " gadget=%#" PRIx64 " args=%d fp=%d dry=%d\n",
           (int)pid, func, gadget, nargs, use_fp, dry);
    if (!gadget) {
        fprintf(stderr, "REFUSED: --gadget is required. x30 must point into the TARGET's\n"
                        "          address space and there is no safe default.\n");
        return 2;
    }
    if (!func && !dry) {
        fprintf(stderr, "REFUSED: --func is required unless --dry-run.\n");
        return 2;
    }

    /* FORK IS NOT A CALL.  This tracer SEIZEs with PTRACE_O_TRACEEXIT only, so it does
     * NOT adopt children.  Injecting fork() then means the child stops for the parent
     * as a tracee event this loop has never been taught to handle, the return address
     * (the gadget) is never reached, and the waiting thread -- MCRenderer -- is left
     * stopped.  Measured twice: the app died both times, once by signal 9 with the
     * UI thread held and once by SIGSEGV inside the child ("Setting SIGSEGV to
     * SIG_DFL", libsigchain, fault at 0).
     *
     * Refused by name rather than by address, because the address is per-launch and
     * a caller recomputing it would only get the refusal by luck. */
    if (call_is_fork(func)) {
        fprintf(stderr,
                "REFUSED: --func resolves to fork()/vfork()/clone(). A forked child of "
                "this process cannot run libc code (ART's SIGSEGV chain is reset to "
                "SIG_DFL in the child and it faults), and this tracer does not set "
                "PTRACE_O_TRACEFORK, so the child's stop would wedge the traced thread. "
                "Both were measured on this device.\n");
        return 2;
    }

    /* REFUSE A TID THAT IS ALREADY TRACED.
     *
     * SEIZE on a traced thread fails with ESRCH -- "No such process" -- which reads as
     * "the tid is gone" when the truth is "somebody else (possibly a previous run of
     * this same probe) still owns it". Acting on the wrong reading leads a caller to
     * re-resolve the tid and retry, and the retry lands on a thread that is already
     * stopped: that is the wedge. TracerPid is the direct evidence, so it is read
     * before anything is armed. */
    {
        char path[64], line[256];
        snprintf(path, sizeof path, "/proc/%d/status", (int)pid);
        FILE *f = fopen(path, "r");
        int traced_by = 0;
        if (f) {
            while (fgets(line, sizeof line, f)) {
                if (sscanf(line, "TracerPid:\t%d", &traced_by) == 1) break;
            }
            fclose(f);
        }
        if (traced_by > 0) {
            printf("REFUSED: tid %d is already traced by pid %d. A second tracer on the "
                   "same thread is how a stopped physics thread gets wedged; wait for or "
                   "kill the first one.\n", (int)pid, traced_by);
            g_rc = 2;
            return 2;
        }
    }

    /* ---- attach ---------------------------------------------------------------------- */
    g_at = "SEIZE";
    snprintf(g_why, sizeof g_why, "pid=%d", (int)pid);
    if (ptrace(PTRACE_SEIZE, pid, NULL, (void *)(long)PTRACE_O_TRACEEXIT) == -1) {
        printf("  stage=seize FAILED: %s\n", strerror(errno));
        printf("RESULT: could not attach (errno=%d)\n", errno);
        g_rc = 1;
        return 1;
    }
    g_at = "INTERRUPT";
    if (ptrace(PTRACE_INTERRUPT, pid, NULL, NULL) == -1 || waitpid(pid, &status, 0) < 0) {
        printf("  stage=interrupt FAILED: %s\n", strerror(errno));
        g_rc = 1;
        return 1;
    }
    if (WIFEXITED(status) || WIFSIGNALED(status)) {
        printf("RESULT: target died at the attach stop\n");
        g_rc = 0;
        return 4;
    }
    if (pt_get(pid, regs) != 0) {
        printf("  stage=getregset FAILED: %s\n", strerror(errno));
        g_rc = 1;
        return 1;
    }
    memcpy(saved, regs, sizeof regs);
    printf("  attached; pc=%#" PRIx64 "\n", regs[REG_PC]);

    /* FP is READ either way; --no-fp only skips the RESTORE.
     *
     * The first version skipped the read too, which made the damage comparison impossible:
     * fp_after was never populated, so a --no-fp run could not report whether FP changed and
     * the check printed its "unchanged" fallback instead of a measurement. Reading it costs
     * one syscall and is what makes --no-fp evidence rather than an assertion. */
    if (fp_get(pid, fp_before, &fp_len) == 0 && fp_len >= FPSIMD_BYTES) {
        have_fp = 1;
        printf("  fp: read %zu bytes (NT_PRFPREG)%s\n", fp_len,
               no_fp ? " -- will NOT be restored (--no-fp)" : "");
    } else {
        printf("  fp: NOT AVAILABLE (%s) -- FP state cannot be restored. A float-heavy\n"
               "      call will corrupt the target's d-registers.\n", strerror(errno));
    }

    /* ---- the call -------------------------------------------------------------------- */
    g_at = "arming";

    /* ARM THE REDIRECT BEFORE THE CALL STARTS, and refuse rather than run unredirected.
     * A swap that silently did not arm would make the engine step the REAL array -- the
     * exact failure the mechanism exists to avoid -- and the run would still report a
     * trajectory. So a requested-but-not-armed breakpoint is an error, not a warning.
     * A block address of 0 is refused too: x8 = 0 would fault the fetch. */
    if (g_swap_at && g_peek_at) {
        printf("REFUSED: --swap-at and --peek-at write and observe the SAME base register; "
               "running both makes the peek report the block it just installed.\n");
        g_rc = 2;
        ptrace(PTRACE_DETACH, pid, NULL, NULL);
        return 2;
    }
    if (g_swap_at || g_peek_at) {
        if (g_swap_at && g_swap_blk < 0x1000) {
            printf("REFUSED: --swap-at was given but --swap-blk is %#" PRIx64
                   " (a null base faults the indexed load)\n", g_swap_blk);
            g_rc = 2;
            ptrace(PTRACE_DETACH, pid, NULL, NULL);
            return 2;
        }
        if (hwbreak_arm(pid, g_swap_at ? g_swap_at : 0,
                        g_swap_at2 ? g_swap_at2 : (g_peek_at ? g_peek_at : 0),
                        g_swap_at3 ? g_swap_at3 : 0, 0) != 0) {
            printf("REFUSED: could not arm breakpoints: %s. Running the "
                   "call anyway would step the REAL array.\n", strerror(errno));
            g_rc = 1;
            ptrace(PTRACE_DETACH, pid, NULL, NULL);
            return 1;
        }
        if (g_swap_at) {
            printf("  redirect armed at %#" PRIx64 " -> block %#" PRIx64 "\n",
                   g_swap_at, g_swap_blk);
            if (g_swap_at2)
                printf("  redirect 2 armed at %#" PRIx64 "\n", g_swap_at2);
            if (g_swap_at3)
                printf("  redirect 3 armed at %#" PRIx64 "\n", g_swap_at3);
        } else
            printf("  peek armed at %#" PRIx64 " (reads x8, writes nothing)\n", g_peek_at);
    }

    memcpy(setbuf, saved, sizeof setbuf);
    for (i = 0; i < nargs && i < 8; i++) setbuf[REG_X0 + i] = args[i];
    setbuf[REG_X30] = gadget;
    if (!dry) setbuf[REG_PC] = func;
    if (pt_set(pid, setbuf) != 0) {
        printf("  stage=setregs FAILED: %s\n", strerror(errno));
        g_rc = 1;
        return 1;
    }
    if (use_fp && have_fp) {
        unsigned __int128 v0, v1;
        memcpy(&v0, &fp_args[0], 8);
        memcpy(&v1, &fp_args[1], 8);
        memcpy(fp_scratch, fp_before, sizeof fp_scratch);
        memcpy(fp_scratch, &v0, 16);
        memcpy(fp_scratch + 16, &v1, 16);
        if (fp_set(pid, fp_scratch, fp_len) != 0)
            printf("  fp arg write failed: %s (arguments will be garbage)\n", strerror(errno));
    }
    printf("  armed: %s x30=%#" PRIx64 "%s\n", dry ? "PC UNCHANGED (dry-run)" : "PC=func",
           gadget, use_fp ? " d0/d1=args" : "");

    g_at = "call";
    t0 = now_s();

    if (dry) {
        /* ---- dry-run: no call, prove the WRITE path -----------------------------------
         * PC is never redirected, so there is no gadget to land on and nothing to wait for.
         * What this proves instead is that SETREGSET took: read the argument registers back
         * and compare. A tracer whose write silently failed would still "complete" a call
         * and return whatever was already in x0 -- which is exactly the class of false
         * success this project has been bitten by. */
        uint64_t back[34];
        int ok = 1;
        if (pt_get(pid, back) != 0) {
            printf("  read-back failed: %s\n", strerror(errno));
            g_rc = 1;
            return 1;
        }
        for (i = 0; i < nargs && i < 8; i++)
            if (back[REG_X0 + i] != args[i]) {
                printf("  MISMATCH x%d: wrote %#" PRIx64 ", read %#" PRIx64 "\n",
                       i, args[i], back[REG_X0 + i]);
                ok = 0;
            }
        if (back[REG_X30] != gadget) {
            printf("  MISMATCH x30: wrote %#" PRIx64 ", read %#" PRIx64 "\n",
                   gadget, back[REG_X30]);
            ok = 0;
        }
        printf("  DRY-RUN: %s (PC untouched, nothing called)\n",
               ok ? "SETREGSET verified by read-back" : "WRITE PATH IS BROKEN");
        /* Put the originals back before reporting, so a failed dry-run leaves no trace. */
        pt_set(pid, saved);
        if (g_swap_at || g_peek_at) hwbreak_clear(pid);
        g_at = "DETACH";
        ptrace(PTRACE_DETACH, pid, NULL, NULL);
        printf("RESULT: %s\n", ok ? "DRY-RUN OK" : "DRY-RUN FAILED");
        g_rc = ok ? 0 : 1;
        return ok ? 0 : 1;
    }

    /* ---- the real call ---------------------------------------------------------------
     * Run it free, then POLL with INTERRUPT. Not CONT+waitpid (a spinning thread that
     * executes no syscall produces no event, so waitpid blocks forever -- measured: that
     * version hung with zero output), and not single-step (a float loop like call_deep
     * would take millions of steps, each a full waitpid round trip).
     *
     * Polling is sound HERE and would not be sound for an arbitrary return address: the
     * gadget is `b .`, so once entered the thread never leaves. However coarsely we poll,
     * the stop lands with pc exactly at the gadget -- there is no window to miss. */
    {
        uint64_t steps = 0;
        int mem_fd = -1;
        FILE *snap_fp = NULL;
        if (snap_out) {
            char mpath[64];
            snprintf(mpath, sizeof mpath, "/proc/%d/mem", (int)pid);
            mem_fd = open(mpath, O_RDWR);
            snap_fp = fopen(snap_out, "wb");
        }

        uint8_t arm_byte = 1;
        double dt_val = 0.05;

        for (int t = 0; t < n_ticks; t++) {
            if (t > 0) {
                if (mem_fd >= 0 && shot_blk) {
                    pwrite(mem_fd, &arm_byte, 1, shot_blk);
                    pwrite(mem_fd, &dt_val, 8, shot_blk + 8);
                }
                setbuf[REG_PC] = func;
                setbuf[REG_X30] = gadget;
                for (i = 0; i < nargs && i < 8; i++) setbuf[REG_X0 + i] = args[i];
                if (pt_set(pid, setbuf) != 0) { rc = -2; break; }
            }

            rc = poll_for_gadget(pid, gadget, regs, reach_steps, timeout, &steps);
            if (rc < 0) break;

            if (snap_fp && mem_fd >= 0 && clones_blk) {
                uint64_t now_u = (uint64_t)(now_s() * 1e6);
                uint32_t len = 0x1800;
                uint8_t cbuf[0x1800];
                if (pread(mem_fd, cbuf, len, clones_blk) == (ssize_t)len) {
                    fwrite(&now_u, 1, sizeof now_u, snap_fp);
                    fwrite(&len, 1, sizeof len, snap_fp);
                    fwrite(cbuf, 1, len, snap_fp);

                    /* Early exit when all balls have reached rest (state 4 = pocketed chute, skip) */
                    if (t >= 4) {
                        int at_rest = 1;
                        for (int bi = 0; bi < 16; bi++) {
                            int state = 0;
                            memcpy(&state, cbuf + bi * 0x180 + 0xa4, 4);
                            if (state == 4) continue;
                            double vx = 0, vy = 0;
                            memcpy(&vx, cbuf + bi * 0x180 + 0x30, 8);
                            memcpy(&vy, cbuf + bi * 0x180 + 0x38, 8);
                            if (vx > 0.5 || vx < -0.5 || vy > 0.5 || vy < -0.5) {
                                at_rest = 0;
                                break;
                            }
                        }
                        if (at_rest) {
                            n_ticks = t + 1;
                            break;
                        }
                    }
                }
            }
        }

        if (snap_fp) { fclose(snap_fp); }
        if (mem_fd >= 0) { close(mem_fd); }

        if (rc == -3) {
            printf("  RESULT: the target EXITED during the call\n");
            g_rc = 0;
            return 4;
        }
        if (rc < 0) {
            if (rc == -2) {
                printf("  RESULT: INTERRUPT/waitpid failed mid-call: %s\n", strerror(errno));
            } else {
                printf("  RESULT: did not reach the gadget in %" PRIu64 " polls / %.1fs "
                       "(pc=%#" PRIx64 "). The function may not return.\n",
                       steps, timeout, regs[REG_PC]);
            }
            /* Always unwind registers and detach on timeout/error so the tracee is not corrupted */
            pt_set(pid, saved);
            if (have_fp && !no_fp) fp_set(pid, fp_before, fp_len);
            if (g_swap_at || g_peek_at) hwbreak_clear(pid);
            ptrace(PTRACE_DETACH, pid, NULL, NULL);
            g_rc = (rc == -1) ? 0 : 1;
            return (rc == -1) ? 5 : 1;
        }
        printf("  LANDED at the gadget after %" PRIu64 " polls (%.2fs, %d ticks)\n",
               steps, now_s() - t0, n_ticks);
        if (g_swap_at)
            printf("  redirect: %ld swap(s)%s\n", g_swaps,
                   g_swaps ? "" : " -- ZERO. The base load did not run, so the engine "
                                  "never indexed the block.");
    }

    /* x0 is the integer result. The function has returned, so this is its return value. */
    printf("  RETURN  x0=%#" PRIx64 "  (%" PRId64 " signed)\n",
           regs[REG_X0], (int64_t)regs[REG_X0]);

    if (have_fp && fp_get(pid, fp_after, &fp_len) == 0) {
        double d0;
        memcpy(&d0, fp_after, 8);
        printf("  RETURN  d0=%.17g\n", d0);
        if (no_fp) {
            int same = memcmp(fp_before, fp_after, FPSIMD_BYTES) == 0;
            printf("  FP after --no-fp: %s\n", same
                   ? "unchanged (the call did not clobber FP)"
                   : "DIFFERENT -- the target's FP state was destroyed by this call");
        }
    }

    /* ---- restore --------------------------------------------------------------------- */
    g_at = "restore";
    if (pt_set(pid, saved) != 0)
        printf("  WARNING: restoring NT_PRSTATUS failed: %s\n", strerror(errno));
    if (have_fp && !no_fp) {
        if (fp_set(pid, fp_before, fp_len) != 0)
            printf("  WARNING: restoring NT_PRFPREG failed: %s\n", strerror(errno));
        else
            printf("  fp: restored\n");
    }
    if (g_swap_at || g_peek_at) hwbreak_clear(pid);
    g_at = "DETACH";
    if (ptrace(PTRACE_DETACH, pid, NULL, NULL) == -1) {
        printf("  stage=detach FAILED: %s\n", strerror(errno));
        g_rc = 1;
        return 1;
    }
    printf("  detached\n");
    printf("RESULT: CALL COMPLETE\n");
    g_rc = 0;
    return 0;
}
