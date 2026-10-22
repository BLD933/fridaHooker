/* Is FP/SIMD reachable on the ptrace path?
 *
 * A REVIEW CLAIM, and it is checkable, so it gets checked rather than believed.
 *
 * What I wrote in three places and in the memory file:
 *
 *     struct pt_regs is regs[31] + sp + pc + pstate, so d0/s0 is unreachable through
 *     ANY mechanism here. A property of the handle, not a gap.
 *
 * That is true of perf_event_open and of the KPM's pt_regs -- perf_reg_value() caps at
 * PERF_REG_ARM64_MAX (33) and there is no d0 in it. It is NOT obviously true of ptrace,
 * because PTRACE_GETREGSET takes a note-type argument and NT_PRFPREG is a DIFFERENT one
 * from NT_PRSTATUS: the kernel serves it from fpsimd_get(), which hands back
 *
 *     struct user_fpsimd_state { __uint128_t vregs[32]; __u32 fpsr; __u32 fpcr; }
 *
 * -- d0-d31, s0-s31 and q0-q31 all in vregs. If so, the limit I stated is a limit of the
 * perf path, and saying "any mechanism" makes it false now that a ptrace backend exists.
 *
 * The ball's position is a double in MEMORY (ball+0x20), which Memory can write without
 * any of this -- so the practical question is whether a float ARGUMENT or a float
 * RETURN can be intercepted, which is a different capability and the one worth answering.
 *
 * What this does: read and write vregs[0] through NT_PRFPREG, on a thread parked in a
 * syscall, and report what came back. A register full of zeroes and a register that
 * refuses are different results and only one of them is the answer.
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
/* NT_PRFPREG is 2 on every Linux arch. Named here rather than taken from <elf.h>, which
 * guards it behind __USE_GNU and this is built -std=c11 -- and the same shadowing that
 * hid PTRACE_GETREGS earlier would hide this. */
#ifndef NT_PRFPREG
#define NT_PRFPREG 2
#endif

/* struct user_fpsimd_state: 32 x 16 bytes, then fpsr, fpcr. 528 bytes with padding. */
#define FPSIMD_BYTES (32 * 16 + 8)

/* NT_PRSTATUS, for the self-check. 272 bytes: 31 GPRs, sp, pc, pstate, and the rest. */
static int pt_get(pid_t pid, uint64_t *r) {
    struct iovec iov;
    memset(r, 0, 272);
    iov.iov_base = r;
    iov.iov_len = 272;
    return ptrace(PTRACE_GETREGSET, pid, (void *)(long)NT_PRSTATUS, &iov) == -1 ? -1 : 0;
}

int main(int argc, char **argv) {
    pid_t pid = (pid_t)atoi(argv[1]);
    /* --hold <seconds>: stay in the ptrace stop for this long before detaching, so a
     * reader can look at /proc WHILE the tracer is attached.
     *
     * WHY THIS FLAG EXISTS, and the claim it invalidated. The first version of this
     * program seized, read, wrote and detached in milliseconds. The shell check then did
     *
     *     nohup pt_fpsimd $PID & ; sleep 1 ; grep TracerPid /proc/$PID/status
     *
     * and got `TracerPid: 0`, which was reported as "a ptrace attach is invisible on
     * this device". That was sampling AFTER the detach: the tracer had already gone, so
     * the thread was genuinely running and the number was genuinely zero, and the
     * conclusion drew the right answer from a check that could not have detected the
     * opposite.
     *
     * The only window that matters is the one while the stop is HELD, so the hold has to
     * be long enough for a reader to get there. That makes the difference between "I
     * looked and saw nothing" and "I looked while it was there", and this project has
     * retracted four claims for failing to tell those apart. */
    int hold = 0;
    int do_write = 1;
    const char *dump_path = NULL;
    /* A distinctive d0 to write: 0x4000_0000_0000_0000 is 2.0 as a double and 0x40000000
     * as a float, so a caller that prints either one shows the change. */
    unsigned __int128 want = ((unsigned __int128)0x40000000ULL << 64) | 0x40000000ULL;
    unsigned char buf[FPSIMD_BYTES + 64];
    struct iovec iov;
    int status = 0, i;
    int got_written = 0;

    setvbuf(stdout, NULL, _IONBF, 0);

    /* From i = 2, not i = 1: argv[1] is the PID, and a loop that starts at 1 treats it as
     * an unrecognised option and prints usage for every correctly-formed invocation.
     * That is a loud failure, which is the good kind -- but it is worth naming because the
     * quiet version of the same bug is in ptrace_onleave.c, where a positional max_hits
     * slot used to be read with atoi() and a `--enter` flag silently became 0. */
    for (i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--hold") == 0 && i + 1 < argc) {
            hold = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--read-only") == 0) {
            do_write = 0;
        } else if (strcmp(argv[i], "--dump") == 0 && i + 1 < argc) {
            dump_path = argv[++i];
            do_write = 0;
        } else {
            fprintf(stderr, "usage: %s <pid> [--hold <seconds>] [--read-only] [--dump <path>]\n", argv[0]);
            return 2;
        }
    }

    if (ptrace(PTRACE_SEIZE, pid, NULL, (void *)(long)0) == -1) {
        printf("SEIZE: %s\n", strerror(errno));
        return 1;
    }
    ptrace(PTRACE_INTERRUPT, pid, NULL, NULL);
    waitpid(pid, &status, 0);

    /* The hold, BEFORE anything else, so the reader has a window in which the thread is
     * stopped AND still attached -- which is the state whose visibility is in question.
     * Placed first so the answer does not depend on how long the rest of this takes.
     *
     * AND IT PROVES THE STOP FROM INSIDE, which matters because the /proc readings from
     * outside keep saying `State: R (running)` and `TracerPid: 0` while this holds --
     * including from /proc/PID/task/PID/status and from a non-root shell, which is where
     * AppDome would look. All three cannot be describing a task the kernel has in
     * TASK_TRACED, so either this process is not attached to the pid it thinks, or
     * /proc is being intercepted. A readback the kernel itself serves settles which, and
     * it is the same kind of evidence as reading a register back after writing it. */
    if (hold > 0) {
        uint64_t scratch[34];
        printf("holding the stop for %d s; this tracer is pid %d\n", hold, (int)getpid());
        printf("  self-check: PTRACE_GETREGSET on the target says ");
        if (pt_get(pid, scratch) == 0) {
            printf("YES -- pc=%#" PRIx64 ", so the attach is real\n", scratch[32]);
        } else {
            printf("NO -- %s\n", strerror(errno));
        }
        fflush(stdout);
        sleep((unsigned)hold);
    }

    /* GET, so we know the note type is served at all before writing to it. */
    memset(buf, 0, sizeof(buf));
    iov.iov_base = buf;
    iov.iov_len = sizeof(buf);
    if (ptrace(PTRACE_GETREGSET, pid, (void *)(long)NT_PRFPREG, &iov) == -1) {
        printf("GETREGSET(NT_PRFPREG=%d): %s\n", NT_PRFPREG, strerror(errno));
        printf("=> FP/SIMD is NOT reachable over ptrace here either.\n");
        ptrace(PTRACE_DETACH, pid, NULL, NULL);
        return 1;
    }
    printf("GETREGSET(NT_PRFPREG=%d) ok: kernel took %zu bytes\n", NT_PRFPREG, iov.iov_len);
    printf("  (a full user_fpsimd_state is %d bytes)\n", FPSIMD_BYTES);
    printf("  d0 before = %016" PRIx64 "%016" PRIx64 "\n",
           (uint64_t)(*(unsigned __int128 *)buf >> 64), (uint64_t)*(unsigned __int128 *)buf);
    printf("  fpsr      = %08x  fpcr = %08x\n",
           *(uint32_t *)(buf + 32 * 16), *(uint32_t *)(buf + 32 * 16 + 4));

    if (iov.iov_len < (unsigned long)FPSIMD_BYTES) {
        printf("=> only %zu bytes returned, short of the %d a vregs[32] needs.\n",
               iov.iov_len, FPSIMD_BYTES);
        ptrace(PTRACE_DETACH, pid, NULL, NULL);
        return 1;
    }

    if (dump_path) {
        FILE *fp = fopen(dump_path, "wb");
        if (fp) {
            fwrite(buf, 1, FPSIMD_BYTES, fp);
            fclose(fp);
            printf("dumped %d bytes to %s\n", FPSIMD_BYTES, dump_path);
        } else {
            fprintf(stderr, "failed to open %s for dump: %s\n", dump_path, strerror(errno));
        }
        ptrace(PTRACE_DETACH, pid, NULL, NULL);
        return fp ? 0 : 1;
    }

    /* WRITE d0, then read it back through a second GET. Reading back matters: a SET that
     * answers 0 has not necessarily written anything, and that is exactly the kind of
     * success this project has been taken in by.
     *
     * --read-only skips it, which is what a reader should use when the question is
     * "what can be SEEN" rather than "can a float be written": a program that rewrites a
     * register it was only asked to observe is a program that changes the answer it is
     * reporting about. */
    if (!do_write) {
        printf("read-only: not writing d0\n");
        ptrace(PTRACE_DETACH, pid, NULL, NULL);
        return 0;
    }
    *(unsigned __int128 *)buf = want;
    iov.iov_base = buf;
    iov.iov_len = FPSIMD_BYTES;
    if (ptrace(PTRACE_SETREGSET, pid, (void *)(long)NT_PRFPREG, &iov) == -1) {
        printf("SETREGSET(NT_PRFPREG): %s\n", strerror(errno));
        ptrace(PTRACE_DETACH, pid, NULL, NULL);
        return 1;
    }
    got_written = 1;
    printf("SETREGSET ok\n");

    memset(buf, 0, sizeof(buf));
    iov.iov_base = buf;
    iov.iov_len = sizeof(buf);
    if (ptrace(PTRACE_GETREGSET, pid, (void *)(long)NT_PRFPREG, &iov) == -1) {
        printf("read-back GETREGSET: %s\n", strerror(errno));
    } else {
        unsigned __int128 back = *(unsigned __int128 *)buf;
        printf("  d0 after  = %016" PRIx64 "%016" PRIx64 "  %s\n",
               (uint64_t)(back >> 64), (uint64_t)back,
               back == want ? "READ BACK IDENTICAL -- FP/SIMD WRITES WORK"
                            : "read-back differs (set reported OK but did not stick)");
    }
    /* Also confirm the GPRs still work, so a claim about FP is not a claim about a probe
     * that has stopped functioning. */
    {
        unsigned __int128 scratch;
        memset(buf, 0, sizeof(buf));
        iov.iov_base = buf;
        iov.iov_len = sizeof(buf);
        if (ptrace(PTRACE_GETREGSET, pid, (void *)(long)NT_PRSTATUS, &iov) == 0) {
            uint64_t *g = (uint64_t *)buf;
            printf("  GPR path still fine: pc=%#" PRIx64 " x30=%#" PRIx64 "\n", g[32], g[30]);
        } else {
            printf("  GPR path: %s\n", strerror(errno));
        }
        (void)scratch;
    }
    (void)i;
    ptrace(PTRACE_DETACH, pid, NULL, NULL);
    return got_written ? 0 : 1;
}
