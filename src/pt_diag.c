/* Why did read_bregs fail with EIO? Is it the slot offset, or the waitpid?
 *
 * Three candidates, and the symptom separates none of them:
 *
 *   1. The offset is wrong. Reading a bad address of the signal struct gives EIO.
 *      For arm64 glibc, struct user_regs_struct is the i386/x86_64 shape -- it has
 *      no arm64 GPR array at all -- so getting this wrong is a silent wrong-width
 *      read, or an EIO. WHICH LAYOUT IS CORRECT depends on the libc, not on the
 *      kernel, so it has to be measured.
 *   2. waitpid returned for something other than a ptrace-stop, e.g. the process
 *      died. Then any peek fails.
 *   3. The peek convention. PTRACE_PEEKTUSER returns -1 on error with errno set,
 *      and -1 is also a legal value, so an unhandled errno check makes a good read
 *      look like a failure. Handled in peek_reg; this probe exists to prove that.
 *
 * So: PTRACE_GETREGS with a user_regs_struct as the ground truth (one syscall, the
 * kernel fills it), then PEEKTUSER slot by slot to find which offsets agree. If
 * GETREGS itself fails, the problem is (2) and the offsets are irrelevant.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <inttypes.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

/* NT_PRSTATUS is behind __USE_GNU in <elf.h> on some targets, and -std=c11 without
 * a GNU dialect turns that guard off. Named and checked rather than assumed. */
#include <elf.h>
#ifndef NT_PRSTATUS
#define NT_PRSTATUS 1
#endif

/* Same reason as ptrace_onleave.c: the PEEK/POKE and GETREGS names are guarded and
 * -std=c11 without a GNU dialect turns the guard off. */
#ifndef PTRACE_PEEKTUSER
#include <asm/ptrace.h>
#endif
#ifndef PTRACE_PEEKTUSER
#define PTRACE_PEEKTUSER 3
#endif
#ifndef PTRACE_GETREGS
#define PTRACE_GETREGS 12
#endif

int main(int argc, char **argv) {
    pid_t pid = (pid_t)atoi(argv[1]);
    int status = 0;
    struct user_regs_struct uregs;
    int i;
    long v;

    memset(&uregs, 0xAA, sizeof(uregs));

    if (ptrace(PTRACE_SEIZE, pid, NULL, (void *)(long)PTRACE_O_TRACEEXIT) == -1) {
        printf("SEIZE: %s\n", strerror(errno));
        return 1;
    }
    if (ptrace(PTRACE_INTERRUPT, pid, NULL, NULL) == -1) {
        printf("INTERRUPT: %s\n", strerror(errno));
        return 1;
    }
    pid_t w = waitpid(pid, &status, 0);
    printf("waitpid -> %d status=0x%x stopped=%d sig=%d\n",
           (int)w, status, WIFSTOPPED(status), WIFSTOPPED(status) ? WSTOPSIG(status) : -1);
    if (!WIFSTOPPED(status)) {
        printf("not a ptrace stop; the target is not stopped. Nothing further to learn.\n");
        return 1;
    }

    /* Ground truth: one GETREGS. On this device both GETREGS and PEEKTUSER answer
     * EIO while the stop itself is a proper SIGTRAP stop -- so the refusal is in the
     * kernel's register-access path, not in any offset chosen here. GETREGSET is the
     * newer accessor and is tried next, because "old request fails" and "register
     * access is blocked" have different fixes. */
    if (ptrace(PTRACE_GETREGS, pid, NULL, &uregs) == -1) {
        printf("GETREGS: %s\n", strerror(errno));
        printf("=> GETREGS fails too, so this is NOT a slot-offset problem.\n");
        printf("=> trying GETREGSET(NT_PRSTATUS), which is the modern accessor.\n");
    } else {
    printf("GETREGS ok. sizeof(struct user_regs_struct) = %zu\n", sizeof(uregs));
    printf("  uregs.regs[0..5]  =");
    for (i = 0; i < 6; i++) printf(" %llx", (unsigned long long)uregs.regs[i]);
    printf("\n  uregs.sp          = %#llx\n", (unsigned long long)uregs.sp);
    printf("  uregs.pc          = %#llx\n", (unsigned long long)uregs.pc);
    printf("  uregs.pstate      = %#llx\n", (unsigned long long)uregs.pstate);

    /* Which PEEKTUSER slots agree with it? */
    printf("\nPEEKTUSER slots vs GETREGS (agreements are the answer):\n");
    for (i = 0; i < 36; i++) {
        unsigned long long got = 0xdeadbeefULL;
        const char *name = "?";
        unsigned long long want = 0;
        int have = 0;

        errno = 0;
        v = ptrace(PTRACE_PEEKTUSER, pid, (void *)(i * sizeof(long)), NULL);
        if (v == -1 && errno != 0) {
            printf("  slot %2d  ERR %s\n", i, strerror(errno));
            continue;
        }
        got = (unsigned long long)v;
        if (i <= 30)      { name = "x";      want = uregs.regs[i];    have = 1; }
        else if (i == 31) { name = "sp";     want = uregs.sp;          have = 1; }
        else if (i == 32) { name = "pc";     want = uregs.pc;          have = 1; }
        else if (i == 33) { name = "pstate"; want = uregs.pstate;      have = 1; }
        if (have) {
            printf("  slot %2d %-6s got %#018llx want %#018llx  %s\n",
                   i, name, got, want, got == want ? "AGREE" : "DIFFER");
        } else {
            printf("  slot %2d %-6s %#018llx\n", i, name, got);
        }
    }

    ptrace(PTRACE_DETACH, pid, NULL, NULL);
    return 0;
    }

    /* GETREGSET. On 4.19 this is the path that matters, and the iov is sized by the
     * KERNEL on the way in and the way out -- pass a big buffer and read the count
     * back, or pass a short one and get EINVAL, which is indistinguishable from a
     * genuine refusal unless the errno is printed alongside. */
    {
        /* NT_PRSTATUS on arm64 is struct user_pt_regs: 33 x 8 bytes. The kernel
         * round-trips this through PTRACE_GETREGSET, so its layout is the kernel's,
         * not glibc's struct user_regs_struct -- which is the i386 shape and has no
         * arm64 GPR array at all. 272 bytes covers the GPRs plus sp/pc/pstate and is
         * comfortably over the true size, so a too-small buffer is not the failure. */
        static uint64_t pt[64];
        struct iovec iov;

        memset(pt, 0, sizeof(pt));
        iov.iov_base = pt;
        iov.iov_len = sizeof(pt);
        if (ptrace(PTRACE_GETREGSET, pid, (void *)(long)NT_PRSTATUS, &iov) == -1) {
            printf("GETREGSET(NT_PRSTATUS): %s\n", strerror(errno));
            printf("iov_len stayed %zu, so the kernel rejected it outright\n", iov.iov_len);
        } else {
            printf("GETREGSET ok: kernel took %zu bytes\n", iov.iov_len);
            for (i = 0; i < (int)(iov.iov_len / 8) && i < 34; i++) {
                if (i < 6) printf("  [%2d] x%-2u  = %#018llx\n", i, i, (unsigned long long)pt[i]);
                else if (i == 31) printf("  [31] sp    = %#018llx\n", (unsigned long long)pt[31]);
                else if (i == 32) printf("  [32] pc    = %#018llx\n", (unsigned long long)pt[32]);
                else if (i == 33) printf("  [33] pstate= %#018llx\n", (unsigned long long)pt[33]);
            }
        }
    }

    ptrace(PTRACE_DETACH, pid, NULL, NULL);
    return 0;
}
