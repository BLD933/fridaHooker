/* Two questions, one binary, because guessing at either costs an adb round trip.
 *
 * Q1. Does PTRACE_SYSCALL produce a stop on syscall EXIT for a BLOCKING syscall on
 *     this kernel, or only on entry? The hook depends on it: btshape blocks in read()
 *     on its gate FIFO, and if no exit stop ever arrives the tracer sits in waitpid
 *     forever and the target runs on untraced.
 *
 *     Measured, not assumed -- the previous two attempts each assumed the opposite.
 *
 * Q2. What is /proc/<pid>/syscall's first field at the stop? On arm64 that is the
 *     syscall number, and writing -1 to it at a syscall-entry stop makes the kernel
 *     refuse the call so the thread returns immediately. That is the trick used to
 *     step over a blocking syscall without a hardware breakpoint. It was tried and
 *     removed on the theory that it "breaks the target" -- which may be true of the
 *     GATE's read but is certainly true-of-nothing about the syscalls on the way to
 *     it, and there are thousands of those. So: is -1 refused, or silently accepted?
 */
#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <inttypes.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>
#include <fcntl.h>

#ifndef NT_PRSTATUS
#define NT_PRSTATUS 1
#endif
#define REGS_BYTES 272
#define W 34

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
static const char *stopname(int s) {
    if (WIFEXITED(s))  return "EXITED";
    if (WIFSIGNALED(s)) return "SIGNALED";
    if (!WIFSTOPPED(s)) return "other";
    switch (WSTOPSIG(s)) {
    case SIGTRAP: return "SIGTRAP";
    case SIGSTOP: return "SIGSTOP";
    case SIGCHLD: return "SIGCHLD";
    default:      return "other-signal";
    }
}

int main(int argc, char **argv) {
    pid_t pid = (pid_t)atoi(argv[1]);
    int max = argc > 2 ? atoi(argv[2]) : 12;
    uint64_t regs[W], setbuf[W];
    int i, status = 0;
    int set_wr = (argc > 3 && strcmp(argv[3], "--setneg1") == 0);

    setvbuf(stdout, NULL, _IONBF, 0);

    if (ptrace(PTRACE_SEIZE, pid, NULL, (void *)(long)0) == -1) {
        printf("SEIZE: %s\n", strerror(errno));
        return 1;
    }
    ptrace(PTRACE_INTERRUPT, pid, NULL, NULL);
    waitpid(pid, &status, 0);
    pt_get(pid, regs);
    printf("attached at pc=%#" PRIx64 "\n", regs[32]);

    /* Q2 first: what does /proc/<pid>/syscall say at the stop we are already in? */
    {
        char buf[256];
        int fd = open("/proc/self/syscall", O_RDONLY);
        (void)fd;
        /* Cannot read the TARGET's /proc from here without its path; print our own
         * as a template of the format instead. */
        snprintf(buf, sizeof(buf), "%s", "(format check below)");
        printf("this-process /proc/self/syscall format: ");
        fflush(stdout);
        system("cat /proc/self/syscall 2>&1 | head -1");
    }

    printf("\n%d PTRACE_SYSCALL stops (set neg1: %s)\n", max, set_wr ? "yes" : "no");
    for (i = 1; i <= max; i++) {
        long nr = -99;
        if (ptrace(PTRACE_SYSCALL, pid, NULL, NULL) == -1) {
            printf("%2d SYSCALL failed: %s\n", i, strerror(errno));
            return 1;
        }
        pid_t w = waitpid(pid, &status, 0);
        if (w < 0) {
            printf("%2d waitpid: %s\n", i, strerror(errno));
            return 1;
        }
        if (pt_get(pid, regs) != 0) {
            printf("%2d GETREGSET: %s\n", i, strerror(errno));
            return 1;
        }
        /* nr = -1 means x8 held -1, i.e. the previous iteration's write landed. */
        printf("%2d %-9s pc=%#012" PRIx64 " x8=%#" PRIx64 " (nr=%ld)\n",
               i, stopname(status), regs[32], regs[8], (long)regs[8]);
        if (set_wr) {
            memcpy(setbuf, regs, sizeof(setbuf));
            setbuf[8] = (uint64_t)-1;
            if (pt_set(pid, setbuf) != 0) {
                printf("   SETREGSET x8=-1 failed: %s\n", strerror(errno));
                return 1;
            }
            nr = -1;
        }
        (void)nr;
    }
    ptrace(PTRACE_DETACH, pid, NULL, NULL);
    return 0;
}
