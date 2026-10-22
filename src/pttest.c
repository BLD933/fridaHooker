/* pttest — is PTRACE usable on this thread, and via which request?
 *
 * This isolates the question objcall could not answer. Two arm64 facts, both
 * established by measurement here:
 *
 *   * PTRACE_ATTACH works (thread stops with SIGSTOP), so the tracer is allowed.
 *   * PTRACE_GETREGS returns EIO. arm64 does not implement the legacy
 *     GETREGS/SETREGS requests at all -- they must be done through
 *     PTRACE_GETREGSET/SETREGSET with NT_PRSTATUS. This is why objcall's first
 *     injection attempt died with "GETREGS: I/O error" even though attach had
 *     just succeeded; nothing was wrong with the attach.
 *
 * usage: pttest <pid> <tid>
 */
#define _GNU_SOURCE
#include <asm/ptrace.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#define NT_PRSTATUS 1
#ifndef PTRACE_GETREGS
#define PTRACE_GETREGS 12
#endif

int main(int argc, char **argv)
{
    if (argc < 3) { fprintf(stderr, "usage: pttest <pid> <tid>\n"); return 2; }
    pid_t tid = (pid_t)atoi(argv[2]);

    if (ptrace(PTRACE_ATTACH, tid, 0, 0) != 0) { perror("PTRACE_ATTACH"); return 1; }
    printf("attach ok\n");

    int st;
    if (waitpid(tid, &st, 0) < 0) { perror("waitpid"); return 1; }
    printf("wait status=%#x stopped=%d sig=%d\n", st, WIFSTOPPED(st),
           WIFSTOPPED(st) ? WSTOPSIG(st) : -1);

    struct user_pt_regs r;
    memset(&r, 0, sizeof r);
    struct iovec io = { &r, sizeof r };

    /* Legacy request: expected to fail on arm64. Kept so the failure is
     * documented rather than rediscovered. */
    if (ptrace(PTRACE_GETREGS, tid, 0, &r) == 0)
        printf("note: legacy PTRACE_GETREGS unexpectedly worked\n");
    else
        printf("legacy GETREGS: %s (expected on arm64)\n", strerror(errno));

    memset(&r, 0, sizeof r);
    io.iov_base = &r;
    io.iov_len = sizeof r;
    if (ptrace(PTRACE_GETREGSET, tid, (void *)(long)NT_PRSTATUS, &io) != 0) {
        perror("PTRACE_GETREGSET");
        ptrace(PTRACE_DETACH, tid, 0, 0);
        return 1;
    }
    printf("GETREGSET ok (%zu bytes): pc=%#llx sp=%#llx x0=%#llx x30=%#llx\n",
           io.iov_len, (unsigned long long)r.pc, (unsigned long long)r.sp,
           (unsigned long long)r.regs[0], (unsigned long long)r.regs[30]);

    if (ptrace(PTRACE_DETACH, tid, 0, 0) != 0) perror("detach");
    else printf("detached, thread resumed\n");
    return 0;
}