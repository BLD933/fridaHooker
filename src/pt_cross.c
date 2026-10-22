/* Can PTRACE_SINGLESTEP cross a BLOCKING syscall on this kernel?
 *
 * THE QUESTION, because everything else follows from it. The .text-free onLeave has
 * to get from wherever the thread is to the address it wants to hook, and there is
 * no hardware breakpoint available and nothing may be planted in .text. So the only
 * way in is stepping, and stepping has to survive a syscall that blocks.
 *
 * Measured on this device (kernel 4.19.191, arm64) so far, it does not:
 *
 *   - PTRACE_SYSCALL on a thread blocked in read(): one stop, x8=0x38 (nr=56, the
 *     read), then nothing until the cap. No EXIT stop for a blocking syscall.
 *   - PTRACE_SINGLESTEP on the same thread: the probe reports "GETREGSET at N stops:
 *     No such process" the moment the thread is released and finishes its work.
 *
 * Those two are consistent with a single explanation -- stepping over a blocking
 * syscall needs a stop the kernel does not deliver -- and they are the reason the
 * gate-based target cannot work. This binary settles it in one run by counting stops
 * across a release: release the gate from the host, and watch whether the stop count
 * increases afterwards.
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

int main(int argc, char **argv) {
    pid_t pid = (pid_t)atoi(argv[1]);
    uint64_t regs[W];
    int status = 0, i;
    long before;

    setvbuf(stdout, NULL, _IONBF, 0);

    if (ptrace(PTRACE_SEIZE, pid, NULL, (void *)(long)0) == -1) {
        printf("SEIZE: %s\n", strerror(errno));
        return 1;
    }
    ptrace(PTRACE_INTERRUPT, pid, NULL, NULL);
    waitpid(pid, &status, 0);
    pt_get(pid, regs);
    printf("attached at pc=%#" PRIx64 "\n", regs[32]);

    /* Step until the thread is sitting on a syscall instruction. That is the
     * instruction PTRACE_SINGLESTEP can pass but never reports a stop for. */
    before = 0;
    for (i = 0; i < 2000; i++) {
        if (ptrace(PTRACE_SINGLESTEP, pid, NULL, NULL) == -1) { printf("step: %s\n", strerror(errno)); return 1; }
        if (waitpid(pid, &status, 0) < 0) { printf("waitpid: %s\n", strerror(errno)); return 1; }
        if (!WIFSTOPPED(status)) { printf("target left at stop %d\n", i); return 1; }
        if (pt_get(pid, regs) != 0) { printf("GETREGSET at %d: %s\n", i, strerror(errno)); return 1; }
        before = i;
        /* svc #0 on arm64 is 0xd4000001. x8 holds the syscall number at its entry. */
        if (regs[32] == 0xd4000001ULL) {
            printf("on svc #0 after %d stops; x8=%#" PRIx64 " (nr=%ld)\n",
                   i, regs[8], (long)regs[8]);
            break;
        }
    }
    if (regs[32] != 0xd4000001ULL) {
        printf("never landed on svc (pc=%#" PRIx64 ", %ld stops)\n", regs[32], before);
        ptrace(PTRACE_DETACH, pid, NULL, NULL);
        return 1;
    }

    /* Cross it. If the kernel reports the instruction after the svc, the tracer is
     * through and everything works. If it does not -- because the syscall blocks --
     * the next waitpid here is the whole answer, and it will only return when the
     * syscall completes. The host releases the gate meanwhile. */
    printf("stepping across svc...\n");
    if (ptrace(PTRACE_SINGLESTEP, pid, NULL, NULL) == -1) {
        printf("cross-step: %s\n", strerror(errno));
        ptrace(PTRACE_DETACH, pid, NULL, NULL);
        return 1;
    }
    pid_t w = waitpid(pid, &status, 0);
    if (w < 0) {
        printf("cross waitpid: %s\n", strerror(errno));
        ptrace(PTRACE_DETACH, pid, NULL, NULL);
        return 1;
    }
    if (!WIFSTOPPED(status)) {
        printf("no stop across svc: %s\n", WIFEXITED(status) ? "exited" : "signalled");
        return 1;
    }
    if (pt_get(pid, regs) != 0) { printf("cross GETREGSET: %s\n", strerror(errno)); return 1; }
    printf("CROSSED OK: pc=%#" PRIx64 "\n", regs[32]);
    ptrace(PTRACE_DETACH, pid, NULL, NULL);
    return 0;
}
