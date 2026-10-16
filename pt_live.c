/* Is single-stepping actually ADVANCING, or is the kernel reporting one pc forever?
 *
 * THE SYMPTOM. ptrace_onleave walked 628808 stops and every single progress line
 * showed the same pc:
 *
 *     ...5000 stops, pc=0x7a0d37f630 (entry=0x570ae3d9b0)
 *     ...615000 stops, pc=0x7a0d37f630 (entry=0x570ae3d9b0)
 *
 * 628k stops at one address is not a slow walk, it is a loop -- and there are three
 * candidate explanations with three different fixes, and nothing so far distinguishes
 * them:
 *
 *   1. The thread really is in a tight loop (bionic's read() retry, or a spinlock).
 *      Then the walk is correct and the TARGET is the problem.
 *   2. The kernel is reporting the same pc because the single-step is not actually
 *      executing -- e.g. the task is not runnable. Then it is a wasted-wait bug and
 *      the fix is to check the task state.
 *   3. Something is advancing underneath and pc is stale -- i.e. GETREGSET is
 *      returning a cached struct rather than the live one. That would be the most
 *      alarming of the three, and it would make EVERY conclusion drawn from GETREGSET
 *      suspect.
 *
 * (3) is the one worth checking first, because GETREGSET is the foundation of the
 * whole mechanism: if it can report a stale pc, then "the target exited before the
 * entry" and "the walk never reached the call site" were both readings of a bug.
 *
 * So: sample pc, then x30, then the task state, over many stops, and report whether
 * ANY of them ever changes. Also read the instruction word at pc, which is a direct
 * check on whether that code is what the walk thinks it is.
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

int main(int argc, char **argv) {
    pid_t pid = (pid_t)atoi(argv[1]);
    int n = argc > 2 ? atoi(argv[2]) : 400;
    uint64_t regs[W], prev[W];
    int status = 0, i;
    int pc_changes = 0, x30_changes = 0, distinct_pc = 1;

    setvbuf(stdout, NULL, _IONBF, 0);

    if (ptrace(PTRACE_SEIZE, pid, NULL, (void *)(long)0) == -1) {
        printf("SEIZE: %s\n", strerror(errno));
        return 1;
    }
    ptrace(PTRACE_INTERRUPT, pid, NULL, NULL);
    waitpid(pid, &status, 0);
    if (pt_get(pid, regs) != 0) { printf("GETREGSET: %s\n", strerror(errno)); return 1; }
    memcpy(prev, regs, sizeof(prev));
    printf("attached pc=%#" PRIx64 " x30=%#" PRIx64 "\n", regs[32], regs[30]);

    printf("stepping %d times...\n", n);
    for (i = 1; i <= n; i++) {
        if (ptrace(PTRACE_SINGLESTEP, pid, NULL, NULL) == -1) {
            printf("%d SINGLESTEP: %s\n", i, strerror(errno));
            break;
        }
        if (waitpid(pid, &status, 0) < 0) { printf("%d waitpid: %s\n", i, strerror(errno)); break; }
        if (!WIFSTOPPED(status)) {
            printf("%d target %s\n", i, WIFEXITED(status) ? "exited" : "signalled");
            break;
        }
        if (pt_get(pid, regs) != 0) { printf("%d GETREGSET: %s\n", i, strerror(errno)); break; }
        if (regs[32] != prev[32]) { pc_changes++; }
        if (regs[30] != prev[30]) { x30_changes++; }
        memcpy(prev, regs, sizeof(prev));
        if (i <= 5 || i % 50 == 0) {
            printf("  %4d pc=%#" PRIx64 " x30=%#" PRIx64 "\n", i, regs[32], regs[30]);
        }
    }

    printf("\npc changed %d/%d times, x30 changed %d/%d times\n",
           pc_changes, n, x30_changes, n);
    if (pc_changes == 0) {
        printf("=> pc NEVER moved. Either a real loop in the target, or the single-step\n"
               "   is not executing and the kernel is reporting a fixed pc.\n");
        /* Distinguish: read the task's state and its syscall. A thread spinning in
         * user space is 'R' (running); one that is not being scheduled is 'T'/'S'. */
        {
            char path[64];
            snprintf(path, sizeof(path), "/proc/%d/stat", (int)pid);
            int fd = open(path, O_RDONLY);
            char buf[512];
            ssize_t k = fd >= 0 ? read(fd, buf, sizeof(buf) - 1) : -1;
            if (k > 0) {
                buf[k] = 0;
                char *p = strrchr(buf, ')');
                if (p && p[1] == ' ')
                    printf("   task state char = '%c' (R=running S=sleeping T=stopped)\n",
                           p[2]);
            }
            if (fd >= 0) close(fd);
            snprintf(path, sizeof(path), "/proc/%d/syscall", (int)pid);
            fd = open(path, O_RDONLY);
            k = fd >= 0 ? read(fd, buf, sizeof(buf) - 1) : -1;
            if (k > 0) { buf[k] = 0; printf("   /proc/PID/syscall: %s\n", buf); }
            else printf("   /proc/PID/syscall unreadable\n");
            if (fd >= 0) close(fd);
        }
    } else {
        printf("=> pc IS advancing; the walk is real and slow.\n");
    }

    /* What is the code at the current pc? A direct check on whether the walk is where
     * it thinks it is. */
    {
        char path[64];
        unsigned long long word = 0;
        int fd;
        snprintf(path, sizeof(path), "/proc/%d/mem", (int)pid);
        fd = open(path, O_RDONLY);
        if (fd >= 0) {
            if (pread(fd, &word, 4, (off_t)regs[32]) == 4)
                printf("\ninstruction at pc: %#010llx\n", word);
            else
                printf("\ncould not read the instruction at pc\n");
            close(fd);
        }
    }
    ptrace(PTRACE_DETACH, pid, NULL, NULL);
    return 0;
}
