#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <signal.h>
#include <linux/elf.h>
#include <asm/ptrace.h>

__attribute__((noinline)) void func_a(void) {
    asm volatile("nop");
}

__attribute__((noinline)) void func_b(void) {
    asm volatile("nop");
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);

    pid_t child = fork();
    if (child == 0) {
        if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) < 0) {
            perror("TRACEME");
            _exit(1);
        }
        raise(SIGSTOP);
        for (int i = 0; i < 5; i++) {
            func_a();
            func_b();
            usleep(50000);
        }
        _exit(0);
    }

    int status;
    waitpid(child, &status, 0);

    struct user_hwdebug_state hs;
    memset(&hs, 0, sizeof(hs));

    uint32_t ctrl = (0xf << 5) | (2 << 1) | 1;
    hs.dbg_regs[0].addr = (uint64_t)(uintptr_t)func_a;
    hs.dbg_regs[0].ctrl = ctrl;
    hs.dbg_regs[1].addr = (uint64_t)(uintptr_t)func_b;
    hs.dbg_regs[1].ctrl = ctrl;

    struct iovec iov;
    iov.iov_base = &hs;
    iov.iov_len = offsetof(struct user_hwdebug_state, dbg_regs) + 2 * sizeof(hs.dbg_regs[0]);

    if (ptrace(PTRACE_SETREGSET, child, (void *)(long)NT_ARM_HW_BREAK, &iov) < 0) {
        perror("SETREGSET 2 bp");
        kill(child, SIGKILL);
        return 1;
    }
    printf("SUCCESS setting 2 hardware breakpoints (iov_len=%zu)!\n", iov.iov_len);

    // Trap 1: func_a
    ptrace(PTRACE_CONT, child, NULL, NULL);
    waitpid(child, &status, 0);
    struct user_pt_regs regs;
    iov.iov_base = &regs;
    iov.iov_len = sizeof(regs);
    ptrace(PTRACE_GETREGSET, child, (void *)(long)NT_PRSTATUS, &iov);
    printf("Trap 1: PC = 0x%llx (func_a = %p)\n", (unsigned long long)regs.pc, func_a);

    // Trap 2: func_b
    ptrace(PTRACE_CONT, child, NULL, NULL);
    waitpid(child, &status, 0);
    ptrace(PTRACE_GETREGSET, child, (void *)(long)NT_PRSTATUS, &iov);
    printf("Trap 2: PC = 0x%llx (func_b = %p)\n", (unsigned long long)regs.pc, func_b);

    // Test clearing
    memset(&hs, 0, sizeof(hs));
    iov.iov_base = &hs;
    iov.iov_len = offsetof(struct user_hwdebug_state, dbg_regs) + 2 * sizeof(hs.dbg_regs[0]);
    if (ptrace(PTRACE_SETREGSET, child, (void *)(long)NT_ARM_HW_BREAK, &iov) < 0) {
        perror("CLEAR");
    } else {
        printf("SUCCESS clearing 2 hardware breakpoints!\n");
    }

    // After clearing, cont should not trap at func_a or func_b, child should finish
    ptrace(PTRACE_CONT, child, NULL, NULL);
    waitpid(child, &status, 0);
    printf("After clear, waitpid: status=0x%x (WIFEXITED=%d)\n", status, WIFEXITED(status));

    kill(child, SIGKILL);
    waitpid(child, &status, 0);
    return 0;
}
