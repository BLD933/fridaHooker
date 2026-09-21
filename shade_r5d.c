/* R5D: burst + raw sched_yield via inline svc. Zero GOT/adrp/bl/svc-lib
 * in the loop: pure GPR + one yield syscall. Kind to the scheduler,
 * airtight against the adrp hypothesis. */
#include <stdio.h>
#include <unistd.h>

int main(void)
{
    printf("R5D pid=%d main=%p\n", getpid(), (void *)main);
    fflush(stdout);
    sleep(2); /* arm window */
    __asm__ volatile(
        "mov x19, #0\n"
        "1:\n"
        "add x19, x19, #1\n"      /* burst counter */
        "add x20, x19, x19\n"
        "add x21, x20, x19\n"
        "add x22, x21, x20\n"
        "mov x0, x19\n"
        "mov x8, #124\n"          /* __NR_sched_yield */
        "svc #0\n"                /* kind: yield CPU, no GOT involved */
        "b 1b\n"                  /* infinite: unconditional, in-page */
        :
        :
        : "x0", "x8", "x19", "x20", "x21", "x22", "memory");
    return 0;
}
