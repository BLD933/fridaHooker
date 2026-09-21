/* R5: sustained intra-page GPR-only loop, no calls/adrp in hot path.
 * main's loop page gets shade-armed. printf (with its adrp) runs once
 * per 4096 iters -> any death in the first seconds is NOT adrp-related. */
#include <stdio.h>
#include <unistd.h>

int main(void)
{
    printf("R5 pid=%d main=%p\n", getpid(), (void *)main);
    fflush(stdout);
    unsigned long calls = 0;
    while (1) {
        volatile int s = 0;
        for (int i = 0; i < 20000; i++)
            s += i;
        calls++;
        if ((calls & 4095) == 0) {
            printf("R5 alive calls=%lu s=%d\n", calls, (int)s);
            fflush(stdout);
        }
    }
    return 0;
}
