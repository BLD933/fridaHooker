/* R5C: burst-sleep loop. Low CPU (survives LMKD/thermal), still executes
 * the armed page 10x/sec. Death correlated via shade-stat hits + dmesg. */
#include <stdio.h>
#include <unistd.h>
#include <time.h>

int main(void)
{
    printf("R5C pid=%d main=%p\n", getpid(), (void *)main);
    fflush(stdout);
    sleep(2); /* arm window */
    struct timespec ts = { 0, 100 * 1000 * 1000 };
    volatile unsigned long acc = 0;
    while (1) {
        for (int i = 0; i < 50000; i++)
            acc += (unsigned long)i;
        nanosleep(&ts, 0);
    }
    return 0;
}
