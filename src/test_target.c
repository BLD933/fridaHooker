#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <string.h>
#include <sys/types.h>

__attribute__((noinline)) int calculate_secret(int a, int b)
{
    return a * b + 42;
}

__attribute__((noinline)) int target_add(int a, int b) { return a + b; }

__attribute__((noinline)) int target_mul(int a, int b) { return a * b; }

__attribute__((noinline)) const char *target_greet(const char *name)
{
    static char buf[128];
    snprintf(buf, sizeof(buf), "hello, %s!", name ? name : "world");
    return buf;
}

__attribute__((aligned(8), noinline)) void gadget_spin(void)
{
    __asm__ volatile("b .");
}

int main(void)
{
    int pid = getpid();
    int a = 5;
    int b = 7;

    printf("FUNC %s @ %p\n", "calculate_secret", (void *)calculate_secret);
    printf("FUNC %s @ %p\n", "target_add", (void *)target_add);
    printf("FUNC %s @ %p\n", "target_mul", (void *)target_mul);
    printf("FUNC %s @ %p\n", "target_greet", (void *)target_greet);
    fflush(stdout);

    int i = 0;
    while (1) {
        int aa = a + i;
        int secret = calculate_secret(aa, b);
        int sum = target_add(aa, b);
        int prod = target_mul(aa, b);
        const char *greet = target_greet("kfrida");
        /* HOT LOOP for HW-breakpoint gate testing: print every 4096 iters
         * so the target is essentially always executing (a 2s sleep makes
         * register snapshots a timing lottery). */
        if ((i & 4095) == 0) {
            printf("PID: %d, iter=%d, calculate_secret(%d, %d) = %d, target_add(%d, %d) = %d, target_mul(%d, %d) = %d, target_greet(kfrida) = %s\n",
                   pid, i, aa, b, secret, aa, b, sum, aa, b, prod, greet);
            fflush(stdout);
        }

        /* Open a dummy file */
        int fd = openat(AT_FDCWD, "/tmp/kfrida_test_dummy.txt", O_RDONLY);
        if (fd >= 0) {
            close(fd);
        }

        i++;
        /* no sleep: HOT loop for HWB gate (see above) */
    }

    return 0;
}