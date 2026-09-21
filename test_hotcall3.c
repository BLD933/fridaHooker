/* HOTCALL3: Pass-4 proof. P page (fixed 0x7000000000) holds a FAR bl
 * to a helper page 64KB away (0x7000010000, different page, bl-legal).
 * Q1 anywhere + adjacent Q2. copy-tramp must bounce the bl through Q2;
 * call must return 0x42. */
#include <stdio.h>
#include <stdint.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>

typedef unsigned int (*fn_t)(void);

int main(void)
{
    uint32_t *P = mmap((void *)0x7000000000UL, 0x1000, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    uint32_t *H = mmap((void *)0x7000010000UL, 0x1000, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    if (P == (void *)-1 || H == (void *)-1) {
        printf("mmap failed\n");
        return 1;
    }
    P[0] = 0x94004000u; /* bl H+0: tgt=P+(0x4000<<2)=0x7000010000 (AArch64: no +4) */
    P[1] = 0xD65F03C0u; /* ret */
    H[0] = 0x52800840u; /* mov w0, #0x42 */
    H[1] = 0xD65F03C0u; /* ret */
    /* Helper executes natively (blr from trampoline): needs X. P stays
     * no-exec (entered only via shade redirect, like shade_lab). */
    if (mprotect(H, 0x1000, PROT_READ | PROT_EXEC) != 0) {
        printf("mprotect H failed\n");
        return 1;
    }
    printf("HOTCALL3 pid=%d P=%p H=%p expect=0x42\n", getpid(), (void *)P,
           (void *)H);
    fflush(stdout);
    /* Per-run flag: immune to stale flags from overlapped runs.
     * A creates go.PID; B deletes it when armed (deletion = go). */
    {
        char gopath[64];
        int i, fd;
        struct stat st;
        __builtin_snprintf(gopath, sizeof(gopath), "/data/local/tmp/kfshade_go.%d",
                           getpid());
        fd = open(gopath, 0x241, 0644);
        if (fd >= 0)
            close(fd);
        for (i = 0; i < 900; i++) {
            if (stat(gopath, &st) != 0)
                break;
            sleep(1);
        }
        if (stat(gopath, &st) == 0) {
            printf("HOTCALL3 no-go, exiting\n");
            unlink(gopath);
            return 1;
        }
        unlink(gopath);
    }
    {
        fn_t f = (fn_t)P;
        unsigned long n = 0;
        while (1) {
            unsigned int r = f();
            if ((++n & 1023) == 0) {
                printf("HOTCALL3 n=%lu ret=0x%08x %s\n", n, r,
                       r == 0x42u ? "GOOD" : "BAD");
                fflush(stdout);
            }
        }
    }
    return 0;
}
