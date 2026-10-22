/* HOTCALL5: can a Q page execute a branch? P5 (fixed) does:
 *   P5+0: b +8   (intra-page fwd, shade-copy keeps as-is)
 *   P5+4: mov w0, #0xDEAD (skipped)
 *   P5+8: mov w0, #0x42; ret
 * shade-copy (proven) -> arm -> release. Expect GOOD loop. */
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
    uint32_t *P = mmap((void *)0x7000028000UL, 0x1000, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    if (P == (void *)-1) {
        printf("mmap failed\n");
        return 1;
    }
    P[0] = 0x14000003u; /* b +12 (ODD imm) -> P5+12 */
    P[1] = 0xD503201Fu; /* nop */
    P[2] = 0xD4200000u; /* udf: -4 landing site (hop lands here iff imm-1) */
    P[3] = 0x52800840u; /* mov w0, #0x42 */
    P[4] = 0xD65F03C0u; /* ret */
    printf("HOTCALL5 pid=%d P=%p expect=0x42\n", getpid(), (void *)P);
    fflush(stdout);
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
            printf("HOTCALL5 no-go, exiting\n");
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
                printf("HOTCALL5 n=%lu ret=0x%08x %s\n", n, r,
                       r == 0x42u ? "GOOD" : "BAD");
                fflush(stdout);
            }
        }
    }
    return 0;
}
