/* HOTCALL4: fetch-bit0 probe. P4 (fixed) loads a word via adrp+ldr
 * from a helper page at a controlled page distance dp, then returns it.
 * shade-copy (proven straight path) rewrites the adrp for Q4.
 * Run twice: dp EVEN (control, must print GOOD) vs dp ODD (suspect).
 * Usage: test_hotcall4 <dp>   (dp = page distance P4->H4) */
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>

typedef unsigned int (*fn_t)(void);

int main(int argc, char **argv)
{
    long dp = argc > 1 ? atol(argv[1]) : 2;
    uint32_t *P = mmap((void *)0x7000020000UL, 0x1000, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    unsigned long hpage = 0x7000020000UL + (unsigned long)dp * 0x1000UL;
    uint32_t *H = mmap((void *)hpage, 0x1000, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    if (P == (void *)-1 || H == (void *)-1) {
        printf("mmap failed dp=%ld\n", dp);
        return 1;
    }
    /* P4+0: adrp x0, Hpage; P4+4: ldr w0,[x0]; P4+8: ret.
     * adrp imm = dp pages (assembled by hand below). */
    {
        uint32_t nu = ((uint32_t)dp) & 0x1FFFFFU;
        P[0] = 0x90000000u | ((nu & 3u) << 29) |
               (((nu >> 2) & 0x7FFFFu) << 5) | 0u;
        P[1] = 0xB9400000u; /* ldr w0, [x0] */
        P[2] = 0xD65F03C0u; /* ret */
    }
    H[0] = 0x42u;
    printf("HOTCALL4 pid=%d P=%p H=%p dp=%ld expect=0x42\n", getpid(),
           (void *)P, (void *)H, dp);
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
            printf("HOTCALL4 no-go, exiting\n");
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
                printf("HOTCALL4 n=%lu ret=0x%08x %s\n", n, r,
                       r == 0x42u ? "GOOD" : "BAD");
                fflush(stdout);
            }
        }
    }
    return 0;
}
