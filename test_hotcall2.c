/* HOTCALL2: Pass-3 proof. Page P (fixed 0x7000000000) holds adrp+adr
 * code reading two in-page consts; returns const1+const2+1 = 0xBE02437A.
 * Far-Q copy must REFUSE (adr ±1MB); near-Q copy must fix both and the
 * call must return 0xBE02437A from Q. Killer-B verdict in one number. */
#include <stdio.h>
#include <stdint.h>
#include <unistd.h>
#include <sys/mman.h>

typedef unsigned int (*fn_t)(void);

int main(void)
{
    uint32_t *P = mmap((void *)0x7000000000UL, 0x1000, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    uint32_t code[] = { 0x90000000u, 0x10000101u, 0x91040000u, 0xB9400000u,
                        0xB9400021u, 0x0B010000u, 0x11000400u, 0xD65F03C0u };
    int i;
    if (P == (void *)-1) {
        printf("mmap failed\n");
        return 1;
    }
    for (i = 0; i < 8; i++)
        P[i] = code[i];
    P[0x24 / 4] = 0xABCDEF01u;  /* adr target */
    P[0x100 / 4] = 0x12345678u; /* adrp target */
    printf("HOTCALL2 pid=%d P=%p expect=0xBE02437A\n", getpid(), (void *)P);
    fflush(stdout);
    for (i = 0; i < 150; i++) { /* gate: B arms, touches /sdcard/kfshade_go */
        if (access("/sdcard/kfshade_go", F_OK) == 0)
            break;
        sleep(1);
    }
    if (access("/sdcard/kfshade_go", F_OK) != 0) {
        printf("HOTCALL2 no-go, exiting\n");
        return 1;
    }
    {
        fn_t f = (fn_t)P;
        unsigned long n = 0;
        while (1) {
            unsigned int r = f();
            if ((++n & 1023) == 0) {
                printf("HOTCALL2 n=%lu ret=0x%08x %s\n", n, r,
                       r == 0xBE02437Au ? "GOOD" : "BAD");
                fflush(stdout);
            }
        }
    }
    return 0;
}
