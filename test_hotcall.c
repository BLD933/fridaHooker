/* HOTCALL: main (never armed) loops calling a hand-written GPR-only
 * function living on its own mmap'd page P. Arm P. bl/b are offset-safe;
 * P contains zero adrp/adr/literals. Survival => control flow safe,
 * convicting adrp (Killer B) for the greet death by elimination. */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>

typedef void (*fn_t)(void);

int main(void)
{
    /* Fixed address: B-side arming needs no discovery. */
    uint32_t *P = mmap((void *)0x7000000000UL, 0x1000, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    if (P == MAP_FAILED) {
        printf("mmap failed\n");
        return 1;
    }
    /* GPR-only: mov w0,#1; madd w0,w0,w0,w0 x2; ret */
    P[0] = 0x52800020u; /* mov w0, #1 */
    P[1] = 0x1B000020u; /* madd w0, w0, w0, w0 */
    P[2] = 0x1B000020u; /* madd w0, w0, w0, w0 */
    P[3] = 0xD65F03C0u; /* ret */
    printf("HOTCALL pid=%d P=%p (arm this page, GPR-only)\n", getpid(), (void *)P);
    fflush(stdout);
    /* Gate: B-side arms P, then touches /sdcard/kfshade_go. No race. */
    for (int w = 0; w < 120; w++) {
        if (access("/sdcard/kfshade_go", F_OK) == 0)
            break;
        sleep(1);
    }
    if (access("/sdcard/kfshade_go", F_OK) != 0) {
        printf("HOTCALL no-go, exiting\n");
        return 1;
    }
    fn_t f = (fn_t)P;
    while (1)
        f();
    return 0;
}
