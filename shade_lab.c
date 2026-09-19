/* shade_lab.c — lab client for kfshade split-view proof (runs on device).
 *
 * 1. mmaps RW page P, writes F: MOVZ X0,#7; ADD X0,#5; RET (returns 12).
 * 2. mmaps RW page Q (patched copy site), faults it in.
 * 3. Loops calling P every 2s, printing result + first word of P.
 * Operator (via kfrida mem_write + kfshade shade-arm):
 *  - write F' (returns 99) into Q, shade-arm <pid> <P> <Q>.
 * Expected after arm: calls return 99 (exec via alias), *P still reads
 * the 12-version (read-original), maps shows 2 anon RW (alias invisible).
 */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>

typedef int (*fn_t)(void);

int main(void)
{
    uint32_t *P = mmap(0, 0x1000, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint32_t *Q = mmap(0, 0x1000, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (P == MAP_FAILED || Q == MAP_FAILED) {
        printf("mmap failed\n");
        return 1;
    }
    /* F: MOVZ X0,#7 (0xD28000E0); ADD X0,X0,#5 (0x91001400); RET (0xD65F03C0) */
    P[0] = 0xD28000E0u;
    P[1] = 0x91001400u;
    P[2] = 0xD65F03C0u;
    P[3] = 0xD65F03C0u;
    memset(Q, 0, 0x1000); /* fault Q in (present PTE required at arm) */
    /* Touch P (read-only) so its PTE is present before shade-arm.
     * NEVER execute P before arm (no-exec page). */
    printf("LAB P[0]=0x%08x (touch for present PTE)\n", (unsigned)P[0]);
    printf("LAB pid=%d P=%p Q=%p\n", getpid(), (void *)P, (void *)Q);
    printf("LAB waiting 300s for shade-arm (do NOT call P before arm: no-exec page)\n");
    fflush(stdout);
    sleep(300);
    printf("LAB calling now\n");
    fflush(stdout);
    for (int i = 0; i < 120; i++) {
        int r = ((fn_t)P)();
        if (i % 5 == 0) {
            printf("iter=%d ret=%d P[0]=0x%08x\n", i, r, P[0]);
            fflush(stdout);
        }
        sleep(2);
    }
    return 0;
}
