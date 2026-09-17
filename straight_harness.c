/* straight-harness: classify every 4-byte word of a raw .text image.
 * argv: <rawfile> <vaddr_hex> ; prints STRAIGHT vaddrs, one per line. */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include "kf_emu.h"

int main(int argc, char **argv)
{
    FILE *f;
    uint8_t *b;
    long n, i;
    unsigned long base;
    if (argc != 3)
        return 2;
    base = strtoul(argv[2], 0, 16);
    f = fopen(argv[1], "rb");
    if (!f)
        return 3;
    fseek(f, 0, SEEK_END);
    n = ftell(f);
    fseek(f, 0, SEEK_SET);
    b = malloc(n);
    if (!b || fread(b, 1, n, f) != (size_t)n)
        return 4;
    for (i = 0; i + 4 <= n; i += 4) {
        uint32_t w = (uint32_t)b[i] | ((uint32_t)b[i + 1] << 8) |
                     ((uint32_t)b[i + 2] << 16) | ((uint32_t)b[i + 3] << 24);
        if (kf_classify(w) == KF_CLS_STRAIGHT)
            printf("%lx\n", base + (unsigned long)i);
    }
    return 0;
}
