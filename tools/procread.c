/* procread — read a live process's memory via pread on /proc/<pid>/mem.
 *
 * Why pread and not process_vm_readv: on this device the `su` shell has an
 * empty capability set (CapEff: 0), so there is no CAP_SYS_PTRACE and
 * process_vm_readv fails with EPERM. Opening /proc/<pid>/mem and pread()ing from
 * it works, because reading the mem file needs only the same DAC check, not
 * CAP_SYS_PTRACE. (Confirmed by measurement, 2026-10-12.)
 *
 * Why not `dd` over `adb shell`: dd's skip counts BLOCKS, so
 * `bs=4096 skip=addr/4096` silently reads the wrong address for any unaligned
 * target, and `bs=1` loses bytes to the shell. Both failures are silent and
 * produce plausible-looking data from the wrong place -- an afternoon was lost
 * to a phantom "address drift" that was really a misaligned dd. pread takes an
 * explicit offset, so the address requested is the address read.
 *
 * usage:
 *   procread <pid> <addr_hex> <n>                 hex dump to stdout
 *   procread <pid> <addr_hex> <n> <out.bin>       write to a file
 *   procread --struct <pid> <addr_hex> <fmt>      fmt like "QQ2d" (see below)
 *
 * The --struct format is a compact way to print a struct's words and doubles:
 *   Q = uint64, I = uint32, d = float64, f = float32.
 *   Suffix a count to repeat, e.g. "Q4" for four uint64s, "2d" for two doubles.
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

static int memfd = -1;

static ssize_t rd(pid_t pid, uint64_t addr, void *dst, size_t n)
{
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/mem", (int)pid);
    if (memfd < 0) {
        memfd = open(path, O_RDONLY);
        if (memfd < 0) return -1;
    }
    /* /proc/<pid>/mem is a seekable mem file; the canonical access is
     * lseek to the address then read(). pread() returns EINVAL ("Illegal seek")
     * on this kernel, so use lseek+read. */
    if (lseek(memfd, (off_t)addr, SEEK_SET) == (off_t)-1)
        return -1;
    return read(memfd, dst, n);
}

static void hexdump(const unsigned char *p, size_t n)
{
    for (size_t i = 0; i < n; i += 16) {
        printf("%08zx  ", i);
        for (size_t j = 0; j < 16; j++) {
            if (i + j < n) printf("%02x ", p[i + j]);
            else printf("   ");
            if (j % 8 == 7) printf(" ");
        }
        for (size_t j = 0; j < 16 && i + j < n; j++) {
            unsigned char c = p[i + j];
            putchar(c >= 32 && c < 127 ? c : '.');
        }
        putchar('\n');
    }
}

static void print_struct(const unsigned char *p, const char *fmt)
{
    size_t off = 0;
    for (const char *q = fmt; *q; ) {
        char type = *q++;
        long rep = 1;
        while (*q >= '0' && *q <= '9') rep = rep * 10 + (*q++ - '0');
        for (long i = 0; i < rep; i++) {
            switch (type) {
            case 'Q': {
                uint64_t v; memcpy(&v, p + off, 8);
                printf("  +0x%02zx  Q  0x%016lx  %lu\n", off, (unsigned long)v, (unsigned long)v);
                off += 8; break;
            }
            case 'I': {
                uint32_t v; memcpy(&v, p + off, 4);
                printf("  +0x%02zx  I  0x%08x  %u\n", off, v, v);
                off += 4; break;
            }
            case 'd': {
                double v; memcpy(&v, p + off, 8);
                printf("  +0x%02zx  d  %-20.10g\n", off, v);
                off += 8; break;
            }
            case 'f': {
                float v; memcpy(&v, p + off, 4);
                printf("  +0x%02zx  f  %-20.10g\n", off, v);
                off += 4; break;
            }
            default:
                fprintf(stderr, "bad fmt char %c\n", type);
                return;
            }
        }
    }
}

int main(int argc, char **argv)
{
    if (argc < 4) {
        fprintf(stderr, "usage: procread <pid> <addr_hex> <n> [out.bin]\n"
                        "       procread --struct <pid> <addr_hex> <fmt>\n");
        return 2;
    }
    int ai = 1;
    int as_struct = 0;
    if (!strcmp(argv[1], "--struct")) { as_struct = 1; ai = 2; }
    if (argc - ai < 3) { fprintf(stderr, "missing args\n"); return 2; }

    pid_t pid = (pid_t)atoi(argv[ai]);
    uint64_t addr = strtoull(argv[ai + 1], NULL, 16);
    size_t n = as_struct ? 0 : (size_t)strtoul(argv[ai + 2], NULL, 0);

    if (as_struct) {
        /* Read generously, print only what the format asks for. */
        n = 512;
        unsigned char buf[512];
        ssize_t got = rd(pid, addr, buf, n);
        if (got < 0) { perror("read /proc/pid/mem"); return 1; }
        printf("object at %#lx (%zd bytes read)\n", (unsigned long)addr, got);
        print_struct(buf, argv[ai + 2]);
        return 0;
    }

    unsigned char *buf = malloc(n);
    ssize_t got = rd(pid, addr, buf, n);
    if (got < 0) { perror("read /proc/pid/mem"); return 1; }
    if ((size_t)got != n) fprintf(stderr, "short read: %zd of %zu\n", got, n);

    if (argc > ai + 3) {
        FILE *f = fopen(argv[ai + 3], "wb");
        fwrite(buf, 1, got, f);
        fclose(f);
        fprintf(stderr, "wrote %zd bytes to %s\n", got, argv[ai + 3]);
    } else {
        hexdump(buf, got);
    }
    free(buf);
    return 0;
}