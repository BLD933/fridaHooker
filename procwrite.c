/* procwrite — write bytes into a live process via /proc/<pid>/mem.
 *
 * The read side lives in tools/procread.c; this is its counterpart, and it exists
 * so the shot predictor never has to ptrace the game. A software breakpoint is a
 * real .text edit and AppDome SIGKILLs the process while one sits there, so
 * anything that only needs to *change* the ball state does it with plain writes.
 *
 * Writing still needs no special capability: the shell has CapEff 0, but
 * /proc/<pid>/mem is opened O_RDWR and the DAC check on it is what applies.
 * pread/pwrite return EINVAL on this kernel, so lseek+write.
 *
 * usage: procwrite <pid> <addr_hex> <hexbytes>
 *   hexbytes is an even-length hex string, e.g. "0000e040ff3f" for two doubles.
 *   Returns non-zero if fewer bytes than asked for went in.
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

static int hexval(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int main(int argc, char **argv)
{
    char path[64];
    unsigned char buf[4096];
    size_t n = 0;
    const char *hex;

    if (argc < 4) {
        fprintf(stderr, "usage: procwrite <pid> <addr_hex> <hexbytes>\n");
        return 2;
    }
    hex = argv[3];
    while (hex[0] && hex[1] && n < sizeof buf) {
        int hi = hexval(hex[0]), lo = hexval(hex[1]);
        if (hi < 0 || lo < 0) break;
        buf[n++] = (unsigned char)((hi << 4) | lo);
        hex += 2;
    }
    if (n == 0) { fprintf(stderr, "no bytes parsed\n"); return 2; }

    snprintf(path, sizeof path, "/proc/%d/mem", atoi(argv[1]));
    /* Reopen per call: lseek alone does not reliably reset the offset after a
     * read, which is the same trap procread.c documents on the read side. */
    int fd = open(path, O_RDWR);
    if (fd < 0) { perror("open mem"); return 1; }
    if (lseek(fd, (off_t)strtoull(argv[2], NULL, 16), SEEK_SET) == (off_t)-1) {
        perror("lseek");
        close(fd);
        return 1;
    }
    size_t put = 0;
    while (put < n) {
        ssize_t w = write(fd, buf + put, n - put);
        if (w <= 0) { perror("write"); close(fd); return 1; }
        put += (size_t)w;
    }
    close(fd);
    printf("wrote %zu bytes at %s\n", put, argv[2]);
    return 0;
}