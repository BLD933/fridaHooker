/* Hash the tracee's OWN text segment, through /proc/<pid>/mem, so "nothing was written
 * to .text" is measured on the running process rather than on the file on disk.
 *
 * WHY THE FILE IS NOT ENOUGH. md5 of the binary on disk is the obvious check and it is
 * the wrong object: a hook patches a RUNNING process, and the mapping can differ from
 * the file while both are "correct" for different moments. If a plant-and-restore wrote
 * four bytes and put them back before anyone looked, the file would never show it, and
 * neither would a check that ran after the hook was gone.
 *
 * WHY THE FIRST VERSION OF THIS WAS WORTHLESS. It shelled out to
 *
 *     dd if=/proc/PID/mem bs=4096 skip=<decimal page> count=1 | md5sum
 *
 * and `printf '%d' 0x62d0771a38` is not valid in toybox, so dd never ran and md5sum
 * hashed NOTHING:
 *
 *     mapped r-xp md5 BEFORE: printf:
 *     d41d8cd98f00b204e9800998ecf8427e     <- this is md5 of the empty string
 *     mapped r-xp md5 AFTER:  printf:
 *     d41d8cd98f00b204e9800998ecf8427e
 *     TEXT UNCHANGED
 *
 * and the script reported TEXT UNCHANGED. That is the worst kind of pass: a check that
 * cannot fail, reporting success. It is the same failure as a zero step budget reporting
 * "never reached the target" -- a check whose failure mode is indistinguishable from its
 * success mode.
 *
 * So this reads the bytes itself, with pread on /proc/<pid>/mem, and REPORTS HOW MANY IT
 * READ. A short read is a failure, not a small hash: comparing two md5s of nothing is not
 * evidence of anything.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* The arm64 FNV-1a parameters, so this needs no crypto library and produces a stable
 * 64-bit value. md5sum would do; a hash nobody can misconfigure is worth the twenty
 * lines. */
#define FNV_OFF 1469598103934665603ULL
#define FNV_PRM 1099511628211ULL

int main(int argc, char **argv) {
    pid_t pid = (pid_t)atoi(argv[1]);
    uint64_t addr = strtoull(argv[2], NULL, 16);
    size_t len = argc > 3 ? (size_t)strtoul(argv[3], NULL, 0) : 4096;
    unsigned char *buf;
    size_t got = 0;
    uint64_t h = FNV_OFF;
    size_t i;
    int fd;
    char path[64];

    snprintf(path, sizeof(path), "/proc/%d/mem", (int)pid);
    fd = open(path, O_RDONLY);
    if (fd < 0) {
        fprintf(stderr, "cannot open %s: %s\n", path, strerror(errno));
        return 1;
    }
    buf = malloc(len);
    if (!buf) { fprintf(stderr, "oom\n"); return 1; }

    /* One page at a time, because /proc/PID/mem is not required to serve a whole page in
     * one pread -- a read that straddles a hole returns short, which would otherwise look
     * like a shorter segment than there is. */
    while (got < len) {
        size_t chunk = 4096 - (got % 4096);
        ssize_t k;
        if (chunk > len - got) chunk = len - got;
        k = pread(fd, buf + got, chunk, (off_t)(addr + got));
        if (k <= 0) break;
        got += (size_t)k;
    }
    close(fd);

    for (i = 0; i < got; i++) {
        h ^= buf[i];
        h *= FNV_PRM;
    }
    free(buf);

    /* THE COUNT IS PART OF THE ANSWER. A short read printed next to the hash is what
     * makes "unchanged" mean something: 0 bytes hashed is not evidence of an unchanged
     * segment, it is evidence the check did not run. */
    printf("bytes=%zu/%zu fnv=%016" PRIx64 "\n", got, len, h);
    return got == len ? 0 : 1;
}
