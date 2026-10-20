/* readsnap -- sample a memory range of a live process at high rate into a file.
 *
 * The ball trajectory was being sampled by calling procread once per sample from the
 * host.  Each of those is a fork+exec on the device, an adb round trip, and an adb pull:
 * measured at ~140 ms, so the best rate was 7 Hz.  A ball crosses the table in well under
 * a second, so 7 Hz is a smear, not a trajectory.
 *
 * This does the sampling where the data already is.  It opens /proc/PID/mem once, preads
 * the range in a loop, and appends a timestamped record per iteration to a file on the
 * device.  The host pulls the file once at the end.  The rate is set by the syscall, not
 * by adb, and it reaches tens of kHz.
 *
 * Record layout, little endian, repeated until EOF:
 *     uint64  t_us      CLOCK_MONOTONIC microseconds
 *     uint32  len       payload length in bytes
 *     uint8   data[len]
 *
 * usage: readsnap <pid> <addr_hex> <len_hex> <out_file> <secs> <interval_us>
 * The interval is a floor: the loop sleeps the remainder after each read.
 * Exits 0 when the duration elapses, 1 on setup failure, 2 if the target died.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static uint64_t now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000ull + (uint64_t)ts.tv_nsec / 1000ull;
}

int main(int argc, char **argv) {
    if (argc != 7) {
        fprintf(stderr, "usage: %s <pid> <addr_hex> <len_hex> <out_file> <secs> <interval_us>\n",
                argv[0]);
        return 2;
    }
    const char *pid_s = argv[1];
    unsigned long long addr = strtoull(argv[2], NULL, 16);
    size_t len = (size_t)strtoul(argv[3], NULL, 16);
    const char *out_path = argv[4];
    double secs = atof(argv[5]);
    long interval_us = strtol(argv[6], NULL, 10);
    if (interval_us < 0) interval_us = 0;
    if (len == 0 || len > (1u << 20)) {
        fprintf(stderr, "readsnap: bad length %zu\n", len);
        return 1;
    }

    char path[64];
    snprintf(path, sizeof path, "/proc/%s/mem", pid_s);
    int fd = open(path, O_RDONLY);
    if (fd < 0) { perror("open /proc/PID/mem"); return 1; }

    FILE *out = fopen(out_path, "wb");
    if (!out) { perror("fopen out"); close(fd); return 1; }

    unsigned char *buf = malloc(len);
    if (!buf) { fprintf(stderr, "readsnap: out of memory\n"); fclose(out); close(fd); return 1; }

    /* The record header is written straight into a small stack buffer and flushed
     * together with the payload, so a partial write cannot desynchronise the file. */
    uint64_t t0 = now_us();
    uint64_t deadline = t0 + (uint64_t)(secs * 1000000.0);
    long long samples = 0;
    int died = 0;

    while (now_us() < deadline) {
        uint64_t t = now_us();
        ssize_t n = pread(fd, buf, len, (off_t)addr);
        if (n <= 0) {
            if (errno == EIO || errno == ESRCH || errno == 0) { died = 1; break; }
            usleep(1000);
            continue;
        }
        uint32_t l = (uint32_t)n;
        if (fwrite(&t, 1, sizeof t, out) != sizeof t) break;
        if (fwrite(&l, 1, sizeof l, out) != sizeof l) break;
        if (fwrite(buf, 1, l, out) != l) break;
        samples++;
        if (interval_us > 0) {
            uint64_t spent = now_us() - t;
            if (spent < (uint64_t)interval_us) usleep((useconds_t)(interval_us - spent));
        }
    }

    fflush(out);
    fclose(out);
    free(buf);
    close(fd);

    uint64_t t1 = now_us();
    fprintf(stderr, "readsnap: %lld samples in %.3f s (%.0f Hz), %llu bytes\n",
            samples, (double)(t1 - t0) / 1e6,
            samples / ((double)(t1 - t0) / 1e6), (unsigned long long)samples * (len + 12));
    return died ? 2 : 0;
}
