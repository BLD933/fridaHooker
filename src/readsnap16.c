/* readsnap16 -- sample 16 scattered ball structs of a live process at high rate.
 *
 * The 16 real ball structs are NOT contiguous: they sit in separate malloc arenas, so
 * readsnap (one contiguous range) cannot cover them.  This takes 16 addresses and
 * preads each one per iteration, packing only the fields the trajectory needs.
 *
 * Per ball, per sample (little endian), 48 bytes:
 *     double x, y, vx, vy        (ball + 0x20, +0x28, +0x30, +0x38)
 *     double spin                (ball + 0x48)
 *     int32  state               (ball + 0xA4; 1 = on table, 4 = potted)
 *     int32  id                  (ball + 0xA8)
 *
 * Record layout, little endian, repeated until EOF:
 *     uint64 t_us      CLOCK_MONOTONIC microseconds
 *     uint32 len       payload length in bytes (48 * 16)
 *     uint8  data[len]
 *
 * usage: readsnap16 <pid> <out_file> <secs> <interval_us> <addr1> ... <addr16>
 * The interval is a floor: the loop sleeps the remainder after each round.
 * Exits 0 when the duration elapses, 1 on setup failure, 2 if the target died.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define NBALL 16
#define BALLSZ 0x180
#define RECSZ (48 * NBALL)

/* SIGTERM is the NORMAL exit: the host stops the recorder as soon as the table is
 * still, which is usually before <secs> elapses.  With the default disposition the
 * process dies inside the loop and the buffered tail is never written -- so the
 * caller pulls a recording that stops early and reads the truncation as "the shot
 * ended there".  The same bug was fixed in readsnap.c; this is the 16-address twin. */
static volatile sig_atomic_t g_stop = 0;

static void on_term(int sig) {
    (void)sig;
    g_stop = 1;
}

static uint64_t now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000ull + (uint64_t)ts.tv_nsec / 1000ull;
}

int main(int argc, char **argv) {
    if (argc != 5 + NBALL) {
        fprintf(stderr, "usage: %s <pid> <out_file> <secs> <interval_us> <addr1>...<addr16>\n",
                argv[0]);
        return 2;
    }
    const char *pid_s = argv[1];
    const char *out_path = argv[2];
    double secs = atof(argv[3]);
    long interval_us = strtol(argv[4], NULL, 10);
    if (interval_us < 0) interval_us = 0;

    unsigned long long addrs[NBALL];
    for (int i = 0; i < NBALL; i++)
        addrs[i] = strtoull(argv[5 + i], NULL, 16);

    char path[64];
    snprintf(path, sizeof path, "/proc/%s/mem", pid_s);
    int fd = open(path, O_RDONLY);
    if (fd < 0) { perror("open /proc/PID/mem"); return 1; }

    FILE *out = fopen(out_path, "wb");
    if (!out) { perror("fopen out"); close(fd); return 1; }

    unsigned char *ball = malloc(BALLSZ);
    unsigned char *packed = malloc(RECSZ);
    if (!ball || !packed) { fprintf(stderr, "readsnap16: oom\n"); return 1; }

    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_term;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;              /* no SA_RESTART: the usleep must wake up */
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);

    uint64_t t0 = now_us();
    uint64_t deadline = t0 + (uint64_t)(secs * 1000000.0);
    long long samples = 0;
    int died = 0;

    while (!g_stop && now_us() < deadline) {
        uint64_t t = now_us();
        int ok = 1;
        for (int i = 0; i < NBALL; i++) {
            ssize_t n = pread(fd, ball, BALLSZ, (off_t)addrs[i]);
            if (n != BALLSZ) {
                if (errno == EIO || errno == ESRCH || errno == 0) { died = 1; break; }
                ok = 0;
                break;
            }
            unsigned char *p = packed + i * 48;
            memcpy(p, ball + 0x20, 32);              /* x, y, vx, vy */
            memcpy(p + 32, ball + 0x48, 8);          /* spin */
            memcpy(p + 40, ball + 0xA4, 4);         /* state */
            memcpy(p + 44, ball + 0xA8, 4);         /* id */
        }
        if (died) break;
        if (!ok) { usleep(1000); continue; }
        uint32_t l = RECSZ;
        if (fwrite(&t, 1, sizeof t, out) != sizeof t) break;
        if (fwrite(&l, 1, sizeof l, out) != sizeof l) break;
        if (fwrite(packed, 1, l, out) != l) break;
        samples++;
        if (interval_us > 0) {
            uint64_t spent = now_us() - t;
            if (spent < (uint64_t)interval_us) usleep((useconds_t)(interval_us - spent));
        }
    }

    fflush(out);
    fclose(out);
    free(ball);
    free(packed);
    close(fd);

    uint64_t t1 = now_us();
    if (t1 <= t0) t1 = t0 + 1;    /* a sub-microsecond run must not divide by zero */
    fprintf(stderr, "readsnap16: %lld samples in %.3f s (%.0f Hz), %llu bytes%s\n",
            samples, (double)(t1 - t0) / 1e6,
            samples / ((double)(t1 - t0) / 1e6),
            (unsigned long long)samples * (RECSZ + 12),
            g_stop ? " [stopped by signal]" : "");
    return died ? 2 : 0;
}
