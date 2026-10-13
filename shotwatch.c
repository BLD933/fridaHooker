/* shotwatch -- watch every ball on the table, on the device, and record what changes.
 *
 * WHY ON THE DEVICE. Polling across adb costs a round trip per read. Sixteen balls is
 * sixteen reads per pass, and a pool shot resolves in about two seconds. By the time a
 * pass completes the shot is over and both samples show the table at rest, so the shot
 * is invisible. That is not a tuning problem, it is the wrong architecture: the sampling
 * has to be faster than the event.
 *
 * Reading /proc/PID/mem in a tight loop locally runs at thousands of passes per second,
 * which catches a shot whole. The result is pulled once at the end, or dumped to a file
 * the moment movement is seen.
 *
 * WHAT IT RECORDS. On detecting that any ball's position changed, it snapshots the full
 * 0x180-byte struct of every ball, repeatedly, for --rec_secs. Which offsets move across
 * those snapshots is the answer to "which field does the engine actually write" -- the
 * question the guessed struct offsets kept getting wrong.
 *
 * usage: shotwatch <pid> <n_balls> <secs_to_watch> <rec_secs> <addr1> [addr2 ...]
 *   The addresses are the ball struct pointers, in any order.
 *
 * Output goes to stdout as "SNAP <ball> <offset> <double>" lines so the host can just
 * grep it. Bounded by alarm() on both phases, so it cannot outlive its own timeout --
 * the bug that drained a counter from 1e6 to 90860 once already.
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <unistd.h>

#define BALL_SZ 0x180
#define POS_OFF 0x20          /* double x, double y */
#define MAXBALLS 32

static volatile sig_atomic_t stop_now = 0;
static void on_alarm(int s) { (void)s; stop_now = 1; }

static int memfd;

static int read_mem(unsigned long long addr, void *buf, size_t n) {
    ssize_t r = pread(memfd, buf, n, (off_t)addr);
    return r == (ssize_t)n;
}

static void pos_of(unsigned long long a, double *x, double *y) {
    char buf[16];
    if (!read_mem(a + POS_OFF, buf, 16)) { *x = *y = 0.0; return; }
    memcpy(x, buf, 8);
    memcpy(y, buf + 8, 8);
}

static void arm(int secs) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_alarm;
    sigaction(SIGALRM, &sa, NULL);
    alarm((unsigned)secs);
}

int main(int argc, char **argv) {
    if (argc < 6) {
        fprintf(stderr,
                "usage: %s <pid> <n_balls> <watch_secs> <rec_secs> <addr>...\n",
                argv[0]);
        return 2;
    }
    const char *pid_s = argv[1];
    int n = atoi(argv[2]);
    int watch = atoi(argv[3]);
    int rec = atoi(argv[4]);
    if (n < 1 || n > MAXBALLS) { fprintf(stderr, "n_balls out of range\n"); return 2; }

    unsigned long long a[MAXBALLS];
    for (int i = 0; i < n && i + 5 < argc; i++)
        a[i] = strtoull(argv[5 + i], NULL, 16);

    char path[64];
    snprintf(path, sizeof path, "/proc/%s/mem", pid_s);
    memfd = open(path, O_RDONLY);
    if (memfd < 0) { perror("open /proc/PID/mem"); return 1; }

    fprintf(stderr, "shotwatch: watching %d balls for %ds\n", n, watch);
    for (int i = 0; i < n; i++) {
        double x, y;
        pos_of(a[i], &x, &y);
        fprintf(stderr, "  ball %d @ %#llx  (%.3f, %.3f)\n", i, a[i], x, y);
    }
    fflush(stderr);

    double px[MAXBALLS], py[MAXBALLS];
    for (int i = 0; i < n; i++) pos_of(a[i], &px[i], &py[i]);

    arm(watch);
    long long passes = 0;
    int fired = -1;

    while (!stop_now) {
        passes++;
        for (int i = 0; i < n; i++) {
            double x, y;
            pos_of(a[i], &x, &y);
            /* A real move is more than a rounding wobble. */
            if ((x - px[i]) * (x - px[i]) + (y - py[i]) * (y - py[i]) > 1e-6) {
                fprintf(stderr, "shotwatch: ball %d moved at pass %lld: "
                        "(%.3f,%.3f) -> (%.3f,%.3f)\n", i, passes,
                        px[i], py[i], x, y);
                fired = i;
                break;
            }
        }
        if (fired >= 0) break;
    }

    if (fired < 0) {
        fprintf(stderr, "shotwatch: no movement in %lld passes over %ds\n",
                passes, watch);
        close(memfd);
        return 2;
    }

    fprintf(stderr, "shotwatch: recording full structs for %ds\n", rec);
    stop_now = 0;
    arm(rec);
    long long snaps = 0;
    while (!stop_now) {
        for (int i = 0; i < n; i++) {
            unsigned char buf[BALL_SZ];
            if (!read_mem(a[i], buf, BALL_SZ)) continue;
            for (int off = 0; off + 8 <= BALL_SZ; off += 8) {
                double d;
                memcpy(&d, buf + off, 8);
                /* only emit finite doubles; NaN/inf are structural noise */
                if (d == d && d > -1e30 && d < 1e30)
                    printf("SNAP %lld %d %.10g\n", snaps, off, d);
            }
        }
        snaps++;
        if (snaps > 400) break;
    }
    fprintf(stderr, "shotwatch: wrote %lld snapshots\n", snaps);
    close(memfd);
    return 0;
}