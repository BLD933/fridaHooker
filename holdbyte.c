/* holdbyte -- rewrite one byte in a process's memory in a tight loop.
 *
 * procwrite is correct but it is a process spawn per write, and step runs at ~700 Hz,
 * so the engine resets the flag between our writes. Check 2 in holdflag2.py caught
 * 0x01 exactly once in five samples: the write lands, the engine wins.
 *
 * This does the write in-process with pwrite(2) on /proc/PID/mem in a tight loop, so
 * the rate is set by the syscall rather than by fork+exec. A SIGALRM bounds the run --
 * an earlier hold.py loop outlived its own timeout and drained a counter from 1e6 to
 * 90860, so the bound is not optional.
 *
 * usage: holdbyte <pid> <addr_hex> <byte_hex> <secs>
 * exits 0 on success, 1 on any setup failure.
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <unistd.h>

static volatile sig_atomic_t stop = 0;
static void on_alarm(int s) { (void)s; stop = 1; }

int main(int argc, char **argv) {
    if (argc != 5) {
        fprintf(stderr, "usage: %s <pid> <addr_hex> <byte_hex> <secs>\n", argv[0]);
        return 2;
    }
    char path[64];
    snprintf(path, sizeof path, "/proc/%s/mem", argv[1]);
    int fd = open(path, O_WRONLY);
    if (fd < 0) { perror("open /proc/PID/mem"); return 1; }

    unsigned long long addr = strtoull(argv[2], NULL, 16);
    unsigned char b = (unsigned char)strtoul(argv[3], NULL, 16);
    double secs = atof(argv[4]);

    /* The bound that hold.py lacked. */
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_alarm;
    sigaction(SIGALRM, &sa, NULL);
    alarm((unsigned)secs);

    long long n = 0;
    while (!stop) {
        ssize_t w = pwrite(fd, &b, 1, (off_t)addr);
        if (w != 1) break;
        n++;
    }
    close(fd);
    printf("holdbyte: %lld writes to %#llx in %g s\n", n, addr, secs);
    return 0;
}