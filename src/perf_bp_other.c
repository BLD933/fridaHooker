/* Cross-task HW breakpoint control: arm a userspace perf X-breakpoint on
 * ANOTHER process's address (needs root for perf_event_open on foreign pid).
 * Proves the kernel's HW-breakpoint install + exception + counting path
 * works for a task other than self. Usage: perf_bp_other <pid> <hexaddr> */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <linux/perf_event.h>
#include <linux/hw_breakpoint.h>
int main(int argc, char **argv) {
    if (argc != 3) { fprintf(stderr, "usage: %s <pid> <hexaddr>\n", argv[0]); return 2; }
    pid_t pid = atoi(argv[1]);
    uint64_t addr = strtoull(argv[2], 0, 16);
    struct perf_event_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.type = PERF_TYPE_BREAKPOINT;
    attr.size = sizeof(attr);
    attr.bp_addr = addr;
    attr.bp_type = HW_BREAKPOINT_X;
    attr.bp_len = HW_BREAKPOINT_LEN_4;
    attr.exclude_kernel = 1;
    attr.exclude_hv = 1;
    long fd = syscall(__NR_perf_event_open, &attr, pid, -1, -1, 0);
    if (fd < 0) { perror("perf_event_open"); return 3; }
    if (ioctl(fd, PERF_EVENT_IOC_ENABLE, 0) < 0) { perror("enable"); return 4; }
    printf("armed on pid %d addr 0x%llx, waiting 10s...\n", pid, (unsigned long long)addr);
    sleep(10);
    uint64_t count = 0;
    if (read(fd, &count, sizeof(count)) != sizeof(count)) perror("read");
    else printf("COUNT=%llu\n", (unsigned long long)count);
    close(fd);
    return 0;
}
