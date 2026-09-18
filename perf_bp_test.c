/* perf BP control test: X-breakpoint on own function via perf_event_open */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <linux/perf_event.h>
#include <linux/hw_breakpoint.h>
#include <asm/unistd.h>

static long perf_open(struct perf_event_attr *a, pid_t pid)
{
    return syscall(__NR_perf_event_open, a, pid, -1, -1, 0);
}

__attribute__((noinline)) static volatile int target_fn(int x)
{
    return x * 2 + 1;
}

int main(void)
{
    struct perf_event_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.type = PERF_TYPE_BREAKPOINT;
    attr.size = sizeof(attr);
    attr.bp_addr = (uint64_t)(uintptr_t)target_fn;
    attr.bp_type = HW_BREAKPOINT_X;
    attr.bp_len = HW_BREAKPOINT_LEN_4;
    attr.exclude_kernel = 1;
    attr.exclude_hv = 1;

    long fd = perf_open(&attr, 0);
    if (fd < 0) { perror("perf_event_open"); return 2; }
    printf("fd=%ld bp on %p\n", fd, (void *)target_fn);

    /* enable */
    if (ioctl(fd, PERF_EVENT_IOC_ENABLE, 0) < 0) { perror("enable"); return 3; }

    for (int i = 0; i < 5; i++) {
        volatile int r = target_fn(i);
        printf("call %d -> %d\n", i, r);
        usleep(200000);
    }

    /* read count */
    uint64_t count = 0;
    if (read(fd, &count, sizeof(count)) != sizeof(count)) perror("read");
    else printf("COUNT=%llu (expect 5 if BP fires)\n", (unsigned long long)count);

    /* drain any overflow samples */
    close(fd);
    return 0;
}
