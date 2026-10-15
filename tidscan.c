/* tidscan — which thread executes this address?
 *
 * Found by hit count, never by name. Two threads in the target are both called
 * MCRenderer, only one of them ever reaches the physics step, and which one changes
 * between launches. A name filter narrows the field but cannot answer the question.
 *
 * WHY THIS EXISTS. The answer used to cost one adb round trip PER THREAD: read each
 * thread's /proc/<tid>/comm, filter to the render-ish names, then run a probe on each
 * survivor. The game has 287 threads, so that is 288 round trips -- measured at 42 s for
 * the name reads alone, plus a probe per survivor. On a game whose ball loop runs at
 * about 700 Hz, a two-minute setup is not a slow convenience: the event being waited for
 * has usually finished before the watcher exists.
 *
 * WHY ONE BREAKPOINT PER THREAD IS FREE. arm64 debug registers are PER THREAD. Six
 * simultaneous breakpoints on one thread exhausts the pool and the seventh fails with
 * ENOSPC -- but that ceiling is per thread, not global. One breakpoint on each of 287
 * DIFFERENT threads is one comparator each, so nothing contends and nothing is refused.
 * The pool limit that constrains rdmulti does not apply here at all.
 *
 * That is why this is not rdmulti. rdmulti opens several breakpoints on ONE thread and
 * needs a ring buffer per site because it must report the registers; this opens one per
 * thread and only wants a count, so it needs no mmap, no ring walk, and no register
 * decode. Just open, enable, sleep, read the counter. Which also makes it small enough
 * that "read every thread's name on the device" becomes affordable.
 *
 * THE COUNTER IS READ ONCE, AFTER THE SLEEP, AND THAT IS THE WHOLE DESIGN. A counting
 * perf event with no sample_period accumulates in the kernel and read(2) hands back the
 * total, so there is no window in which a trap can be missed and no ring to overflow --
 * 287 threads at 700 Hz would overrun any ring this tool could afford, and a ring that
 * wrapped would silently under-report. The kernel's counter has no such limit.
 *
 * EVERY TID GETS A LINE. A tid that could not be armed prints ERROR with its errno, not
 * silence. Threads exit between the moment the caller enumerated them and the moment
 * this runs, so ESRCH is ordinary and expected -- and "no line at all" would be
 * indistinguishable from "that thread never ran the code", which is a conclusion about
 * the game rather than about the scan.
 *
 * usage: tidscan <addr_hex> <secs> <tid1> <tid2> ... <tidN>
 *   addr_hex: the code address to watch
 *   secs:     how long to watch, in SECONDS
 *   prints:   TID <tid> HITS <n>   or   TID <tid> ERROR <strerror>
 *   exit:     0 if any tid was armed, 1 if none was
 *
 * Programs only the arm64 debug registers: nothing is written to the target's .text and
 * no signal reaches its userspace, so unlike a uprobe there is nothing for an integrity
 * scan to find.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#define PERF_TYPE_BREAKPOINT 5
#define BP_X 4
#define F_DISABLED (1ULL<<0)
#define F_EXCL_KERNEL (1ULL<<5)
#define F_EXCL_HV (1ULL<<6)

/* The perf_event_attr layout for this kernel (4.19.191). Field ORDER matters: the
 * kernel copies the struct in and the tail fields were added over several kernel
 * versions, so a layout that compiles is not a layout the kernel agrees with. This is
 * the same struct rdwatch.c and rdmulti.c use, for the same reason. */
struct attr {
	uint32_t type, size;
	uint64_t config, sample_period, sample_type, read_format, flags;
	uint32_t wakeup_events, bp_type;
	uint64_t bp_addr, bp_len;
	uint64_t branch_sample_type, sample_regs_user;
	uint32_t sample_stack_user;
	int32_t clockid;
	uint64_t sample_regs_intr;
	uint32_t aux_watermark;
	uint16_t sample_max_stack, r2;
	uint32_t aux_sample_size, r3;
	uint64_t sig_data;
	uint64_t pad[3];
};

#define MAXTIDS 4096

int main(int argc, char **argv)
{
	struct attr a;
	uint64_t addr;
	int secs, i, nfd = 0;
	int fds[MAXTIDS];
	int req_tids[MAXTIDS];
	/* The tid each fd was opened FOR, kept next to it.
	 *
	 * Not the same as "the i-th tid asked for". Threads exit between the caller's
	 * enumeration and this run, so some fail to arm, and a parallel array indexed by
	 * the armed position would report every surviving thread's count against the WRONG
	 * tid from that point on -- a scan that names the wrong thread is worse than one
	 * that names none. */
	int fd_tid[MAXTIDS];

	signal(SIGTRAP, SIG_IGN);
	if (argc < 4) {
		fprintf(stderr, "usage: tidscan <addr_hex> <secs> <tid1> <tid2> ... <tidN>\n");
		return 2;
	}

	addr = strtoull(argv[1], NULL, 16);
	secs = atoi(argv[2]);
	if (secs < 1) secs = 1;

	if (argc - 3 > MAXTIDS) {
		fprintf(stderr, "%d tids requested, this build caps at %d\n",
		        argc - 3, MAXTIDS);
		return 2;
	}

	memset(&a, 0, sizeof a);
	a.type = PERF_TYPE_BREAKPOINT;
	a.size = 136;
	a.bp_addr = addr;
	a.bp_len = 8; a.bp_type = BP_X;
	a.sample_period = 0;              /* counting only: no samples, no ring */
	a.flags = F_DISABLED | F_EXCL_KERNEL | F_EXCL_HV;

	/* Arm every thread before any of them is read. Arming all N and then sleeping once
	 * is what makes the window fair: a thread armed later would have had less time to
	 * be hit, and a hot loop would make that difference large enough to pick the wrong
	 * thread. Sequential arm-and-read would bias toward whichever thread came first. */
	for (i = 3; i < argc; i++) {
		int fd;

		req_tids[i - 3] = atoi(argv[i]);
		fd = (int)syscall(__NR_perf_event_open, &a, req_tids[i - 3], -1, -1, 0);
		if (fd < 0) {
			printf("TID %d ERROR %s\n", req_tids[i - 3], strerror(errno));
			fflush(stdout);
			continue;               /* a thread that exited is ordinary */
		}
		ioctl(fd, 0x2400, 0);         /* ENABLE */
		fd_tid[nfd] = req_tids[i - 3];
		fds[nfd++] = fd;
	}

	/* One sleep for all. Sleeping per-tid would make the scan O(threads * secs). */
	sleep(secs);

	for (i = 0; i < nfd; i++) {
		uint64_t cnt = 0;
		ssize_t r = read(fds[i], &cnt, 8);

		ioctl(fds[i], 0x2401, 0);     /* DISABLE */
		if (r != 8)
			printf("TID %d ERROR %s\n", fd_tid[i], strerror(errno));
		else
			printf("TID %d HITS %llu\n", fd_tid[i], (unsigned long long)cnt);
		close(fds[i]);
	}
	printf("=== done %d of %d armed ===\n", nfd, argc - 3);
	fflush(stdout);

	/* 1 means every thread refused, which is a different finding from "no thread hit
	 * the address" -- the first is a permission or pool problem, the second is a fact
	 * about the code. Collapsing them is how a broken scan reads as a dead function. */
	return nfd ? 0 : 1;
}