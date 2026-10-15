/*
 * khsample — general-purpose arm64 hardware-breakpoint register sampler.
 *
 * Plants an execute hardware breakpoint on an address for one thread and
 * streams the captured register state back as text lines on stdout.
 *
 * Hardware breakpoints program only DBGBVR/DBGBCR_EL1 — nothing in the
 * target's .text is modified and no signal reaches userspace, so this is
 * invisible to the process being observed.
 *
 * Two facts about this kernel (4.19.191, SM-A037G), each established by
 * measurement in rdwatch.c:
 *
 *   1. A record carries one 8-byte slot per set bit of sample_regs_user, in
 *      increasing bit order. The record's own regs_mask word is a constant 0x2
 *      and is NOT the layout — gating the decode on it yields the first slot
 *      and zeros for everything after. The requested mask drives the walk.
 *   2. The data ring lives INSIDE the mmap, at data_offset, with its size
 *      derived from the mapping length. Mapping one page leaves no ring
 *      (data_size == 0); 9 pages is metadata + 8 ring pages.
 *
 * usage: khsample <tid> <addr_hex> <reg_mask_hex> <duration_secs>
 *
 *   tid          thread id (arm64 breakpoints are PER-THREAD; a pid that is
 *                really a tgid arms nothing and silently records zero hits)
 *   addr_hex     virtual address to break on
 *   reg_mask_hex bitfield of wanted registers, bit N = register index N
 *                (x0=0 ... x30=30, sp=31, pc=32)
 *   duration_secs how long to sample; 0 means until killed
 *
 * output: one "SAMPLE" line per hit, then "DONE count=<n>".
 * Registers absent from the record are omitted rather than printed as 0 —
 * the kernel reports only what it had, so a 0 there is indistinguishable
 * from a real zero register.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <linux/perf_event.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

/* from <asm/hw_breakpoint.h>, which the NDK sysroot does not ship */
#define HW_BREAKPOINT_LEN_8 8
#define HW_BREAKPOINT_X 4

/* perf_event_mmap_page field offsets (kernel 4.19, verified on this device).
 * Note userpg->size at 0x48 is offsetof(__reserved), not a field offset. */
#define OFF_DATA_HEAD 0x400
#define OFF_DATA_TAIL 0x408
#define OFF_DATA_OFFSET 0x410
#define OFF_DATA_SIZE 0x418

/* Metadata page + ring pages. The kernel sizes data_size from the mapping
 * length, so this must be large enough to hold the ring: mapping only 2 pages
 * leaves the rest of the ring outside the mapping, and data_head then reads 0
 * forever while the kernel happily writes records into it. */
#define MAPLEN (9 * 4096)

#define MAX_SAMPLES 2000000

static volatile sig_atomic_t stop_flag;

static void on_signal(int sig)
{
	(void)sig;
	stop_flag = 1;
}

static uint64_t rd64(const unsigned char *m, size_t off)
{
	uint64_t v;
	memcpy(&v, m + off, 8);
	return v;
}

int main(int argc, char **argv)
{
	struct perf_event_attr a;
	unsigned char *meta, *data;
	uint64_t addr, want_mask, tail;
	size_t data_size;
	long count = 0;
	int nslot = 0;
	int tid, secs, fd;

	if (argc != 5) {
		fprintf(stderr, "ERROR usage: khsample <tid> <addr_hex> "
				"<reg_mask_hex> <duration_secs>\n");
		return 2;
	}

	tid = atoi(argv[1]);
	addr = strtoull(argv[2], NULL, 16);
	want_mask = strtoull(argv[3], NULL, 16);
	secs = atoi(argv[4]);

	if (tid <= 0) {
		fprintf(stderr, "ERROR tid must be a positive thread id\n");
		return 2;
	}
	if (addr == 0) {
		fprintf(stderr, "ERROR addr must be non-zero\n");
		return 2;
	}

	{
		uint64_t m2 = want_mask;
		while (m2) {
			nslot += m2 & 1;
			m2 >>= 1;
		}
	}
	if (nslot == 0) {
		fprintf(stderr, "ERROR reg_mask selects no registers\n");
		return 2;
	}

	/* The breakpoint delivers SIGTRAP into this process. We are polling the
	 * ring buffer, not signal-driven, so SIGTRAP must not kill us. */
	signal(SIGTRAP, SIG_IGN);
	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);

	memset(&a, 0, sizeof a);
	a.type = PERF_TYPE_BREAKPOINT;
	a.size = sizeof a; /* 136 */
	a.bp_addr = addr;
	a.bp_len = HW_BREAKPOINT_LEN_8;
	a.bp_type = HW_BREAKPOINT_X;
	/* sample_period must be non-zero or the event is counting-only and
	 * never writes a record to the ring at all. */
	a.sample_period = 1;
	a.sample_type = PERF_SAMPLE_IP | PERF_SAMPLE_TID | PERF_SAMPLE_REGS_USER;
	a.sample_regs_user = want_mask;
	/* disabled | exclude_kernel | exclude_hv */
	a.disabled = 1;
	a.exclude_kernel = 1;
	a.exclude_hv = 1;

	fd = (int)syscall(__NR_perf_event_open, &a, tid, -1, -1, 0);
	if (fd < 0) {
		fprintf(stderr, "ERROR perf_event_open: %s\n", strerror(errno));
		return 1;
	}

	meta = mmap(NULL, MAPLEN, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (meta == MAP_FAILED) {
		fprintf(stderr, "ERROR mmap: %s\n", strerror(errno));
		return 1;
	}

	/* data_offset is an offset INTO the metadata mapping — mmapping it
	 * separately returns EINVAL. */
	{
		uint64_t doff = rd64(meta, OFF_DATA_OFFSET);
		data_size = rd64(meta, OFF_DATA_SIZE);
		if (!doff || !data_size || doff + data_size > MAPLEN) {
			fprintf(stderr,
				"ERROR ring out of mapping: off=%#llx size=%#llx maplen=%#x\n",
				(unsigned long long)doff, (unsigned long long)data_size,
				MAPLEN);
			return 1;
		}
		data = meta + doff;
	}

	ioctl(fd, PERF_EVENT_IOC_RESET, 0);
	ioctl(fd, PERF_EVENT_IOC_ENABLE, 0);

	printf("ARMED tid=%d addr=%#llx mask=%#llx ring=[%#llx,%#llx)\n", tid,
	       (unsigned long long)addr, (unsigned long long)want_mask,
	       (unsigned long long)(data - meta), (unsigned long long)(data - meta + data_size));
	fflush(stdout);

	tail = rd64(meta, OFF_DATA_TAIL);

	if (secs > 0)
		sleep(secs);
	else
		while (!stop_flag)
			sleep(1);

	ioctl(fd, PERF_EVENT_IOC_DISABLE, 0);

	/* Report what the ring actually holds, so an empty result is
	 * distinguishable from a broken decode. */
	fprintf(stderr, "ring=%zu head=%llu tail=%llu count=%llu\n", data_size,
		(unsigned long long)rd64(meta, OFF_DATA_HEAD),
		(unsigned long long)rd64(meta, OFF_DATA_TAIL),
		(unsigned long long)rd64(meta, 0x00)); /* nr_samples @ 0 */

	while (count < MAX_SAMPLES) {
		uint64_t head = rd64(meta, OFF_DATA_HEAD);
		uint64_t mask;
		unsigned char *p;
		int k;

		if (head == tail)
			break;
		if (head - tail > data_size)
			tail = head - data_size; /* overran; resync */

		p = data + (tail % data_size);
		if (p + sizeof(struct perf_event_header) > data + data_size)
			break;

		uint16_t hdr_size;
		memcpy(&hdr_size, p + 6, 2);
		/* header(8) + ip(8) + pid/tid(8) + mask(8) + one slot per
		 * requested register */
		if (hdr_size < 32 + 8 * nslot)
			break; /* truncated / corrupt record */

		p += 8;
		uint64_t ip;
		memcpy(&ip, p, 8);
		p += 16; /* skip ip + pid/tid pair */
		memcpy(&mask, p, 8);
		p += 8;

		printf("SAMPLE ip=%#llx mask=%#llx", (unsigned long long)ip,
		       (unsigned long long)mask);
		/* One 8-byte slot per set bit of sample_regs_user, in increasing
		 * bit order. The record's regs_mask word is a constant 0x2 on this
		 * kernel and is NOT the layout -- gating the decode on it yields the
		 * first slot and zeros for everything after -- so the requested
		 * mask drives the walk and the record's mask is only echoed. */
		{
			uint64_t bits = want_mask;

			for (k = 0; k < nslot; k++) {
				uint64_t v;
				int b = __builtin_ctzll(bits);
				const char *nm;

				bits &= bits - 1;
				memcpy(&v, p, 8);
				p += 8;
				if (b == 31)
					nm = "sp";
				else if (b == 32)
					nm = "pc";
				else
					nm = NULL;
				if (nm)
					printf(" %s=%#llx", nm, (unsigned long long)v);
				else
					printf(" x%d=%#llx", b, (unsigned long long)v);
			}
		}
		printf("\n");
		count++;

		tail += hdr_size;
		if (count % 256 == 0)
			fflush(stdout);
	}

	fflush(stdout);
	printf("DONE count=%ld\n", count);
	return 0;
}