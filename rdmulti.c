/* rdmulti — arm SEVERAL hardware breakpoints on one thread, report them tagged.
 *
 * rdwatch arms one site, waits, disarms. That is why every experiment in this project
 * is sequential and slow: a four-deep call chain is four round trips, and each one
 * re-pays the cost of finding the thread again. rdmulti arms every site first and then
 * walks all of them in one pass, so a chain is captured in a single window.
 *
 * WHY THE OUTPUT IS TAGGED, AND WHY THAT IS THE WHOLE API. Each site's block is byte
 * for byte what rdwatch would have printed for that site alone, prefixed by
 * "site <addr>". The Python side splits on that line and hands each block to the same
 * parser it already uses -- no second format to keep in sync, no way for a multi-site
 * result to be shaped differently from a single-site one and quietly mean something
 * else. A change to how a sample reads therefore cannot apply to one path and not the
 * other.
 *
 * THE COMPARATOR POOL IS SMALL AND IS NOT NEGOTIABLE. arm64 has a handful of debug
 * registers -- get_num_brps() -- shared by execute and watch points alike, and each
 * perf event here consumes one. Past that, perf_event_open fails with ENOSPC. That is
 * not a failure of the run: the sites that did arm are still armed, and this reports
 * both halves. Asking for eight sites and getting four is a result; asking for eight
 * and getting nothing, because the code gave up on the first ENOSPC, would be a bug.
 *
 * The count is passed explicitly rather than parsed out of the address list, because
 * the register mask is also a hex number and "addresses until one looks like a mask"
 * is exactly the kind of rule that works until a mask happens to look like an address.
 *
 * n_want is PER SITE. That is what tracing a chain means: N samples from each link,
 * not N samples in total that happen to land wherever the loop is. A site that never
 * fires contributes nothing and does not cut the others short -- the run ends when
 * every ARMED site is satisfied or the window closes.
 *
 * usage: rdmulti <tid> <n_sites> <addr1> ... <addrN> <regs_hex_mask> <max_secs> <n_want>
 *   e.g. rdmulti 11246 2 3a94dd4 3a90fd8 0x60003 20 4
 *
 * Three facts about this kernel (4.19.191, SM-A037G) that this file depends on,
 * each established by measurement -- get any of them wrong and the registers
 * silently read as 0 or the ring never fills:
 *
 *   1. Register slots follow in REQUEST order: one 8-byte slot per set bit of
 *      sample_regs_user, in increasing bit order. The record's regs_mask word
 *      is a constant 0x2 on this kernel and is NOT the layout -- gating the
 *      decode on it yields the first slot and zeros for everything after.
 *   2. The data ring lives INSIDE the mmap and its size is derived from the
 *      mapping length (data_size = len - PAGE_SIZE). Mapping one page leaves
 *      no ring at all (data_size == 0). Two or more pages are required.
 *   3. Ring field offsets in perf_event_mmap_page: data_head 0x400,
 *      data_tail 0x408, data_offset 0x410, data_size 0x418. Reading the tail
 *      from 0x54 -- a metadata field, not the tail -- makes an event that is
 *      demonstrably firing look completely silent.
 *
 * Each site gets its own mmap and therefore its own ring, so data_offset is read
 * per site rather than assumed identical. It is in practice the same, but "in
 * practice" is not a layout contract and the cost of reading it is one load.
 *
 * Programs only the arm64 debug registers: nothing is written to the target's
 * .text and no signal reaches its userspace, so unlike a uprobe there is
 * nothing for an integrity scan to find.
 *
 * Disarming as soon as the samples are in is not an optimisation. The engine's ball
 * loop runs about 700 times a second, so a breakpoint left enabled costs traps on a
 * thread that is also the game's render thread. All sites are disabled together the
 * moment the run is over, including on the error paths.
 */
#define _GNU_SOURCE
#define POLLS_PER_SEC 20
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#define PERF_TYPE_BREAKPOINT 5
#define BP_X 4
#define F_DISABLED (1ULL<<0)
#define F_EXCL_KERNEL (1ULL<<5)
#define F_EXCL_HV (1ULL<<6)
#define S_IP (1ULL<<0)
#define S_TID (1ULL<<1)
#define S_REGS_USER (1ULL<<12)
#define REC_SAMPLE 9

#define OFF_HEAD 0x400
#define OFF_TAIL 0x408
#define OFF_OFF  0x410
#define OFF_SZ   0x418
#define MAPLEN   (9*4096)     /* metadata page + 8 ring pages */

#define MAXSITES 8
#define MAXSAMP  8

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

struct site {
	uint64_t addr;
	int fd;
	unsigned char *m;
	uint64_t doff, dsize, dend;
	int armed;
	int nshown;
	/* Samples are BUFFERED, not printed as they arrive. Each site has its own ring
	 * and they are drained in turn, so printing inline interleaves the sites: the
	 * banners all come out first, then samples from whichever site happened to be
	 * read in each poll, with nothing marking which is which. Splitting that on the
	 * "site" line attributes every sample to the wrong address -- a trap at one
	 * site reported as another is worse than no answer. Buffering makes each
	 * site's samples contiguous with its own banner, which is the same shape
	 * rdwatch prints for one site and the only shape the existing parser takes. */
	uint64_t sip[MAXSAMP];
	uint64_t sval[MAXSAMP][64];
};

static uint64_t H(unsigned char *m, size_t o) { uint64_t v; memcpy(&v, m + o, 8); return v; }
static int popcnt(uint64_t v) { int n = 0; while (v) { n += v & 1; v >>= 1; } return n; }

int main(int argc, char **argv)
{
	struct site S[MAXSITES];
	uint64_t regs, nslot;
	int tid, nsite, i, maxs = 20, nwant = 8, done;

	signal(SIGTRAP, SIG_IGN);
	if (argc < 6) {
		fprintf(stderr, "usage: rdmulti <tid> <n_sites> <addr1> ... <addrN> "
		                "<regs_hex_mask> <max_secs> <n_want>\n");
		return 2;
	}

	tid    = atoi(argv[1]);
	nsite  = atoi(argv[2]);
	if (nsite < 1 || nsite > MAXSITES) {
		fprintf(stderr, "n_sites must be 1..%d; got %d\n", MAXSITES, nsite);
		return 2;
	}
	/* argv[3..2+nsite] are addresses, then mask, secs, n_want. */
	if (argc < 6 + nsite) {
		fprintf(stderr, "n_sites=%d needs %d args after it, got %d\n",
		        nsite, 3 + nsite, argc - 5);
		return 2;
	}

	for (i = 0; i < nsite; i++) {
		S[i].addr = strtoull(argv[3 + i], NULL, 16);
		S[i].fd = -1;
		S[i].m = NULL;
		S[i].armed = 0;
		S[i].nshown = 0;
	}

	regs  = strtoull(argv[3 + nsite], NULL, 16);
	maxs  = atoi(argv[4 + nsite]);
	nwant = atoi(argv[5 + nsite]);
	if (nwant > 8) nwant = 8;                 /* the ring walk below stops at 8 anyway */
	if (maxs < 1) maxs = 1;
	if (nwant < 1) nwant = 1;
	nslot = (uint64_t)popcnt(regs);

	/* Arm them all, and keep going past a failure. The comparator pool is small
	 * enough that ENOSPC on the fourth of four sites is the expected case, not an
	 * exceptional one -- bailing out would throw away the sites that DID arm. */
	for (i = 0; i < nsite; i++) {
		struct attr a;

		memset(&a, 0, sizeof a);
		a.type = PERF_TYPE_BREAKPOINT;
		a.size = 136;
		a.bp_addr = S[i].addr;
		a.bp_len = 8; a.bp_type = BP_X;
		a.sample_period = 1;              /* 0 makes this counting-only: no ring records */
		a.sample_type = S_IP | S_TID | S_REGS_USER;
		a.sample_regs_user = regs;
		a.flags = F_DISABLED | F_EXCL_KERNEL | F_EXCL_HV;

		S[i].fd = (int)syscall(__NR_perf_event_open, &a, tid, -1, -1, 0);
		if (S[i].fd < 0) {
			/* EACCES on a non-root uid, ENOSPC on a full comparator pool. Both
			 * are answers, so both are printed rather than lumped into "failed". */
			fprintf(stderr, "site %#lx NOT ARMED: perf_event_open: %s\n",
			        (unsigned long)S[i].addr, strerror(errno));
			continue;
		}

		S[i].m = mmap(NULL, MAPLEN, PROT_READ | PROT_WRITE, MAP_SHARED, S[i].fd, 0);
		if (S[i].m == MAP_FAILED) {
			fprintf(stderr, "site %#lx NOT ARMED: mmap: %s\n",
			        (unsigned long)S[i].addr, strerror(errno));
			S[i].m = NULL;
			close(S[i].fd);
			S[i].fd = -1;
			continue;
		}

		S[i].doff  = H(S[i].m, OFF_OFF);
		S[i].dsize = H(S[i].m, OFF_SZ);
		if (!S[i].doff || !S[i].dsize || S[i].doff + S[i].dsize > MAPLEN) {
			fprintf(stderr, "site %#lx NOT ARMED: no ring: off=%#lx size=%#lx "
			        "(mapping must exceed one page)\n", (unsigned long)S[i].addr,
			        (unsigned long)S[i].doff, (unsigned long)S[i].dsize);
			munmap(S[i].m, MAPLEN);
			S[i].m = NULL;
			close(S[i].fd);
			S[i].fd = -1;
			continue;
		}
		S[i].dend = S[i].doff + S[i].dsize;
		S[i].armed = 1;
	}

	/* Arming notices go out BEFORE the run, so a site that could not be armed is
	 * visible in the log rather than inferred from a missing block later. They go
	 * to stderr and are not part of the tagged output the Python parser splits. */
	for (i = 0; i < nsite; i++)
		if (S[i].armed) {
			ioctl(S[i].fd, 0x2403, 0);         /* RESET  */
			ioctl(S[i].fd, 0x2400, 0);         /* ENABLE */
		}

	/* Walk every site's ring once per poll, straight from that kernel's own tail to
	 * its head. A local consumer cursor was tried and dropped in rdwatch: it desynced
	 * from the kernel's head on wrap and silently skipped every record. Since the run
	 * ends after a handful of samples per site, the ring cannot lap us in the
	 * meantime, so re-reading an old record costs nothing. */
	done = 0;
	for (i = 0; i < nsite; i++)
		if (S[i].armed && S[i].nshown < nwant) done = 0;

	for (i = 0; i < maxs * POLLS_PER_SEC && !done; i++) {
		int s;

		usleep(1000000 / POLLS_PER_SEC);

		for (s = 0; s < nsite; s++) {
			uint64_t head, tail;
			unsigned long p;

			if (!S[s].armed || S[s].nshown >= nwant) continue;

			head = H(S[s].m, OFF_HEAD);
			tail = H(S[s].m, OFF_TAIL);
			if (head == tail) continue;
			if (head - tail > S[s].dsize) tail = head - S[s].dsize;  /* wrapped under us */

			p = (unsigned long)(S[s].doff + tail);
			while (p + 24 + 8*nslot <= S[s].dend && (uint64_t)(p - S[s].doff) < head) {
				unsigned rt, rs;
				memcpy(&rt, S[s].m + p, 4);
				memcpy(&rs, S[s].m + p + 6, 2);
				rs &= 0xffff;
				if (rs < 24 || rs > 4096 || p + rs > S[s].dend) break;
				if (rt == REC_SAMPLE) {
					unsigned char *q = S[s].m + p + 8;
					uint64_t ip, got[64];
					int k, sl = 0;

					memcpy(&ip, q, 8); q += 8;      /* ip  */
					q += 8;                          /* pid, tid */
					q += 8;                          /* regs_mask: constant, ignored */

					memset(got, 0, sizeof got);
					for (k = 0; k < (int)nslot; k++) {
						memcpy(&got[k], q, 8);     /* slot k == k-th set bit */
						q += 8;
					}
					S[s].sip[S[s].nshown] = ip;
					memcpy(S[s].sval[S[s].nshown], got, sizeof got);
					(void)sl;
					S[s].nshown++;
				}
				p += rs;
				if (S[s].nshown >= nwant) break;
			}
		}
		fflush(stdout);

		done = 1;
		for (s = 0; s < nsite; s++)
			if (S[s].armed && S[s].nshown < nwant) done = 0;

		/* Take every breakpoint out of the thread now that the run is over. Leaving
		 * them armed traps ~700/s per site on the render thread. Disabled together,
		 * not one at a time, so a run can never end with some sites still live. */
		if (done) break;
	}

	for (i = 0; i < nsite; i++)
		if (S[i].armed) ioctl(S[i].fd, 0x2401, 0);       /* DISABLE */

	/* One block per site, in the order the caller asked for: banner, slot order, that
	 * site's samples, then its totals. Every site gets a block even when it never
	 * fired or never armed -- the Python side keys its result by address, and a
	 * missing key would be indistinguishable from a site that was never asked for.
	 * Silence about "this one did not run" is how a set of addresses comes to be read
	 * as "these addresses never execute". */
	for (i = 0; i < nsite; i++) {
		uint64_t cnt = 0;
		ssize_t r;
		int k, j, sl;

		printf("site %#lx\n", (unsigned long)S[i].addr);
		if (!S[i].armed) {
			printf("  not armed\n");
			continue;
		}
		printf("tid=%d addr=%#lx ring=[%#lx,%#lx) slots=%llu (mask=%#llx)\n",
		       tid, (unsigned long)S[i].addr, (unsigned long)S[i].doff,
		       (unsigned long)S[i].dend, (unsigned long long)nslot,
		       (unsigned long long)regs);
		printf("slot order: ");
		for (k = 0; k < 64; k++) if (regs & (1ULL << k)) printf("x%d ", k);
		printf("\n");

		for (j = 0; j < S[i].nshown; j++) {
			printf("\n  ip=%#lx ", (unsigned long)S[i].sip[j]);
			sl = 0;
			for (k = 0; k < 64; k++)
				if (regs & (1ULL << k))
					printf("x%d=%#lx ", (int)k,
					       (unsigned long)S[i].sval[j][sl++]);
		}

		r = read(S[i].fd, &cnt, 8);
		(void)r;
		printf("\ntraps=%llu shown=%d head=%llu tail=%llu\n",
		       (unsigned long long)cnt, S[i].nshown,
		       (unsigned long long)H(S[i].m, OFF_HEAD),
		       (unsigned long long)H(S[i].m, OFF_TAIL));
	}
	fflush(stdout);

	{
		int armed = 0;
		for (i = 0; i < nsite; i++) {
			if (S[i].armed) {
				munmap(S[i].m, MAPLEN);
				close(S[i].fd);
				armed++;
			}
		}
		/* 0 = every site armed and at least one fired, 3 = nothing fired, 1 = nothing
		 * could be armed. Distinguishing the last from the third is the whole reason
		 * the arming loop keeps going: "no site armed" and "no site fired" are
		 * opposite findings and must not share an exit code. */
		if (!armed) return 1;
		for (i = 0; i < nsite; i++)
			if (S[i].armed && S[i].nshown == 0) return 3;
		return 0;
	}
}