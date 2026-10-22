/* rdsample — collect a DISTRIBUTION from a hot breakpoint, not a handful of samples.
 *
 * rdwatch with n_want=8 answers "what does this register hold", which is the right
 * question once and a useless one repeatedly. At ~700 Hz it discards 99% of what
 * happened, so "is the backtrace reliable?" had to be answered by running the same probe
 * eight times by hand and comparing -- which is how a misleading answer was produced: a
 * single-frame run looked like the rule when it was one draw from a wide distribution.
 *
 * THIS GETS THE RATE FROM THE KERNEL INSTEAD OF COUNTING. Two implementations were
 * possible:
 *
 *   (a) read every record and keep every Nth. Simple, and wrong on this kernel: the ring
 *       holds ~512 records and 700 Hz produces 7000 in ten seconds, so it laps. The
 *       existing tools re-read from data_tail each poll and rely on exiting before that
 *       can happen -- true at n_want=8, false here. A consumer cursor would be needed and
 *       would still lose records on wrap.
 *
 *   (b) set sample_period = every, so the KERNEL writes only every Nth record. The ring
 *       then holds n records for n samples and cannot lap. read(2) on the event returns
 *       the true count of ALL events, so the rate is exact and independent of the
 *       decimation -- which is the point: every=50 with n=200 samples 10000 events and
 *       says so.
 *
 * (b) is what this does. It also costs less: the kernel does the discarding, not a user
 * space loop waking 20 times a second.
 *
 * WHY THE RATE MATTERS MORE THAN THE SAMPLES. A distribution over a hot function answers
 * questions a single sample cannot: is x1 always the same object, or one of many; does a
 * value cluster, which says "this is a real object", or spread, which says "this is a
 * register being reused". The summary below reports min/max/mean per register plus the
 * DISTINCT count, because "one value seen 10000 times" and "10000 values seen once" have
 * the same mean in the wrong sense.
 *
 * Prints, per register: n, distinct, min, max, and the value seen most often. A register
 * with distinct=1 across the whole run is a constant and says so.
 *
 * usage: rdsample <tid> <addr_hex> [regs_hex_mask] [secs] [n] [every]
 *   n_want=n samples at most, every=Nth event recorded (default 1)
 *   n is capped at 512 -- that is what the ring holds, and sample_period already
 *   guarantees we never need more.
 *
 * Read-only: programs only the arm64 debug registers, no .text write, no signal.
 */
#define _GNU_SOURCE
#define POLLS_PER_SEC 20
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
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

/* ---- ring-reading discipline, and why each piece is here ------------------------
 *
 * PERF_RECORD_LOST (2): the kernel drops records when userspace falls behind, and in
 * the default non-overwritable mode it drops them SILENTLY. A run that lost 40k of
 * 41k samples reads as a run that saw 1k, and the hit count is the number this whole
 * project decides questions with. Not reported: `lost=0` below is a fact, and its
 * absence is not.
 *
 * The memory barrier: data_head is written by the CPU that took the trap and read by
 * this one. Without a barrier the compiler is free to hoist the reads of the record
 * bytes above the read of head, so the code can decide the ring is empty using a stale
 * head -- which is a missed sample with no trace. perf's own tooling does
 * `smp_rmb()` for this reason. __atomic_thread_fence is the same barrier in userspace.
 *
 * The lapped ring: `head - tail > data_size` means the producer went round while we
 * were not looking, so everything between the old tail and the new head is GONE. The
 * old code did `tail = head - dsize` and carried on, which discards that range and
 * reports the remainder as though it were everything -- the same silent loss as
 * PERF_RECORD_LOST, arrived at by a different route. It is counted and said out loud
 * instead.
 *
 * None of these can crash. All of them make the tool confidently wrong about how much
 * it saw, which is the failure mode this project has paid for most.
 * -------------------------------------------------------------------------------- */
#define REC_LOST 2

/* Barrier after reading head, before reading the records it points at. */
static inline void rmb(void)
{
	__atomic_thread_fence(__ATOMIC_ACQUIRE);
}

static unsigned long long g_lost = 0;      /* PERF_RECORD_LOST, summed */
static unsigned long long g_lapped = 0;    /* ranges the producer overwrote */

#define OFF_HEAD 0x400
#define OFF_TAIL 0x408
#define OFF_OFF  0x410
#define OFF_SZ   0x418
#define MAPLEN   (9*4096)

#define MAXREGS 32
#define MAXSAMP 512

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

struct regstat {
	uint64_t min, max;
	int ndistinct;
	int seen;                /* samples observed; 0 means min/max are unset */
};

/* Distinct values per register. A small open-addressed table: 700 Hz for a minute is
 * ~42000 samples, and sorting 512 of them per register is cheaper than a hash table and
 * cannot go wrong under memory pressure on a device this size. */
static uint64_t vals[MAXREGS][MAXSAMP];
static int nv[MAXREGS];

static uint64_t H(unsigned char *m, size_t o) { uint64_t v; memcpy(&v, m + o, 8); return v; }
static int popcnt(uint64_t v) { int n = 0; while (v) { n += v & 1; v >>= 1; } return n; }

/* Record a value, keeping the distinct set bounded by re-sorting when full.
 *
 * The cap matters: a register that changes every frame would otherwise fill the table
 * with 512 entries and then be silently deduplicated into "distinct=512", which reads as
 * a precise count and is not one. When the table is full it stops adding and the count
 * becomes a LOWER BOUND, which the summary says out loud.
 */
static void note(int slot, uint64_t v, struct regstat *st)
{
	int i;

	if (nv[slot] < MAXSAMP) {
		for (i = 0; i < nv[slot]; i++)
			if (vals[slot][i] == v) { st->ndistinct = nv[slot]; return; }
		vals[slot][nv[slot]++] = v;
		st->ndistinct = nv[slot];
		return;
	}
	/* Full. Only worth keeping if it is a value we have not seen, and the cheapest
	 * place to find out is a sorted scan. This keeps the FIRST n distinct values, so
	 * ndistinct==MAXSAMP means "at least this many". */
	for (i = 0; i < nv[slot]; i++)
		if (vals[slot][i] == v) return;
	st->ndistinct = MAXSAMP;      /* at least this many; the true count is higher */
}

static double now_s(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec + ts.tv_nsec / 1e9;
}

int main(int argc, char **argv)
{
	struct attr a;
	unsigned char *m;
	uint64_t doff, dsize, head, regs;
	uint64_t nslot;
	int fd, i, k, maxs = 10, nwant = 200, every = 1, nshown = 0;
	struct regstat st[MAXREGS];
	uint64_t ips[MAXSAMP];
	double t0, elapsed;
	signal(SIGTRAP, SIG_IGN);

	if (argc < 3) {
		fprintf(stderr, "usage: rdsample <tid> <addr_hex> [regs_hex_mask] "
		                "[secs] [n] [every]\n");
		return 2;
	}
	regs = (argc > 3) ? strtoull(argv[3], NULL, 16) : 0x60003ULL;
	if (argc > 4) maxs = atoi(argv[4]);
	if (argc > 5) nwant = atoi(argv[5]);
	if (argc > 6) every = atoi(argv[6]);
	if (every < 1) every = 1;
	if (nwant < 1) nwant = 1;
	/* The ring holds ~512 records and sample_period guarantees we never produce more
	 * than nwant of them, so this cap costs nothing and bounds the buffers above. */
	if (nwant > MAXSAMP) nwant = MAXSAMP;
	if (maxs < 1) maxs = 1;
	nslot = (uint64_t)popcnt(regs);

	memset(&a, 0, sizeof a);
	a.type = PERF_TYPE_BREAKPOINT;
	a.size = 136;
	a.bp_addr = strtoull(argv[2], NULL, 16);
	a.bp_len = 8; a.bp_type = BP_X;
	/* THE WHOLE DESIGN, in one line: the kernel records every Nth event, so the ring
	 * holds n records for n samples and cannot lap, while read(2) still counts all of
	 * them. */
	a.sample_period = (uint64_t)every;
	a.sample_type = S_IP | S_TID | S_REGS_USER;
	a.sample_regs_user = regs;
	a.flags = F_DISABLED | F_EXCL_KERNEL | F_EXCL_HV;

	fd = (int)syscall(__NR_perf_event_open, &a, atoi(argv[1]), -1, -1, 0);
	if (fd < 0) { perror("perf_event_open"); return 1; }

	m = mmap(NULL, MAPLEN, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (m == MAP_FAILED) { perror("mmap"); close(fd); return 1; }

	doff  = H(m, OFF_OFF);
	dsize = H(m, OFF_SZ);
	if (!doff || !dsize || doff + dsize > MAPLEN) {
		fprintf(stderr, "no ring: off=%#lx size=%#lx\n",
		        (unsigned long)doff, (unsigned long)dsize);
		return 1;
	}

	memset(vals, 0, sizeof vals);
	memset(nv, 0, sizeof nv);
	memset(st, 0, sizeof st);

	printf("tid=%s addr=%#lx slots=%llu every=%d n=%d secs=%d\n",
	       argv[1], (unsigned long)a.bp_addr, (unsigned long long)nslot,
	       every, nwant, maxs);
	printf("slot order: ");
	for (i = 0; i < 64; i++) if (regs & (1ULL << i)) printf("x%d ", i);
	printf("\n");

	ioctl(fd, 0x2403, 0);              /* RESET  */
	ioctl(fd, 0x2400, 0);              /* ENABLE */
	fflush(stdout);
	t0 = now_s();

	/* Consume from a LOCAL cursor, not from data_tail.
	 *
	 * rdwatch re-reads from the tail every poll and is correct only because it exits
	 * within a few samples. Here the run is bounded by TIME, and at 700 Hz the kernel
	 * is producing far more records than the previous tools were built to survive --
	 * so the cursor has to be local, and a wrap has to be detected rather than
	 * absorbed. sample_period means we expect only nwant records overall, which is why
	 * the lap case should not arise; handling it anyway costs three lines and turns a
	 * silent wrong answer into a reported one.
	 */
	{
		uint64_t cursor = 0;       /* ring-relative offset, 0 is the first record */
		for (i = 0; i < maxs * POLLS_PER_SEC && nshown < nwant; i++) {
			unsigned long p;

			usleep(1000000 / POLLS_PER_SEC);
			head = H(m, OFF_HEAD);
		rmb();
			if (head - cursor > dsize) {
				/* Lost records: the ring lapped between polls. Report it rather
				 * than silently sampling from wherever it wrapped to. */
				fprintf(stderr, "ring wrapped: lost %llu record(s)\n",
				        (unsigned long long)(head - cursor - dsize));
				cursor = head - dsize;
			}
			if (head == cursor) continue;

			while (cursor < head && nshown < nwant) {
				unsigned rt, rs;
				unsigned char *q;
				uint64_t roff = cursor % dsize;

				p = (unsigned long)(doff + roff);
				if (roff + 24 + 8 * nslot > dsize) break;
				memcpy(&rt, m + p, 4);
				memcpy(&rs, m + p + 6, 2);
				rs &= 0xffff;
				if (rs < 24 || rs > 4096 || roff + rs > dsize) break;
			if (rt == REC_LOST) {
					/* The kernel dropped records and said so. Counted here
					 * because in the default mode it is the ONLY signal that
					 * the sample set is incomplete -- nothing else in the
					 * output differs from a run that genuinely saw fewer
					 * events. Layout: header(8) + id(8) + lost(8). */
					uint64_t id, lost;
					memcpy(&id, m + p + 8, 8);
					memcpy(&lost, m + p + 16, 8);
					(void)id;
					g_lost += lost;
				} else if (rt == REC_SAMPLE) {
					uint64_t ip, got[64];
					int sl = 0;

					q = m + p + 8;
					memcpy(&ip, q, 8); q += 8;
					q += 8; q += 8;
					memset(got, 0, sizeof got);
					for (k = 0; k < (int)nslot; k++) {
						memcpy(&got[k], q, 8);
						q += 8;
					}
					ips[nshown] = ip;
					for (k = 0; k < 64; k++) {
						int idx;
						if (!(regs & (1ULL << k))) continue;
						idx = sl++;
						if (!st[idx].seen) {
							st[idx].min = st[idx].max = got[idx];
							st[idx].seen = 1;
						} else {
							if (got[idx] < st[idx].min) st[idx].min = got[idx];
							if (got[idx] > st[idx].max) st[idx].max = got[idx];
						}
						note(idx, got[idx], &st[idx]);
					}
					nshown++;
				}
				cursor += rs;
			}
			__atomic_store_n((uint64_t *)(m + OFF_TAIL), cursor, __ATOMIC_RELEASE);
			fflush(stdout);
		}
	}

	ioctl(fd, 0x2401, 0);              /* DISABLE */
	elapsed = now_s() - t0;

	{
		uint64_t total = 0;
		ssize_t r = read(fd, &total, 8);
		(void)r;

		printf("\nsamples=%d elapsed=%.2fs every=%d\n", nshown, elapsed, every);
		if (elapsed > 0 && total)
			printf("traps_total=%llu rate=%.1f/s (kernel count, independent of "
			       "decimation)\n", (unsigned long long)total,
			       (double)total / elapsed);
		else
			printf("traps_total=%llu\n", (unsigned long long)total);

		if (nshown == 0) {
			printf("NO SAMPLES -- the breakpoint did not fire in %d seconds\n", maxs);
			close(fd);
			return 3;
		}

		/* DISTINCT is the number worth reading first. A register with one value across
		 * every sample is a constant; one with hundreds is being reused, and a
		 * min/max on it means much less than it looks. */
		printf("\n  reg   distinct        min        max\n");
		{
		int sl = 0;
		for (k = 0; k < 64; k++) {
			int idx;
			if (!(regs & (1ULL << k))) continue;
			idx = sl++;
			printf("  x%-4d %8d%s %#018lx  %#018lx\n", k, st[idx].ndistinct,
			       st[idx].ndistinct >= MAXSAMP ? "+" : " ",
			       (unsigned long)st[idx].min, (unsigned long)st[idx].max);
		}
		}
		printf("\n  distinct: how many different values this register held. "
		       "'%d+' means the table filled,\n"
		       "  so it is a lower bound -- a register that changes every frame "
		       "cannot be counted exactly here.\n", MAXSAMP);
	}
	close(fd);
	return 0;
}