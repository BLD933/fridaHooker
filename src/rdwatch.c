/* rdwatch — arm a hardware breakpoint and print the registers at each trap.
 *
 * Programs only the arm64 debug registers: nothing is written to the target's
 * .text and no signal reaches its userspace, so unlike a uprobe there is
 * nothing for an integrity scan to find.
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
 * usage: rdwatch <tid> <addr_hex> [regs_hex_mask] [max_secs] [n_want]
 *   regs_hex_mask: bits to capture, default 0x80003 (x0,x1,x19,sp)
 *   max_secs:      how long to wait for the FIRST sample, default 20
 *   n_want:        disarm after this many samples, default 8; 0 = wait for max_secs
 *
 * Disarming as soon as the samples are in is not an optimisation. The engine's
 * ball loop runs about 700 times a second, so a breakpoint left enabled costs
 * traps on a thread that is also the game's render thread.
 *
 * It was long assumed that those traps CAUSED the crash:
 *
 *   FORTIFY: pthread_mutex_lock called on a destroyed mutex
 *   #04 libsrv_um.so  #05 libGLESv2_mtk.so  #06 libGLESv2_mtk.so  #07 engine
 *
 * a MediaTek GL mutex the driver had already torn down, locked from an EGL call
 * on the physics thread. That story is wrong, and measuring it is what exposed the
 * real bug below: this program was never armed long enough to storm anything, so
 * the traps cannot have been the cause. See docs/CALLING-GAME-PHYSICS.md "Trap #7".
 * One trap is enough to learn x8, so take one and get out of the thread's way.
 *
 * max_secs is SECONDS. It used to be a raw poll count, which made the documented
 * "timeout 12" a 0.6 s window -- and since the shot gesture takes 2.8 s to release,
 * every probe was disarmed before the ball loop ever ran. That is what the misses
 * actually were, and it is why "the arming does not take effect" looked like a
 * mystery in Trap #7 of docs/CALLING-GAME-PHYSICS.md.
 */
#define _GNU_SOURCE
#define POLLS_PER_SEC 20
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
#define MAPLEN   (9*4096)     /* metadata page + 8 ring pages */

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

static uint64_t H(unsigned char *m, size_t o) { uint64_t v; memcpy(&v, m + o, 8); return v; }
static int popcnt(uint64_t v) { int n = 0; while (v) { n += v & 1; v >>= 1; } return n; }

int main(int argc, char **argv)
{
	struct attr a;
	unsigned char *m;
	uint64_t doff, dsize, dend, head, regs, tail;
	uint64_t nslot;
	int fd, i, maxs = 20, nshown = 0, nwant = 8;

	signal(SIGTRAP, SIG_IGN);
	if (argc < 3) {
		fprintf(stderr, "usage: rdwatch <tid> <addr_hex> [regs_hex_mask] [max_secs] [n_want]\n");
		return 2;
	}
	/* default x0,x1,x19,x29,x30,sp -- sp is bit 31, LR is bit 30 */
	regs = (argc > 3) ? strtoull(argv[3], NULL, 16) : 0x60003ULL;
	if (argc > 4) maxs = atoi(argv[4]);
	if (argc > 5) nwant = atoi(argv[5]);
	if (nwant > 8) nwant = 8;              /* the ring walk below stops at 8 anyway */
	if (maxs < 1) maxs = 1;
	nslot = (uint64_t)popcnt(regs);

	memset(&a, 0, sizeof a);
	a.type = PERF_TYPE_BREAKPOINT;
	a.size = 136;
	a.bp_addr = strtoull(argv[2], NULL, 16);
	a.bp_len = 8; a.bp_type = BP_X;
	a.sample_period = 1;                 /* 0 makes this counting-only: no ring records */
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
		fprintf(stderr, "no ring: off=%#lx size=%#lx (mapping must exceed one page)\n",
		        (unsigned long)doff, (unsigned long)dsize);
		return 1;
	}
	dend = doff + dsize;

	printf("tid=%s addr=%#lx ring=[%#lx,%#lx) slots=%llu (mask=%#llx)\n",
	       argv[1], (unsigned long)a.bp_addr, (unsigned long)doff,
	       (unsigned long)dend, (unsigned long long)nslot,
	       (unsigned long long)regs);
	printf("slot order: ");
	for (i = 0; i < 64; i++) if (regs & (1ULL << i)) printf("x%d ", i);
	printf("\n");

	ioctl(fd, 0x2403, 0);              /* RESET  */
	ioctl(fd, 0x2400, 0);              /* ENABLE */
	fflush(stdout);

	/* Walk the ring once per poll, straight from the kernel's own tail to its
	 * head. A local consumer cursor was tried and dropped: it desynced from
	 * the kernel's head on wrap and silently skipped every record. Since we
	 * exit after a handful of samples the ring cannot lap us in the meantime,
	 * so re-reading an old record costs nothing. */
	for (i = 0; i < maxs * POLLS_PER_SEC && nshown < nwant; i++) {
		unsigned long p;

		usleep(1000000 / POLLS_PER_SEC);
		head = H(m, OFF_HEAD);
		rmb();
		tail = H(m, OFF_TAIL);
		if (head == tail) { printf("."); fflush(stdout); continue; }
		/* head < tail is NORMAL after a wrap: data_head is a monotonically
		 * increasing counter and data_tail is where the consumer got to, so the
		 * consumer can be behind across the wrap point. Comparing them directly
		 * would make head - tail a huge unsigned number and the "lapped" count
		 * would be nonsense -- and worse, `tail = head - dsize` would set a tail
		 * far past the ring.
		 *
		 * The lap test is therefore on the SPAN, computed with the wrap already
		 * accounted for, and the head is taken modulo the ring size because the
		 * data area is a ring, not a line. */
		{
			uint64_t span = (head > tail) ? (head - tail)
			                              : (head + dsize - tail);
			if (span > dsize) {
				g_lapped += span - dsize;
				tail = (head > dsize) ? (head - dsize) : 0;
			}
			head %= dsize;
			if (tail > head) {
				/* The consumer is behind across the wrap: the live range runs
				 * from tail to the end of the ring and then from 0 to head. The
				 * loop below cannot express that in one pass, so report the
				 * gap rather than reading records from the wrong place. */
				g_lapped += (dsize - tail) + head;
				tail = head;
			}
		}

		p = (unsigned long)(doff + tail);
		while (p + 24 + 8*nslot <= dend && (uint64_t)(p - doff) < head) {
			unsigned rt, rs;
			memcpy(&rt, m + p, 4);
			memcpy(&rs, m + p + 6, 2);
			rs &= 0xffff;
			if (rs < 24 || rs > 4096 || p + rs > dend) break;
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
				unsigned char *q = m + p + 8;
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
				printf("\n  ip=%#lx ", (unsigned long)ip);
				for (k = 0; k < 64; k++)
					if (regs & (1ULL << k))
						printf("x%d=%#lx ", (int)k, (unsigned long)got[sl++]);
				nshown++;
			}
			p += rs;
			if (nshown >= nwant) break;
		}
		__atomic_store_n((uint64_t *)(m + OFF_TAIL), p - doff, __ATOMIC_RELEASE);
		fflush(stdout);
		/* Take the breakpoint out of the thread now that it has said what we
		 * needed. See the header: leaving it armed traps ~700/s on the render
		 * thread and kills the process in a GL mutex teardown. */
		if (nshown >= nwant) { ioctl(fd, 0x2401, 0); break; }   /* DISABLE */
	}
	ioctl(fd, 0x2401, 0);              /* DISABLE */

	{
		uint64_t cnt = 0;
		ssize_t r = read(fd, &cnt, 8);
		(void)r;
		tail = H(m, OFF_TAIL);
		/* lost= is a completeness statement, not a statistic. Without it a
		 * run that dropped most of its records is indistinguishable from
		 * one that saw a quiet target. */
		printf("\ntraps=%llu shown=%d head=%llu tail=%llu lost=%llu lapped=%llu\n",
		       (unsigned long long)cnt, nshown,
		       (unsigned long long)H(m, OFF_HEAD), (unsigned long long)tail,
		       (unsigned long long)g_lost, (unsigned long long)g_lapped);
	}
	close(fd);
	return nshown ? 0 : 3;
}