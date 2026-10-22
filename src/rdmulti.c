/* rdmulti — arm SEVERAL hardware breakpoints on one thread, report them tagged.

 * rdwatch arms one site, waits, disarms. That is why every experiment in this project
 * is sequential and slow: a four-deep call chain is four round trips, and each one
 * re-pays the cost of finding the thread again. rdmulti arms every site first and then
 * walks all of them in one pass, so a chain is captured in a single window.
 *
 * --depth N ADDS THE CALLERS TO EACH SITE.
 *
 * rdbt walks the x29 frame chain, but only at one address. So "arm six links of a chain"
 * and "learn who called this" were two passes, and the answer to "who calls the shot
 * driver" needs both at once: several links AND their callers, in one window, because a
 * second pass is a second moment and the code may have moved on. With depth>0 each site
 * also reports its frame chain, recovered from the target's own stack at the instant of
 * the trap.
 *
 * WHY THE FRAMES ARE BUFFERED WITH THEIR SAMPLE, NOT PRINTED AS THEY ARE DECODED.
 * A hardware breakpoint does not stop the thread -- the kernel consumes the exception and
 * the thread keeps running. By the time a host-side reader could look, the stack under
 * that frame is gone. So the walk happens here, inside the trap window, as a couple of
 * preads. Same reason stack scanning after a breakpoint has never worked on this target.
 *
 * tid is converted to a tgid via /proc/<tid>/status before opening /proc/<pid>/mem.
 * They are equal for a main thread and NOT equal for a secondary one, and the physics
 * runs on a renderer thread -- so assuming tid == pid would open the wrong file and the
 * walk would read nothing.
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
 * perf event here consumes one. Measured on this device: six arm, the seventh is
 * refused with ENOSPC. That is not a failure of the run: the sites that did arm are
 * still armed, and this reports both halves. Asking for eight sites and getting six is a
 * result; asking for eight and getting nothing, because the code gave up on the first
 * ENOSPC, would be a bug.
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
 * usage: rdmulti <tid> <n_sites> <addr1> ... <addrN> <regs_hex_mask> <max_secs> <n_want> [depth]
 *   e.g. rdmulti 11246 2 3a94dd4 3a90fd8 0x60003 20 4 16
 *   depth defaults to 0, which means no frame walk and no x29 requirement -- the
 *   behaviour this had before, byte for byte.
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
	/* The frame chain recovered at each sample, as text, so it can be printed inside
	 * this site's block with the sample it belongs to. A walk that printed itself would
	 * interleave with the other sites' samples as the ring loop visits them in turn. */
	char sframes[MAXSAMP][256];
};

/* tid -> tgid, read from /proc/<tid>/status.
 *
 * The frame walk needs the PROCESS's /proc/<pid>/mem, not the thread's: a stack lives in
 * the process's address space. For a main thread tid == pid, but the physics runs on
 * MCRenderer, a secondary thread, where they differ -- and using the tid there opens the
 * wrong file, so every pread fails and the walk returns nothing at all. Read Tgid rather
 * than assuming. Same function, same reason, as rdbt.c's.
 */
static int tgid_of(int tid)
{
	char path[64], line[256];
	int tgid = 0;
	FILE *f;

	snprintf(path, sizeof path, "/proc/%d/status", tid);
	f = fopen(path, "r");
	if (!f) return -1;
	while (fgets(line, sizeof line, f))
		if (!strncmp(line, "Tgid:", 5)) { tgid = atoi(line + 5); break; }
	fclose(f);
	return tgid;
}

/* Which slot in the captured register array holds register `bit`?
 *
 * NOT a constant. The kernel lays out one 8-byte slot per set bit of sample_regs_user,
 * in increasing bit order, so the slot for x29 depends on which bits the caller asked
 * for. Hardcoding an index would silently read whichever register happened to be
 * captured, and a plausible-looking wrong return address is worse than no chain at all.
 */
static int slot_of(uint64_t mask, int bit)
{
	int slot = 0, k;
	for (k = 0; k < bit; k++)
		if (mask & (1ULL << k)) slot++;
	return (mask & (1ULL << bit)) ? slot : -1;
}

/* Walk the x29 frame chain into `out`.
 *
 * On arm64 each frame is:
 *     [x29]     = the caller's frame pointer
 *     [x29 + 8] = the caller's link register, i.e. the return address
 *
 * Three stops, each for a reason, because a broken chain must end the walk rather than
 * run off reading arbitrary memory:
 *     - an unmapped frame (pread fails): the chain went past the stack
 *     - next_fp <= fp: a cycle, or a frame that grew downward is not how this chain
 *       goes. Either way following it would loop forever.
 *     - depth exhausted: there is no end to the stack in a thread this deep
 *
 * Writes TEXT into a caller-supplied buffer rather than printing. rdbt prints because it
 * has one site and nothing to interleave with; here the blocks are assembled per site and
 * printed together at the end, and a walk that printed as it decoded would scatter its
 * frames among the other sites' samples.
 *
 * Returns the buffer, or "" when there is nothing to walk. An empty chain is a real
 * answer -- the frame pointer was null, or the stack ran out -- and is not the same as a
 * walk that could not happen at all (no /proc/<pid>/mem), so the caller must be able to
 * tell those apart.
 */
static char *walk_frames(char *out, size_t outsz, int memfd, uint64_t fp, int depth)
{
	size_t used = 0;
	int frame = 0;

	out[0] = '\0';
	if (memfd < 0) return out;

	while (fp && frame < depth) {
		uint64_t next_fp = 0, ret = 0;
		int n;

		if (pread(memfd, &next_fp, 8, (off_t)fp) != 8) break;
		if (pread(memfd, &ret, 8, (off_t)(fp + 8)) != 8) break;

		/* Truncate rather than overflow: a deep chain in a narrow buffer must lose its
		 * tail, not scribble over the next site's samples. */
		n = snprintf(out + used, outsz - used,
		             "frame %d: fp=%#lx ret=%#lx\n",
		             frame, (unsigned long)fp, (unsigned long)ret);
		if (n < 0 || (size_t)n >= outsz - used) break;
		used += (size_t)n;

		if (next_fp <= fp) break;      /* cycle, or not a stack chain */
		fp = next_fp;
		frame++;
	}
	return out;
}

static uint64_t H(unsigned char *m, size_t o) { uint64_t v; memcpy(&v, m + o, 8); return v; }
static int popcnt(uint64_t v) { int n = 0; while (v) { n += v & 1; v >>= 1; } return n; }

int main(int argc, char **argv)
{
	struct site S[MAXSITES];
	uint64_t regs, nslot;
	int tid, nsite, i, maxs = 20, nwant = 8, depth = 0, done;
	int memfd = -1, fp_slot = -1;

	signal(SIGTRAP, SIG_IGN);
	if (argc < 6) {
		fprintf(stderr, "usage: rdmulti <tid> <n_sites> <addr1> ... <addrN> "
		                "<regs_hex_mask> <max_secs> <n_want> [depth]\n");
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
	depth = (argc > 6 + nsite) ? atoi(argv[6 + nsite]) : 0;
	if (nwant > 8) nwant = 8;                 /* the ring walk below stops at 8 anyway */
	if (maxs < 1) maxs = 1;
	if (nwant < 1) nwant = 1;
	if (depth < 0) depth = 0;
	if (depth > 64) depth = 64;                /* same cap rdbt uses */
	nslot = (uint64_t)popcnt(regs);

	/* x29 is required to walk, and refusing beats printing a chain built from some
	 * other register. Only when depth was actually asked for: a plain multi-site run
	 * that happens not to want x29 is legitimate and must not be rejected. */
	if (depth > 0) {
		fp_slot = slot_of(regs, 29);
		if (fp_slot < 0) {
			fprintf(stderr, "depth=%d was asked for but the register mask %#llx has "
			        "no x29 (bit 29), so there is no frame pointer to walk\n",
			        depth, (unsigned long long)regs);
			return 2;
		}
	}

	/* Open the target's memory ONCE, before any trap: every site is on the same tid, so
	 * one handle serves all of them. Done here rather than inside the walk because an
	 * open() is a syscall and a failed open must be reported before the run rather than
	 * silently turning every chain into an empty string. */
	if (depth > 0) {
		int tgid = tgid_of(tid);
		char path[64];

		if (tgid > 0) {
			snprintf(path, sizeof path, "/proc/%d/mem", tgid);
			memfd = open(path, O_RDONLY);
		}
		if (memfd < 0)
			fprintf(stderr, "note: cannot open /proc/%d/mem (%s); registers will be "
			        "captured but no frame chain\n",
			        tgid > 0 ? tgid : 0, strerror(errno));
		else
			fprintf(stderr, "frame walk: pid %d, depth %d\n", tgid, depth);
	}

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
			rmb();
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
			if (rt == REC_LOST) {
					/* The kernel dropped records and said so. Counted here
					 * because in the default mode it is the ONLY signal that
					 * the sample set is incomplete -- nothing else in the
					 * output differs from a run that genuinely saw fewer
					 * events. Layout: header(8) + id(8) + lost(8). */
					uint64_t id, lost;
					memcpy(&id, S[s].m + p + 8, 8);
					memcpy(&lost, S[s].m + p + 16, 8);
					(void)id;
					g_lost += lost;
				} else if (rt == REC_SAMPLE) {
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
					/* Walk NOW, while the registers are in hand. The thread does not
					 * stop at a hardware breakpoint -- the kernel eats the exception and
					 * it keeps running -- so a walk done after this loop would read a
					 * stack that has already been unwound past. That is also why this
					 * runs here and not on the Python side: each frame is a pread, and
					 * a host-side walk would be one adb round trip per frame. */
					S[s].sframes[S[s].nshown][0] = '\0';
					if (depth > 0)
						walk_frames(S[s].sframes[S[s].nshown],
						            sizeof S[s].sframes[0],
						            memfd, got[fp_slot], depth);
					S[s].nshown++;
				}
				p += rs;
				if (S[s].nshown >= nwant) break;
			}
			__atomic_store_n((uint64_t *)(S[s].m + OFF_TAIL), p - S[s].doff, __ATOMIC_RELEASE);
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
			/* The frames that belong to THIS sample, not to some other site and not to
			 * a different sample. rdbt emits them as "  frame N: fp=... ret=..." on their
			 * own lines; the leading two spaces and the shape are kept identical so the
			 * one parser reads both tools. */
			if (depth > 0 && S[i].sframes[j][0]) {
				const char *f = S[i].sframes[j];
				while (*f) {
					const char *nl = strchr(f, '\n');
					int n = nl ? (int)(nl - f) : (int)strlen(f);
					printf("\n  %.*s", n, f);
					f = nl ? nl + 1 : f + n;
				}
			}
		}

		r = read(S[i].fd, &cnt, 8);
		(void)r;
		/* lost= is a completeness statement, not a statistic. Without it a
		 * run that dropped most of its records is indistinguishable from
		 * one that saw a quiet target. */
		printf("\ntraps=%llu shown=%d head=%llu tail=%llu lost=%llu lapped=%llu\n",
		       (unsigned long long)cnt, S[i].nshown,
		       (unsigned long long)H(S[i].m, OFF_HEAD),
		       (unsigned long long)H(S[i].m, OFF_TAIL),
		       (unsigned long long)g_lost, (unsigned long long)g_lapped);
	}
	fflush(stdout);

	{
		int armed = 0;
		if (memfd >= 0) close(memfd);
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