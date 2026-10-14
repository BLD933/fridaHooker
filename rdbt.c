/* rdbt — arm a hardware breakpoint, print the registers, and WALK THE FRAME CHAIN.
 *
 * rdwatch prints flat registers. This adds what they do not answer: who called. On arm64
 * each frame is
 *     [x29]     = the caller's frame pointer
 *     [x29 + 8] = the caller's link register, i.e. the return address
 * so one trap yields the whole call chain rather than a register dump.
 *
 * WHY THIS IS WORTH A SEPARATE BINARY. Each frame is a pread(2), and doing it host-side
 * means one adb round trip per frame -- sixteen frames is roughly sixteen seconds. Here
 * it is a syscall, so the walk costs microseconds and happens inside the trap window.
 *
 * THE TIMING IS THE WHOLE POINT, and it is the reason the walk sits inside the ring loop
 * rather than after it. The thread does not stop at a hardware breakpoint -- the kernel
 * consumes the exception and the thread keeps running. By the time a host-side reader
 * looks, the stack under this frame is already gone. Same reason stack scanning after a
 * breakpoint does not work here, and the reason the whole chain is read before the loop
 * advances.
 *
 * usage: rdbt <tid> <addr_hex> [regs_hex_mask] [max_secs] [n_want] [depth]
 *   The mask MUST include x29 (bit 29). Without a frame pointer there is nothing to
 *   walk, and this says so rather than printing a chain built from some other register.
 *   depth defaults to 16 and is hard-capped at 64.
 *
 * Everything else -- the ring walk, the slot ordering, the kernel quirks -- is identical
 * to rdwatch.c, and for the same reasons documented there. That code is where this
 * project has already been bitten: the register slots follow REQUEST order and not the
 * record's regs_mask word, the data ring lives inside the mmap and needs more than one
 * page, and getting any of it wrong makes a firing event read as silent.
 *
 * The tid is converted to a tgid via /proc/<tid>/status before opening /proc/<pid>/mem.
 * They are equal for a main thread and NOT equal for a secondary one, and the physics
 * runs on a renderer thread -- so assuming tid == pid would open the wrong file and the
 * walk would read nothing.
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

/* tid -> tgid, read from /proc/<tid>/status.
 *
 * The frame walk needs the PROCESS's /proc/<pid>/mem, not the thread's: a stack lives
 * in the process's address space. For a main thread tid == pid, but the physics runs
 * on MCRenderer, a secondary thread, where they differ -- and using the tid there opens
 * the wrong file. Read Tgid rather than assuming.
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

static uint64_t H(unsigned char *m, size_t o) { uint64_t v; memcpy(&v, m + o, 8); return v; }
static int popcnt(uint64_t v) { int n = 0; while (v) { n += v & 1; v >>= 1; } return n; }

/* Which slot in `got[]` holds register `bit`?
 *
 * NOT a constant. The kernel lays out one 8-byte slot per set bit of sample_regs_user,
 * in increasing bit order, so the slot for x29 depends on which bits the caller asked
 * for. Hardcoding an index here would silently read whichever register happened to be
 * captured, and a plausible-looking wrong return address is worse than no chain.
 */
static int slot_of(uint64_t mask, int bit)
{
	int slot = 0, k;
	for (k = 0; k < bit; k++)
		if (mask & (1ULL << k)) slot++;
	return (mask & (1ULL << bit)) ? slot : -1;
}

/* Walk the x29 frame chain.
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
 * Prints "  frame N: fp=... ret=..." per frame, which the Python side parses.
 */
static void walk_frames(int memfd, uint64_t fp, int depth)
{
	int frame = 0;
	while (fp && frame < depth) {
		uint64_t next_fp = 0, ret = 0;

		if (pread(memfd, &next_fp, 8, (off_t)fp) != 8) break;
		if (pread(memfd, &ret, 8, (off_t)(fp + 8)) != 8) break;

		printf("\n  frame %d: fp=%#lx ret=%#lx", frame,
		       (unsigned long)fp, (unsigned long)ret);
		fflush(stdout);

		if (next_fp <= fp) break;      /* cycle, or not a stack chain */
		fp = next_fp;
		frame++;
	}
}

int main(int argc, char **argv)
{
	struct attr a;
	unsigned char *m;
	uint64_t doff, dsize, dend, head, regs, tail;
	uint64_t nslot;
	int fd, memfd = -1, i, maxs = 20, nshown = 0, nwant = 8, depth = 16, fp_slot;

	signal(SIGTRAP, SIG_IGN);
	if (argc < 3) {
		fprintf(stderr, "usage: rdbt <tid> <addr_hex> [regs_hex_mask] "
		                "[max_secs] [n_want] [depth]\n");
		return 2;
	}
	/* default x0,x1,x19,x29,x30,sp -- sp is bit 31, LR is bit 30 */
	regs = (argc > 3) ? strtoull(argv[3], NULL, 16) : 0x60003ULL;
	if (argc > 4) maxs = atoi(argv[4]);
	if (argc > 5) nwant = atoi(argv[5]);
	if (argc > 6) depth = atoi(argv[6]);
	if (nwant > 8) nwant = 8;              /* the ring walk below stops at 8 anyway */
	if (maxs < 1) maxs = 1;
	if (depth < 1) depth = 1;
	if (depth > 64) depth = 64;
	nslot = (uint64_t)popcnt(regs);

	/* x29 is required. Without it there is nothing to walk, and saying so here beats
	 * printing a chain that is really some other register. */
	fp_slot = slot_of(regs, 29);
	if (fp_slot < 0) {
		fprintf(stderr, "the register mask %#llx does not include x29 (bit 29), so "
		        "there is no frame pointer to walk\n", (unsigned long long)regs);
		return 2;
	}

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

	/* Open the target's memory for the frame walk. After ENABLE and before the first
	 * trap -- the thread is already running, and every frame step is a pread. */
	{
		int tgid = tgid_of(atoi(argv[1]));
		char path[64];
		if (tgid > 0) {
			snprintf(path, sizeof path, "/proc/%d/mem", tgid);
			memfd = open(path, O_RDONLY);
		}
		if (memfd < 0)
			fprintf(stderr, "note: cannot open /proc/%d/mem (%s); registers will be "
			        "captured but no frame chain\n", tgid > 0 ? tgid : 0,
			        strerror(errno));
		else
			fprintf(stderr, "frame walk: pid %d\n", tgid);
	}

	/* Walk the ring once per poll, straight from the kernel's own tail to its
	 * head. A local consumer cursor was tried and dropped: it desynced from
	 * the kernel's head on wrap and silently skipped every record. Since we
	 * exit after a handful of samples the ring cannot lap us in the meantime,
	 * so re-reading an old record costs nothing. */
	for (i = 0; i < maxs * POLLS_PER_SEC && nshown < nwant; i++) {
		unsigned long p;

		usleep(1000000 / POLLS_PER_SEC);
		head = H(m, OFF_HEAD);
		tail = H(m, OFF_TAIL);
		if (head == tail) { printf("."); fflush(stdout); continue; }
		if (head - tail > dsize) { tail = head - dsize; }   /* wrapped under us */

		p = (unsigned long)(doff + tail);
		while (p + 24 + 8*nslot <= dend && (uint64_t)(p - doff) < head) {
			unsigned rt, rs;
			memcpy(&rt, m + p, 4);
			memcpy(&rs, m + p + 6, 2);
			rs &= 0xffff;
			if (rs < 24 || rs > 4096 || p + rs > dend) break;
			if (rt == REC_SAMPLE) {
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

				/* Walk the chain NOW, while the registers are in hand. Doing
				 * it after the loop would mean the thread has run on and the
				 * stack underneath this frame is already gone -- the same
				 * reason stack scanning after a breakpoint does not work. */
				if (nshown <= nwant && memfd >= 0)
					walk_frames(memfd, got[fp_slot], depth);
			}
			p += rs;
			if (nshown >= nwant) break;
		}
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
		printf("\ntraps=%llu shown=%d head=%llu tail=%llu\n",
		       (unsigned long long)cnt, nshown,
		       (unsigned long long)H(m, OFF_HEAD), (unsigned long long)tail);
	}
	close(fd);
	return nshown ? 0 : 3;
}