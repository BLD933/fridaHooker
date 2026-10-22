/* rdwatchd — arm a DATA watchpoint and print the registers at each hit.
 *
 * rdwatch.c sets an EXECUTE breakpoint: bp_type = HW_BREAKPOINT_X. This sets a data
 * watchpoint on a memory address, which is the other half of what the hardware debug
 * registers can do and the thing the physics work kept needing.
 *
 * WHY IT MATTERS. Every attempt to answer "who writes this field" went the long way:
 * scan .text for stores, guess arm64 encodings (four attempts produced confidently
 * wrong results -- 25253 false hits for one displacement and zero for its adjacent
 * half), find candidates in Ghidra (five were dead on arrival, and the aim formula
 * itself never executed), then probe each candidate one at a time. A data watchpoint
 * asks the kernel instead. One hit names the writing instruction and the registers
 * that produced the value.
 *
 *   usage: rdwatchd <tid> <addr_hex> <len> <r|w|rw> [regs_hex_mask] [max_secs] [n_want]
 *
 *     len   bytes to watch: 1, 2, 4 or 8. The address must be aligned to it -- the
 *           hardware requires it and perf_event_open rejects a misaligned address
 *           with EINVAL, which is indistinguishable from "no permission" if you do
 *           not check it yourself first.
 *     mode  r = read (HW_BREAKPOINT_R = 1), w = write (HW_BREAKPOINT_W = 2),
 *           rw = either (HW_BREAKPOINT_RW = 3)
 *     regs  sample_regs_user mask, same encoding as rdwatch: bit N captures register
 *           N, x0..x30 are 0..30 and sp is 31. Build it arithmetically.
 *     n_want  disarm after this many hits; 0 = run to max_secs.
 *
 * THE DIFFERENCES FROM rdwatch, and that is all there is:
 *
 *   1. a.bp_type takes the mode instead of being HW_BREAKPOINT_X
 *   2. a.bp_len takes the watch width instead of always being 8
 *   3. a.sample_type gains S_ADDR, because for a watchpoint the interesting address is
 *      the one that faulted, not the instruction pointer. Without it a hit tells you
 *      that the address changed but not which access did it.
 *
 * The ring layout, the slot ordering and the poll loop are identical to rdwatch and are
 * for the same reasons documented there: the ring lives inside the mmap and needs more
 * than one page, slots follow REQUEST order and not the record's regs_mask word, and a
 * local consumer cursor desyncs on wrap. See rdwatch.c for the full set of
 * kernel-specific facts; they were each established by measurement on this device and
 * getting any of them wrong makes a firing event read as silent.
 *
 * The record layout with S_ADDR set is: ip, pid, tid, addr, regs_mask, then the register
 * slots in bit order. That is the same as rdwatch with one extra 8-byte field after the
 * tid, which is why the decode below advances the cursor past it rather than folding it
 * into the register stream -- folding it in would shift every slot by one and produce
 * plausible-looking wrong values, which is the specific failure this file's existence
 * is meant to end.
 *
 * The sample line prints the faulting address as `mem=`, NOT `addr=`, because the banner
 * above already prints `addr=` for the WATCHED address. One token meaning two different
 * things inside one tool is exactly the confusable near-miss this project keeps paying
 * for -- an earlier test matched on "addr=" and reported a banner as a sample hit.
 *
 * A CAVEAT on what `mem` actually contains, measured not assumed: it reads 0x2, not the
 * faulting address. 0x2 is the WCR BAS field, where bas+2 encodes the byte offset
 * within the watched range. So `ip` is the payload -- it names the instruction that
 * faulted -- and `mem` is corroboration that the hit landed in the range asked for.
 * Do not present `mem` as the faulting address; it is not.
 */
#define _GNU_SOURCE
#define POLLS_PER_SEC 20
#include <errno.h>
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
#define BP_R  1
#define BP_W  2
#define BP_RW 3
#define F_DISABLED (1ULL<<0)
#define F_EXCL_KERNEL (1ULL<<5)
#define F_EXCL_HV (1ULL<<6)
#define S_IP (1ULL<<0)
#define S_TID (1ULL<<1)
#define S_ADDR (1ULL<<3)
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

static uint64_t H(unsigned char *m, size_t o) { uint64_t v; memcpy(&v, m + o, 8); return v; }
static int popcnt(uint64_t v) { int n = 0; while (v) { n += v & 1; v >>= 1; } return n; }

int main(int argc, char **argv)
{
	struct attr a;
	unsigned char *m;
	uint64_t doff, dsize, dend, head, regs, tail;
	uint64_t nslot, addr;
	int fd, i, maxs = 20, nshown = 0, nwant = 8, len, bptype;

	signal(SIGTRAP, SIG_IGN);
	if (argc < 5) {
		fprintf(stderr, "usage: rdwatchd <tid> <addr_hex> <len> <r|w|rw> "
		                "[regs_hex_mask] [max_secs] [n_want]\n");
		fprintf(stderr, "  len must be 1, 2, 4 or 8 and addr must be aligned to it\n");
		return 2;
	}

	addr = strtoull(argv[2], NULL, 16);
	len  = atoi(argv[3]);
	if (!strcmp(argv[4], "r"))       bptype = BP_R;
	else if (!strcmp(argv[4], "w"))  bptype = BP_W;
	else if (!strcmp(argv[4], "rw")) bptype = BP_RW;
	else {
		fprintf(stderr, "mode must be r, w or rw (got '%s')\n", argv[4]);
		return 2;
	}

	/* Validate before arming. perf_event_open answers a misaligned address with
	 * EINVAL, which reads exactly like a permission failure, so this is checked
	 * here where the message can say what is actually wrong. */
	if (len != 1 && len != 2 && len != 4 && len != 8) {
		fprintf(stderr, "len must be 1, 2, 4 or 8 (got %d)\n", len);
		return 2;
	}
	if (addr % (uint64_t)len) {
		fprintf(stderr, "addr %#llx is not %d-byte aligned\n",
		        (unsigned long long)addr, len);
		return 2;
	}

	/* default x0,x1,x19,x29,x30,sp -- sp is bit 31, LR is bit 30 */
	regs = (argc > 5) ? strtoull(argv[5], NULL, 16) : 0x60003ULL;
	if (argc > 6) maxs = atoi(argv[6]);
	if (argc > 7) nwant = atoi(argv[7]);
	if (nwant > 8) nwant = 8;
	if (maxs < 1) maxs = 1;
	nslot = (uint64_t)popcnt(regs);

	memset(&a, 0, sizeof a);
	a.type = PERF_TYPE_BREAKPOINT;
	a.size = 136;
	a.bp_addr = addr;
	a.bp_len = (uint64_t)len;
	a.bp_type = (uint32_t)bptype;
	a.sample_period = 1;                 /* 0 makes this counting-only: no ring records */
	a.sample_type = S_IP | S_TID | S_ADDR | S_REGS_USER;
	a.sample_regs_user = regs;
	a.flags = F_DISABLED | F_EXCL_KERNEL | F_EXCL_HV;

	fd = (int)syscall(__NR_perf_event_open, &a, atoi(argv[1]), -1, -1, 0);
	if (fd < 0) {
		/* ENOENT here is the debug registers being unavailable, which is a
		 * different problem from a bad address and worth naming. */
		if (errno == EINVAL)
			fprintf(stderr, "perf_event_open: EINVAL -- address, length or type "
			        "rejected by the hardware\n");
		else if (errno == ENOENT)
			fprintf(stderr, "perf_event_open: ENOENT -- no free debug register, or "
			        "watchpoints unavailable on this CPU\n");
		else
			perror("perf_event_open");
		return 1;
	}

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

	printf("tid=%s addr=%#lx len=%d mode=%s ring=[%#lx,%#lx) slots=%llu (mask=%#llx)\n",
	       argv[1], (unsigned long)addr, len, argv[4], (unsigned long)doff,
	       (unsigned long)dend, (unsigned long long)nslot, (unsigned long long)regs);
	printf("slot order: ");
	for (i = 0; i < 64; i++) if (regs & (1ULL << i)) printf("x%d ", i);
	printf("\n");
	fflush(stdout);

	ioctl(fd, 0x2403, 0);              /* RESET  */
	ioctl(fd, 0x2400, 0);              /* ENABLE */
	fflush(stdout);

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
				uint64_t ip, daddr, got[64];
				int k, sl = 0;

				memcpy(&ip, q, 8); q += 8;      /* ip    */
				q += 8;                          /* pid   */
				q += 8;                          /* tid   */
				memcpy(&daddr, q, 8); q += 8;    /* addr -- S_ADDR */
				q += 8;                          /* regs_mask: constant 0x2 here, ignored */

				memset(got, 0, sizeof got);
				for (k = 0; k < (int)nslot; k++) {
					memcpy(&got[k], q, 8);     /* slot k == k-th set bit */
					q += 8;
				}
				printf("\n  ip=%#lx mem=%#lx ", (unsigned long)ip,
				       (unsigned long)daddr);
				for (k = 0; k < 64; k++)
					if (regs & (1ULL << k))
						printf("x%d=%#lx ", (int)k, (unsigned long)got[sl++]);
				nshown++;
			}
			p += rs;
			if (nshown >= nwant) break;
		}
		fflush(stdout);
		/* Take it out of the thread now that it has said what we came for. The
		 * watched field can be written at ~700 Hz, and a watchpoint left armed
		 * costs a trap on a thread that is also the game's render thread. */
		ioctl(fd, 0x2401, 0);
		if (nshown >= nwant) break;
		ioctl(fd, 0x2400, 0);              /* ENABLE again to keep watching */
	}

	printf("\ntraps=%d shown=%d head=%llu tail=%llu\n",
	       nshown, nshown, (unsigned long long)head, (unsigned long long)tail);
	close(fd);
	return 0;
}