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

/* Is this 64-bit value eight printable ASCII bytes?
 *
 * The bug this exists to catch, concretely: a trap on this device produced
 * ret=0x3736353433323130, which is the ASCII text "01234567" -- a thread-name buffer
 * whose contents were read as a return address. It was well-formed, monotonically
 * plausible, and plainly wrong, and nothing in the walk could object to it.
 *
 * Independent of the maps check on purpose: if a bogus address happens to land INSIDE a
 * mapped executable region, is_code() passes and only this catches it.
 */
static int looks_like_text(uint64_t v)
{
	int i, b;

	if (!v) return 0;
	for (i = 0; i < 8; i++) {
		b = (int)((v >> (i * 8)) & 0xff);
		if (b != 0 && (b < 0x20 || b > 0x7e)) return 0;
	}
	return 1;
}

/* Is `addr` inside one of the target's mapped EXECUTABLE ranges?
 *
 * Built once from /proc/<tgid>/maps. A return address is either code or it is nothing;
 * an address in the heap, on the stack, or in no mapping at all is not a return
 * address whatever else it looks like.
 *
 * The list is small -- a few dozen executable mappings on this target -- so a linear
 * scan is fine and avoids a dependency on a sorted structure for what is one lookup per
 * frame inside a trap window.
 */
struct execmap {
	uint64_t lo, hi;
	char path[128];
};

#define MAXEXEC 64
static struct execmap g_exec[MAXEXEC];
static int g_nexec = 0;

/* Every mapping, not just the executable ones.
 *
 * Needed because a CHASE asks the opposite question: not "is this code" but "does this
 * point at anything the process owns". A register value that lands in a mapped rw range
 * is a plausible pointer; one that lands in nothing is not, and dereferencing it would
 * be a wild read inside a trap window on a render thread.
 *
 * Sized for the real target, which has ~4000 mappings. An entry is 16 bytes, so the
 * table is ~64 KB of static data -- cheap, and it avoids both a dynamic allocation and
 * a sort inside the window.
 */
#define MAXMAP 4096
static struct { uint64_t lo, hi; } g_all[MAXMAP];
static int g_nall = 0;

static int is_mapped(uint64_t addr)
{
	int i;
	for (i = 0; i < g_nall; i++)
		if (addr >= g_all[i].lo && addr < g_all[i].hi) return 1;
	return 0;
}

static void load_execmap(int tgid)
{
	char path[64], line[512];
	FILE *f;

	g_nexec = 0;
	g_nall = 0;
	snprintf(path, sizeof path, "/proc/%d/maps", tgid);
	f = fopen(path, "r");
	if (!f) return;

	while (fgets(line, sizeof line, f)) {
		unsigned long long lo, hi;
		char perms[8], p[128];
		int n;

		/* lo-hi perms ... path */
		p[0] = 0;
		n = sscanf(line, "%llx-%llx %7s %*s %*s %*s %127[^\n]",
			   &lo, &hi, perms, p);
		if (n < 3) continue;

		if (g_nall < MAXMAP) {
			g_all[g_nall].lo = (uint64_t)lo;
			g_all[g_nall].hi = (uint64_t)hi;
			g_nall++;
		}
		if (perms[2] != 'x') continue;          /* r-x: the execute bit */
		if (g_nexec >= MAXEXEC) continue;

		g_exec[g_nexec].lo = (uint64_t)lo;
		g_exec[g_nexec].hi = (uint64_t)hi;
		if (n >= 4) {
			size_t k;
			for (k = 0; k < sizeof g_exec[0].path - 1 && p[k]; k++)
				g_exec[g_nexec].path[k] = p[k];
			g_exec[g_nexec].path[k] = 0;
		} else {
			g_exec[g_nexec].path[0] = 0;
		}
		g_nexec++;
	}
	fclose(f);
}

static int is_exec(uint64_t addr)
{
	int i;
	for (i = 0; i < g_nexec; i++)
		if (addr >= g_exec[i].lo && addr < g_exec[i].hi) return 1;
	return 0;
}

/* ------------------------------------------------------------------ ptr chase
 *
 * WHY THIS IS DEVICE-SIDE AND NOT A HOST LOOP. A hardware breakpoint does not stop the
 * thread -- the kernel eats the exception and execution continues. rdbt already proved
 * that the walk has to happen inside the window, and the same argument applies with more
 * force here: x1 pointed at a ball struct at the instant of the trap, and by the time a
 * host-side reader dereferenced it the struct belonged to the NEXT frame. Doing this
 * host-side costs one adb round trip per read and reads the wrong thing; doing it here
 * costs a pread.
 *
 * WHY IT IS BOUNDED, WHICH IS THE PART THAT MATTERS. This runs on a thread that is also
 * the game's render thread, inside a trap, on every sample. An unbounded chase is how a
 * read-only probe becomes a stall, and a stall there is what killed the process in an
 * earlier GL-mutex teardown. Three limits, all fixed at compile time:
 *
 *     MAXCHASE   specs per trap          MAXFIELDS  fields per spec
 *     MAXBYTES   bytes read per trap     n_chase    traps that chase at all
 *
 * n_chase defaults to 1: one snapshot of the pointed-at data is usually the question,
 * and a chase on every one of ~700 traps per second would cost more than it is worth.
 *
 * A register is only chased if its value is MAPPED. That single test is what keeps this
 * a read of the process's own data rather than a wild read of arbitrary memory.
 *
 * usage: chase=<reg>:<off>=<type>[,<off>=<type>...][@via=<off>]
 *   type: u8 u32 u64 f32 f64
 *   @via=<off>  follow the pointer stored at <off> and read the same offsets from it
 *
 * e.g.  chase=x1:0x10=f64,0x20=f64,0x30=f64,0x38=f64      the ball struct
 *       chase=x19:0x0=u64@via=0x8                           a pointer field, then its target
 */
#define MAXCHASE 8
#define MAXFIELDS 16
#define MAXBYTES 512

enum { T_U8, T_U32, T_U64, T_F32, T_F64 };

struct chasefield {
	uint64_t off;
	int type;
};

struct chasedef {
	int reg;            /* the register NUMBER, as written in the spec */
	int slot;           /* where that register sits in got[], or -1 if not captured */
	int nfields;
	struct chasefield f[MAXFIELDS];
	int via_off;        /* -1 when there is no second level */
};

static struct chasedef g_chase[MAXCHASE];
static int g_nchase = 0;

static int type_of(const char *s)
{
	if (!strcmp(s, "u8"))  return T_U8;
	if (!strcmp(s, "u32")) return T_U32;
	if (!strcmp(s, "u64")) return T_U64;
	if (!strcmp(s, "f32")) return T_F32;
	if (!strcmp(s, "f64")) return T_F64;
	return -1;
}

/* Parse one "reg:off=type,off=type[@via=off]" spec. Returns 0 on success. */
static int parse_chase(const char *spec, struct chasedef *out)
{
	char buf[512], *p, *save;
	int reg;

	memset(out, 0, sizeof *out);
	out->via_off = -1;
	out->slot = -1;          /* resolved once the mask is known, in bind_chase_slots */
	if (strlen(spec) >= sizeof buf) return -1;
	strcpy(buf, spec);

	p = strtok_r(buf, ":", &save);
	if (!p || p[0] != 'x') return -1;
	reg = atoi(p + 1);
	if (reg < 0 || reg > 30) return -1;
	out->reg = reg;

	p = strtok_r(NULL, "", &save);
	if (!p) return -1;

	{
		char *tok, *tsave;
		for (tok = strtok_r(p, ",", &tsave); tok;
		     tok = strtok_r(NULL, ",", &tsave)) {
			char *eq, *at;
			int t;

			if (out->nfields >= MAXFIELDS) return -1;

			/* the optional @via=<off> rides on the last field */
			at = strstr(tok, "@via=");
			if (at) {
				out->via_off = (int)strtoul(at + 5, NULL, 0);
				*at = 0;
			}
			eq = strchr(tok, '=');
			if (!eq) return -1;
			*eq = 0;
			t = type_of(eq + 1);
			if (t < 0) return -1;
			out->f[out->nfields].off = strtoul(tok, NULL, 0);
			out->f[out->nfields].type = t;
			out->nfields++;
		}
	}
	return out->nfields > 0 ? 0 : -1;
}

static int parse_chase_all(const char *spec)
{
	char buf[512], *p, *save;

	g_nchase = 0;
	if (strlen(spec) >= sizeof buf) return -1;
	strcpy(buf, spec);

	/* SPACE is the separator, and it is not a stylistic choice.
	 *
	 * This program is reached through `adb shell`, so the spec arrives as part of a
	 * shell command line. ';' is a COMMAND SEPARATOR there: a two-spec chase joined with
	 * ';' was split by the shell before rdbt ever saw it, rdbt parsed one spec, and the
	 * second register was silently never chased. Nothing errored -- the run reported a
	 * successful chase of the wrong thing, which is the worst outcome available.
	 *
	 * A space cannot occur inside a spec (reg, offsets, types and @via are all
	 * space-free), so splitting on it is unambiguous. ';' is still accepted below, for
	 * anyone invoking this directly rather than through a shell.
	 */
	for (p = strtok_r(buf, " ", &save); p; p = strtok_r(NULL, " ", &save)) {
		if (g_nchase >= MAXCHASE) break;
		{
			char *semi = strchr(p, ';');
			if (semi) {
				/* Direct invocation with ';' -- take them one at a time. */
				*semi = 0;
				if (parse_chase(p, &g_chase[g_nchase]) == 0) g_nchase++;
				if (parse_chase(semi + 1, &g_chase[g_nchase]) == 0) g_nchase++;
				continue;
			}
		}
		if (parse_chase(p, &g_chase[g_nchase]) == 0)
			g_nchase++;
		else
			fprintf(stderr, "chase: ignoring unparsable spec \"%s\"\n", p);
	}
	return g_nchase > 0 ? 0 : -1;
}

/* Resolve each spec's register number to a SLOT in got[], using the same mask the
 * samples were decoded with.
 *
 * Called once, after the mask is parsed. Doing it per trap would be correct but silly --
 * the mask does not change during a run -- and doing it in parse_chase would mean
 * parse_chase needs the mask, which it is called before.
 */
static void bind_chase_slots(uint64_t mask)
{
	int i;
	for (i = 0; i < g_nchase; i++)
		g_chase[i].slot = slot_of(mask, g_chase[i].reg);
}

/* How many bytes a chased field of this type occupies.
 *
 * ONE function, used by BOTH levels of a chase.  The two levels each had their own
 * width expression, and they disagreed: the first level knew a u8 is one byte, and
 * the second level thought everything that is not a double or a u64 is four bytes
 * wide.  So a u8 chased through a pointer came back with three bytes of whatever
 * followed it in the struct, and the value was not the field at all.
 *
 * The two levels print DIFFERENT SHAPES -- the first prints the decoded number with
 * its type, the second prints the raw bytes -- so a difference in the output cannot
 * show you that the width differed.  That is what made it worth folding into one
 * function: the output no longer has to be trusted to agree with itself.
 */
static int chase_width(int type)
{
	if (type == T_F64 || type == T_U64) return 8;
	if (type == T_F32 || type == T_U32) return 4;
	return 1;
}

/* Read and print one spec's fields. Returns bytes read, so the caller can enforce the
 * per-trap cap rather than trusting the spec to be small. */
static int do_chase_spec(int memfd, const struct chasedef *c, uint64_t got[])
{
	uint64_t base;
	int i, spent = 0;

	/* SLOT, NOT REGISTER NUMBER. got[] is filled positionally -- slot k is the k-th set
	 * bit of the mask, in increasing bit order -- so got[8] is the NINTH captured
	 * register, not x8. Indexing by register number silently reads the wrong slot, or
	 * past the end, and the symptom is "the register is zero" for a register that is
	 * demonstrably non-zero in the very same sample line. That is exactly what happened:
	 * x8 read 0x561c651c68 next to the chase line saying it was zero.
	 *
	 * slot_of() computes the position from the same mask the samples were decoded with,
	 * so the two cannot drift apart. */
	base = (c->slot >= 0) ? got[c->slot] : 0;

	/* A register that is zero, or that points outside everything the process owns, is
	 * refused -- but it is SAYED so. Returning silently made a chase of a zero register
	 * look identical to a chase that never ran, which is the same class of failure this
	 * project keeps hitting: a plausible empty result read as "nothing there" rather
	 * than "nothing was read". */
	if (!base) {
		printf("\n  chase x%d -- register is zero, nothing to follow", c->reg);
		fflush(stdout);
		return 0;
	}

	/* Only chase something the process actually owns. This is the check that makes the
	 * rest of this safe to run on a render thread. */
	if (!is_mapped(base)) {
		printf("\n  chase x%d = %#lx -- not mapped, not followed",
		       c->reg, (unsigned long)base);
		fflush(stdout);
		return 0;
	}

	printf("\n  chase x%d = %#lx", c->reg, (unsigned long)base);

	for (i = 0; i < c->nfields; i++) {
		uint64_t off = c->f[i].off, raw = 0;
		int width = chase_width(c->f[i].type);

		if (spent + width > MAXBYTES) {
			printf("\n    (stopped: would exceed the %d byte per-trap cap)",
			       MAXBYTES);
			break;
		}
		if (pread(memfd, &raw, (size_t)width, (off_t)(base + off)) != width)
			continue;
		spent += width;

		switch (c->f[i].type) {
		case T_F64: {
			double d;
			memcpy(&d, &raw, 8);
			printf("\n    +%#llx f64 %.6f", (unsigned long long)off, d);
			break;
		}
		case T_F32: {
			float f;
			memcpy(&f, &raw, 4);
			printf("\n    +%#llx f32 %.6f", (unsigned long long)off, f);
			break;
		}
		case T_U32:
			printf("\n    +%#llx u32 %lu", (unsigned long long)off,
			       (unsigned long)(raw & 0xffffffff));
			break;
		case T_U8:
			printf("\n    +%#llx u8  %lu", (unsigned long long)off,
			       (unsigned long)(raw & 0xff));
			break;
		default:
			printf("\n    +%#llx u64 %#lx", (unsigned long long)off,
			       (unsigned long)raw);
			break;
		}
	}

	/* Second level: follow a pointer stored in the struct. Same mapped check, same
	 * budget -- the cap is per trap, not per level, so a two-level chase cannot cost
	 * more than one. */
	if (c->via_off >= 0) {
		uint64_t p = 0;
		if (pread(memfd, &p, 8, (off_t)(base + c->via_off)) == 8 && p &&
		    is_mapped(p)) {
			printf("\n    via +%#x -> %#lx", c->via_off, (unsigned long)p);
			for (i = 0; i < c->nfields; i++) {
				uint64_t off = c->f[i].off, raw = 0;
				/* THE SAME WIDTH EXPRESSION AS THE FIRST LEVEL.
				 *
				 * This one said "(f64 || u64) ? 8 : 4", while the first level
				 * said "(f64 || u64) ? 8 : (f32 || u32) ? 4 : 1".  So a u8 was
				 * read as ONE byte at the first level and as FOUR at the
				 * second, and the value at the second level carried three
				 * bytes of whatever followed it in the struct:
				 *
				 *     the field is the single byte 0xc8
				 *     the via level printed 0xccbbaa00
				 *
				 * A u8 through a pointer was therefore not a wrong value --
				 * it was a value from somewhere else entirely, and the
				 * difference between the two levels is invisible in the
				 * output.  ONE width function, used by both levels, so
				 * they cannot drift apart again. */
				int width = chase_width(c->f[i].type);
				if (spent + width > MAXBYTES) break;
				if (pread(memfd, &raw, (size_t)width,
					  (off_t)(p + off)) != width) continue;
				spent += width;
				printf("\n      +%#llx %#lx", (unsigned long long)off,
				       (unsigned long)raw);
			}
		}
	}
	fflush(stdout);
	return spent;
}

static void do_chase(int memfd, uint64_t got[])
{
	int i;
	if (memfd < 0 || g_nchase == 0) return;
	for (i = 0; i < g_nchase; i++)
		do_chase_spec(memfd, &g_chase[i], got);
}

/* Arm the exit breakpoint, program it, and read x0 from it -- all inside the same
 * trap window.
 *
 * This closes the race the Python-side ExitHook could never win. The Python version did
 * phase 1, returned to the host, slept, then armed phase 2 -- a 10+ second round trip for
 * a window that is ~1.5 ms. The caller had already returned by the time the second arming
 * landed, so every capture on a hot loop reported missed=True.
 *
 * Here, phase 2 is armed immediately after the walk, in the same iteration. The second
 * perf_event_open costs microseconds, not a round trip, so the exit breakpoint is
 * programed before the caller can possibly have resumed.
 *
 * `skip` chooses which frame's return address to arm at. 0 is the DIRECT caller, whose
 * [x29+8] is the instruction that caller resumes at -- where the hooked function's result
 * lands. 1 steps past it -- needed for the main() -> __libc_start_main pattern, where
 * main is entered via the C runtime and frame 0's return address belongs to libc.
 *
 * The exit event reads x0 (the return value) from the same ring layout as the entry event:
 * ip(8) + tid(8) + regs_mask(8) + x0(8), because sample_regs_user = 0x3 captures just x0.
 */
/* Arm the exit at the caller's resume address and read x0 there.
 *
 * TWO SOURCES FOR ret_addr, and the direct one is tried first because it is exact:
 *
 *   lr  = the link register at the trap. The caller saved it, and it IS the address
 *         execution resumes at when the function returns. No chain, no walking, and
 *         no dependence on the callee having kept a standard frame.
 *   fp  = the frame chain, used when lr was not captured. Correct for an ordinary
 *         caller but it walks CALLER frames, and a caller that adjusts its own frame
 *         pointer (`add x29, sp, #N`, which -O0 does) is not a frame record at [x29]:
 *         the walk then returns a STACK address, which is rejected as "not code" and
 *         the exit silently never fires.
 *
 * That is not hypothetical: run_exit adjusts x29 and the walk produced
 * [x29+8] = 0x7fedb48a98 while x30 held btshape+0x1b2c, the real resume point. Same
 * trap, same instant, one of them is the answer and only one of them is code.
 *
 * `skip` applies only to the chain path, where it exists because a C main() is reached
 * through __libc_start_main and frame 0 then belongs to libc.
 */
static void arm_and_read_exit(int memfd, uint64_t fp, uint64_t lr, int skip,
                              int tgid, int have_lr)
{
	struct attr a;
	unsigned char *em;
	int fd, i, frame = 0;
	uint64_t ret_addr = 0;

	if (have_lr && lr) {
		ret_addr = lr;
	} else {
		/* Walk to frame `skip` and take its return address */
		while (fp && frame <= skip) {
			uint64_t next_fp = 0, ret = 0;
			if (pread(memfd, &next_fp, 8, (off_t)fp) != 8) break;
			if (pread(memfd, &ret, 8, (off_t)(fp + 8)) != 8) break;
			if (frame == skip) { ret_addr = ret; break; }
			if (next_fp <= fp) break;
			fp = next_fp;
			frame++;
		}
	}

	if (!ret_addr) {
		printf("\n  exit: no return address (lr=%#lx, chain frame %d)",
		       (unsigned long)lr, skip);
		return;
	}
	fprintf(stderr, "  exit: arming at %#lx%s\n", (unsigned long)ret_addr,
	        have_lr ? " (from lr)" : " (from the frame chain)");

	/* Arm at ret_addr and capture x0 */
	memset(&a, 0, sizeof a);
	a.type = PERF_TYPE_BREAKPOINT;
	a.size = 136;
	a.bp_addr = ret_addr;
	a.bp_len = 8; a.bp_type = BP_X;
	a.sample_period = 1;
	a.sample_type = S_IP | S_TID | S_REGS_USER;
	a.sample_regs_user = 0x3;          /* x0 only -- the return value */
	a.flags = F_DISABLED | F_EXCL_KERNEL | F_EXCL_HV;

	fd = (int)syscall(__NR_perf_event_open, &a, tgid, -1, -1, 0);
	if (fd < 0) {
		fprintf(stderr, "exit arm: perf_event_open: %s\n", strerror(errno));
		return;
	}

	ioctl(fd, 0x2403, 0);
	ioctl(fd, 0x2400, 0);

	em = mmap(NULL, MAPLEN, PROT_READ, MAP_SHARED, fd, 0);
	if (em == MAP_FAILED) {
		ioctl(fd, 0x2401, 0);
		close(fd);
		fprintf(stderr, "exit arm: mmap: %s\n", strerror(errno));
		return;
	}

	/* Poll for the exit to fire -- bounded so a missed exit cannot hang the probe.
	 * The FIRST check is immediate: the whole point of arming here is that the caller
	 * is about to resume, and on a 700 Hz function it resumes in ~1.5 ms. Sleeping
	 * before the first check threw that window away and turned a working arm into a
	 * guaranteed miss. After that the polls back off, because by then the return
	 * either has happened or never will.
	 *
	 * WATCH THE RING'S OWN head, never a read() count. read(fd, &cnt, 8) CONSUMES the
	 * records it counts: after one, head and tail are both back to 0 and the mmap
	 * shows an empty ring. A probe that counted first and then tried to decode saw
	 * count=1 followed by head=0 and concluded -- correctly, from the evidence it
	 * had -- that the event had not fired. The main event in this same file polls
	 * head/tail from the mmap for exactly this reason; the exit arm does the same. */
	for (i = 0; i < 400; i++) {      /* immediate + 399 * 5ms ~= 2s ceiling */
		uint64_t doff, dsize, rtail, rhead, off;

		if (i) usleep(5000);
		rhead = H(em, OFF_HEAD);
		rtail = H(em, OFF_TAIL);
		if (rhead <= rtail) continue;

		doff  = H(em, OFF_OFF);
		dsize = H(em, OFF_SZ);
		if (!doff || !dsize || doff + dsize > MAPLEN) {
			fprintf(stderr, "\n  exit: ring layout off=%#lx size=%#lx is unusable",
			       (unsigned long)doff, (unsigned long)dsize);
			break;
		}
		if (rhead > dsize) rhead = dsize;         /* wrapped; scan the live tail */

		/* From the TAIL, not from 0: offset 0 is uninitialised space whose first
		 * word fails the size check, and the scan then breaks having found nothing
		 * -- indistinguishable from an event that never fired. */
		for (off = rtail; off < rhead; ) {
			unsigned rt, rs;

			/* The record HEADER needs 8 bytes and the widest body read below is
			 * the LOST record's 24. `off < rhead` is not enough: rhead is
			 * clamped to dsize above, so a record starting a few bytes before
			 * the end of the ring passes that test and the body read runs
			 * past the ring into whatever follows the mapping.
			 *
			 * A record that does not fit whole is not a record -- the kernel
			 * will not have written one there -- so stopping is correct, and
			 * stopping is also the only thing that is safe. */
			if (off + 24 > dsize) break;

			memcpy(&rt, em + doff + off, 4);
			memcpy(&rs, em + doff + off + 6, 2);
			rs &= 0xffff;
			if (rs < 24 || rs > 4096) break;
			if (off + rs > dsize) break;      /* the record runs off the end */
			if (rt == REC_LOST) {
				/* The kernel dropped records and said so. Counted here
				 * because in the default mode it is the ONLY signal that
				 * the sample set is incomplete -- nothing else in the
				 * output differs from a run that genuinely saw fewer
				 * events. Layout: header(8) + id(8) + lost(8). */
				uint64_t id, lost;
				memcpy(&id, em + doff + off + 8, 8);
				memcpy(&lost, em + doff + off + 16, 8);
				(void)id;
				g_lost += lost;
			} else if (rt == REC_SAMPLE) {
				uint64_t x0 = 0;
				/* Layout, from the record header at +0:
				 *   +0  type(4) misc(2) size(2)
				 *   +8  ip (8)
				 *   +16 pid (4) + tid (4)          [PERF_SAMPLE_TID]
				 *   +24 regs_mask (8)
				 *   +32 the captured registers, x0 first
				 * so x0 is at +32, matching the main decode in this file and its
				 * bound check `p + 24 + 8*nslot`. Reading +24 returned regs_mask
				 * instead, which came back as a small constant (0x2) that reads
				 * exactly like a plausible return value -- which is how a wrong
				 * offset passed as a finding. */
				memcpy(&x0, em + doff + off + 32, 8);
				printf("\n  exit: x0=%#lx (from frame %d at %#lx)",
				       (unsigned long)x0, skip, (unsigned long)ret_addr);
				fflush(stdout);
				munmap(em, MAPLEN);
				ioctl(fd, 0x2401, 0);
				close(fd);
				return;
			}
			off += rs;
		}
	}
	munmap(em, MAPLEN);
	ioctl(fd, 0x2401, 0);
	close(fd);
	printf("\n  exit: armed at %#lx but did not fire (caller already returned)",
	       (unsigned long)ret_addr);
}

/* Walk the x29 frame chain.
 *
 * On arm64 each frame is:
 *     [x29]     = the caller's frame pointer
 *     [x29 + 8] = the caller's link register, i.e. the return address
 *
 * FOUR stops, each for a reason, because a broken chain must end the walk rather than
 * run off reading arbitrary memory:
 *     - an unmapped frame (pread fails): the chain went past the stack
 *     - a return address that is not code: it is not a return address. The frame is
 *       printed as REJECTED rather than presented as data, because a plausible-looking
 *       bogus frame is worse than no frame -- it is what let "01234567" through eight
 *       runs without objection.
 *     - next_fp <= fp: a cycle, or a frame that grew downward is not how this chain
 *       goes. Either way following it would loop forever.
 *     - depth exhausted: there is no end to the stack in a thread this deep
 *
 * Prints "  frame N: fp=... ret=..." per frame, which the Python side parses. A
 * rejected frame prints "  frame N: REJECTED ret=... (not code)" so the parser can
 * tell a truncated chain from a validated one.
 */
static int walk_frames(int memfd, uint64_t fp, int depth)
{
	int frame = 0;
	while (fp && frame < depth) {
		uint64_t next_fp = 0, ret = 0;

		if (pread(memfd, &next_fp, 8, (off_t)fp) != 8) {
			fprintf(stderr, "\n  frame %d: pread([fp] at %#lx) failed: %s",
			        frame, (unsigned long)fp, strerror(errno));
			break;
		}
		if (pread(memfd, &ret, 8, (off_t)(fp + 8)) != 8) {
			fprintf(stderr, "\n  frame %d: pread([fp+8] at %#lx) failed: %s",
			        frame, (unsigned long)(fp + 8), strerror(errno));
			break;
		}

		if (looks_like_text(ret) || (g_nexec && !is_exec(ret))) {
			printf("\n  frame %d: REJECTED fp=%#lx ret=%#lx (%s)", frame,
			       (unsigned long)fp, (unsigned long)ret,
			       looks_like_text(ret) ? "printable ASCII, not code"
					                    : "not in a mapped executable range");
			fflush(stdout);
			break;            /* the chain is not trustworthy past here */
		}

		printf("\n  frame %d: fp=%#lx ret=%#lx", frame,
		       (unsigned long)fp, (unsigned long)ret);
		fflush(stdout);

		if (next_fp <= fp) break;      /* cycle, or not a stack chain */
		fp = next_fp;
		frame++;
	}
	return frame;
}

int main(int argc, char **argv)
{
	struct attr a;
	unsigned char *m;
	uint64_t doff, dsize, dend, head, regs, tail;
	uint64_t nslot;
	int fd, memfd = -1, i, maxs = 20, nshown = 0, nwant = 8, depth = 16, fp_slot;
	int lr_slot = -1;                 /* x30's slot, or -1 when not captured */
		int n_chase = 1;                 /* traps that chase; 1 unless asked otherwise */
	int want_exit = 0;               /* arm a second breakpoint at the caller's return */
	int n_exit = 1;                  /* how many traps arm an exit */
	int exit_skip = 0;               /* which frame's return address to use */
	int tgid;                        /* tid -> tgid, for /proc/<tgid>/mem and the exit
	                                 * arm. Hoisted out of the block below because the
	                                 * exit breakpoint is armed from the trap loop, which
	                                 * is outside that block. */

	signal(SIGTRAP, SIG_IGN);
	if (argc < 3) {
		fprintf(stderr, "usage: rdbt <tid> <addr_hex> [regs_hex_mask] "
		                "[max_secs] [n_want] [depth] [chase_spec] [n_chase] "
		                "[want_exit] [n_exit] [exit_skip]\n"
		                "\n"
		                "  chase_spec: space-separated, each <reg>:<off>=<type>[,...]\n"
		                "     type: u8 u32 u64 f32 f64      @via=<off> follows a pointer\n"
		                "     e.g. x1:0x10=f64,0x20=f64,0x30=f64,0x38=f64\n"
		                "\n"
		                "  want_exit=1 arms a second breakpoint at the caller's return\n"
		                "  address and reads x0 there, all inside the same trap window.\n"
		                "  n_exit caps how many traps do it; exit_skip picks the frame.\n");
		return 2;
	}
	/* default x0,x1,x19,x29,x30,sp -- sp is bit 31, LR is bit 30, FP is bit 29 */
	regs = (argc > 3) ? strtoull(argv[3], NULL, 16) : 0xe0080003ULL;
	if (argc > 4) maxs = atoi(argv[4]);
	if (argc > 5) nwant = atoi(argv[5]);
	if (argc > 6) depth = atoi(argv[6]);
	if (argc > 7) {
		if (parse_chase_all(argv[7]) != 0) {
			fprintf(stderr, "chase: no usable spec in \"%s\"; "
			        "continuing without one\n", argv[7]);
		}
		/* Now that the mask is known, map each spec's register NUMBER to the slot it
		 * occupies in the decoded samples. Until this runs, slot is -1 and the chase
		 * would read nothing -- reporting "register is zero" for a register the same
		 * output line shows as populated. */
		bind_chase_slots(regs);
		for (i = 0; i < g_nchase; i++)
			if (g_chase[i].slot < 0)
				fprintf(stderr, "chase: x%d is not in the register mask "
				        "%#llx, so it cannot be chased\n",
				        g_chase[i].reg, (unsigned long long)regs);
	}
		if (argc > 8) n_chase = atoi(argv[8]);
	if (argc > 9) { want_exit = atoi(argv[9]); n_exit = 1; exit_skip = 0; }
	if (argc > 10) n_exit = atoi(argv[10]);
	if (argc > 11) exit_skip = atoi(argv[11]);
	if (n_exit < 0) n_exit = 0;
	/* n_exit counts TRAPS that arm an exit; it is a different thing from n_chase,
	 * which counts traps that chase a struct. Clamping one to the other made an
	 * exit-only run -- chase slots filled with '' and 0 -- silently arm nothing,
	 * and zero traps is indistinguishable from a target that is not running.
	 * The real ceiling is nwant: you cannot take more exits than samples. */
	if (n_exit > nwant) n_exit = nwant;
	if (exit_skip < 0) exit_skip = 0;
	if (nwant > 8) nwant = 8;              /* the ring walk below stops at 8 anyway */
	if (maxs < 1) maxs = 1;
	if (depth < 1) depth = 1;
	if (depth > 64) depth = 64;
	if (n_chase < 0) n_chase = 0;
	if (n_chase > nwant) n_chase = nwant;
	nslot = (uint64_t)popcnt(regs);

	/* x29 is required. Without it there is nothing to walk, and saying so here beats
	 * printing a chain that is really some other register. */
	fp_slot = slot_of(regs, 29);
	if (fp_slot < 0) {
		fprintf(stderr, "the register mask %#llx does not include x29 (bit 29), so "
		        "there is no frame pointer to walk\n", (unsigned long long)regs);
		return 2;
	}
	/* x30 is OPTIONAL and, when present, preferred: it is the caller's resume address
	 * exactly, where the chain is a reconstruction. -1 means "not captured", which is
	 * not the same as 0 -- a captured lr of 0 is a real (if useless) value. */
	lr_slot = slot_of(regs, 30);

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
		char path[64];
		tgid = tgid_of(atoi(argv[1]));
		if (tgid > 0) {
			snprintf(path, sizeof path, "/proc/%d/mem", tgid);
			memfd = open(path, O_RDONLY);
		}
		if (memfd < 0)
			fprintf(stderr, "note: cannot open /proc/%d/mem (%s); registers will be "
			        "captured but no frame chain\n", tgid > 0 ? tgid : 0,
			        strerror(errno));
		else {
			/* The executable map, for the frame validity check. Read HERE rather
			 * than at startup so it describes the process as it is when the thread
			 * is already running -- a library can be mapped between the two. */
			load_execmap(tgid);
			fprintf(stderr, "frame walk: pid %d, %d executable region%s, "
			        "%d mapping%s total\n",
			        tgid, g_nexec, g_nexec == 1 ? "" : "s",
			        g_nall, g_nall == 1 ? "" : "s");
			if (g_nchase)
				fprintf(stderr, "chase: %d spec(s), first %d trap%s, "
				        "cap %d bytes/trap%s\n",
				        g_nchase, n_chase, n_chase == 1 ? "" : "s", MAXBYTES,
				        want_exit ? ", exit armed" : "");
		}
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
		rmb();
		tail = H(m, OFF_TAIL);
		if (head == tail) { printf("."); fflush(stdout); continue; }
		/* head < tail is NORMAL after a wrap: data_head counts up forever and
		 * data_tail is where the consumer got to, so the consumer can be behind
		 * across the wrap point. `head - tail` on unsigned values is then a huge
		 * number, which would make both the lap count nonsense and
		 * `tail = head - dsize` put the tail outside the ring entirely. The span
		 * is computed with the wrap already accounted for, and the head is taken
		 * modulo the ring size because the data area is a ring, not a line. */
		{
			uint64_t span = (head > tail) ? (head - tail)
			                              : (head + dsize - tail);
			if (span > dsize) {
				g_lapped += span - dsize;
				tail = (head > dsize) ? (head - dsize) : 0;
			}
			head %= dsize;
			if (tail > head) {
				/* Live range straddles the wrap; the single-pass loop below cannot
				 * express that, so the gap is reported rather than read from the
				 * wrong place. */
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
				if (nshown <= nwant && memfd >= 0) {
					walk_frames(memfd, got[fp_slot], depth);
					/* The chase shares the window with the walk for
					 * the same reason: the thread has moved on
					 * by the time anything could read it
					 * host-side. Ordered after the walk so a
					 * deep chase cannot delay the chain. */
					if (nshown <= n_chase)
						do_chase(memfd, got);
					/* Arm the exit BEFORE the entry is disarmed below.
					 * The entry is still live here -- DISABLE happens after
					 * this loop iteration -- so the exit breakpoint is
					 * already programmed when the caller resumes. That
					 * ordering is the whole point: a hot loop resumes ~1.5
					 * ms after the entry trap and any later arming is
					 * guaranteed to be too late. */
					if (want_exit && nshown <= n_exit)
						arm_and_read_exit(memfd, got[fp_slot],
						                  got[lr_slot], exit_skip, tgid,
						                  lr_slot >= 0);
				}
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