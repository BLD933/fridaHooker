/* btvia — a struct with a POINTER FIELD, for testing the chase's second level.
 *
 * The `@via=` machinery follows a pointer stored inside the chased struct: rdbt reads a
 * pointer at `via_off`, checks it is mapped, and prints the fields at that address. The
 * device prints that second level as
 *
 *     "\n      +%#llx %#lx"
 *
 * -- offset and the RAW BYTES, with NO TYPE TOKEN, because the second level prints
 * bytes rather than a decoded number. The first level prints
 *
 *     "\n    +%#llx <type> <value>"
 *
 * with the type. So the two levels are DIFFERENT SHAPES, and a parser that demands a
 * type token at both matches the first and drops the second.
 *
 * None of the existing fixtures can exercise this: btshape's struct has no pointer
 * field at all, and btgated's `sink` is a plain `unsigned long` with no struct to
 * point at. So this fixture exists to make the second level reachable.
 *
 * The struct is laid out so that:
 *   +0x00  magic       0x56414942 ("BIAV") -- the validator's whole basis
 *   +0x08  inner       a POINTER to the inner struct
 *   +0x10  tag        a u32
 *   +0x14  weight      a u32 = 200 -- the device prints u32 in DECIMAL
 *   +0x18  small       a u8  = 200 -- the device prints u8  in DECIMAL
 *   +0x20  ratio      an f64
 *
 * and the INNER struct is:
 *   +0x00  magic       0x4E4E4552 ("RNNE") -- the second level's own marker
 *   +0x08  value       a u64
 *   +0x10  weight      a u32
 *
 * The inner magic is what proves the second level was actually followed: it is at
 * offset +0 of the inner struct, and a value that has to be checked rather than
 * inferred.
 *
 * THE 200s ARE THE POINT.  The device prints a u32 and a u8 in DECIMAL, and a parser
 * that takes the value's base from the OFFSET's "0x" prefix -- which is always there,
 * because the offset is printed with "%#llx" -- reads 200 as 512.  200 is the value
 * that distinguishes the two bases, so both the outer struct's weight and small carry
 * it, and the inner struct's weight carries it at the via level as the raw bytes
 * 0xc8.
 *
 * The loop keeps the OUTER struct in a register for its whole duration, so arming at
 * the dereference finds the pointer live at every iteration -- the same lesson
 * btshape taught: arm where the register is USED, not where it is reloaded.
 *
 * It also returns ZERO from a function, for the exit capture: rdbt prints the return
 * value with "%#lx", which gives "0" and NOT "0x0", so a parser that demands the
 * "0x" prefix never sees a zero return at all -- and a function that returned zero
 * reads as "the device reported no exit sample".
 *
 * Read-only apart from its own memory.
 */
#include <fcntl.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct inner {
	unsigned int magic;        /* 0x4E4E4552 ("RNNE") */
	unsigned int pad;
	unsigned long long value;  /* 0x1234 */
	unsigned int weight;       /* 200 -- printed in DECIMAL by the device */
	unsigned char small;       /* 200 -- a u8, with NON-ZERO BYTES AFTER IT */
	unsigned char dirt[3];     /* 0xaa 0xbb 0xcc -- see the note below */
};

struct outer {
	unsigned int magic;        /* 0x56414942 ("BIAV") */
	unsigned int pad;
	struct inner *inner;       /* the POINTER the second level follows */
	unsigned int tag;          /* 7 */
	unsigned int weight;       /* 200 -- DECIMAL on the device */
	unsigned int small;        /* 200 -- DECIMAL on the device */
	double ratio;              /* 0.5 */
};

static volatile struct inner g_inner;
static volatile struct outer g_outer;

/* noinline, and the outer pointer arrives in x0 and is kept in x19 for the whole
 * loop, so a trap in here finds it in a register that is live throughout. */
__attribute__((noinline, used)) static void spin(void)
{
	struct outer *p = &g_outer;

	printf("LOOPFN %p\n", (void *)spin);
	printf("LOOPX19 %p\n", (void *)&p);
	fflush(stdout);

	for (;;) {
		p->tag++;
		usleep(200000);
	}
}

/* A function that RETURNS ZERO, for the exit capture.
 *
 * rdbt prints the return value with "%#lx", and "#" only adds the "0x" prefix when
 * the value is NON-ZERO.  So a zero return prints as "0", and a parser whose pattern
 * required the "0x" prefix never matched it -- and the function then read as "the
 * device reported no exit sample".  That is the same confusion a MISS has to be
 * protected from, in the opposite direction: a real zero must not read as a miss.
 *
 * The delay is load-bearing: a breakpoint is armed asynchronously relative to the
 * return it is meant to catch, and a function that returns instantly gives the arm
 * no window at all.
 */
__attribute__((noinline, used)) static unsigned long zero_ret(void)
{
	printf("ZERORET %p\n", (void *)zero_ret);
	fflush(stdout);
	usleep(400000);
	return 0;
}

/* The exit-capture path: gate, call zero_ret(), print what came back. */
__attribute__((noinline, used)) static int run_exit(void)
{
	unsigned long got;

	{
		unsigned long (*fn)(void) = zero_ret;
		got = fn();
	}
	printf("RETADDR %p\n", (void *)got);
	fflush(stdout);

	/* PARK, so the stack -- and the frame the exit was taken from -- stays alive
	 * long enough to be read.  Without it main returns, the process exits, and the
	 * frame walk gets ENOENT -- indistinguishable from a broken probe. */
	for (;;)
		usleep(200000);
}

int main(int argc, char **argv)
{
	const char *mode = argc > 1 ? argv[1] : "spin";
	int fd;
	char c;

	printf("VIA  %p\n", (void *)&g_outer);
	printf("INNER %p\n", (void *)&g_inner);
	printf("SIZE %zu\n", sizeof(struct outer));
	printf("OFFS outer.magic=%#zx outer.inner=%#zx outer.tag=%#zx outer.weight=%#zx "
	       "outer.small=%#zx outer.ratio=%#zx\n",
	       offsetof(struct outer, magic), offsetof(struct outer, inner),
	       offsetof(struct outer, tag), offsetof(struct outer, weight),
	       offsetof(struct outer, small), offsetof(struct outer, ratio));
	printf("INOFFS inner.magic=%#zx inner.value=%#zx inner.weight=%#zx "
	       "inner.small=%#zx\n",
	       offsetof(struct inner, magic), offsetof(struct inner, value),
	       offsetof(struct inner, weight), offsetof(struct inner, small));
	fflush(stdout);

	g_inner.magic = 0x4E4E4552u;
	g_inner.value = 0x1234ULL;
	g_inner.weight = 200u;
	g_inner.small = 200u;
	/* The bytes AFTER the u8, deliberately non-zero.  rdbt reads a u8 as ONE byte at
	 * the first level and as FOUR at the second -- the two levels have different width
	 * expressions, and the via level's says "everything that is not a double or a u64
	 * is four bytes wide".  So a u8 chased through a pointer comes back with three
	 * bytes of whatever is next to it in the struct, and the value is wrong.
	 *
	 * This is measured, not argued: the live run prints "+0x14 0xccbbaa00" where the
	 * field is the single byte 0xc8. */
	g_inner.dirt[0] = 0xaa;
	g_inner.dirt[1] = 0xbb;
	g_inner.dirt[2] = 0xcc;
	g_outer.magic = 0x56414942u;
	g_outer.inner = (struct inner *)&g_inner;
	g_outer.tag = 7u;
	g_outer.weight = 200u;
	g_outer.small = 200u;
	g_outer.ratio = 0.5;

	printf("SET outer.magic=%#x outer.tag=%u outer.weight=%u outer.small=%u "
	       "outer.ratio=%.3f inner.magic=%#x inner.value=%#llx inner.weight=%u\n",
	       g_outer.magic, g_outer.tag, g_outer.weight, g_outer.small, g_outer.ratio,
	       g_inner.magic, g_inner.value, g_inner.weight);
	fflush(stdout);

	/* GATED, for the same reason btshape and btgated are: a breakpoint only sees code
	 * that runs AFTER it is armed, so a one-shot path that is not gated cannot be
	 * caught. */
	fd = open("/data/local/tmp/btg", O_RDONLY);
	if (fd < 0) {
		printf("GATE  open failed\n");
		fflush(stdout);
		return 1;
	}
	if (read(fd, &c, 1) != 1) {
		printf("GATE  read failed\n");
		fflush(stdout);
		return 1;
	}
	close(fd);
	printf("GATE  released\n");
	fflush(stdout);

	{
		void (*fn)(void) = spin;
		if (!strcmp(mode, "exit"))
			return run_exit();
		if (!strcmp(mode, "spin"))
			fn();
	}
	return 0;
}
