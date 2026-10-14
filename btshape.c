/* btshape — a struct at a KNOWN address, for testing typed decoding.

The typed decode needs two things the game cannot supply on demand: a pointer that is
certainly a struct, and a validator that is certain to accept it. So this prints the
address of a struct it fills with known values, then loops forever while keeping that
pointer live in a callee-saved register.

The loop is in its OWN noinline function, for the same reason btgated's chain is: the
frame walk needs a real x29 chain, and a loop inlined into main would share main's frame
and read as a one-frame walk. And the loop keeps the struct pointer in x19 for the whole
loop, so arming at the loop head finds it in a register that is live at every iteration --
rather than arming at an instruction that executes once and has already gone by.

The struct's first field is a MAGIC value rather than a halfwidth, and the Python Struct
declares the same magic as its validator. A decode therefore either produces the field
set the program printed at startup -- checkable against real printed values, so a
plausible-but-wrong decode cannot pass -- or the validator refuses it and says why.

Deliberately unlike the ball: two leading u32s, an f64 pair, an f32, a trailing u64. A
decoder assuming the ball's field order, or handling only doubles, fails here.

Read-only apart from its own memory.
 */
#include <fcntl.h>
#include <stddef.h>
#include <stdio.h>
#include <unistd.h>

struct shape {
	unsigned int magic;      /* 0x53484150 ("SHAP") -- the validator's whole basis */
	unsigned int kind;
	double      a;
	double      b;
	float       ratio;
	unsigned long long counter;
};

static volatile struct shape g_shape;

/* noinline, and the struct pointer arrives in x0 and is kept in x19 for the whole loop,
 * so a trap anywhere in here finds the pointer in a register that is live throughout. */
__attribute__((noinline, used)) static void spin(void)
{
	struct shape *p = &g_shape;

	printf("LOOPFN %p\n", (void *)spin);
	printf("LOOPX19 %p\n", (void *)&p);
	fflush(stdout);

	for (;;) {
		p->counter++;
		usleep(200000);
	}
}

int main(void)
{
	printf("SHAPE  %p\n", (void *)&g_shape);
	printf("SIZE   %zu\n", sizeof(struct shape));
	/* PRINT THE OFFSETS. The compiler pads `ratio` from 4 to 8 to align the
	 * unsigned long long, so counter is at +0x20 and NOT +0x1c. A hand-computed
	 * layout read +0x1c and returned plausible-looking garbage -- which is precisely
	 * the failure this project keeps paying for. The target knows its own layout and
	 * says so, so the test never has to guess it. */
	printf("OFFS   magic=%#zx kind=%#zx a=%#zx b=%#zx ratio=%#zx counter=%#zx\n",
	       offsetof(struct shape, magic), offsetof(struct shape, kind),
	       offsetof(struct shape, a), offsetof(struct shape, b),
	       offsetof(struct shape, ratio), offsetof(struct shape, counter));
	fflush(stdout);

	g_shape.magic = 0x53484150u;
	g_shape.kind = 7u;
	g_shape.a = 412.5;
	g_shape.b = -12.25;
	g_shape.ratio = 0.375f;
	g_shape.counter = 0xdeadbeefcafef00dULL;

	printf("SET    magic=%#x kind=%u a=%.3f b=%.3f ratio=%.4f counter=%#llx\n",
	       g_shape.magic, g_shape.kind, g_shape.a, g_shape.b, g_shape.ratio,
	       (unsigned long long)g_shape.counter);
	fflush(stdout);

	/* WAIT FOR THE PROBE, THEN CALL spin().
	 *
	 * spin() was called unconditionally in an earlier version, and every exit capture
	 * missed it: by the time a probe can arm, the call has returned, and a breakpoint
	 * that fires zero times is indistinguishable from a broken one. Holding the gate
	 * here is what makes the entry armable at all -- the same reason btgated exists for
	 * the frame walk, and the same lesson: a one-shot path must be gated, because a
	 * breakpoint only sees code that runs AFTER it is armed.
	 */
	{
		int fd;
		char c;

		fd = open("/data/local/tmp/btg", O_RDWR);
		if (fd < 0) {
			printf("GATE   open failed\n");
			fflush(stdout);
			return 1;
		}
		/* A FIFO opened O_RDWR hands back one fd holding both ends, so this process
		 * is its own writer and read() would never block. The gate has to be released
		 * by another shell. */
		close(fd);
		fd = open("/data/local/tmp/btg", O_RDONLY);
		if (fd < 0 || read(fd, &c, 1) != 1) {
			printf("GATE   read failed\n");
			fflush(stdout);
			return 1;
		}
		close(fd);
		printf("GATE   released\n");
		fflush(stdout);
	}

	/* Called through a POINTER, so the call is an ordinary `blr` from main and main's
	 * own frame is the one on the stack when spin is entered.
	 *
	 * Calling spin() directly also worked -- but the compiler routes main's tail call
	 * through __libc_start_main, so frame 0's return address belonged to LIBC and phase 2
	 * armed there. That is correct x29 behaviour and the wrong thing for this test: the
	 * return address of interest is the one main itself returns to, and going through a
	 * function pointer makes that literally true.
	 */
	{
		void (*fn)(void) = spin;
		fn();
	}
	return 0;
}