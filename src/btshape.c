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
#include <stdlib.h>
#include <string.h>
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

/* THE FUNCTION THE EXIT TEST ACTUALLY NEEDS: one that RETURNS.
 *
 * spin() does not return -- it is an infinite loop -- so an exit capture armed at its
 * return address has nothing to capture. The arm reached the address correctly and
 * reported "did not fire", which is indistinguishable from a broken arm; the difference
 * is that this one returns, so the caller really does resume at an address the probe
 * can trap on.
 *
 * The return value is &g_shape, an address main printed at startup, so the captured x0
 * has something to be checked against rather than merely being non-zero.
 *
 * noinline so the entry is a real breakpoint site, and the call goes through a POINTER
 * so main's own frame is the one on the stack -- a direct call from main gets routed
 * through __libc_start_main, which puts libc's return address in frame 0 instead.
 */
__attribute__((noinline, used)) static struct shape *oneshot(void)
{
	printf("ONESHOT %p\n", (void *)oneshot);
	fflush(stdout);
	/* Return only after the probe's arming has had time to land. A breakpoint is
	 * armed asynchronously relative to the return it is meant to catch, and a
	 * function that returns instantly gives the arm no window at all. So the
	 * return is DELIBERATELY delayed -- not to make the test pass, but because
	 * "did not fire" from a zero-width window says nothing about the mechanism.
	 * The honest test of the arm is a function whose return is far enough away to
	 * be observable at all. */
	usleep(400000);
	return &g_shape;
}

/* Returns its SECOND argument, so the return value is a function of x1.
 *
 * oneshot takes no arguments, which is why the x0 write test could only prove that
 * x0 reached the caller. This one reads x1, so a write to x1 has to change what
 * comes back -- and if the write did not land, it returns the real argument
 * instead. The two outcomes are distinguishable, which is the whole point: a test
 * that cannot fail proves nothing.
 */
__attribute__((noinline, used)) static struct shape *second_arg(struct shape *ignored,
                                                              struct shape *want)
{
	(void)ignored;
	usleep(400000);
	return want;
}

/* The exit-capture path: gate, call oneshot(), print what came back.
 *
 * Separate from main() because main() never returns on the gated path -- it calls spin()
 * and falls off the end, so there is no return address in btshape for a caller to resume
 * at. oneshot() gives the test a call with a real caller and a real return.
 */
__attribute__((noinline, used)) static int run_exit(void)
{
	struct shape *(*fn)(void) = oneshot;
	struct shape *got;

	if (getenv("SHAPE_ARG")) {
		/* The x1 test: call second_arg(ignored, want) through a pointer, so the
		 * call is an ordinary blr and x1 is the second argument at the callee's
		 * entry. A write to x1 changes what comes back. */
		struct shape *(*f2)(struct shape *, struct shape *) = second_arg;
		got = f2(NULL, &g_shape);
	} else {
		got = fn();
	}
	printf("RETADDR %p\n", (void *)got);
	fflush(stdout);

	/* PARK, and this is load-bearing rather than tidiness.
	 *
	 * Without it main returns, the process exits, and the whole address space goes
	 * with it. rdbt then preads the trap's x29 and gets ENOENT -- not because the
	 * frame walk is wrong but because there is no longer a process to read. That is
	 * indistinguishable from a broken probe, which is the failure this project keeps
	 * paying for: a zero trap, an empty frame chain, and no stated reason.
	 *
	 * Parking keeps the stack -- and therefore the frame the exit was taken from --
	 * alive long enough to be read.
	 */
	for (;;)
		usleep(200000);
}

/* Call oneshot() REPEATEDLY, from the same frame each time.
 *
 * Needed for the onLeave test, and the reason is mechanical rather than incidental: the
 * return address is captured when the function is ENTERED, so a return hook can only be
 * armed after a call has already happened. With a single call per process, the hook is
 * therefore always armed after the only call it could ever have caught -- so the test
 * can prove the hook ARMS and never that it FIRES, or that the caller RECEIVES anything.
 *
 * Calling in a loop from one frame keeps the return address identical across iterations,
 * so the second and later calls are exactly the case the test needs: same entry, same
 * caller, and now a return hook waiting.
 */
__attribute__((noinline, used)) static int run_exit_loop(int n)
{
	struct shape *(*fn)(void) = oneshot;
	int i;

	for (i = 0; i < n; i++) {
		struct shape *got = fn();
		printf("RETADDR %p\n", (void *)got);
		fflush(stdout);
		usleep(700000);
	}
	for (;;)
		usleep(200000);
}

int main(int argc, char **argv)
{
	const char *mode = argc > 1 ? argv[1] : "spin";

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
		if (!strcmp(mode, "exit"))
			return run_exit();
		if (!strcmp(mode, "exit2"))
			return run_exit_loop(6);
		fn();
	}
	return 0;
}