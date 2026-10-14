/* btstack — a caller chain with KNOWN return addresses, for testing rdbt.
 *
 * Every backtrace test so far in this project has been a plausible-looking output from
 * a harness that might be wrong. This exists so the frame walk can be checked against
 * addresses printed by name: leaf -> middle -> top, each calling the next, so the chain
 * rdbt walks is known in advance.
 *
 * Compiled WITHOUT -fomit-frame-pointer and WITHOUT any tail call, because the walk
 * depends on `stp x29, x30, [sp, #-N]!` actually being emitted. If the compiler elides
 * the frame the test fails visibly rather than silently returning one frame.
 *
 * leaf() is where a breakpoint is armed, so it is also where the register sample is
 * taken -- and the expected chain from there is middle's return, then top's.
 */
#define __attribute_used__ __attribute__((used))
#include <stdio.h>
#include <unistd.h>

volatile unsigned long sink;

/* Each level prints its own address so the expected return addresses are known. */
__attribute__((noinline, used)) static void leaf(void)
{
	printf("LEAF  %p\n", (void *)__builtin_return_address(0));
	fflush(stdout);
	/* Sit here so a breakpoint has something to hit, and the frames below stay live. */
	for (;;) {
		sink++;
		usleep(200000);
	}
}

__attribute__((noinline, used)) static void middle(void)
{
	printf("MID   %p  (leaf's return lands here)\n", (void *)__builtin_return_address(0));
	fflush(stdout);
	leaf();
}

__attribute__((noinline, used)) static void top(void)
{
	printf("TOP   %p  (middle's return lands here)\n", (void *)__builtin_return_address(0));
	fflush(stdout);
	middle();
}

int main(void)
{
	printf("MAIN  %p\n", (void *)main);
	fflush(stdout);
	top();
	return 0;
}