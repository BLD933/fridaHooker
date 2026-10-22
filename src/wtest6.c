/* wtest6 — a writer that survives every trap that has broken the previous ones.
 *
 * Five versions failed, each for a different reason, and all of them look identical
 * from the outside: a silent watchpoint.
 *
 *   wtest  forked a writer and read the buffer from the PARENT, where copy-on-write
 *          guarantees no change
 *   wtest2 read via MAP_ANONYMOUS|MAP_FIXED, which hands the reader fresh zero pages
 *   wtest3 read via /proc/pid/mem correctly, but the writer blocked on read(0) and adb
 *          closed stdin, so it exited
 *   wtest4 the writer looped (CPU climbing) but /proc/pid/mem showed the startup value
 *          -- because the buffer is never READ, so -O2 deleted the stores. Dead-store
 *          elimination. The loop was incrementing a local and writing nothing.
 *   wtest5 armed the watchpoint AFTER wtest3's single store had already happened, then
 *          waited for another one from a process parked in pause(). A write watchpoint
 *          traps on a NEW access; that test could never fire, by construction.
 *
 * The two that actually explain the silence:
 *
 *   - the writes were optimised away, so nothing touched the address
 *   - the only real write happened before the watchpoint was armed
 *
 * So: volatile stores (the compiler must keep them), an infinite loop that writes AFTER
 * arming, and the value itself must be visible from outside so a dead-store or a wrong
 * address is caught before any watchpoint count is believed.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static volatile double g_buf[64];

int main(int argc, char **argv)
{
	if (argc > 1 && !strcmp(argv[1], "addr")) {
		printf("%lx\n", (unsigned long)g_buf);
		return 0;
	}

	g_buf[0] = 12345.5;
	printf("ADDR  %lx\n", (unsigned long)g_buf);
	printf("WROTE %.6f\n", g_buf[0]);
	fflush(stdout);

	/* volatile, so the compiler must emit every store. The loop runs after the
	 * caller has armed its watchpoint, so the access it traps is one that happens
	 * while the watchpoint is live rather than before it. */
	double v = 0.5;
	for (;;) {
		g_buf[0] = v;          /* <-- the access under test */
		g_buf[1] = -v;
		v += 0.125;
	}
}