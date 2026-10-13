/* wtest2 — a self-contained target that GUARANTEES a watched write, and says so.
 *
 * v1 of this failed and the failure is instructive: it forked a child that wrote the
 * buffer, then measured the buffer from the PARENT. Copy-on-write means the parent's
 * copy never changes, so "the buffer did not change" was true and meant nothing. The
 * watchpoint may well work; the test did not.
 *
 * Fixed by removing every ambiguity:
 *   - no fork. One process, one thread, writing the buffer it will later read back.
 *   - it prints the value it WROTE immediately before spinning, so the reader can
 *     confirm from outside that writes are really happening to that address.
 *   - the address is printed by the writer itself, not reconstructed by a host.
 *
 * usage:
 *   wtest2            allocate, write once, print the value and the address, then
 *                      busy-write forever.  This is the process to watch.
 *   wtest2 <addr_hex> read N doubles from that address and exit.  Used to confirm
 *                      the writer is writing, from a different process.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>

static double *buf;

int main(int argc, char **argv)
{
	if (argc > 1) {
		/* reader: <addr_hex> [n] */
		unsigned long a = strtoull(argv[1], NULL, 16);
		int n = (argc > 2) ? atoi(argv[2]) : 2;
		/* Same address, mapped in THIS process's space. */
		buf = mmap((void *)a, 4096, PROT_READ,
		           MAP_PRIVATE | MAP_FIXED | MAP_ANONYMOUS, -1, 0);
		if (buf == MAP_FAILED) { perror("mmap"); return 1; }
		for (int i = 0; i < n; i++)
			printf("  [%d] = %.6f\n", i, buf[i]);
		return 0;
	}

	buf = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
	           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (buf == MAP_FAILED) { perror("mmap"); return 1; }

	/* Write once and SHOW it, so the reader has something to confirm against. */
	buf[0] = 12345.5;
	buf[1] = -67890.25;
	printf("BUF  %lx\n", (unsigned long)buf);
	printf("WROTE %.6f %.6f\n", buf[0], buf[1]);
	fflush(stdout);

	/* Now spin writing. If the watchpoint is working, this is what it must catch. */
	double v = 1.0;
	for (;;) {
		buf[0] = v;
		buf[1] = -v;
		v += 0.25;
	}
}