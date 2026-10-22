/* wtest — a self-contained target that GUARANTEES a watched write happens.
 *
 * The watchpoint on the game returned traps=0 even on a field (ball position) that
 * changes every frame. That leaves three possibilities and the game's own behaviour
 * cannot separate them:
 *
 *   1. the gate dropped
 *   2. the tid was wrong
 *   3. this kernel will not deliver data watchpoints at all
 *
 * The game cannot answer that, because every one of those is a property of the harness
 * rather than of the game. So remove the game: this program allocates a buffer, forks a
 * child that busy-writes to it forever, and prints the child's tid. Then watch that
 * address on that tid. The write is guaranteed -- the child does nothing else.
 *
 * A hit here means the mechanism works and the game's zero is about the game. No hit
 * means the kernel will not deliver data watchpoints, and every one of them is void.
 *
 * usage:
 *   wtest &          allocate the buffer, fork the writer child, print the tid
 *   wtest c          child only -- busy-write to the buffer forever
 *   wtest a <n>      print n bytes of the buffer as doubles, then exit
 *
 * The buffer address and the child tid go to stdout on one line each, so a host script
 * can read them without parsing prose.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/wait.h>

/* Fixed so the host can predict it; MAP_ANONYMOUS means nobody else has it. */
static double *buf;

static void setup(void)
{
	buf = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
	           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (buf == MAP_FAILED) { perror("mmap"); exit(1); }
}

static void child(void)
{
	/* Write the whole 8 bytes at buf[0] forever. No sleeps: a watchpoint on a field
	 * written at 700 Hz caught nothing, so prove the rate is not the issue by being
	 * as fast as the CPU allows. */
	double v = 1.0;
	for (;;) {
		buf[0] = v;
		buf[1] = -v;
		v += 0.5;
	}
}

int main(int argc, char **argv)
{
	if (argc > 1 && !strcmp(argv[1], "c")) {
		/* the writer. The buffer address comes from the environment so the
		 * forked child and the parent agree without re-allocating. */
		char *e = getenv("WTEST_BUF");
		buf = (double *)(unsigned long)strtoull(e, NULL, 16);
		child();
		return 0;
	}
	if (argc > 2 && !strcmp(argv[1], "a")) {
		char *e = getenv("WTEST_BUF");
		buf = (double *)(unsigned long)strtoull(e, NULL, 16);
		int n = atoi(argv[2]);
		for (int i = 0; i < n; i++)
			printf("  [%d] = %.6f\n", i, buf[i]);
		return 0;
	}

	/* parent: allocate, then fork a writer into this process so it shares our
	 * address space and our buffer. */
	setup();
	printf("BUF %lx\n", (unsigned long)buf);
	fflush(stdout);

	pid_t p = fork();
	if (p < 0) { perror("fork"); return 1; }
	if (p == 0) {
		child();
		return 0;
	}

	/* child pid == tid on Linux, and perf wants a tid. */
	printf("TID %d\n", (int)p);
	printf("watch %lx (8 bytes, buf[0])\n", (unsigned long)buf);
	fflush(stdout);

	/* stay alive so the traced child keeps running */
	pause();
	return 0;
}