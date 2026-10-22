/* wtest3 — one store, then hold, so /proc/pid/mem can confirm the store landed.
 *
 * v2 spun in a write loop and /proc/pid/mem kept showing the startup value, which
 * left two explanations that could not be told apart: the store not landing, or the
 * reader seeing a stale page. Neither is a good basis for deciding whether a silent
 * watchpoint means anything.
 *
 * This removes the loop entirely. One store, print the value, then block on a flag the
 * host can flip from another process. Nothing to optimise, no copy-on-write between
 * processes, and the process stays alive and schedulable while a watchpoint is armed.
 *
 *   wtest3                        allocate, store 12345.5, print, then block
 *   wtest3 fire <addr> <value>     write <value> to <addr> once (used while armed)
 *   wtest3 read <addr>            print 8 bytes at <addr> as a double
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <signal.h>

int main(int argc, char **argv)
{
	if (argc > 2 && !strcmp(argv[1], "fire")) {
		unsigned long a = strtoull(argv[2], NULL, 16);
		double v = (argc > 3) ? atof(argv[3]) : 0.0;
		/* /proc/self/mem follows the address as a virtual address of THIS
		 * process only if it is in our own space -- it is not, we are a second
		 * process. So this mode only works for self-triggered writes. */
		int fd = open("/proc/self/mem", O_WRONLY);
		if (fd < 0) { perror("open"); return 1; }
		if (pwrite(fd, &v, 8, (off_t)a) != 8) { perror("pwrite"); return 1; }
		close(fd);
		printf("FIRED %.6f at %lx\n", v, a);
		return 0;
	}

	void *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
	               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (p == MAP_FAILED) { perror("mmap"); return 1; }

	/* ONE store. No loop. */
	*(double *)p = 12345.5;
	printf("ADDR %lx\n", (unsigned long)p);
	printf("WROTE %.6f\n", *(double *)p);
	fflush(stdout);

	/* Block so the process stays alive while a watchpoint is armed.
	 *
	 * NOT read(0): adb closes stdin when its shell returns, read() then hits EOF
	 * and the process exits immediately -- which is exactly what happened on the
	 * first run, leaving an address printed and no live process to watch. pause()
	 * has no EOF: it blocks until a signal arrives, indefinitely. */
	for (;;) {
		pause();
		/* Reached only if something signals us; do the store we exist for. */
		*(volatile double *)p += 1.0;
		printf("FIRED2 %.6f\n", *(double *)p);
		fflush(stdout);
	}
	return 0;
}