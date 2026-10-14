/* btgated — btstack's chain, but the descent is HELD until we say go.
 *
 * btstack runs main -> top -> middle -> leaf and parks inside leaf. So by the time a
 * probe can be armed, top, middle and leaf's entry have all already executed, and a
 * breakpoint at any of them can only ever report zero. That is not a fault in the
 * probe -- a breakpoint sees code that runs after it is armed -- but it makes btstack
 * useless for checking that several sites along a chain can be captured together.
 *
 * So this version blocks on a FIFO at a known point, AFTER printing its addresses and
 * BEFORE calling top(). The process exists, so its tid is known and every site in the
 * chain can be armed while nothing has descended yet. The writer then releases it and
 * the whole chain runs under all the breakpoints at once.
 *
 * The block is a read() on a FIFO opened by a second shell command, not on stdin:
 * adb closes stdin as soon as it has copied the command, so a read(0) here would see
 * EOF immediately and fall straight through -- which is exactly how an earlier test
 * target exited before it could be watched.
 *
 * Built WITHOUT -fomit-frame-pointer, because the frame walk depends on the compiler
 * actually emitting stp x29, x30, [sp, #-16]! at each level.
 */
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

volatile unsigned long sink;

__attribute__((noinline, used)) static void leaf(void)
{
	printf("LEAF  %p\n", (void *)__builtin_return_address(0));
	fflush(stdout);
	for (;;) {
		sink++;
		usleep(200000);
	}
}

__attribute__((noinline, used)) static void middle(void)
{
	printf("MID   %p\n", (void *)__builtin_return_address(0));
	fflush(stdout);
	leaf();
}

__attribute__((noinline, used)) static void top(void)
{
	printf("TOP   %p\n", (void *)__builtin_return_address(0));
	fflush(stdout);
	middle();
}

int main(void)
{
	int fd;
	char c;

	printf("MAIN  %p\n", (void *)main);
	fflush(stdout);

	printf("GATE  waiting on /data/local/tmp/btg\n");
	fflush(stdout);

	/* O_RDONLY, and this had to be corrected. O_RDWR looks safer -- it cannot hit EOF if
	 * a writer goes away -- but on Linux opening a FIFO O_RDWR hands back ONE fd holding
	 * both ends, so the process is its own writer and read() never blocks. The gate then
	 * "releases" instantly, the chain runs before anything is armed, and every probe
	 * afterwards reports traps=0 for a reason that has nothing to do with the probe.
	 *
	 * O_RDONLY blocks in open() until a writer actually appears, which is the behaviour
	 * a gate needs. If the writer goes away first, read() returns 0 and main() exits with
	 * a message rather than descending -- a visible failure beats a silent one. */
	fd = open("/data/local/tmp/btg", O_RDONLY);
	if (fd < 0) {
		printf("GATE  open failed: no fifo -- run btgated_check.py\n");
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
	top();
	return 0;
}