/* Positive control: a hot function in a NON-root process.
 * Hardware breakpoints on uid-0 processes always read zero on this kernel,
 * so the control has to run as an ordinary user. */
#include <stdio.h>
#include <unistd.h>

volatile long sink;

long hot(long a, long b)
{
	sink = a + b;
	return a * b;
}

int main(void)
{
	long t = 0;
	for (;;)
		t += hot(t, 3);
	return 0;
}