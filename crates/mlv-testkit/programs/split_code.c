/* A program built with -O2 and debug information whose function split_work
 * has its rarely run part, the one that calls a cold function, moved to a
 * section of its own (split_work.cold), for mlv-trace's tests of the names
 * it gives the frames of a stack. It is only read, never run. GCC moves such
 * parts at -O2 for x86 alone; -freorder-blocks-and-partition asks for it on
 * every machine.
 *
 * The debug information then gives split_work two ranges of code and no
 * single start, and blazesym says it starts at address 0, as it says of a
 * function the linker removed (see removed_code.c). */
#include <stdio.h>
#include <stdlib.h>

__attribute__((cold, noinline)) void report(const char *what, long n)
{
	fprintf(stderr, "split-code: %s %ld\n", what, n);
}

__attribute__((noinline)) long split_work(long n)
{
	if (n < 0) {
		report("negative", n);
		report("twice that", n * 2);
		return -1;
	}
	return n * 3 + 1;
}

/* A function of C with the name of a type in C++'s mangled names: float. */
__attribute__((noinline)) long f(long n)
{
	return n - 1;
}

int main(int argc, char **argv)
{
	(void)argv;
	return (int)(split_work(argc) + f(argc));
}
