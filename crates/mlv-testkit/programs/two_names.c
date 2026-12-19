/* A program built as split_code.c is, whose function own_name has a second name,
 * as glibc's _IO_new_fclose is fclose too: the first is the file's own, the
 * second for all. Its rarely run part is moved to a section of its own, so that
 * only a symbol table says where it starts. For mlv-trace's tests of the names
 * of functions; it is only read, never run. */
#include <stdio.h>

static __attribute__((cold, noinline)) void report(const char *what, long n)
{
	fprintf(stderr, "two-names: %s %ld\n", what, n);
}

static __attribute__((noinline, used)) long own_name(long n)
{
	if (n < 0) {
		report("negative", n);
		report("twice that", n * 2);
		return -1;
	}
	return n * 3 + 1;
}

/* Of two names at one address blazesym takes that of the larger size, and
 * either where they are alike. This one is given a size that no function here
 * has. */
__asm__(".globl public_name\n"
	".type public_name, %function\n"
	".set public_name, own_name\n"
	".size public_name, 4096");

int main(int argc, char **argv)
{
	(void)argv;
	return (int)own_name(argc);
}
