/* A program that allocates through wrappers of its own, as many C programs
 * do: xmalloc ends the program when memory runs out, and xstrdup copies a
 * string into a block of xmalloc's. Two functions allocate through them,
 * and keep every block:
 *
 *   parse_config  10 blocks of 48 bytes through xmalloc, and 5 strings of
 *                 16 bytes through xstrdup: 560 bytes in 15 blocks;
 *   load_table    3 blocks of 4096 bytes through xmalloc: 12288 bytes.
 *
 * The first frame of every block's call stack outside malloc is xmalloc's,
 * so memlive tells the two callers apart only when it counts the wrappers
 * as part of allocating (--site-skip xmalloc --site-skip xstrdup).
 *
 * Prints "ready" once it holds every block, then waits to be killed. The
 * functions are kept whole and under their own names (noipa: no inlining,
 * no clone such as parse_config.constprop.0).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define KEEP(p) __asm__ volatile("" : : "r"(p) : "memory")

static void *kept[32];
static int nkept;

__attribute__((noipa)) void *xmalloc(size_t n)
{
	void *p = malloc(n);
	if (!p) {
		fputs("wrappers: out of memory\n", stderr);
		exit(1);
	}
	return p;
}

__attribute__((noipa)) char *xstrdup(const char *s)
{
	size_t n = strlen(s) + 1;
	char *p = xmalloc(n);
	memcpy(p, s, n);
	return p;
}

__attribute__((noipa)) void parse_config(void)
{
	for (int i = 0; i < 10; i++) {
		kept[nkept] = xmalloc(48);
		KEEP(kept[nkept++]);
	}
	for (int i = 0; i < 5; i++) {
		/* 15 characters and the terminating zero. */
		kept[nkept] = xstrdup("config-value-01");
		KEEP(kept[nkept++]);
	}
}

__attribute__((noipa)) void load_table(void)
{
	for (int i = 0; i < 3; i++) {
		kept[nkept] = xmalloc(4096);
		KEEP(kept[nkept++]);
	}
}

int main(void)
{
	parse_config();
	load_table();
	printf("ready\n");
	fflush(stdout);
	for (;;)
		pause();
}
