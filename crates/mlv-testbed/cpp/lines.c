/* A program whose blocks only source lines tell apart, built with -O2 -g:
 *
 *   make_node  a helper always inlined into its caller, which allocates 48
 *              bytes: every frame of its blocks lies in build's code, and
 *              only the debug information says the helper made them; 4
 *              blocks, 192 bytes;
 *   build      allocates on two lines of its own as well, 1000 bytes on the
 *              first and 3000 on the second, twice each: 8000 bytes.
 *
 * It holds every block until it is ended, as memlive record --duration
 * ends it: memlive names a stack from the mappings it read while the
 * program ran, and a program gone before they could be read has its frames
 * named by their addresses alone. build keeps its own name (noipa: no
 * inlining, no clone such as build.constprop.0). The tests find the lines
 * of the three calls to malloc in this file.
 */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#define KEEP(p) __asm__ volatile("" : : "r"(p) : "memory")

static void *kept[16];
static int nkept;

static inline __attribute__((always_inline)) void *make_node(size_t n)
{
	void *p = malloc(n);
	if (!p)
		exit(1);
	return p;
}

__attribute__((noipa)) void build(void)
{
	for (int i = 0; i < 4; i++) {
		kept[nkept] = make_node(48);
		KEEP(kept[nkept++]);
	}
	for (int i = 0; i < 2; i++) {
		kept[nkept] = malloc(1000);
		KEEP(kept[nkept++]);
		kept[nkept] = malloc(3000);
		KEEP(kept[nkept++]);
	}
}

int main(void)
{
	build();
	printf("ready\n");
	fflush(stdout);
	for (;;)
		pause();
}
