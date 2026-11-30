// pools: a program with an allocator of its own, annotated with mviewer.h. It
// cuts three blocks from one block it got from malloc, frees the middle one,
// marks two moments, prints the addresses and waits for a line on stdin.

#include <stdio.h>
#include <stdlib.h>

#include "mviewer.h"

static char *arena;
static size_t used;

__attribute__((noinline)) static void *pool_get(size_t n) {
    void *p = arena + used;
    used += (n + 15) & ~(size_t)15;
    MV_ALLOC("bump", p, n);
    return p;
}

int main(void) {
    MV_MARK("start");
    arena = malloc(1 << 16);
    void *a = pool_get(100), *b = pool_get(200), *c = pool_get(300);
    MV_FREE("bump", b);
    MV_MARK("pool ready");
    printf("%p %p %p %p\n", (void *)arena, a, b, c);
    fflush(stdout);
    char line[8];
    if (!fgets(line, sizeof line, stdin)) return 1;
    return 0;
}
