// pools: a program with an allocator of its own, annotated with memlive.h. It
// cuts three blocks from one block it got from malloc, frees the middle one,
// marks two moments, prints the addresses and waits for a line on stdin. If the
// line is "again", it does more of the same (for a tracer that attached
// meanwhile): it cuts one block of 50 bytes, frees the first one, marks
// "again", prints the new block's address and waits for another line.

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "memlive.h"

static char *arena;
static size_t used;

__attribute__((noinline)) static void *pool_get(size_t n) {
    void *p = arena + used;
    used += (n + 15) & ~(size_t)15;
    MLV_ALLOC("bump", p, n);
    return p;
}

int main(void) {
    MLV_MARK("start");
    arena = malloc(1 << 16);
    void *a = pool_get(100), *b = pool_get(200), *c = pool_get(300);
    MLV_FREE("bump", b);
    MLV_MARK("pool ready");
    printf("%p %p %p %p\n", (void *)arena, a, b, c);
    fflush(stdout);
    char line[16];
    if (!fgets(line, sizeof line, stdin)) return 1;
    if (strncmp(line, "again", 5) == 0) {
        void *d = pool_get(50);
        MLV_FREE("bump", a);
        MLV_MARK("again");
        printf("%p\n", d);
        fflush(stdout);
        if (!fgets(line, sizeof line, stdin)) return 1;
    }
    return 0;
}
