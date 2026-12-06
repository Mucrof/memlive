/* Blocks too large for an arena, each mapped on its own: plain ones of a
 * few sizes, whose mappings touch and merge into one area, and ones aligned
 * beyond 16 bytes by posix_memalign, aligned_alloc and memalign, whose
 * chunks do not start their mappings; a few small blocks in the arena too.
 * Prints "block ADDRESS USABLE" for each (malloc_usable_size), then
 * "ready", and waits for its input to close: the heap walker's check
 * (crates/mlv-proc/examples/heapwalk.rs --blocks, glibc-matrix.sh) runs
 * meanwhile.
 *
 * cc -O2 mapped_blocks.c -o mapped_blocks */
#define _GNU_SOURCE
#include <malloc.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static void list(void *p) {
    if (p)
        printf("block %p %zu\n", p, malloc_usable_size(p));
}

int main(void) {
    for (int i = 0; i < 4; i++)
        list(malloc((size_t)(256 + 300 * i) << 10));
    static const size_t aligns[] = {32, 64, 256, 4096, 65536, 1 << 21};
    for (unsigned i = 0; i < sizeof aligns / sizeof aligns[0]; i++) {
        void *p = NULL;
        if (posix_memalign(&p, aligns[i], 300000 + aligns[i]) == 0)
            list(p);
    }
    list(aligned_alloc(4096, 1 << 20));
    list(memalign(128, 500000));
    for (int i = 0; i < 3; i++)
        list(malloc(100));
    puts("ready");
    fflush(stdout);
    char c;
    while (read(0, &c, 1) > 0)
        ;
    return 0;
}
