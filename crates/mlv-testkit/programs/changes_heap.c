/* A program with one thread that is in the middle of malloc most of the time, for the
 * tests of a heap walk that stops it there (walk.rs and keepers.rs of mlv-testbed).
 *
 * The kernel makes its heap larger for each block that it allocates, and smaller for
 * each that it frees, and it resizes a large block, which is mapped on its own, each
 * time. With an argument, it only allocates and frees, and is nowhere else for more than
 * a few instructions. It prints "block ADDRESS USABLE" for each block that it keeps, but
 * for the large one, then "ready", and goes on until it is killed, or for five minutes. */
#define _GNU_SOURCE
#include <malloc.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

enum { KEPT = 100, COMES_AND_GOES = 100000, LARGE = 1 << 20 };

/* What leads to the blocks that it keeps. Nothing reads it, and a compiler would leave out
 * what is not volatile. */
static void *volatile kept[KEPT];
static char *large;

static void *checked(void *block) {
    if (!block) exit(1);
    return block;
}

int main(int argc, char **argv) {
    (void)argv;
    int nothing_else = argc > 1;
    alarm(300);
    /* Nothing is asked of the kernel in advance, and it gets back all that is free at
     * the end of the heap. */
    mallopt(M_TOP_PAD, 0);
    mallopt(M_TRIM_THRESHOLD, 0);
    for (int i = 0; i < KEPT; i++) {
        kept[i] = checked(malloc(40 + 16 * i));
        printf("block %p %zu\n", kept[i], malloc_usable_size(kept[i]));
    }
    printf("ready\n");
    fflush(stdout);
    for (size_t round = 0;; round++) {
        char *volatile block = checked(malloc(COMES_AND_GOES));
        if (nothing_else) {
            free(block);
            continue;
        }
        memset(block, 1, COMES_AND_GOES);
        free(block);
        large = checked(realloc(large, LARGE * (1 + round % 3)));
        large[round % LARGE] = 1;
    }
}
