/* heap_errors MODE: frees memory wrongly, for memlive's checks of frees.
 * MODE is one of:
 *   double  a block freed twice (glibc then usually ends the program),
 *   inside  a free of an address inside a live block,
 *   none    a free of an address on the stack, no block at all,
 *   again   a block freed twice in a row, with nothing in between
 *           (eBPF's translator drops the second as
 *           a repeated report of the first, and counts it),
 *   failed  a block given to reallocs that fail, then freed once,
 *   ok      every block freed once.
 * Its first free is of a block too large for the cache that glibc keeps for
 * each thread: glibc sets that up at the next one, and calls free again then.
 * It pauses before the wrong free so that memlive reads its memory map
 * while it runs: glibc ends it at once afterwards. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

__attribute__((noinline)) void *make_block(void) { return malloc(64); }
__attribute__((noinline)) void first_free(void *p) { free(p); }
__attribute__((noinline)) void second_free(void *p) { free(p); }
__attribute__((noinline)) void free_inside(char *p) { free(p + 16); }

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "ok";
    void *volatile large = malloc(5000);
    free(large);
    char *keep = make_block();
    void *p = make_block();
    first_free(p);
    printf("block %p kept %p\n", p, (void *)keep);
    fflush(stdout);
    usleep(700000);
    if (strcmp(mode, "double") == 0) {
        second_free(p);
    } else if (strcmp(mode, "inside") == 0) {
        free_inside(keep);
    } else if (strcmp(mode, "again") == 0) {
        first_free(keep);
        second_free(keep);
        puts("done");
        return 0;
    } else if (strcmp(mode, "failed") == 0) {
        volatile size_t huge = (size_t)1 << 60, half = (size_t)1 << 32;
        if (realloc(keep, huge) || reallocarray(keep, half, half)) return 1;
    } else if (strcmp(mode, "none") == 0) {
        long on_stack[4] = {0};
        second_free(&on_stack[2]);
    }
    free(keep);
    puts("done");
    return 0;
}
