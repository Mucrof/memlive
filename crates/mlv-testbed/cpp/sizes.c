/* sizes: allocates, resizes and frees blocks around 4096 bytes, for a tracer
 * told to report none smaller: it must report the others whole, each from its
 * allocation to its end. Prints the blocks of at least 4096 bytes that it
 * keeps, as "kept ADDRESS SIZE ADDRESS SIZE", and ends with its input. It
 * writes without stdio, whose buffers are blocks of that size. */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static void churn(void) {
    void *p = malloc(100); /* grown to the size, and past it */
    p = realloc(p, 4096);
    p = realloc(p, 5000);
    free(p);
    p = malloc(5000); /* made small */
    p = realloc(p, 100);
    p = realloc(p, 60);
    free(p);
    p = malloc(4095); /* small, in a chunk of more than 4096 bytes */
    free(p);
    p = malloc(4096);
    free(p);
}

int main(void) {
    char line[200];
    for (int i = 0; i < 200; i++) churn();
    void *made = malloc(6000), *grown = realloc(malloc(10), 8000);
    void *shrunk = realloc(malloc(9000), 4095), *small = malloc(4095);
    int n = snprintf(line, sizeof line, "kept %p 6000 %p 8000\n", made, grown);
    if (write(1, line, n) != n) return 1;
    while (read(0, line, sizeof line) > 0) {}
    free(shrunk);
    free(small);
    return 0;
}
