/* A program that allocates nearly all the time, for memlive's tests of what may
 * hold a program up, in tests/stalled_terminal.rs:
 *
 *   allocates
 *
 * Allocates and frees a block over and over, and says after every 10 000 how
 * many it had. It then sleeps for a moment: memlive loads its agent into a
 * running program only while a thread of it waits. */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
int main(void) {
    for (long blocks = 1;; blocks++) {
        void *volatile block = malloc(64);
        free(block);
        if (blocks % 10000 == 0) {
            printf("%ld\n", blocks);
            fflush(stdout);
            usleep(1000);
        }
    }
}
