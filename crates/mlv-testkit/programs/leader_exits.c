/* A program whose main thread ends before the process does, for mlv-proc's
 * tests of who owns a process's files in /proc, and for mlv-testbed's of
 * uprobes in such a program:
 *
 *   leader-exits [N]
 *
 * It starts a thread that rests, says "ready", and once it reads a line ends
 * its main thread with pthread_exit: the process goes on in the other thread
 * until it is killed. With N, that thread then reads a second line, makes N
 * allocations of 4321 bytes it keeps, says "allocated N", and rests. */
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static long allocations;
/* Set as the main thread is done with stdin, and about to end. */
static atomic_int main_done;

static void *rest(void *arg) {
    (void)arg;
    if (allocations > 0) {
        while (!atomic_load(&main_done)) usleep(1000);
        char line[16];
        if (!fgets(line, sizeof line, stdin)) return 0;
        for (long i = 0; i < allocations; i++) {
            void *p = malloc(4321);
            /* Keeps GCC from dropping a malloc nothing reads. */
            __asm__ volatile("" : : "r"(p) : "memory");
        }
        printf("allocated %ld\n", allocations);
        fflush(stdout);
    }
    for (;;) pause();
    return 0;
}

int main(int argc, char **argv) {
    allocations = argc > 1 ? atol(argv[1]) : 0;
    pthread_t thread;
    if (pthread_create(&thread, 0, rest, 0) != 0) return 1;
    printf("ready\n");
    fflush(stdout);
    char line[16];
    if (!fgets(line, sizeof line, stdin)) return 1;
    atomic_store(&main_done, 1);
    pthread_exit(0);
}
