/* A program that starts another, as env does, for the tests in
 * tests/threads.rs and tests/heap.rs that read a program's records once it
 * has started another:
 *
 *   execs [--wait MS] PROGRAM [ARGS...]
 *
 * Allocates 100 blocks of 4243 bytes, which it keeps, and executes PROGRAM
 * with ARGS: the blocks go with the memory the exec replaces. With
 * MLV_EXECS_PAUSE_MS set, it first waits that many milliseconds, long
 * enough for memlive to read its mappings: its blocks and the exec then
 * follow at once, before memlive reads the blocks' records. With --wait,
 * it waits MS milliseconds between its blocks and the exec, long enough
 * for memlive to name the blocks' call stack before PROGRAM starts; unlike
 * the variable, the option does not pass to PROGRAM.
 *
 * cc -O2 -fno-omit-frame-pointer execs.c -o execs */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static void wait_ms(long ms) {
    struct timespec ts = {ms / 1000, (ms % 1000) * 1000000L};
    nanosleep(&ts, NULL);
}

int main(int argc, char **argv) {
    long wait = 0;
    if (argc > 2 && strcmp(argv[1], "--wait") == 0) {
        wait = atol(argv[2]);
        argv += 2;
        argc -= 2;
    }
    if (argc < 2) {
        fputs("usage: execs [--wait MS] PROGRAM [ARGS...]\n", stderr);
        return 2;
    }
    const char *pause = getenv("MLV_EXECS_PAUSE_MS");
    if (pause)
        wait_ms(atol(pause));
    for (int i = 0; i < 100; i++) {
        char *p = malloc(4243);
        memset(p, 1, 4243);
        __asm__ volatile("" : : "r"(p) : "memory");
    }
    if (wait > 0)
        wait_ms(wait);
    execv(argv[1], argv + 1);
    perror("execv");
    return 127;
}
