/* A program that starts another, as env does, for the tests in
 * tests/threads.rs that read a program's records once it has started
 * another:
 *
 *   execs PROGRAM [ARGS...]
 *
 * Allocates 100 blocks of 4243 bytes, which it keeps, and executes PROGRAM
 * with ARGS: the blocks go with the memory the exec replaces. With
 * MLV_EXECS_PAUSE_MS set, it first waits that many milliseconds, long
 * enough for memlive to read its mappings: its blocks and the exec then
 * follow at once, before memlive reads the blocks' records.
 *
 * cc -O2 execs.c -o execs */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc < 2) {
        fputs("usage: execs PROGRAM [ARGS...]\n", stderr);
        return 2;
    }
    const char *pause = getenv("MLV_EXECS_PAUSE_MS");
    if (pause) {
        long ms = atol(pause);
        struct timespec ts = {ms / 1000, (ms % 1000) * 1000000L};
        nanosleep(&ts, NULL);
    }
    for (int i = 0; i < 100; i++) {
        char *p = malloc(4243);
        memset(p, 1, 4243);
        __asm__ volatile("" : : "r"(p) : "memory");
    }
    execv(argv[1], argv + 1);
    perror("execv");
    return 127;
}
