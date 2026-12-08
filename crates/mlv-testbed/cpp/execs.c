/* A program that starts another, as env does, for the test in
 * tests/threads.rs that reads a program's records once it has started
 * another:
 *
 *   execs PROGRAM [ARGS...]
 *
 * Allocates 100 blocks of 4243 bytes, which it keeps, and executes PROGRAM
 * with ARGS: the blocks go with the memory the exec replaces.
 *
 * cc -O2 execs.c -o execs */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc < 2) {
        fputs("usage: execs PROGRAM [ARGS...]\n", stderr);
        return 2;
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
