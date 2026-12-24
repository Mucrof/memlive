/* A program that takes its data apart and builds more of it when it is told to, for
 * the tests of what a leak scan finds where nobody sees the program's calls of malloc
 * (keepers.rs of mlv-testbed, and leak_scan.rs).
 *
 * It has a list, each entry with a block of its own, and loses a few blocks. It says
 * "pid PID", then "kept COUNT BYTES" of the blocks that the list keeps and "lost
 * ADDRESS" of each block that it lost, and "ready". On SIGUSR1 it puts new entries
 * before the others, in memory that was free until then, frees the older half of the
 * others, and loses one more block. So only new blocks lead to the old ones that are
 * left. It says the same again. It ends after five minutes: a test that fails leaves it
 * behind.
 *
 * It writes to the file that it is given, or else to its output. Built without
 * optimization, so that a pointer that it clears is really gone from its stack. */
#define _GNU_SOURCE
#include <malloc.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct node {
    struct node *next;
    void *own;
    char data[24];
};

enum { OLD = 200, NEW = 40, LOST = 3 };

static struct node *list;
/* The addresses of the lost blocks, which no scan takes for pointers to them. */
static unsigned long hidden[LOST];
static int losses;
#define HIDDEN 0xa5a5000000000000ul

static void push(int entries) {
    for (int i = 0; i < entries; i++) {
        struct node *made = calloc(1, sizeof *made);
        if (!made || !(made->own = calloc(1, 1000))) exit(1);
        made->next = list;
        list = made;
    }
}

/* Loses a block that points to `with`. */
static void *lose(void *with) {
    struct node *made = calloc(1, sizeof *made);
    if (!made) exit(1);
    made->own = with;
    hidden[losses++] = (unsigned long)made ^ HIDDEN;
    return made;
}

/* Frees all but the first entries of the list. */
static void cut(int left) {
    struct node *last = list;
    while (--left) last = last->next;
    struct node *rest = last->next;
    last->next = 0;
    while (rest) {
        struct node *next = rest->next;
        free(rest->own);
        free(rest);
        rest = next;
    }
}

/* Overwrites the stack below the caller's frame, where the frames of calls that
 * have returned left copies of the pointers. */
static void scrub(void) {
    volatile char junk[16384];
    memset((char *)junk, 0, sizeof junk);
}

static void say(FILE *out) {
    size_t blocks = 0, bytes = 0;
    for (struct node *n = list; n; n = n->next) {
        blocks += 2;
        bytes += malloc_usable_size(n) + malloc_usable_size(n->own);
    }
    fprintf(out, "kept %zu %zu\n", blocks, bytes);
    for (int i = 0; i < losses; i++) fprintf(out, "lost %#lx\n", hidden[i] ^ HIDDEN);
    fprintf(out, "ready\n");
    fflush(out);
    scrub();
}

int main(int argc, char **argv) {
    alarm(300);
    /* Its buffer is no block of the heap. */
    static char buffer[4096];
    FILE *out = argc > 1 ? fopen(argv[1], "w") : stdout;
    if (!out) return 1;
    setvbuf(out, buffer, _IOFBF, sizeof buffer);
    sigset_t go;
    sigemptyset(&go);
    sigaddset(&go, SIGUSR1);
    sigprocmask(SIG_BLOCK, &go, 0);
    fprintf(out, "pid %d\n", getpid());
    push(OLD);
    lose(lose(0));
    /* Memory that is free, and stays the heap's, for the entries to come. */
    void *room = malloc(100000);
    free(room);
    room = 0;
    say(out);
    int signal;
    sigwait(&go, &signal);
    push(NEW);
    cut(NEW + OLD / 2);
    lose(0);
    say(out);
    for (;;) pause();
}
