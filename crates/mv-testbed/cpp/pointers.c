// pointers: a program whose pointers are known, for mviewer's pointer
// scans. It builds a list of five nodes reachable from a global, leaks one
// block (its only pointer is overwritten) and a cycle of two blocks (each
// points at the other, nothing else at them), prints their addresses, and waits
// for a line on stdin.
//
// Built without optimization, so that the pointers it clears are really
// cleared in its stack frame: a conservative scan takes any word that
// looks like a pointer for one.

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct node {
    struct node *next;
    long payload[3];
};

static struct node *head;

__attribute__((noinline)) static void build_list(void) {
    for (int i = 0; i < 5; i++) {
        struct node *n = malloc(sizeof *n);
        memset(n, 0, sizeof *n);
        n->next = head;
        head = n;
    }
}

__attribute__((noinline)) static void leak_some(void) {
    void *leak = malloc(100);
    memset(leak, 0, 100);
    struct node *a = malloc(sizeof *a), *b = malloc(sizeof *b);
    memset(a, 0, sizeof *a);
    memset(b, 0, sizeof *b);
    a->next = b;
    b->next = a;
    printf("leak %p\ncycle %p %p\n", leak, (void *)a, (void *)b);
    leak = NULL;
    a = b = NULL;
}

// Overwrites the stack below the caller's frame, where the frames of
// returned calls left copies of the leaked pointers.
__attribute__((noinline)) static void scrub_stack(void) {
    volatile char junk[16384];
    memset((char *)junk, 0, sizeof junk);
}

int main(void) {
    build_list();
    leak_some();
    scrub_stack();
    printf("head %p at %p\n", (void *)head, (void *)&head);
    fflush(stdout);
    char line[16];
    if (!fgets(line, sizeof line, stdin)) return 1;
    return 0;
}
