// pointers: a program whose pointers are known, for memlive's pointer
// scans. It builds a list of five nodes reachable from a global, leaks one
// block (its only pointer is overwritten) and a cycle of two blocks (each
// points at the other, nothing else at them), keeps the only pointer to one
// more in memory that it can no longer write, prints their addresses, and waits
// for a line on stdin.
//
// Built without optimization, so that the pointers it clears are really
// cleared in its stack frame: a conservative scan takes any word that
// looks like a pointer for one.

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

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

// A table that is protected once it is filled in.
__attribute__((noinline)) static int keep_in_read_only_memory(void) {
    void **table = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (table == MAP_FAILED) return 0;
    table[1] = malloc(100);
    printf("kept %p\n", table[1]);
    return mprotect(table, 4096, PROT_READ) == 0;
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
    if (!keep_in_read_only_memory()) return 1;
    scrub_stack();
    printf("head %p at %p\n", (void *)head, (void *)&head);
    fflush(stdout);
    char line[16];
    if (!fgets(line, sizeof line, stdin)) return 1;
    return 0;
}
