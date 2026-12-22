// pointers: a program whose pointers are known, for memlive's pointer
// scans. It builds a list of five nodes reachable from a global, leaks one
// block (its only pointer is overwritten) and a cycle of two blocks (each
// points at the other, nothing else at them), keeps the only pointers to four
// more outside its data and its stacks, prints their addresses, and waits for a
// line on stdin.
//
// Built without optimization, so that the pointers it clears are really
// cleared in its stack frame: a conservative scan takes any word that
// looks like a pointer for one.

#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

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

static __thread void *of_thread;

// malloc maps a block of this size on its own, whatever its arena has free: the
// limit from which it does so never rises above 32 MiB.
#define LARGE (40 << 20)

// Memory of the program's own that ends where malloc mapped a block on its own:
// the kernel shows both as one mapping, as it does with the thread-local
// storage of the main thread, which the dynamic loader maps. For that, neither may
// ask for huge pages, which malloc does on 64-bit ARM.
static void **next_to(void *mapped_block) {
    char *start = (char *)((uintptr_t)mapped_block & ~(uintptr_t)4095);
    int flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE;
    void *own = mmap(start - 4096, 4096, PROT_READ | PROT_WRITE, flags, -1, 0);
    if (own == MAP_FAILED) return NULL;
    madvise(own, 4096 + LARGE + 4096, MADV_NOHUGEPAGE);
    return own;
}

// Keeps blocks that nothing in the program's data or on its stacks points at:
// one that is mapped on its own and a small one by memory next to the former,
// one by thread-local storage, and one by a table that is protected once it is
// filled in.
__attribute__((noinline)) static int keep_some(void) {
    void *mapped = malloc(LARGE);
    void **own = next_to(mapped);
    if (!own) {
        // The block just fits into the gap behind a library, so that no page
        // is free before it. The next one lies elsewhere.
        void *first = mapped;
        mapped = malloc(LARGE);
        own = next_to(mapped);
        free(first);
    }
    void **table = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (!own || table == MAP_FAILED) return 0;
    own[1] = mapped;
    own[2] = malloc(100);
    of_thread = malloc(100);
    table[1] = malloc(100);
    printf("kept %p %p %p %p\n", own[1], own[2], of_thread, table[1]);
    mapped = NULL;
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
    if (!keep_some()) return 1;
    scrub_stack();
    printf("head %p at %p\n", (void *)head, (void *)&head);
    fflush(stdout);
    char line[16];
    if (!fgets(line, sizeof line, stdin)) return 1;
    return 0;
}
