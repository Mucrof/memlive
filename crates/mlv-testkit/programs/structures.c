// structures: a program that keeps linked structures, for following pointers
// from block to block. It prints each, "ready", and waits for a line on stdin, or
// to be killed where stdin is at its end, as under memlive.
//
//   list <variable> <blocks> <steps>       a list whose nodes lie in its order
//   shuffled <variable> <blocks> <steps>   one whose next node can be anywhere
//   tree <variable> <blocks> <steps>       a binary tree
//
// <variable> is where the pointer to the first node lies, and <steps> how many
// pointers lead to the last blocks from there, one after the other. Between the
// nodes lie blocks that nothing in a structure points to. The first node of the
// list also points to a buffer of 4 MiB, of which the program touched the last
// page only: that one holds the pointer to a block of its own.

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define NODES 400
#define LEVELS 8
#define BUFFER (4 << 20)

struct node {
    struct node *next;
    void *data;
    long value;
};

struct branch {
    struct branch *left, *right;
    long value;
};

static struct node *list, *shuffled;
static struct branch *tree;
static void *others[2 * NODES];

__attribute__((noinline)) static struct node *make_list(int shuffle, void **other) {
    struct node *nodes[NODES];
    for (int i = 0; i < NODES; i++) {
        nodes[i] = calloc(1, sizeof *nodes[i]);
        other[i] = calloc(1, 40);
    }
    uint64_t x = 88172645463325252;
    for (int i = NODES - 1; shuffle && i > 0; i--) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        struct node *swapped = nodes[i];
        nodes[i] = nodes[x % (i + 1)];
        nodes[x % (i + 1)] = swapped;
    }
    for (int i = 0; i + 1 < NODES; i++) nodes[i]->next = nodes[i + 1];
    struct node *first = nodes[0];
    // What is left of the addresses on the stack leads nowhere.
    memset(nodes, 0, sizeof nodes);
    __asm__ volatile("" : : "r"(nodes) : "memory");
    return first;
}

__attribute__((noinline)) static struct branch *make_tree(int levels) {
    if (levels == 0) return NULL;
    struct branch *b = calloc(1, sizeof *b);
    b->left = make_tree(levels - 1);
    b->right = make_tree(levels - 1);
    return b;
}

int main(void) {
    list = make_list(0, others);
    shuffled = make_list(1, others + NODES);
    tree = make_tree(LEVELS);
    char *buffer = malloc(BUFFER);
    list->data = buffer;
    *(void **)(buffer + BUFFER - 8) = calloc(1, 100);
    printf("list %p %d %d\n", (void *)&list, NODES + 2, NODES);
    printf("shuffled %p %d %d\n", (void *)&shuffled, NODES, NODES);
    printf("tree %p %d %d\nready\n", (void *)&tree, (1 << LEVELS) - 1, LEVELS);
    fflush(stdout);
    char line[16];
    if (!fgets(line, sizeof line, stdin)) pause();
    return 0;
}
