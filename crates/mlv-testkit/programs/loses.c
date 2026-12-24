/* A small server that loses all that it allocates, for the tests of the text that
 * memlive shows in a lost block (leak_scan.rs).
 *
 * It loses a buffer with a request; a customer, whose name comes after a pointer; a
 * line with an escape sequence, which gives a terminal another title; and a table that
 * only has pointers. Then it sleeps. It ends after five minutes: a test that fails
 * leaves it behind.
 *
 * Built without optimization, so that no pointer to a block stays on its stack. */
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct customer {
    struct customer *next;
    char name[32];
};

static struct customer nobody;

static void *checked(void *block) {
    if (!block) exit(1);
    return block;
}

static void read_request(void) {
    char *buffer = checked(malloc(2900));
    strcpy(buffer, "GET /orders/206 HTTP/1.1\r\nHost: shop\r\n\r\n");
}

static void add_customer(void) {
    struct customer *made = checked(malloc(sizeof *made));
    made->next = &nobody;
    strcpy(made->name, "Ana Kovač");
}

static void log_payment(void) {
    char *line = checked(malloc(100));
    strcpy(line, "payment failed \x1b]0;a title of its own\x07");
}

static void make_table(void) {
    struct customer **table = checked(malloc(16 * sizeof *table));
    for (int i = 0; i < 16; i++) table[i] = &nobody;
}

/* Overwrites the stack below the caller's frame, where the frames of calls that
 * have returned left copies of the pointers. */
static void scrub(void) {
    volatile char junk[16384];
    memset((char *)junk, 0, sizeof junk);
}

int main(void) {
    alarm(300);
    read_request();
    add_customer();
    log_payment();
    make_table();
    scrub();
    for (;;) pause();
}
