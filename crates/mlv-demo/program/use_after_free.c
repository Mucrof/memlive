/* A session that is used after it was freed, when its block is an order. */
#include <stdlib.h>
#include <string.h>

#include "demo.h"

/* Of one size, with a text where malloc writes nothing into a free block: it
 * keeps its list of them in the first 16 bytes. */
struct user {
    long balance;
    long visits;
    char name[32];
};

struct order {
    long price;
    long number;
    char item[32];
};

/* In .data: memlive then says what file a pointer found here is in. */
static struct user *user __attribute__((section(".data")));
static struct order *order __attribute__((section(".data")));
static long shown;

static void log_in(const char *name) {
    user = malloc(sizeof *user);
    user->balance = 100;
    user->visits = 1;
    strcpy(user->name, name);
}

/* `user` still points to what is freed here. */
static void log_out(void) {
    free(user);
}

/* The allocator hands out the block freed last to the next that asks for its
 * size. */
static void place_order(const char *item) {
    order = malloc(sizeof *order);
    order->price = 9999;
    order->number = 1;
    strcpy(order->item, item);
}

static void show_balance(void) {
    shown = user->balance;
}

void shop_counter(void) {
    log_in("alice");
    MLV_MARK("alice logged in");
    if (!next_act()) return;
    log_out();
    MLV_MARK("alice logged out");
    if (!next_act()) return;
    place_order("a piano");
    show_balance();
    MLV_MARK("a piano ordered");
    while (next_act()) {}
}
