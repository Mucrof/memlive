/* A process that forks, and a child that then writes to what they share. */
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "demo.h"

enum { PRICES = 8 << 20 };

static char *prices;

static void load_prices(void) {
    prices = malloc(PRICES);
    memset(prices, 1, PRICES);
}

static void change_half(void) {
    memset(prices, 2, PRICES / 2);
}

/* The child, which does as the parent says and ends when it does. */
static void follow(int orders, int answers) {
    char order;
    while (read(orders, &order, 1) == 1) {
        change_half();
        if (write(answers, &order, 1) != 1) return;
    }
}

void price_list(void) {
    int orders[2], answers[2];
    char done = 0;
    load_prices();
    MLV_MARK("the prices are loaded");
    if (!next_act() || pipe(orders) != 0 || pipe(answers) != 0) return;
    pid_t child = fork();
    if (child == 0) {
        close(orders[1]);
        follow(orders[0], answers[1]);
        return;
    }
    MLV_MARK("a child was forked");
    if (next_act()) {
        if (write(orders[1], "c", 1) != 1 || read(answers[0], &done, 1) != 1) return;
        MLV_MARK("the child changed half of them");
        while (next_act()) {}
    }
    close(orders[1]);
    waitpid(child, NULL, 0);
}
