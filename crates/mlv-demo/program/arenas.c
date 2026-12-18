/* Threads that allocate: malloc gives each an arena of its own. */
#define _GNU_SOURCE
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "demo.h"

enum { PICKERS = 3, ITEMS = 200, ITEM = 2000 };

/* Each is passed by the pickers and main together. */
static pthread_barrier_t filled, leaving;
static char *baskets[PICKERS + 1][ITEMS];

static void fill_basket(char **basket) {
    for (int i = 0; i < ITEMS; i++) {
        basket[i] = malloc(ITEM);
        memset(basket[i], 'i', ITEM);
    }
}

static void empty_basket(char **basket) {
    for (int i = 0; i < ITEMS; i++) free(basket[i]);
}

static void *pick(void *basket) {
    fill_basket(basket);
    pthread_barrier_wait(&filled);
    pthread_barrier_wait(&leaving);
    empty_basket(basket);
    return NULL;
}

void warehouse(void) {
    pthread_t pickers[PICKERS];
    char name[16];
    pthread_barrier_init(&filled, NULL, PICKERS + 1);
    pthread_barrier_init(&leaving, NULL, PICKERS + 1);
    fill_basket(baskets[PICKERS]);
    MLV_MARK("main's basket is full");
    if (!next_act()) return;
    for (int i = 0; i < PICKERS; i++) {
        pthread_create(&pickers[i], NULL, pick, baskets[i]);
        snprintf(name, sizeof name, "picker-%d", i + 1);
        pthread_setname_np(pickers[i], name);
    }
    pthread_barrier_wait(&filled);
    MLV_MARK("three threads filled theirs");
    bool asked = next_act();
    pthread_barrier_wait(&leaving);
    for (int i = 0; i < PICKERS; i++) pthread_join(pickers[i], NULL);
    if (!asked) return;
    MLV_MARK("the threads have ended");
    while (next_act()) {}
}
