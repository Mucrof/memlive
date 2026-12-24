/* A shop that loses a little memory with every visitor. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "demo.h"

enum { CATALOG = 9600 << 10, PAGE = 6000 };

/* Twenty visitors a second, until a shop that nobody watches any more has
 * lost 50 MiB. */
enum { BETWEEN_VISITORS_MS = 50, MOST_VISITORS = 50 << 10 };

/* It begins with a text, so that memlive shows whose session leaked. */
struct session {
    char cart[1020];
    int visitor;
};

static const char *const CARTS[] = {"2 lamps, 1 book", "1 chair", "2 cups, 1 plate", "3 candles"};

static char *catalog;
static struct session *latest;

/* Large, and kept for as long as the shop is open: no leak. In one block, so
 * that memlive never sees a part of it: on a slow machine, one that came block
 * by block would be a site that only grew, too. */
static void load_catalog(void) {
    catalog = malloc(CATALOG);
    memset(catalog, 'c', CATALOG);
}

/* Small, and never freed: once the next visitor comes, nothing points to this
 * one's session any more. */
static void start_session(int visitor) {
    struct session *session = malloc(sizeof *session);
    memset(session, 0, sizeof *session);
    session->visitor = visitor;
    const char *cart = CARTS[visitor % (sizeof CARTS / sizeof *CARTS)];
    snprintf(session->cart, sizeof session->cart, "visitor %d: %s", visitor, cart);
    latest = session;
}

/* Freed as soon as it is sent. */
static void show_page(void) {
    char *page = malloc(PAGE);
    memset(page, 'p', PAGE);
    free(page);
}

static void serve_visitor(int visitor) {
    start_session(visitor);
    show_page();
}

void shop(void) {
    load_catalog();
    MLV_MARK("the shop is ready");
    if (!next_act()) return;
    serve_visitor(1);
    MLV_MARK("the first visitor");
    for (int visitor = 2; asked_within(BETWEEN_VISITORS_MS) != THE_END;)
        if (visitor <= MOST_VISITORS) serve_visitor(visitor++);
}
