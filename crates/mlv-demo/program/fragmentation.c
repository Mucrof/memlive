/* A mailbox that stays large after most of its letters were deleted. */
#include <malloc.h>
#include <stdlib.h>
#include <string.h>

#include "demo.h"

enum { LETTERS = 20000, LETTER = 1000, KEPT_ONE_IN = 10 };

static char *letters[LETTERS];

static void receive_letters(void) {
    for (int i = 0; i < LETTERS; i++) {
        letters[i] = malloc(LETTER);
        memset(letters[i], 'l', LETTER);
    }
}

/* The last letter stays too: the heap's end, which free gives back by itself,
 * is then not free. From there to the first: the few blocks that malloc keeps
 * for the thread's next calls, and their pages with them, are those freed
 * first, and the tour looks at the heap's start. */
static void delete_old_letters(void) {
    for (int i = LETTERS - 2; i > 0; i--) {
        if (i % KEPT_ONE_IN == 0) continue;
        free(letters[i]);
        letters[i] = NULL;
    }
}

void mailbox(void) {
    receive_letters();
    MLV_MARK("20 000 letters received");
    if (!next_act()) return;
    delete_old_letters();
    MLV_MARK("9 of 10 letters deleted");
    if (!next_act()) return;
    malloc_trim(0);
    MLV_MARK("malloc_trim");
    while (next_act()) {}
}
