/* A report that takes a lot of memory for less than a second. */
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "demo.h"

enum { NOTE_COUNT = 200, NOTE = 20000, PAGES = 60, PAGE = 1 << 20, PER_PAGE_US = 8000, READ_US = 200000 };

static char *notes[NOTE_COUNT];

static void write_notes(void) {
    for (int i = 0; i < NOTE_COUNT; i++) {
        notes[i] = malloc(NOTE);
        memset(notes[i], 'n', NOTE);
    }
}

static void make_report(void) {
    char *pages[PAGES];
    for (int i = 0; i < PAGES; i++) {
        pages[i] = malloc(PAGE);
        memset(pages[i], 'r', PAGE);
        usleep(PER_PAGE_US);
    }
    /* memlive reads the resident memory ten times a second: the peak lasts
     * long enough to be read whole. The tour goes to its mark later. */
    usleep(READ_US);
    MLV_MARK("the report is complete");
    for (int i = 0; i < PAGES; i++) free(pages[i]);
}

void notebook(void) {
    write_notes();
    MLV_MARK("notes written");
    if (!next_act()) return;
    make_report();
    while (next_act()) {}
}
