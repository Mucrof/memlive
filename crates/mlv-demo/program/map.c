/* Memory asked for, used, and given back. */
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "demo.h"

enum { MIB = 1 << 20, WORLD = 512 * MIB, DRAWN = 64 * MIB, PER_MIB_US = 10000, NAMES = 300, NAME = 400 };

static char *names[NAMES], *world;

static void write_names(void) {
    for (int i = 0; i < NAMES; i++) {
        names[i] = malloc(NAME);
        memset(names[i], 'n', NAME);
    }
}

static bool ask_for_world(void) {
    world = mmap(NULL, WORLD, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    return world != MAP_FAILED;
}

/* Slowly enough to be seen. */
static void draw(void) {
    for (int at = 0; at < DRAWN; at += MIB) {
        memset(world + at, 'w', MIB);
        usleep(PER_MIB_US);
    }
}

static void give_half_back(void) {
    madvise(world, DRAWN / 2, MADV_DONTNEED);
}

void game(void) {
    write_names();
    MLV_MARK("ready");
    if (!next_act()) return;
    if (!ask_for_world()) return;
    MLV_MARK("512 MiB asked for");
    if (!next_act()) return;
    draw();
    MLV_MARK("64 MiB written");
    if (!next_act()) return;
    give_half_back();
    MLV_MARK("32 MiB given back");
    while (next_act()) {}
}
