// Says where its variables and functions are, for the tests of what memlive calls the
// memory under the cursor. Then it loads the library named as its argument twice, which
// says the same of its own each time. The library is this file with -DLIBRARY.
//
// Each line is a kind, an address, a size and a name. The size of a function is 0: C does
// not tell it.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define SAY(kind, at, size, name) printf(kind " %#lx %lu " name "\n", (unsigned long)(at), (unsigned long)(size))

// The linker counts the addresses of what is not loaded from 0. In the program, the
// header of the file is there.
asm(".pushsection .never_loaded,\"\",@progbits\n.type never_loaded, @object\n.size never_loaded, 4096\n"
    "never_loaded: .zero 4096\n.popsection");
extern const char __ehdr_start[] __attribute__((visibility("hidden")));

#ifdef LIBRARY

int shelf[600] = {1};
static char store[20000];
static const short labels[40] = {1};

__attribute__((noinline)) static int lend(int book) { return store[book] + shelf[book] + labels[book % 40]; }

void say(void) {
    memset(store, 1, sizeof store);
    SAY("variable", shelf, sizeof shelf, "shelf");
    SAY("variable", store, sizeof store, "store");
    SAY("variable", labels, sizeof labels, "labels");
    SAY("function", lend, 0, "lend");
    SAY("nothing", __ehdr_start, 64, "header");
    printf("lent %d\n", lend(3));
    // Each time it is loaded, it has a C library of its own.
    fflush(stdout);
}

#else

static char image_cache[6 << 20];
static int settings[1000] = {1, 2, 3};
static const double rates[64] = {1.5};
static __thread long own[40];

// A compiler makes up a name for a text that it puts aside. That is no variable.
extern const char text[16] asm(".str.7");
asm(".pushsection .rodata\n.type .str.7, @object\n.size .str.7, 16\n.str.7: .zero 16\n.popsection");

__attribute__((noinline)) static double pay(int hours) { return hours * rates[hours % 64] + settings[hours]; }

int main(int argc, char **argv) {
    memset(image_cache, 1, sizeof image_cache);
    own[3] = argc;
    long local = 1;
    SAY("variable", image_cache, sizeof image_cache, "image_cache");
    SAY("variable", settings, sizeof settings, "settings");
    SAY("variable", rates, sizeof rates, "rates");
    SAY("function", main, 0, "main");
    SAY("function", pay, 0, "pay");
    SAY("nothing", text, sizeof text, "text");
    SAY("nothing", own, sizeof own, "own");
    SAY("nothing", &local, sizeof local, "local");
    SAY("nothing", __ehdr_start, 64, "header");
    printf("paid %f\n", pay(argc));
    fflush(stdout);
    for (int i = 0; i < 2; i++) {
        void *library = dlmopen(i ? LM_ID_NEWLM : LM_ID_BASE, argv[1], RTLD_NOW);
        void (*say)(void) = library ? (void (*)(void))dlsym(library, "say") : NULL;
        if (!say) {
            fprintf(stderr, "%s\n", dlerror());
            return 1;
        }
        say();
    }
    puts("ready");
    fflush(stdout);
    // Until the test ends it.
    for (;;) pause();
}

#endif
