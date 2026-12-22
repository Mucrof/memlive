/* library-sites: has the C library allocate for it in many ways, each in a
 * function of its own, uses_*, which is the site of what is allocated below
 * it. The first ones allocate through functions of the program whose names look
 * like the C library's, and are the sites then. */
#define _GNU_SOURCE
#include <dirent.h>
#include <pthread.h>
#include <regex.h>
#include <search.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <wchar.h>

#define OWN __attribute__((noinline))
/* The compiler takes `p` for used, and leaves its allocation in. As the last
 * thing in a function, it also keeps the call before it from being a jump, which
 * would leave no frame of the function. */
#define KEEP(p) __asm__ volatile("" : : "r"(p) : "memory")

static char text[1001];

OWN void *malloc_buffer(size_t n) { void *p = malloc(n); KEEP(p); return p; }
OWN void *reallocate_table(void *old, size_t n) { void *p = realloc(old, n); KEEP(p); return p; }
OWN char *strdup_lower(const char *s) { char *p = malloc(strlen(s) + 1); KEEP(p); return strcpy(p, s); }

OWN void uses_malloc_buffer(void) { KEEP(malloc_buffer(100)); }
OWN void uses_reallocate_table(void) { KEEP(reallocate_table(NULL, 100)); }
OWN void uses_strdup_lower(void) { KEEP(strdup_lower(text)); }

OWN void uses_strdup(void) { KEEP(strdup(text)); }
OWN void uses_strndup(void) { KEEP(strndup(text, 500)); }
OWN void uses_wcsdup(void) { KEEP(wcsdup(L"some text")); }
OWN void uses_reallocarray(void) { KEEP(reallocarray(NULL, 10, 10)); }
OWN void uses_asprintf(void) { char *p; if (asprintf(&p, "%01000d", 1) < 0) abort(); KEEP(p); }
OWN void uses_realpath(void) { KEEP(realpath("/proc/self", NULL)); }
OWN void uses_getcwd(void) { KEEP(getcwd(NULL, 0)); }
OWN void uses_opendir(void) { KEEP(opendir("/")); }
OWN void uses_setenv(void) { setenv("LIBRARY_SITES", text, 1); KEEP(text); }
OWN void uses_regcomp(void) { static regex_t r; if (regcomp(&r, "a*b[0-9]", REG_EXTENDED)) abort(); KEEP(&r); }
OWN FILE *uses_fopen(void) { FILE *f = fopen("/proc/self/maps", "r"); KEEP(f); return f; }
OWN void uses_getline(FILE *f) { char *line = NULL; size_t n = 0; if (getline(&line, &n, f) < 0) abort(); KEEP(line); }

OWN void uses_open_memstream(void) {
    char *p;
    size_t n;
    FILE *f = open_memstream(&p, &n);
    fwrite(text, 1, sizeof text, f);
    for (int i = 0; i < 20; i++) fwrite(text, 1, sizeof text, f);
    fclose(f);
    KEEP(p);
}

static int by_text(const void *a, const void *b) { return strcmp(a, b); }
OWN void uses_tsearch(void) { static void *root; tsearch(text, &root, by_text); KEEP(&root); }

static void *nothing(void *arg) { return arg; }
OWN void uses_pthread_create(void) { pthread_t t; if (pthread_create(&t, NULL, nothing, NULL)) abort(); pthread_join(t, NULL); }

int main(void) {
    memset(text, 'A', sizeof text - 1);
    uses_malloc_buffer();
    uses_reallocate_table();
    uses_strdup_lower();
    uses_strdup();
    uses_strndup();
    uses_wcsdup();
    uses_reallocarray();
    uses_asprintf();
    uses_realpath();
    uses_getcwd();
    uses_opendir();
    uses_setenv();
    uses_regcomp();
    uses_getline(uses_fopen());
    uses_open_memstream();
    uses_tsearch();
    uses_pthread_create();
    return 0;
}
