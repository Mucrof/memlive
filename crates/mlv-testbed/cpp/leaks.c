// A program that knows what it leaks: blocks nothing points to any more, of
// every kind malloc makes them, and blocks it keeps in every place a program
// keeps a pointer. It counts both as it allocates, says so, and ends in the
// way its first argument names:
//
//   return, exit, _exit, quick_exit, abort, segv: as called
//   last-thread      main leaves, and the thread left ends the process
//   handler          exit, with handlers that still use the heap
//   exec             executes itself, to end as "freed"
//   freed            frees what it allocated, and returns
//   children N       forks N children, one after the other, which leak a
//                    block each and exit
//   wait FILE        exits once there is a file FILE
//   term             exits once it gets SIGTERM, as a server does
//   big MIB BLOCK    keeps MIB mebibytes in blocks of BLOCK bytes, and exits
//
// Before it exits it says when, by CLOCK_MONOTONIC. Each site is a function
// of its own, which the compiler may not inline.

#define _GNU_SOURCE
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define SITE __attribute__((noinline))
// The compiler may not drop the block at `p`, nor what was written there.
#define USED(p) __asm__ volatile("" : : "r"(p) : "memory")

// What this program leaked and kept, by its own count.
static struct count {
    const char *what, *site;
    size_t bytes, blocks;
} counts[32];

static void *counted(const char *what, const char *site, void *p, size_t bytes) {
    struct count *c = counts;
    while (c->site && strcmp(c->site, site)) c++;
    c->what = what, c->site = site;
    c->bytes += bytes, c->blocks++;
    return p;
}

#define LEAK(size) counted("leaked", __func__, malloc(size), size)
#define KEEP(size) counted("kept", __func__, malloc(size), size)

struct node {
    struct node *next;
    char data[32];
};

// Not static: the compiler would see that nothing reads them, and drop what
// is written there.
struct node *kept_list;
char *kept_inside;
void *kept_by_array[64];
__thread void *kept_by_thread;

// A list whose head is gone: each block but one is pointed at by another.
SITE static void leak_list(void) {
    struct node *head = NULL;
    for (int i = 0; i < 10; i++) {
        struct node *n = LEAK(sizeof *n);
        n->next = head;
        head = n;
    }
    USED(head);
}

// Three blocks that point at each other, and nothing else at them.
SITE static void leak_ring(void) {
    struct node *a = LEAK(48), *b = LEAK(48), *c = LEAK(48);
    a->next = b, b->next = c, c->next = a;
    USED(a);
}

// Blocks of many sizes, some of which fill their chunks.
SITE static void leak_sizes(void) {
    for (int i = 0; i < 64; i++) {
        void *p = LEAK(16 + 8 * i);
        USED(p);
    }
}

// A block glibc maps on its own.
SITE static void leak_mapped(void) {
    char *p = LEAK(1 << 20);
    p[0] = 1;
    USED(p);
}

// Blocks of a thread that has ended: its stack, which glibc keeps for the
// next thread, still has their addresses.
SITE static void *leak_in_thread(void *arg) {
    void *volatile on_stack[5];
    for (int i = 0; i < 5; i++) on_stack[i] = LEAK(100);
    USED(on_stack);
    return arg;
}

// The last block of the heap: glibc points at the chunk after it.
SITE static void leak_last(void) {
    void *p = LEAK(24);
    USED(p);
}

SITE static void keep_list(void) {
    for (int i = 0; i < 20; i++) {
        struct node *n = KEEP(sizeof *n);
        n->next = kept_list;
        kept_list = n;
    }
}

SITE static void keep_by_its_middle(void) { kept_inside = (char *)KEEP(1000) + 500; }

SITE static void keep_in_array(void) {
    for (int i = 0; i < 64; i++) kept_by_array[i] = KEEP(16 + 8 * i);
}

SITE static void keep_in_thread_local(void) { kept_by_thread = KEEP(64); }

// A block that only the stack of a running thread points at.
static pthread_barrier_t running;
SITE static void *keep_on_a_stack(void *arg) {
    void *volatile mine = KEEP(300);
    USED(&mine);
    pthread_barrier_wait(&running);
    for (;;) pause();
    USED(&mine);
    return arg;
}

// As above, of the thread whose end is the process's: the block's address goes
// with the function's frame.
SITE static void *leak_by_returning(void *arg) {
    void *volatile mine = LEAK(300);
    USED(&mine);
    pthread_barrier_wait(&running);
    sleep(1);
    return arg;
}

// A block that only main's frame points at: it leaks when main returns, and is
// kept when main calls exit.
SITE static void *leak_by_main(void) { return LEAK(200); }
SITE static void *keep_in_main(void) { return KEEP(200); }

static void allocate(int ends) {
    pthread_t t;
    leak_list(), keep_list(), leak_ring(), keep_by_its_middle();
    keep_in_thread_local(), keep_in_array(), leak_sizes(), leak_mapped();
    pthread_create(&t, NULL, leak_in_thread, NULL);
    pthread_join(t, NULL);
    pthread_barrier_init(&running, NULL, 2);
    pthread_create(&t, NULL, ends ? leak_by_returning : keep_on_a_stack, NULL);
    pthread_barrier_wait(&running);
}

static void leave(int code) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    dprintf(1, "exits at %ld\n", t.tv_sec * 1000000000L + t.tv_nsec);
    exit(code);
}

static void say(void) {
    // Not through stdio, whose buffer is a block.
    for (struct count *c = counts; c->site; c++) {
        dprintf(1, "%s %s %zu %zu\n", c->what, c->site, c->bytes, c->blocks);
    }
    dprintf(1, "pid %d\n", getpid());
}

// At the exit, the program still uses its heap: what a handler frees is not
// live any more, and what only it leaks counts.
static void *for_handler;
SITE static void leak_in_handler(void) {
    free(for_handler);
    void *p = LEAK(72);
    USED(p);
    say();
}

static void children(int n) {
    struct timespec a, b;
    clock_gettime(CLOCK_MONOTONIC, &a);
    for (int i = 0; i < n; i++) {
        pid_t pid = fork();
        if (pid == 0) {
            leak_last();
            exit(0);
        }
        waitpid(pid, NULL, 0);
    }
    clock_gettime(CLOCK_MONOTONIC, &b);
    dprintf(1, "children %d us %ld\n", n, (b.tv_sec - a.tv_sec) * 1000000L + (b.tv_nsec - a.tv_nsec) / 1000);
}

static volatile sig_atomic_t told;
static void tell(int sig) { told = sig; }

static void *volatile crash;

int main(int argc, char **argv) {
    const char *how = argc > 1 ? argv[1] : "return";
    if (!strcmp(how, "freed")) {
        for (int i = 0; i < 100; i++) {
            void *p = malloc(64);
            USED(p);
            free(p);
        }
        return 0;
    }
    if (!strcmp(how, "children")) {
        children(argc > 2 ? atoi(argv[2]) : 10);
        return 0;
    }
    if (!strcmp(how, "big") && argc > 3) {
        size_t mib = strtoul(argv[2], NULL, 0), block = strtoul(argv[3], NULL, 0);
        for (size_t i = 0; i < (mib << 20) / block; i++) {
            struct node *n = malloc(block);
            memset(n, 1, block);
            n->next = kept_list;
            kept_list = n;
        }
        leave(0);
    }
    // Its address many times: the functions that run at the exit leave some
    // of main's frame as it was.
    void *volatile mine[256];
    if (strcmp(how, "last-thread")) {
        void *p = strcmp(how, "return") ? keep_in_main() : leak_by_main();
        for (int i = 0; i < 256; i++) mine[i] = p;
        USED(mine);
    }
    allocate(!strcmp(how, "last-thread"));
    if (!strcmp(how, "handler")) {
        for_handler = malloc(640);
        atexit(leak_in_handler);
        exit(0);
    }
    leak_last();
    say();
    if (!strcmp(how, "wait") && argc > 2) {
        while (access(argv[2], F_OK)) usleep(1000);
        leave(0);
    }
    if (!strcmp(how, "term")) {
        signal(SIGTERM, tell);
        while (!told) usleep(1000);
        leave(0);
    }
    if (!strcmp(how, "exit")) leave(3);
    if (!strcmp(how, "_exit")) _exit(4);
    if (!strcmp(how, "quick_exit")) quick_exit(5);
    if (!strcmp(how, "abort")) abort();
    if (!strcmp(how, "segv")) *(volatile int *)crash = 1;
    if (!strcmp(how, "last-thread")) pthread_exit(NULL);
    if (!strcmp(how, "exec")) execl("/proc/self/exe", argv[0], "freed", (char *)NULL);
    USED(mine);
    return 0;
}
