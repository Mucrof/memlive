/* A program that says what keeps each of its blocks alive, for the tests of what
 * memlive's leak scan finds (keepers.rs of mlv-testbed, and leak_scan.rs).
 *
 * It says a line for each block that it allocates, "block ADDRESS SIZE KEEPER...".
 * A keeper is one of its variables by name; "stack=TID", "registers=TID" or
 * "storage=TID" for what only that thread has; "ended" for the result of a thread
 * that has ended; or "mapped" for memory that it mapped itself. A block without a
 * keeper is lost. Then it says of one block which pointers lead to it from its
 * variable, "chain POINTER BLOCK BLOCK...", and "ready", and sleeps. It ends after
 * five minutes: a test that fails leaves it behind.
 *
 * Built without optimization, so that a pointer that it clears is really gone from
 * its stack: a scan takes any word that looks like a pointer for one. malloc has
 * exactly as many bytes for each block as it asks for. */
#define _GNU_SOURCE
#include <errno.h>
#include <malloc.h>
#include <pthread.h>
#include <semaphore.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

struct node {
    struct node *next, *other;
    char data[24];
};

enum { ROWS = 16, ENTRIES = 200 };

/* A table of chains, each entry with a block of its own. */
static struct node *cache[ROWS];
/* A block of each of the two, and what both of them lead to. */
static struct node *left, *right;
/* A cycle that a variable keeps. */
static struct node *ring;
/* What the stack of a thread points to as well. */
static struct node *both;
static __thread struct node *of_thread;
static sem_t done;
/* The thread that ends, once it runs. */
static volatile pid_t last;

static void *block(size_t size, const char *keepers) {
    void *made = calloc(1, size);
    if (!made) exit(1);
    printf("block %p %zu %s\n", made, malloc_usable_size(made), keepers);
    return made;
}

static struct node *node(struct node *next, struct node *other, const char *keepers) {
    struct node *made = block(sizeof *made, keepers);
    made->next = next;
    made->other = other;
    return made;
}

/* Overwrites the stack below the caller's frame, where the frames of calls that
 * have returned left copies of the pointers. */
static void scrub(void) {
    volatile char junk[16384];
    memset((char *)junk, 0, sizeof junk);
}

static void fill_the_cache(void) {
    for (int i = 0; i < ENTRIES; i++) {
        struct node **row = &cache[i % ROWS];
        *row = node(*row, block(1000, "cache"), "cache");
    }
    /* The last in its chain, and so the furthest away. */
    printf("chain %p", (void *)&cache[1]);
    struct node *n = cache[1];
    for (; n->next; n = n->next) printf(" %p", (void *)n);
    printf(" %p %p\n", (void *)n, (void *)n->other);
}

static void share(void) {
    struct node *shared = node(node(0, 0, "left right"), block(2008, "left right"), "left right");
    left = node(shared, 0, "left");
    /* From the middle of the block that is shared on. */
    right = node((struct node *)&shared->data[8], 0, "right");
}

static void close_the_ring(void) {
    struct node *first = node(0, 0, "ring"), *last = first;
    for (int i = 0; i < 7; i++) {
        last->next = node(0, last, "ring");
        last = last->next;
    }
    last->next = first;
    first->other = last;
    ring = first;
}

static void lose(void) {
    struct node *a = node(0, 0, ""), *b = node(a, block(504, ""), "");
    a->next = b;
    block(104, "");
}

static void keep_in_mapped_memory(void) {
    void **own = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (own == MAP_FAILED) exit(1);
    own[7] = node(0, 0, "mapped");
}

static void *keep_on_the_stack(void *unused) {
    (void)unused;
    char who[32];
    snprintf(who, sizeof who, "stack=%d", gettid());
    struct node *volatile own = node(block(3000, who), 0, who);
    struct node *volatile also = both;
    scrub();
    sem_post(&done);
    while (own && also) pause();
    return 0;
}

static void *keep_in_storage(void *unused) {
    (void)unused;
    char who[32];
    snprintf(who, sizeof who, "storage=%d", gettid());
    of_thread = node(block(4008, who), 0, who);
    scrub();
    sem_post(&done);
    for (;;) pause();
    return 0;
}

/* No address of the program's has such bits. */
#define HIDDEN 0xa5a5000000000000ul

static uintptr_t hidden_node(const char *who) {
    return (uintptr_t)node(block(5000, who), 0, who) ^ HIDDEN;
}

/* Sleeps for good, with the address that `hidden` hides in a register and nowhere
 * else. */
static void sleep_with(uintptr_t hidden) {
#if defined(__x86_64__)
    __asm__ volatile("mov %0, %%r12\n\t"
                     "xor %1, %%r12\n"
                     "1:\txor %%edi, %%edi\n\t"
                     "xor %%esi, %%esi\n\t"
                     "xor %%edx, %%edx\n\t"
                     "xor %%r10d, %%r10d\n\t"
                     "xor %%r8d, %%r8d\n\t"
                     "mov %2, %%eax\n\t"
                     "syscall\n\t"
                     "jmp 1b"
                     :
                     : "r"(hidden), "r"(HIDDEN), "i"(SYS_ppoll)
                     : "rax", "rcx", "rdx", "rsi", "rdi", "r8", "r10", "r11", "r12", "memory");
#elif defined(__aarch64__)
    __asm__ volatile("eor x19, %0, %1\n"
                     "1:\tmov x0, #0\n\t"
                     "mov x1, #0\n\t"
                     "mov x2, #0\n\t"
                     "mov x3, #0\n\t"
                     "mov x4, #0\n\t"
                     "mov x8, %2\n\t"
                     "svc #0\n\t"
                     "b 1b"
                     :
                     : "r"(hidden), "r"(HIDDEN), "i"(SYS_ppoll)
                     : "x0", "x1", "x2", "x3", "x4", "x8", "x19", "memory");
#else
#error "which register keeps its value through a system call here?"
#endif
}

static void *keep_in_a_register(void *unused) {
    (void)unused;
    char who[32];
    snprintf(who, sizeof who, "registers=%d", gettid());
    uintptr_t hidden = hidden_node(who);
    scrub();
    sem_post(&done);
    sleep_with(hidden);
    return 0;
}

/* What it returns is there for whoever joins it. Its own variables are gone. */
static void *leave_behind(void *unused) {
    (void)unused;
    of_thread = node(0, 0, "");
    last = gettid();
    return node(0, 0, "ended");
}

static void start(void *(*thread)(void *)) {
    pthread_t started;
    if (pthread_create(&started, 0, thread, 0)) exit(1);
    sem_wait(&done);
}

int main(void) {
    alarm(300);
    sem_init(&done, 0, 0);
    lose();
    fill_the_cache();
    share();
    close_the_ring();
    both = node(0, 0, "both");
    keep_in_mapped_memory();
    start(keep_on_the_stack);
    start(keep_in_storage);
    start(keep_in_a_register);
    /* The last, whose memory no other thread gets, and which nobody joins. */
    pthread_t ends;
    if (pthread_create(&ends, 0, leave_behind, 0)) return 1;
    while (!last || syscall(SYS_tgkill, getpid(), last, 0) == 0 || errno != ESRCH) usleep(1000);
    scrub();
    printf("ready\n");
    fflush(stdout);
    for (;;) pause();
}
