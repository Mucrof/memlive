// crashes KIND: a program that a signal ends, in its second thread, for
// checking what memlive reads from its core file. Before that it prints what
// the core file should say:
//
//   thread <tid>                    the thread that gets the signal
//   block <address> <usable size>   every block of the list it keeps
//   word <address> <value>          a variable on that thread's stack
//   at <address>                    where a "constant" crash writes
//   map <a line of /proc/self/maps> every mapping, at the end
//
// KIND is how it ends: "null" writes to a field of a structure at address 0,
// "constant" to memory that can only be read, "wild" to an address no program
// can have; "stack" calls itself without end, "jump" calls an address where
// nothing is, "abort" calls abort(), and "handler" does that in a signal's
// handler, on a stack of its own, after a write to address 0. "assert" fails an
// assertion and "free" frees a block twice: glibc then says so and calls
// abort() itself.

#include <assert.h>
#include <malloc.h>
#include <pthread.h>
#include <semaphore.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

struct node {
    struct node *next;
    long payload[5];
};

static struct node *list;
static const char *kind;

// Posted once the first thread is past creating the second one. glibc has no
// unwind information for the code right after that system call, as the new
// thread goes on from there too, on a stack of its own. What gdb says of the
// first thread's stack there is a guess.
static sem_t created;

__attribute__((noinline)) static int deeper(int n) {
    volatile char frame[4096];
    frame[0] = (char)n;
    return n < 0 ? 0 : deeper(n + 1) + frame[0];
}

// Prints the mappings. The file stays open: closing it would free memory, and
// the mappings printed must be those the core file has.
static void print_maps(void) {
    static char text[1 << 16], line[4352];
    FILE *f = fopen("/proc/self/maps", "r");
    if (f == NULL) return;
    setvbuf(f, text, _IOFBF, sizeof text);
    while (fgets(line, sizeof line, f) != NULL) printf("map %s", line);
    fflush(stdout);
}

__attribute__((noinline)) static void on_signal(int signal) {
    (void)signal;
    abort();
}

// Has SIGSEGV handled on a stack of its own, in the heap.
static void handle_signal(void) {
    stack_t own = {.ss_sp = malloc(1 << 16), .ss_size = 1 << 16};
    struct sigaction action = {.sa_handler = on_signal, .sa_flags = SA_ONSTACK};
    sigaltstack(&own, NULL);
    sigaction(SIGSEGV, &action, NULL);
}

static void *end(void *unused) {
    (void)unused;
    sem_wait(&created);
    volatile uint64_t word = 0x6d656d6c69766521;
    char *constant = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (!strcmp(kind, "handler")) handle_signal();
    printf("thread %ld\n", (long)syscall(SYS_gettid));
    printf("word %p %llx\n", (void *)&word, (unsigned long long)word);
    printf("at %p\n", (void *)(constant + 0x123));
    print_maps();
    if (!strcmp(kind, "null") || !strcmp(kind, "handler")) {
        struct node *volatile none = NULL;
        none->payload[1] = 7;
    } else if (!strcmp(kind, "constant")) {
        *(volatile char *)(constant + 0x123) = 1;
    } else if (!strcmp(kind, "wild")) {
        *(volatile long *)0x4141414141414141 = 1;
    } else if (!strcmp(kind, "stack")) {
        deeper(0);
    } else if (!strcmp(kind, "jump")) {
        ((void (*)(void))(uintptr_t)0x1234)();
    } else if (!strcmp(kind, "assert")) {
        struct node *none = NULL;
        assert(none != NULL);
    } else if (!strcmp(kind, "free")) {
        void *volatile block = malloc(24);
        free(block);
        free(block);
    } else {
        abort();
    }
    return NULL;
}

int main(int argc, char **argv) {
    static char out[1 << 16];
    setvbuf(stdout, out, _IOFBF, sizeof out);
    kind = argc > 1 ? argv[1] : "abort";
    for (int i = 0; i < 100; i++) {
        struct node *n = malloc(sizeof *n + (size_t)i * 8);
        memset(n, i, sizeof *n);
        n->next = list;
        list = n;
        printf("block %p %zu\n", (void *)n, malloc_usable_size(n));
    }
    // This thread then has a cache of freed chunks, as in most programs. The key
    // in it tells which chunks are in the other thread's, of which gdb's core
    // files hold nothing.
    free(malloc(24));
    pthread_t thread;
    sem_init(&created, 0, 0);
    if (pthread_create(&thread, NULL, end, NULL) != 0) return 1;
    sem_post(&created);
    pthread_join(thread, NULL);
    return 0;
}
