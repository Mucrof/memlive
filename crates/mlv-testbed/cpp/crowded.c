/* A program whose threads take every ring of the preload agent, and that
 * then executes itself, for the test in tests/threads.rs: the agent's record
 * that a new program started goes to the shared fallback ring, as do the new
 * program's records after it.
 *
 *   crowded THREADS ROUNDS PACE_NS
 *
 * Prints "waiting" and waits for a line on its input. Then, ROUNDS times:
 * starts THREADS threads, each of which allocates and frees a block (which
 * gives it a ring of its own while one is free) and then waits; once all
 * have, executes itself. The program executed says where the agent puts
 * its records, "ring own" if a ring is its own, else "ring fallback";
 * allocates and frees a block of 4242 bytes every PACE_NS nanoseconds for
 * a second, and prints "count N", the blocks it allocated. After the last
 * round it prints "done" and waits for its input to close.
 *
 * cc -O2 crowded.c -o crowded */
#define _GNU_SOURCE
#include <dirent.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* The layout of mlv_ebpf_common::agent, as far as it is read here. */
struct exit_place {
    uint32_t pid, state, tid, pad;
    uint64_t sp, regs[12], pad2;
};
struct header {
    uint64_t magic;
    uint32_t version, slots, ring_bytes, fallback_bytes, target_pid, flags, max_frames, sample_every;
    uint32_t detached, images;
    uint64_t clock_ns;
    uint32_t slots_used, fallback_lock, wake;
    uint64_t heartbeat_ns;
    uint64_t stopped_ns, unread, ring_lost;
    uint32_t skipped_slots, foreign_slots;
    uint32_t large_rings, small_ring_bytes, free_hint;
    uint32_t keeper, exit_wake, exit_pad;
    struct exit_place exits[16];
};
/* The header takes whole cache lines. */
#define HEADER_BYTES 2240
_Static_assert((sizeof(struct header) + 63) / 64 * 64 == HEADER_BYTES, "the agent's header");
struct ring {
    uint64_t head;
    uint32_t state, tid;
    uint64_t calls, lost, sampled, sampled_ns, blocked_ns;
    uint32_t pid, writer_pad;
    uint64_t tail;
    uint64_t reader_pad[7];
};
_Static_assert(sizeof(struct ring) == 128, "the agent's ring header");
#define RING_OWNED 1

/* Where ring `i` starts: the large rings first, then the small ones. */
static struct ring *ring_at(char *base, const struct header *h, uint32_t i) {
    uint64_t large = i < h->large_rings ? i : h->large_rings;
    return (struct ring *)(base + HEADER_BYTES + large * (sizeof(struct ring) + h->ring_bytes) +
                           (i - large) * (sizeof(struct ring) + h->small_ring_bytes));
}

/* "own" if a ring of the agent is this process's and owned, "fallback" if
 * none is, "unknown" without the rings. */
static const char *where(void) {
    const char *env = getenv("MEMLIVE_AGENT_FD");
    struct stat st;
    if (!env || fstat(atoi(env), &st) != 0 || st.st_size < HEADER_BYTES)
        return "unknown";
    char *base = mmap(NULL, st.st_size, PROT_READ, MAP_SHARED, atoi(env), 0);
    if (base == MAP_FAILED)
        return "unknown";
    struct header *h = (struct header *)base;
    const char *found = "fallback";
    for (uint32_t i = 0; i < h->slots; i++) {
        struct ring *r = ring_at(base, h, i);
        if (__atomic_load_n(&r->pid, __ATOMIC_RELAXED) == (uint32_t)getpid() &&
            __atomic_load_n(&r->state, __ATOMIC_ACQUIRE) == RING_OWNED)
            found = "own";
    }
    munmap(base, st.st_size);
    return found;
}

static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
static int ready;

static void *holder(void *arg) {
    (void)arg;
    char *p = malloc(100);
    __asm__ volatile("" : : "r"(p) : "memory");
    free(p);
    pthread_mutex_lock(&mu);
    ready++;
    pthread_cond_broadcast(&cv);
    pthread_mutex_unlock(&mu);
    for (;;)
        pause();
    return NULL;
}

static double now_s(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

/* Starts the threads, then executes itself for round `rounds`. */
static void crowd(char **argv, int rounds) {
    int threads = atoi(argv[1]);
    for (int i = 0; i < threads; i++) {
        pthread_t t;
        if (pthread_create(&t, NULL, holder, NULL) != 0) {
            printf("no thread %d\n", i);
            exit(1);
        }
    }
    pthread_mutex_lock(&mu);
    while (ready < threads)
        pthread_cond_wait(&cv, &mu);
    pthread_mutex_unlock(&mu);
    char left[16];
    snprintf(left, sizeof left, "%d", rounds);
    char *args[] = {"/proc/self/exe", argv[1], left, argv[3], "executed", NULL};
    execv("/proc/self/exe", args);
    puts("no exec");
    exit(1);
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (argc < 4) {
        fputs("usage: crowded THREADS ROUNDS PACE_NS\n", stderr);
        return 2;
    }
    int rounds = atoi(argv[2]);
    if (argc == 4) {
        puts("waiting");
        char line[64];
        if (!fgets(line, sizeof line, stdin))
            return 1;
        crowd(argv, rounds);
    }
    printf("ring %s\n", where());
    double pace = atof(argv[3]) / 1e9, end = now_s() + 1, next = now_s();
    unsigned long count = 0;
    while (now_s() < end) {
        char *p = malloc(4242);
        __asm__ volatile("" : : "r"(p) : "memory");
        free(p);
        count++;
        next += pace;
        while (now_s() < next)
            ;
    }
    printf("count %lu\n", count);
    if (rounds > 1)
        crowd(argv, rounds - 1);
    puts("done");
    char line[64];
    while (fgets(line, sizeof line, stdin))
        ;
    return 0;
}
