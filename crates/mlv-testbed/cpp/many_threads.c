/* More threads than the preload agent has large rings, for the test in
 * tests/threads.rs.
 *
 *   many_threads THREADS BLOCKS
 *
 * Each of THREADS threads allocates and frees BLOCKS blocks of 4244 bytes,
 * whose records take more room than a small ring holds, then waits until
 * every thread has and looks for a ring of the agent's that it holds (by its
 * thread id). Prints "own N small M fallback K": the threads that hold a
 * ring, those of them whose ring is a small one, and those that hold none.
 * Then prints "done" and waits for its input to close, the threads still
 * holding their rings.
 *
 * cc -O2 -pthread many_threads.c -o many_threads */
#define _GNU_SOURCE
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/stat.h>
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

static long blocks;
static pthread_barrier_t done;
static char *base;
/* For each thread: 0 holds no ring, 1 a large one, 2 a small one. */
static int *found;

static void *worker(void *arg) {
    long me = (long)arg;
    for (long i = 0; i < blocks; i++) {
        char *p = malloc(4244);
        __asm__ volatile("" : : "r"(p) : "memory");
        free(p);
    }
    pthread_barrier_wait(&done);
    const struct header *h = (const struct header *)base;
    uint32_t tid = (uint32_t)gettid();
    for (uint32_t i = 0; base && i < h->slots_used && i < h->slots; i++) {
        struct ring *r = ring_at(base, h, i);
        if (__atomic_load_n(&r->state, __ATOMIC_ACQUIRE) == RING_OWNED &&
            __atomic_load_n(&r->tid, __ATOMIC_RELAXED) == tid)
            found[me] = i < h->large_rings ? 1 : 2;
    }
    pthread_barrier_wait(&done);
    /* Held until the process ends: an exiting thread gives its ring back. */
    for (;;)
        pause();
    return NULL;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (argc < 3) {
        fputs("usage: many_threads THREADS BLOCKS\n", stderr);
        return 2;
    }
    int threads = atoi(argv[1]);
    blocks = atol(argv[2]);
    const char *env = getenv("MEMLIVE_AGENT_FD");
    struct stat st;
    if (env && fstat(atoi(env), &st) == 0 && st.st_size >= HEADER_BYTES) {
        base = mmap(NULL, st.st_size, PROT_READ, MAP_SHARED, atoi(env), 0);
        if (base == MAP_FAILED)
            base = NULL;
    }
    found = calloc(threads, sizeof *found);
    pthread_barrier_init(&done, NULL, threads + 1);
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 256 * 1024);
    for (long i = 0; i < threads; i++) {
        pthread_t t;
        if (pthread_create(&t, &attr, worker, (void *)i) != 0) {
            printf("no thread %ld\n", i);
            return 1;
        }
    }
    pthread_barrier_wait(&done);
    pthread_barrier_wait(&done);
    int own = 0, small = 0, none = 0;
    for (int i = 0; i < threads; i++) {
        own += found[i] != 0;
        small += found[i] == 2;
        none += found[i] == 0;
    }
    printf("own %d small %d fallback %d\n", own, small, none);
    puts("done");
    char line[64];
    while (fgets(line, sizeof line, stdin))
        ;
    return 0;
}
