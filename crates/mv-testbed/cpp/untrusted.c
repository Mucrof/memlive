/* A program that turns against mviewer, for the tests in tests/untrusted.rs:
 *
 *   untrusted rings
 *   untrusted idle
 *   untrusted dlmopen
 *
 * `rings` damages the preload agent's shared memory. It allocates and frees
 * blocks until it finds the agent's rings, printing "waiting" first: the
 * descriptor named in MVIEWER_AGENT_FD (it was launched with the agent),
 * or else the memory file "mviewer-agent-rings" among its descriptors (the
 * agent was loaded into it), with a ring its thread owns. Then it maps the
 * rings and writes bad sizes and garbage into their header (rings of 7
 * and 0 bytes, four billion of them); bytes that are no record into its
 * thread's ring and into the fallback ring, past their heads; and into a
 * free ring a head far past its tail, as if its thread had exited. It
 * tries to shrink the memory file to nothing and to grow it to twice its
 * size, printing "truncate 0: RESULT" and "truncate twice: RESULT"
 * (strerror's text, or "done"); then allocates and frees ten blocks of
 * 12345 bytes, which the test looks for, prints "done", and waits for its
 * input to close.
 *
 * `idle` prints "waiting", then allocates and frees a block every 10 ms
 * while it waits for a line on its input (the test meanwhile replaces its
 * files, or loads the agent into it); at each line it allocates and frees
 * the ten blocks of 12345 bytes and prints "done"; it ends when its input
 * closes. `dlmopen` does the same once it has loaded a second C library in
 * a namespace of its own (printing "no namespace: WHY" and ending if it
 * cannot).
 *
 * cc -O2 -fno-omit-frame-pointer untrusted.c -o untrusted */
#define _GNU_SOURCE
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* The layout of mv_ebpf_common::agent. */
struct header {
    uint64_t magic;
    uint32_t version, slots, ring_bytes, fallback_bytes, target_pid, flags, max_frames, sample_every;
    uint32_t detached, images;
    uint64_t clock_ns;
    uint32_t slots_used, fallback_lock, wake;
    uint64_t heartbeat_ns;
};
struct ring {
    uint64_t head;
    uint32_t state, tid;
    uint64_t calls, lost, sampled, sampled_ns, blocked_ns;
    uint32_t pid, writer_pad;
    uint64_t tail;
    uint64_t reader_pad[7];
};
_Static_assert(sizeof(struct ring) == 128, "the agent's ring header");
#define HEADER_BYTES 128
#define RING_OWNED 1
#define RING_RETIRED 2

static struct ring *ring_at(char *base, uint32_t i, uint32_t ring_bytes) {
    return (struct ring *)(base + HEADER_BYTES + (size_t)i * (sizeof(struct ring) + ring_bytes));
}

/* Writes `n` bytes that are no record into ring `r` of `size` bytes at its
 * head, and moves the head past them. */
static void scribble(struct ring *r, uint32_t size, size_t n) {
    char *data = (char *)(r + 1);
    for (size_t k = 0; k < n; k++)
        data[(r->head + k) & (size - 1)] = (char)(0xa5 ^ k);
    __atomic_store_n(&r->head, r->head + n, __ATOMIC_RELEASE);
}

/* A block allocated and freed, which the agent records. */
static void churn(size_t size) {
    char *p = malloc(size);
    if (p)
        memset(p, 1, size);
    __asm__ volatile("" : : "r"(p) : "memory");
    free(p);
}

/* The descriptor of the agent's rings: from the environment, or the
 * memory file of that name; -1 if there is none yet. */
static int rings_fd(void) {
    const char *env = getenv("MVIEWER_AGENT_FD");
    if (env)
        return atoi(env);
    DIR *d = opendir("/proc/self/fd");
    if (!d)
        return -1;
    int found = -1;
    struct dirent *e;
    char path[300], link[256];
    while ((e = readdir(d)) != NULL) {
        snprintf(path, sizeof path, "/proc/self/fd/%s", e->d_name);
        ssize_t n = readlink(path, link, sizeof link - 1);
        if (n > 0) {
            link[n] = 0;
            if (strncmp(link, "/memfd:mviewer-agent-rings", 26) == 0)
                found = atoi(e->d_name);
        }
    }
    closedir(d);
    return found;
}

static void rings(void) {
    puts("waiting");
    fflush(stdout);
    const struct timespec pause = {0, 10 * 1000 * 1000};
    int fd = -1;
    char *base = NULL;
    size_t size = 0;
    struct ring *mine = NULL;
    pid_t tid = gettid();
    for (int tries = 0; !mine; tries++) {
        if (tries == 3000) {
            puts("no rings");
            exit(1);
        }
        churn(100);
        nanosleep(&pause, NULL);
        if (fd < 0 && (fd = rings_fd()) >= 0) {
            struct stat st;
            if (fstat(fd, &st) != 0 || st.st_size < HEADER_BYTES) {
                fd = -1;
                continue;
            }
            size = st.st_size;
            base = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
            if (base == MAP_FAILED) {
                perror("mapping the rings");
                exit(1);
            }
        }
        if (!base)
            continue;
        struct header *h = (struct header *)base;
        for (uint32_t i = 0; i < h->slots; i++) {
            struct ring *r = ring_at(base, i, h->ring_bytes);
            if (r->state == RING_OWNED && r->tid == (uint32_t)tid)
                mine = r;
        }
    }
    struct header *h = (struct header *)base;
    uint32_t slots = h->slots, ring_bytes = h->ring_bytes, fallback_bytes = h->fallback_bytes;
    /* The header: bad sizes and garbage. */
    h->magic = 0x0123456789abcdefULL;
    h->version = 0xffffffff;
    h->slots = 0xffffffff;
    h->ring_bytes = 7;
    h->fallback_bytes = 0;
    h->slots_used = 0xffffffff;
    h->max_frames = 0xffff;
    h->sample_every = 0;
    /* Bytes that are no record, in this thread's ring and in the fallback
     * ring. */
    scribble(mine, ring_bytes, 256);
    scribble(ring_at(base, slots, ring_bytes), fallback_bytes, 128);
    /* A free ring said given back, with more unread than a ring holds. */
    for (uint32_t i = 0; i < slots; i++) {
        struct ring *r = ring_at(base, i, ring_bytes);
        if (r->state == 0) {
            r->pid = 1;
            r->tail = 0;
            r->head = 1ULL << 40;
            __atomic_store_n(&r->state, RING_RETIRED, __ATOMIC_RELEASE);
            break;
        }
    }
    /* Shrink the memory file under mviewer's mapping, then grow it. */
    const char *names[2] = {"0", "twice"};
    off_t sizes[2] = {0, (off_t)size * 2};
    for (int k = 0; k < 2; k++) {
        int ok = ftruncate(fd, sizes[k]) == 0;
        printf("truncate %s: %s\n", names[k], ok ? "done" : strerror(errno));
        fflush(stdout);
    }
    for (int k = 0; k < 10; k++)
        churn(12345);
    puts("done");
    fflush(stdout);
}

/* See the comment at the top. */
static void idle(void) {
    puts("waiting");
    fflush(stdout);
    struct pollfd in = {0, POLLIN, 0};
    char line[64];
    for (;;) {
        churn(100);
        if (poll(&in, 1, 10) <= 0)
            continue;
        if (read(0, line, sizeof line) <= 0)
            exit(0);
        for (int k = 0; k < 10; k++)
            churn(12345);
        puts("done");
        fflush(stdout);
    }
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fputs("usage: untrusted rings|idle|dlmopen\n", stderr);
        return 2;
    }
    if (strcmp(argv[1], "rings") == 0)
        rings();
    else if (strcmp(argv[1], "idle") == 0)
        idle();
    else if (strcmp(argv[1], "dlmopen") == 0) {
        if (!dlmopen(LM_ID_NEWLM, "libc.so.6", RTLD_NOW | RTLD_LOCAL)) {
            printf("no namespace: %s\n", dlerror());
            return 2;
        }
        idle();
    } else {
        fprintf(stderr, "untrusted: unknown case %s\n", argv[1]);
        return 2;
    }
    char c;
    while (read(0, &c, 1) > 0) {
    }
    return 0;
}
