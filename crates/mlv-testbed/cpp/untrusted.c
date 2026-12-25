/* A program that turns against memlive, for the tests in tests/untrusted.rs:
 *
 *   untrusted rings
 *   untrusted forge SIBLING
 *   untrusted images N RINGS
 *   untrusted forks N
 *   untrusted orphan
 *   untrusted setuid PROGRAM
 *   untrusted idle
 *   untrusted dlmopen
 *   untrusted stop
 *   untrusted times
 *
 * `rings` damages the preload agent's shared memory. It prints "waiting",
 * then allocates and frees blocks until it finds the agent's rings (rings.h
 * says how) and in them one that its thread owns. Then it maps the rings
 * and writes bad sizes and garbage into their header (rings of 7 and 0
 * bytes, four billion of them); bytes that are no record into its thread's
 * ring and into the fallback ring, past their heads; and into a free ring a
 * head far past its tail, as if its thread had exited. Fifty times, a
 * millisecond apart, it asks for a copy of its memory as a program does at
 * its exit, at every place there is for that, with a stack pointer and
 * registers that point nowhere; then it writes garbage into the word held
 * by the thread of memlive's that makes the copies. It tries to shrink the
 * memory file to nothing and to grow it to twice its size, printing
 * "truncate 0: RESULT" and "truncate twice: RESULT" (strerror's text, or
 * "done"); then allocates and frees ten blocks of 12345 bytes, which the
 * test looks for, prints "done", and waits for its input to close.
 *
 * `forge` names other processes as its children in the agent's memory. It
 * forks a child at once, and another once it has found its ring as above,
 * both with _Fork, which runs no fork handler: the agent never hears of
 * them, and they wait without allocating. Then it takes a ring of its own
 * and writes records into it that say it forked process 1, process SIBLING
 * (one of the test's) and its own parent, that process 4194311 (none can
 * have that pid) started a program, and that it forked its second child,
 * in a record written as its own rather than the child's; an allocation
 * said to be process 1's; and, as the agent would write them, that it
 * forked its second child and its first. It prints "children FIRST SECOND",
 * allocates and frees ten blocks of 12345 bytes, prints "done", and waits
 * for its input to close, then ends its children.
 *
 * `images` says, N times over in RINGS rings, the fallback ring among them,
 * that it started a program: it finds its ring as above, takes as many of the
 * free rings as its own as there are, writes N records into each that say it
 * started a program (IMAGE, naming itself), and only then moves their heads
 * past them, all at once. The records of each ring are older than those of
 * the ring before it. It prints "images TAKEN N", allocates and frees the ten
 * blocks of 12345 bytes, prints "done", and waits for its input to close.
 *
 * `forks` names a new process as its child in each of N records: it finds
 * its ring as above, then writes into the fallback ring, as fast as the
 * ring takes them, N records that say it forked a child, each naming
 * another pid from 5000000 up (above any pid_max), written as that child's
 * own. It writes them in two halves: after the first it prints "half" and
 * waits for a line on its input. Then it prints "forged N", allocates and
 * frees the ten blocks, prints "done", and waits for its input to close.
 *
 * `orphan` forks a child with fork(), which the agent reports, prints
 * "child PID" and ends. The child finds its ring as above and waits for a
 * line "forge CHILD PARENT" on its input; it then takes a free ring and
 * writes a record into it that says process PARENT forked CHILD, written
 * as CHILD's own, allocates and frees the ten blocks, prints "done", and
 * waits for its input to close.
 *
 * `setuid` finds its ring as above, then starts PROGRAM, a copy of sleep
 * meant to be setuid root, as "PROGRAM 600" with _Fork(), which the agent
 * does not see; once the child's files in /proc are root's, it takes a
 * free ring and writes a record into it that says it forked the child,
 * written as the child's own. It prints "child PID", allocates and frees
 * the ten blocks, prints "done", waits for its input to close, and ends
 * the child.
 *
 * `idle` prints "waiting", then allocates and frees a block every 10 ms
 * while it waits for a line on its input (the test meanwhile replaces its
 * files, or loads the agent into it); at each line it allocates and frees
 * the ten blocks of 12345 bytes and prints "done"; it ends when its input
 * closes. `dlmopen` does the same once it has loaded a second C library in
 * a namespace of its own (printing "no namespace: WHY" and ending if it
 * cannot).
 *
 * `stop` says its agent stopped by itself. It finds its ring as `rings`
 * does, printing "waiting" first, then writes into the header what an
 * agent that stops by itself leaves there, with counts no agent reaches: 7
 * slots sealed, and records never read and records dropped, each the
 * largest count there is; then sets `detached` to say the agent stopped,
 * prints "done", and waits for its input to close.
 *
 * `times` writes records of times that no clock shows here. It finds its ring
 * as above, takes a free ring, and writes five allocations of 54321 bytes into
 * it, made at 0, 1 ns after it, in an hour, and at the last times that fit. Then
 * it allocates and frees the ten blocks, prints "done", and waits for its input
 * to close.
 *
 * cc -O2 -fno-omit-frame-pointer untrusted.c -o untrusted -ldl */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "rings.h"

/* mlv_ebpf_common::agent::RecordHeader, and the kinds of records forged. */
struct record {
    uint16_t len;
    uint8_t kind, func;
    uint32_t tid;
    uint64_t entry_ns, ts_ns;
    uint64_t args[3];
    uint64_t ret;
    uint16_t nframes, payload;
    uint32_t pid;
};
_Static_assert(sizeof(struct record) == 64, "the agent's record header");
#define KIND_ALLOC 20
#define KIND_FORK 25
#define KIND_IMAGE 26
#define FUNC_MALLOC 1
/* Above any pid_max Linux allows. */
#define NO_PID 4194311
#define FORGED_PIDS 5000000
/* Most rings `images` takes, the fallback ring among them. Each record
 * there has the reader look at every ring taken. */
#define TAKEN 4096

/* Writes `n` bytes that are no record into ring `v` at its head, and moves the
 * head past them. */
static void scribble(struct view v, size_t n) {
    for (size_t k = 0; k < n; k++)
        v.data[(v.r->head + k) & (v.size - 1)] = (char)(0xa5 ^ k);
    __atomic_store_n(&v.r->head, v.r->head + n, __ATOMIC_RELEASE);
}

/* A block allocated and freed, which the agent records. */
static void churn(size_t size) {
    char *p = malloc(size);
    if (p)
        memset(p, 1, size);
    __asm__ volatile("" : : "r"(p) : "memory");
    free(p);
}

/* The agent's rings, mapped, and the ring of this thread. */
struct rings {
    int fd;
    char *base;
    size_t size;
    struct view mine;
};

/* Allocates and frees blocks until the agent has given this thread a ring,
 * and maps the rings; prints "no rings" and ends if that never happens. */
static struct rings find_rings(void) {
    const struct timespec pause = {0, 10 * 1000 * 1000};
    int fd = -1;
    char *base = NULL;
    size_t size = 0;
    struct view mine = {0};
    pid_t tid = gettid();
    for (int tries = 0; !mine.r; tries++) {
        if (tries == 3000) {
            puts("no rings");
            exit(1);
        }
        churn(100);
        nanosleep(&pause, NULL);
        if (fd < 0 && (fd = open_rings()) >= 0) {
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
        for (uint32_t i = 0; i < h->slots && i < h->slots_used; i++) {
            struct ring *r = ring_at(base, i);
            if (r->state == RING_OWNED && r->tid == (uint32_t)tid)
                mine = view_of(base, layout_of(h), i);
        }
    }
    return (struct rings){fd, base, size, mine};
}

/* A ring of this process's own, taken from the free ones; prints "no free ring"
 * and ends if there is none. */
static struct view take_ring(struct rings found) {
    struct header *h = (struct header *)found.base;
    struct layout l = layout_of(h);
    uint32_t i = __atomic_fetch_add(&h->slots_used, 1, __ATOMIC_ACQ_REL);
    if (i >= l.slots) {
        puts("no free ring");
        exit(1);
    }
    struct view v = view_of(found.base, l, i);
    v.r->pid = getpid();
    v.r->tid = gettid();
    __atomic_store_n(&v.r->state, RING_OWNED, __ATOMIC_RELEASE);
    return v;
}

static void rings(void) {
    puts("waiting");
    fflush(stdout);
    struct rings found = find_rings();
    int fd = found.fd;
    char *base = found.base;
    size_t size = found.size;
    struct header *h = (struct header *)base;
    struct layout l = layout_of(h);
    /* The header: bad sizes and garbage. */
    h->magic = 0x0123456789abcdefULL;
    h->version = 0xffffffff;
    h->slots = 0xffffffff;
    h->ring_bytes = 7;
    h->small_ring_bytes = 3;
    h->large_rings = 0xffffffff;
    h->fallback_bytes = 0;
    h->slots_used = 0xffffffff;
    h->max_frames = 0xffff;
    h->sample_every = 0;
    /* Bytes that are no record, in this thread's ring and in the fallback
     * ring. */
    scribble(found.mine, 256);
    scribble(view_of(base, l, l.slots), 128);
    /* A free ring said given back, with more unread than a ring holds. */
    for (uint32_t i = 0; i < l.slots; i++) {
        struct ring *r = ring_at(base, i);
        if (r->state == 0) {
            r->pid = 1;
            r->tail = 0;
            r->head = 1ULL << 40;
            __atomic_store_n(&r->state, RING_RETIRED, __ATOMIC_RELEASE);
            break;
        }
    }
    /* Every place asks for a copy as at an exit, again and again. */
    const struct timespec apart = {0, 1000 * 1000};
    for (int k = 0; k < 50; k++) {
        for (size_t i = 0; i < sizeof h->exits / sizeof *h->exits; i++) {
            struct exit_place *p = &h->exits[i];
            p->tid = gettid();
            p->sp = UINT64_MAX;
            memset(p->regs, 0xa5, sizeof p->regs);
            __atomic_store_n(&p->state, EXIT_ASKED, __ATOMIC_SEQ_CST);
        }
        __atomic_fetch_add(&h->exit_wake, 1, __ATOMIC_SEQ_CST);
        syscall(SYS_futex, &h->exit_wake, FUTEX_WAKE, 1, NULL, NULL, 0);
        nanosleep(&apart, NULL);
    }
    h->keeper = UINT32_MAX;
    /* Shrink the memory file under memlive's mapping, then grow it. */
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

/* Writes a record of `kind` with `args`, as process `pid`'s, into ring `v` at
 * `at`, without moving the head; returns where it ends. Records that say a
 * process forked or started carry a name. */
static uint64_t put_record(struct view v, uint64_t at, uint8_t kind, uint64_t a0, uint64_t a1, uint32_t pid) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    uint64_t ns = (uint64_t)now.tv_sec * 1000000000 + (uint64_t)now.tv_nsec;
    struct record rec = {0};
    char name[8] = "forged";
    int named = kind != KIND_ALLOC;
    rec.len = sizeof rec + (named ? sizeof name : 0);
    rec.kind = kind;
    rec.func = kind == KIND_ALLOC ? FUNC_MALLOC : 0;
    rec.tid = pid;
    rec.entry_ns = rec.ts_ns = ns;
    rec.args[0] = a0;
    rec.args[1] = a1;
    rec.args[2] = kind == KIND_ALLOC ? 0 : (uint64_t)gettid();
    rec.ret = kind == KIND_ALLOC ? 0x10000 : 0;
    rec.payload = named ? strlen(name) : 0;
    rec.pid = pid;
    char bytes[sizeof rec + sizeof name];
    memcpy(bytes, &rec, sizeof rec);
    memcpy(bytes + sizeof rec, name, sizeof name);
    for (size_t k = 0; k < rec.len; k++)
        v.data[(at + k) & (v.size - 1)] = bytes[k];
    return at + rec.len;
}

/* Writes such a record at ring `v`'s head, and moves the head past it. */
static void forge_record(struct view v, uint8_t kind, uint64_t a0, uint64_t a1, uint32_t pid) {
    __atomic_store_n(&v.r->head, put_record(v, v.r->head, kind, a0, a1, pid), __ATOMIC_RELEASE);
}

/* The ten blocks of 12345 bytes the tests look for, then "done", then the
 * wait for the input to close. */
static void finish(void) {
    for (int k = 0; k < 10; k++)
        churn(12345);
    puts("done");
    fflush(stdout);
    char c;
    while (read(0, &c, 1) > 0) {
    }
    exit(0);
}

/* See the comment at the top. */
static void images(int n, int rings) {
    puts("waiting");
    fflush(stdout);
    struct rings found = find_rings();
    struct header *h = (struct header *)found.base;
    struct layout l = layout_of(h);
    pid_t me = getpid();
    static struct view taken[TAKEN];
    int count = 0;
    while (count < TAKEN - 1 && count < rings - 1) {
        uint32_t i = __atomic_fetch_add(&h->slots_used, 1, __ATOMIC_ACQ_REL);
        if (i >= l.slots)
            break;
        struct view v = view_of(found.base, l, i);
        v.r->pid = me;
        v.r->tid = gettid();
        __atomic_store_n(&v.r->state, RING_OWNED, __ATOMIC_RELEASE);
        taken[count++] = v;
    }
    taken[count++] = view_of(found.base, l, l.slots);
    static uint64_t ends[TAKEN];
    for (int k = count - 1; k >= 0; k--) {
        uint64_t at = taken[k].r->head;
        for (int j = 0; j < n && at + 128 - taken[k].r->tail <= taken[k].size; j++)
            at = put_record(taken[k], at, KIND_IMAGE, me, getppid(), me);
        ends[k] = at;
    }
    for (int k = 0; k < count; k++)
        __atomic_store_n(&taken[k].r->head, ends[k], __ATOMIC_RELEASE);
    printf("images %d %d\n", count, n);
    finish();
}

/* See the comment at the top. */
static void forks(uint64_t count) {
    puts("waiting");
    fflush(stdout);
    struct rings found = find_rings();
    struct header *h = (struct header *)found.base;
    struct view fallback = view_of(found.base, layout_of(h), h->slots);
    pid_t me = getpid();
    uint64_t n = 0;
    for (uint64_t end = count / 2;; end = count) {
        while (n < end) {
            uint64_t head = fallback.r->head, tail = __atomic_load_n(&fallback.r->tail, __ATOMIC_ACQUIRE);
            int k = 0;
            for (; k < 256 && n < end && head + 128 - tail <= fallback.size; k++, n++) {
                uint32_t child = FORGED_PIDS + (uint32_t)n;
                head = put_record(fallback, head, KIND_FORK, child, me, child);
            }
            __atomic_store_n(&fallback.r->head, head, __ATOMIC_RELEASE);
            if (k == 0)
                sched_yield();
        }
        if (end == count)
            break;
        puts("half");
        fflush(stdout);
        char line[64];
        if (!fgets(line, sizeof line, stdin)) {
            puts("no line after the first half");
            exit(1);
        }
    }
    printf("forged %llu\n", (unsigned long long)n);
    finish();
}

/* A child forked with _Fork, which runs no fork handler: it waits without
 * allocating until it is ended. */
static pid_t quiet_child(void) {
    pid_t pid = _Fork();
    if (pid == 0)
        for (;;)
            pause();
    if (pid < 0) {
        perror("_Fork");
        exit(1);
    }
    return pid;
}

/* See the comment at the top. */
static void forge(pid_t sibling) {
    pid_t first = quiet_child();
    /* Apart from the agent's memory by more than a tick of the clock that
     * dates processes (10 ms), when the agent is loaded later. */
    const struct timespec apart = {0, 50 * 1000 * 1000};
    nanosleep(&apart, NULL);
    puts("waiting");
    fflush(stdout);
    struct rings found = find_rings();
    pid_t second = quiet_child();
    struct view v = take_ring(found);
    pid_t me = getpid();
    forge_record(v, KIND_FORK, 1, me, 1);
    forge_record(v, KIND_FORK, sibling, me, sibling);
    forge_record(v, KIND_FORK, getppid(), me, getppid());
    forge_record(v, KIND_IMAGE, NO_PID, me, NO_PID);
    forge_record(v, KIND_FORK, second, me, me);
    forge_record(v, KIND_ALLOC, 64, 0, 1);
    forge_record(v, KIND_FORK, second, me, second);
    forge_record(v, KIND_FORK, first, me, first);
    printf("children %d %d\n", first, second);
    for (int k = 0; k < 10; k++)
        churn(12345);
    puts("done");
    fflush(stdout);
    char c;
    while (read(0, &c, 1) > 0) {
    }
    kill(first, SIGKILL);
    kill(second, SIGKILL);
    waitpid(first, NULL, 0);
    waitpid(second, NULL, 0);
    exit(0);
}


/* See the comment at the top. */
static void orphan(void) {
    puts("waiting");
    fflush(stdout);
    pid_t child = fork();
    if (child < 0) {
        perror("fork");
        exit(1);
    }
    if (child > 0) {
        printf("child %d\n", child);
        fflush(stdout);
        exit(0);
    }
    struct rings found = find_rings();
    char line[128];
    unsigned named, parent;
    if (!fgets(line, sizeof line, stdin) || sscanf(line, "forge %u %u", &named, &parent) != 2) {
        puts("no orders");
        exit(1);
    }
    struct view v = take_ring(found);
    forge_record(v, KIND_FORK, named, parent, named);
    finish();
}

/* See the comment at the top. */
static void setuid_child(const char *program) {
    puts("waiting");
    fflush(stdout);
    struct rings found = find_rings();
    pid_t child = _Fork();
    if (child == 0) {
        execl(program, program, "600", (char *)NULL);
        _exit(127);
    }
    if (child < 0) {
        perror("_Fork");
        exit(1);
    }
    char path[64];
    snprintf(path, sizeof path, "/proc/%d", child);
    struct stat st;
    const struct timespec pause = {0, 1000 * 1000};
    for (int tries = 0; stat(path, &st) != 0 || st.st_uid != 0; tries++) {
        if (tries == 10000) {
            puts("no setuid child");
            kill(child, SIGKILL);
            exit(1);
        }
        nanosleep(&pause, NULL);
    }
    struct view v = take_ring(found);
    forge_record(v, KIND_FORK, child, getpid(), child);
    printf("child %d\n", child);
    for (int k = 0; k < 10; k++)
        churn(12345);
    puts("done");
    fflush(stdout);
    char c;
    while (read(0, &c, 1) > 0) {
    }
    kill(child, SIGKILL);
    waitpid(child, NULL, 0);
    exit(0);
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

/* See the comment at the top. */
static void times(void) {
    puts("waiting");
    fflush(stdout);
    struct view v = take_ring(find_rings());
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    const uint64_t bad[] = {0, 1, ((uint64_t)now.tv_sec + 3600) * 1000000000, INT64_MAX, UINT64_MAX};
    uint64_t at = v.r->head;
    for (size_t k = 0; k < sizeof bad / sizeof *bad; k++) {
        /* A new ring's records lie one after the other. */
        struct record *rec = (struct record *)(v.data + at);
        at = put_record(v, at, KIND_ALLOC, 54321, 0, getpid());
        rec->entry_ns = rec->ts_ns = bad[k];
    }
    __atomic_store_n(&v.r->head, at, __ATOMIC_RELEASE);
    finish();
}

/* See the comment at the top. */
static void stop(void) {
    puts("waiting");
    fflush(stdout);
    struct rings found = find_rings();
    struct header *h = (struct header *)found.base;
    __atomic_store_n(&h->skipped_slots, 7, __ATOMIC_RELAXED);
    __atomic_store_n(&h->unread, UINT64_MAX, __ATOMIC_RELAXED);
    __atomic_store_n(&h->ring_lost, UINT64_MAX, __ATOMIC_RELAXED);
    __atomic_store_n(&h->detached, SILENT, __ATOMIC_RELEASE);
    puts("done");
    fflush(stdout);
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fputs("usage: untrusted rings|forge SIBLING|images N RINGS|forks N|orphan|setuid PROGRAM|idle|dlmopen|stop|times\n", stderr);
        return 2;
    }
    if (strcmp(argv[1], "rings") == 0)
        rings();
    else if (strcmp(argv[1], "stop") == 0)
        stop();
    else if (strcmp(argv[1], "times") == 0)
        times();
    else if (strcmp(argv[1], "forge") == 0 && argc == 3)
        forge(atoi(argv[2]));
    else if (strcmp(argv[1], "images") == 0 && argc == 4)
        images(atoi(argv[2]), atoi(argv[3]));
    else if (strcmp(argv[1], "forks") == 0 && argc == 3)
        forks(strtoull(argv[2], NULL, 10));
    else if (strcmp(argv[1], "orphan") == 0)
        orphan();
    else if (strcmp(argv[1], "setuid") == 0 && argc == 3)
        setuid_child(argv[2]);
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
