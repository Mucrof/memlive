/* A program that turns against memlive, for the tests in tests/untrusted.rs:
 *
 *   untrusted rings
 *   untrusted forge SIBLING
 *   untrusted images N
 *   untrusted forks N
 *   untrusted orphan
 *   untrusted setuid PROGRAM
 *   untrusted idle
 *   untrusted dlmopen
 *   untrusted stop
 *
 * `rings` damages the preload agent's shared memory. It allocates and frees
 * blocks until it finds the agent's rings, printing "waiting" first: the
 * descriptor named in MEMLIVE_AGENT_FD (it was launched with the agent),
 * or else the memory file "memlive-agent-rings" among its descriptors (the
 * agent was loaded into it), with a ring its thread owns. Then it maps the
 * rings and writes bad sizes and garbage into their header (rings of 7
 * and 0 bytes, four billion of them); bytes that are no record into its
 * thread's ring and into the fallback ring, past their heads; and into a
 * free ring a head far past its tail, as if its thread had exited. Fifty
 * times, a millisecond apart, it asks for a copy of its memory as a program
 * does at its exit, at every place there is for that, with a stack pointer
 * and registers that point nowhere; then it writes garbage into the word
 * held by the thread of memlive's that makes the copies. It tries to shrink
 * the memory file to nothing and to grow it to twice its size, printing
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
 * `images` says, N times over in every ring it can take and in the
 * fallback ring, that it started a program: it finds its ring as above,
 * takes free rings as its own, every one up to 255, writes N records into
 * each that say it started a program (IMAGE, naming itself), and only then
 * moves their heads past them, all at once. It prints "images RINGS N"
 * (RINGS counts the fallback ring), allocates and frees the ten blocks of
 * 12345 bytes, prints "done", and waits for its input to close.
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
 * cc -O2 -fno-omit-frame-pointer untrusted.c -o untrusted -ldl */
#define _GNU_SOURCE
#include <dirent.h>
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

/* The layout of mlv_ebpf_common::agent. */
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
_Static_assert(offsetof(struct header, skipped_slots) == 104, "the agent's header");
/* The header takes whole cache lines. */
#define HEADER_BYTES 2240
_Static_assert((sizeof(struct header) + 63) / 64 * 64 == HEADER_BYTES, "the agent's header");
/* mlv_ebpf_common::agent::SILENT, in `detached`: the agent stopped by itself. */
#define SILENT 2
/* mlv_ebpf_common::agent::EXIT_ASKED: a process waits to be copied. */
#define EXIT_ASKED 1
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
#define RING_RETIRED 2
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
/* Most rings `images` takes, the fallback ring among them: each record
 * there has the reader look at every ring taken, so that their number
 * squared bounds the reading. */
#define TAKEN 256

/* The sizes of the rings, as memlive set them out. */
struct layout {
    uint32_t slots, large_rings, ring_bytes, small_ring_bytes, fallback_bytes;
};

static struct layout layout_of(const struct header *h) {
    return (struct layout){h->slots, h->large_rings, h->ring_bytes, h->small_ring_bytes, h->fallback_bytes};
}

/* Where ring `i` starts: the large rings first, then the small ones; ring
 * `slots` is the fallback ring. */
static struct ring *ring_at(char *base, struct layout l, uint32_t i) {
    uint64_t large = i < l.large_rings ? i : l.large_rings;
    return (struct ring *)(base + HEADER_BYTES + large * (sizeof(struct ring) + l.ring_bytes) +
                           (i - large) * (sizeof(struct ring) + l.small_ring_bytes));
}

/* What ring `i` holds. */
static uint32_t size_of_ring(struct layout l, uint32_t i) {
    return i == l.slots ? l.fallback_bytes : i < l.large_rings ? l.ring_bytes : l.small_ring_bytes;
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
    const char *env = getenv("MEMLIVE_AGENT_FD");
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
            if (strncmp(link, "/memfd:memlive-agent-rings", 26) == 0)
                found = atoi(e->d_name);
        }
    }
    closedir(d);
    return found;
}

/* The agent's rings, mapped, and the ring of this thread, and its index. */
struct rings {
    int fd;
    char *base;
    size_t size;
    struct ring *mine;
    uint32_t mine_at;
};

/* Allocates and frees blocks until the agent has given this thread a ring,
 * and maps the rings; prints "no rings" and ends if that never happens. */
static struct rings find_rings(void) {
    const struct timespec pause = {0, 10 * 1000 * 1000};
    int fd = -1;
    char *base = NULL;
    size_t size = 0;
    struct ring *mine = NULL;
    uint32_t mine_at = 0;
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
        for (uint32_t i = 0; i < h->slots && i < h->slots_used; i++) {
            struct ring *r = ring_at(base, layout_of(h), i);
            if (r->state == RING_OWNED && r->tid == (uint32_t)tid) {
                mine = r;
                mine_at = i;
            }
        }
    }
    return (struct rings){fd, base, size, mine, mine_at};
}

/* A ring of this process's own, taken from the free ones, and its size in
 * `size`; prints "no free ring" and ends if there is none. */
static struct ring *take_ring(struct rings found, uint32_t *size) {
    struct header *h = (struct header *)found.base;
    struct layout l = layout_of(h);
    uint32_t i = __atomic_fetch_add(&h->slots_used, 1, __ATOMIC_ACQ_REL);
    if (i >= l.slots) {
        puts("no free ring");
        exit(1);
    }
    struct ring *r = ring_at(found.base, l, i);
    r->pid = getpid();
    r->tid = gettid();
    __atomic_store_n(&r->state, RING_OWNED, __ATOMIC_RELEASE);
    *size = size_of_ring(l, i);
    return r;
}

static void rings(void) {
    puts("waiting");
    fflush(stdout);
    struct rings found = find_rings();
    int fd = found.fd;
    char *base = found.base;
    size_t size = found.size;
    struct ring *mine = found.mine;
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
    scribble(mine, size_of_ring(l, found.mine_at), 256);
    scribble(ring_at(base, l, l.slots), l.fallback_bytes, 128);
    /* A free ring said given back, with more unread than a ring holds. */
    for (uint32_t i = 0; i < l.slots; i++) {
        struct ring *r = ring_at(base, l, i);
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

/* Writes a record of `kind` with `args`, as process `pid`'s, into ring `r`
 * of `size` bytes at `at`, without moving the head; returns where it ends.
 * Records that say a process forked or started carry a name. */
static uint64_t put_record(struct ring *r, uint32_t size, uint64_t at, uint8_t kind, uint64_t a0, uint64_t a1,
                           uint32_t pid) {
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
    char *data = (char *)(r + 1);
    char bytes[sizeof rec + sizeof name];
    memcpy(bytes, &rec, sizeof rec);
    memcpy(bytes + sizeof rec, name, sizeof name);
    for (size_t k = 0; k < rec.len; k++)
        data[(at + k) & (size - 1)] = bytes[k];
    return at + rec.len;
}

/* Writes such a record at ring `r`'s head, and moves the head past it. */
static void forge_record(struct ring *r, uint32_t size, uint8_t kind, uint64_t a0, uint64_t a1, uint32_t pid) {
    __atomic_store_n(&r->head, put_record(r, size, r->head, kind, a0, a1, pid), __ATOMIC_RELEASE);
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
static void images(int n) {
    puts("waiting");
    fflush(stdout);
    struct rings found = find_rings();
    struct header *h = (struct header *)found.base;
    struct layout l = layout_of(h);
    pid_t me = getpid();
    static struct ring *taken[TAKEN];
    static uint32_t sizes[TAKEN];
    int count = 0;
    while (count < TAKEN - 1) {
        uint32_t i = __atomic_fetch_add(&h->slots_used, 1, __ATOMIC_ACQ_REL);
        if (i >= l.slots)
            break;
        struct ring *r = ring_at(found.base, l, i);
        r->pid = me;
        r->tid = gettid();
        __atomic_store_n(&r->state, RING_OWNED, __ATOMIC_RELEASE);
        sizes[count] = size_of_ring(l, i);
        taken[count++] = r;
    }
    sizes[count] = l.fallback_bytes;
    taken[count++] = ring_at(found.base, l, l.slots);
    static uint64_t ends[TAKEN];
    for (int k = 0; k < count; k++) {
        uint64_t at = taken[k]->head;
        for (int j = 0; j < n && at + 128 - taken[k]->tail <= sizes[k]; j++)
            at = put_record(taken[k], sizes[k], at, KIND_IMAGE, me, getppid(), me);
        ends[k] = at;
    }
    for (int k = 0; k < count; k++)
        __atomic_store_n(&taken[k]->head, ends[k], __ATOMIC_RELEASE);
    printf("images %d %d\n", count, n);
    finish();
}

/* See the comment at the top. */
static void forks(uint64_t count) {
    puts("waiting");
    fflush(stdout);
    struct rings found = find_rings();
    struct header *h = (struct header *)found.base;
    struct ring *fallback = ring_at(found.base, layout_of(h), h->slots);
    uint32_t size = h->fallback_bytes;
    pid_t me = getpid();
    uint64_t n = 0;
    for (uint64_t end = count / 2;; end = count) {
        while (n < end) {
            uint64_t head = fallback->head, tail = __atomic_load_n(&fallback->tail, __ATOMIC_ACQUIRE);
            int k = 0;
            for (; k < 256 && n < end && head + 128 - tail <= size; k++, n++) {
                uint32_t child = FORGED_PIDS + (uint32_t)n;
                head = put_record(fallback, size, head, KIND_FORK, child, me, child);
            }
            __atomic_store_n(&fallback->head, head, __ATOMIC_RELEASE);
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
    uint32_t size;
    struct ring *r = take_ring(found, &size);
    pid_t me = getpid();
    forge_record(r, size, KIND_FORK, 1, me, 1);
    forge_record(r, size, KIND_FORK, sibling, me, sibling);
    forge_record(r, size, KIND_FORK, getppid(), me, getppid());
    forge_record(r, size, KIND_IMAGE, NO_PID, me, NO_PID);
    forge_record(r, size, KIND_FORK, second, me, me);
    forge_record(r, size, KIND_ALLOC, 64, 0, 1);
    forge_record(r, size, KIND_FORK, second, me, second);
    forge_record(r, size, KIND_FORK, first, me, first);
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
    uint32_t size;
    struct ring *r = take_ring(found, &size);
    forge_record(r, size, KIND_FORK, named, parent, named);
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
    uint32_t size;
    struct ring *r = take_ring(found, &size);
    forge_record(r, size, KIND_FORK, child, getpid(), child);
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
        fputs("usage: untrusted rings|forge SIBLING|images N|forks N|orphan|setuid PROGRAM|idle|dlmopen|stop\n", stderr);
        return 2;
    }
    if (strcmp(argv[1], "rings") == 0)
        rings();
    else if (strcmp(argv[1], "stop") == 0)
        stop();
    else if (strcmp(argv[1], "forge") == 0 && argc == 3)
        forge(atoi(argv[2]));
    else if (strcmp(argv[1], "images") == 0 && argc == 3)
        images(atoi(argv[2]));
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
