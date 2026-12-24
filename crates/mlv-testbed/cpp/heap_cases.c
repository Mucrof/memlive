/* Heaps for the heap walker to read, built by the testbed dynamically and
 * statically, and by the glibc matrix in containers:
 *
 *   heap-cases [scattered] [sbrk] [threads] [mapped] [stay] [tick]
 *              [many=N] [small] [reserve=GIB] [zeros] [idle=N]
 *
 * The main thread allocates blocks of many sizes (and, with "threads", two
 * more threads do the same, each in an arena of its own), writes to them so
 * that their pages are in RAM, then frees every other one and a run of
 * them in the middle: glibc's bins, its per-thread caches and the top of
 * each arena then hold free memory, some of it in whole pages. With
 * "many=N", N blocks of 16 to 176 bytes instead (split between the three
 * threads with "threads"), every eighth of them freed: a heap too large to
 * walk within a short budget. With "small" as well, each has 16 bytes: such a
 * heap is copied far sooner than walked. With "scattered", the main arena's memory is made
 * not contiguous first: after its first allocation a page is mapped where the
 * brk heap would grow, so that glibc has to take mappings of its own instead.
 * With "sbrk", the program moves the break itself, several times between the
 * main thread's blocks, by a number of bytes that is no whole page, and writes
 * to the memory it gets. The first time only 48 bytes are left of the main
 * arena's memory.
 * With "mapped", it also holds blocks that glibc maps on their own, each beside
 * 1 MiB that the program mapped and wrote itself. The kernel shows the first
 * one in two parts, since the program keeps a page of it out of core files, and
 * the second is resized, as are the third and the fourth, which are aligned, one
 * to more and one to less. One block more is freed: glibc gives it back, or keeps
 * it in the thread's cache where the glibc.malloc.tcache_max tunable lets it.
 * With "reserve=GIB", GIB GiB of memory are mapped read-write without reserving
 * swap for them and never touched, as sanitizers and some runtimes reserve
 * address space, and "reserved ADDRESS BYTES" is printed before "ready": the
 * walker must not touch them either. With "zeros" as well, every other page of
 * them is read, which maps the kernel's page of zeros there, as a program does
 * that reads memory it never wrote: the walker must not have the kernel look at
 * each of those pages. With "tick", a thread that never allocates wakes every
 * 200 microseconds and keeps the longest time between two of its wakings: how
 * long the program stood still, as the program sees it. With "idle=N" as well,
 * N threads that wait for ever follow it, and a second such thread follows
 * them: from the first's longest wait to the second's, the program stood still
 * from its first thread stopped to its last let go, as memlive stops threads
 * in the order they were made.
 *
 * Prints "block ADDRESS USABLE" for every block still held (as
 * malloc_usable_size says), "mapped ADDRESS" for each of them that glibc mapped
 * on its own (as its mark before the block says: a large block comes from an
 * arena that has enough memory free), "freed ADDRESS" for one that is in the main
 * thread's cache, but that it went on writing to after it freed it, then
 * "ready", and waits for lines on its input: "trim" calls malloc_trim(0) and
 * prints "trim RSS_BEFORE RSS_AFTER", the program's resident anonymous bytes
 * before and after
 * (from /proc/self/statm, read without malloc: resident less shared, so
 * that the pages of malloc_trim's own code, which the call may bring in,
 * do not count); "corrupt" damages the heap, in the main arena and in the
 * first thread's (with "threads"): the size field of the chunk after a
 * block it holds then leads back to that block's chunk (a size that wraps
 * around the address space, as 2^64 - 32 does), and it prints "corrupted
 * ADDRESS ADDRESS", the chunks changed; "restore" puts the fields back and
 * prints "restored". Between the two the program must not allocate, and
 * does not: its main thread reads its input, its other threads pause.
 * "gap" prints "gap MICROSECONDS SPAN TOTAL", the ticking thread's
 * longest time between two wakings since the last "gap" (or its start);
 * with "idle=N", the span from the start of the first ticking thread's
 * longest wait to the end of the second's when the two overlap (else the
 * longer of the two; without, the first's); and the time covered by the
 * ticking threads' waits longer than 2 ms, those that overlap joined: how
 * long the program stood still in all, however many times it was
 * stopped; in microseconds, and starts again. With "threads", "lock"
 * makes the first thread's arena look locked, its lock word set while no
 * thread holds it (that thread, the only one to use the arena, waits for
 * ever), and prints "locked ADDRESS", the arena's state; "unlock" sets
 * the word back and prints "unlocked".
 * The input closing ends the program, unless "stay" was given: then it
 * waits for a signal (for watching it under `memlive run`, whose programs
 * read an empty input).
 *
 * cc -O2 -pthread heap_cases.c -o heap-cases (and with -static) */
#define _GNU_SOURCE
#include <fcntl.h>
#include <malloc.h>
#include <pthread.h>
#include <semaphore.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#define N 3000
static void *blocks[3][N];
/* With "mapped": the blocks mapped on their own. */
#define MAPPED 10
static void *mapped_blocks[MAPPED];
/* The block that starts the main arena, with "scattered". */
static void *first;
/* With "sbrk", and the block that takes the main arena's memory. */
static int own_break;
static void *most;
static sem_t done;
/* With "corrupt": the size fields changed, and what they held. */
static size_t *changed[2];
static size_t kept[2];
/* With "many=N": the blocks each thread allocated, and how many. */
static long many;
static int small;
/* With "reserve=GIB": the GiB mapped and never touched; with "zeros",
 * every other page of them read. */
static long reserve_gib;
static int zeros;
static void **many_blocks[3];
static long many_count[3];

/* Takes all of the main arena's memory but the last 48 bytes. Where glibc goes
 * on elsewhere, it closes so few with three headers of 16 bytes, not with two:
 * what is left beside two is too small for a block. */
static void *leave_little(void) {
    char *last = malloc(5000);
    char *rest = last + malloc_usable_size(last) - sizeof(size_t);
    void *taken = malloc((char *)sbrk(0) - rest - 48 - sizeof(size_t));
    free(last);
    return taken;
}

/* Allocates N blocks, mostly of up to 1000 bytes and every seventh of up
 * to 16 KiB, then frees every other one and the run in the middle. */
static void churn(void **b) {
    for (int i = 0; i < N; i++) {
        size_t size = 16 + (size_t)(i * 37 % 1000) * (i % 7 == 0 ? 16 : 1);
        b[i] = malloc(size);
        if (b[i])
            memset(b[i], 0xa5, size);
        if (own_break && b == blocks[0] && i % 500 == 0) {
            if (i == 0)
                most = leave_little();
            void *own = sbrk(5000);
            if (own != (void *)-1)
                memset(own, 7, 5000);
        }
    }
    for (int i = 0; i < N; i += 2) {
        free(b[i]);
        b[i] = NULL;
    }
    for (int i = N / 2; i < N / 2 + 400; i++) {
        free(b[i]);
        b[i] = NULL;
    }
}

/* Allocates n blocks of 16 to 176 bytes as thread k, or of 16 with "small", each
 * holding words of its own, then frees every eighth. */
static void fill(int k, long n) {
    void **b = malloc(n * sizeof *b);
    unsigned long r = 0x9e3779b97f4a7c15ul * (k + 1);
    for (long i = 0; b && i < n; i++) {
        r ^= r << 13;
        r ^= r >> 7;
        r ^= r << 17;
        b[i] = malloc(small ? 16 : 16 + r % 11 * 16);
        if (b[i]) {
            ((unsigned long *)b[i])[0] = 2 * i + 1;
            ((unsigned long *)b[i])[1] = r | 1;
        }
    }
    for (long i = 0; b && i < n; i += 8) {
        free(b[i]);
        b[i] = NULL;
    }
    many_blocks[k] = b;
    many_count[k] = b ? n : 0;
}

/* Allocates blocks too large for an arena, with memory of the program's own
 * between them. */
static int map_blocks(void) {
    size_t own = 1 << 20, page = sysconf(_SC_PAGESIZE);
    for (int i = 0; i < MAPPED; i++) {
        char *m = mmap(NULL, own, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        mapped_blocks[i] = i == 2 ? memalign(64, 300000) : i == 3 ? memalign(8192, 900000) : malloc(300000);
        if (m == MAP_FAILED || !mapped_blocks[i])
            return 0;
        memset(m, 7, own);
        memset(mapped_blocks[i], 0xa5, 300000);
    }
    for (int i = 1; i < 4; i++)
        mapped_blocks[i] = realloc(mapped_blocks[i], i == 3 ? 400000 : 500000);
    void *volatile freed = malloc(300000);
    free(freed);
    char *start = (char *)((unsigned long)mapped_blocks[0] & ~(unsigned long)(page - 1));
    return mapped_blocks[1] && mapped_blocks[2] && mapped_blocks[3] && madvise(start + page, page, MADV_DONTDUMP) == 0;
}

/* With "tick": each ticking thread's longest time between two wakings,
 * where it started and ended (CLOCK_MONOTONIC, in microseconds), and its
 * waits longer than 2 ms, the first LONG_WAITS of them (the time of the
 * others added up); with "idle=N", the second follows the idle threads. */
#define LONG_WAITS 256
struct ticker {
    pthread_mutex_t lock;
    long start, end;
    long waits[LONG_WAITS][2];
    int count;
    long more;
};
static struct ticker tickers[2] = {{.lock = PTHREAD_MUTEX_INITIALIZER}, {.lock = PTHREAD_MUTEX_INITIALIZER}};
static long idle;

static long micros(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000000 + t.tv_nsec / 1000;
}

static void *ticker(void *arg) {
    struct ticker *t = arg;
    struct timespec nap = {0, 200 * 1000};
    long last = micros();
    for (;;) {
        nanosleep(&nap, NULL);
        long now = micros();
        pthread_mutex_lock(&t->lock);
        if (now - last > t->end - t->start) {
            t->start = last;
            t->end = now;
        }
        if (now - last > 2000) {
            if (t->count < LONG_WAITS) {
                t->waits[t->count][0] = last;
                t->waits[t->count][1] = now;
                t->count++;
            } else {
                t->more += now - last;
            }
        }
        pthread_mutex_unlock(&t->lock);
        last = now;
    }
    return NULL;
}

static void *idle_thread(void *arg) {
    (void)arg;
    for (;;)
        pause();
    return NULL;
}

static int by_start(const void *a, const void *b) {
    long x = ((const long *)a)[0], y = ((const long *)b)[0];
    return (x > y) - (x < y);
}

/* Prints "gap LONGEST SPAN TOTAL" (see above) and starts again. */
static void print_gap(void) {
    static long waits[2 * LONG_WAITS][2];
    struct ticker *a = &tickers[0], *z = &tickers[1];
    pthread_mutex_lock(&a->lock);
    pthread_mutex_lock(&z->lock);
    long longest = a->end - a->start, span = longest;
    if (idle > 0) {
        long other = z->end - z->start;
        span = a->start < z->end && z->start < a->end
                   ? (a->end > z->end ? a->end : z->end) - (a->start < z->start ? a->start : z->start)
                   : (longest > other ? longest : other);
    }
    int n = 0;
    for (int k = 0; k < (idle > 0 ? 2 : 1); k++)
        for (int i = 0; i < tickers[k].count; i++, n++) {
            waits[n][0] = tickers[k].waits[i][0];
            waits[n][1] = tickers[k].waits[i][1];
        }
    qsort(waits, n, sizeof waits[0], by_start);
    long total = a->more + z->more, from = 0, to = 0;
    for (int i = 0; i < n; i++) {
        if (i == 0 || waits[i][0] > to) {
            total += to - from;
            from = waits[i][0];
            to = waits[i][1];
        } else if (waits[i][1] > to) {
            to = waits[i][1];
        }
    }
    total += to - from;
    printf("gap %ld %ld %ld\n", longest, span, total);
    a->start = a->end = z->start = z->end = 0;
    a->count = z->count = 0;
    a->more = z->more = 0;
    pthread_mutex_unlock(&z->lock);
    pthread_mutex_unlock(&a->lock);
    fflush(stdout);
}

static void *worker(void *arg) {
    if (many)
        fill((int)(long)arg, many / 3);
    else
        churn(blocks[(long)arg]);
    sem_post(&done);
    for (;;)
        pause();
    return NULL;
}

/* Makes the size field of the chunk after block `b` lead back to b's
 * chunk, keeping its flag bits, and remembers it as change `k`. Returns
 * the chunk changed. */
static char *lead_back(void *b, int k) {
    size_t size = ((size_t *)b)[-1] & ~(size_t)7;
    char *next = (char *)b - 2 * sizeof(size_t) + size;
    changed[k] = (size_t *)next + 1;
    kept[k] = *changed[k];
    *changed[k] = -size | (kept[k] & 7);
    return next;
}

/* With "lock": the lock word of the first thread's arena, the first word
 * of its state, which the record at the start of the arena's heap (its
 * 64 MiB) names. */
static int *arena_lock(void) {
    void *b = many ? many_blocks[1][1] : blocks[1][1];
    if (!b)
        return NULL;
    char *heap = (char *)((unsigned long)b & ~((64ul << 20) - 1));
    return *(int **)heap;
}

/* Resident anonymous bytes: resident less shared (file) pages, from
 * /proc/self/statm, read without stdio (which would allocate). */
static long resident(void) {
    char buf[128];
    int fd = open("/proc/self/statm", O_RDONLY);
    if (fd < 0)
        return -1;
    ssize_t n = read(fd, buf, sizeof buf - 1);
    close(fd);
    if (n <= 0)
        return -1;
    buf[n] = 0;
    char *resident = strchr(buf, ' ');
    char *shared = resident ? strchr(resident + 1, ' ') : NULL;
    return shared ? (atol(resident + 1) - atol(shared + 1)) * sysconf(_SC_PAGESIZE) : -1;
}

int main(int argc, char **argv) {
    int scattered = 0, threads = 0, mapped = 0, stay = 0, tick = 0;
    for (int i = 1; i < argc; i++) {
        scattered |= strcmp(argv[i], "scattered") == 0;
        own_break |= strcmp(argv[i], "sbrk") == 0;
        threads |= strcmp(argv[i], "threads") == 0;
        mapped |= strcmp(argv[i], "mapped") == 0;
        stay |= strcmp(argv[i], "stay") == 0;
        tick |= strcmp(argv[i], "tick") == 0;
        small |= strcmp(argv[i], "small") == 0;
        if (strncmp(argv[i], "many=", 5) == 0)
            many = atol(argv[i] + 5);
        if (strncmp(argv[i], "reserve=", 8) == 0)
            reserve_gib = atol(argv[i] + 8);
        zeros |= strcmp(argv[i], "zeros") == 0;
        if (strncmp(argv[i], "idle=", 5) == 0)
            idle = atol(argv[i] + 5);
    }
    /* stdout's buffer, before anything is measured. */
    printf("heap-cases%s%s\n", scattered ? " scattered" : "", threads ? " threads" : "");
    if (scattered) {
        first = malloc(64);
        long page = sysconf(_SC_PAGESIZE);
        char *end = (char *)(((unsigned long)sbrk(0) + page - 1) & ~(unsigned long)(page - 1));
        if (mmap(end, page, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0) != end) {
            perror("mapping a page where the brk heap would grow");
            return 1;
        }
    }
    sem_init(&done, 0, 0);
    if (threads) {
        pthread_t t;
        for (long i = 1; i <= 2; i++)
            pthread_create(&t, NULL, worker, (void *)i);
    }
    if (many)
        fill(0, threads ? many - 2 * (many / 3) : many);
    else
        churn(blocks[0]);
    if (threads) {
        sem_wait(&done);
        sem_wait(&done);
    }
    if (mapped && !map_blocks()) {
        perror("mapping blocks");
        return 1;
    }
    /* The first word of a freed block leads on to the next one: only what
     * follows is written over. */
    char *volatile late = malloc(700);
    free(late);
    memset(late + 8, 7, 692);
    printf("freed %p\n", (void *)late);
    if (first)
        printf("block %p %zu\n", first, malloc_usable_size(first));
    if (most)
        printf("block %p %zu\n", most, malloc_usable_size(most));
    for (int i = 0; i < MAPPED; i++)
        if (mapped_blocks[i]) {
            printf("block %p %zu\n", mapped_blocks[i], malloc_usable_size(mapped_blocks[i]));
            if (((size_t *)mapped_blocks[i])[-1] & 2)
                printf("mapped %p\n", mapped_blocks[i]);
        }
    for (int k = 0; k < 3; k++)
        for (int i = 0; i < N; i++)
            if (blocks[k][i])
                printf("block %p %zu\n", blocks[k][i], malloc_usable_size(blocks[k][i]));
    for (int k = 0; k < 3; k++)
        for (long i = 0; i < many_count[k]; i++)
            if (many_blocks[k][i])
                printf("block %p %zu\n", many_blocks[k][i], malloc_usable_size(many_blocks[k][i]));
    if (reserve_gib > 0) {
        size_t bytes = (size_t)reserve_gib << 30;
        void *at = mmap(NULL, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
        if (at == MAP_FAILED) {
            perror("reserving memory");
            return 1;
        }
        if (zeros) {
            long page = sysconf(_SC_PAGESIZE);
            for (size_t off = 0; off < bytes; off += 2 * page)
                (void)((volatile char *)at)[off];
        }
        printf("reserved %p %zu\n", at, bytes);
    }
    if (tick) {
        pthread_t t;
        pthread_attr_t small;
        pthread_attr_init(&small);
        pthread_attr_setstacksize(&small, 64 << 10);
        pthread_create(&t, &small, ticker, &tickers[0]);
        for (long i = 0; i < idle; i++)
            if (pthread_create(&t, &small, idle_thread, NULL) != 0) {
                fprintf(stderr, "starting idle thread %ld\n", i);
                return 1;
            }
        if (idle > 0)
            pthread_create(&t, &small, ticker, &tickers[1]);
    }
    puts("ready");
    fflush(stdout);
    char line[64];
    size_t len = 0;
    char c;
    while (read(0, &c, 1) > 0) {
        if (c != '\n') {
            if (len < sizeof line - 1)
                line[len++] = c;
            continue;
        }
        line[len] = 0;
        len = 0;
        if (strcmp(line, "trim") == 0) {
            long before = resident();
            malloc_trim(0);
            long after = resident();
            printf("trim %ld %ld\n", before, after);
            fflush(stdout);
        } else if (strcmp(line, "corrupt") == 0 && !many) {
            /* Block 1 of each is held (every other one was freed). */
            char *main_arena = lead_back(blocks[0][1], 0);
            char *thread_arena = threads ? lead_back(blocks[1][1], 1) : NULL;
            printf("corrupted %p %p\n", (void *)main_arena, (void *)thread_arena);
            fflush(stdout);
        } else if (strcmp(line, "gap") == 0) {
            print_gap();
        } else if (strcmp(line, "lock") == 0 && threads && arena_lock()) {
            *arena_lock() = 1;
            printf("locked %p\n", (void *)arena_lock());
            fflush(stdout);
        } else if (strcmp(line, "unlock") == 0 && threads && arena_lock()) {
            *arena_lock() = 0;
            puts("unlocked");
            fflush(stdout);
        } else if (strcmp(line, "restore") == 0) {
            for (int k = 0; k < 2; k++)
                if (changed[k])
                    *changed[k] = kept[k];
            puts("restored");
            fflush(stdout);
        }
    }
    while (stay)
        pause();
    return 0;
}
