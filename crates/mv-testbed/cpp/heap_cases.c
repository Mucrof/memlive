/* Heaps for the heap walker to read, built by the testbed dynamically and
 * statically, and by the glibc matrix in containers:
 *
 *   heap-cases [scattered] [threads] [stay]
 *
 * The main thread allocates blocks of many sizes (and, with "threads", two
 * more threads do the same, each in an arena of its own), writes to them so
 * that their pages are in RAM, then frees every other one and a run of
 * them in the middle: glibc's bins, its per-thread caches and the top of
 * each arena then hold free memory, some of it in whole pages. With
 * "scattered", the main arena's memory is made not contiguous first: after
 * its first allocation a page is mapped where the brk heap would grow, so
 * that glibc has to take mappings of its own instead.
 *
 * Prints "block ADDRESS USABLE" for every block still held (as
 * malloc_usable_size says), then "ready", and waits for lines on its
 * input: "trim" calls malloc_trim(0) and prints "trim RSS_BEFORE
 * RSS_AFTER", the program's resident anonymous bytes before and after
 * (from /proc/self/statm, read without malloc: resident less shared, so
 * that the pages of malloc_trim's own code, which the call may bring in,
 * do not count); the input closing ends the program, unless "stay" was
 * given: then it waits for a signal (for watching it under `mviewer run`,
 * whose programs read an empty input).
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
#include <unistd.h>

#define N 3000
static void *blocks[3][N];
/* The block that starts the main arena, with "scattered". */
static void *first;
static sem_t done;

/* Allocates N blocks, mostly of up to 1000 bytes and every seventh of up
 * to 16 KiB, then frees every other one and the run in the middle. */
static void churn(void **b) {
    for (int i = 0; i < N; i++) {
        size_t size = 16 + (size_t)(i * 37 % 1000) * (i % 7 == 0 ? 16 : 1);
        b[i] = malloc(size);
        if (b[i])
            memset(b[i], 0xa5, size);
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

static void *worker(void *arg) {
    churn(blocks[(long)arg]);
    sem_post(&done);
    for (;;)
        pause();
    return NULL;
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
    int scattered = 0, threads = 0, stay = 0;
    for (int i = 1; i < argc; i++) {
        scattered |= strcmp(argv[i], "scattered") == 0;
        threads |= strcmp(argv[i], "threads") == 0;
        stay |= strcmp(argv[i], "stay") == 0;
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
    churn(blocks[0]);
    if (threads) {
        sem_wait(&done);
        sem_wait(&done);
    }
    if (first)
        printf("block %p %zu\n", first, malloc_usable_size(first));
    for (int k = 0; k < 3; k++)
        for (int i = 0; i < N; i++)
            if (blocks[k][i])
                printf("block %p %zu\n", blocks[k][i], malloc_usable_size(blocks[k][i]));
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
        }
    }
    while (stay)
        pause();
    return 0;
}
