/* A program whose system calls that change its address space stay in progress
 * for as long as a test wants, for memlive's tests of calls that take long.
 *
 * The kernel tells whoever handles the faults of a region (userfaultfd) when
 * a call unmaps it, moves it or gives its pages back, and the call returns
 * only once that was read. A call that unmaps or moves has made its change by
 * then, which /proc shows; one that gives pages back waits first.
 *
 * Each call is a thread's own, on a region of its own of 64 pages, 16 MiB
 * apart from 0x1000000000 on. In the first step, one unmaps region 0 and one
 * gives back the pages of region 1, and once more with MADV_FREE, after which
 * the kernel takes them when it likes. In the second, one unmaps 16 pages in
 * the middle of region 2. In the third, one moves region 3 to a place the
 * kernel chooses, twice as large. In each step the program prints "held" once the
 * calls wait, waits for a line on its input, lets them return and prints
 * "returned". Then it prints "done" and waits for its input to end. It needs
 * root, or the right to use userfaultfd. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <linux/userfaultfd.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#define PAGE 4096
#define LEN (64 * PAGE)
#define CALLS 4
static char *at(int i) { return (char *)0x1000000000 + ((long)i << 24); }
static void say(const char *s) {
    if (write(1, s, strlen(s)) < 0) _exit(1);
}
static void need(int ok, const char *what) {
    if (!ok) {
        perror(what);
        exit(1);
    }
}
static int faults[CALLS]; /* who handles each region's faults */

static void *call(void *arg) {
    int i = (int)(long)arg;
    if (i == 0) need(munmap(at(0), LEN) == 0, "munmap");
    if (i == 1) need(madvise(at(1), LEN, MADV_DONTNEED) == 0 && madvise(at(1), LEN, MADV_FREE) == 0, "madvise");
    if (i == 2) need(munmap(at(2) + 24 * PAGE, 16 * PAGE) == 0, "munmap");
    if (i == 3) need(mremap(at(3), LEN, 2 * LEN, MREMAP_MAYMOVE) != MAP_FAILED, "mremap");
    return NULL;
}

static void handle_faults(int i) {
    char *p = mmap(at(i), LEN, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    need(p != MAP_FAILED, "mmap");
    memset(p, 1, LEN);
    /* What lies right behind region 3 keeps it from growing where it is. */
    if (i == 3) mmap(p + LEN, PAGE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    faults[i] = syscall(SYS_userfaultfd, O_CLOEXEC | O_NONBLOCK); /* which poll needs */
    need(faults[i] >= 0, "userfaultfd");
    struct uffdio_api api = {.api = UFFD_API};
    api.features = UFFD_FEATURE_EVENT_UNMAP | UFFD_FEATURE_EVENT_REMAP | UFFD_FEATURE_EVENT_REMOVE;
    need(ioctl(faults[i], UFFDIO_API, &api) == 0, "UFFDIO_API");
    struct uffdio_register region = {.range = {(long)p, LEN}, .mode = UFFDIO_REGISTER_MODE_MISSING};
    need(ioctl(faults[i], UFFDIO_REGISTER, &region) == 0, "UFFDIO_REGISTER");
}

/* Whether call `i` says within `ms` milliseconds what it did. */
static int told(int i, int ms) {
    struct pollfd p = {.fd = faults[i], .events = POLLIN};
    return poll(&p, 1, ms) == 1 && p.revents & POLLIN;
}

/* Has calls `from` to `to` made and held, then lets them return. */
static void step(int from, int to) {
    pthread_t threads[CALLS];
    for (int i = from; i <= to; i++) need(pthread_create(&threads[i], NULL, call, (void *)(long)i) == 0, "a thread");
    for (int i = from; i <= to; i++) need(told(i, 10000), "waiting for the call");
    say("held\n");
    char line[16];
    if (read(0, line, sizeof line) <= 0) _exit(0);
    for (int i = from; i <= to; i++) {
        /* A move is told twice: the region moved, and its old place unmapped.
         * So are the two calls on region 1. */
        struct uffd_msg msg;
        while (pthread_tryjoin_np(threads[i], NULL) != 0)
            if (told(i, 1)) need(read(faults[i], &msg, sizeof msg) == sizeof msg, "reading what a call did");
    }
    say("returned\n");
}

int main(void) {
    for (int i = 0; i < CALLS; i++) handle_faults(i);
    step(0, 1);
    step(2, 2);
    step(3, 3);
    say("done\n");
    char line[16];
    while (read(0, line, sizeof line) > 0) {}
    return 0;
}
