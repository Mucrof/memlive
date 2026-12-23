/* Memory of every kind that a program can have, some of it in RAM and some not,
 * for the list of what a program's memory in RAM consists of.
 *
 * For each piece it prints "KIND START END BYTES": the pages that the piece lies
 * in, and how much of them is in RAM. Then it forks, and the child writes to a
 * part of its copy. The parent prints "child PID" and "ready". Both wait for
 * their input to end.
 *
 * All pieces but one are kept from huge pages, which would bring memory into RAM
 * that nothing touched. */
#define _GNU_SOURCE
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/shm.h>
#include <unistd.h>

#define PAGE 4096ul
#define MIB (1ul << 20)
#ifndef MADV_GUARD_INSTALL
#define MADV_GUARD_INSTALL 102
#endif

static char variables[4 * MIB] __attribute__((aligned(4096)));
static pthread_barrier_t used;

#define ALL (~0ul)

static void say(const char *kind, const void *start, size_t size, size_t in_ram) {
    uintptr_t from = (uintptr_t)start & ~(PAGE - 1), to = ((uintptr_t)start + size + PAGE - 1) & ~(PAGE - 1);
    printf("%s %#lx %#lx %lu\n", kind, (unsigned long)from, (unsigned long)to, in_ram == ALL ? to - from : in_ram);
}

/* 1 MiB of memory, of which the first half is written. */
__attribute__((noinline)) static char *map_memory(const char *kind, int flags, int fd) {
    char *p = mmap(NULL, MIB, PROT_READ | PROT_WRITE, flags, fd, 0);
    if (p == MAP_FAILED) {
        perror(kind);
        exit(1);
    }
    madvise(p, MIB, MADV_NOHUGEPAGE);
    memset(p, 1, MIB / 2);
    return p;
}

static void *use_its_stack(void *unused) {
    volatile char frame[MIB / 2];
    for (size_t i = 0; i < sizeof frame; i += PAGE)
        frame[i] = 1;
    say("stack", (void *)frame, sizeof frame, ALL);
    pthread_barrier_wait(&used);
    for (;;)
        pause();
    return unused;
}

int main(void) {
    const int own = MAP_PRIVATE | MAP_ANONYMOUS, shared = MAP_SHARED | MAP_ANONYMOUS;
    say("mapped", map_memory("mapped", own, -1), MIB, MIB / 2);

    /* Read, but never written: this is the kernel's page of zeros, which all
     * programs share. */
    volatile char *zeros = mmap(NULL, MIB, PROT_READ | PROT_WRITE, own, -1, 0);
    madvise((void *)zeros, MIB, MADV_NOHUGEPAGE);
    for (size_t i = 0; i < MIB; i += PAGE)
        (void)zeros[i];
    say("zeros", (void *)zeros, MIB, 0);

    char *huge = mmap(NULL, 8 * MIB, PROT_READ | PROT_WRITE, own, -1, 0);
    madvise(huge, 8 * MIB, MADV_HUGEPAGE);
    memset(huge, 1, 8 * MIB);
    say("mapped", huge, 8 * MIB, ALL);

    /* The kernel may take these pages when it needs them. Until then they are in
     * RAM. */
    char *offered = map_memory("offered", own, -1);
    madvise(offered, MIB / 2, MADV_FREE);
    say("offered", offered, MIB, MIB / 2);

    /* The guard pages take the place of written ones. An older kernel has none. */
    char *guarded = map_memory("guarded", own, -1);
    size_t guards = madvise(guarded + PAGE, 8 * PAGE, MADV_GUARD_INSTALL) == 0 ? 8 * PAGE : 0;
    say("mapped", guarded, MIB, MIB / 2 - guards);

    char *closed = map_memory("closed", own, -1);
    mprotect(closed, MIB, PROT_NONE);
    say("mapped", closed, MIB, MIB / 2);

    FILE *file = tmpfile();
    if (!file || ftruncate(fileno(file), MIB)) {
        perror("file");
        return 1;
    }
    say("mapped", map_memory("file", MAP_PRIVATE, fileno(file)), MIB, MIB / 2);

    say("shared", map_memory("shared", shared, -1), MIB, MIB / 2);
    int memory = memfd_create("frames", 0);
    if (memory < 0 || ftruncate(memory, MIB)) {
        perror("memfd");
        return 1;
    }
    say("shared", map_memory("memfd", MAP_SHARED, memory), MIB, MIB / 2);
    int segment = shmget(IPC_PRIVATE, MIB, IPC_CREAT | 0600);
    char *attached = segment < 0 ? (void *)-1 : shmat(segment, NULL, 0);
    if (segment >= 0)
        shmctl(segment, IPC_RMID, NULL);
    if (attached != (void *)-1) {
        memset(attached, 1, MIB / 2);
        say("shared", attached, MIB, MIB / 2);
    }

    madvise(variables, sizeof variables, MADV_NOHUGEPAGE);
    memset(variables, 1, MIB);
    say("program", variables, sizeof variables, MIB);

    /* Large enough that malloc maps it on its own. */
    char *block = malloc(3 * MIB);
    memset(block, 1, 3 * MIB);
    say("block", block, 3 * MIB, ALL);

    /* Small ones, of which every eighth stays. */
    static char *row[4000];
    for (size_t i = 0; i < 4000; i++)
        row[i] = memset(malloc(500), 1, 500);
    for (size_t i = 0; i < 4000; i++)
        if (i % 8)
            free(row[i]);

    pthread_t thread;
    pthread_barrier_init(&used, NULL, 2);
    pthread_create(&thread, NULL, use_its_stack, NULL);
    pthread_barrier_wait(&used);

    int written[2];
    char c = 0;
    fflush(stdout);
    pid_t child = pipe(written) ? -1 : fork();
    if (child == 0) {
        for (size_t i = 0; i < 4000; i += 16)
            row[i][0] = 2;
        memset(huge, 2, 3 * MIB);
        if (write(written[1], &c, 1) != 1)
            return 1;
    } else {
        if (child < 0 || read(written[0], &c, 1) != 1) {
            perror("fork");
            return 1;
        }
        printf("child %d\nready\n", child);
        fflush(stdout);
    }
    while (read(0, &c, 1) > 0)
        ;
    return 0;
}
