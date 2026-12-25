/* A program that forks, for the tests that follow child processes from their
 * fork.
 *
 * It waits for a line on stdin (the tracer is ready), and allocates INHERITED
 * blocks from parent_block. Then it forks CHILDREN children, one after the
 * other. Right before each it allocates one more block, from a call stack that
 * no other block has, and says how many it has then:
 * "parent <pid> <blocks> <bytes>". Child k frees every other one of the first
 * INHERITED blocks (it did not allocate them: only a model copied from its
 * parent knows them), allocates CHILD_BLOCKS blocks of its own from
 * child_block, frees a third of them, and prints
 * "child <pid> <inherited freed> <their bytes> <own live> <their bytes>"
 * before it exits. The last child first forks a grandchild, which frees
 * every block its parent allocated itself (known only from a copy of that
 * child's model), allocates GRAND_BLOCKS of its own from grand_block, and
 * prints "grandchild <pid> <own live> <their bytes>". Once that has ended,
 * the last child waits a while and allocates MORE_BLOCKS more from child_block:
 * it is still traced after its child. Once all have exited, the parent frees
 * every other of its own blocks (it is still traced after its children),
 * prints "after <live> <their bytes>" and "done", and waits for another line
 * or the end of stdin.
 *
 * Each process goes on for a while after its work, which the tracer reads
 * meanwhile. With the argument "at-once" it calls _exit at once, and its parent
 * reaps it at once. With "unseen" it ends at once by a system call of its own,
 * which no library sees, and its parent waits a while before it reaps it: the
 * process is there still, but nothing of its memory. With "orphan" the last
 * child ends as soon as it has forked the grandchild, as a program does that
 * becomes a daemon: the kernel gives the grandchild another parent. With
 * "orphan late" the grandchild waits a while before it does its work. With
 * "one-processor" they end at once, and all share a processor, which goes from
 * a process straight to the one that it waits for. The last child has more
 * children here, which do nothing: "others <number>".
 *
 * With "bursts" it does something else: for each line that it reads, it reaps the
 * children that it has, and forks BURST new ones. Each allocates a block from
 * child_block and ends at once by a system call of its own.
 *
 * Its stdout must be a pipe or a file: it is flushed before each fork, so
 * that a child does not print what the parent buffered. */
#define _GNU_SOURCE
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define INHERITED 64
#define CHILDREN 3
#define CHILD_BLOCKS 200
#define MORE_BLOCKS 20
#define GRAND_BLOCKS 10
#define OTHERS 8
#define BURST 8

static void *keep[INHERITED + CHILDREN];
static int at_once, unseen, orphan, late, one_processor;

/* Time for the tracer to read what a process did: 200 ms, times MLV_STORM_SCALE on a
 * slow computer. */
static void a_while(void) {
    const char *scale = getenv("MLV_STORM_SCALE");
    usleep(200000 * (scale && atoi(scale) > 1 ? atoi(scale) : 1));
}

/* The end of a child that has done its work. */
static void end(void) {
    if (unseen)
        syscall(SYS_exit_group, 0);
    if (!at_once)
        a_while();
    _exit(0);
}

/* Waits for the end of the child `pid`. */
static void reap(pid_t pid) {
    if (unseen)
        a_while();
    waitpid(pid, 0, 0);
}

__attribute__((noinline)) static void *parent_block(size_t n) {
    void *p = malloc(n);
    memset(p, 1, n);
    return p;
}

/* A block of parent_block with `depth` calls of this function on its stack. */
__attribute__((noinline)) static void *from_depth(int depth, size_t n) {
    void *p = depth > 1 ? from_depth(depth - 1, n) : parent_block(n);
    /* The call is not the last thing here: it does not become a jump. */
    __asm__ volatile("" : : "r"(p) : "memory");
    return p;
}

__attribute__((noinline)) static void *child_block(size_t n) {
    void *p = malloc(n);
    memset(p, 2, n);
    return p;
}

__attribute__((noinline)) static void *grand_block(size_t n) {
    void *p = malloc(n);
    memset(p, 3, n);
    return p;
}

static void grandchild(void **mine, int count) {
    if (late)
        a_while();
    for (int i = 0; i < count; i++)
        free(mine[i]);
    long bytes = 0;
    void *own[GRAND_BLOCKS];
    for (int i = 0; i < GRAND_BLOCKS; i++) {
        own[i] = grand_block(4000 + i);
        bytes += 4000 + i;
    }
    __asm__ volatile("" : : "r"(own) : "memory");
    printf("grandchild %d %d %ld\n", getpid(), GRAND_BLOCKS, bytes);
    fflush(stdout);
    end();
}

static void say_child(long freed, long freed_bytes, long live, long live_bytes) {
    printf("child %d %ld %ld %ld %ld\n", getpid(), freed, freed_bytes, live, live_bytes);
    fflush(stdout);
}

/* Children that end at once, one after the other. */
static void others(void) {
    for (int i = 0; i < OTHERS; i++) {
        pid_t p = fork();
        if (p == 0)
            _exit(0);
        waitpid(p, 0, 0);
    }
    printf("others %d\n", OTHERS);
    fflush(stdout);
}

static void child(int k) {
    long freed = 0, freed_bytes = 0;
    for (int i = k % 2; i < INHERITED; i += 2) {
        free(keep[i]);
        keep[i] = 0;
        freed++;
        freed_bytes += 1000 + i;
    }
    void *mine[CHILD_BLOCKS];
    long live = 0, live_bytes = 0;
    for (int i = 0; i < CHILD_BLOCKS; i++)
        mine[i] = child_block(64 + i + 100 * k);
    for (int i = 0; i < CHILD_BLOCKS; i++) {
        if (i % 3 == 0) {
            free(mine[i]);
            mine[i] = 0;
        } else {
            live++;
            live_bytes += 64 + i + 100 * k;
        }
    }
    if (k == CHILDREN - 1) {
        void *own[CHILD_BLOCKS];
        int n = 0;
        for (int i = 0; i < CHILD_BLOCKS; i++)
            if (mine[i])
                own[n++] = mine[i];
        if (orphan)
            say_child(freed, freed_bytes, live, live_bytes);
        pid_t g = fork();
        if (g == 0)
            grandchild(own, n);
        if (orphan)
            _exit(0);
        reap(g);
        if (one_processor)
            others();
        a_while();
        for (int i = 0; i < MORE_BLOCKS; i++) {
            live += child_block(2000 + i) != 0;
            live_bytes += 2000 + i;
        }
    }
    say_child(freed, freed_bytes, live, live_bytes);
    end();
}

static int bursts(void) {
    char line[16];
    pid_t children[BURST];
    int n = 0;
    while (fgets(line, sizeof line, stdin)) {
        while (n > 0)
            waitpid(children[--n], 0, 0);
        for (; n < BURST; n++) {
            children[n] = fork();
            if (children[n] == 0)
                syscall(SYS_exit_group, child_block(64) == 0);
        }
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "bursts"))
        return bursts();
    one_processor = argc > 1 && !strcmp(argv[1], "one-processor");
    at_once = one_processor || (argc > 1 && !strcmp(argv[1], "at-once"));
    unseen = argc > 1 && !strcmp(argv[1], "unseen");
    orphan = argc > 1 && !strcmp(argv[1], "orphan");
    late = argc > 2 && !strcmp(argv[2], "late");
    if (one_processor) {
        cpu_set_t one;
        CPU_ZERO(&one);
        CPU_SET(sched_getcpu(), &one);
        if (sched_setaffinity(0, sizeof one, &one))
            return 1;
    }
    /* Nobody writes into it: it ends once each process that has it has ended. */
    int running[2];
    if (pipe(running))
        return 1;
    char line[16];
    if (!fgets(line, sizeof line, stdin))
        return 1;
    long bytes = 0;
    for (int i = 0; i < INHERITED; i++) {
        keep[i] = parent_block(1000 + i);
        bytes += 1000 + i;
    }
    for (int k = 0; k < CHILDREN; k++) {
        bytes += 1000 + INHERITED + k;
        printf("parent %d %d %ld\n", getpid(), INHERITED + k + 1, bytes);
        fflush(stdout);
        keep[INHERITED + k] = from_depth(k + 1, 1000 + INHERITED + k);
        pid_t p = fork();
        if (p == 0)
            child(k);
        reap(p);
    }
    /* An orphan is not this process's to wait for. */
    close(running[1]);
    while (read(running[0], line, sizeof line) > 0) {
    }
    long live = 0, live_bytes = 0;
    for (int i = 0; i < INHERITED + CHILDREN; i++) {
        if (i % 2) {
            free(keep[i]);
        } else {
            live++;
            live_bytes += 1000 + i;
        }
    }
    printf("after %ld %ld\n", live, live_bytes);
    printf("done\n");
    fflush(stdout);
    if (!fgets(line, sizeof line, stdin))
        return 0;
    return 0;
}
