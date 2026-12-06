// threads: starts short-lived threads in three ways, for checking that the
// preload agent reports each thread's start and exit. Each thread lives about 5
// ms, far less than memlive's polling of /proc (every 100 ms) needs to see it.
// Prints, from each thread:
//
//   tid <n> <how>     how: returns, exits (pthread_exit), starts (another)
//   done              at the end
#define _GNU_SOURCE
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/syscall.h>

static pthread_mutex_t out = PTHREAD_MUTEX_INITIALIZER;

static void say(const char *how) {
    pthread_mutex_lock(&out);
    printf("tid %ld %s\n", (long)syscall(SYS_gettid), how);
    fflush(stdout);
    pthread_mutex_unlock(&out);
}

static void *returns(void *arg) {
    (void)arg;
    char *p = malloc(64);
    memset(p, 1, 64);
    __asm__ volatile("" : : "r"(p) : "memory");
    say("returns");
    usleep(5000);
    free(p);
    return NULL;
}

static void *exits(void *arg) {
    (void)arg;
    char *p = malloc(64);
    __asm__ volatile("" : : "r"(p) : "memory");
    say("exits");
    usleep(5000);
    free(p);
    pthread_exit(NULL);
}

static void *starts_another(void *arg) {
    (void)arg;
    say("starts");
    pthread_t t;
    pthread_create(&t, NULL, returns, NULL);
    pthread_join(t, NULL);
    return NULL;
}

int main(void) {
    for (int i = 0; i < 8; i++) {
        pthread_t t[3];
        pthread_create(&t[0], NULL, returns, NULL);
        pthread_create(&t[1], NULL, exits, NULL);
        pthread_create(&t[2], NULL, starts_another, NULL);
        for (int k = 0; k < 3; k++) pthread_join(t[k], NULL);
    }
    printf("done\n");
    fflush(stdout);
    return 0;
}
