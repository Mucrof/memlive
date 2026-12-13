/* A program whose main thread ends before the process does, for mlv-proc's
 * tests of who owns a process's files in /proc:
 *
 *   leader-exits
 *
 * It starts a thread that rests, says "ready", and once it reads a line ends
 * its main thread with pthread_exit: the process goes on in the other thread
 * until it is killed. */
#include <pthread.h>
#include <stdio.h>
#include <unistd.h>

static void *rest(void *arg) {
    (void)arg;
    for (;;) pause();
    return 0;
}

int main(void) {
    pthread_t thread;
    if (pthread_create(&thread, 0, rest, 0) != 0) return 1;
    printf("ready\n");
    fflush(stdout);
    char line[16];
    if (!fgets(line, sizeof line, stdin)) return 1;
    pthread_exit(0);
}
