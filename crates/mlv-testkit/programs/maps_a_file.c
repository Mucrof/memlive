/* A program that maps a file, for mlv-proc's tests of the usage the poller
 * reads, in crates/mlv-proc/tests/live_process.rs:
 *
 *   maps-a-file FILE
 *
 * Maps FILE, reads its 64 pages, writes 64 pages of its own, says "mapped"
 * and where its own lie, then waits for its input to end, forking a child
 * that sleeps at each line that begins with "f". Built static where the C
 * library allows (see build.rs), it maps no library that other processes
 * map too, whose proportional shares would move as they come and go. */
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <unistd.h>
int main(int argc, char **argv) {
    int fd = open(argv[1], O_RDONLY);
    volatile char *m = mmap(0, 64 * 4096, PROT_READ, MAP_SHARED, fd, 0);
    long total = 0;
    for (int i = 0; i < 64; i++) total += m[i * 4096];
    char *own = mmap(0, 64 * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    memset(own, 1, 64 * 4096);
    printf("mapped %ld %lx\n", total, (unsigned long)own);
    fflush(stdout);
    char buf[64];
    while (read(0, buf, sizeof buf) > 0) {
        if (buf[0] == 'f' && fork() == 0) {
            prctl(PR_SET_PDEATHSIG, SIGKILL);
            pause();
        }
    }
    return 0;
}
