/* A program at rest, for mlv-proc's tests of rounds that rest, in
 * crates/mlv-proc/tests/residency.rs:
 *
 *   at-rest FILE [huge]
 *
 * 64 pages of anonymous memory, the first 32 read (the zero page), the rest
 * untouched; 16 pages of FILE, shared, read; with huge, 2 MiB of anonymous
 * memory written in small pages, on a boundary of 2 MiB, which khugepaged
 * leaves alone unless the system has huge pages always on. It says where
 * each lies ("ready ANON FILE HUGE"), then reads a page of the first as it
 * is told ("read N"), and sleeps in between. */
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <unistd.h>
int main(int argc, char **argv) {
    volatile char *anon = mmap(0, 64 * 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    for (int i = 0; i < 32; i++) (void)anon[i * 4096];
    int fd = open(argv[1], O_RDONLY);
    volatile char *file = mmap(0, 16 * 4096, PROT_READ, MAP_SHARED, fd, 0);
    for (int i = 0; i < 16; i++) (void)file[i * 4096];
    char *huge = 0;
    if (argc > 2) {
        char *span = mmap(0, 4 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        huge = (char *)(((unsigned long)span + (2 << 20) - 1) & ~((2UL << 20) - 1));
        prctl(PR_SET_THP_DISABLE, 1, 0, 0, 0);
        memset(huge, 1, 2 << 20);
        prctl(PR_SET_THP_DISABLE, 0, 0, 0, 0);
    }
    printf("ready %lx %lx %lx\n", (unsigned long)anon, (unsigned long)file, (unsigned long)huge);
    fflush(stdout);
    char line[64];
    int n;
    while (fgets(line, sizeof line, stdin)) {
        if (sscanf(line, "read %d", &n) == 1) {
            (void)anon[n * 4096];
            printf("read %d\n", n);
            fflush(stdout);
        }
    }
    return 0;
}
