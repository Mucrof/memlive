/* A program that loses pages and has as many again at once, for memlive's
 * tests of what a recording knows of them, in tests/pages.rs:
 *
 *   maps-anew
 *
 * 8 regions of 64 KiB, 16 MiB apart from 64 GiB on, so that a scan of one
 * tells nothing of the next, all written whole. It says "ready" and waits for
 * a line, or a second if its input has ended. Then, every 130 ms, it maps
 * and writes a region more 128 KiB behind each. And, as often, it maps the
 * first 4 regions again and gives the pages of the others back, writing each
 * whole at once: a scan before and one after find the same pages. It sleeps
 * for a second, says "done" and waits for its input to end. */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#define LEN (64 << 10)
static char *at(int i) { return (char *)(0x1000000000UL + ((unsigned long)i << 24)); }
static void map(char *p) {
    int flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED;
    if (mmap(p, LEN, PROT_READ | PROT_WRITE, flags, -1, 0) != MAP_FAILED) memset(p, 1, LEN);
}
static void say(const char *what) {
    if (write(1, what, strlen(what))) {}
}
int main(void) {
    char line[16];
    for (int i = 0; i < 8; i++) map(at(i));
    say("ready\n");
    if (read(0, line, sizeof line) <= 0) sleep(1);
    for (int i = 0; i < 8; i++) {
        map(at(i) + 2 * LEN);
        usleep(130000);
    }
    for (int i = 0; i < 8; i++) {
        if (i < 4) {
            map(at(i));
        } else {
            madvise(at(i), LEN, MADV_DONTNEED);
            memset(at(i), 1, LEN);
        }
        usleep(130000);
    }
    sleep(1);
    say("done\n");
    while (read(0, line, sizeof line) > 0) {}
    return 0;
}
