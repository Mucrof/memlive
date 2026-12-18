// contents [MIB]: a program whose memory holds known contents at known places,
// for memlive's search. It keeps one block with a text, a number and a double,
// and has memory it never touches: a search that read it would show in what the
// program uses. It prints where the block is, "ready", and waits for a line on
// stdin, or to be killed where stdin is at its end, as under memlive.
//
//   user <address> <size>   the block
//
// With MIB, it fills that much memory first, with numbers that repeat nothing
// the block holds, for timing a search.
//
// What the block holds is nowhere else: it is written there a byte at a time, so
// that neither the program's file has it, as a constant, nor the stack, where
// registers are saved. This needs a build without optimization.

#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

struct user {
    long id;
    double balance;
    char name[32];
};

__attribute__((noinline)) static struct user *keep_user(void) {
    struct user *u = malloc(sizeof *u);
    memset(u, 0, sizeof *u);
    // 0x1122334455
    unsigned char *id = (unsigned char *)&u->id;
    for (int i = 0; i < 5; i++) id[i] = 0x55 - 0x11 * i;
    // 1234.5
    unsigned char *balance = (unsigned char *)&u->balance;
    balance[5] = 0x4a;
    balance[6] = 0x93;
    balance[7] = 0x40;
    // "user=demo", from the letters that follow each of its own.
    const char *next = "vtfs>efnp";
    for (int i = 0; next[i]; i++) u->name[i] = next[i] - 1;
    return u;
}

// Memory mapped and never touched: private, shared, and of a file.
static int map_untouched(const char *file) {
    void *private = mmap(NULL, 64 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    void *shared = mmap(NULL, 8 << 20, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    int fd = open(file, O_RDONLY);
    struct stat of;
    if (private == MAP_FAILED || shared == MAP_FAILED || fd < 0 || fstat(fd, &of) < 0) return 0;
    return mmap(NULL, of.st_size, PROT_READ, MAP_PRIVATE, fd, 0) != MAP_FAILED;
}

int main(int argc, char **argv) {
    size_t words = argc > 1 ? strtoul(argv[1], NULL, 10) << 17 : 0;
    if (words > 0) {
        uint64_t *filled = mmap(NULL, words * 8, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (filled == MAP_FAILED) return 1;
        uint64_t x = 88172645463325252;
        for (size_t i = 0; i < words; i++) {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            filled[i] = x;
        }
    }
    struct user *u = keep_user();
    if (!map_untouched("/proc/self/exe")) return 1;
    printf("user %p %zu\nready\n", (void *)u, sizeof *u);
    fflush(stdout);
    char line[16];
    if (!fgets(line, sizeof line, stdin)) pause();
    return u->id == 0;
}
