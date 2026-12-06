// throwing: asks C++'s operator new for more than can be had and catches
// std::bad_alloc, as programs with memory limits do. Built against each malloc
// library, whose operators new memlive probes at their return as root: an
// exception thrown through such a probe must not end the program, and
// allocating must still be traced afterwards.
//
// Prints "ready", waits for a line, throws three times, allocates 100
// blocks of 64 bytes (new long[8]) and prints "caught N"; waits for a
// line, frees them and prints "done".
#include <cstdio>
#include <new>

__attribute__((noinline)) char *too_much() { return new char[(size_t)1 << 62]; }
__attribute__((noinline)) long *keep_one() { return new long[8]; }

int main() {
    char line[16];
    std::puts("ready");
    std::fflush(stdout);
    if (!std::fgets(line, sizeof line, stdin)) return 1;
    int caught = 0;
    for (int i = 0; i < 3; i++) {
        try {
            char *p = too_much();
            std::printf("got %p\n", (void *)p);
        } catch (const std::bad_alloc &) {
            caught++;
        }
    }
    long *kept[100];
    for (auto &k : kept) k = keep_one();
    std::printf("caught %d\n", caught);
    std::fflush(stdout);
    if (!std::fgets(line, sizeof line, stdin)) return 1;
    for (auto k : kept) delete[] k;
    std::puts("done");
    return 0;
}
