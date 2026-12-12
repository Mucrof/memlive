// throwing: asks C++'s operator new for more than can be had and catches
// std::bad_alloc, as programs with memory limits do. Built against each malloc
// library, whose operators new memlive probes at their return as root: an
// exception thrown through such a probe must not end the program, and
// allocating must still be traced afterwards.
//
// throwing [PARKED | room]: prints "ready", waits for a line, throws three
// times, allocates 100 blocks of 64 bytes (new long[8]) and prints "caught N";
// waits for a line, frees them and prints "done". With PARKED, that many
// threads first ask for too much too, and wait in the new handler, inside
// operator new, until the throws are done: they hold the states of their
// calls, and a table of fewer has no room left for the throwing ones. With
// room, it first limits its address space to what it maps and 16 MiB more,
// and asks for 64 MiB: the new handler lifts the limit, throws and catches an
// exception of its own, and returns, inside operator new, which tries again
// and returns the block ("got ADDRESS").
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <new>
#include <stdexcept>
#include <sys/resource.h>
#include <thread>
#include <unistd.h>
#include <vector>

__attribute__((noinline)) char *too_much() { return new char[(size_t)1 << 62]; }
__attribute__((noinline)) long *keep_one() { return new long[8]; }
__attribute__((noinline)) char *roomy() { return new char[64 << 20]; }

static std::atomic<int> parked{0};
static std::atomic<bool> released{false};
static thread_local bool parks = false;

// The new handler: a parked thread waits until released, then gives up, as
// the main thread does at once; operator new then throws std::bad_alloc.
static void wait_or_give_up() {
    if (parks) {
        parked++;
        while (!released) usleep(1000);
    }
    throw std::bad_alloc();
}

// The new handler of room.
static void make_room() {
    struct rlimit r;
    getrlimit(RLIMIT_AS, &r);
    r.rlim_cur = r.rlim_max;
    setrlimit(RLIMIT_AS, &r);
    try {
        throw std::runtime_error("room made");
    } catch (const std::exception &) {
    }
}

static void limit_address_space() {
    // What it maps, in pages, is statm's first field.
    unsigned long pages = 0;
    if (FILE *f = std::fopen("/proc/self/statm", "r")) {
        if (std::fscanf(f, "%lu", &pages) != 1) pages = 0;
        std::fclose(f);
    }
    struct rlimit r;
    getrlimit(RLIMIT_AS, &r);
    r.rlim_cur = pages * sysconf(_SC_PAGESIZE) + (16 << 20);
    setrlimit(RLIMIT_AS, &r);
}

static void park() {
    parks = true;
    try {
        char *p = too_much();
        std::printf("got %p\n", (void *)p);
    } catch (const std::bad_alloc &) {
    }
}

int main(int argc, char **argv) {
    bool room = argc > 1 && std::strcmp(argv[1], "room") == 0;
    int parkers = argc > 1 && !room ? std::atoi(argv[1]) : 0;
    char line[16];
    std::puts("ready");
    std::fflush(stdout);
    if (!std::fgets(line, sizeof line, stdin)) return 1;
    if (room) {
        std::set_new_handler(make_room);
        limit_address_space();
        char *p = roomy();
        std::printf("got %p\n", (void *)p);
        std::set_new_handler(nullptr);
    }
    std::vector<std::thread> threads;
    if (parkers > 0) {
        std::set_new_handler(wait_or_give_up);
        for (int i = 0; i < parkers; i++) threads.emplace_back(park);
        while (parked < parkers) usleep(1000);
    }
    int caught = 0;
    for (int i = 0; i < 3; i++) {
        try {
            char *p = too_much();
            std::printf("got %p\n", (void *)p);
        } catch (const std::bad_alloc &) {
            caught++;
        }
    }
    released = true;
    for (auto &t : threads) t.join();
    long *kept[100];
    for (auto &k : kept) k = keep_one();
    std::printf("caught %d\n", caught);
    std::fflush(stdout);
    if (!std::fgets(line, sizeof line, stdin)) return 1;
    for (auto k : kept) delete[] k;
    std::puts("done");
    return 0;
}
