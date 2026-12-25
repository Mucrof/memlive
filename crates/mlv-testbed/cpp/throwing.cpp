// throwing: asks C++'s operator new for more than can be had and catches
// std::bad_alloc, as programs with memory limits do. Built against each malloc
// library, whose operators new memlive probes at their return as root: an
// exception thrown through such a probe must not end the program, and
// allocating must still be traced afterwards.
//
// throwing [PARKED | room | again | fork | always | busy]: prints "ready", waits for a line,
// throws three times, allocates 100 blocks of 64 bytes (new long[8]) and prints
// "caught N"; waits for a line, frees them and prints "done". With PARKED, that
// many threads first ask for too much too, and wait in the new handler, inside
// operator new, until the throws are done: they hold the states of their
// calls, and a table of fewer has no room left for the throwing ones. With
// room, it first limits its address space to what it maps and 16 MiB more,
// and asks for 64 MiB: the new handler lifts the limit, throws and catches an
// exception of its own, and returns, inside operator new, which tries again
// and returns the block ("got ADDRESS"). With again, the new handler throws,
// catches that itself, allocates, and throws it again. With fork, the new
// handler makes a child, which throws first, and has to catch that where the
// program does. With always, the program does as with again from its first
// initializer on, five times a millisecond, also while it waits for a line.
// With busy, it throws nothing. While it waits for a line, it allocates every
// 0.1 ms, with new and with malloc, and calls malloc from deeper in the stack.
// So it makes 100 blocks of 1234 bytes too.
#include <alloca.h>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <new>
#include <poll.h>
#include <stdexcept>
#include <sys/resource.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <vector>

__attribute__((noinline)) char *too_much() { return new char[(size_t)1 << 62]; }
__attribute__((noinline)) long *keep_one() { return new long[8]; }
__attribute__((noinline)) char *roomy() { return new char[64 << 20]; }
__attribute__((noinline)) char *for_a_moment() { return new char[100]; }

// Calls malloc from deeper in the stack than the functions above call new.
__attribute__((noinline)) void *by_malloc(size_t size) {
    volatile char deeper[1024];
    deeper[0] = 0;
    return std::malloc(size);
}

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

// The new handler of again and always.
static void throw_again() {
    try {
        throw std::bad_alloc();
    } catch (...) {
        std::free(std::malloc(48));
        throw;
    }
}

// Calls too_much from the middle of a page of the stack, because memlive does not handle
// the start of one. After a fork the kernel protects each page of both processes against
// writing until they write to it themselves. If the operator's return address lies at the
// start of a page, the frames below it are on another one, and nothing writes to the first.
// memlive cannot put the address back there, and the exception ends the program: at 3 of
// 256 places of the stack with jemalloc, and at 4 of 256 with tcmalloc, all in the first
// 48 bytes of a page.
__attribute__((noinline)) static char *too_much_in_mid_page() {
    size_t down = ((uintptr_t)__builtin_frame_address(0) - 2048) % 4096;
    volatile char *moved = (volatile char *)alloca(down + 1);
    moved[0] = 0;
    char *p = too_much();
    // Read after the call, so that the stack stays moved during it.
    return p + moved[0];
}

// The new handler of fork.
static bool child = false, forks = false;
static void fork_and_throw() {
    pid_t pid = fork();
    int status = 0;
    if (pid < 0 || (pid > 0 && (waitpid(pid, &status, 0) != pid || status != 0)))
        std::printf("the child did not go on: %#x\n", status);
    child = pid == 0;
    throw std::bad_alloc();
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

static int throws(int times) {
    int caught = 0;
    for (int i = 0; i < times; i++) {
        try {
            char *p = forks ? too_much_in_mid_page() : too_much();
            std::printf("got %p\n", (void *)p);
        } catch (const std::bad_alloc &) {
            if (child) _exit(0);
            caught++;
        }
    }
    return caught;
}

static bool always = false, busy = false;

// Waits for a line. Until it comes, the program throws every 0.2 ms if always is
// set, and allocates every 0.1 ms if busy is.
static bool a_line_came() {
    struct pollfd in = {0, POLLIN, 0};
    while ((always || busy) && poll(&in, 1, 0) == 0) {
        if (busy) {
            delete[] for_a_moment();
            // Of another size, so never at the same place: where the operators have no
            // probes but free does, two frees in a row of one place count as one told twice.
            std::free(by_malloc(200));
        } else {
            throws(1);
        }
        usleep(busy ? 50 : 200);
    }
    char line[16];
    return std::fgets(line, sizeof line, stdin) != nullptr;
}

// An initializer: it runs before main, with the arguments.
__attribute__((constructor)) static void first(int argc, char **argv) {
    always = argc > 1 && std::strcmp(argv[1], "always") == 0;
    if (always || (argc > 1 && std::strcmp(argv[1], "again") == 0)) {
        std::set_new_handler(throw_again);
        throws(1);
    }
}

int main(int argc, char **argv) {
    bool room = argc > 1 && std::strcmp(argv[1], "room") == 0;
    forks = argc > 1 && std::strcmp(argv[1], "fork") == 0;
    if (forks) std::set_new_handler(fork_and_throw);
    busy = argc > 1 && std::strcmp(argv[1], "busy") == 0;
    int parkers = argc > 1 && !room ? std::atoi(argv[1]) : 0;
    std::puts("ready");
    std::fflush(stdout);
    if (!a_line_came()) return 1;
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
    int caught = busy ? 0 : throws(3);
    released = true;
    for (auto &t : threads) t.join();
    long *kept[100];
    for (auto &k : kept) k = keep_one();
    void *made[100] = {};
    for (auto &m : made)
        if (busy) m = by_malloc(1234);
    std::printf("caught %d\n", caught);
    std::fflush(stdout);
    if (!a_line_came()) return 1;
    for (auto k : kept) delete[] k;
    for (auto m : made)
        if (m) std::free(m);
    std::puts("done");
    return 0;
}
