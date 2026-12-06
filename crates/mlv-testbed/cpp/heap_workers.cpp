// heap-workers: a multi-threaded C++ program whose live heap is known
// exactly, for checking memlive's allocation tracing.
//
// Four worker threads allocate from five sites (functions below), keep some
// blocks, free others, and hand some to the next worker, which frees them
// (cross-thread frees). Every block's requested size is added to a counter
// for its site and allocating thread, and subtracted when it is freed, by
// whichever thread. At each quiet point the program prints those counters
// and waits for a line on stdin before going on:
//
//   tid <n> <worker>          once per worker, at the start
//   site <name> <live bytes> <live blocks>
//   window <name> <allocated bytes> <allocation calls> <live bytes> <live blocks>
//   thread <tid> <live bytes> <live blocks>
//   block <address> <usable size>   with MLV_HEAP_BLOCKS=1, every live block
//   quiet <phase>
//
// The window lines count, per site, what the phase just ended allocated, as
// memlive counts allocation calls (a realloc allocates its new block, so
// grow_block makes two calls), and how much of what it allocated is still
// live at the quiet point: what `memlive export --range` over the phase
// should give.
//
// The block lines name every block the program holds, with the size
// malloc_usable_size reports, for checking the heap walker, which also finds
// blocks allocated before tracing started.
//
// Before the first quiet point it allocates "early" blocks and waits, so
// that memlive can attach after them; phase 1 frees them, which a tracer
// that attached in between only sees as frees of unknown blocks.
//
// Each quiet point is also a mark on memlive's timeline (include/memlive.h),
// "phase <n> done", except when looping: a mark every half second would
// only crowd the timeline of the demo.
//
// With MLV_HEAP_LOOP=1 in the environment it never waits: phases follow each
// other every half second forever, which makes a lively target to watch.
//
// Built with frame pointers and without tail calls, so that every site
// appears in the stack captured at malloc's return.

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <mutex>
#include <string>
#include <thread>
#include <vector>
#include <malloc.h>
#include <pthread.h>
#include <unistd.h>
#include <sys/syscall.h>

#include "memlive.h"

enum Site { NODES, BUFFERS, VECTORS, STRINGS, GROWN, SITES };
static const char *SITE_NAMES[SITES] = {"make_node", "make_buffer", "make_vector", "make_string", "grow_block"};
constexpr int WORKERS = 4;

static std::atomic<long> live_bytes[WORKERS][SITES];
static std::atomic<long> live_count[WORKERS][SITES];
// Allocation calls of the current phase and their bytes.
static std::atomic<long> phase_bytes[WORKERS][SITES];
static std::atomic<long> phase_calls[WORKERS][SITES];

static void allocated(int w, Site s, long bytes, int calls) {
    phase_bytes[w][s] += bytes;
    phase_calls[w][s] += calls;
}

static void counted(int w, Site s, long bytes, int blocks) {
    live_bytes[w][s] += bytes;
    live_count[w][s] += blocks;
}

struct Node {
    Node *next;
    long payload[5];
};

// A block that knows who allocated it, from which site, and its size.
struct Block {
    void *ptr;
    int worker;
    Site site;
    long size;
    void *owner;  // the object to delete for C++ sites
    int phase;    // when it was allocated
};

__attribute__((noinline)) Node *make_node() { return new Node(); }
__attribute__((noinline)) void *make_buffer(size_t n) {
    void *p = malloc(n);
    memset(p, 1, n);
    return p;
}
__attribute__((noinline)) std::vector<long> *make_vector(size_t n) {
    auto *v = new std::vector<long>();  // the vector object itself: site "make_vector" too
    v->reserve(n);
    return v;
}
__attribute__((noinline)) std::string *make_string(size_t n) {
    return new std::string(n, 'x');  // n > 15: the characters are allocated, n + 1 bytes
}
__attribute__((noinline)) void *grow_block(void *p, size_t n) { return realloc(p, n); }

static void release(const Block &b) {
    switch (b.site) {
        case NODES: delete static_cast<Node *>(b.owner); break;
        case BUFFERS: free(b.ptr); break;
        case VECTORS: delete static_cast<std::vector<long> *>(b.owner); break;
        case STRINGS: delete static_cast<std::string *>(b.owner); break;
        case GROWN: free(b.ptr); break;
        default: break;
    }
    // Vectors and strings are two blocks: the object and its storage.
    int blocks = (b.site == VECTORS || b.site == STRINGS) ? 2 : 1;
    counted(b.worker, b.site, -b.size, -blocks);
}

static std::mutex mailbox_lock[WORKERS];
static std::vector<Block> mailbox[WORKERS];

static Block allocate(int w, unsigned &rng) {
    rng = rng * 1103515245 + 12345;
    unsigned r = rng >> 8;
    Site s = Site(r % SITES);
    Block b{nullptr, w, s, 0, nullptr, 0};
    switch (s) {
        case NODES: {
            Node *n = make_node();
            b = {n, w, s, (long)sizeof(Node), n, 0};
            counted(w, s, sizeof(Node), 1);
            allocated(w, s, sizeof(Node), 1);
            break;
        }
        case BUFFERS: {
            size_t n = 32 + (r >> 4) % 4000;
            b = {make_buffer(n), w, s, (long)n, nullptr, 0};
            counted(w, s, n, 1);
            allocated(w, s, n, 1);
            break;
        }
        case VECTORS: {
            size_t n = 8 + (r >> 4) % 500;
            auto *v = make_vector(n);
            long bytes = (long)(sizeof(std::vector<long>) + n * sizeof(long));
            b = {v, w, s, bytes, v, 0};
            counted(w, s, bytes, 2);
            allocated(w, s, bytes, 2);
            break;
        }
        case STRINGS: {
            size_t n = 16 + (r >> 4) % 200;
            auto *str = make_string(n);
            long bytes = (long)(sizeof(std::string) + n + 1);
            b = {str, w, s, bytes, str, 0};
            counted(w, s, bytes, 2);
            allocated(w, s, bytes, 2);
            break;
        }
        case GROWN: {
            size_t a = 64 + (r >> 4) % 256, c = a * 3;
            void *p = grow_block(nullptr, a);  // realloc(NULL, a): an allocation
            p = grow_block(p, c);              // moved or grown: one block of c bytes
            b = {p, w, s, (long)c, nullptr, 0};
            counted(w, s, c, 1);
            allocated(w, s, a + c, 2);
            break;
        }
        default: break;
    }
    return b;
}

static void work(int w, int phase, std::vector<Block> &kept) {
    unsigned rng = 1234567u * (w + 1) + 7919u * phase;
    for (int i = 0; i < 3000; i++) {
        Block b = allocate(w, rng);
        b.phase = phase;
        switch ((rng >> 20) % 4) {
            case 0: release(b); break;                       // freed at once
            case 1: {                                        // handed to the next worker
                int to = (w + 1) % WORKERS;
                std::lock_guard<std::mutex> g(mailbox_lock[to]);
                mailbox[to].push_back(b);
                break;
            }
            default: kept.push_back(b); break;               // kept
        }
        // Free some kept blocks, and everything others sent us.
        if (kept.size() > 400) {
            for (int k = 0; k < 100; k++) {
                release(kept.front());
                kept.erase(kept.begin());
            }
        }
        if (i % 50 == 0) {
            std::vector<Block> mail;
            {
                std::lock_guard<std::mutex> g(mailbox_lock[w]);
                mail.swap(mailbox[w]);
            }
            for (auto &m : mail) release(m);
        }
    }
}

static void print_block(const void *p) {
    printf("block %p %zu\n", p, malloc_usable_size(const_cast<void *>(p)));
}

static void report(int phase, const long *tids, const std::vector<Block> *kept, bool mark) {
    // Marks the quiet point on memlive's timeline, named for what it is:
    // the window between two marks holds one phase.
    if (mark) {
        char label[32];
        snprintf(label, sizeof label, "phase %d done", phase);
        MLV_MARK(label);
    }
    if (getenv("MLV_HEAP_BLOCKS") != nullptr) {
        for (int w = 0; w < WORKERS; w++) {
            for (const Block &b : kept[w]) {
                switch (b.site) {
                    case VECTORS: {
                        auto *v = static_cast<std::vector<long> *>(b.owner);
                        print_block(v);
                        print_block(v->data());
                        break;
                    }
                    case STRINGS: {
                        auto *str = static_cast<std::string *>(b.owner);
                        print_block(str);
                        print_block(str->data());
                        break;
                    }
                    default: print_block(b.ptr); break;
                }
            }
        }
    }
    for (int s = 0; s < SITES; s++) {
        long bytes = 0, count = 0;
        for (int w = 0; w < WORKERS; w++) bytes += live_bytes[w][s], count += live_count[w][s];
        printf("site %s %ld %ld\n", SITE_NAMES[s], bytes, count);
    }
    for (int s = 0; s < SITES; s++) {
        long bytes = 0, calls = 0, live = 0, blocks = 0;
        for (int w = 0; w < WORKERS; w++) {
            bytes += phase_bytes[w][s], calls += phase_calls[w][s];
            for (const Block &b : kept[w]) {
                if (b.site == s && b.phase == phase) {
                    live += b.size;
                    blocks += (b.site == VECTORS || b.site == STRINGS) ? 2 : 1;
                }
            }
        }
        printf("window %s %ld %ld %ld %ld\n", SITE_NAMES[s], bytes, calls, live, blocks);
    }
    for (int w = 0; w < WORKERS; w++) {
        long bytes = 0, count = 0;
        for (int s = 0; s < SITES; s++) bytes += live_bytes[w][s], count += live_count[w][s];
        printf("thread %ld %ld %ld\n", tids[w], bytes, count);
    }
    printf("quiet %d\n", phase);
    fflush(stdout);
}

int main() {
    // Blocks allocated before memlive attaches, freed in phase 1.
    std::vector<void *> early;
    for (int i = 0; i < 200; i++) early.push_back(make_buffer(500 + i));
    printf("early %zu\n", early.size());
    fflush(stdout);
    const bool loop = getenv("MLV_HEAP_LOOP") != nullptr;
    std::string line;
    if (!loop) std::getline(std::cin, line);  // memlive attaches here

    long tids[WORKERS] = {};
    std::vector<Block> kept[WORKERS];
    std::atomic<int> phase{0}, done{0};
    std::vector<std::thread> threads;
    for (int w = 0; w < WORKERS; w++) {
        threads.emplace_back([&, w] {
            tids[w] = syscall(SYS_gettid);
            char name[16];
            snprintf(name, sizeof name, "worker-%d", w);
            pthread_setname_np(pthread_self(), name);
            int seen = 0;
            for (;;) {
                while (phase.load() == seen) usleep(1000);
                seen = phase.load();
                if (seen < 0) return;
                work(w, seen, kept[w]);
                done++;
            }
        });
    }
    while (true) {
        bool all = true;
        for (long t : tids) all = all && t != 0;
        if (all) break;
        usleep(1000);
    }
    for (int w = 0; w < WORKERS; w++) printf("tid %ld worker-%d\n", tids[w], w);
    for (void *p : early) free(p);
    for (int p = 1; loop || p <= 3; p++) {
        for (int w = 0; w < WORKERS; w++) {
            for (int s = 0; s < SITES; s++) phase_bytes[w][s] = 0, phase_calls[w][s] = 0;
        }
        done = 0;
        phase = p;
        while (done.load() < WORKERS) usleep(1000);
        // Deliver the mail still waiting, so that every block is either
        // kept or freed at the quiet point.
        for (int w = 0; w < WORKERS; w++) {
            std::lock_guard<std::mutex> g(mailbox_lock[w]);
            for (auto &m : mailbox[w]) release(m);
            mailbox[w].clear();
        }
        report(p, tids, kept, !loop);
        if (loop) {
            usleep(500000);
        } else if (!std::getline(std::cin, line)) {
            break;
        }
    }
    phase = -1;
    for (auto &t : threads) t.join();
    printf("done\n");
    return 0;
}
