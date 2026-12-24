/* What the test programs that look into the agent's memory know of it: its
 * layout, that of mlv_ebpf_common::agent, and where its file is. They define
 * _GNU_SOURCE. */
#include <dirent.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct exit_place {
    uint32_t pid, state, tid, pad;
    uint64_t sp, regs[12], pad2;
};
struct header {
    uint64_t magic;
    uint32_t version, slots, ring_bytes, fallback_bytes, target_pid, flags, max_frames, sample_every;
    uint32_t detached, images;
    uint64_t clock_ns;
    uint32_t slots_used, fallback_lock, wake;
    uint64_t heartbeat_ns;
    uint64_t stopped_ns, unread, ring_lost;
    uint32_t skipped_slots, foreign_slots;
    uint32_t large_rings, small_ring_bytes, free_hint;
    uint32_t keeper, exit_wake, python_codes;
    struct exit_place exits[16];
    uint64_t library[3], library_copy[3];
    uint32_t library_glibc, confined_len;
    char confined[1792];
};
_Static_assert(offsetof(struct header, skipped_slots) == 104, "the agent's header");
/* The header takes whole cache lines. */
#define HEADER_BYTES 4032
_Static_assert((sizeof(struct header) + 63) / 64 * 64 == HEADER_BYTES, "the agent's header");
/* In `detached`: the agent stopped by itself. */
#define SILENT 2
/* In `exits[].state`: a process waits to be copied. */
#define EXIT_ASKED 1
struct ring {
    uint64_t head;
    uint32_t state, tid;
    uint64_t calls, lost, sampled, sampled_ns, blocked_ns;
    uint32_t pid, writer_pad;
    uint64_t tail;
    uint64_t reader_pad[7];
};
_Static_assert(sizeof(struct ring) == 128, "the agent's ring header");
#define RING_OWNED 1
#define RING_RETIRED 2

/* The sizes of the rings, as memlive set them out. */
struct layout {
    uint32_t slots, large_rings, ring_bytes, small_ring_bytes, fallback_bytes;
};

__attribute__((unused)) static struct layout layout_of(const struct header *h) {
    return (struct layout){h->slots, h->large_rings, h->ring_bytes, h->small_ring_bytes, h->fallback_bytes};
}

/* The header of ring `i`. The rings' headers follow the file's own, side by
 * side; ring `slots` is the fallback ring. */
__attribute__((unused)) static struct ring *ring_at(char *base, uint32_t i) {
    return (struct ring *)(base + HEADER_BYTES) + i;
}

/* A ring, and the bytes that it holds. */
struct view {
    struct ring *r;
    char *data;
    uint32_t size;
};

static uint64_t next_multiple(uint64_t n, uint64_t of) {
    return (n + of - 1) / of * of;
}

/* Ring `i`. The rings' data follows all their headers: first the fallback
 * ring's, then that of the large rings and of the small ones. */
__attribute__((unused)) static struct view view_of(char *base, struct layout l, uint32_t i) {
    uint64_t start = next_multiple(HEADER_BYTES + (l.slots + 1ULL) * sizeof(struct ring), 64 << 10);
    uint64_t large = next_multiple(l.fallback_bytes, l.ring_bytes);
    uint64_t small = next_multiple(large + (uint64_t)l.large_rings * l.ring_bytes, l.small_ring_bytes);
    struct view v = {ring_at(base, i), base + start, l.fallback_bytes};
    if (i < l.slots && i < l.large_rings) {
        v.data += large + (uint64_t)i * l.ring_bytes;
        v.size = l.ring_bytes;
    } else if (i < l.slots) {
        v.data += small + (uint64_t)(i - l.large_rings) * l.small_ring_bytes;
        v.size = l.small_ring_bytes;
    }
    return v;
}

/* Opens the file with the rings; -1 if there is none yet. A program that was
 * started with the agent is told where memlive has it: MEMLIVE_AGENT is
 * DEVICE:INODE:NUMBER:PID:DESCRIPTOR:LIBRARY, and the file is that descriptor of
 * process PID. A program that the agent was loaded into has a descriptor of its
 * own. */
static int open_rings(void) {
    char path[300], link[256];
    const char *told = getenv("MEMLIVE_AGENT");
    int pid, fd;
    if (told && sscanf(told, "%*u:%*u:%*d:%d:%d:", &pid, &fd) == 2) {
        snprintf(path, sizeof path, "/proc/%d/fd/%d", pid, fd);
        return open(path, O_RDWR | O_CLOEXEC);
    }
    DIR *d = opendir("/proc/self/fd");
    if (!d)
        return -1;
    int found = -1;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        snprintf(path, sizeof path, "/proc/self/fd/%s", e->d_name);
        ssize_t n = readlink(path, link, sizeof link - 1);
        if (n > 0) {
            link[n] = 0;
            if (strncmp(link, "/memfd:memlive-agent-rings", 26) == 0)
                found = atoi(e->d_name);
        }
    }
    closedir(d);
    return found;
}
