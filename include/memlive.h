/* memlive.h: tell memlive about your own allocators and moments
 * (the annotation API).
 *
 * memlive sees malloc and free. A program that hands out memory of its own,
 * from a pool or an arena inside a large block, can name those blocks:
 *
 *     void *p = my_pool_get(pool, n);
 *     MLV_ALLOC("particles", p, n);
 *     ...
 *     MLV_FREE("particles", p);
 *     MLV_MARK("level loaded");
 *
 * memlive then lists each pool in its Sites tab, shows the pool's blocks in
 * the inspector and in address biographies, and puts each mark on the
 * timeline. Pool names and labels are copied, up to 64 bytes.
 *
 * Under `memlive run`, memlive's preload agent provides these functions.
 * They are declared as weak references: without memlive, the dynamic
 * loader leaves them null, and each macro costs a test of a null pointer.
 * Nothing needs to be linked. (Statically linked programs never see the
 * agent. Attaching with --alloc-via agent loads it into a running program,
 * but too late for these macros: the dynamic loader resolved the addresses
 * they test, as null, when the program started. The probes below serve
 * then.)
 *
 * For `sudo memlive attach`, each macro is also a USDT probe (in
 * SystemTap's format, provider "memlive"): a `nop` instruction, with a note
 * that says where it is and that its arguments are in the first three
 * argument registers. memlive puts a uprobe on it when it attaches. Without
 * that, it costs the `nop` and placing the arguments. On other machines
 * than x86-64 and aarch64, or with MEMLIVE_NO_USDT defined, the probes are
 * left out.
 */
#ifndef MEMLIVE_H
#define MEMLIVE_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

extern void memlive_pool_alloc(const char *pool, const void *ptr, size_t size) __attribute__((weak));
extern void memlive_pool_free(const char *pool, const void *ptr) __attribute__((weak));
extern void memlive_mark(const char *label) __attribute__((weak));

#ifdef __cplusplus
}
#endif

#if (defined(__x86_64__) || defined(__aarch64__)) && !defined(MEMLIVE_NO_USDT)
/* A USDT probe named `name`: a nop, and a note in .note.stapsdt with its
 * address, the address of the .stapsdt.base section (which tells a
 * prelinked file's move), no semaphore, and where the three arguments are
 * (`args`, in the note's format). */
#define MLV__NOTE(name, args)                                                  \
        "990: nop\n"                                                           \
        ".pushsection .note.stapsdt,\"?\",\"note\"\n"                          \
        ".balign 4\n"                                                          \
        ".4byte 992f-991f, 994f-993f, 3\n"                                     \
        "991: .asciz \"stapsdt\"\n"                                            \
        "992: .balign 4\n"                                                     \
        "993: .8byte 990b\n"                                                   \
        ".8byte _.stapsdt.base\n"                                              \
        ".8byte 0\n"                                                           \
        ".asciz \"memlive\"\n"                                                 \
        ".asciz \"" name "\"\n"                                                \
        ".asciz \"" args "\"\n"                                                \
        "994: .balign 4\n"                                                     \
        ".popsection\n"                                                        \
        ".ifndef _.stapsdt.base\n"                                             \
        ".pushsection .stapsdt.base,\"aG\",\"progbits\",.stapsdt.base,comdat\n" \
        ".weak _.stapsdt.base\n"                                               \
        ".hidden _.stapsdt.base\n"                                             \
        "_.stapsdt.base: .space 1\n"                                           \
        ".size _.stapsdt.base, 1\n"                                            \
        ".popsection\n"                                                        \
        ".endif\n"

#if defined(__x86_64__)
/* The constraints put the arguments in rdi, rsi and rdx, as the note says. */
#define MLV__PROBE(name, a, b, c)                                              \
    __asm__ __volatile__(MLV__NOTE(name, "8@%%rdi 8@%%rsi 8@%%rdx")           \
                         :                                                     \
                         : "D"((const void *)(a)), "S"((const void *)(b)),     \
                           "d"((size_t)(c))                                    \
                         : "memory")
#else
/* aarch64: register variables put the arguments in x0, x1 and x2, as the
 * note says. */
#define MLV__PROBE(name, a, b, c)                                              \
    do {                                                                       \
        register const void *mlv__x0 __asm__("x0") = (const void *)(a);       \
        register const void *mlv__x1 __asm__("x1") = (const void *)(b);       \
        register size_t mlv__x2 __asm__("x2") = (size_t)(c);                  \
        __asm__ __volatile__(MLV__NOTE(name, "8@x0 8@x1 8@x2")                \
                             :                                                 \
                             : "r"(mlv__x0), "r"(mlv__x1), "r"(mlv__x2)        \
                             : "memory");                                      \
    } while (0)
#endif
#else
#define MLV__PROBE(name, a, b, c) ((void)0)
#endif

#define MLV_ALLOC(pool, ptr, size)                               \
    do {                                                         \
        if (memlive_pool_alloc) memlive_pool_alloc((pool), (ptr), (size)); \
        MLV__PROBE("pool_alloc", (pool), (ptr), (size));         \
    } while (0)
#define MLV_FREE(pool, ptr)                                      \
    do {                                                         \
        if (memlive_pool_free) memlive_pool_free((pool), (ptr)); \
        MLV__PROBE("pool_free", (pool), (ptr), 0);               \
    } while (0)
#define MLV_MARK(label)                                          \
    do {                                                         \
        if (memlive_mark) memlive_mark(label);                     \
        MLV__PROBE("mark", (label), 0, 0);                       \
    } while (0)

#endif
