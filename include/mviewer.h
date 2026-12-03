/* mviewer.h: tell mviewer about your own allocators and moments
 * (the annotation API).
 *
 * mviewer sees malloc and free. A program that hands out memory of its own,
 * from a pool or an arena inside a large block, can name those blocks:
 *
 *     void *p = my_pool_get(pool, n);
 *     MV_ALLOC("particles", p, n);
 *     ...
 *     MV_FREE("particles", p);
 *     MV_MARK("level loaded");
 *
 * mviewer then lists each pool in its Sites tab, shows the pool's blocks in
 * the inspector and in address biographies, and puts each mark on the
 * timeline. Pool names and labels are copied, up to 64 bytes.
 *
 * Under `mviewer run`, mviewer's preload agent provides these functions.
 * They are declared as weak references: without mviewer, the dynamic
 * loader leaves them null, and each macro costs a test of a null pointer.
 * Nothing needs to be linked. (Statically linked programs never see the
 * agent, and attaching to a program does not load it either.)
 *
 * For `sudo mviewer attach`, each macro is also a USDT probe (in
 * SystemTap's format, provider "mviewer"): a `nop` instruction, with a note
 * that says where it is and that its arguments are in the first three
 * argument registers. mviewer puts a uprobe on it when it attaches. Without
 * that, it costs the `nop` and placing the arguments. On other machines
 * than x86-64 and aarch64, or with MVIEWER_NO_USDT defined, the probes are
 * left out.
 */
#ifndef MVIEWER_H
#define MVIEWER_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

extern void mviewer_pool_alloc(const char *pool, const void *ptr, size_t size) __attribute__((weak));
extern void mviewer_pool_free(const char *pool, const void *ptr) __attribute__((weak));
extern void mviewer_mark(const char *label) __attribute__((weak));

#ifdef __cplusplus
}
#endif

#if (defined(__x86_64__) || defined(__aarch64__)) && !defined(MVIEWER_NO_USDT)
/* A USDT probe named `name`: a nop, and a note in .note.stapsdt with its
 * address, the address of the .stapsdt.base section (which tells a
 * prelinked file's move), no semaphore, and where the three arguments are
 * (`args`, in the note's format). */
#define MV__NOTE(name, args)                                                   \
        "990: nop\n"                                                           \
        ".pushsection .note.stapsdt,\"?\",\"note\"\n"                          \
        ".balign 4\n"                                                          \
        ".4byte 992f-991f, 994f-993f, 3\n"                                     \
        "991: .asciz \"stapsdt\"\n"                                            \
        "992: .balign 4\n"                                                     \
        "993: .8byte 990b\n"                                                   \
        ".8byte _.stapsdt.base\n"                                              \
        ".8byte 0\n"                                                           \
        ".asciz \"mviewer\"\n"                                                 \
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
#define MV__PROBE(name, a, b, c)                                               \
    __asm__ __volatile__(MV__NOTE(name, "8@%%rdi 8@%%rsi 8@%%rdx")            \
                         :                                                     \
                         : "D"((const void *)(a)), "S"((const void *)(b)),     \
                           "d"((size_t)(c))                                    \
                         : "memory")
#else
/* aarch64: register variables put the arguments in x0, x1 and x2, as the
 * note says. */
#define MV__PROBE(name, a, b, c)                                               \
    do {                                                                       \
        register const void *mv__x0 __asm__("x0") = (const void *)(a);        \
        register const void *mv__x1 __asm__("x1") = (const void *)(b);        \
        register size_t mv__x2 __asm__("x2") = (size_t)(c);                   \
        __asm__ __volatile__(MV__NOTE(name, "8@x0 8@x1 8@x2")                 \
                             :                                                 \
                             : "r"(mv__x0), "r"(mv__x1), "r"(mv__x2)           \
                             : "memory");                                      \
    } while (0)
#endif
#else
#define MV__PROBE(name, a, b, c) ((void)0)
#endif

#define MV_ALLOC(pool, ptr, size)                                \
    do {                                                         \
        if (mviewer_pool_alloc) mviewer_pool_alloc((pool), (ptr), (size)); \
        MV__PROBE("pool_alloc", (pool), (ptr), (size));          \
    } while (0)
#define MV_FREE(pool, ptr)                                       \
    do {                                                         \
        if (mviewer_pool_free) mviewer_pool_free((pool), (ptr)); \
        MV__PROBE("pool_free", (pool), (ptr), 0);                \
    } while (0)
#define MV_MARK(label)                                           \
    do {                                                         \
        if (mviewer_mark) mviewer_mark(label);                   \
        MV__PROBE("mark", (label), 0, 0);                        \
    } while (0)

#endif
