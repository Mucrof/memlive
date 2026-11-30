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

#define MV_ALLOC(pool, ptr, size)                                \
    do {                                                         \
        if (mviewer_pool_alloc) mviewer_pool_alloc((pool), (ptr), (size)); \
    } while (0)
#define MV_FREE(pool, ptr)                                       \
    do {                                                         \
        if (mviewer_pool_free) mviewer_pool_free((pool), (ptr)); \
    } while (0)
#define MV_MARK(label)                                           \
    do {                                                         \
        if (mviewer_mark) mviewer_mark(label);                   \
    } while (0)

#endif
