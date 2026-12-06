import mmap, os, threading, time
print("pid", os.getpid(), flush=True)
MB = 1 << 20
PRIV = mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS
while True:
    # 1. Reserve 256 MiB and touch it slowly: watch a dark mapping light up page by page.
    m = mmap.mmap(-1, 256 * MB, flags=PRIV)
    for off in range(0, 256 * MB, 4096):
        m[off] = 1
        if off % (2 * MB) == 0:
            time.sleep(0.02)
    # 2. Give half of it back to the kernel: stripes go dark again.
    import ctypes
    base = ctypes.addressof(ctypes.c_char.from_buffer(m))
    for i in range(0, 256, 2):
        ctypes.CDLL(None).madvise(ctypes.c_void_p(base + i * MB), ctypes.c_size_t(MB), 4)  # MADV_DONTNEED
        time.sleep(0.02)
    del base            
    time.sleep(2)        
    # 3. Read-only memory: present in the page tables, but backed by the zero page (no RAM).
    z = mmap.mmap(-1, 128 * MB, flags=PRIV)
    for off in range(0, 128 * MB, 4096):
        _ = z[off]
    time.sleep(2)
    # 4. Threads: each one gets its own stack mapping plus a guard page.
    ts = [threading.Thread(target=time.sleep, args=(3,)) for _ in range(8)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    m.close()
    z.close()
    time.sleep(1)

