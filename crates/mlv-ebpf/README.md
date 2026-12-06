# mlv-ebpf

The programs memlive runs inside the kernel when it is started with root
privileges: tracepoints on the system calls that change an address space
(`mmap`, `munmap`, `mremap`, `mprotect`, `pkey_mprotect`, `brk`, `madvise`)
or start a thread or a process (`clone`, `clone3`); on threads and processes
being created, renamed, scheduled and ending, and on a process executing
another program; on the kernel's count of a process's resident memory
(`rss_stat`) and on its choice of a process to kill when memory runs out
(`oom/mark_victim`); and uprobes on the allocator's functions (malloc and
its family, the frees, C++'s operator new), on `_Unwind_RaiseException`, so
that a C++ exception thrown through a probed operator new unwinds past its
return probe, and on the probes of `include/memlive.h`.

They are written in Rust with [Aya](https://aya-rs.dev) and compiled for the
BPF target. Rust ships no precompiled core library for that target, so it is
rebuilt from source (`-Z build-std=core`), which only a nightly toolchain
allows. The linker for BPF objects is `bpf-linker`. To build them:

    rustup toolchain install nightly --component rust-src
    # bpf-linker: a prebuilt binary from
    # https://github.com/aya-rs/bpf-linker/releases, or `cargo binstall bpf-linker`

Nothing else needs nightly: the build script of `mlv-trace` compiles this
crate with `rustup run nightly` and embeds the object in the memlive binary,
which is built with stable Rust as usual. Without nightly or bpf-linker the
build prints a warning and memlive works without eBPF, polling `/proc`
instead.
