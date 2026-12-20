# mlv-ebpf

memlive runs these programs inside the kernel when you start it as root. They trace:

- system calls that change the memory of a process (`mmap`, `munmap`, `mremap`,
  `mprotect`, `pkey_mprotect`, `brk`, `madvise`), or that start a thread or a process
  (`clone`, `clone3`), with tracepoints;
- threads and processes when they start, change their name, run or end, and processes that
  execute another program;
- how much memory a process has in RAM (`rss_stat`), and which process the kernel ends when
  memory runs out (`oom/mark_victim`);
- the functions of the allocator (malloc and its family, the frees, and `operator new` of
  C++), with uprobes;
- `_Unwind_RaiseException`, so that an exception that is thrown through a traced
  `operator new` passes the probe at its return correctly;
- the probes of `include/memlive.h`.

The programs are written in Rust with [Aya](https://aya-rs.dev) and compiled for BPF. Rust
has no prebuilt core library for BPF, so it must be built from source (`-Z build-std=core`),
which only works with a nightly toolchain. The linker, `bpf-linker`, must be built for the
same version of LLVM as that nightly. The version of the nightly is in `rust-toolchain.toml`.
To install both:

    cd crates/mlv-ebpf
    rustup toolchain install    # the nightly, with rust-src
    # bpf-linker 0.13 for LLVM 23: a prebuilt binary from
    # https://github.com/aya-rs/bpf-linker/releases, or `cargo binstall bpf-linker`

You don't need the nightly for anything else. The build script of `mlv-trace` compiles these
programs with `rustup run`, and puts them into the memlive binary, which is built with stable
Rust as usual. If the nightly, its `rust-src` or bpf-linker is missing, the build prints a
warning that says what is missing. memlive then works without eBPF and reads `/proc` instead.
`MEMLIVE_REQUIRE_EBPF=1` turns this warning into an error, for a release for example.
