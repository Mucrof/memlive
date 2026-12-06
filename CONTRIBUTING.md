# Contributing

How to build memlive's variants and run its tests. For what memlive needs
to build, see [Requirements in detail](MANUAL.md#requirements-in-detail);
for the ARM and viewer-only builds, see [Building and
installing](MANUAL.md#building-and-installing).

## The eBPF programs

The programs memlive runs in the kernel as root are built with a nightly
toolchain and `bpf-linker`; [crates/mlv-ebpf/README.md](crates/mlv-ebpf/README.md)
says how to install them and what the programs trace. The rest of memlive
builds with stable Rust. Without those tools the build warns and leaves the
programs out, and `MEMLIVE_NO_EBPF=1` leaves them out on purpose.

## Tests that need no root

```
cargo test --workspace --release
```

runs everything that needs no root, including the launch test of the
preload agent. It needs Python 3, gcc and g++.

Some tests need more, and are skipped without it:

- glibc's static library, for the walk of a static program;
- jemalloc, mimalloc and tcmalloc's static library, for programs on other
  allocators;
- network access at the first build, for the allocator crates of the Rust
  test programs.

On Ubuntu the libraries are `libc6-dev`, `libjemalloc-dev`,
`libmimalloc-dev` and `libgoogle-perftools-dev`.

## Tests that need root

The tests that trace with eBPF, stop threads or use idle page tracking need
root, and those that trace with eBPF need a memlive built with its eBPF
programs. Build them, then run each one with sudo from `crates/mlv-testbed`,
one test at a time, by the path cargo prints for it:

```
cargo test -p mlv-testbed --release --no-run
#  Executable tests/heap.rs (target/release/build/mlv-testbed/HASH/out/heap-HASH)
cd crates/mlv-testbed
sudo ../../target/release/build/mlv-testbed/HASH/out/heap-HASH --test-threads=1
```

and so on for drift, walk, access and the others.

## Other machines

Three scripts in `crates/mlv-testbed` run what a single machine cannot:

| Script | What it runs |
|---|---|
| `glibc-matrix.sh` | walks the heap of the C++ testbed built in containers of other distributions (podman) |
| `kernel-matrix.sh` | the root tests on other kernels, in virtual machines (virtme-ng) |
| `arm64-machine.sh` | every test, root tests included, in an emulated 64-bit ARM machine (QEMU) booting Ubuntu's arm64 kernel, from an x86-64 machine; the script says how it is set up and what the tests are built with |

On a slow machine, a virtual or emulated one, two variables give the tests
that time themselves more room:

- `MLV_WALK_LIMIT_MS`: how long a test of the heap walk may take, from
  attaching to a complete map (1500 ms).
- `MLV_STORM_SCALE`: how many times longer the testbed's storms of calls
  run.

The scripts set what their machines need.

## Benchmarks

```
cargo run --release -p mlv-core --example apply_bench
cargo run --release -p mlv-core --example sequence_bench
```

measure the model and the sequencer.
