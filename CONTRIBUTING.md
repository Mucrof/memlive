# Contributing

This page explains how to build the variants of memlive and how to run its
tests. What you need to build memlive is in [Requirements in
detail](MANUAL.md#requirements-in-detail). For ARM and for the build with only
the viewer, see [Building and installing](MANUAL.md#building-and-installing).

## The eBPF programs

memlive runs these programs in the kernel when it runs as root. To build them,
you need the nightly toolchain from `crates/mlv-ebpf/rust-toolchain.toml` and
`bpf-linker`. [crates/mlv-ebpf/README.md](crates/mlv-ebpf/README.md) explains how
to install them, and what the programs trace. Everything else builds with stable
Rust.

Without these tools, the build prints a warning and leaves the programs out.
`MEMLIVE_NO_EBPF=1` leaves them out on purpose. `MEMLIVE_REQUIRE_EBPF=1` makes the
build fail if it cannot build the eBPF programs or the agent.

## Tests without root

```
cargo test --workspace --release
```

This runs all tests that don't need root, including the test that starts a
program with the agent. You need Python 3, gcc and g++.

Some tests need more, and are skipped if it is missing:

- the static library of glibc, to walk the heap of a static program;
- jemalloc, mimalloc and the static library of tcmalloc, to test programs with
  other allocators;
- gdb, to write core files and compare them with running programs;
- curl, which memlive uses to download debug files;
- zsh, fish and the package `bash-completion`, to press the Tab key in real
  shells;
- the client and the server of OpenSSH (`sshd`), to watch a program over ssh. The
  tests start their own server with their own keys;
- a network connection for the first build, to download the allocator crates for
  the Rust test programs.

On Ubuntu, the libraries are in `libc6-dev`, `libjemalloc-dev`, `libmimalloc-dev`
and `libgoogle-perftools-dev`.

`crates/mlv-testbed/run-tests.sh user` runs the same tests, and lists the skipped
ones at the end (see [Skipped tests](#skipped-tests)).

## Tests with root

Tests that use eBPF, stop threads or use idle page tracking need root. The tests
that use eBPF also need a memlive that was built with its eBPF programs.

```
crates/mlv-testbed/run-tests.sh root
```

This builds the tests, runs each test binary with sudo (one test at a time), and
lists the skipped tests. `run-tests.sh root heap walk` only runs these two. The
script contains the list of all test binaries.

To run one yourself, use the path that cargo prints:

```
cargo test -p mlv-testbed --release --no-run
#  Executable tests/heap.rs (target/release/build/mlv-testbed/HASH/out/heap-HASH)
cd crates/mlv-testbed
sudo ../../target/release/build/mlv-testbed/HASH/out/heap-HASH --test-threads=1
```

## Skipped tests

Rust's test runner cannot report a test as skipped: a test that cannot run on your
machine passes. So that you notice it, such a test prints a line to standard error:

```
skipped heap::live_heap_matches_the_programs_own_accounting [root]: eBPF needs root (run the test binary with sudo)
```

The line contains the test binary, the name of the test, what it needs (in brackets),
and the reason. If a test only leaves out a part, for example one of three allocators,
`, in part` follows its name. The possible needs are `root`, `user` (a user other than
root), `sudo`, `passwordless-sudo`, `gcc`, `g++`, `python3`, `static-libc`, `jemalloc`,
`mimalloc`, `tcmalloc`, `rust-allocators`, `ebpf` and `agent` (a memlive that was built
with them), `ptrace`, `gdb`, `ssh`, `kernel`, `pprof`, `curl`, `shells`, `platform` and
`system`.

You can change this with two variables. The scripts pass them through sudo:

- `MLV_TEST_SKIPS=FILE` writes these lines to the end of FILE instead (use an absolute
  path). `run-tests.sh` does this, and lists the skipped tests by need at the end.
- `MLV_TEST_EXPECT` lists the needs that your machine meets, separated by commas, or
  `all`. A test that would be skipped for one of them fails instead. `all` does not
  include `root`, `user`, `sudo` and `platform`, because you cannot install those. So on
  a machine with everything installed, `MLV_TEST_EXPECT=all run-tests.sh root` fails if
  any test is skipped.

## Changing what a recording stores

A recording stores the events and the state of the program as they are in memory, so the
types in `mlv-core` are the format of the recording. Newer versions of memlive must be
able to open older recordings. So if you change these types, the format needs a new
version. Until then, `cargo test -p mlv-format forms` fails and tells you what is missing:

1. Raise `VERSION` in `crates/mlv-format/src/file.rs`, and write down there what the new
   version adds. `memlive serve` uses the same types, so also raise `VERSION` in
   `crates/mlv-format/src/wire.rs`.
2. Mark the new field with the version that it came with. The module
   `crates/mlv-core/src/stored.rs` explains how. Older recordings get the default value
   of the field, so this value must be right for them: use `None` if an older recording
   cannot know it. Add new variants of an enum at the end.
3. Add the new data to the session in `crates/mlv-format/tests/everything`, for
   recordings from the new version on. New texts there must contain a home directory or a
   secret, so that the tests of `export --redact` check that it is removed.
4. Run the tests again. They write a recording in the new version and a description of its
   format, and tell you where to save them. Also save one of the `pools` program (see
   `tests/versions.rs`).

You don't need any of this for fields that are not stored (`#[serde(skip)]`). You can also
change a type in memory and keep the stored format: write `Serialize` and `Deserialize`
yourself, as for the page records of the heap.

## Other machines

Three scripts in `crates/mlv-testbed` run tests that need other systems:

| Script | What it runs |
|---|---|
| `glibc-matrix.sh` | walks the heap of the C++ test program in containers of other distributions (with podman) |
| `kernel-matrix.sh` | the tests with root on other kernels, in virtual machines (with virtme-ng) |
| `arm64-machine.sh` | all tests, with and without root, on an emulated 64-bit ARM machine (QEMU) with Ubuntu's arm64 kernel, from an x86-64 machine. The script explains how to set it up |

If your machine is slow, for example because it is virtual or emulated, give the tests that
measure time more room:

- `MLV_WALK_LIMIT_MS`: how long a test of the heap walk may take, from attaching to a
  complete map (1500 ms by default).
- `MLV_STORM_SCALE`: how many times longer the test programs make many calls in a row.

The scripts set these themselves.

## Benchmarks

```
cargo run --release -p mlv-core --example apply_bench
cargo run --release -p mlv-core --example sequence_bench
```

These measure how fast memlive applies events and puts them in order.
