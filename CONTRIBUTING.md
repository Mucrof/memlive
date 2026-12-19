# Contributing

How to build memlive's variants and run its tests. For what memlive needs
to build, see [Requirements in detail](MANUAL.md#requirements-in-detail);
for the ARM and viewer-only builds, see [Building and
installing](MANUAL.md#building-and-installing).

## The eBPF programs

The programs memlive runs in the kernel as root are built with the nightly
toolchain pinned in `crates/mlv-ebpf/rust-toolchain.toml` and `bpf-linker`;
[crates/mlv-ebpf/README.md](crates/mlv-ebpf/README.md) says how to install
them and what the programs trace. The rest of memlive builds with stable
Rust. Without those tools the build warns and leaves the programs out;
`MEMLIVE_NO_EBPF=1` leaves them out on purpose, and `MEMLIVE_REQUIRE_EBPF=1`
makes a build fail rather than leave out the programs or the preload agent.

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
- gdb, which writes the core files compared with live programs;
- curl, with which memlive fetches debug files;
- OpenSSH's client and server (`sshd`), to watch a program through them: the
  tests run a server of their own, with keys of their own;
- network access at the first build, for the allocator crates of the Rust
  test programs.

On Ubuntu the libraries are `libc6-dev`, `libjemalloc-dev`,
`libmimalloc-dev` and `libgoogle-perftools-dev`.

`crates/mlv-testbed/run-tests.sh user` runs the same tests, and lists at the
end the ones that skipped (see [Skipped tests](#skipped-tests)).

## Tests that need root

The tests that trace with eBPF, stop threads or use idle page tracking need
root, and those that trace with eBPF need a memlive built with its eBPF
programs.

```
crates/mlv-testbed/run-tests.sh root
```

builds them, runs each test binary with sudo from its package's directory,
one test at a time, and lists the tests that skipped. `run-tests.sh root heap
walk` runs only those binaries; the script lists them all.

By hand, run each one with sudo by the path cargo prints for it:

```
cargo test -p mlv-testbed --release --no-run
#  Executable tests/heap.rs (target/release/build/mlv-testbed/HASH/out/heap-HASH)
cd crates/mlv-testbed
sudo ../../target/release/build/mlv-testbed/HASH/out/heap-HASH --test-threads=1
```

## Skipped tests

libtest has no result for a test that did not run: a test that cannot run
here passes. So that it does not pass unseen, it writes one line past
libtest's capture, to standard error:

```
skipped heap::live_heap_matches_the_programs_own_accounting [root]: eBPF needs root (run the test binary with sudo)
```

The test binary, the test, the need in brackets, and why. A test that
leaves out only a part, as one allocator of three, says `, in part` after
its name. The needs are `root`, `user` (a user other than root), `sudo`,
`passwordless-sudo`, `gcc`, `g++`, `python3`, `static-libc`, `jemalloc`,
`mimalloc`, `tcmalloc`, `rust-allocators`, `ebpf` and `agent` (memlive
built with them), `ptrace`, `gdb`, `ssh`, `kernel`, `pprof`, `curl`,
`platform` and `system`.

Two variables steer this, and the scripts here pass them through sudo:

- `MLV_TEST_SKIPS=FILE` appends the lines to FILE, an absolute path,
  instead. `run-tests.sh` sets it, and lists the file by need at the end.
- `MLV_TEST_EXPECT` names the needs the machine has, separated by commas,
  or `all`. A test that would skip for one of them fails instead. `all`
  leaves out `root`, `user`, `sudo` and `platform`, which no machine
  installs. On a machine set up for every test, `MLV_TEST_EXPECT=all
  run-tests.sh root` then fails when a test was left out.

## Changing what a recording stores

Recordings hold the events and the model as they are in memory: the types of
`mlv-core` are the format. A recording made by one memlive must open in every
later one, so a change of those types needs a new version of the format.
`cargo test -p mlv-format forms` fails until it has one, and says what is
missing. What to do:

1. Raise `VERSION` in `crates/mlv-format/src/file.rs`, and say there what
   the version adds. The wire shares the types: raise `VERSION` in
   `crates/mlv-format/src/wire.rs` too.
2. Say at the field which version it came with, as the module
   `crates/mlv-core/src/stored.rs` describes. An older recording is read with
   the field's default, so that must be true of it: `None` where an older one
   cannot tell. A variant goes to the end of its enum.
3. Give the session in `crates/mlv-format/tests/everything` what is new, for
   recordings of the new version on. A text there names a home directory or
   a secret, so that the tests of `export --redact` see whether it is taken
   out.
4. Run the tests again: they write a recording of the new version and its
   form, and say where to keep them. Keep one of the testbed's `pools` too
   (`tests/versions.rs`).

A field that is not stored (`#[serde(skip)]`) needs none of this. What is
stored can also stay as it is while the memory changes, with a `Serialize` and
a `Deserialize` of its own, as the heap's page records have.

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
