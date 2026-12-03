# mviewer

A live, zoomable view of a Linux process's memory, in the terminal. It shows
the whole address space as a grid of colored cells aligned to addresses,
from 1 GiB per cell down to single bytes, and follows every mapping, page,
thread and allocation as they change. Sessions can be recorded, rewound
while they run, and replayed later.

```
mviewer attach PID          # watch a running process
mviewer top                 # pick one from a list, by memory or by growth
mviewer run -- cmd args     # start a program and watch it from its first instruction
```

## What it shows

- **Mappings**: every mapping of the address space, folded so that the
  unmapped gaps of a 128 TiB space take one line each (`u` draws them at
  their size). Color says what the
  memory is (code, heap, stack, file, shared, anonymous); other color modes
  (`c`) show permissions, objects, page states, recent writes, recent
  accesses, copy-on-write sharing, and for the heap the allocation site,
  thread, arena, age or size class. Each change of the address space
  (mmap, munmap, mprotect, mremap, madvise, brk) comes with the call stack
  of the code that made it: the inspector says who made a mapping, and the
  site mode colors mapped memory by that code too.
- **Pages**: how much of each cell is in RAM (darker shades of the same
  color, `o`), and how much of it is mapped or, in heaps, held by live
  blocks (bar height, `f`). A minimap of the whole address space (`M`) is
  an image where the terminal shows images (kitty's protocol or sixel,
  asked of the terminal when mviewer starts, tmux's own sixel included)
  and braille everywhere else; `MVIEWER_GRAPHICS=off` keeps braille.
- **Allocations**: every malloc, free and realloc with its call stack and
  thread, and the blocks from before tracing started, found by walking
  glibc's heap (glibc 2.30 to 2.43, linked dynamically or statically, a
  program in a container included). Sites, threads and arenas get tabs and
  statistics (bloat, fragmentation, and how much of the bloat
  `malloc_trim(0)` would give back), and diffs between two moments. The
  Malloc tab shows what glibc's own records said at the latest walk (`W`):
  its thresholds, each arena's memory and free lists (bins), each thread's
  cache. Per site: how long its
  blocks live, how many are temporary, and its live bytes over time, with
  the sites that only grow (the usual sign of a leak) ranked first.
- **Wrong frees**: a program started by mviewer has every free checked: a
  double free, or a free of the inside of a block or of no block at all,
  is reported even when glibc then ends the program, and `E` shows the
  latest with the call stacks of the frees.
- **Contents**: a hex view (`x`) with pointer following, who points at a
  block (`p`), and a conservative leak scan (`R`). Contents are never
  recorded unless asked for: `X` keeps those of a range in the recording at
  a new mark, copied while the program's threads stand still, and the hex
  view shows them when the session is paused or replayed.
- **Child processes** (`-f`): each child the program forks or spawns gets a
  session of its own; `P` switches between them. A child of a program
  started with `mviewer run`, or of one attached as root, is traced from
  its fork, and starts with its parent's memory and heap blocks. All the
  processes share one clock: pausing, moving in time or playing moves every
  one of them, and `P` shows the next at the same moment.

The Help tab (`?`) explains every color and key. The mouse works too: a
click moves the cursor, a drag selects, the wheel zooms
(`MVIEWER_NO_MOUSE=1` leaves the mouse to the terminal).

## Privileges

| | Without root | As root (sudo) |
|---|---|---|
| Mappings, threads | `run`: the program's own calls through the preload agent, with their stacks; the rest polled from /proc, 10 times a second | every change traced with eBPF, exactly, with its call stack (about 1 µs a call) |
| Page residency, copy-on-write view | yes (pagemap) | also how many mappings share each frame |
| Allocations | `run`: the preload agent (about 50 ns a call) | `attach`: the preload agent loaded into the running program (about 0.15 µs a call on a C++ test program; a program it executes then starts with the agent), or eBPF uprobes for static programs, programs with a malloc linked into their executable, or with `--alloc-via uprobes` (about 6 µs a call); the cost is shown live |
| Heap walk, pointer scans | programs mviewer started | any process |
| Write heat / access heat | yes / no | yes / yes |

`sudo mviewer serve PID` collects as root and `mviewer view SOCKET` shows it
as yourself, with your terminal and files. `mviewer serve -- cmd args`
starts a program without root that keeps this terminal, for interactive
programs (a shell, Python's prompt), watched with `mviewer view` from
another. Serve takes `-f` too, and any number of viewers, one after the
other or at once: a viewer that connects later starts from the state the
program is in. Serve ends with its last viewer, unless `--stay` keeps it
collecting for a viewer to come back; `mviewer view --record FILE` records
what it shows. `mviewer doctor [PID]` reports what this machine allows and
what tracing costs on it.

Call stacks of a program mviewer starts, or attaches to through the
agent, are walked with the call frame information that compilers emit
for every function, so they are whole whether or not the program keeps
frame pointers (plain `gcc -O2` and Rust's release builds do not): about
0.1 to 0.25 µs a call, its rules found once per return address and kept.
`--unwind fp` walks frame pointers alone, a little cheaper, and exact
only where every function on the stack keeps one. Attached as root
through uprobes, stacks follow frame pointers, and mviewer unwinds the
frames of code without them from a copy of the stack above each call, as
far as it reaches. Programs on a malloc library such as jemalloc
or mimalloc are traced too, their C++ operators new and delete included:
without root the preload agent calls their allocator after recording each
call. As root, uprobes also follow an allocator linked into the program
(tcmalloc built in, or the C functions Rust's allocator crates call) and
static programs, which the agent cannot come before; without root mviewer
says that their allocations are not traced.

## Recording

Every live session keeps a rewind buffer: `space` pauses, `<` `>` move by a
second, `,` `.` by an event, `$` returns to the present while recording
goes on. `t` shows the timeline full screen (RSS, the live heap and events
a second, with the marks): `+` `-` zoom around its cursor, Enter shows the
cursor's moment. To keep a session, add `--record FILE` to `attach` or `run`, or
record without the interface:

```
mviewer record -o out.mvr --duration 10m -- cmd args
mviewer record -p PID -o out.mvr --level snapshots --every 30s
mviewer record -o out.mvr --level filtered --site make_buffer --thread TID --min-alloc 4K -- cmd
mviewer record -o leak.mvr --keep-last 10m --save-on 'rss>2G' --save-on crash -- cmd
mviewer replay out.mvr [child.mvr ...]
mviewer export out.mvr --format pprof|chrome|csv|jsonl [--at SECONDS | --range T1..T2]
```

The recordings of a program and its children (`-f`) replay together on one
clock, as they ran. The snapshots level keeps a model of the program every
so often instead of every event, for programs watched for hours. The
filtered level keeps only the heap blocks allocated through a function
(`--site`), by a thread (`--thread`) or of a size (`--min-alloc`), with
their frees and everything else the program did. The flight recorder
(`--keep-last`) keeps only the latest minutes and writes a recording only
when something worth keeping happens (`--save-on`): the resident memory,
the heap or a site above a limit, a mark the program sets, `kill -USR1` to
mviewer, the program's crash or end. It saves the minutes before and a few
seconds after (`--after`), and goes on for the next time. A recording ends with a
summary of its timeline and of what each part touched, so that a replay
opens at once and the history of an address (`B`) reads only the parts
that hold it. Recordings survive a crash up
to their last complete chunk. A pprof export with `--range` gives, per call
stack, what was allocated in the window and what of it is still live at its
end; `jsonl` writes the events, one JSON object per line, for scripts.

## Programs can describe themselves

`include/mviewer.h` lets a C or C++ program name its own pools and mark
moments. It costs nothing when mviewer is not there, works through the
preload agent under `mviewer run`, and through USDT probes when attaching
as root.

## Building

```
cargo build --release
```

builds `target/release/mviewer` with stable Rust (1.88 or later: edition
2024 with let chains), including the preload agent. The eBPF programs need a nightly
toolchain with `rust-src` and `bpf-linker` (see `crates/mv-ebpf/README.md`);
without them the build warns and mviewer polls /proc instead.
`MVIEWER_NO_EBPF=1` skips them on purpose. Linux on x86-64 or 64-bit ARM
(aarch64), glibc for the allocator layer.

On an ARM machine the same command builds for it. From an x86-64 machine,
with Debian's or Ubuntu's `gcc-aarch64-linux-gnu` installed (and
`rustup target add aarch64-unknown-linux-gnu`),

```
cargo build --release --target aarch64-unknown-linux-gnu
```

builds `target/aarch64-unknown-linux-gnu/release/mviewer`, with its agent and
eBPF programs. Two things differ on ARM: write heat needs the kernel's
soft-dirty bits, which arm64 kernels do not keep so far, so `c` skips it
there (`mviewer doctor` says whether a kernel keeps them); and mviewer
counts memory in pages of 4 KiB, so it does not watch programs on kernels
built with pages of 16 or 64 KiB (it says so; replaying works anywhere).

```
cargo build --release --no-default-features
```

builds a viewer without the collectors, which only replays recordings,
shows what `mviewer serve` sends (over a forwarded socket, say) and
exports: for looking at a recording on another system. It is checked to
compile for macOS; finding functions by name (`g`) is left out there,
since the traced program's files are on the machine that traced it.

## Testing

```
cargo test --workspace --release
```

runs everything that needs no root, the launch test of the preload agent
included. The tests that trace with eBPF, stop threads or use idle page
tracking need root; build them, then run each from `crates/mv-testbed`:

```
cargo test -p mv-testbed --release --no-run
cd crates/mv-testbed
sudo ../../target/release/build/mv-testbed/*/out/heap-[0-9a-f]* --test-threads=1   # and drift, walk, access, ...
```

Three scripts there run what a single machine cannot: `glibc-matrix.sh`
walks the heap of the C++ testbed built in containers of other
distributions (podman), `kernel-matrix.sh` runs the root tests on other
kernels in virtual machines (virtme-ng), and `arm64-machine.sh` runs every
test, root tests included, in an emulated 64-bit ARM machine (QEMU) booting
Ubuntu's arm64 kernel, for an x86-64 machine (see the script for how it is
set up and what the tests are built with).

`cargo run --release -p mv-core --example apply_bench` and `sequence_bench`
measure the model and the sequencer.
