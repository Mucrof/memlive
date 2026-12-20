# memlive

See the memory of a running Linux process, live, in your terminal.

memlive draws a process's whole address space as a grid of colored cells,
from 64 GiB down to 16 bytes per cell (one byte with `=`), with a hex view
for individual bytes. It follows every mapping, page, thread and heap
allocation as they change. You can pause and rewind while the program keeps
running, record a session, and replay it later.

![memlive running examples/memdemo.py: a grid of colored cells maps the address space; a 256 MiB mapping lights up page by page and loses every other MiB; the view fits that mapping, pauses and steps back in time, returns to live, then shows the Sites, Mappings and Events tabs](assets/demo.gif)

*`examples/memdemo.py`, from Quick start: a 256 MiB mapping comes into RAM
page by page, then gives every other MiB back to the kernel. The strip under
the terminal describes each key as it is pressed; it is not part of memlive.*

## What it is for

- **Seeing what is really in RAM.** Every mapping, and how much of it is
  resident, swapped out, shared with other processes or copy-on-write.
- **Finding memory that keeps growing.** Every malloc, free and realloc is
  traced with its call stack and thread, named down to the line, inlined
  functions included, where the program has debug information, in it or in a
  debug file apart from it. The Sites tab ranks the code that allocates, and
  one sort order puts first the sites that only ever grow, the usual sign of a
  leak.
- **Finding what leaked.** As the program exits, memlive looks for the
  blocks nothing points to any more, and prints them by site after the run,
  with the blocks still live, the peak and the wrong frees. `R` makes such a
  scan (a conservative one) at any moment.
- **Measuring heap bloat and fragmentation.** For each glibc arena: free
  memory still held in RAM, fragmentation, and how much `malloc_trim(0)`
  would give back.
- **Going back in time.** Pause, step event by event, and see every recorded
  event that ever touched an address. Double frees and frees of invalid
  pointers are caught with the call stacks involved.
- **Finding where something is kept.** Look for a text, bytes or a number in
  all of the program's memory: each match is named by the block that holds it,
  with its size and the code that allocated it.
- **Looking at a crash.** Open a core file: which signal ended the program,
  at what address, in which thread, how every thread came to be where it was,
  and all of its memory on the same map, with the hex view, the search for
  contents, the heap walk and the pointer scans.
- **Learning how malloc works.** Watch glibc lay out its arenas, bins and
  thread caches in a real program.

## Quick start

```
cargo build --release
sudo install -m 755 target/release/memlive /usr/local/bin/
memlive demo                                  # a guided tour
memlive run -- python3 examples/memdemo.py    # a program started under memlive
```

The demo is the easiest way to start. It runs small example programs (a memory
leak, a fragmented heap, a use-after-free bug and more) and tells you what to
look at and which key to press. You don't need root or a program of your own.
With any other program, move with the arrow keys, zoom with `+` and `-`, press
`?` for help and `q` to quit. Quitting also ends a program that memlive started.

Installing into `/usr/local/bin` matters for `sudo`: it usually searches
only system directories, so `sudo memlive` would not find the binary in
`target/release`.

## Requirements

- Linux on x86-64 or arm64 (aarch64), with glibc, and a kernel with 4 KiB
  pages. On kernels built with 16 or 64 KiB pages memlive can replay
  recordings but not watch programs.
- A terminal with 256 colors and a font with braille and block characters.
  24-bit color is used where `COLORTERM` says the terminal has it.
- To build: Rust 1.98 or later (stable) and a C compiler (gcc or clang).
- Optional, for tracing as root: memlive's eBPF programs, which need a
  nightly toolchain and `bpf-linker` at build time (see
  [crates/mlv-ebpf/README.md](crates/mlv-ebpf/README.md)). Without them the
  build warns and memlive reads `/proc` instead, as root too.

Run `memlive doctor` to see what your machine allows.

## Languages and allocators

Mappings, pages and threads are watched in any program. Allocations are
traced in:

- **C and C++**, including every form of `new` and `delete`.
- **Rust**, whose default allocator is glibc's malloc. Programs on the
  `mimalloc` or `tikv-jemallocator` crates are traced as root.
- **Other malloc libraries**: jemalloc and mimalloc with or without root;
  tcmalloc linked into the program, as root.

The heap walk, and the arena and Malloc tabs built on it, read glibc's own
records (glibc 2.30 to 2.43), so they are for programs on glibc's malloc.
memlive says when it cannot trace a program's allocator. The
[manual](MANUAL.md#languages-and-allocators) has the full table.

## Usage

```
memlive demo                 # learn memlive step by step, with example programs
memlive run -- cmd args      # start a program and watch it from its first instruction
memlive attach PID           # watch a running process of yours
memlive top                  # pick a process from a list, by memory or by growth
sudo memlive attach PID      # as root: every change traced, allocations included
memlive core FILE            # a program's memory as a crash, or gcore, left it
memlive doctor [PID]         # what this machine, and that process, let memlive see
```

`run` starts the program with memlive's preload agent, a small library
that records each allocation from inside the program. The interface takes
the terminal, so the program reads from `/dev/null` and its output is
discarded unless `--program-output FILE` says where to write it. For an
interactive program such as a shell or Python's prompt, run `memlive serve
cmd` in one terminal and `memlive view` in another.

A program on another machine, or in a container, takes one command, with memlive
installed on both sides:

```
memlive view -- ssh HOST memlive serve --stdio PID
```

[The manual](MANUAL.md#a-program-on-another-machine) has the rest: as root, a
program started there, podman, docker and kubectl.

### With or without root

| | Without root | As root (`sudo`) |
|---|---|---|
| Mappings, threads | `run`: the program's own calls, with call stacks; the rest polled from `/proc` 10 times a second | every change traced with eBPF, with its call stack |
| Allocations | `run` only (about 0.2 µs a call) | `attach` too, through the agent loaded into the program (about 0.2 µs a call), or uprobes (about 6 µs) where it cannot be loaded |
| Page residency | yes | also how many mappings share each page |
| Hex view, search in memory, heap walk, pointer scans | programs memlive started¹ | any process |
| Write heat / access heat | yes / no | yes / yes |

¹ Any process of yours where `kernel.yama.ptrace_scope` is 0.

So without root, start the program with `run` to see its allocations.
Under `sudo`, the program you start with `run` runs as root too: never do
that with a program you do not trust (see [SECURITY.md](SECURITY.md)).

## The screen

From top to bottom: a header with the process, its memory figures and where
the view stands in time (LIVE, PAUSED, PAST, REPLAY); the tabs (`1` Map,
`2` Mappings, `3` Sites, `4` Threads, `5` Events, `6` Stats, `7` Malloc,
`8` Help); the map, with an inspector beside it describing the cell under
the cursor and a legend for every color on screen; and a timeline of
resident memory, live heap and events over the session. Below 90 columns, two
lines under the map stand in for the inspector, and `e` shows all of it.

Each row of the map starts with its address. A long stretch that holds
nothing of the program's folds into a single `┄` line, which says how large
it is and what: unmapped, reserved without access, or memlive's own.

## Main keys

| Key | |
|---|---|
| arrows or `h` `j` `k` `l` | move the cursor (with Shift, eight cells) |
| `+` `-`, `0`, `Z` | zoom in and out, fit everything, fit the mapping under the cursor |
| `g` | go to an address, a mapping, or a function or variable of the program |
| `c` `C`, `o` | next or previous color mode (kind, permissions, page state, heat, site, thread, age…); shade by share in RAM |
| space, `,` `.`, `<` `>` | pause; one event back or forward; one second back or forward |
| `$`, `m` `'` | back to live; set a mark, jump to the next |
| `i` `I` | next, previous heap block in the cell, with the call stack that allocated it |
| `W`, `R`, `p` | walk the heap, scan for leaks, find who points at a block |
| `B` | biography: every recorded event that changed this cell |
| `e`, `x` | the whole inspector, with call stacks in full; hex view, with pointer following |
| `/`, `n` `N` | find what memory holds (`"text"`, `x:de ad`, `=42`), or blocks by size or site; next, previous |
| `y` | copy an address, a block, a call stack, or a gdb command that stops when the block changes |
| `d` | take a baseline; then green is what grew since, orange what shrank |
| `S` | save the screen as a picture, for a browser |
| `1`–`8`, `?`, `q` | switch tabs, help, quit |

The Help tab lists every key, and the mouse works too: click a tab, a row, a
cell or a moment on the timeline, double-click for Enter, drag to select or to
go through time, scroll to zoom.

## Record and replay

Every live session keeps a rewind buffer (up to 1 GiB by default), so you
can pause and go back without recording anything; Ctrl+S saves it to a
file when you see something worth keeping. To keep a whole session:

```
memlive run --record out.mlvr -- cmd args                    # record while you watch
memlive record -o out.mlvr --duration 10m -- cmd args        # record without the interface
memlive record -o leak.mlvr --keep-last 10m --save-on 'rss>2G' --save-on crash -- cmd
memlive replay out.mlvr
memlive repair out.mlvr                                      # make a cut or damaged recording whole
memlive export out.mlvr --format html                        # a report for any browser
memlive export out.mlvr --format pprof                       # or cast, chrome, csv, jsonl
```

The third line is a flight recorder: it keeps only the last ten minutes,
and writes them out when the resident memory passes 2 GiB or the program
crashes.

The report is one page that shows someone without memlive how the program
ended, what it leaked and where its memory went. The other exports open in
asciinema (the replay itself), pprof, Perfetto or `chrome://tracing`, a
spreadsheet, or your own scripts.

A recording holds the program's command line, the paths it maps and the
names of its functions, and memory contents only where you asked for them
(`X`). Look at what it holds before you share it, or export with
`--redact`, which leaves out the program's arguments, the names of home
directories, labels and memory contents.

## Annotating your program

A C or C++ program can name its own memory pools and mark moments on the
timeline with `include/memlive.h`:

```c
#include "memlive.h"

MLV_ALLOC("particles", p, n);
MLV_FREE("particles", p);
MLV_MARK("level loaded");
```

Nothing needs to be linked, and outside memlive each macro costs a test of
a null pointer.

## More

- [MANUAL.md](MANUAL.md): every command, key, color mode and option;
  recording and export in detail; how call stacks are found; troubleshooting.
- [SECURITY.md](SECURITY.md): what memlive trusts, what it does as root,
  and what a viewer of `serve` can do.
- [CONTRIBUTING.md](CONTRIBUTING.md): other builds (ARM, a viewer-only
  build) and running the tests.
