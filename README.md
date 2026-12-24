# memlive

See the memory of a running Linux process, live, in your terminal.

memlive draws all the memory of a process as a grid of colored cells. You can
zoom from 64 GiB per cell down to 16 bytes (or a single byte), and look at the
bytes themselves in a hex view. The map follows every mapping, page, thread and
heap allocation as they change. You can pause and go back in time while the
program keeps running, record a session, and replay it later.

![memlive running examples/memdemo.py: a grid of colored cells maps the address space; a 256 MiB mapping lights up page by page and loses every other MiB; the view fits that mapping, pauses and steps back in time, returns to live, then shows the Sites, Mappings and Events tabs](assets/demo.gif)

*This is `examples/memdemo.py` from the Quick start below. A 256 MiB mapping
comes into RAM page by page, and then the program gives every other MiB back to
the kernel. The line under the terminal shows which key was pressed; it is not
part of memlive.*

## What you can do with it

- **See what is really in RAM.** For every mapping, memlive shows how much of it
  is in RAM, swapped out, or shared with other processes.
- **Find memory that keeps growing.** memlive traces every malloc, free and
  realloc with its call stack and thread. If the program has debug information,
  you see the exact line, also for inlined functions. The Sites tab shows which
  code allocated the most, and can put the code whose memory keeps growing at
  the top: that is often a leak.
- **Find leaks.** When the program exits, memlive looks for blocks that nothing
  points to any more and prints them, together with the blocks that are still
  in use, the peak, and any bad frees. Press `R` to look for leaks at any other
  time. The list then also shows the text that a leaked block starts with, such
  as `"GET /orders/206 HTTP/1.1"`.
- **See what holds the rest.** Memory often grows although nothing leaked: the
  program still holds it. The list that `R` opens names the variables that keep
  the memory alive, such as a cache that nobody empties, and how much each keeps.
- **Follow a data structure.** Press `O` on a heap block. The blocks that it
  points to light up, then the blocks that those point to, and so on. This shows
  how a list or a tree lies in memory.
- **Measure wasted heap memory.** For each arena of glibc's malloc, memlive
  shows how much free memory is still in RAM, how fragmented it is, and how much
  `malloc_trim(0)` would give back.
- **Go back in time.** Pause, step through the events one by one, and see
  everything that ever happened to an address. memlive catches double frees and
  invalid frees, and shows the call stacks involved.
- **Search memory.** Search the whole memory of the program for a text, for
  bytes or for a number. memlive tells you which block each match is in, how
  large that block is, and which code allocated it.
- **Look at a crash.** Open a core file to see which signal ended the program,
  where, and in which thread. You get the call stacks of all threads, and the
  same map, hex view, search and leak scan as for a running program.
- **See the RAM of the whole computer.** As root, press `r` to see where the
  memory of the program lies in it, and what the rest is used for: files, other
  programs, the kernel, or nothing.
- **Learn how malloc works.** Watch the arenas, bins and thread caches of glibc
  in a real program.

## Quick start

```
cargo build --release
sudo install -m 755 target/release/memlive /usr/local/bin/
memlive demo                                  # learn memlive step by step
memlive run -- python3 examples/memdemo.py    # start a program and watch it
```

The demo is the easiest way to start. It runs small example programs (a memory
leak, a fragmented heap, a use-after-free bug and more) and tells you what to
look at and which key to press. You don't need root or a program of your own.

With any other program, move with the arrow keys, zoom with `+` and `-`, press
`?` for help and `q` to quit. If memlive started the program, quitting also ends
the program, but not the processes that the program started.

Install memlive into `/usr/local/bin` if you want to use it with `sudo`, which
usually only looks in system directories.

## Requirements

- Linux on x86-64 or arm64 (aarch64), with glibc, and a kernel with 4 KiB pages.
  On kernels with 16 or 64 KiB pages, memlive can replay recordings but not
  watch programs.
- A terminal with 256 colors and a font that has braille and block characters.
  memlive uses 24-bit color if the terminal supports it (`COLORTERM`).
- To build it: Rust 1.98 or later (stable) and a C compiler (gcc or clang).
- Optional, to trace programs as root: memlive's eBPF programs. Building them
  needs a nightly toolchain and `bpf-linker` (see
  [crates/mlv-ebpf/README.md](crates/mlv-ebpf/README.md)). Without them, the
  build prints a warning, and memlive reads `/proc` instead.

Run `memlive doctor` to check what memlive can do on your machine.

## Languages and allocators

memlive shows the mappings, pages and threads of any program. It can trace the
allocations of:

- **C and C++**, including every form of `new` and `delete`.
- **Rust**, which uses glibc's malloc by default. Programs that use the
  `mimalloc` or `tikv-jemallocator` crate are traced as root.
- **Python** 3.13 or later. The Sites tab names the functions of your Python
  program and their files. Python manages the memory of small objects itself: to
  see these too, start the program with `--python-objects`.
- **Other malloc libraries**: jemalloc and mimalloc, with or without root, and
  tcmalloc if it is linked into the program, as root.

The heap walk reads the internal records of glibc's malloc (glibc 2.30 to 2.44),
so it only works for programs that use it. With other allocators, the Heap tab
shows less. If memlive cannot trace the allocator of a program, it says so. The
[manual](MANUAL.md#languages-and-allocators) has the full table.

## Usage

```
memlive demo                 # learn memlive step by step, with example programs
memlive run -- cmd args      # start a program and watch it from the beginning
memlive attach PID           # watch one of your running processes
memlive attach firefox       # the same, by the name of the program
memlive top                  # pick a process from a list
memlive show firefox         # print the map once, without the interface
sudo memlive ram             # see the RAM of the whole computer, and pick a program there
sudo memlive attach PID      # watch a process with all its allocations
memlive core FILE            # look at a core file after a crash
memlive doctor [PID]         # check what memlive can do on this machine
```

`memlive completions --help` shows how to complete commands, processes and
recordings with the Tab key.

`memlive run` loads a small library into the program, the agent, which records
every allocation. memlive needs the terminal for its interface, so the program
gets no input, and what it prints is thrown away unless you use
`--program-output FILE`. For an interactive program, such as a shell or Python,
run `memlive serve cmd` in one terminal and `memlive view` in another.

To watch a program on another machine or in a container, install memlive on both
sides and run:

```
memlive view -- ssh HOST memlive serve --stdio PID
```

[The manual](MANUAL.md#a-program-on-another-machine) explains how to do this as
root, how to start a program there, and how to use podman, docker and kubectl.

### With and without root

| | Without root | As root (`sudo`) |
|---|---|---|
| Mappings and threads | with `run`: the program's own calls, with call stacks; everything else is read from `/proc` 10 times a second | every change, with its call stack (eBPF) |
| Allocations | only with `run` (0.2 to 0.3 µs per call) | also with `attach`: 0.2 to 0.3 µs per call with the agent, or about 6 µs with uprobes if the agent does not work |
| Which pages are in RAM | yes | yes, and how many mappings share each page |
| Hex view, search, heap walk, pointers | programs that memlive started¹ | any process |
| Recent writes / recent accesses² | yes / no | yes / yes |

¹ Or any of your processes, if `kernel.yama.ptrace_scope` is 0.

² arm64 kernels cannot tell recent writes, and the kernels of Debian, Alpine and WSL 2
cannot tell recent accesses.

So without root, use `memlive run` to see the allocations of a program. With
`sudo memlive run`, only memlive runs as root, and the program runs as you. With
`--as-root`, the program runs as root too: never use that for a program that you
don't trust (see [SECURITY.md](SECURITY.md)).

## The screen

From top to bottom, you see:

- A header with the process, how much memory it uses, and which moment you are
  looking at (LIVE, PAUSED, PAST or REPLAY), or how the program ended.
- The tabs: `1` Map, `2` Mappings, `3` Sites, `4` Threads, `5` Events, `6` Heap,
  `7` Help.
- The map. The inspector beside it describes the cell under the cursor, and the
  legend explains every color on the screen.
- A timeline with the memory in RAM, the live heap and the number of events.

On a terminal with fewer than 90 columns, two lines under the map replace the
inspector. Press `e` to see all of it.

Each row of the map starts with its address. Long stretches with nothing to show
are folded into a single `┄` line, which says how large they are and what they
are: unmapped memory, reserved memory, or memory that memlive uses itself.

## Main keys

| Key | |
|---|---|
| arrows or `h` `j` `k` `l` | move the cursor (with Shift: 8 cells) |
| `+` `-`, `0`, `Z` | zoom in and out; show everything; fit the mapping under the cursor |
| `*` `_` | make the cells larger or smaller on the screen, each for as much memory as before |
| `U` | show only the memory that is in RAM, without the gaps between |
| `g` | go to an address, a mapping, a function or a variable |
| `c` `C`, `o` | color the map by something else (kind, permissions, page state, writes, site, thread, age…); turn shades on or off |
| space, `,` `.`, `<` `>` | pause; step by one event of the program; step by one second |
| `$`, `m` `'` | back to live; set a mark, go to the next mark |
| `i` `I` | next or previous heap block in the cell, with the call stack that allocated it |
| `W`, `R`, `p` | walk the heap; see what keeps the memory alive and what leaked; find what points here |
| `O` | ripples: what this block points to lights up, step by step |
| `B` | history: every recorded event that changed this memory |
| `e`, `x` | full inspector with whole call stacks; hex view, where you can follow pointers |
| `/`, `n` `N` | search for contents (`"text"`, `x:de ad`, `=42`) or for blocks by size or site; next, previous |
| `y` | copy an address, a block, a call stack, or a gdb command that stops when the block changes |
| `d` | set a baseline: what has grown since then is green, what has shrunk is orange |
| `S` | save the screen as a picture |
| Esc | close what is open, or go back to where you were |
| Ctrl+R | start the program again, for example once you have compiled it anew |
| `1`–`7`, `?`, `q` | switch tabs, help, quit |

The help (`?`) lists every key. Press `/` there to search it, for example for
`leak`, and Enter to do what a line says. You can also use the mouse: click a
tab, a row, a cell or a moment on the timeline, double-click for Enter, drag to
select or to move through time, and scroll to zoom.

## Recording and replaying

memlive always keeps a rewind buffer (up to 1 GiB by default), so you can pause
and go back at any time. If you see something that you want to keep, press
Ctrl+S to save the buffer to a file. To record a whole session:

```
memlive run --record out.mlvr -- cmd args                    # watch and record
memlive record -o out.mlvr --duration 10m -- cmd args        # record without the interface
memlive record -o leak.mlvr --keep-last 10m --save-on 'rss>2G' --save-on crash -- cmd
memlive replay out.mlvr                                      # open a recording
memlive repair out.mlvr                                      # repair a damaged recording
memlive export out.mlvr --format html                        # create a report for any browser
memlive export out.mlvr --format pprof                       # or cast, chrome, csv, jsonl
```

The third line is a flight recorder. It only keeps the last ten minutes, and
saves them when the program uses more than 2 GiB of RAM or crashes.

The HTML report is a single page for people who don't have memlive. It shows how
the program ended, what it leaked and where its memory went. You can open the
other exports in asciinema (a video of the replay), pprof, Perfetto, a
spreadsheet or your own scripts.

A recording contains the command line of the program, the paths of its files and
the names of its functions. It only contains the contents of memory if you saved
them with `X`. Check a recording before you share it, or export it with
`--redact`, which removes the arguments of the program, the names of home
directories, labels and memory contents.

## Annotating your program

A C or C++ program can name its own memory pools and set marks on the timeline
with `include/memlive.h`:

```c
#include "memlive.h"

MLV_ALLOC("particles", p, n);
MLV_FREE("particles", p);
MLV_MARK("level loaded");
```

You don't have to link anything. Without memlive, each macro only costs a check
for a null pointer.

## More

- [MANUAL.md](MANUAL.md): all commands, keys, color modes and options, details
  about recording and exporting, how call stacks work, and troubleshooting.
- [SECURITY.md](SECURITY.md): what memlive trusts, what it does as root, and
  what a viewer of `memlive serve` can do.
- [CONTRIBUTING.md](CONTRIBUTING.md): other builds (ARM, or only the viewer) and
  how to run the tests.
