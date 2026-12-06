# memlive

memlive shows the memory of a running Linux process, live, in the
terminal. The whole address space is drawn as a grid of colored cells
aligned to addresses, from 64 GiB down to one page (4 KiB) per cell, with a
hex view for single bytes. It follows every mapping, page, thread and
allocation as they change, and it can record a session, rewind it while it
runs, and replay it later.

Use it to see what a program maps and how much of it is really in RAM, to
find the code whose allocations keep growing, to measure how much of a heap
is fragmented or held in RAM while free, or to see how glibc's malloc lays
out its memory.

![memlive running examples/memdemo.py: a grid of colored cells maps the address space; a 256 MiB mapping lights up page by page and loses every other MiB; the view fits that mapping, pauses and steps back in time, returns to live, then shows the Sites, Mappings and Events tabs](assets/demo.gif)

Above, the demo of the Quick start below runs under memlive. It maps
256 MiB and writes it page by page, so the cells brighten as its pages come
into RAM, then gives every other MiB back to the kernel. The pink block
under that mapping belongs to memlive: the shared memory in which the
preload agent, a library memlive puts into the programs it starts, hands
over the calls it records. The strip under the terminal, which is not part
of memlive, describes the view and each key as it is pressed.

## Quick start

```
cargo build --release
sudo install -m 755 target/release/memlive /usr/local/bin/
memlive run -- python3 examples/memdemo.py
```

The first command builds memlive (see Requirements), the second installs it
where `sudo` finds it, and the third starts a small demo under memlive: in
a loop, it maps memory and touches it page by page, gives half of it back,
maps memory that takes no RAM, and starts threads. Move with the arrow keys,
zoom with `+` and `-`, press `?` for help and `q` to quit, which ends the
demo too.

```
memlive attach PID           # watch a running process of yours
memlive top                  # pick a process from a list
memlive run -- cmd args      # start a program and watch it from its start
sudo memlive attach PID      # as root: every change traced, allocations too
memlive doctor               # what this machine lets memlive see
```

Without root, `attach` sees a process's mappings, pages and threads, but not
its allocations: start the program with `run`, or attach as root (see With
or without root).

## Requirements

To run memlive:

- Linux on x86-64 or 64-bit ARM (aarch64), with glibc, and a kernel with
  pages of 4 KiB: memlive counts memory in them, and does not watch
  programs on a kernel built with pages of 16 or 64 KiB (it says so;
  replaying works anywhere).
- Without root, nothing more: the table under With or without root says
  what memlive then sees. Reading a program's memory (heap walks, pointer
  scans, the hex view) needs the kernel's leave to trace it, which
  `kernel.yama.ptrace_scope` gives for the programs memlive starts when it
  is 1 (Ubuntu's default), for any of your processes when it is 0, and to
  no one, root included, when it is 3. In a container, root also needs
  `CAP_SYS_PTRACE`.
- As root, eBPF tracing needs a memlive built with its eBPF programs and a
  kernel whose lockdown, if it is on, does not block tracing, with uprobes
  to trace malloc when attaching. It is tested on Linux 6.6, 6.12 and 7.0.
- Newer kernels do more: Linux 6.7 and later scan page residency faster,
  and 6.11 and later look up mappings faster. Access heat needs idle page
  tracking, and write heat the soft-dirty bits, which arm64 kernels do not
  keep so far.
- The allocator layer is for programs on glibc (the heap walk reads glibc
  2.30 to 2.43); mappings, pages and threads are watched in any program.
- A terminal with 256 colors (24-bit color where `COLORTERM` says so), and
  a font with braille and block characters.

`memlive doctor` checks the kernel's side of this on a machine, and under
sudo also tries to load the eBPF programs.

To build it:

- Rust 1.98 or later, stable, which aya, the library that loads the eBPF
  programs, needs; and a C compiler, gcc or clang, with which Rust links
  and which builds the zstd and xz libraries memlive includes (xz is
  linked from the system instead where pkg-config finds it).
- For the eBPF programs, a nightly toolchain with `rust-src`, and
  `bpf-linker`; `crates/mlv-ebpf/README.md` says how to install them.
  Without them the build warns and memlive polls /proc instead, as root
  too; `MEMLIVE_NO_EBPF=1` leaves them out on purpose.
- To build for ARM on an x86-64 machine, `gcc-aarch64-linux-gnu` and Rust's
  `aarch64-unknown-linux-gnu` target (see Building and installing).

## Building and installing

```
cargo build --release
```

builds `target/release/memlive`, with the preload agent and, where the
tools for them are installed, the eBPF programs. The binary carries both
inside it, so it can be copied to another machine of the same architecture
whose glibc is as recent as the build machine's.

`sudo` usually replaces `PATH` with a list of system directories (its
`secure_path`), so that `sudo memlive` finds the binary only in one of
them. Install it in `/usr/local/bin`, or run it by its path
(`sudo ./target/release/memlive`):

```
sudo install -m 755 target/release/memlive /usr/local/bin/
```

On an ARM machine the same `cargo build` builds for it. From an x86-64
machine, with Debian's or Ubuntu's `gcc-aarch64-linux-gnu` installed (and
`rustup target add aarch64-unknown-linux-gnu`),

```
cargo build --release --target aarch64-unknown-linux-gnu
```

builds `target/aarch64-unknown-linux-gnu/release/memlive`, with its agent
and eBPF programs. Two things differ on ARM: write heat needs the kernel's
soft-dirty bits, which arm64 kernels do not keep so far, so `c` skips it
there (`memlive doctor` says whether a kernel keeps them); and some ARM
kernels are built with pages of 16 or 64 KiB, on which memlive does not
watch programs (see Requirements).

```
cargo build --release --no-default-features
```

builds a viewer without the collectors: it has only `view`, `replay` and
`export`, for looking at a recording on another system. It also compiles
for macOS (checked by compiling it, not by running it on a Mac). Its `g`
finds addresses and mappings but not functions, whose names memlive reads
from the program's files, on the machine that traced it.

## Commands

`memlive COMMAND --help` lists every option of a command, and its default
where it has one.

| Command | What it does |
|---|---|
| `attach [PID]` | Watch a running process. Without a PID, pick it from the list `top` shows. |
| `top` | List your processes (every process as root) with their resident memory and its growth over the last ten seconds: `s` sorts by memory or by growth, `/` filters, Enter watches the one selected. |
| `run -- CMD ARGS` | Start a program and watch it from its first instruction: memlive holds it until tracing is in place. The interface takes the terminal, so the program reads from /dev/null and its output is discarded, unless `-o FILE` names where to write it. Quitting memlive ends the program. |
| `record` | Record without the interface (see Recording, replay and export). |
| `serve PID`, `serve -- CMD ARGS` | Collect for a viewer in another terminal (below). |
| `view SOCKET` | Show what `serve` collects. |
| `replay FILE...` | Replay recordings. |
| `export FILE --format FORMAT` | Export a recording for other tools. |
| `doctor [PID]` | Report what this machine allows, and with a PID whether that process can be observed. As root it also loads the eBPF programs and measures what tracing an allocation costs. |

`serve` and `view` split memlive in two: `serve` collects and `view` shows,
for two uses. `sudo memlive serve PID` collects as root, and `memlive view
SOCKET`, run as yourself in another terminal, shows it with your terminal,
environment and files. `memlive serve -- CMD ARGS`, without sudo, starts a
program that keeps this terminal, for interactive programs (a shell,
Python's prompt): it starts once the first viewer connects, and `memlive
view` watches it from another terminal.

`serve` prints the `memlive view` command to run. Its socket is
`memlive-PID.sock` in your runtime directory (`/run/user/UID`), else in the
temporary directory, or where `--socket PATH` says. Up to eight viewers can
connect, one after the other or at once; one that connects later starts
from the state the program is in. `serve` ends with its last viewer, and
ends a program it started, unless `--stay` keeps it collecting for a viewer
to come back (Ctrl-C then ends it). With `-f`, the viewers follow the
program's children through `serve`. `memlive view --record FILE` records
what a viewer shows.

## The screen

From top to bottom:

- The header: the process and how memlive watches it (`run`, `attach`,
  or `child of` its parent's pid), where the view stands in time (LIVE;
  PAUSED, or PAST and how far behind live; REPLAY) and the size of a cell;
  then the process's resident memory (RSS), with its anonymous, file and
  shared parts, its peak, swap and virtual size, its numbers of mappings
  and threads, the color mode, how memlive collects, and what tracing
  costs the program a call.
- The tabs, `1` to `8`: the map; Mappings; Sites, the code that allocates;
  Threads; Events, the log of changes; Stats, per arena; Malloc, glibc's
  own records; and Help.
- The map. Each row starts with its address, and each cell's address is
  that address plus its column times the size of a cell. Long unmapped
  stretches fold into one ┄ line that says how large they are. Beside the
  map, the inspector describes the cell under the cursor: its mapping and
  file, its pages in RAM, its RSS and PSS, and its heap blocks with the
  call stacks that allocated them; under it, the legend explains every
  color on screen.
- The timeline: the resident memory, the live heap and the events a second
  over the session, with the marks.
- A line with the main keys of the tab shown.

The Help tab (`?`) starts with this session: how memlive collects, what it
lost, and its messages, warnings included. Then it explains every color and
key.

## Keys

The Help tab lists every key; these are the main ones.

Moving and zooming on the map:

| Key | |
|---|---|
| `h` `j` `k` `l`, arrows | move the cursor a cell or a row; with Shift, or `H` `J` `K` `L`, eight |
| PgUp, PgDn, Home, End | a page, the first row, the last row |
| `+` or Enter, `-` | zoom in four times around the cursor, zoom out |
| Backspace | back to the previous zoom |
| `0`, `Z` | fit the whole address space, or the mapping under the cursor |
| `=` | set the size of a cell: a power of two from 4K to 64G |
| `[` `]` | previous, next mapping |
| `g` | go to a hex address, a mapping by its name, or a function or variable of the program (`n` `N` go through several) |

What the map shows:

| Key | |
|---|---|
| `c` | the color mode: kind, permissions, object, page state, recent writes, recent accesses, sharing, site, thread, arena, block age, block size |
| `o` | shades: a cell's color is darker the less of it is in RAM |
| `f` | bars: as high as the share of a cell that is mapped (in heaps, in live blocks) |
| `b` | contours between mappings |
| `F` | flashes: cells changed in the last second, and ghosts of freed memory |
| `D` | dense: half blocks, four times as many cells, color only |
| `u` | true scale: unmapped memory drawn at its size instead of folded |
| `C` | Hilbert layout: 8×8 tiles that keep nearby addresses together |
| `M` | a minimap of the whole address space |
| `d` | take a baseline, and color what grew (green) or shrank (orange) since; `d` again ends it |

The heap and the memory's contents:

| Key | |
|---|---|
| `i` `I` | next, previous block of the cursor's cell, with its call stack in the inspector |
| `{` `}` | previous, next traced block |
| `v` | select a range (an array, a run of blocks): the inspector totals it, `Z` fits it, `B` and `p` work on it; `v` or Esc ends it |
| `s` | solo: only the site (or, coloring by thread, the thread) under the cursor |
| `/`, `n` `N` | find blocks by size (`1K-4K`, `>1M`, `<64`), thread (`tid N`), or site, pool or mapping name; the next, the previous |
| `W` | walk the heap, the program's threads standing still for a second at most |
| `A` | walk the whole heap, however long the program then stands still |
| `B` | biography: every recorded event that changed the cursor's cell, or the selection |
| `p` | who points here: pointers into the block, in memory and registers |
| `R` | leak scan: live blocks that no pointer reaches (conservative) |
| `E` | the latest wrong free, with the call stacks of the frees |
| `x` | hex view of the memory at the cursor |
| `X` | keep memory contents in the recording, at a new mark |

Time:

| Key | |
|---|---|
| space | pause, play |
| `,` `.` | one event back, forward |
| `<` `>` | one second back, forward |
| `(` `)` | halve, double the speed of playback |
| `^` `$` | the start of the recording; the end, back to live |
| `m` `'` | set a mark; jump to the next (yours, the program's, or an exec) |
| `w` | watch the cursor's cell: playback stops when it changes |
| `T` | while paused, hold the timeline still too |
| `t` | the timeline full screen: `h` `l` move its cursor, `+` `-` `0` zoom, `'` `"` go to the marks, Enter shows that moment, `a` scales the curves, `t` or Esc closes |

The hex view (`x`):

| Key | |
|---|---|
| `h` `j` `k` `l`, arrows | move by an 8-byte word, a line |
| `f` or Enter | follow the pointer under the cursor; Backspace comes back |
| `g` | go to an address, a function or a variable |
| `X` | keep the lines on screen in the recording, at a new mark |
| `x` or Esc | close |

Tabs, and everywhere:

| Key | |
|---|---|
| `1` to `8`, Tab, Shift+Tab | switch tabs (`8` is Help, as is `?`) |
| `s` (Mappings) | sort by address, size, RSS or swap; Enter shows the mapping on the map |
| `s` (Sites) | sort by live bytes, live blocks, allocations, temporary allocations, growth since the baseline, or growth rate (the sites that only grow first); Enter shows the site on the map, `l` `h` open and close its call paths |
| `f` (Events) | filter by kind, thread, address range or the cursor's cell; Esc clears it |
| `P` | the next process, with `-f` |
| Esc | cancel a prompt, clear the message |
| `q`, Ctrl+C | quit (a program memlive started ends too) |

The mouse works too: a click moves the cursor, a drag selects, the wheel
zooms the map and scrolls lists. `MEMLIVE_NO_MOUSE=1` leaves the mouse to
the terminal; in tmux, mouse events reach memlive only with `set -g mouse
on`.

## What it shows

- **Mappings**: every mapping of the address space; each unmapped gap,
  however large, folds into one line (`u` draws them at their size). Color
  says what the memory is (code, heap, stack, file, shared, anonymous);
  other color modes (`c`) show permissions, objects, page states, recent
  writes, recent accesses, copy-on-write sharing, and for the heap the
  allocation site, thread, arena, block age or block size. When memlive
  traces the address space (a program it started, or as root), each change
  (mmap, munmap, mprotect, mremap, madvise, brk) comes with the call stack
  of the code that made it: the inspector says who made a mapping, and the
  site mode colors mapped memory by that code too.
- **Pages**: how much of each cell is in RAM (darker shades of the same
  color, `o`), and how much of it is mapped or, in heaps, held by live
  blocks (bar height, `f`). Recent writes (write heat) come from the
  soft-dirty bits, the kernel's marks of written pages: while the mode is
  shown live, memlive clears them each second, so the program takes a page
  fault the first time it writes each page in a second (about 1% of a core
  for the C++ test program). Recent accesses
  (access heat) use the kernel's idle page tracking, as root. A minimap of
  the whole address space (`M`) is an image where the terminal shows images
  (kitty's protocol or sixel, asked of the terminal when memlive starts,
  tmux's own sixel included) and braille everywhere else;
  `MEMLIVE_GRAPHICS=off` keeps braille.
- **Allocations**: every malloc, free and realloc with its call stack and
  thread, and the blocks from before tracing started, found by walking
  glibc's heap (glibc 2.30 to 2.43, linked dynamically or statically, a
  program in a container included). Attaching, the walk stops the program
  for 100 ms at most: a heap too large to walk in that time is left out,
  and the status says which; `A` then walks the whole heap, the program
  stopped for as long as that takes. The site of a block is the code that
  allocated it, its first call outside the allocator. Sites and threads
  get tabs of their own, which show their growth since a baseline (`d`).
  Arenas, glibc's separate heaps, get statistics in the Stats tab: bloat
  (free memory still in RAM), fragmentation, and how much of the bloat
  `malloc_trim(0)` would give back. The Malloc tab shows what glibc's own
  records said at the latest walk (`W`): its thresholds, each arena's
  memory and free lists (bins), each thread's cache. Per site: how long its
  blocks live, how many are temporary, its live bytes over time, and what
  it leaked by the latest leak scan; one sort order (`s`) ranks first the
  sites that only grow, the usual sign of a leak.
- **Wrong frees**: in a program memlive started, traced from its first
  instruction with nothing lost, every free is checked: a double free, or a
  free of the inside of a block or of no block at all, is reported even
  when glibc then ends the program, and `E` shows the latest with the call
  stacks of the frees.
- **Contents**: a hex view (`x`) with pointer following, who points at a
  block (`p`), and a conservative leak scan (`R`). Contents are never
  recorded unless asked for: `X` keeps those of a range, up to 64 MiB, in
  the recording at a new mark, copied while the program's threads stand
  still, and the hex view shows them when the session is paused or
  replayed. A recording that holds contents holds whatever that memory
  held, passwords and keys included: think twice before sharing it.
- **Child processes** (`-f`): each child the program forks or spawns gets a
  session of its own; `P` switches between them. A child of a program
  started with `memlive run`, or of one attached as root, is traced from
  its fork, and starts with its parent's memory and heap blocks; other
  children are followed from when they are first seen. At most 16
  processes are shown; the oldest that have ended make room for new ones.
  All the processes share one clock: pausing, moving in time or playing
  moves every one of them, and `P` shows the next at the same moment.
- **Exec**: when the program executes another program, the timeline gets a
  mark with the new program's name, and memlive goes on watching it.

## With or without root

| | Without root | As root (sudo) |
|---|---|---|
| Mappings, threads | `run`: the program's own calls through the preload agent, with their stacks; the rest polled from /proc, 10 times a second | every change traced with eBPF, exactly, with its call stack (about 1 µs a call) |
| Page residency, copy-on-write view | yes (pagemap) | also how many mappings share each frame |
| Allocations | `run`: the preload agent (about 0.2 µs a call, with its call stack) | `attach`: eBPF uprobes (about 6 µs a call). `--alloc-via agent` loads the preload agent into the running program instead (about 0.21 µs a call on the busy C++ test program; a program it executes then starts with the agent), but not into static programs or programs with a malloc linked into their executable. The agent is not the default for now: in rare cases loading it can still disturb the program (one stopped with SIGSTOP is set running, and a thread that cannot be stopped within two seconds stays traced until memlive ends), until the last fixes to its loading are made. The cost is shown live, in the header |
| Heap walk, pointer scans | programs memlive started (any of yours where `kernel.yama.ptrace_scope` is 0) | any process |
| Write heat / access heat | yes / no | yes / yes |

The words in this table: eBPF programs are small programs memlive loads
into the kernel, which see every system call that changes the address
space as it happens; uprobes are breakpoints the kernel places on malloc
and free in the program, each of which costs a trap; the preload agent is
a library memlive puts into a program it starts (through `LD_PRELOAD`),
which records each allocation from inside the program; pagemap is the
kernel's file of which pages are in RAM.

Call stacks of a program memlive starts, or attaches to through the agent,
are walked with the call frame information that compilers emit for every
function, so they are whole whether or not the program keeps frame pointers
(plain `gcc -O2` and Rust's release builds do not): about 0.1 to 0.25 µs a
call once the rules of each return address are found, which costs
microseconds the first time. `--unwind fp` (`run`, `record`, `serve`) walks
frame pointers alone, a little cheaper, and exact only where every function
on the stack keeps one. Attached as root through uprobes, stacks follow
frame pointers, and memlive unwinds the frames of code without them from a
copy of the stack above each call, as far as it reaches. Programs on a
malloc library such as jemalloc or mimalloc are traced too, their C++
operators new and delete included: without root the preload agent calls
their allocator after recording each call. As root, uprobes also follow an
allocator linked into the program (tcmalloc built in, or the C functions
Rust's allocator crates call) and static programs, which the agent cannot
come before; without root memlive says that their allocations are not
traced. A program stripped of its symbol table hides the functions of
Rust's allocator crates from both: memlive then says that their
allocations are not traced, as root too.

## Recording, replay and export

Every live session keeps a rewind buffer, so that you can pause and go back
in time with the keys under Keys (Time); `$` returns to the present, while
recording goes on. The buffer is a temporary file in your runtime directory
(`/run/user/UID`, in RAM on most systems), else in the temporary directory,
removed when memlive ends. It takes at most half the free space there and 1
GiB (`--rewind-limit`), and once full it keeps the latest part of the
session; `--no-dvr` keeps none.

To keep a session, add `--record FILE` to `attach`, `top`, `run` or `view`,
or record without the interface:

```
memlive record -o out.mlvr --duration 10m -- cmd args
memlive record -p PID -o out.mlvr --level snapshots --every 30s
memlive record -p PID -o out.mlvr --level filtered --site make_buffer --thread TID --min-alloc 4K
memlive record -o leak.mlvr --keep-last 10m --save-on 'rss>2G' --save-on crash -- cmd
memlive replay out.mlvr [child.mlvr ...]
memlive export out.mlvr --format pprof|chrome|csv|jsonl [--at SECONDS | --range T1..T2]
```

`memlive record` records until the process ends, for `--duration`, or until
Ctrl-C, and a program it started after `--` ends when recording stops. It
prints what it records, then how far it got every ten seconds, and fails
(with an exit status that says so) when the recording could not be
finished. Durations are a number of seconds or a number with `ms`, `s`, `m`
or `h` (`500ms`, `90s`, `10m`); sizes a number of bytes or a number with
`K`, `M`, `G` or `T` (powers of 1024).

The snapshots level keeps a model of the program every `--every` (10 seconds
by default) instead of every event, for programs watched for hours. The
filtered level keeps only the heap blocks allocated through a function
(`--site`, its name as `g` takes one), by a thread (`--thread`) or of a size
(`--min-alloc`), with their frees and everything else the program did. The
flight recorder (`--keep-last`) keeps only the latest minutes and writes a
recording only when something worth keeping happens (`--save-on`, repeated
for several): the resident memory, the heap or a site above a limit
(`rss>2G`, `heap>1G`, `site:NAME>100M`), a mark the program sets (`mark`,
`mark:LABEL`), `kill -USR1` to memlive (`signal`), the program's crash or
end (`crash`, `exit`); without `--save-on`, a crash or the signal. It saves
the minutes before and some seconds after (`--after`, 5 seconds by default)
to the file of `-o`, then to `leak-2.mlvr` and so on for `-o leak.mlvr`, and
goes on for the next time. Meanwhile it keeps the latest minutes in a hidden
file next to the output (`.leak.mlvr.rolling-PID` for `-o leak.mlvr`, with
memlive's pid), removed at the end.

With `-f`, the recording of a child is named after the program's, with the
child's pid (`out-1234.mlvr`). `memlive replay` shows the recordings of a
program and its children together, on one clock, as they ran; `P` switches
between them. A recording ends with a summary of its timeline and of what
each part touched, so that a replay opens at once and the history of an
address (`B`) reads only the parts that hold it. Recordings survive a crash
up to their last complete chunk. A recording opens only in a memlive that
reads its format version, which changes when the format does: another one
refuses it, and names the version and commit of memlive that wrote it.

A recording holds what memlive saw: when and where it was made (the kernel,
the architecture and page size, and the memlive that recorded it), the
program's pid, name and full command line, the paths of its mappings (which
can name your home directory), the names of its threads, of its children and
of the programs it executes, its marks' labels and its pools' names, the
names of the functions in its call stacks, and the text of memlive's
warnings. It holds memory contents only where `X` kept them, and never the
program's environment. A command line can carry a password or a token: look
before you share a recording.

`memlive export` writes for other tools. `pprof` exports the live heap per
call stack, and with `--range` what was allocated in the window and what of
it is still live at its end; `chrome` the counters, threads and marks over
time, as JSON for Perfetto or `chrome://tracing`; `csv` the mappings and
live blocks; `jsonl` the events, one JSON object per line, for scripts.
`--at` gives the moment for `pprof` and `csv` (by default the end), and
`--range` the window for `pprof` and `jsonl`, in seconds from the start
(`T1..T2`, `..T2` or `T1..`). An export is written next to the recording,
under its name with the format's extension (`.pb.gz`, `.json`, `.csv`,
`.jsonl`), unless `-o` names a file.

Stopped by SIGTERM or by its terminal closing, memlive ends as when you
quit: recordings are finished, and a program it started is ended. Under
`nohup`, `memlive record` goes on when its terminal closes.

## Options and environment

These options change what `attach`, `top`, `run`, `record` and `serve`
collect, and what it costs:

- `--via auto|ebpf|poll` chooses how changes to the address space are
  followed, `--alloc-via auto|agent|uprobes` how allocations are traced,
  and `--alloc state` keeps only the set of live blocks, read once a
  second, with no history between reads, for programs that allocate
  millions of times a second (eBPF only; `--alloc off` traces none).
- `--min-alloc 4K` leaves out smaller allocations (with eBPF, and from the
  agent under `record --level filtered`).
- `--hz` sets how many times a second the mapping list is read (10, from 1
  to 100), and `--smaps-every` every how many seconds each mapping's RSS,
  PSS and swap are (2). `--no-smaps` and `--no-pages` leave those and the
  page scans out, and `--no-heap-walk` the walk at attach.
- `-f` follows child processes; `--record FILE`, `--no-dvr` and
  `--rewind-limit SIZE` are under Recording, replay and export.
- `--log FILE` appends every message of the session to a file, with its
  time and process (not for `serve`, whose viewers show its messages).

For a program memlive starts with the agent (`run`, `record` and `serve`):

- `--on-full drop` drops and counts the calls of a thread whose ring to
  memlive is full, and the heap view may then be wrong; by default the
  program waits until memlive has read them, which loses nothing.
- `--unwind fp` walks call stacks by frame pointers alone (see With or
  without root).
- `--no-free-stacks` leaves out the call stack of each free, which saves
  about a tenth of what the agent costs, but leaves a double free with one
  stack.
- `run -o FILE` and `record --program-output FILE` send the program's output
  to a file, which they append to, or to a terminal, `/dev/null` or a named
  pipe.

Environment variables:

| Variable | Effect |
|---|---|
| `MEMLIVE_GRAPHICS=off` | the minimap in braille, never as an image |
| `MEMLIVE_NO_MOUSE=1` | the mouse stays the terminal's (any value does) |
| `MEMLIVE_REORDER_MS` | how long events are held to put the threads' events in order (60 ms). A machine that stalls threads for longer, an emulated one say, delivers some late, and the model then counts frees of blocks it never saw allocated: `MEMLIVE_REORDER_MS=200` holds them longer, at the cost of showing them later |
| `COLORTERM=truecolor` (or `24bit`) | 24-bit color; otherwise the nearest of the 256 colors |
| `MEMLIVE_NO_EBPF=1` | when building: leave the eBPF programs out |

## Programs can describe themselves

`include/memlive.h` lets a C or C++ program name its own pools and mark
moments:

```c
#include "memlive.h"

void *p = my_pool_get(pool, n);
MLV_ALLOC("particles", p, n);
/* ... */
MLV_FREE("particles", p);
MLV_MARK("level loaded");
```

Each pool is then listed in the Sites tab, with a color of its own in the
site mode, and its blocks appear in the inspector and in biographies; each
mark goes on the timeline, and can save a flight recording (`--save-on
mark:LABEL`). Names and labels are copied up to 64 bytes. Nothing needs to
be linked: in a program memlive starts, the preload agent provides the
functions, which are null otherwise, so that a macro then costs a test of a
null pointer; when attaching as root, memlive places probes on the macros
(USDT probes, a `nop` each). Defining `MEMLIVE_NO_USDT` leaves the probes
out.

## Troubleshooting

`memlive doctor PID` says what memlive can see of a process, and the Help
tab (`?`) of a session lists what it lost and why. Common cases:

- **`sudo: memlive: command not found`**: install it in a directory of
  sudo's `PATH` (Building and installing), or run it by its path.
- **No allocations without root**: `attach` traces allocations only as
  root; start the program with `memlive run` instead. Under `run`,
  memlive says why when it cannot: a statically linked program, which has
  no dynamic loader to load the agent; a setuid or setgid one, whose loader
  ignores `LD_PRELOAD`; or a malloc linked into the program's executable.
  As root, uprobes trace static programs and a malloc linked in.
- **No eBPF as root**: `sudo memlive doctor` says whether this memlive
  was built with its eBPF programs, whether kernel lockdown blocks them,
  and whether the kernel accepts them.
- **The hex view, a heap walk or a pointer scan is refused**: reading a
  program's memory needs the kernel's leave to trace it (see the
  `ptrace_scope` setting under Requirements). A heap walk, a pointer scan
  or a copy with `X` also stops the program's threads, which a debugger or
  strace already tracing them prevents, since a thread has one tracer only.
- **Part of the heap is not walked**: the walk at attach has 100 ms; `A`
  walks the whole heap.
- **Losses, or frees of unknown blocks on a slow machine**: see
  `MEMLIVE_REORDER_MS` under Options and environment; by default the
  program waits rather than lose calls (`--on-full`).
- **A recording is refused**: it was written by a memlive of another
  format version, which the message names (version and commit); replay it
  with that one.
- **The mouse does nothing in tmux**: `set -g mouse on`.

## Trust model

memlive treats the program it watches as hostile, and recordings made by
others too: under sudo it reads what they hold as root. What it reads, and
what it does with each:

| Input | What memlive does with it |
|---|---|
| The program's memory | Read as data (heap walks, pointer scans, the hex view), never run. A heap walk checks every size and address it reads, and has 100 ms when attaching and one second when asked for with `W`, from the moment it starts to stop the program's threads to the moment it has let the last go, every try included: a damaged or crafted heap, or one too large, ends it early, saying where, and the threads go on. `A` walks the whole heap however long that takes; a damaged heap still ends it at the first record that cannot be. |
| Text from the program and its `/proc` files: its name, command line and threads' names, the paths it maps, its functions, its marks | Printed with what a terminal would act on (escape sequences, bidirectional-text controls) escaped, and taken out of every frame of the interface; a CSV field that would start a formula is written as text. |
| The program's files: the executable and the libraries it maps | Parsed for symbols, call frame information and probes, as root under sudo. Each is opened as the very file mapped, through `/proc/PID/map_files` as root or inside the program's root otherwise, and read only if it is a regular file of at most 1 GiB with the mapping's inode: a file replaced since it was mapped, or a link put at its path (to a device, a FIFO or another file), is never read in its place. |
| The rings shared with the preload agent, which the program can write | Read by memlive, which may run as root, as the program's data: every size comes from memlive's own settings, a record that does not add up is counted lost, the memory files are sealed against resizing, the descriptors copied on attach are checked, and a process the records name as the program's child is followed only once the kernel confirms it is. |
| Recordings made by others | Each chunk's sizes are bounded (1 GiB) and its CRC-32 checked before it is decompressed: a damaged chunk is refused, and in a recording recovered without its index, what follows the first damaged chunk is counted as unread. Their text is shown as a program's is. Otherwise a crafted file is read as a genuine one. |

What memlive writes as root belongs to the user who ran sudo: a
recording, an export or a program's output is made with that user's
identity, so only where they may write, without following a link at its
name, and an existing file of root's, or one with a second name (a hard
link), is refused; a program's output may also go to a terminal,
`/dev/null` or a named pipe the user may write, which is written as it
is. The socket of `serve` is that user's
alone, mode 0600: only that user and root are served. But every process
of that user is served, not only `memlive view`: any program they run
can connect and do what a viewer does, even where Yama's `ptrace_scope`
would keep it from tracing the program itself.

What a viewer can do through serve: read the memory of the processes
served, anywhere, up to 1 MiB a request; copy it at a mark, walk their
heaps and scan them for pointers, which stop their threads for a moment
each time; set marks; with `-f`, have serve follow a child of a process
served; and slow the program and the other viewers down, since the
stream waits for room with a viewer that reads slowly, and the program
with it, as with a full ring: one that has read nothing for 30 seconds
is let go, so that viewers that stop reading hold the stream for 30
seconds however many they are, but each may connect again. The processes
served are the program and those children only: serve starts to follow a
process only if the kernel names a process served as its parent when a
viewer asks, so a child whose parent has ended is not followed, nor one
of another user than the program's (unless the program is root's), and
it loads no agent into a child it did not follow from its fork. Once a
process served has ended, nothing read, copied or walked by its pid,
which the kernel later gives to another process, root's maybe, reaches a
viewer, nor anything collected after its end but the names of call
stacks seen before it, which come from the program's own files (serve
says how many events it left out), and every request about it is
answered that the program has ended. Nor is anything of a process sent
from the moment it runs as another user, one its own may not read, as
after it executed a set-user-ID program. Two gaps remain until the
collectors hold a process by more than its pid. A pointer scan, a heap
walk or a copy of memory stops the program's threads by its pid, and
looks at the pin just before and once it holds them: a process given the
pid in the instant between the program's end and the stop would be
stopped, and let go once serve sees the end, at most the stop's 2
seconds later and mostly within a millisecond; the kernel gives an ended
program's pid to another process that soon only once the pids have come
round, or to a process root starts with that pid. And of a process serve
did not start, the end is seen only at the next look at /proc, a tenth
of a second later, or a second beside eBPF, so that a process given the
pid within that time would be collected in its place.

What a viewer cannot do: put anything into the stream but marks and
copies of memory at marks, with labels of at most 256 bytes; send a
request of more than 64 KiB, but for a leak scan of at most 2 097 152
blocks, which takes up to 40 MiB; have more than one scan made at a time
for it, with 4 more waiting (and serve stops the program for one scan at
a time, whatever the number of viewers); have serve follow more than 16
processes, the program with them, as many as the interface shows; be one
of more than 8 viewers at once; or keep serve from ending when told to
by SIGTERM, a hangup or Ctrl-C. Eight viewers hold every place for as
long as they stay connected, whether they read or not, and no other
viewer is greeted meanwhile: serve lets one that reads nothing go only
once the stream has waited 30 seconds for it, which it never does while
the program is too quiet to fill the 8 MiB waiting for that viewer.
Serve ends with its last viewer unless `--stay` keeps it.

Until memlive gives up root where it does not need it, never start a program
you do not trust with `sudo memlive run`, or with `record` or `serve` and the
program after `--`: it runs as root. Under `sudo memlive attach` the interface
and the parsers of the program's files run as root too;
`sudo memlive serve PID` with `memlive view SOCKET` as yourself keeps the
interface out of root, while the collector still parses the program's files as
root. Two more items keep memlive's own end from harming the program: an agent
left behind when memlive dies, which stops itself once memlive's heartbeat has
stood still for five seconds, and an injection interrupted by its death.

## Testing

```
cargo test --workspace --release
```

runs everything that needs no root, the launch test of the preload agent
included. It needs Python 3, gcc and g++, and for some tests, which are
skipped without them: glibc's static library, for the walk of a static
program; jemalloc, mimalloc and tcmalloc's static library, for programs on
other allocators (on Ubuntu `libc6-dev`, `libjemalloc-dev`,
`libmimalloc-dev` and `libgoogle-perftools-dev`); and network access at the
first build, for the allocator crates of the Rust test programs.

The tests that trace with eBPF, stop threads or use idle page tracking need
root, and those that trace with eBPF a memlive built with its eBPF
programs. Build them, then run each with sudo from `crates/mlv-testbed`, one
test at a time, by the path cargo prints for it:

```
cargo test -p mlv-testbed --release --no-run
#  Executable tests/heap.rs (target/release/build/mlv-testbed/HASH/out/heap-HASH)
cd crates/mlv-testbed
sudo ../../target/release/build/mlv-testbed/HASH/out/heap-HASH --test-threads=1
```

and so on for drift, walk, access and the others.

Three scripts there run what a single machine cannot: `glibc-matrix.sh`
walks the heap of the C++ testbed built in containers of other
distributions (podman), `kernel-matrix.sh` runs the root tests on other
kernels in virtual machines (virtme-ng), and `arm64-machine.sh` runs every
test, root tests included, in an emulated 64-bit ARM machine (QEMU) booting
Ubuntu's arm64 kernel, for an x86-64 machine (see the script for how it is
set up and what the tests are built with).

On a slow machine, a virtual or an emulated one, two variables give the
tests that time themselves more room: `MLV_WALK_LIMIT_MS`, how long a test
of the heap walk may take from attaching to a complete map (1500 ms), and
`MLV_STORM_SCALE`, how many times longer the testbed's storms of calls run.
The scripts set what their machines need.

`cargo run --release -p mlv-core --example apply_bench` and `sequence_bench`
measure the model and the sequencer.
