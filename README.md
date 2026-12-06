# memlive

A live, zoomable view of a Linux process's memory, in the terminal. It shows
the whole address space as a grid of colored cells aligned to addresses,
from 1 GiB per cell down to single bytes, and follows every mapping, page,
thread and allocation as they change. Sessions can be recorded, rewound
while they run, and replayed later.

```
memlive attach PID           # watch a running process
memlive top                  # pick one from a list, by memory or by growth
memlive run -- cmd args      # start a program and watch it from its first instruction
```

`memlive run -- python3 examples/memdemo.py` watches a small demo: in a
loop it maps memory and touches it page by page, gives half of it back,
maps memory that takes no RAM, and starts threads.

In the interface, `h` `j` `k` `l` or the arrows move the cursor (with Shift,
by eight), `+` or Enter zooms in four times around it and `-` out, `0` fits
the whole address space and `Z` the mapping under the cursor, `=` sets the
size of a cell (4K, 2M, any power of two), `[` `]` jump between mappings,
`g` goes to an address, to a mapping by its name, or to a function or
variable of the program, `/` finds blocks by size, thread, site or name (`n`
`N`: the next, the previous), and `q` quits (a program memlive started ends
with it). `1` to `7` or Tab switch tabs: the map; Mappings, every mapping
sorted by address, size, RSS or swap (`s`); Sites, the allocation sites by
live bytes, blocks, allocations or growth, each opened into its call paths
(`l`); Threads; Events, every change, filtered with `f`; Stats, per arena;
Malloc, glibc's own records; and Help (`?`).

On the map, `D` draws four times as many cells as half blocks, `C` draws
them in tiles of 8×8 (a Hilbert layout) that keep nearby addresses together,
`b` draws contours between mappings and `F` flashes what changed in the last
second. `v` selects a range, to ask about several cells at once; `s` shows
only the site under the cursor; `d` takes a baseline and colors what grew or
shrank since; `w` watches a cell, and playback stops when it changes.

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
  asked of the terminal when memlive starts, tmux's own sixel included)
  and braille everywhere else; `MEMLIVE_GRAPHICS=off` keeps braille.
- **Allocations**: every malloc, free and realloc with its call stack and
  thread, and the blocks from before tracing started, found by walking
  glibc's heap (glibc 2.30 to 2.43, linked dynamically or statically, a
  program in a container included). Attaching, the walk stops the program
  for 100 ms at most: a heap too large to walk in that time is left out,
  and the status says which; `A` then walks the whole heap, the program
  stopped for as long as that takes. Sites and threads get tabs, arenas the
  statistics of the Stats tab (bloat, fragmentation, and how much of the
  bloat `malloc_trim(0)` would give back), and all of them diffs between
  two moments. The
  Malloc tab shows what glibc's own records said at the latest walk (`W`):
  its thresholds, each arena's memory and free lists (bins), each thread's
  cache. Per site: how long its
  blocks live, how many are temporary, and its live bytes over time, with
  the sites that only grow (the usual sign of a leak) ranked first.
- **Wrong frees**: a program started by memlive has every free checked: a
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
  started with `memlive run`, or of one attached as root, is traced from
  its fork, and starts with its parent's memory and heap blocks. All the
  processes share one clock: pausing, moving in time or playing moves every
  one of them, and `P` shows the next at the same moment.

The Help tab (`?`) explains every color and key. The mouse works too: a
click moves the cursor, a drag selects, the wheel zooms
(`MEMLIVE_NO_MOUSE=1` leaves the mouse to the terminal).

## Privileges

| | Without root | As root (sudo) |
|---|---|---|
| Mappings, threads | `run`: the program's own calls through the preload agent, with their stacks; the rest polled from /proc, 10 times a second | every change traced with eBPF, exactly, with its call stack (about 1 µs a call) |
| Page residency, copy-on-write view | yes (pagemap) | also how many mappings share each frame |
| Allocations | `run`: the preload agent (about 0.2 µs a call, with its call stack) | `attach`: eBPF uprobes (about 6 µs a call). `--alloc-via agent` loads the preload agent into the running program instead (about 0.21 µs a call on the busy C++ test program; a program it executes then starts with the agent), but not into static programs or programs with a malloc linked into their executable. The agent is not the default for now: in rare cases loading it can still disturb the program (one stopped with SIGSTOP is set running, and a thread that cannot be stopped within two seconds stays traced until memlive ends), until the last fixes to its loading are made. The cost is shown live |
| Heap walk, pointer scans | programs memlive started (any of yours where `kernel.yama.ptrace_scope` is 0) | any process |
| Write heat / access heat | yes / no | yes / yes |

`sudo memlive serve PID` collects as root and `memlive view SOCKET` shows it
as yourself, with your terminal and files. `memlive serve -- cmd args`
starts a program without root that keeps this terminal, for interactive
programs (a shell, Python's prompt), watched with `memlive view` from
another. Serve takes `-f` too, and any number of viewers, one after the
other or at once: a viewer that connects later starts from the state the
program is in. Serve ends with its last viewer, unless `--stay` keeps it
collecting for a viewer to come back; `memlive view --record FILE` records
what it shows. `memlive doctor [PID]` reports what this machine allows and
what tracing costs on it.

Call stacks of a program memlive starts, or attaches to through the agent,
are walked with the call frame information that compilers emit for every
function, so they are whole whether or not the program keeps frame pointers
(plain `gcc -O2` and Rust's release builds do not): about 0.1 to 0.25 µs a
call, its rules found once per return address and kept. `--unwind fp`
(`run`, `record`, `serve`) walks frame pointers alone, a little cheaper, and
exact only where every function on the stack keeps one. Attached as root
through uprobes, stacks follow frame pointers, and memlive unwinds the
frames of code without them from a copy of the stack above each call, as far
as it reaches. Programs on a malloc library such as jemalloc or mimalloc are
traced too, their C++ operators new and delete included: without root the
preload agent calls their allocator after recording each call. As root,
uprobes also follow an allocator linked into the program (tcmalloc built in,
or the C functions Rust's allocator crates call) and static programs, which
the agent cannot come before; without root memlive says that their
allocations are not traced. A program stripped of its symbol table hides the
functions of Rust's allocator crates from both: memlive then says that
their allocations are not traced, as root too.

## Options

`memlive COMMAND --help` lists every option with its default. Those that
change what `attach`, `top`, `run`, `record` and `serve` collect, and what
it costs:

- `--via auto|ebpf|poll` chooses how changes to the address space are
  followed, `--alloc-via auto|agent|uprobes` how allocations are traced,
  and `--alloc state` keeps only the set of live blocks, read once a
  second, with no history between reads, for programs that allocate
  millions of times a second (eBPF only; `--alloc off` traces none).
- `--min-alloc 4K` leaves out smaller allocations (with eBPF, and from the
  agent under `record --level filtered`), and `--no-free-stacks` the call
  stack of each free, which costs less but leaves a double free with one
  stack.
- `--on-full drop` drops and counts the calls of a thread whose ring is
  full, and the heap view may then be wrong; by default the program waits
  until memlive has read them, which loses nothing.
- `--hz` sets how many times a second the mapping list is read (10),
  `--smaps-every` every how many seconds each mapping's RSS, PSS and swap
  are;
  `--no-smaps` and `--no-pages` leave those and the page scans out, and
  `--no-heap-walk` the walk at attach.
- `--log FILE` appends every message of the session to a file, with its
  time and process.
- `run -o FILE` sends the program's output to a file, a terminal or a pipe
  (`record --program-output` too), and `serve --socket PATH` puts the
  socket elsewhere than in `/run/user/UID`.
- `MEMLIVE_REORDER_MS` sets how long events are held to put the threads'
  events in order (60 ms). A machine that stalls threads for longer, an
  emulated one say, delivers some late, and the model then counts frees of
  blocks it never saw allocated: `MEMLIVE_REORDER_MS=200` holds them
  longer, at the cost of showing them later.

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

## Recording

Every live session keeps a rewind buffer: `space` pauses, `<` `>` move by a
second, `,` `.` by an event, `$` returns to the present while recording goes
on, `^` goes back to its start, `(` `)` halve or double the speed of
playback, and `m` sets a mark, `'` jumps to the next. The buffer is kept in
your runtime directory (`/run/user/UID`, in RAM on most systems), else the
temporary directory, and takes at most half its free space and 1 GiB
(`--rewind-limit`); `--no-dvr` keeps none. `t` shows the timeline full
screen (RSS, the live heap and events a second, with the marks): `+` `-`
zoom around its cursor, Enter shows the cursor's moment. To keep a session,
add `--record FILE` to `attach` or `run`, or record without the interface:

```
memlive record -o out.mlvr --duration 10m -- cmd args
memlive record -p PID -o out.mlvr --level snapshots --every 30s
memlive record -o out.mlvr --level filtered --site make_buffer --thread TID --min-alloc 4K -- cmd
memlive record -o leak.mlvr --keep-last 10m --save-on 'rss>2G' --save-on crash -- cmd
memlive replay out.mlvr [child.mlvr ...]
memlive export out.mlvr --format pprof|chrome|csv|jsonl [--at SECONDS | --range T1..T2]
```

The recordings of a program and its children (`-f`) replay together on one
clock, as they ran. The snapshots level keeps a model of the program every
so often instead of every event, for programs watched for hours. The
filtered level keeps only the heap blocks allocated through a function
(`--site`), by a thread (`--thread`) or of a size (`--min-alloc`), with
their frees and everything else the program did. The flight recorder
(`--keep-last`) keeps only the latest minutes and writes a recording only
when something worth keeping happens (`--save-on`, repeated for several):
the resident memory, the heap or a site above a limit (`rss>2G`, `heap>1G`,
`site:NAME>100M`), a mark the program sets (`mark`, `mark:LABEL`),
`kill -USR1` to memlive (`signal`), the program's crash or end (`crash`,
`exit`); without `--save-on`, a crash or the signal. It saves the minutes
before and a few seconds after (`--after`) to the file of `-o`, then to
`NAME-2.mlvr` and so on, and goes on for the next time. A recording ends with
a summary of its timeline and of what each part touched, so that a replay
opens at once and the history of an address (`B`) reads only the parts that
hold it. Recordings survive a crash up to their last complete chunk. `pprof`
exports the live heap per call stack, and with `--range` what was allocated
in the window and what of it is still live at its end; `chrome` the
counters, threads and marks over time, as JSON for Perfetto or
`chrome://tracing`; `csv` the mappings and live blocks; `jsonl` the events,
one JSON object per line, for scripts. An export is written next to the
recording, under its name with the format's extension (`.pb.gz`, `.json`,
`.csv`, `.jsonl`), unless `-o` names a file.

## Programs can describe themselves

`include/memlive.h` lets a C or C++ program name its own pools and mark
moments. It costs nothing when memlive is not there, works through the
preload agent under `memlive run`, and through USDT probes when attaching
as root.

## Requirements

To run memlive:

- Linux on x86-64 or 64-bit ARM (aarch64), with glibc, and a kernel with
  pages of 4 KiB: memlive counts memory in them, and does not watch
  programs on a kernel built with pages of 16 or 64 KiB (it says so;
  replaying works anywhere).
- Without root, nothing more: the table under Privileges says what memlive
  then sees. Reading a program's memory (heap walks, pointer scans, the hex
  view) needs the kernel's leave to trace it, which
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
  `bpf-linker` (see `crates/mlv-ebpf/README.md`). Without them the build
  warns and memlive polls /proc instead, as root too;
  `MEMLIVE_NO_EBPF=1` leaves them out on purpose.
- To build for ARM on an x86-64 machine, `gcc-aarch64-linux-gnu` and Rust's
  `aarch64-unknown-linux-gnu` target (see Building).

To run the tests:

- Python 3, gcc and g++.
- For some tests, which are skipped without them: glibc's static library,
  for the walk of a static program; jemalloc, mimalloc and tcmalloc's
  static library, for programs on other allocators (on Ubuntu `libc6-dev`,
  `libjemalloc-dev`, `libmimalloc-dev` and `libgoogle-perftools-dev`); and
  network access at the first build, for the allocator crates of the Rust
  test programs.
- For the tests that need root, sudo, and for those that trace with eBPF a
  memlive built with its eBPF programs; for the three scripts under
  Testing, podman, virtme-ng and QEMU.

## Building

```
cargo build --release
```

builds `target/release/memlive`, with the preload agent and, where the
tools for them are installed, the eBPF programs. The binary carries both
inside it, so it can be copied to another machine of the same architecture
whose glibc is as recent as the build machine's.

On an ARM machine the same command builds for it. From an x86-64 machine,
with Debian's or Ubuntu's `gcc-aarch64-linux-gnu` installed (and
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

builds a viewer without the collectors, which only replays recordings,
shows what `memlive serve` sends (over a forwarded socket, say) and
exports: for looking at a recording on another system. It is checked to
compile for macOS; finding functions by name (`g`) is left out there,
since the traced program's files are on the machine that traced it.

## Testing

```
cargo test --workspace --release
```

runs everything that needs no root, the launch test of the preload agent
included. The tests that trace with eBPF, stop threads or use idle page
tracking need root. Build them, then run each with sudo from
`crates/mlv-testbed`, one test at a time, by the path cargo prints for it:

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
