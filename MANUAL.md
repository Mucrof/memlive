# memlive manual

The [README](README.md) gets you started. This manual covers everything
else: every command, key and option, what each view shows and how it is
collected, and what to do when something is missing.

`memlive COMMAND --help` lists every option of a command with its default,
and the Help tab (`?`) of a running session lists every key.

- [Requirements in detail](#requirements-in-detail)
- [Building and installing](#building-and-installing)
- [Commands](#commands)
- [The screen](#the-screen)
- [Keys](#keys)
- [What it shows](#what-it-shows)
- [With or without root](#with-or-without-root)
- [Languages and allocators](#languages-and-allocators)
- [Recording, replay and export](#recording-replay-and-export)
- [Core files](#core-files)
- [Options and environment](#options-and-environment)
- [Annotating your program](#annotating-your-program)
- [Troubleshooting](#troubleshooting)

## Requirements in detail

**Kernel and architecture.** Linux on x86-64 or arm64 (aarch64), with
glibc. memlive counts memory in 4 KiB pages, so it does not watch programs
on a kernel built with 16 or 64 KiB pages (it says so). Replaying works
anywhere.

**Reading a program's memory.** Heap walks, pointer scans, searches for
contents and the hex view read the program's memory, which needs the
kernel's permission to trace it. That permission is set by
`kernel.yama.ptrace_scope`:

| `ptrace_scope` | Who memlive may read without root |
|---|---|
| 0 | any process of yours |
| 1 (Ubuntu's default) | programs memlive started |
| 3 | no one, root included |

In a container, root also needs `CAP_SYS_PTRACE`.

**eBPF tracing as root.** It needs a memlive built with its eBPF programs,
and a kernel whose lockdown, if it is on, does not block tracing. Tracing
malloc with uprobes, where the preload agent cannot trace it, also needs
the kernel's uprobes. memlive is tested on Linux 6.6, 6.12 and 7.0.

**Newer kernels do more.** Linux 6.7 and later scan which pages are in RAM
faster, and 6.11 and later look up mappings faster. Access heat needs the
kernel's idle page tracking. Write heat needs its soft-dirty bits, which
arm64 kernels do not keep so far.

**The allocator views** (heap walk, arenas, the Malloc tab) read glibc 2.30
to 2.43. Mappings, pages and threads are watched in any program.

**The terminal** needs 256 colors, and a font with braille and block
characters. memlive uses 24-bit color where `COLORTERM` says the terminal
has it.

`memlive doctor` checks the kernel's side of all this. Under `sudo` it
also tries to load the eBPF programs.

**To build:**

- Rust 1.98 or later, stable. aya, the library that loads the eBPF
  programs, needs it.
- A C compiler, gcc or clang. Rust links with it, and it builds the zstd
  and xz libraries memlive includes. xz is linked from the system instead
  where pkg-config finds it.
- For the eBPF programs: the nightly toolchain that
  `crates/mlv-ebpf/rust-toolchain.toml` pins, with `rust-src`, and
  `bpf-linker` ([crates/mlv-ebpf/README.md](crates/mlv-ebpf/README.md) says
  how to install them). Without them the build warns, and memlive polls
  `/proc` instead, as root too. `MEMLIVE_NO_EBPF=1` leaves them out on
  purpose; `MEMLIVE_REQUIRE_EBPF=1` makes the build fail instead of
  leaving them, or the preload agent, out.
- To build for ARM on an x86-64 machine: `gcc-aarch64-linux-gnu` and Rust's
  `aarch64-unknown-linux-gnu` target (below).

## Building and installing

```
cargo build --release
sudo install -m 755 target/release/memlive /usr/local/bin/
```

The first command builds `target/release/memlive`, with the preload agent
and, where their tools are installed, the eBPF programs. The binary carries
both inside it, so you can copy it to another machine of the same
architecture whose glibc is at least as recent as the build machine's.

The second command matters because `sudo` usually replaces `PATH` with a
fixed list of system directories (its `secure_path`). Without it,
`sudo memlive` is not found; you can also run it by its path
(`sudo ./target/release/memlive`).

**For ARM.** On an ARM machine the same `cargo build` builds for it. From an
x86-64 machine, install Debian's or Ubuntu's `gcc-aarch64-linux-gnu`, run
`rustup target add aarch64-unknown-linux-gnu`, then:

```
cargo build --release --target aarch64-unknown-linux-gnu
```

This builds `target/aarch64-unknown-linux-gnu/release/memlive`, with its
agent and eBPF programs. Two things differ on ARM:

- Write heat needs the kernel's soft-dirty bits, which arm64 kernels do not
  keep so far, so `c` skips that mode there. `memlive doctor` says whether
  a kernel keeps them.
- Some ARM kernels use 16 or 64 KiB pages, on which memlive does not watch
  programs.

**A viewer only.**

```
cargo build --release --no-default-features
```

builds memlive without its collectors. It has only `view`, `replay` and
`export`, for looking at a recording on another system, and it also
compiles for macOS (checked by compiling, not by running it on a Mac). Its
`g` finds addresses and mappings but not functions: memlive reads function
names from the program's files, which exist only on the machine that traced
it. It is also the only build for a machine other than x86-64 and arm64:
there the full build stops at once with a message that says so.

## Commands

| Command | What it does |
|---|---|
| `demo [LESSON]` | Learn memlive step by step, with small example programs (see [The guided tour](#the-guided-tour-demo)). |
| `attach [PID]` | Watch a running process. Without a PID, pick it from the list `top` shows. |
| `top` | List your processes (every process as root) with their resident memory and its growth over the last ten seconds. `s` sorts by memory or by growth, `/` filters, Enter watches the selected one. |
| `run -- CMD ARGS` | Start a program and watch it from its first instruction: memlive holds it until tracing is in place. The program reads from `/dev/null` and its output is discarded unless `--program-output FILE` says where to write it. Quitting memlive ends the program. |
| `record` | Record without the interface (see [Recording](#recording-replay-and-export)). |
| `serve PID`, `serve CMD ARGS` | Collect for a viewer in another terminal (see [serve and view](#serve-and-view)). |
| `view SOCKET` | Show what `serve` collects. |
| `view -- COMMAND` | Show a program on another machine or in a container, through ssh or the like (see [A program on another machine](#a-program-on-another-machine)). |
| `replay FILE...` | Replay recordings. |
| `repair FILE` | Make a whole recording of what a damaged one still holds (see [A damaged recording](#a-damaged-recording)). |
| `export FILE --format FORMAT` | Make a report or a cast of a recording, for someone without memlive, or export it for other tools (see [Export](#export)). |
| `core FILE` | Look at a core file, a program's memory as a crash left it (see [Core files](#core-files)). |
| `doctor [PID]` | Report what this machine allows, and with a PID whether that process can be watched, and how attaching as root would trace its allocations (the agent, uprobes or nothing) and why: a static program, a malloc of its own, a Rust allocator crate, musl, a seccomp filter, a stop by job control, a debugger. As root it also loads the eBPF programs and measures what tracing an allocation costs. |

### The guided tour (demo)

`memlive demo` shows a list of lessons. Each lesson runs a small example
program that does one thing with its memory, and shows you how to see that in
memlive. You don't need root, a compiler or a program of your own.

| Lesson | What you learn |
|---|---|
| `map` | How to read the map, and how allocated memory differs from memory in RAM |
| `leak` | How to find a leak: sort the functions by growth rate, then look for blocks that nothing points to |
| `rewind` | How to go back in time to a memory spike that is already over |
| `use-after-free` | How to see what is in a block, what happened to it, and what points to it |
| `fragmentation` | Why a heap can stay large after most of it was freed, and what `malloc_trim` does |
| `threshold` | Which blocks malloc puts in the heap, and which get a mapping of their own |
| `arenas` | How malloc gives threads their own arenas, and what is left of them when the threads end |
| `fork` | How a process and its child share memory, and how to switch to the child |
| `secret` | How to search all of memory for a text, including memory that was already freed |

The last lines of the screen tell you what to look at and which key to press.
When you have pressed it, the next step appears. Two more keys move between
the steps:

| Key | What it does |
|---|---|
| `;` | Go to the next step. memlive presses the keys from the hint for you, or tells the program to continue. |
| `:` | Go back to the previous hint to read it again. |

You can also use the mouse: click a key in a hint to press it, or click a text
in a hint to type it after you have opened its prompt.

The program waits for you at every step, so you can take your time and try any
other key. If you move away from what a hint is about, the hint tells you how to
get back. Press `q` to leave the lesson. You then see the list again, with the
report that memlive prints when a program ends. `memlive demo LESSON` starts a
lesson directly.

The example program is built into memlive. memlive writes it to a private
directory and deletes it when you quit. It uses the first of these places that
allows programs to run: your runtime directory (`/run/user/UID`), the temporary
directory, your home directory.

### serve and view

`serve` collects and `view` shows. Splitting memlive in two is useful in
two cases:

- **Collecting as root, viewing as yourself.** `sudo memlive serve PID`
  collects as root, and `memlive view SOCKET`, run as you in another
  terminal, shows it with your terminal, environment and files. A lone
  number is a process id; `-p PID` gives one too. Put `serve`'s options
  before the process id or the program: what follows a program's name is
  the program's own.
- **Interactive programs.** `memlive serve CMD ARGS`, without sudo,
  starts a program that keeps this terminal, such as a shell or Python's
  prompt. It starts once the first viewer connects, and `memlive view`
  watches it from another terminal.

`serve` prints the `memlive view` command to run. Its socket is
`memlive-PID.sock` in your runtime directory (`/run/user/UID`), else in the
temporary directory, or where `--socket PATH` says.

- Up to eight viewers can connect, one after the other or at once. A viewer
  that connects later starts from the program's current state.
- `serve` ends with its last viewer, and ends a program it started.
  `--stay` keeps it collecting for a viewer to come back; Ctrl-C then ends
  it.
- Before the first viewer connects, Ctrl-C, SIGTERM or the terminal closing
  ends `serve` at once, and a program it was to start never runs.
- With `-f`, the viewers follow the program's children through `serve`.
- `memlive view --record FILE` records what a viewer shows.

### A program on another machine

`memlive view -- COMMAND` starts COMMAND and shows what the `memlive serve
--stdio` that it starts collects. With ssh as the command, that is a program on
another machine:

```
memlive view -- ssh HOST memlive serve --stdio PID             # a process of yours there
memlive view -- ssh HOST sudo -n memlive serve --stdio PID     # any process, allocations too
memlive view -- ssh HOST memlive serve --stdio -- CMD ARGS     # a program, from its start
```

memlive has to be installed on both machines, in the same version. Nothing
else is needed there: the two talk over the standard input and output of the
command, so there is no port to open and no socket to forward.

- **Passwords and host keys.** ssh asks for them as always, before the
  interface takes the screen. Its messages, and those of the memlive there, are
  shown as they come until then. What comes later is printed once you quit.
- **Options.** Those before `--` are the viewer's: `--record FILE` writes the
  recording here. Those after `serve --stdio` are the collector's: `-f`,
  `--min-alloc SIZE` and the others under [Options](#options-and-environment).
- **Quoting.** memlive starts COMMAND as it is, without a shell. ssh joins its
  words and gives them to your shell there, so what that shell must not split
  or expand takes quotes of its own: `-- ./prog "'two words'"`.
- **A program started there** reads from `/dev/null`, and what it prints is
  discarded unless `--program-output FILE`, after `--stdio`, names a file
  there.
- **The end.** Quitting ends the memlive there, with a program it started. So
  does a connection that breaks, at the latest half a minute after the program
  has more to tell than the connection takes. The view then says why, and what
  it has seen stays, to look at and to save. A network that goes away without a
  word is noticed by ssh only if told to look: `ssh -o ServerAliveInterval=15`.
- **A slow connection** loses nothing: a program that has more to tell than the
  connection takes waits, as it waits for memlive on this machine, and the
  header says so, and how late the events come. As a measure, 80 000
  allocations and frees a second took 1.5 MB/s, with `ssh -C` a quarter less.
  `--min-alloc SIZE` after `--stdio` leaves the small ones out. Keys answer at
  once all the same; the hex view has its bytes a moment later.

The same works for whatever passes standard input and output on:

```
memlive view -- podman exec -i NAME memlive serve --stdio 1       # or docker
memlive view -- kubectl exec -i POD -- memlive serve --stdio 1
memlive view -- sudo memlive serve --stdio PID                    # on this machine
```

The container has to have memlive in it, and process ids are the container's.
Leave out `-t`, which every one of these commands has: the terminal that it
makes there changes bytes on their way, and `serve --stdio` refuses one.

`serve --stdio` has one viewer, and ends with it. For several, or one that
leaves and comes back, let ssh forward a socket: start `memlive serve --stay
PID` there, which prints the path of its socket, and here

```
ssh -N -o StreamLocalBindUnlink=yes \
    -L /run/user/1000/there.sock:/run/user/1000/memlive-PID.sock HOST
memlive view /run/user/1000/there.sock
```

ssh leaves the socket here behind when it ends; the option removes it at the
next start.

#### As root there

Without root, memlive sees of a process of yours what it sees here (see [With
or without root](#with-or-without-root)), and a program it starts needs none.
For the rest, sudo has to let memlive run without asking for a password, since
it has no terminal there to ask on. Either of these does:

- **Sign in as root**, where the machine allows that: `memlive view -- ssh
  root@HOST memlive serve --stdio PID`.
- **A script that takes a process id and nothing else**, which sudo lets you
  run. Put this in `/usr/local/sbin/memlive-pid`. It and memlive have to belong
  to root and be writable by nobody else (mode 755):

  ```
  #!/bin/sh
  case $1 in ''|*[!0-9]*) echo "usage: memlive-pid PID" >&2; exit 2 ;; esac
  exec /usr/local/bin/memlive serve --stdio "$1"
  ```

  With `visudo -f /etc/sudoers.d/memlive`, allow it to a user:

  ```
  alice ALL=(root) NOPASSWD: /usr/local/sbin/memlive-pid
  ```

  Then: `memlive view -- ssh HOST sudo -n /usr/local/sbin/memlive-pid PID`.

Do not allow `memlive` itself that way unless the user may be root there
anyway: it starts programs, as root under sudo. And whoever may run the script
can read the memory of every process there (see
[SECURITY.md](SECURITY.md#through-ssh-or-into-a-container)). Capabilities given
to the file (`setcap`) do not replace sudo: with them memlive reads the maps of
every process, for anyone who may start it, but traces nothing.

## The screen

From top to bottom:

- **The header.** The process and how memlive watches it (`run`,
  `attach`, or `child of` its parent's pid). Where the view stands in
  time: LIVE, with how late the events come if that is two seconds or
  more, as over a slow connection; PAUSED, or PAST and how far behind
  live; REPLAY. The size of a cell. Then the process's resident memory
  (RSS) with its anonymous, file and shared parts, its peak, swap and
  virtual size, its numbers of mappings and threads, the color mode, how
  memlive collects, and what tracing costs the program per call. With
  eBPF, `drift` counts the bytes that a comparison with `/proc`, made
  every two seconds, found mapped otherwise than the events had told: it
  stays at 0 unless something was missed. At the right end, when there
  is room: what memlive itself takes, the CPU of all its threads as a
  share of one core and its resident memory, measured each second (under
  `view`, the viewer's own).
- **The tabs**, `1` to `8`: the map; Mappings; Sites, the code that
  allocates; Threads; Events, the log of changes; Stats, per arena, under
  what watching costs (memlive's CPU and memory, and its rewind buffer with
  its limit and where it is kept); Malloc, glibc's own records; and Help.
- **The map.** Each row starts with its address, and each cell's address is
  that address plus its column times the size of a cell. The ruler above
  the rows gives the offset of every few columns: as a size from a page a
  cell up, in hex bytes below. Long stretches that hold nothing of the
  program's fold into one `┄` line each, which says how large they are and
  what (see [Mappings](#mappings)).
- **The inspector**, beside the map, describes the cell under the cursor:
  its mapping and file, its pages in RAM, its RSS and PSS, and its heap
  blocks with the call stacks that allocated them. The legend, under it or
  beside it, explains every color on screen. `e` shows the whole inspector
  over the map and the timeline, with the stacks in full.
- **The timeline**: resident memory, live heap and events per second over
  the session, with the marks.
- **A line with the main keys** of the tab shown.

The Help tab (`?`) starts with this session: how memlive collects, what it
lost, and its messages, warnings included. Then it explains every color and
key.

### On a narrow or a wide terminal

Below 90 columns the map has no inspector beside it. Two lines under the map
describe the cursor's cell instead: its address and its mapping, then what
the cell looks like and what it holds. In the hex view they describe the byte
under the cursor. The map's bottom border is a short legend, with the colors
that cover the most of the map and the number of the others (`+4`), and with
what `/` found while that is marked. `e` shows the whole inspector, and the
whole legend with it.

Where the screen has no room for every column of a table, the table leaves
out whole columns, the least useful first. The border under it gives what
they say of the selected row, so moving the selection reaches every value.
Under a table without a selection, it names what is not shown. Below 90
columns, the tabs also name files without their directories, and Events
gives a range by its start and its size.

On a wide terminal the legend has a column of its own at the right end, and
the inspector the whole height beside it: from about 230 columns on, and in
the hex view from 190. A row of the map has a power of two of cells. Where
twice as many have just become possible, at about 320 columns for example,
they leave too little room for both, and the legend stands under the
inspector again.

At some widths, 120 columns among them, the map shortens the address of the
kernel's `[vsyscall]` page to `…fffff600000`. Its sixteen digits would cost
the map half the cells of every row.

## Keys

### Moving and zooming

| Key | |
|---|---|
| `h` `j` `k` `l`, arrows | move the cursor a cell or a row; with Shift, or `H` `J` `K` `L`, eight |
| PgUp, PgDn, Home, End | a page, the first row, the last row |
| `+` or Enter, `-` | zoom in four times around the cursor, zoom out; both stop on their way at 2M (a huge page), 4K (a page) and 16 bytes (malloc's granule), and `+` goes no finer than 16 bytes |
| Backspace | back to the previous zoom |
| `z` | where zooming in puts the cursor in its cell, one after the other: on its first data (a live block in the allocator's memory, a soloed one in solo mode, mapped memory elsewhere), on its first mapped byte, or on its start, whatever it holds; the header names the last two. An address `g` went to comes first in each |
| `0`, `Z` | fit the whole address space (at 4K a cell or more), or the mapping under the cursor (at any size of cell) |
| `=` | set the size of a cell: a power of two from 1 (a byte) to 64G |
| `[` `]` | previous, next mapping |
| `g` | go to a hex address, a mapping by its name, or a function or variable of the program (`n` `N` go through several matches) |

### What the map shows

| Key | |
|---|---|
| `c`, `C` | the next or previous color mode: kind, permissions, object, page state, recent writes, recent accesses, sharing, site, thread, arena, block age, block size |
| `o` | shades: a cell is darker the less of it is in RAM |
| `f` | bars: as high as the share of the cell that is mapped (in heaps, held by live blocks) |
| `b` | contours between mappings, and at 16 bytes a cell or less around each block |
| `F` | flashes: cells changed in the last second, and ghosts of freed memory |
| `D` | dense: half blocks, four times as many cells, color only |
| `u` | true scale: unmapped and reserved memory drawn at its size instead of folded |
| `#` | Hilbert layout: 8×8 tiles that keep nearby addresses together |
| `M` | a minimap of the whole address space |
| `d` | take a baseline, then color what grew (green) or shrank (orange) since; `d` again ends it |

### The heap and memory contents

| Key | |
|---|---|
| `e` | the whole inspector, over the map and the timeline: call stacks in full, and more of the cell's blocks and mappings. `j` `k`, PgUp, PgDn scroll it, `h` `l` go to the previous and the next cell; `e` or Esc closes it |
| `i` `I` | next, previous block of the cursor's cell, with its call stack in the inspector |
| `{` `}` | previous, next traced block; in a cell of 64 KiB or less, each of its blocks in turn, shown by the inspector |
| `v` | select a range (an array, a run of blocks): the inspector totals it, `Z` fits it, `B` and `p` work on it; `v` or Esc ends it |
| `s` | solo: only the blocks of the site holding most of the cursor's cell (or its thread, when coloring by thread); every cell holding any of them keeps its color, its bar showing their share |
| `/`, `n` `N` | find blocks by size (`1K-4K`, `>1M`, `<64`), thread (`tid N`), or site, pool or mapping name; next, previous |
| `/` with `"text"`, `x:de ad` or `=42` | find what memory holds (see [Contents](#contents)); `n` `N`: the next, previous match |
| `W` | walk the heap, stopping the program's threads for a second at most |
| `A` | walk the whole heap, however long the program then stands still |
| `B` | biography: every recorded event that changed the cursor's cell, or the selection |
| `p` | who points here: pointers into the block, in memory and in registers |
| `R` | leak scan: live blocks that no pointer reaches (conservative) |
| `E` | the latest wrong free, with the call stacks of the frees |
| `x` | hex view of the memory at the cursor |
| `X` | keep memory contents in the recording, at a new mark |

### Time

| Key | |
|---|---|
| space | pause, play |
| `,` `.` | one event back, forward |
| `<` `>` | one second back, forward |
| `(` `)` | halve, double the playback speed |
| `^` `$` | the start of the recording; the end, back to live |
| `m` `'` | set a mark; jump to the next one (yours, the program's, or an exec) |
| `w` | watch the cursor's cell: playback stops when it changes |
| `T` | while paused, hold the timeline still too |
| Ctrl+S | save the rewind buffer as a recording of its own (see [The rewind buffer](#the-rewind-buffer)) |
| `t` | the timeline full screen: `h` `l` move its cursor, `+` `-` `0` zoom, `'` `"` go to the marks, Enter shows that moment, `a` scales the curves, `t` or Esc closes |

Pausing freezes only what is shown: collection goes on, the timeline keeps
growing to the present, and the header says how far behind live the view
is.

### The hex view (`x`)

| Key | |
|---|---|
| `h` `j` `k` `l`, arrows | move by a byte, a line |
| `H` `J` `K` `L`, Shift+arrows | move by an 8-byte word, 8 lines |
| `f` or Enter | follow the pointer the cursor is on, to the byte it names; Backspace comes back |
| `g` | go to an address, a function or a variable |
| `/`, `n` `N` | find contents, whose bytes are then black on gray, or a block; next, previous |
| `X` | keep the lines on screen in the recording, at a new mark |
| `x` or Esc | close |

The view stays open while you look at another tab. An address you go to from
there, as that of a mapping, a thread's stack or a match, is shown in it.

Each byte of a live block has the block's color behind it, as the map
colors it in the mode chosen with `c` (by site, thread, age, …), darker so
that the digits read. glibc's chunk headers, the size words between
blocks, are dimmed: a word counts as one only where the bytes agree with
the block after it, so another allocator's blocks get none. A value that
points into a mapping is underlined, in the color of what it points to.

The inspector reads the bytes from the cursor on, least significant
first: as integers of 1, 2, 4 and 8 bytes (signed too, when negative), as
a double and as a C string. When the word under the cursor is a pointer,
the inspector and the line under the view name its target: the block
that holds it, by size, site and offset (`→ 0x… 24 B make_name +0x8`), or
else the mapping.

### Tabs, and everywhere

| Key | |
|---|---|
| `1` to `8`, Tab, Shift+Tab | switch tabs (`8` is Help, as is `?`) |
| `s` (Mappings) | sort by address, size, RSS or swap; Enter shows the mapping on the map |
| `s` (Sites) | sort by live bytes, live blocks, allocations, temporary allocations, growth since the baseline, or growth rate (the sites that only grow first); Enter shows the site on the map, `l` `h` open and close its call paths |
| `L` (Sites) | split every site by line, where the program has debug information, and join them again |
| `f` (Events) | filter by kind, thread, address range or the cursor's cell; Esc clears it |
| `P` | the next process, with `-f` |
| `S` | save the screen as a picture |
| `y` | copy an address, a block, a call stack or a gdb command (see [Copying](#copying-y)) |
| Esc | cancel a prompt, clear the message |
| `q`, Ctrl+C | quit (a program memlive started ends too) |

`S` takes the screen as it is when you press it, in any tab, and asks for
a name. `.svg` gives a picture, `.html` a page with the picture and its text
to copy; any browser opens either, and neither loads anything. No file is
overwritten. The hex view's bytes are saved as they are shown, and the
question says so, but bytes kept with `X` are left out.

### The mouse

A click does what the thing under the pointer is for:

- The title of a tab shows that tab, and a process in the bar that process.
- A key named on the last line, on the timeline's border or in a tour's hint is
  pressed. Only the last line's `q` is not: a click that meant to bring the
  terminal to the front would end the session.
- The title of a column sorts the list by it, where `s` has that order.
- A row of a list selects it, and a double click does what Enter does
  there: it shows a mapping, a site's blocks, a thread's stack or what a
  scan found on the map. In a core file's Threads tab, a click on a
  function goes into the call stack, and in the Sites tab, one on the ▸
  by a site shows its call paths.
- On the map, a click moves the cursor, a double click zooms in, and a
  drag selects. In the hex view, a click moves the cursor to that byte, and a
  double click follows the pointer there. A click on the minimap goes to what
  it shows there.
- In the legend, a site or a thread is soloed, as with `s`, and a second click
  ends that. The legend's title goes to the next color mode, as `c` does.
- On the timeline, a click shows that moment, paused, and a drag goes
  through time. The right end is the present again. A click on a mark or its
  name goes to the mark's very moment. In the full-screen timeline, a click or
  a drag moves the cursor, and a double click shows its moment.
- A message goes away.

While a question stands on the last line, the mouse does nothing until it is
answered. In the lists of `memlive top` and `memlive demo`, a click selects a
row, and a double click does what Enter does.

The wheel scrolls lists, and zooms the map and the full-screen timeline at
what is under the pointer. A zoom of the map moves the cell there to another
column, so while the pointer stays still the wheel keeps zooming at that same
cell, as Enter and `-` do at the cursor. Zooming in, the cursor lands inside
the cell where `z` says, as with `+`.

With Shift, the wheel scrolls by a page, the map too, and goes through time in
the full-screen timeline. Many terminals keep Shift with the wheel for
themselves; Alt does the same.

Most terminals select text while Shift is held. `MEMLIVE_NO_MOUSE=1` leaves
the mouse to the terminal. In tmux, mouse events reach memlive only with
`set -g mouse on`.

### Copying (`y`)

`y` copies what the cursor is on, or the selected row of a list, for
another program. Where there is more than one thing to copy, the last line asks
which, with a key for each, which a click presses too:

| Key | |
|---|---|
| `a` | the address: of the cell, the byte, the mapping, the arena, of what a scan found; of a thread, its stack pointer |
| `r` | the range: the one selected with `v`, the mapping's, or the thread's stack |
| `b` | the block: its address, its size, the function that allocated it and its thread |
| `s` | the call stack that allocated the block, made the mapping or ran in a core file's thread; in the Sites tab, the call path |
| `g` | the command that has gdb stop when the block changes |
| `n`, `t`, `i` | the name of a mapping or a site; a thread's id; the instruction of a function in a core file's stack |

Everything is copied as one line, without control characters, so that a paste
into a shell or a debugger runs nothing by itself. A call stack reads from its
innermost function: `make_node node.h:12 ← build ← main`.

The command for gdb is for a gdb attached to the program (`gdb -p PID`), 9 or
later. A processor watches 32 bytes at once. Of a larger block, the command
names 32 bytes from the map's cursor on, or the word of 8 bytes under the hex
view's, and the message says so: to watch more, gdb would run the program an
instruction at a time.

The text goes to the terminal, which keeps the clipboard (the sequence OSC 52),
also over ssh, under sudo, and in tmux or GNU screen. No terminal says whether
it took it, and memlive never asks for what the clipboard holds. If a paste
brings nothing, see [Troubleshooting](#troubleshooting).

## What it shows

### Mappings

Every mapping of the address space. Color says what the memory is: code,
heap, stack, file, shared or anonymous. Other color modes (`c`) show
permissions, objects, page states, recent writes, recent accesses,
copy-on-write sharing, and, for the heap, the allocation site, thread,
arena, block age or block size. A cell holding blocks of several sites
takes the site with the most bytes there, or by thread the thread: thirty
64-byte blocks of one site outweigh a 1 KiB block of another. The
inspector gives that share ("mostly"). By age or size, a cell takes its
largest block's.

Three rows or more in a run that hold nothing of the program's fold into
one `┄` line, however large they are:

- unmapped memory;
- memory reserved without access, such as the rest of the 64 MiB glibc
  reserves for each arena, or the part of a garbage collector's heap not
  used yet;
- the rings of memlive's own agent.

The line says how large they are, and how much of them is in RAM if any is.
The arrow keys pass over it; a click or `g` goes to it, and the inspector
then describes the memory there. `u` draws everything at its size.

When memlive traces the address space (a program it started, or anything
as root), each change (mmap, munmap, mprotect, mremap, madvise, brk; as root
also shmat and shmdt, which attach and detach System V shared memory) comes
with the call stack of the code that made it. The inspector says who made a
mapping, and the site color mode colors mapped memory by that code too.

### Pages

- **Residency.** How much of each cell is in RAM, shown as darker shades of
  the same color (`o`).
- **Fill.** How much of the cell is mapped or, in heaps, held by live
  blocks, shown as bar height (`f`).
- **Write heat** (recent writes) comes from the soft-dirty bits, the
  kernel's marks of written pages. While that mode is on screen live,
  memlive clears them every second, so the program takes a page fault the
  first time it writes each page in a second. On the C++ test program this
  costs about 1% of a core.
- **Access heat** (recent accesses) uses the kernel's idle page tracking,
  and needs root.
- **The minimap** (`M`) of the whole address space is drawn as an image
  where the terminal can show one (kitty's protocol or sixel, tmux's sixel
  included; memlive asks the terminal when it starts), and in braille
  everywhere else. `MEMLIVE_GRAPHICS=off` keeps braille.

A program that does not run is read less. While its processor time, its
resident and swapped memory, the system's huge page changes and memlive's
own reads of its memory (the hex view, searches, pointer scans, captures)
all stand still, memlive stops scanning its pages and reading its smaps, and
reads it whole every 10 seconds instead. What the program does itself, and
memory the kernel reclaims, still show at once. What another process does to
a program that does not run may show up to 10 seconds late: another process
reading its untouched memory makes those pages present (the kernel maps its
zero page there), and the proportional sizes (PSS) of the pages it shares
change as other processes map and unmap them.

### Allocations

Every malloc, free and realloc, with its call stack and thread.

- **Blocks from before tracing started** are found by walking glibc's heap
  (glibc 2.30 to 2.43, linked dynamically or statically, a program in a
  container included). When attaching, the walk stops the program for
  100 ms at most. A heap too large to walk in that time is left out, and the
  status says which; `A` then walks the whole heap, stopping the program
  for as long as that takes.
- **Sites.** A block's site is the code that allocated it: the first call
  on its stack outside the allocator. Sites and threads have their own
  tabs, which show their growth since a baseline (`d`). For each site: how
  long its blocks live, how many are temporary, its live bytes over time,
  and what it leaked by the latest leak scan. One sort order (`s`) puts
  first the sites that only grow, the usual sign of a leak. A program that
  allocates through a wrapper of its own shows its blocks as the
  wrapper's: see [Allocation sites](#allocation-sites).
- **Lines.** With debug information (`-g`), each frame of a stack names
  the functions whose code is there, those the compiler inlined
  included, each at its file and line. The inspector gives each a row:
  `make_node (inlined) node.h:12`, then `build tree.cc:57`. Where it is in
  a file apart from the program, see [Names of
  functions](#names-of-functions).
- **Arenas**, glibc's separate heaps, get statistics in the Stats tab:
  bloat (free memory still in RAM), fragmentation, and how much of the
  bloat `malloc_trim(0)` would give back.
- **The Malloc tab** shows what glibc's own records said at the latest
  walk (`W`): its thresholds, each arena's memory and free lists (bins),
  and each thread's cache.

### Wrong frees

In a program memlive started, traced from its first instruction with
nothing lost, every free is checked. A double free, or a free of the inside
of a block or of no block at all, is reported even when glibc then ends the
program. `E` shows the latest one with the call stacks of the frees.

### Leaks at the end of a run

When the program ends, memlive reports what it left in its heap: `record`
as it ends, and the interface once you quit, for each program that has
ended by then. Quitting ends the program `run` started, so it has a report
too. One memlive attached to and that still runs has none.

```
memlive: the heap of pid 4242 (./prog), which exited with code 0:
  leaked: 8.5 KiB in 12 blocks that nothing points to any more, of 1.2 MiB in 341 blocks still live
        leaked        live   blocks  site
       8.1 KiB     8.1 KiB        2  parse_line parse.c:120
         400 B      12 KiB      310  make_node tree.c:27
             -     1.2 MiB       29  load_table table.c:64
  peak: 3.1 MiB live at +0.210s; 5120 allocations, 4779 frees
```

Leaked are the blocks the program could not reach any more as it ended: no
word in its data, on its stacks, in its registers or in a block it can
reach points at them. The rest it still points at, as most programs do at
their end. The report also gives the most that was live at once, the wrong
frees, and what collection lost, if it lost anything of the heap.

- **How.** As the program calls `exit` or returns from `main`, after its
  own exit handlers, memlive stops its threads, copies the memory it wrote,
  and lets it go. It looks for the leaks in the copy, once the program has
  gone on; the copy is neither recorded nor sent to a viewer. The exit takes
  about 8 ms longer for a heap of 24 MiB, 30 ms for one of 100 MiB. The
  threads stand still for 100 ms at most: a heap that cannot be copied in
  that time is left out, and the report says how large it was. However busy
  the machine is, the program waits for memlive for a quarter of a second at
  most, and not at all for one that was killed.
- **`--no-leak-scan`** turns it off.
- **Where there is no figure of leaks**, the report gives the live blocks and
  says why: the program ended by `_exit`, `quick_exit` or a signal; it
  executed another program, which left nothing to look through; uprobes
  traced its allocations, where only the preload agent can hold a program;
  a debugger had its threads; a recording keeps only some of the blocks.
- **Children.** With `-f`, those memlive follows are looked at too, at most
  16 processes at once, and their copies take a tenth of the time at most.
  Any other child ends without waiting.
- **The limits.** A number that happens to look like an address can hide a
  leak. A block whose only pointer is kept in another form (with other bits
  in it, or as a distance) or only by the kernel, as `epoll` does, counts as
  leaked although it is not. With an allocator other than glibc's, that
  allocator's own records can point at blocks that leaked: jemalloc's hide
  most of the small ones.
- **The recording keeps the result**: `view` and `replay` print the same
  report as they end, and the Sites tab has the leaked bytes of each site
  and call path, from the program's exit on.

### Contents

A hex view (`x`) with pointer following, a search (`/`), who points at a
block (`p`), and a conservative leak scan (`R`).

**`/` finds what memory holds:**

| Typed | Finds |
|---|---|
| `"user="` | the text, as UTF-8, in upper and lower case as typed; the closing quote may be left out |
| `x:de ad be ef` | these bytes; the spaces may be left out |
| `=42`, `=-1`, `=0x7f3a2c04c010` | the number, as an aligned word of 8 bytes, or of 4 if it fits |
| `=2.5`, `=1e9` | with a point or an exponent: the number as a double, or as the float nearest to it |

The view goes to the first match from the cursor on, `n` and `N` to the
next and the previous one. The status line names what holds it: the block,
by size, site and offset (`24 B make_name +0x8`), or else the mapping. A `•`
marks every cell of the map that held a match, though not in dense mode,
and the hex view shows the bytes black on gray. While a search runs, the
status line says how far it is. Esc stops it; then Esc ends the marks, and
`n` brings them back.

A search reads only what is in RAM, at about 3 GiB a second. So it changes
nothing that the map and the header show. It says how much is swapped out,
which it leaves alone. Parts of mapped files that the program never read are
left out too. At most 100,000 matches are kept.

The program is not stopped, so a search is no picture of one moment: what
the program writes meanwhile may be found or not, and what it moves can be
missed, or found twice. A match that has changed by the time you go to it
is said to have. To search one moment, keep it: `X`, then pause, or a core
file. At a moment of the past, and in a replay, `/` searches what `X` had
kept by then, and of each address the latest copy, as the hex view shows it.

What you look for goes into no recording and no log. memlive does not search
its own memory, where every copy it makes would be a match.

Contents are never recorded unless you ask. `X` keeps those of a range, up
to 64 MiB, in the recording at a new mark, copied while the program's
threads stand still. The hex view shows them when the session is paused or
replayed. A recording that holds contents holds whatever that memory held,
passwords and keys included: think twice before sharing it.

### Child processes (`-f`)

Each child the program forks or spawns gets a session of its own, and `P`
switches between them.

- A child of a program started with `memlive run`, or of one attached as
  root, is traced from its fork, and starts with its parent's memory and
  heap blocks. Other children are followed from when they are first seen.
- A child traced from its fork that ends before memlive comes to follow
  it, a tenth of a second or so after the fork, still gets a session, and a
  recording with `--record`: what was traced of it. Its page residency, the
  mappings the kernel made itself (as at an exec) and how it ended are
  unknown, which its session says. `serve -f` does not show such a child.
- At most 16 processes are shown. The oldest that have ended make room for
  new ones.
- All processes share one clock: pausing, moving in time or playing moves
  every one of them, and `P` shows the next at the same moment.

### Exec

When the program executes another program, the timeline gets a mark with
the new program's name, and memlive goes on watching it. Each program's
call stacks are named from the files that program mapped, never from the
next one's: a program that executes another within milliseconds of its
start, before memlive has read what it mapped, can keep some frames as
addresses.

## With or without root

| | Without root | As root (sudo) |
|---|---|---|
| Mappings, threads | `run`: the program's own calls through the preload agent, with their stacks; the rest polled from `/proc`, 10 times a second | every change traced with eBPF, exactly, with its call stack (about 1 µs a call) |
| Page residency, copy-on-write view | yes (pagemap) | also how many mappings share each page frame |
| Allocations | `run`: the preload agent (about 0.2 µs a call, with its call stack) | `attach` too: the preload agent loaded into the program, or eBPF uprobes (about 6 µs a call) where it cannot be (below) |
| Heap walk, pointer scans | programs memlive started (any of yours where `ptrace_scope` is 0) | any process |
| Write heat / access heat | yes / no | yes / yes |

The words in this table:

- **eBPF programs** are small programs memlive loads into the kernel. They
  see every system call that changes the address space as it happens.
- **uprobes** are breakpoints the kernel places on malloc and free in the
  program. Each one costs a trap.
- **The preload agent** is a library memlive puts into a program it starts
  (through `LD_PRELOAD`). It records each allocation from inside the
  program.
- **pagemap** is the kernel's file that says which pages are in RAM.

**Attaching as root** loads the preload agent into the running program:
about 0.21 µs a call on the busy C++ test program, and a program it
executes then starts with the agent. Uprobes trace the allocations of
static programs, programs on musl, programs with a malloc linked into their
executable or on a Rust allocator crate, and programs under a seccomp
filter, which a system call of the load could kill. When the agent cannot
be loaded otherwise, memlive says why and uprobes take over: a program
stopped with SIGSTOP or Ctrl-Z, for one, is left stopped. To load the
agent, memlive borrows one thread of the program; a load takes about 20
ms. If memlive is killed in the first millisecond of a load, that thread
waits for ever; `--alloc-via uprobes` stops none of the program's threads.
The header shows the cost per call live: the mean of one call in 64, which the
agent measures, once it has measured 300 of them.

### Call stacks

**In a program memlive starts**, or attaches to through the agent, call
stacks are walked with the call frame information compilers emit for every
function. Stacks are therefore whole whether or not the program keeps frame
pointers (plain `gcc -O2` and Rust's release builds do not). This costs
about 0.1 to 0.25 µs a call once the rules for each return address are
found, which takes microseconds the first time. `--unwind fp` (`run`,
`record`, `serve`) walks frame pointers alone: a little cheaper, and exact
only where every function on the stack keeps one.

**Attached as root through uprobes**, stacks follow frame pointers. For
code without them, memlive unwinds from a copy of the stack above each
call, as far as that copy reaches.

**How deep.** memlive keeps the innermost 16 frames of each stack, 8 for
the live blocks of `--alloc state`. A stack that goes deeper is cut there
and marked: the inspector says "cut at 16", a call path in the Sites tab
starts with "(cut)", and a pprof export ends it in a frame named "[cut at
16 frames]". Its outer callers are missing, so two paths that differ only
above the cut look alike. Where C and Rust programs go deeper, the cut
mostly takes callers all their paths share (`main`, a command's dispatch);
interpreters and compilers, which recurse, lose paths that differ: about
half of a Python program's at 16 frames. `--frames N` keeps up to 64
frames through the preload agent. Each frame costs about 12 ns a call, and
memlive keeps every distinct stack with its frames, so a program with
hundreds of thousands of stacks (a compiler) takes about twice the memory
at 32 frames. Uprobes keep 16 frames whatever `--frames` says.

### Names of functions

A frame is named from the program's and its libraries' own files. What
distributions install is stripped: it names the functions a library exports,
and nothing else, so the other frames are addresses. The rest of the names,
with the files and lines, is in a **debug file**. memlive uses those that are
on this machine, in sessions, recordings and core files alike:

- what packages put into `/usr/lib/debug`: `libc6-dbg`, Ubuntu's `-dbgsym`
  packages, Fedora's `-debuginfo`. For a program in a container, the
  container's come first;
- one beside the program, or in `.debug` there, to which the program has a
  link, as `objcopy --only-keep-debug` and `objcopy --add-gnu-debuglink` make
  them;
- what gdb and other debuginfod clients have fetched for you.

A debug file is used only for the very build it belongs to: the build ID in
both tells, or, for a program without one, the checksum in its link. One of
another build, or a damaged one, is left out, and the session's messages say
so. `memlive doctor PID` says for each file of a program what names its
functions, and where from.

**`--debuginfod` fetches those that are missing** from debuginfod servers.
Most distributions run one for their packages, and gdb asks the same:

```
memlive run --debuginfod -- ./prog
sudo memlive attach --debuginfod 1234
memlive core core.1234 --debuginfod=https://debuginfod.elfutils.org
```

Without this option memlive asks nobody: a server learns which programs run
here. The servers are those given with it (several with commas between them),
or else those the system names, in `DEBUGINFOD_URLS` or `/etc/debuginfod`. The
names come after some seconds, and the frames are addresses until then.
`record` waits for them at the end, for a minute at most, and Ctrl-C ends the
wait. The files stay where gdb and the others keep theirs, in
`~/.cache/debuginfod_client`, and may be deleted at any time. memlive uses
`curl` for this, which has to be installed. [What is sent, and how what comes
is checked](SECURITY.md#what-memlive-sends-and-to-whom) is told in SECURITY.md.

A recording keeps the names that the functions had as it was made, so a replay
shows them on any machine. What had no name then has none in a replay.

## Languages and allocators

Mappings, pages and threads are watched in any program. What
memlive sees of allocations depends on the allocator the program uses:

| Program | Allocations traced | How |
|---|---|---|
| C on glibc's malloc | yes, with or without root | the preload agent, put into the program (`run`) or loaded into it (`attach` as root), or uprobes. Everything memlive shows works, heap walk included. |
| C++ | yes, with or without root | all twenty forms of `operator new` and `delete`. libstdc++'s operators call glibc's malloc, which is traced; a malloc library's own operators are traced directly. |
| Rust, default allocator | yes, with or without root | Rust's default allocator calls glibc's malloc, so it is traced as C is. |
| Rust on the `mimalloc` or `tikv-jemallocator` crate | as root | the crate calls its own C functions, never malloc, so the agent does not see them; uprobes are put on those functions. Without root memlive says the allocator is not traced. |
| jemalloc, mimalloc as shared libraries | yes, with or without root | the agent records each call, then passes it on to the library. |
| tcmalloc, or another malloc, linked into the executable | as root | uprobes on the executable's functions. A malloc in the executable wins over every library, the agent included, so without root memlive says it is not traced. |
| Statically linked programs | as root | uprobes; a static program has no dynamic loader to load the agent. |
| A stripped program on a Rust allocator crate | no | without a symbol table there are no functions to probe. memlive looks for the allocator's own messages in the file and says it is linked but not traced. |
| A Rust global allocator that never calls malloc and has no C functions (a bump allocator, say) | no | there is nothing to hook. |

The test programs built against glibc, jemalloc, mimalloc and tcmalloc, and
the Rust ones on the mimalloc and jemalloc crates, match their own
accounting per allocation site.

**What is glibc-only.** The heap walk reads glibc's own records (glibc 2.30
to 2.43, linked dynamically or statically). So do the views built on it:
the blocks from before tracing started when attaching, the Stats tab's
arenas, bloat and fragmentation, and the Malloc tab. A program on another
allocator started with `run` is traced from its first allocation, so no
block is missing; when attaching to one, only the blocks allocated since
memlive came are known.

## Recording, replay and export

### The rewind buffer

Every live session keeps a rewind buffer, so you can pause and go back in
time with the [time keys](#time); `$` returns to the present, and recording
goes on meanwhile.

- The buffer is a temporary file in your runtime directory (`/run/user/UID`,
  in RAM on most systems), else in the temporary directory. It is removed
  when memlive ends.
- It takes at most half the free space there; where that is RAM, at most
  an eighth of the memory available when it starts, which leaves the rest
  to the program watched; and at most 1 GiB (`--rewind-limit`). With `-f`,
  and under `view`, the buffers of all the processes share those bounds:
  each new one takes half of what the others left. Once full, a buffer
  keeps the latest part of the session.
- The timeline's title gives its size and says whether it is in RAM, where
  it takes memory as memlive does, or on disk; the Stats tab gives its
  limit, which bound set it, and its directory too.
- Ctrl+S saves the buffer as a recording of its own, to replay or share
  later. memlive asks for the name of a new file, offering the program's
  name and pid (as `prog-1234.mlvr`, in the directory memlive started in;
  `~/` stands for your home directory). It copies the buffer while the
  session goes on, from its start, or its earliest moment kept, to the
  moment you asked. The status line says when the copy is written, and
  memlive lists the copies as it ends. A copy of a full buffer takes a few
  seconds, during which the buffer may pass its limit by up to a quarter.
  With `--record`, Ctrl+S saves a copy of what the recording holds so far.
- `--no-dvr` keeps no buffer.

### Recording

To keep a session, add `--record FILE` to `attach`, `top`, `run` or `view`,
or record without the interface:

```
memlive record -o out.mlvr --duration 10m -- cmd args
memlive record -p PID -o out.mlvr --level snapshots --every 30s
memlive record -p PID -o out.mlvr --level filtered --site make_buffer --thread TID --min-alloc 4K
memlive record -o leak.mlvr --keep-last 10m --save-on 'rss>2G' --save-on crash -- cmd
memlive replay out.mlvr [child.mlvr ...]
memlive repair out.mlvr
memlive export out.mlvr --format html|cast
memlive export out.mlvr --format pprof|chrome|csv|jsonl [--at SECONDS | --range T1..T2]
```

`memlive record` records until the process ends, for `--duration`, or
until Ctrl-C. A program it started after `--` ends when recording stops. It
prints what it records, then its progress every ten seconds, and at the end
what the program left in its heap (see [Leaks at the end of a
run](#leaks-at-the-end-of-a-run)). It fails with an exit status that says so
when the recording could not be finished.

Durations are a number of seconds, or a number with `ms`, `s`, `m` or `h`
(`500ms`, `90s`, `10m`). Sizes are a number of bytes, or a number with `K`,
`M`, `G` or `T` (powers of 1024).

**Levels.**

- **Full** (the default) keeps every event.
- **Snapshots** (`--level snapshots`) keeps a model of the program every
  `--every` (10 seconds by default) instead of every event, for programs
  watched for hours. A replay then steps from one snapshot to the next.
- **Filtered** (`--level filtered`) keeps only the heap blocks allocated
  through a function (`--site`, its name as `g` takes one), by a thread
  (`--thread`), or of a minimum size (`--min-alloc`), with their frees and
  everything else the program did.

**The flight recorder** (`--keep-last`) keeps only the latest minutes, and
writes a recording only when something worth keeping happens. `--save-on`
says what, and can be repeated:

| `--save-on` | Saves when |
|---|---|
| `rss>2G`, `heap>1G`, `site:NAME>100M` | resident memory, the heap, or one site goes above a limit |
| `mark`, `mark:LABEL` | the program sets a mark (see [Annotating your program](#annotating-your-program)) |
| `signal` | memlive receives `kill -USR1` |
| `crash`, `exit` | the program crashes, or ends |

Without `--save-on`, it saves on a crash or the signal. It saves the
minutes before and a few seconds after (`--after`, 5 seconds by default),
to the file of `-o`, then to `leak-2.mlvr` and so on for `-o leak.mlvr`, and
then keeps watching for the next time. Recording goes on while a save is
written; what fires meanwhile goes into the next one. The latest minutes
are kept in a hidden file next to the output (`.leak.mlvr.rolling-PID` for
`-o leak.mlvr`, with memlive's pid), removed at the end.

### Replay

With `-f`, each child's recording is named after the program's, with the
child's pid (`out-1234.mlvr`). `memlive replay` shows the recordings of a
program and its children together, on one clock, as they ran; `P` switches
between them.

- A recording ends with a summary of its timeline and of what each part
  touched, so that a replay opens at once and an address's history (`B`)
  reads only the parts that hold it.
- A recording whose memlive was killed, or whose file was cut short or
  damaged, still opens (see [A damaged recording](#a-damaged-recording)).
- A recording opens in the memlive that made it and in every later one, from
  format version 32 on. An older memlive refuses it, and so does any for a
  format before 32; they name the version and commit of memlive that wrote
  it.

### A damaged recording

A recording is written in chunks of a few thousand events, each with a
checksum. If memlive is killed, or the file cut short or damaged, every chunk
that is still whole is found, and a replay shows it:

- Where events are missing, the Events tab has a line that says how many, and
  up to when. What they did is unknown to the replay: a block freed among them
  looks live, and memory mapped among them is not on the map. The header says
  `INCOMPLETE` meanwhile. The next snapshot in the recording, seconds later
  in a busy program, was made with those events, and sets all of it right.
- The Stats tab lists each such place, and since when what was missed is known
  again.
- What came after the last whole chunk is lost. The status line says how much
  of the file could not be read.
- A recording begins with what it is of and in which format. If that is
  damaged, nothing can be read.

Such a recording takes longer to open, as every event is read again for the
timeline. `memlive repair` makes a whole one of it, which opens at once:

```
memlive repair out.mlvr                 # writes out-repaired.mlvr
memlive repair out.mlvr -o whole.mlvr
memlive repair out.mlvr --in-place      # in place of out.mlvr
```

It prints what was damaged and what is missing, from when to when; the new
recording says so too. The damaged one stays as it is, unless you ask for
`--in-place`. Nothing is written for a recording that is whole. One that a
memlive is still writing can be repaired into a new file, which then holds
what was there so far, but not in place.

A recording closed properly has an index, and opening it does not look at
every chunk. If one is damaged all the same, the replay says so when it comes
to it: `repair` leaves that chunk out and keeps the rest.

### What a recording holds

What memlive saw:

- when and where it was made: the kernel, the architecture and page size,
  and the memlive that recorded it;
- the program's pid, name and full command line;
- the paths of its mappings, which can name your home directory;
- the names of its threads, of its children and of the programs it
  executes;
- its marks' labels and its pools' names;
- the names of the functions in its call stacks;
- the text of memlive's warnings.

It holds memory contents only where `X` kept them, and never the program's
environment. A command line can carry a password or a token: look before
you share a recording, or send one made without them (see [Leaving out what
is yours](#leaving-out-what-is-yours)).

### Export

`memlive export` writes a recording for someone who has no memlive:

| Format | What it writes |
|---|---|
| `html` | a report in one page: how the program ended and what it leaked, memory over time, the allocation sites by live bytes and by growth with their call paths, the wrong frees, and what the recording lost |
| `cast` | the replay, drawn as the interface draws it, for a terminal |

and for other tools:

| Format | What it writes |
|---|---|
| `pprof` | the live heap per call stack; with `--range`, what was allocated in the window and how much of it is still live at its end. Frames carry their files, lines and inlined functions (`pprof -list FUNCTION` shows the bytes by line), and the files mapped, with their build IDs |
| `chrome` | counters, threads and marks over time, as JSON for Perfetto or `chrome://tracing` |
| `csv` | the mappings and the live blocks |
| `jsonl` | the events, one JSON object per line, for scripts |

`--at` gives the moment for `pprof` and `csv`, and the one whose sites a
report lists (the end by default), and `--range` the window for `pprof`,
`jsonl` and `cast`, in seconds from the start (`T1..T2`, `..T2` or `T1..`).
An export is written next to the recording, under its name with the format's
extension (`.html`, `.cast`, `.pb.gz`, `.json`, `.csv`, `.jsonl`), unless
`-o` names a file. `-o -` writes to standard output, for another program to
read (`pprof`, which is binary, only to a pipe or a file).

**A report** is a single file that loads nothing and runs nothing: it opens
from disk, from a mail or from a bug tracker, in a browser without a network
too. Its figures are those a replay shows. What the recording lost comes
before anything those losses make doubtful.

**A cast** is in asciinema's format: `asciinema play out.cast` shows it in a
terminal, and `agg out.cast out.gif` makes a picture that moves. It plays as
fast as it was recorded, or faster if that would take more than a minute.

| Option | |
|---|---|
| `--size 120x44` | the terminal it is drawn for, in columns and rows |
| `--speed N` | how many times faster than recorded it plays |
| `--range T1..T2` | the part of the recording it plays |
| `--tab sites` | the tab it shows (the map by default) |
| `--color site` | what the map's colors mean, as `c` changes it |

#### Leaving out what is yours

`--redact` leaves out of any export what tells of the person who recorded
and not of the program's memory:

- the program's arguments: only its name stays of the command line;
- the names of home directories, wherever a path is written: `/home/NAME`,
  `/Users/NAME`, `/root` and your own become `~`. A name with a space in it
  is only recognized as your own: of anyone else's, what follows the space
  stays;
- the labels of marks, which become `mark` (those memlive numbered stay);
- memory contents kept with `X`.

The names of programs, threads, functions, files and pools stay, as do the
kernel's version and the times: without them an export would say nothing.
Look at them before you send it.

`--format recording --redact` writes such a recording, to
`out-redacted.mlvr`, which memlive replays and exports as any other.

### Ending

Stopped by SIGTERM or by its terminal closing, memlive ends as when you
quit: recordings are finished, and a program it started is ended. Under
`nohup`, `memlive record` goes on when its terminal closes.

Stopped so, or by Ctrl-C, while `run` or `record` still prepares the
program it was given, memlive never starts it and records nothing: it
says "interrupted before NAME was started", in the log of `--log` too.

## Core files

A core file holds a program's memory, its threads and their registers as
they were at one moment. The kernel writes one when a signal ends a
program, and gdb's `gcore` writes one of a program that runs on.

```
memlive core core.1234
```

shows it as a session that does not change. It needs no root, and neither
the program nor gdb.

**What happened comes first.** In the timeline's place, a panel says which
signal ended the program, the address it names and what that means, which
thread got it, the code that thread was in, and what had called that, with
files and lines where the program has debug information. Where a library
ended the program, its own functions are counted, and the one the program had
called is named, then the program's:

```
SIGABRT (6) ended the program: "free(): double free detected in tcache 2"
called by 7 functions of libc.so.6 ← tcache_double_free_verify ← boom crash.c:24 ← worker crash.c:28 ← …
```

The words in quotes are glibc's own. It leaves them in the program's memory
when malloc finds its heap damaged, an assertion fails, or a function notices
that it would write past the end of what it was given.

The map starts at the signal's address if memory is mapped there. Nothing is at
a null or wild pointer: the map then starts at the thread's stack, which
holds the variables and callers that led to it (`x` shows the bytes). `E`
goes back there.

**What works as on a live program:**

- the map by kind, permissions, backing object, arena and block size;
- the hex view, with `f` to follow a pointer;
- `/`, also for contents: in all that the file holds, saying how much of the
  program's memory it lacks;
- the heap: memlive walks it once, as it opens the file, for the blocks on
  the map and the Stats and Malloc tabs;
- who points at a block (`p`) and the leak scan (`R`);
- `g`, for addresses, mappings and functions;
- `S`, which saves the screen as a picture, to show the crash to others
  (a report and a cast are made from a recording, not from a core file).

**The Threads tab** lists every thread, the one that got the signal first,
with the function it was in and the first of the program's own that had
called it. Below are the call stack and the registers of the thread
selected, with what those point to.

- The stack has a row for each function, inlined ones too, numbered as gdb
  numbers them, with the place in the program or library (`libc.so.6+0x9cf2`,
  as `addr2line` takes it), the instruction's address, and the size of its
  frame. The program's first own function is bold, those of the C and C++
  libraries are dim. A recursion is one row with its rounds
  (`2031 × parse_list json.c:80`), so what led to a full stack is in sight.
  *a signal* stands where the kernel had called a handler for one.
- `l` goes into the stack, `j` and `k` choose a function, Enter shows its
  frame on the map, `h` goes back. Where the terminal has no room for both,
  `r` shows the registers in the stack's place.
- On a stack, the inspector says whose frame the cursor is in, on the map and
  in the hex view, and whether its return address is there. On a narrow
  terminal the lines under the map name the function.

The stacks are exact, not guessed: memlive follows them with the unwind
information that compilers put into programs and libraries, through signal
handlers and from a call of a bad pointer too. Where that or a part of the
stack is missing, the stack ends with the reason, such as a library that was
replaced since, and the panel's line of callers with a `?`.

**What no core file says**, memlive does not show: which pages were in RAM,
the names of the threads but for the main one, which code allocated a
block, and when anything happened. The keys that need it say why they do
nothing. Three things are shown as they are known:

- **Permissions** have three letters, as no core file tells shared from
  private, and `?` stands for one the file does not tell. gdb marks all it
  writes readable, and leaves code out: the permissions of a program's or
  library's part are then those its own file asks for, which the inspector
  says ("from its file's headers").
- **Contents that are not known** are drawn `??`, and the inspector and the
  hex view say why. Core files leave out the code and constants of programs
  and libraries, and memlive reads those from the files themselves, as the
  next part says.
- **Addresses** where a file of gdb's lists no mapping are called *unlisted*,
  not unmapped: gdb leaves out the kernel's own pages (`[vvar]`) and memory
  the program marked not to be dumped, without a word.

**The program's and libraries' files** hold the code, the names of functions
and the unwind information. memlive looks for them at the paths they had, and
beside the core file, and takes only the very ones: with the build ID and the
program headers that the core file holds. After an upgrade, or on another
machine, name the directories that have them:

```
memlive core core.1234 --files ~/build --files ~/rootfs
```

A file can be right in such a directory, by its name or the shorter one that
programs ask for it by (`libz.so.1` for `libz.so.1.3.1`), or under the path it
had, as in a copy of that machine's file system. These directories come before
the paths: a copy of the same build that was not stripped is the very file too,
and names functions and lines that the installed one cannot. Debug files are
looked for in them too, by name (`prog.debug`), by build ID (`.build-id`), and
as under `/usr/lib/debug`. Where a file is not here, or is another, the panel
and Help say so, and what needs it stays unknown.

**Where core files come from:**

| | |
|---|---|
| `ulimit -c unlimited`, then run the program | the kernel writes the file that `/proc/sys/kernel/core_pattern` names, `core` in most cases, unless that pipes it to a program, as below |
| `coredumpctl dump -o core` | the latest crash systemd kept; a PID or a program's name picks another |
| `apport-unpack REPORT DIR` | Ubuntu's crash reports, in `/var/crash`: the core file is `DIR/CoreDump` |
| `gcore -o core PID` | a running program, which goes on afterwards: gdb writes `core.PID` |

**A file can lack more.** The panel and Help say so:

- One cut short, by `ulimit -c` or a full disk, opens with what it has.
- gdb gives up on a mapping at the first page it cannot read, and leaves
  zeros for the rest. With glibc 2.42 and later on Linux 6.13 and later,
  that loses the stacks of all threads but the main one, which share
  mappings with guard pages in them. memlive shows them as not known. The
  kernel's own core files have them.
- A leak scan names the memory it could not read: a block may be pointed at
  from there.

A compressed file is refused with the command that unpacks it, and one of
another kind of machine, or of a 32-bit program, by name.

## Options and environment

### What is collected, and what it costs

These apply to `attach`, `top`, `run`, `record` and `serve`:

| Option | Effect |
|---|---|
| `--via auto\|ebpf\|poll` | how changes to the address space are followed |
| `--alloc-via auto\|agent\|uprobes` | which tracer sees the allocations: the preload agent or eBPF uprobes |
| `--alloc state` | keep only the set of live blocks, read once a second, with no history in between: for programs that allocate millions of times a second (eBPF only). `--alloc off` traces no allocations. |
| `--min-alloc 4K` | leave out smaller allocations: uprobes leave them out, while the agent reports every call (memlive says so), which `record --level filtered` then leaves out of the recording |
| `--frames N` | how many frames of each call stack the preload agent keeps (16; 1 to 64); see [Call stacks](#call-stacks) |
| `--hz N` | how many times a second the mapping list is read (10; 1 to 100) |
| `--smaps-every N` | every how many seconds each mapping's RSS, PSS and swap are read (2) |
| `--no-smaps`, `--no-pages` | leave out those figures, and the page scans |
| `--no-heap-walk` | skip the heap walk when attaching |
| `--no-leak-scan` | do not hold the program at its exit to look for leaks; see [Leaks at the end of a run](#leaks-at-the-end-of-a-run) |
| `--debuginfod[=URL]` (and `core`) | fetch the debug files that name the functions of stripped programs; see [Names of functions](#names-of-functions) |

### What a session keeps, and its children

Each command takes only the options it uses, and a misplaced one is refused
with where it belongs:

| Option | Effect | Commands |
|---|---|---|
| `-f` | follow child processes | `attach`, `top`, `run`, `serve` |
| `--record FILE`, `--no-dvr`, `--rewind-limit SIZE` | see [Recording](#recording-replay-and-export) | `attach`, `top`, `run` (and `view`) |
| `--log FILE` | append every message of the session to a file, with its time and process | `attach`, `top`, `run`, `record` |

### Allocation sites

A block's site is the first function on its call stack that is not part of
allocating: not malloc and its family, not `operator new`, not the C++
standard library, not Rust's `alloc` crate. A program that allocates
through a wrapper of its own (`xmalloc`, `g_malloc`, `PyMem_Malloc`) shows
every block as the wrapper's. `--site-skip PREFIX` counts the functions
whose names begin with PREFIX as part of allocating too, so the wrapper's
callers become the sites:

```
memlive run --site-skip xmalloc --site-skip xstrdup -- ./prog
```

- Repeat it for several prefixes. A name is compared from where its
  qualified name starts: `--site-skip Arena::` takes `Node*
  Arena::make<Node>()`, whose return type comes first, and `alloc::`
  takes Rust's `<alloc::vec::Vec<u8> as Clone>::clone`.
- It also names the code that made a mapping, in the Mappings tab and the
  inspector.
- `attach`, `top`, `run`, `view`, `replay` and `export` take it, and
  `record` for its `--save-on site:` triggers and for the report as it
  ends. `serve` does not: its viewers tell the sites.
- A recording keeps the names of the call stacks, not the option: give it
  to `replay` and `export` again, with the same or other prefixes. Help's
  first page lists the prefixes in use.

With debug information, the site is chosen among the functions the
compiler inlined too. A helper of the program inlined into its caller is
a site of its own, while the standard library's inlined code is passed
over, by its name or by its file (`/include/c++/`, Rust's library). Two
allocations in one function make one site, as in pprof. `L` in the Sites
tab splits every site by line (`build tree.cc:57`) for the map's colors,
solo, the Sites tab, its call paths and the leak scan, and `L` again
joins them. The growth curves stay by function. The recording keeps the
lines, so a replay shows them on a machine without the program.

### For a program memlive starts with the agent

These apply to `run`, `record` and `serve`:

| Option | Effect |
|---|---|
| `--on-full drop` | when a thread's ring to memlive is full, drop and count its calls; the heap view may then be wrong. By default the program waits until memlive has read them, which loses nothing. |
| `--unwind fp` | walk call stacks by frame pointers alone (see [Call stacks](#call-stacks)) |
| `--no-free-stacks` | leave out the call stack of each free. It saves about a tenth of what the agent costs, but a double free then has only one stack. |
| `--program-output FILE` (`run`, `record`) | send the program's output to a file, which is appended to, or to a terminal, `/dev/null` or a named pipe. `run` takes no `-o`, which names a recording in `record`: it is refused with these two options named |

### Environment variables

| Variable | Effect |
|---|---|
| `MEMLIVE_GRAPHICS=off` | draw the minimap in braille, never as an image |
| `MEMLIVE_NO_MOUSE=1` | leave the mouse to the terminal (any value does) |
| `MEMLIVE_DEBUGINFOD=1` | as `--debuginfod` with every command that takes it, or with the servers given in place of `1`. sudo drops the variable: give the option there |
| `MEMLIVE_REORDER_MS` | how long events are held to put the threads' events in order (60 ms). A machine that stalls threads for longer, an emulated one for example, delivers some late, and the model then counts frees of blocks it never saw allocated. `MEMLIVE_REORDER_MS=200` holds them longer, at the cost of showing them later. |
| `COLORTERM=truecolor` (or `24bit`) | 24-bit color; otherwise the nearest of 256 colors |
| `MEMLIVE_NO_EBPF=1` | when building: leave the eBPF programs out |
| `MEMLIVE_REQUIRE_EBPF=1` | when building: fail, saying why, rather than leave the eBPF programs or the preload agent out |

## Annotating your program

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
site mode, and its blocks appear in the inspector and in biographies. Each
mark goes on the timeline, and can trigger a flight recording
(`--save-on mark:LABEL`). Names and labels are copied up to 64 bytes.

Nothing needs to be linked:

- In a program memlive starts, the preload agent provides the functions
  the macros call.
- Otherwise those functions are null, and each macro costs a test of a null
  pointer.
- When attaching as root, memlive places probes on the macros (USDT
  probes, a `nop` each). Defining `MEMLIVE_NO_USDT` leaves the probes out.

## Troubleshooting

`memlive doctor PID` says what memlive can see of a process, and the Help
tab (`?`) of a session lists what it lost and why. Common cases:

- **`sudo: memlive: command not found`.** Install it in a directory of
  sudo's `PATH` (see [Building and installing](#building-and-installing)),
  or run it by its path.
- **No allocations without root.** `attach` traces allocations only as
  root; start the program with `memlive run` instead. Under `run`,
  memlive says why when it cannot trace them:
  - a statically linked program has no dynamic loader to load the agent;
  - a setuid or setgid program's loader ignores `LD_PRELOAD`;
  - a malloc linked into the program's executable bypasses the agent.

  As root, uprobes trace static programs and a malloc linked in.
- **No eBPF as root.** `sudo memlive doctor` says whether this memlive was
  built with its eBPF programs, whether kernel lockdown blocks them, and
  whether the kernel accepts them.
- **The hex view, a search for contents, a heap walk or a pointer scan is
  refused.** Reading a program's memory needs the kernel's permission to
  trace it (see `ptrace_scope` under [Requirements](#requirements-in-detail)).
  A heap walk, a pointer scan or a copy with `X` also stops its threads.
  A debugger or strace already tracing them prevents that, since a thread
  can have only one tracer.
- **Part of the heap is not walked.** The walk when attaching has 100 ms;
  `A` walks the whole heap.
- **Losses, or frees of unknown blocks, on a slow machine.** See
  `MEMLIVE_REORDER_MS` under [Environment
  variables](#environment-variables). By default the program waits rather
  than lose calls (`--on-full`).
- **The kernel skipped runs of memlive's eBPF programs.** The kernel runs
  no tracepoint program on a processor while another eBPF program runs
  there, or while a system call uses an eBPF map there. Another tracing or
  monitoring tool may do that, and so does `--alloc state` as it reads the
  live blocks. Changes the program made meanwhile to its mappings and
  threads may be missing until the next comparison with `/proc` finds them.
  Allocations are not affected.
- **Allocations untraced after a thread ended.** memlive puts its uprobes
  on every thread of the program through the kernel's tracefs, so that
  they trace while any thread runs. Without tracefs, it ties them to one
  thread, and the kernel removes them once that thread ends, which memlive
  then says. Mount tracefs (`sudo mount -t tracefs nodev
  /sys/kernel/tracing`) to avoid it.
- **A recording is refused.** It was written by a memlive newer than this
  one, or before format version 32, the oldest that is read. The message
  names the one that wrote it (version and commit): replay it with that, or
  with a later one if this one is older.
- **Frames are addresses, or have no lines.** The file they are in was
  stripped: `memlive doctor PID` names it, with its build ID, and `--debuginfod`
  fetches its debug file (see [Names of functions](#names-of-functions)).
- **The mouse does nothing in tmux.** Add `set -g mouse on` to your tmux
  configuration.
- **`y` says that it copied, and a paste brings nothing.** Some terminals
  take no text from a program, or only once a setting allows it. tmux passes
  it on from version 3.2 if memlive runs on the same machine; an older one, or
  one that memlive writes to over ssh, needs `set -s set-clipboard on` in its
  configuration.
