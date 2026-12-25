# memlive manual

The [README](README.md) gets you started. This manual covers everything else:
all commands, keys and options, what each view shows, where the data comes from,
and what to do if something is missing.

`memlive COMMAND --help` lists all options of a command and their defaults. In a
running session, the Help tab (`?`) lists all keys.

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

**Kernel and architecture.** Linux on x86-64 or arm64 (aarch64), with glibc.
memlive needs a kernel with 4 KiB pages. On a kernel with 16 or 64 KiB pages it
cannot watch programs, but it can still replay recordings.

**Reading a program's memory.** The hex view, the search for contents, heap
walks and pointer scans read the memory of the program. The kernel only allows
this if memlive may trace the program, which depends on
`kernel.yama.ptrace_scope`:

| `ptrace_scope` | What memlive may read without root |
|---|---|
| 0 | all your processes |
| 1 (the default on Ubuntu) | programs that memlive started |
| 3 | nothing, not even as root |

In a container, root also needs `CAP_SYS_PTRACE`. eBPF does not work if memlive
itself runs in a container (or in LXC or WSL 2), because the kernel's process IDs are
different there. memlive then reads `/proc`, and the agent still traces allocations.
To use eBPF, run memlive outside of the container, or start the container with the
process IDs of the machine (`--pid=host` in Docker and Podman). In WSL 2, neither is
possible.

**Tracing with eBPF, as root.** This needs a memlive that was built with its eBPF
programs. Kernel lockdown must not be at its highest level, `confidentiality`. The
kernel also needs uprobes, which memlive uses to trace malloc where its agent doesn't
work. memlive is tested on Linux 6.6, 6.12 and 7.0.

Many distributions turn lockdown on with Secure Boot, at its lower level, `integrity`.
One thing is missing then: if memlive has to use uprobes on a program with jemalloc,
tcmalloc or mimalloc, it doesn't trace the memory that the program allocates with C++'s
`new`, because an exception from `new` would end the program. memlive tells you when it
leaves this memory out. `--alloc-via uprobes` traces it all the same. The same holds on
arm64 processors that sign return addresses (pointer authentication), on a kernel that
was built without BTF, and for a program that was linked with its own copy of the C++
library (`-static-libstdc++`) and then stripped.

Linux 6.11, 6.12 before 6.12.14 and 6.13 before 6.13.3 have an error: they end a
program with a seccomp filter, as in a container, if memlive puts uprobes on it.
memlive tests for this error, and then doesn't trace the allocations of such a
program.

**Newer kernels can do more.** On Linux 6.7 and later, memlive finds out faster
which pages are in RAM, and on 6.11 and later it looks up mappings faster. To
show recent accesses, memlive needs root, and a kernel with idle page tracking, which
the kernels of Debian, Alpine and WSL 2 don't have. To show recent writes, the kernel
needs soft-dirty bits, which arm64 kernels don't have so far. If memlive cannot show one
of them, `c` passes it over.

**The views of the allocator** (heap walk, arenas, free chunks) work with glibc
2.30 to 2.44. Mappings, pages and threads work with any program. Of a 32-bit program,
memlive only shows these and the contents of its memory, not its allocations.

**The terminal** needs 256 colors and a font with braille and block characters.
memlive uses 24-bit color if `COLORTERM` says that the terminal supports it.

`memlive doctor` checks what your kernel can do. With `sudo`, it also tries to
load the eBPF programs.

**To build memlive, you need:**

- Rust 1.98 or later (stable).
- A C compiler, gcc or clang. Rust uses it to link, and it builds the zstd and xz
  libraries that memlive includes.
- For the eBPF programs: the nightly toolchain from
  `crates/mlv-ebpf/rust-toolchain.toml` with `rust-src`, and `bpf-linker`.
  [crates/mlv-ebpf/README.md](crates/mlv-ebpf/README.md) explains how to install
  them. Without them, the build prints a warning, and memlive reads `/proc`
  instead, also as root. `MEMLIVE_NO_EBPF=1` leaves the eBPF programs out on
  purpose. `MEMLIVE_REQUIRE_EBPF=1` makes the build fail if it cannot build the
  eBPF programs or the agent.
- To build for ARM on an x86-64 machine: `gcc-aarch64-linux-gnu` and Rust's
  `aarch64-unknown-linux-gnu` target (see below).

## Building and installing

```
cargo build --release
sudo install -m 755 target/release/memlive /usr/local/bin/
```

The first command builds `target/release/memlive`. The agent and the eBPF
programs are inside this one file, so you can copy it to other machines with the
same architecture, also if their system is older than yours. The file needs glibc
2.34 or later, as in Ubuntu 22.04, Debian 12, RHEL 9, Amazon Linux 2023, Fedora 35
or any later version of them. For an older system, build memlive there.

The second command installs it. This is useful for `sudo`, which usually only
looks in a fixed list of system directories (its `secure_path`). If you don't
install memlive, use its path: `sudo ./target/release/memlive`.

**For ARM.** On an ARM machine, the same `cargo build` works. To build for ARM on
an x86-64 machine, install `gcc-aarch64-linux-gnu` from Debian or Ubuntu, then
run:

```
rustup target add aarch64-unknown-linux-gnu
cargo build --release --target aarch64-unknown-linux-gnu
```

This builds `target/aarch64-unknown-linux-gnu/release/memlive`, with its agent
and eBPF programs. Two things are different on ARM:

- memlive cannot show recent writes, because arm64 kernels don't have soft-dirty
  bits so far. `memlive doctor` tells you whether your kernel has them.
- Some ARM kernels use pages of 16 or 64 KiB. memlive cannot watch programs
  there.

**Only the viewer.**

```
cargo build --release --no-default-features
```

This builds memlive without the parts that watch programs. Only `view`, `replay`,
`repair` and `export` are left. Use it to look at recordings on another system.
It also builds for macOS, but nobody has tested it on a real Mac yet. In this
build, `g` finds addresses and mappings, but no functions, because memlive reads
their names from the program's files. On machines other than x86-64 and arm64,
only this build works.

## Commands

| Command | What it does |
|---|---|
| `demo [LESSON]` | Teaches you memlive step by step, with small example programs (see [The guided tour](#the-guided-tour-demo)). |
| `attach PID` | Watches a running process. Without a PID, you can pick one from the list that `top` shows. |
| `attach NAME` | Watches the process whose program or program file has this name, for example `firefox`. If there is none, an argument with this name counts, for example the script in `python3 server.py`. If several processes match, or if the name is only a part of a command line, you can pick the process from a list. As root, memlive looks at the processes of all users. |
| `top` | Lists your processes (or all processes, as root) with their memory and how much it grew in the last ten seconds. `s` sorts by memory or by growth, `/` filters the list, Enter watches the selected process. |
| `show PID`, `show NAME` | Prints the map of a process once, with its main figures, and ends (see [The map in the shell](#the-map-in-the-shell-show)). |
| `ram` | Shows the RAM of the whole computer, with a color for each of the programs that use the most of it. Enter watches the program that has the most of the cell under the cursor. This needs root (see [The RAM of the computer](#the-ram-of-the-computer)). |
| `run -- CMD ARGS` | Starts a program and watches it from the beginning. The program gets no input, and what it prints is thrown away unless you use `--program-output FILE`. When you quit memlive, the program ends, but not the processes that it started. To start it again, press Ctrl+R (see [Starting the program again](#starting-the-program-again-ctrlr)). |
| `record` | Records without the interface (see [Recording](#recording-replay-and-export)). |
| `serve PID`, `serve CMD ARGS` | Collects data for a viewer in another terminal (see [serve and view](#serve-and-view)). |
| `view` | Shows what `serve` collects. If several `serve` are running, use `view SOCKET`. |
| `view -- COMMAND` | Shows a program on another machine or in a container, for example through ssh (see [A program on another machine](#a-program-on-another-machine)). |
| `replay RECORDING...` | Opens recordings and plays them. |
| `repair RECORDING` | Repairs a damaged recording (see [A damaged recording](#a-damaged-recording)). |
| `export RECORDING --format FORMAT` | Turns a recording into a report or a terminal video, or exports it for other tools (see [Export](#export)). |
| `core FILE` | Opens a core file, the memory of a program that crashed (see [Core files](#core-files)). |
| `doctor [PID]` | Checks what memlive can do on this machine. With a PID, it checks whether memlive can watch that process, and how it would trace its allocations as root, or why it can't. As root, it also loads the eBPF programs and measures what it costs to trace an allocation. |
| `completions SHELL` | Prints what bash, zsh or fish needs to complete memlive's commands with the Tab key (see [The Tab key](#the-tab-key)). |

### The Tab key

The Tab key can complete memlive's commands and options, the names of your
processes and the names of recordings. To turn it on, add the line for your
shell to its settings, and open a new terminal:

```
source <(memlive completions bash)     # bash: in ~/.bashrc
source <(memlive completions zsh)      # zsh: at the end of ~/.zshrc
memlive completions fish | source      # fish: in ~/.config/fish/config.fish
```

If memlive is not installed, use its path in this line. You don't need to change
the line when you update memlive.

Then type `memlive attach fir`, for example, and press Tab. You get the names of
your processes that start with `fir`. If you type a digit first, you get process
IDs instead. zsh and fish also show the command line of each process, and how much
memory it has in RAM. After `replay`, `export` and `repair`, Tab completes
recordings. After `run --`, it completes programs and their arguments, as usual
in your shell.

After `sudo`, you get the processes of all users. In bash, this needs the package
`bash-completion`.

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
| `threshold` | Which blocks malloc puts in the heap, and which get their own mapping |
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

The example program is built into memlive. memlive writes it to a directory of
its own and deletes it when you quit. It uses the first of these places that
allows programs to run: your runtime directory (`/run/user/UID`), the temporary
directory, your home directory.

### The map in the shell (show)

`memlive show firefox` prints the map of a process once, and ends. This is good
for a quick look, or to show someone the memory of a program. You see:

- which process it is, how much memory it has in RAM, and how long it has been
  running
- the whole address space with its gaps, as memlive shows it when it opens
- what the colors mean, how much of each kind of memory is in RAM, and a few more
  figures

The picture is as wide as your terminal. It fits on it together with your command
and the next prompt, unless the terminal has very few rows. To draw it for another
size, use for example `--size 120x40`.

If you set `MEMLIVE_CELL_SCALE` (see [Larger cells](#larger-cells)), the printed
cells are that large too. Each of them stands for more memory then, so that all of
the map is there. If the picture is higher than your terminal, scroll up to see its
beginning.

memlive only looks at the process: it doesn't stop it, and loads nothing into it.
For your own processes, you don't need root. The command takes about 5 ms for a
small program, and 0.1 s for one with 20,000 mappings. Each GiB in RAM adds about
20 ms.

- **By name.** `show` finds a process by its name as `attach` does, but has no list
  to pick from. If several processes match, it prints them with their IDs and their
  memory in RAM, and ends with status 1.
- **Without color.** In a pipe or a file, the map has letters in place of colors.
  Each kind of memory has its own letter, and the legend lists them. For code,
  `CC` is a cell that is all in RAM, `Cc` one with a part in RAM, and `cc` one with
  nothing in RAM. `C·` is a cell of which less than half is mapped. On a terminal,
  you get letters with `--color never`, or if the variable `NO_COLOR` is set.
- **Color in a pipe.** `--color always` keeps the colors, for example for `less -R`.
- **Again and again.** `watch memlive show firefox` prints the map every two
  seconds. For color, use `watch -c memlive show --color always firefox`. Many
  versions of `watch` know only 16 colors. memlive then uses the closest ones, so
  some kinds of memory look the same, for example data and malloc arenas.

Before you show the picture to others, look at its first line: the arguments of a
program can hold private data.

### serve and view

`memlive serve` collects the data and `memlive view` shows it. This is useful in
two cases:

- **You want to watch a process as root, but not run the interface as root.**
  Start `sudo memlive serve PID`. Then run `memlive view` as yourself in
  another terminal. You can also give the process with `-p PID`. Write the
  options of `serve` before the PID or the program: everything after the name of
  a program belongs to that program.
- **The program is interactive**, such as a shell or Python. `memlive serve CMD
  ARGS` starts it in this terminal, and `memlive view` shows it in another one.
  You don't need sudo for this. The program starts when the first viewer
  connects.

`serve` creates its socket, `memlive-PID.sock`, in your runtime directory
(`/run/user/UID`) or in the temporary directory. `memlive view` looks for it there,
and only uses a socket that belongs to you or to root. If there are several,
`memlive view` lists them, and you run it again with the one that you want:
`memlive view SOCKET`. You also need this form if you chose another place with
`serve --socket PATH`. `serve` prints the whole command when it starts.

- Up to eight viewers can connect, also at the same time. A viewer that connects
  later starts with the current state of the program.
- When the last viewer quits, `serve` ends too. If it started the program, it
  stops it. With `--stay`, it keeps running until you press Ctrl-C, and a viewer
  can connect again.
- If you stop `serve` before a viewer connects, the program never starts. If you
  watch a running process and it ends before that, `serve` ends too.
- Only one `serve` can use a socket. A second one with the same `--socket` stops
  with an error, and the first one keeps running.
- Both sides need the same version of memlive. If the versions differ, the viewer
  tells you and quits before memlive has done anything to the program.
- With `-f`, the viewers also show the child processes.
- `memlive view --record FILE` records what a viewer shows.

### A program on another machine

`memlive view -- COMMAND` runs a command that starts `memlive serve --stdio`
somewhere else, and shows what it collects. With ssh, this can be another
machine:

```
memlive view -- ssh HOST memlive serve --stdio PID             # one of your processes there
memlive view -- ssh HOST sudo -n memlive serve --stdio PID     # any process there, with its allocations
memlive view -- ssh HOST memlive serve --stdio -- CMD ARGS     # start a program there
```

memlive must be installed on both machines, in the same version. You don't have
to open a port: the two sides talk through the ssh connection itself.

- **Passwords.** If ssh needs a password or asks about a host key, it does so
  before the interface starts. Messages from ssh, and from memlive on the other
  side, are printed until then. Later messages are printed after you quit.
- **Options.** Options before `--` are for the viewer: `--record FILE` saves the
  recording on your machine. Options after `serve --stdio` are for the other
  side, such as `-f`, `--min-alloc SIZE` and the others in
  [Options](#options-and-environment).
- **Quoting.** memlive runs COMMAND without a shell, but ssh passes it to your
  shell on the other side. If that shell must not split or expand an argument,
  quote it twice: `-- ./prog "'two words'"`.
- **A program that you start there** gets no input, and what it prints is thrown
  away. To keep it, write `--program-output FILE` after `--stdio`: the file is
  created on the other machine.
- **The end.** When you quit, memlive on the other side ends too, together with
  the program if memlive started it. The same happens if the connection breaks.
  The viewer then tells you why, and you can still look at what it has seen and
  save it. If the network just disappears, ssh only notices it if you tell it to
  check: `ssh -o ServerAliveInterval=15`.
- **Slow connections** don't lose anything. If the program produces data faster
  than the connection can send it, the program has to wait, and the header shows
  how late the data is. For example, 80 000 allocations and frees per second need
  about 1.5 MB/s, or a quarter less with `ssh -C`. To send less, leave out small
  allocations with `--min-alloc SIZE` after `--stdio`. The keys always react at
  once.

This also works with other programs that pass on standard input and output:

```
memlive view -- podman exec -i NAME memlive serve --stdio 1       # or docker
memlive view -- kubectl exec -i POD -- memlive serve --stdio 1
memlive view -- sudo memlive serve --stdio PID                    # on this machine
```

memlive must be installed in the container, and the process IDs are those inside
the container. Don't use the option `-t` of these commands: it creates a terminal
that changes the data on its way, so `serve --stdio` refuses to run in one.

`serve --stdio` only has one viewer, and ends when that viewer quits. If you need
several viewers, or want to disconnect and come back, forward a socket with ssh
instead. Start `memlive serve --stay PID` on the other machine. It prints the
path of its socket. Then run this on your machine:

```
ssh -N -o StreamLocalBindUnlink=yes \
    -L /run/user/1000/there.sock:/run/user/1000/memlive-PID.sock HOST
memlive view /run/user/1000/there.sock
```

ssh does not delete the socket on your machine when it ends. The option
`StreamLocalBindUnlink` makes ssh replace it the next time.

#### Root on the other machine

Without root, memlive can do the same on the other machine as on yours (see
[With or without root](#with-or-without-root)). To start a program there, you
don't need root.

To watch any process there, memlive has to run as root, and sudo cannot ask for
a password because it has no terminal. There are two ways:

- **Log in as root**, if the machine allows it: `memlive view -- ssh root@HOST
  memlive serve --stdio PID`.
- **Use a small script that only accepts a process ID**, and allow it in sudo.
  Save this as `/usr/local/sbin/memlive-pid`. The script and memlive must belong
  to root, and nobody else may be able to change them (mode 755):

  ```
  #!/bin/sh
  case $1 in ''|*[!0-9]*) echo "usage: memlive-pid PID" >&2; exit 2 ;; esac
  exec /usr/local/bin/memlive serve --stdio "$1"
  ```

  Then run `visudo -f /etc/sudoers.d/memlive` and allow the script for a user:

  ```
  alice ALL=(root) NOPASSWD: /usr/local/sbin/memlive-pid
  ```

  Now this works: `memlive view -- ssh HOST sudo -n
  /usr/local/sbin/memlive-pid PID`.

Don't allow `memlive` itself in sudo this way, unless the user may be root on
that machine anyway: with `--as-root`, memlive starts programs that run as root.
Also remember that anyone who may run the script can read the memory of every
process there (see [SECURITY.md](SECURITY.md#through-ssh-or-into-a-container)).
Giving capabilities to the memlive file (`setcap`) is not a replacement for sudo:
memlive could then read the memory maps of all processes, but it could not trace
anything.

## The screen

From top to bottom:

- **The header.** It shows:
  - the process, and how memlive watches it (`run`, `attach`, or `child of` and
    the ID of its parent);
  - the moment you are looking at: LIVE, PAUSED, PAST (with how far you are
    behind live) or REPLAY. If live data arrives two seconds late or more, for
    example over a slow connection, the header says how late. Once the program has
    ended, the header says how it ended, and that the figures are those at its end;
  - the size of a cell;
  - the memory in RAM (RSS), split into anonymous, file and shared memory, its
    peak, the swapped memory, the virtual size, and the numbers of mappings and
    threads. These are the kernel's figures for the whole process, so they
    include the memory that memlive's agent uses in it;
  - the color mode, where the data comes from, and what tracing costs the program
    for each call;
  - `drift`, with eBPF: every two seconds, memlive compares its map with `/proc`.
    Drift is the number of bytes that it had to correct so far. It stays at 0
    unless memlive missed a change;
  - at the right end, if there is room, what memlive itself uses: its CPU time as
    a share of one core, and its memory in RAM. In `memlive view`, this is what
    the viewer uses.
- **The tabs**, `1` to `7`: Map; Mappings; Sites (the code that allocates);
  Threads; Events (a log of all changes); Heap (how much memory malloc has, and
  how much of it is free); Help.
- **The map.** Each row starts with its address. The ruler above the map shows
  the offset of the columns, so the address of a cell is the address of its row
  plus the offset of its column. Long stretches with nothing to show are folded
  into one `┄` line (see [Mappings](#mappings)).
- **The inspector**, beside the map, describes the cell under the cursor: the
  [function or variable](#functions-and-variables) that is there, its mapping and
  file, its pages in RAM, its RSS and PSS, and its heap blocks with the call
  stacks that allocated them. The legend explains every color on the screen.
  Press `e` to open the full inspector with whole call stacks.
- **The timeline** shows the memory in RAM, the live heap and the events per
  second over the whole session, together with the marks. It stops when the program
  ends (`■`). If the computer sleeps, the timeline has no gap for that time, because
  memlive's clock stands still too.
- **The last line** shows the main keys of the current tab.

The Help tab (`?`) explains the colors and keys, and you can search it (see
[The help](#the-help-)). It starts with information about this session: where the
data comes from, what was lost, and all messages and warnings. If there are new
messages, the header shows how many: `⚠ 2`. Click on it to read them.

### Narrow and wide terminals

On a terminal with fewer than 90 columns, there is no inspector beside the map.
Two lines under the map replace it. They show the address of the cell under the
cursor, the function or variable that is there, its mapping, what the cell looks
like and what is in it. In the hex view, they describe the byte under the cursor.
The bottom border of the map is a short legend. It shows the most common colors
and the number of the others (`+4`). Press `e` to see the whole inspector and the
whole legend.

If a table has more columns than fit, the least useful ones are hidden. The
border under the table then shows their values for the selected row. If the table
has no selection, it lists the hidden columns. With fewer than 90 columns, file
names are shown without their directories, and the Events tab shows a range as its
start and size.

On a wide terminal, the legend moves from under the inspector into a column of
its own, from about 230 columns on (190 in the hex view). The number of cells in
a row is always a power of two. When the window becomes wide enough for twice as
many cells, for example at about 320 columns, there is less space left beside the
map, so the legend moves back under the inspector.

At some widths, such as 120 columns, the address of the kernel's `[vsyscall]`
page is shortened to `…fffff600000`. Its 16 digits would otherwise cost half of
the cells in every row.

### Only what is in RAM

Most of an address space is empty. On the map, the memory that a program really has
in RAM is often a few cells between long gaps. Press `U` to see only this memory,
without the gaps. `U` again shows the whole address space.

The cells are in groups by what their memory is used for: the heap, the heap of each
thread, what the allocator has elsewhere, the program with its libraries, stacks,
shared memory, files, other memory, and what memlive itself uses in the program. Left
of the cells is the name of each group, and right of them how much of it is in RAM.
All groups together are the program's RSS. If there are too many threads for the
screen, their heaps are one group.

Each cell still stands for one range of addresses, and everything else works as on
the map: the colors, the inspector, the mouse, search and the recording. So do the
ripples of `O`. If they reach blocks that are not in RAM, the inspector says how many,
and `U` shows them. The cursor keeps its address when you press `U`. When a heap
grows, it gets new rows at its end, and all other cells stay in their columns.

The rows of a group after its first one begin with the address of their first cell. If
the first row of a group is above the screen, the first row that you see has the name.

The line above the cells says what is not shown: memory that is mapped but not in
RAM, memory that is swapped out, and memory that memlive has not scanned yet. A group
that is too small to have a cell of its own is named there too. In a core file, `U`
shows only the memory whose contents are known.

### Larger cells

If the cells are too small for your eyes, press `*`: they become 2, 4 and then 8
times as wide and high as normal. `_` makes them smaller again. Each cell goes on
standing for as much memory as before, so fewer of them fit on the screen, and the
cell under the cursor stays under it. At least 2 rows of 8 cells must fit. The
largest cells need about 185 columns and 30 rows.

To start with larger cells every time, set `MEMLIVE_CELL_SCALE` to `2`, `4` or
`8` in your shell, for example with `export MEMLIVE_CELL_SCALE=2`. This also works
with sudo.

The text stays as large as the font of your terminal. Most terminals make the text
and the cells larger together with Ctrl and `+`.

## Keys

### Moving and zooming

| Key | |
|---|---|
| `h` `j` `k` `l`, arrows | move the cursor by one cell or row; with Shift, or with `H` `J` `K` `L`, by eight |
| PgUp, PgDn, Home, End | move by a page, or to the first or last row |
| `+` or Enter, `-` | zoom in or out ×4 at the cursor. Both stop at 2 MiB per cell (a huge page), 4 KiB (a page) and 16 B (malloc places blocks at multiples of 16 bytes). `+` does not go below 16 B |
| Backspace | go back to the previous zoom level |
| `z` | choose where the cursor goes when you zoom in: to the first data in the cell (a live block in the heap, a block of the site in solo mode, a lit block after `O`, mapped memory elsewhere), to the first mapped byte, or nowhere. The header shows the last two. After you go to an address with `g`, zooming in always goes to that address |
| `0`, `Z` | show the whole address space (with at least 4 KiB per cell), or fit the mapping under the cursor. If the program maps more memory later, the size of a cell follows after a second, and after ten seconds if it needs less. Memory that is mapped only for a moment changes nothing |
| `=` | set the size of a cell: a power of two from 1 byte to 64G |
| `*` `_` | make the cells larger or smaller on the screen, without changing how much memory each stands for: for eyes that need it (see [Larger cells](#larger-cells)) |
| `[` `]` | go to the previous or next mapping |
| `g` | go to a hex address, to a mapping, or to a function or variable of the program. If several functions or variables match, memlive goes to the best one first, and `n` and `N` go through them |

### What the map shows

| Key | |
|---|---|
| `c`, `C` | color the map by the next or previous of these: kind, permissions, mapped file, page state, recent writes, recent accesses, sharing, site, thread, arena, block age, block size |
| `o` | shades: the darker a cell, the less of it is in RAM |
| `f` | bars: their height shows how much of the cell is mapped (in the heap: how much of it is in live blocks) |
| `b` | outlines around mappings, and around blocks at 16 B per cell or less |
| `F` | flashes: cells that changed in the last second are brighter, and `▏▕` (in larger cells: an empty frame) marks memory that was just freed |
| `D` | dense mode: four times as many cells, but with colors only |
| `u` | true scale: draw unmapped and reserved memory at its real size instead of folding it |
| `U` | show only the memory that is in RAM, without the gaps between, or the whole address space again (see [Only what is in RAM](#only-what-is-in-ram)) |
| `#` | Hilbert layout: tiles of 8×8 cells, so that nearby addresses stay close together |
| `M` | a minimap of the whole address space |
| `r` | the RAM of the whole computer, and where the program's memory lies in it (see [The RAM of the computer](#the-ram-of-the-computer)). This needs root |
| `d` | set a baseline: memory that has grown since then is green, memory that has shrunk is orange. Press `d` again to end it |

### The heap and the contents of memory

| Key | |
|---|---|
| `e` | open the full inspector, with whole call stacks and more of the blocks and mappings in the cell. `j` `k` PgUp PgDn scroll, `h` `l` go to the previous or next cell, `e` or Esc closes it |
| `i` `I` | go to the next or previous block in the cell under the cursor. The inspector shows its call stack |
| `{` `}` | go to the previous or next traced block. In cells of 64 KiB or less, this goes through every block |
| `v` | select a range, such as an array or a row of blocks. The inspector adds up what is in it, `Z` fits it, `B` shows its history and `p` finds pointers into it. `v` or Esc ends the selection |
| `s` | solo: show only the blocks of one site, the one with the most memory in the cell under the cursor (or only the blocks of its thread, if you color by thread) |
| `/`, `n` `N` | search for blocks by size (`size 1K-4K`, `>1M`, `<64`), by thread (`tid N`), or by the name of a site, pool or mapping; go to the next or previous match |
| `/` with `"text"`, `x:de ad` or `=42` | search the contents of memory (see [Contents](#contents)) |
| `W` | walk the heap. This stops the program for at most a second |
| `A` | walk the whole heap, no matter how long the program is stopped |
| `B` | history: every recorded event that changed the cell under the cursor, or the selection |
| `O` | ripples: the blocks that this block points to light up, then the blocks that those point to, and so on (see [Where a block leads](#where-a-block-leads)) |
| `p` | find what points here, in memory and in registers (see [Pointers and leaks](#pointers-and-leaks)). This stops the program for at most a second |
| `R` | see which variables keep the memory alive, and which blocks leaked (see [What keeps the memory](#what-keeps-the-memory)). This stops the program for at most a second |
| `E` | go to the latest bad free, with the call stacks of both frees |
| `x` | hex view of the memory at the cursor |
| `X` | save the contents of memory to the recording, at a new mark |

### Time

| Key | |
|---|---|
| space | pause, or play |
| `,` `.` | step back or forward by one event of the program, and say what it was. Steps pass over what memlive itself recorded, such as its measurements |
| `<` `>` | go back or forward by one second |
| `(` `)` | play at half or double the speed |
| `^` `$` | go to the start of the recording, or to its end (in a live session: back to live) |
| `m` `'` | set a mark; go to the next one (marks of the program, every exec and the end of the program count too) |
| `w` | watch the cell under the cursor: playback stops when it changes |
| `T` | while paused, stop the timeline from growing |
| Ctrl+S | save the rewind buffer as a recording (see [The rewind buffer](#the-rewind-buffer)) |
| `t` | open the timeline in full screen: `h` `l` move its cursor, `+` `-` `0` zoom, `'` `"` go to the marks, Enter goes to that moment, `a` changes the scale of the curves, `t` or Esc closes it |

Pausing only stops what you see. memlive keeps recording, and the header shows
how far you are behind live.

### The hex view (`x`)

| Key | |
|---|---|
| `h` `j` `k` `l`, arrows | move by one byte or line |
| `H` `J` `K` `L`, Shift+arrows | move by 8 bytes or 8 lines |
| `f` or Enter | follow the pointer under the cursor; Backspace goes back |
| `g` | go to an address, a function or a variable |
| `[` `]`, `{` `}` | go to the previous or next mapping or block |
| `/`, `n` `N` | search for contents or for a block; go to the next or previous match |
| `B`, `p`, `w` | show the history of the block under the cursor, find what points into it, or watch it. If there is no block, they act on the line |
| `X` | save the contents on the screen to the recording, at a new mark |
| `x` or Esc | close the hex view |

The hex view stays open when you switch to another tab. If you go to an address
from there, such as a mapping, the stack of a thread or a match, the hex view
shows it.

Behind each byte of a live block is the color of the block, as on the map. It is
darker than on the map, so that you can read the digits. The headers that glibc
writes between the blocks are dimmed. If a value points into memory, it is
underlined in the color of what it points to.

The inspector shows the value under the cursor (least significant byte first) as
integers of 1, 2, 4 and 8 bytes, as a double and as a text. If it is a pointer,
the inspector and the line under the view also say what it points to: the block,
with its size, its site and the offset (`→ 0x… 24 B make_name +0x8`), or the
mapping.

### Tabs, and keys that work everywhere

| Key | |
|---|---|
| `1` to `7`, Tab, Shift+Tab | switch tabs (`?` opens Help too) |
| `s` (Mappings) | sort by address, size, RSS or swap; Enter shows the mapping on the map |
| `s` (Sites) | sort by live bytes, live blocks, allocations, temporary allocations, growth since the baseline, or growth rate, which puts the sites first that keep growing. Enter shows the site on the map, `l` and `h` open and close its call paths |
| `L` (Sites) | split the sites by line, if the program has debug information; press it again to join them |
| `↑` `↓` (Heap) | choose an arena, to see where its free chunks are; Enter shows the arena on the map |
| `f` (Events) | filter the events by kind, thread, address range or the cell under the cursor; Esc removes the filter |
| `P` | switch to the next process, with `-f` |
| `S` | save the screen as a picture |
| `y` | copy an address, a block, a call stack or a gdb command (see [Copying](#copying-y)) |
| Ctrl+R | start the program again, if you started it with `memlive run` (see [Starting the program again](#starting-the-program-again-ctrlr)) |
| Ctrl+L | draw the whole screen again, for example after another program wrote on it |
| Ctrl+U, Ctrl+W | in a prompt: delete everything, or the last word |
| Esc | close what is open, or go back to where you were (see [Going back](#going-back-esc)) |
| `q`, Ctrl+C | quit; this also ends a program that memlive started. In a prompt, Ctrl+C only closes the prompt |

In a list, `B`, `p`, `w` and `X` act on the selected row: on a mapping, on the
stack of a thread, on an arena, on a result of a scan, or on the block of a site
that has only one.

`S` saves the screen exactly as you see it, and asks for a file name. A `.svg`
file is a picture. A `.html` file is a page with the picture and its text, which
you can copy. Any browser can open both. memlive never overwrites a file. If the
hex view is open, the picture shows its bytes. If the screen lists leaked blocks
with the text in them, the picture shows that text. In both cases, the question
warns you about it. The picture does not show contents that were saved with `X`.

### Going back (Esc)

Many keys take you somewhere else. `R`, `p` and `B` open a list, Enter on a row shows
its memory on the map, `g` and `/` go to an address or to a match, `P` shows another
process, and `?` opens the help. Esc takes you back to where you pressed the key: to the
same tab and the same row, and on the map to the same place and zoom. If you went several
steps, each press goes back one step, up to 16.

- If something is open, such as a prompt, a search, the hex view, the inspector, a
  selection or a filter, Esc closes that first.
- If the key also changed something else, such as the color, the solo mode or the moment
  that you see, Esc changes it back. What you changed yourself since then stays.
- Moving the cursor, zooming and moving through time are not steps. Backspace goes back to
  the previous zoom.
- If you switch to another tab yourself, with its number, with Tab or with a click, you
  start afresh there, and Esc does not go back. Only the Help tab keeps the way back.
- The last line shows where Esc goes next, for example `Esc back to the map`. If there is
  nothing to go back to, Esc does nothing. To quit memlive, press `q`.

### Starting the program again (Ctrl+R)

If you change a program and want to see whether that helped, you don't have to quit memlive.
Leave it open, compile the program in another terminal, and press Ctrl+R in memlive. It ends
the old program and starts the new one, with the same command, arguments and options. You
still see the same tab, with the same zoom, color, sort order and filter.

- memlive never starts a program again by itself. If the program is still running, memlive
  asks you first: `y` ends it and starts it again, any other key lets it run.
- The old program has ended before the new one starts, so both can use the same port or file.
  It ends as with `q`: memlive sends it SIGTERM, and kills it if it has not exited after a
  second. The processes that it started keep running, and memlive tells you which these are.
- If the program cannot be started, for example because the compiler has not finished yet,
  memlive tells you why and does not touch the old one. If the start fails later, memlive also
  tells you why, and Ctrl+R tries again.
- Addresses change from one run to the next. The cursor goes to the same place in the memory
  with the same name, for example in `[heap]` or in a library, as soon as the new program has
  it. In the list of sites, the same site is selected. The baseline, the solo mode, a watched
  cell and the results of a scan belong to the old program, so they are gone.
- The rewind buffer of the old program is deleted, as when you quit. To keep it, press Ctrl+S
  first, or use `--record FILE`: then every run gets a recording of its own, such as
  `prog.mlvr`, `prog-2.mlvr` and `prog-3.mlvr`. At the end, memlive lists all of them. What
  `--log` and `--program-output` write is added to the same file.

Ctrl+R only works with a program that you started with `memlive run`.

### The help (`?`)

`?` opens the help at the part for the view you are in, for example the map, the hex
view or the Sites tab. `?` or Esc takes you back.

| Key | |
|---|---|
| `j` `k`, arrows | select the next or previous line |
| PgUp, PgDn | move by a page. One line of the page before stays on the screen, so that you don't lose your place |
| Home, End | go to the beginning, where the information about this session is, or to the end |
| `/` | search the help: while you type, only the lines that fit stay on the screen. Other words work too, for example `leak`, `copy`, `screenshot` or `go back in time`. Press Enter when you have typed enough, and Esc to see the whole help again |
| `n` `N` | go to the next or previous line that fits |
| Enter | do what the selected line says, as if you had pressed its key in the view you came from. If that isn't possible there, memlive tells you why |

### The mouse

You can click almost everything:

- Click the title of a tab to open it, or a process in the list of processes to
  switch to it.
- Click a key on the last line, on the border of the timeline or in a hint of the
  demo to press it. The only exception is `q` on the last line, so that you don't
  quit by accident.
- Click the title of a column to sort by it, if the list can be sorted that way.
- Click a row to select it, and double-click it to do what Enter does: show a
  mapping, the blocks of a site, the stack of a thread or a result of a scan on
  the map. In the Sites tab, click the ▸ beside a site to see its call paths. In
  the Threads tab of a core file, click a function to select it in the stack. In the
  help, double-click a line to do what it says.
- On the map, a click moves the cursor, a double click zooms in, and dragging
  selects a range. In the hex view, a double click follows the pointer. Click the
  minimap to go to that address.
- Click a site or a thread in the legend to show only its blocks, as with `s`.
  Click it again to end that. Click the title of the legend to change the color
  mode, as with `c`.
- Click the timeline to go to that moment, and drag to move through time. The
  right end is live again, or the end of the program. Click a mark to go to it. In
  the full-screen timeline, a click moves the cursor, and a double click goes to that
  moment.
- Click a message to remove it.

While the last line asks you a question, the mouse does nothing until you answer.
In the lists of `memlive top` and `memlive demo`, a click selects a row, and a
double click does what Enter does.

The wheel scrolls lists. On the map and in the full-screen timeline, it zooms at
the mouse pointer. With Shift (or Alt, because many terminals use Shift+wheel
themselves), the wheel scrolls by a page, or moves through time in the
full-screen timeline.

Most terminals let you select text while you hold Shift. To give the mouse back
to your terminal, use `MEMLIVE_NO_MOUSE=1`. In tmux, the mouse only works with
`set -g mouse on`.

### Copying (`y`)

`y` copies what is under the cursor, or the selected row of a list. If there is
more than one thing to copy, the last line asks which one:

| Key | |
|---|---|
| `a` | the address of the cell, the byte, the mapping, the arena or the result of a scan; for a thread, its stack pointer |
| `r` | the range: the selection (`v`), the mapping or the stack of the thread |
| `b` | the block: its address, its size, the function that allocated it and its thread |
| `s` | the call stack that allocated the block or made the mapping, or the stack of a thread in a core file; in the Sites tab, the call path |
| `g` | a gdb command that stops the program when the block changes |
| `n`, `t`, `i` | the name of a mapping or site; the ID of a thread; the instruction of a function in the stack of a core file |

memlive always copies a single line without control characters, so nothing runs
by itself if you paste it into a shell or a debugger. A call stack starts with
the innermost function: `make_node node.h:12 ← build ← main`.

Use the gdb command in a gdb that is attached to the program (`gdb -p PID`),
version 9 or later. The processor can only watch 32 bytes at once. If the block
is larger, the command watches 32 bytes from the cursor on (8 bytes in the hex
view), and the message says so. To watch more, gdb would have to run the program
one instruction at a time.

memlive copies through your terminal (with OSC 52), so it also works over ssh,
with sudo, and in tmux and GNU screen. Terminals don't say whether they accepted
the text, and memlive never reads your clipboard. If pasting gives you nothing,
see [Troubleshooting](#troubleshooting).
## What it shows

### Mappings

The map shows every mapping of the process. By default, the color says what the
memory is: code, heap, stack, file, shared or anonymous memory. Press `c` to color
the map by permissions, file, page state, recent writes, recent accesses or
sharing. In the heap you can also color it by allocation site, thread, arena, block
age or block size.

glibc gives most threads a heap of their own. memlive calls the memory of these
heaps *malloc arena*, and only the heap of the main thread *heap*. A block of 128 KiB
or more usually gets a mapping of its own. If memlive knows the block, this mapping
has the color of a malloc arena too, but it is called *malloc memory*.

If a cell holds several kinds of memory, it gets the color of the kind with the most
bytes. Reserved memory, which the program cannot access, counts only in a cell that
holds nothing else.

If a cell holds blocks of several sites, it gets the color of the site with the
most bytes in it. For example, thirty 64-byte blocks of one site count more than a
single 1 KiB block of another. The inspector shows how large that share is
("mostly"). If you color by age or size, the largest block decides.

Three or more rows with nothing to show are folded into one `┄` line. This can be:

- unmapped memory;
- reserved memory that the program cannot access yet, such as the rest of the
  64 MiB that glibc reserves for each arena, or the unused part of the heap of a
  garbage collector;
- memory that memlive's agent uses in the program.

The line says how large it is, and how much of it is in RAM if there is any. The
arrow keys skip it. Click it or use `g` to go there, and the inspector describes
the memory. Press `u` to draw everything at its real size.

If memlive traces the mappings (in programs that it started, or as root), it
records the call stack of every change: mmap, munmap, mprotect, mremap, madvise and
brk, and as root also shmat and shmdt (System V shared memory). The inspector shows
who made a mapping, and if you color the map by site, mapped memory gets the color
of the code that mapped it.

### Functions and variables

If the cursor stays in the memory of the program's file or of a library, the inspector says which
function or variable is there:

```
cursor  0x5b7ff7830000
is in   variable image_cache of kinds, 6 MiB
```

- If a cell has several, the inspector says how many, and names the largest: `3 functions and 6
  variables of kinds: part of image_cache, settings 3.9 KiB, …`. "part of" means that the variable
  goes on outside of the cell. What you went to with `g` comes first. Press `e` to see more of
  them.
- In the hex view, it is the variable that has the byte under the cursor, with the position of the
  byte in it: `image_cache+0x1f0`.
- `data of kinds` is memory for the variables of this file in which memlive knows no name: between
  two variables, or because the file is stripped. The map colors a part of it as anonymous memory,
  because the kernel does not say which file it belongs to.
- A stripped file only names what other files can use of it. There can be more in the cell, so the
  inspector says `at least 2 variables`.
- Local variables on a stack and `thread_local` variables have no names here. For a block in the
  heap, the inspector says which code allocated it.

memlive reads the names from the same files as `g` does (see [Names of
functions](#names-of-functions)), once for each file, while you go on working.

A wrong name would be worse than none, so memlive only uses the very file that the program runs.
If you build the program again while it runs, memlive reads the names from the old file, which the
kernel keeps for the program. After [Ctrl+R](#starting-the-program-again-ctrlr), it reads them from
the new one. There are no names if memlive cannot open the file, or if somebody wrote into it. If
you attach to a program, there are none for a library that is newer than the program either,
because it can be another build than the one that the program loaded. In a recording, there are
names as long as the files are still there and nobody has changed them since. In `memlive view`,
there are names if the program runs on the same computer. Press `e` to see why a file has no names.

### Pages

- **In RAM or not.** The darker a cell, the less of it is in RAM (`o`).
- **Mapped or not.** The height of a bar shows how much of the cell is mapped, or
  in the heap, how much of it is in live blocks (`f`). That includes the few bytes
  that malloc adds to each block, so a page full of small blocks has a full bar.
- **Recent writes.** The kernel marks pages that were written to with soft-dirty
  bits. While this color mode is on the screen, memlive clears the marks every
  second. The first write to each page then costs the program a page fault. For
  our busy C++ test program, this is about 1% of a core.
- **Recent accesses.** This uses the kernel's idle page tracking and needs root.
- **The minimap** (`M`) shows the whole address space. In terminals that can show
  images (kitty or sixel, also in tmux), it is a picture. In all others it is made
  of dots. `MEMLIVE_GRAPHICS=off` always uses dots.

If a program does nothing for a while, memlive reads it less often: it stops
scanning the pages, and reads everything again only every 10 seconds. You still
see everything that the program itself does at once, and also memory that the
kernel takes back. But changes that other processes cause in an idle program can
appear up to 10 seconds late. For example, its PSS changes when another process
maps the same file.

### The RAM of the computer

The map shows the memory of a program at the program's own addresses. The kernel
can put each page of it anywhere in the RAM of the computer. Press `r` to see
where. This needs root, because the kernel tells nobody else.

Every cell is a piece of the RAM. The rows are in the order of the addresses
that the RAM itself has, and a line says where there is no RAM.

- **The bar** shows how much of the cell your program has, in the color of the
  map: heap, stack, code and so on.
- **The darker color behind it** says what most of the rest is used for: *files*
  are parts of files that the kernel keeps to have them at hand, and *the
  kernel* is the memory that it needs for its own work. *Other* is memory of
  which the kernel does not say what it is for.
- `•` marks the pages of the cell that the cursor was on when you pressed `r`.
- `×` marks RAM that is broken. The kernel noticed it and does not use it any
  more.
- **The legend** says how much there is of each color in all of the RAM. The
  inspector says what the cell under the cursor holds, for example how much of
  the heap of a thread. On a small terminal, `e` shows both with everything in
  them, as on the map.

Move and zoom as on the map. With one page per cell, the inspector names the
page, and Enter shows it on the map. `r` or Esc closes the view. Larger cells
(`*`) stand for as much RAM as before, so only a part of it fits on the screen,
and the view scrolls with the cursor.

A page that several programs use, such as the code of a library, has the color
of your program. In a virtual machine, you see the RAM that the machine was
given. A recording or a core file does not say where in the RAM the memory was,
and `memlive view` cannot show the RAM of the other machine.

memlive only reads all this while you look at it, and takes about 3% of one
processor for it. So the picture is not of one moment: its title says how old
the oldest part on the screen is. That can be 10 to 20 seconds with 12 GB of
RAM, and some minutes with 256 GB. When you zoom in, the part on the screen
comes first, and the legend says how old its amounts are.

`sudo memlive ram` shows the same without a program to watch. Here the programs
are told apart:

- Each of the six programs that use the most RAM has a color of its own. The
  others share one. All processes of a program count together, for example
  "firefox, 12 processes".
- *Shared by several programs* is memory that none of them has alone, above all
  the code of libraries.
- *Programs, not known which yet* is memory that programs took since memlive last
  looked at the memory of them all. That can be 10 to 20 seconds ago. In a container and
  in WSL 2, memlive only sees the programs there. The memory of all others is then called
  *programs, not known which*.
- The legend begins with the program that uses the most. The amounts are smaller
  than those of tools such as `top`, which count shared memory for every program
  that uses it.

The inspector says which programs lie in the cell under the cursor. Enter
watches the one that has the most of it, as `memlive top` does.

To look at the memory of all programs takes longer than to look at one, so
`memlive ram` takes about 6% of one processor.

### Allocations

memlive records every malloc, free and realloc with its call stack and its thread.

- **Blocks from before memlive attached** are found by a heap walk, which reads the
  internal records of glibc (2.30 to 2.44). It works for dynamically and statically
  linked programs, also in containers. When memlive attaches, the walk stops the
  program for at most 100 ms. If the heap is too large for that, memlive leaves a
  part of it out and tells you which. Press `A` to walk the whole heap, no matter
  how long that takes.
- **If memlive does not trace the allocations**, it does not know the program's
  blocks. The Heap tab then only shows how much memory malloc has, and a search for
  blocks says why it finds none. A heap walk (`W`) finds the blocks of that moment,
  and so does a search for leaks (`R`).
- **Sites.** The site of a block is the code that allocated it: the first function
  in its call stack that is not part of malloc. For each site, memlive shows how
  much memory it holds and how that changed over time, how long its blocks live,
  how many of the allocations are temporary (`temp`: the thread frees the block again
  before it allocates another one), and how much of it leaked. If your program has its
  own function that calls malloc, all blocks seem to come from that function: see
  [Allocation sites](#allocation-sites).
- **Threads** have their own tab. The column `x-free` shows how many of a thread's
  blocks another thread freed.
- **Growth.** ↗ marks a site whose memory keeps growing. The mark disappears when the
  site has stopped growing for about as long as it grew before. The sort order
  "growth rate" (`s` in the Sites tab) puts these sites first. This is often a leak.
  After a minute, the column `grows by` says how fast: `+7.6M/min`. That is the average
  over the second half of the time that memlive has seen the site, so that the start of
  the program doesn't count.
- **Lines.** If the program has debug information (`-g`), every frame shows its file
  and line. Inlined functions have their own rows: `make_node (inlined) node.h:12`,
  then `build tree.cc:57`. The debug information can also be in a separate file: see
  [Names of functions](#names-of-functions).
- **The Heap tab** (`6`) shows why a program can take up a lot of RAM although it has
  freed most of its memory: malloc keeps free memory for later. The tab starts with how
  much memory malloc has from the system, how much of it is in blocks in use, and how
  much is free but still in RAM. After a heap walk (`W`), it also says how much of that
  `malloc_trim(0)` would give back.
- **Arenas** are the separate heaps of glibc. The Heap tab lists them, with the thread
  that uses each one. malloc can only give back whole pages, so free memory in many small
  pieces often has to stay. `frag` is how much of the free memory is outside its longest
  piece. If a program has millions of blocks, memlive only counts them every few seconds.
  The title of the table then says how often, for example `counted every 2 s`.
- **Free chunks.** For the arena that you choose with `↑` `↓`, the Heap tab shows where
  its free chunks were at the latest heap walk: in the free lists of glibc (bins), in the
  caches of the threads, and at the end of the arena, which glibc calls the top. The last
  lines are malloc's settings, such as the size from which a block gets its own mapping
  (the mmap threshold).
- **Overhead.** glibc puts a header of 8 bytes before each block and rounds the size
  up to a multiple of 16, with 32 bytes as the minimum. So a block of 24 bytes takes
  32 bytes, and a block of 40 bytes takes 48. The Heap tab shows these extra bytes as
  *overhead*, not as free memory. memlive calculates them from the size that the
  program asked for. For about one block in 50, glibc adds 16 bytes more, and memlive
  may count those as free. With another allocator, such as jemalloc, memlive knows
  neither the overhead nor how much is free. The Heap tab then only shows how much memory
  the allocator has, and how much of it is in use.

### Bad frees

If memlive started the program and no events were lost, it checks every free. A
double free, or a free of an address that is not the start of a block, is a bad
free. memlive reports it even if glibc ends the program right after that. Press `E`
to see the latest one with the call stacks of both frees.

### Leaks at the end of a run

When the program ends, memlive prints what was left in its heap: with
`memlive record` right away, and with the interface after you quit. If quitting ends
the program, you get a report too. If memlive attached to a program that is still
running, there is none.

```
memlive: the heap of pid 4242 (./prog), which exited with code 0:
  leaked: 8.5 KiB in 12 blocks that nothing points to any more, out of 1.2 MiB in 341 blocks still live
        leaked        live   blocks  site
       8.1 KiB     8.1 KiB        2  parse_line parse.c:120
         400 B      12 KiB      310  make_node tree.c:27
             -     1.2 MiB       29  load_table table.c:64
  peak: 3.1 MiB live at +0.210s; 5120 allocations, 4779 frees
```

A block is leaked if the program could not reach it any more when it ended: nothing
pointed to it, not from data, stacks, registers or another reachable block. The
other blocks are still in use. That is normal, because most programs don't free
everything before they exit. The report also shows the peak, the bad frees, and
whether any data was lost.

A list that grows and grows is no leak in this sense, because the program still points to
it. If the program ran for at least a minute, the report names the sites that were still
growing when it ended:

```
  nothing leaked: 6.8 MiB in 185014 blocks still live, but the program still points to them
  still growing at the end: add_note, by about 7.6 MiB per minute
```

If the program loses a block that points to others, all of them leak. The report then
names the block that was lost first:

```
  leaked: 5.8 MiB in 6001 blocks, out of 5.9 MiB in 6010 blocks still live
  the program lost 1 of these blocks (16 B); only this block still leads to the 6000 other blocks
          lost     with it  site
          16 B     5.8 MiB  open_table table.c:31
```

Here the program lost a table of 16 bytes, and everything in the table leaked with it.
Start with the first line of this list: it is the mistake that costs the most memory. If
blocks point to each other in a circle, the oldest one is in the list.

The report says "every block was freed" only if memlive knows every block of the
program. Otherwise it says what it does not know, and why:

- **memlive attached to the program.** It finds the blocks from before that with a heap
  walk, which only works for glibc's malloc. It does not know the older blocks of another
  allocator, such as jemalloc.
- **No allocations were traced.** The program made none, or it uses an allocator that
  memlive does not see (see [Languages and allocators](#languages-and-allocators)).
- **The program started other processes.** The report is about one process.
  `memlive record -- make test` shows the heap of `make`, not the heaps of the tests. To
  see those too, use `memlive run -f --record FILE -- make test`.

About the leak scan:

- **How it works.** When the program calls `exit` or returns from `main`, memlive
  stops its threads, copies the memory that the program wrote, and lets it continue.
  Then it searches the copy for leaks. memlive does not save the copy and does not
  send it to viewers. A heap of 24 MiB delays the exit by about 8 ms, 100 MiB by
  about 30 ms. The threads are stopped for 100 ms at most. If the heap is too large
  for that, memlive leaves it out, and the report says how large it was. In total,
  the program waits a quarter of a second at most, and not at all if it was killed.
- **memlive also reads the mappings and the memory counters** while the program waits.
  Without root it otherwise reads them only 10 times a second. A program that runs for a
  few milliseconds would have no heap on the map, and its peak in RAM would be too low.
  You still see this if such a program ends without a leak scan.
- **`--no-leak-scan`** turns this off.
- **Sometimes there is no leak scan.** The report then shows the live blocks and says
  why. The reasons are: the program ended with `_exit`, `quick_exit` or a signal; it
  executed another program; memlive traced it with uprobes, and only the agent can
  stop a program at its exit; a debugger was attached; or the recording only has some
  of the blocks.
- **Child processes.** With `-f`, memlive also checks the child processes that it
  follows, up to 16 at once. They are delayed for a tenth of that time at most. Other
  child processes end without a check.
- **What it can miss.** A number that looks like an address can hide a leak. On arm64, the
  old stack of a thread that has ended can do so too. The other way round, memlive
  reports a block as leaked if the program only keeps its address in a different form (for
  example as a distance, or with extra bits), or only in the kernel (as with `epoll`). The
  same goes for an address that the program only keeps in a packed structure, where it
  isn't aligned to 8 bytes, for one in memory that the program protects from reading, and
  for one that points just past the end of the block. If the program uses another
  allocator than glibc's, the records of that allocator can point to blocks that leaked.
  jemalloc hides most small leaks this way.
- **The recording contains the result.** `view` and `replay` print the same report
  when they end, and the Sites tab shows the leaked bytes of each site after the
  program has ended.

### Contents

Press `x` for the hex view, where you can follow pointers. `/` searches the contents
of memory, `p` finds what points to a block, and `R` shows what keeps the memory alive and
what leaked.

**What you can search for with `/`:**

| What you type | What it finds |
|---|---|
| `"user="` | this text in UTF-8, with the same upper and lower case. You can leave out the last quote |
| `x:de ad be ef` | these bytes. You can leave out the spaces |
| `=42`, `=-1`, `=0x7f3a2c04c010` | this number, in an aligned word of 8 bytes, or of 4 if it fits |
| `=2.5`, `=1e9` | this number as a double or as a float, because it has a point or an exponent |

memlive goes to the first match after the cursor, and `n` and `N` go to the next or
previous one. The status line says what holds the match: the block, with its size, its
site and the offset (`24 B make_name +0x8`), or the mapping. On the map, a `•` marks
every cell with a match, except in dense mode. In the hex view, matches are black on
gray. While a search runs, the status line shows how far it is. Press Esc to stop it.
Press Esc again to go back to where you started the search. This also removes the marks;
`n` brings them back.

memlive only searches memory that is in RAM, at about 3 GiB per second, so the search
does not change what the map shows. If some memory is swapped out, the message says how
much. memlive skips it, and also the parts of files that the program never read. It
keeps at most 100,000 matches.

The program keeps running during the search. So memlive may or may not find data that the
program writes at that time, and it can miss data that the program moves, or find it
twice. If a match has changed when you go to it, memlive tells you. To search a fixed
moment, save the contents with `X` and then pause, or open a core file. In the past and in
a replay, `/` searches the contents that were saved with `X` up to that moment.

memlive does not record or log what you search for. It also does not search its own
memory, because it would only find its own copies.

memlive never records the contents of memory on its own. Press `X` to save the contents
of a range, up to 64 MiB, at a new mark. The program is stopped while memlive copies
them. You can see them in the hex view when you pause or replay. Be careful when you
share such a recording: it contains everything that was in that memory, including
passwords and keys.

### What keeps the memory

When the memory of a program grows, the program has either lost blocks or still holds them,
for example in a cache that nobody empties. Press `R` to see which of the two it is. memlive
follows the pointers in the program's memory and lists what keeps its blocks alive:

```
keeps alive only it  blocks   held by
7.0M        7.0M     11665    sessions  shopd
289.9K               417      nothing: these blocks leaked
260.0K      260.0K   1        price_history  shopd
72K         72K      1        data of libstdc++.so.6.0.35
1.1K        1.1K     3        thread-local storage of thread 4243 http-0
72B         72B      1        stack of thread 4242 shopd
```

- **"keeps alive"** is everything that the program can reach from this variable: the blocks
  that it points to, the blocks that those point to, and so on. More than one variable can
  lead to the same block, so these numbers can add up to more than the heap.
- **"only it"** is the part of this that nothing else in the list leads to. If the program
  emptied only this variable, it could free that much.
- **The names** come from the symbol tables of the program and its libraries, which can also
  be in separate files (see [Names of functions](#names-of-functions)). If a file has no
  symbol table, the list only says in which file the pointer is, as in `data of
  libstdc++.so.6`.
- **Stacks and registers** only count for blocks that no variable leads to. A function that
  works on a cache has pointers into it on its stack, but only until it returns.
- **Enter** goes to the variable. On the row of the blocks that leaked, it lists these blocks.
  Those that the program lost come first, with the memory that leaked with each. After them
  come the blocks that leaked with another block, because only leaked blocks point to them.
  Esc goes back.
- **The text in a leaked block** often tells you what the block was for. If it starts with text,
  the list shows the first line, for example `"GET /orders/206 HTTP/1.1"`. If there is other
  data before the text, the list also says where the text begins: `+0x8 "customer-12"` is 8
  bytes into the block. You see what was there when you pressed `R`. If the program never
  wrote to the block, the text can be left over from an earlier block in the same place.
  memlive leaves out short texts that could also be numbers, and only looks at the first
  10,000 blocks of the list. The texts are on your screen, and in a picture that you save
  with `S`. They are not in a recording or a report.
- **`s`** shows only the blocks of the selected row on the map. Press `s` again on the map to
  see all blocks.
- **The inspector** shows what keeps a block alive, and the blocks on the way to it, for every
  block that was there when you pressed `R`:
  `held by sessions at +12.3s → 162.1K rehash → 64B add_session → this block`.
- **The list names variables, not functions.** The Sites tab shows which functions allocate the
  memory, marks those whose memory keeps growing with ↗, and says how fast they grow.
- **If memlive does not know every block**, it cannot follow the pointers in the others, so a
  variable can keep more than the list says. The list then tells you so. With glibc's
  malloc, walk the heap first (`W`). If memlive does not trace the allocations at all, `R`
  finds the blocks itself.
- **Another allocator**, such as jemalloc, has records of its own that point to the blocks.
  memlive cannot tell them from the program's pointers. So "only it" can be too low, and a
  leak can stay hidden.
- **Old values** can look like pointers. A program often leaves some in its blocks, for example
  where it allocated memory that it has not written to yet. The list then shows a little too much
  under "keeps alive" and a little too little under "only it".
- **Python** keeps its small objects in memory of its own, outside malloc's heap. What only they
  point to is all in one row, `other memory of the program`. With `--python-objects`, they are
  blocks of the heap too.

### Where a block leads

Put the cursor on a block and press `O`. The block lights up, then the blocks that it points to,
then the blocks that those point to, and so on, like ripples in water. This shows how a list or
a tree lies in memory. If the nodes of a list were allocated one after the other, the light runs
along the heap. If they were not, it jumps around. A tree lights up level by level.

- **The brightness shows the order.** The newest step glows, and the earlier a step was, the
  darker its cells are. Their colors still mean what the legend says, and everything that was not
  reached is gray. A lit cell is always full, even if only a small block in it was reached. `()`,
  or a white frame in larger cells, marks where the ripples started.
- **The inspector counts along.** `step 3 of 8: 480 blocks, 1.2M` is what this step reached, and
  `in all` is everything up to this step. If the terminal is narrow, look at the line under the
  map. After the last step you see everything that the block leads to.
- **Space** holds the ripples and lets them go on. `.` and `,` go one step on or back, and `O`
  or Esc ends them. A long list has a step for each node, so the steps get faster after two
  seconds.
- **If there are blocks outside the screen**, the inspector says how many. `Z` fits everything
  on the screen. `+`, `-` and `0` zoom as usual.
- **You can also start from** all blocks in a selection (`v`), a variable that you went to with
  `g`, or a stack.
- **The program keeps running.** memlive reads the blocks once, before the first step, and the
  inspector says how long ago that was. What the program changes after that does not change the
  picture. To read the blocks again, press `O` twice.
- **What counts as a pointer** is the same as for `R`: the address of any byte in a block,
  stored at a multiple of 8 bytes. memlive does not see pointers that a program stores in
  another form, such as packed pointers, handles or indexes. What only they lead to stays gray.
- **The ripples go from one malloc block to another.** Python keeps its small objects in memory of
  its own, so the ripples only go through them if you start the program with `--python-objects`. If
  a program divides one large block among its objects, the whole block counts as one.
- **memlive only reads memory that is in RAM.** If some of it is swapped out, the inspector says
  how much. memlive also stops after 1,048,576 blocks and tells you so.
- **memlive may not know every block of the heap**, for example right after it attached to a
  program with a large heap. The inspector then says so, and names the key that finds the rest:
  `W` or `A`. Press `O` twice after that.
- **In a core file**, `O` works as in a running program. A recording only has the contents that
  you saved with `X`, so `O` can only follow the pointers in them.

### Pointers and leaks

Press `p` to see what points to the block under the cursor. For `p` and for `R`, memlive stops
the program and searches its data, its stacks, its registers and its heap.

- **It takes 1 second at most**, and usually a few milliseconds. If the program has too much
  memory for that, `p` lists the pointers that it found in time and says how much memory it
  did not search. `R` then has no result, because it could call a block leaked although the
  rest of the memory points to it.
- **memlive only reads memory that is in RAM**, so the program uses as much memory after the
  search as before. If some memory is swapped out, a line above or below the list says how
  much, because there may be more pointers in it.
- **`R` looks for leaks in the same way as the report [at the end of a
  run](#leaks-at-the-end-of-a-run).** What that report can miss or get wrong, `R` can too.
- **If memlive does not trace the allocations**, `R` walks the heap to find the blocks that the
  program has at that moment. The program is not stopped longer for that. The map and the Heap
  tab then show these blocks too. If memlive could not read a part of the heap, the list says
  which part, and why. With `--alloc state`, `R` walks the heap for itself too, because the
  blocks that memlive read last can be a second old.

### Child processes (`-f`)

With `-f`, every child process gets its own session. Press `P` to switch between
them.

- If memlive started the program or attached as root, it traces a child from the fork,
  and the child starts with the memory and heap blocks of its parent. Otherwise, memlive
  follows a child from when it first sees it.
- If a child ends before memlive can follow it (about a tenth of a second after the fork),
  you still get a session with what was traced, and a recording with `--record`. memlive
  then does not know which pages were in RAM, which mappings the kernel made itself, and how
  the child ended. The session says so. `serve -f` does not show such children.
- The agent cannot start in every child: not in one that is statically linked, or that
  runs with other rights than the program. memlive then follows the child in `/proc`: you
  see its mappings, but not its blocks, and the child's session says why.
- Where memlive uses uprobes instead of the agent, on a kernel older than Linux 6.12, it
  can miss some of the first blocks of a child if another process ends right after the
  fork. The child's session says so.
- A child that memlive cannot follow at all is counted among the losses in Help (`?`).
- memlive shows at most 16 processes. New children replace the ones that ended first.
- If the program becomes a daemon, the process that memlive started ends at once, and the
  daemon goes on as a child process.
- When you quit, memlive ends a program that it started, but not the processes that this
  program started. What memlive prints then names those that still run.
- All processes share one clock. If you pause, go back or play, all of them do, and `P`
  shows the next process at the same moment. When a child ends, its curves stop there, and
  the timeline goes on for the others.

### Exec

When the program executes another program, the timeline gets a mark with the new name, and
memlive continues with the new program. If a program executes another one within
milliseconds, before memlive has read its files, some frames stay addresses.

The agent cannot start in every program: not in one that is statically linked, or that
gets an environment without `LD_PRELOAD`. memlive then shows the mappings of that program,
and says that its allocations are not traced. Without root, memlive sees another program
only when it next looks, ten times per second. If the program ends before that, memlive
only sees its name, and says that the program has probably executed another one.

## With or without root

| | Without root | As root (sudo) |
|---|---|---|
| Mappings and threads | with `run`: the program's own calls, with call stacks, recorded by the agent; everything else is read from `/proc` 10 times a second | every change, exactly, with its call stack (eBPF, 2 to 4 µs per call) |
| Which pages are in RAM, and copy-on-write | yes (pagemap) | yes, and how many mappings share each page |
| Allocations | with `run`: the agent (0.2 to 0.3 µs per call, with the call stack) | also with `attach`: the agent, loaded into the program, or eBPF uprobes (about 6 µs per call) if the agent doesn't work |
| Heap walk, pointer scans | programs that memlive started (all your processes if `ptrace_scope` is 0) | any process |
| Recent writes / recent accesses (not on [every kernel](#requirements-in-detail)) | yes / no | yes / yes |

Some words in this table:

- **eBPF programs** are small programs that memlive loads into the kernel. They see every
  system call that changes the address space.
- **uprobes** are breakpoints that the kernel puts on malloc and free in the program. Each
  one costs a trap.
- **The agent** is a small library that memlive loads into a program (through `LD_PRELOAD`
  when it starts the program). It records every allocation from inside the program.
- **pagemap** is the file of the kernel that says which pages are in RAM.

**Programs that you start with sudo.** With `sudo memlive run`, `record` or `serve`, only
memlive runs as root. The program runs as you, as if you had started it yourself: with your
user and groups, and your own `HOME`, `USER`, `LOGNAME` and `SHELL`. It is the same with doas
and pkexec. A few things are not as in your shell, because sudo doesn't tell memlive about them:
`PATH` is the one that sudo sets, and most other variables are missing. You can give the program
a variable with `sudo memlive run -- env NAME=VALUE CMD`.

Some programs need root for their own work. Start those with `--as-root`, but only if you trust
them: as root, a program can change everything on the machine. You also need this option in a
root shell that you opened with `sudo -i` or `sudo -s`. If you logged in as root, without sudo,
the programs that you start are root's anyway.

**The file of the agent.** Programs load the agent from a file that memlive keeps in
`~/.cache/memlive`, or in `/run/memlive` if you run memlive as root. The file stays there
when memlive ends, because a program that you started with memlive can still name it to
programs that it starts. Those programs then run without the agent. You can delete the file
when no program from memlive runs any more. If memlive cannot write to these places, programs
load the agent through an open file that they inherit.

**Programs that start other programs.** memlive gives its agent only to programs that it
records. These are the program that you start, a program that takes its place (`exec`), and with
`-f` its child processes. If a program couldn't use the agent, because it uses musl for example,
or brings an older glibc, it runs without the agent. AppArmor, which many systems use, lets some
programs (`tcpdump` for example) open only certain files. These programs load a copy of the agent
that memlive keeps in memory.

A program with the agent can see two differences. Its environment has memlive's variables:
`LD_PRELOAD`, `MEMLIVE_AGENT` and an option in `ASAN_OPTIONS`. And it has one more open file, which
is the memory that the agent writes into. A few programs check for that: `lvm` prints
`File descriptor 1023 ... leaked`. Other programs get neither of the two.

If a program prints `object ... from LD_PRELOAD cannot be preloaded`, it could not open the agent.
Then the program runs normally, but memlive doesn't see its allocations.

**The memory of the agent.** The agent writes its records into memory that it shares with
memlive. The program has this memory too, so its RSS is a little larger than without memlive:
by up to 1 MiB for each of the first 128 threads that allocate, and by up to 64 KiB for every
other thread. If the program has little memory left, because of a limit (`ulimit -v`, or the
limit of a container) or because the machine is full, memlive makes these buffers smaller.
All of them together then take at most 40% of what is left. The program uses the addresses of
the buffers again when you attach to it another time. A program that locks all of its memory with
`mlockall` can need a higher limit for that (`ulimit -l`), because the kernel counts about 6 MB more.

**When you attach as root**, memlive loads the agent into the running program. On our busy
C++ test program, this costs about 0.21 µs per call. If the program executes another
program, that one starts with the agent too. Programs where the agent doesn't work are
traced with uprobes: static programs, programs that use musl, programs with a malloc linked
into their executable, programs that use a Rust allocator crate, and programs under a seccomp
filter, which could kill the program for a system call of the agent. If memlive cannot load
the agent for another reason, it says why and uses uprobes instead. For example, it leaves a
program alone that was stopped with SIGSTOP or Ctrl-Z. Loading the agent takes about 20 ms and
uses one thread of the program. If memlive is killed in the first millisecond of that, the
thread stays stopped forever. With `--alloc-via uprobes`, memlive stops no thread at all.

The agent sees the calls that the program makes itself, and those that a library makes through
a variable, as libxml2 and libuv do. It doesn't see calls through a pointer to `malloc` or
`free` that the program stored before you attached, for example in an object of a parser, or
in a `shared_ptr` of C++ that ends with `free`. memlive searches the program's memory for such
pointers, for 2 seconds at most, and warns you if it finds any. As root, `--alloc-via uprobes`
traces these calls too.

**Programs built with a sanitizer** (`-fsanitize=address`, `leak` or `thread`) have a malloc
of their own, and AddressSanitizer refuses to run if another library was loaded first. So
memlive starts them without the agent. As root, it traces their allocations with uprobes. If
such a program is started by the program that you trace, it runs, but its allocations are not
traced.

Each time memlive stops a program, the system calls that its threads wait in go on afterwards.
A wait with a time limit, such as `sleep`, `poll` or `epoll_wait`, goes on for the time that is
left. Some waits start again with all of their time: those on a socket with a time limit of its own
(`SO_RCVTIMEO`), and `epoll_wait` and similar calls that a program does not make through a shared C
library, as in Go. A program that writes a lot of data to a pipe or a socket at once can learn that
only a part was written. It then has to write the rest itself, as it does after Ctrl-Z and `fg`. On
aarch64, `epoll_wait` and some other calls fail with `EINTR` instead, as they do after Ctrl-Z and
`fg`, too.

The header shows what each call costs at the moment. The agent measures one call in 64, so
the number appears after a while.

A program that does little else than allocate can pay more. memlive reads about 3.5 million calls
per second. A program that makes more than that waits for memlive, and then each call takes
about 0.3 µs, or 0.45 µs in a Python program. With `--on-full drop`, the program doesn't wait,
and memlive counts the calls that it missed.

### Call stacks

**In programs that memlive starts**, or that the agent was loaded into, memlive reads the
unwind information that compilers write for every function. So call stacks are complete even
if the program was built without frame pointers, as with plain `gcc -O2` or Rust release
builds. This costs about 0.1 to 0.25 µs per call. With `--unwind fp` (for `run`, `record` and
`serve`), memlive only uses frame pointers. That is a little cheaper, but only exact if every
function on the stack has one.

**As root**, memlive gets a copy of a part of the stack with each call that it traces in the kernel,
and finds the callers in it, whether the functions have frame pointers or not. The copy has 8 KiB
for a call that changes the mappings, and 256 bytes for an allocation that uprobes trace. Beyond
the copy, memlive only finds the callers of functions that have frame pointers. It leaves out the
callers that it does not find.

**How deep.** memlive keeps the innermost 16 frames of each stack (8 for the live blocks with
`--alloc state`). Deeper stacks are cut there and marked: the inspector says "cut at 16", a
call path in the Sites tab starts with "(cut)", and a pprof export ends with a frame named
"[cut at 16 frames]". A stack whose next caller memlive did not find is marked in the same way,
with fewer frames. For most C and Rust programs, this only loses callers that all stacks have
in common, such as `main`. For interpreters and compilers, which use recursion, it can hide
differences between stacks. Use `--frames N` to keep up to 64 frames with the agent. Each frame
costs about 12 ns per call and more memory: with 32 frames, a compiler that has hundreds of
thousands of different stacks needs about twice the memory. With uprobes, memlive always keeps 16
frames. In a [Python program](#python-programs), the agent always keeps up to 64 Python functions.

### Names of functions

memlive reads the names of functions from the files of the program and its libraries. Files from
distributions are usually stripped: they only contain the names of exported functions. For all
other frames, memlive shows the position in the file, such as `libc.so.6+0x9cf2`, which you can
give to `addr2line`. The other names, together with the files and lines, are in a separate
**debug file**. memlive uses the debug files that are on your machine:

- those in `/usr/lib/debug`, from packages such as `libc6-dbg`, Ubuntu's `-dbgsym` packages or
  Fedora's `-debuginfo` packages. For a program in a container, memlive looks in the container
  first;
- one beside the program or in its `.debug` directory, if the program links to it (as
  `objcopy --only-keep-debug` and `objcopy --add-gnu-debuglink` create it);
- those that gdb or other tools already downloaded with debuginfod.

If you compile with `-gsplit-dwarf`, or in Rust with `split-debuginfo`, most of the debug
information stays in `.dwo` files, next to the object files. memlive reads them from there, or
from one `.dwp` file with all of them (`prog.dwp` next to `prog`). Without these files, stacks
don't show which functions were inlined, and memlive tells you which file is missing.

A debug file must belong to exactly the same build. memlive checks this with the build ID, or
with the checksum in the link. If the file is from a different build or is damaged, memlive
doesn't use it and tells you. `memlive doctor PID` shows for every file of a program where its
names come from.

If a file changes while memlive reads it, for example because you rebuild the program, memlive
stops reading names from that file and tells you so. The frames it has already named stay named.

C++ lambdas and functions in an unnamed namespace are shown with their full scope. For example,
a lambda in `app::work()` is called `app::work()::{lambda at work.cpp:13}::operator()`.

**`--debuginfod` downloads missing debug files** from debuginfod servers. Most distributions run
one for their packages:

```
memlive run --debuginfod -- ./prog
sudo memlive attach --debuginfod 1234
memlive core core.1234 --debuginfod=https://debuginfod.elfutils.org
```

Without this option, memlive never asks a server, because the server would learn which programs
you run. You can give the servers with the option (with commas between them). Otherwise memlive
uses the ones from `DEBUGINFOD_URLS` or `/etc/debuginfod`. The names appear after a few seconds.
`record` waits for them at the end for up to a minute; press Ctrl-C to skip that. The files are
kept in `~/.cache/debuginfod_client`, where gdb keeps them too, and you can delete them at any
time. memlive uses `curl` for this, so it must be installed. [SECURITY.md](SECURITY.md#what-memlive-sends-and-to-whom)
explains what memlive sends and how it checks what it downloads.

A recording contains the names that memlive found, so you also see them when you replay it on
another machine.

## Languages and allocators

memlive shows the mappings, pages and threads of any program. Whether it can trace allocations
depends on the allocator of the program:

| Program | Are allocations traced? | How |
|---|---|---|
| C with glibc's malloc | yes, with or without root | With the agent, which memlive puts into the program (`run`) or loads into it (`attach` as root), or with uprobes. Everything works, also the heap walk. |
| C++ | yes, with or without root | All 20 forms of `operator new` and `delete` work. The ones of libstdc++ call glibc's malloc. The ones of another malloc library are traced directly. |
| Rust with the default allocator | yes, with or without root | Rust's default allocator calls glibc's malloc. |
| Rust with the `mimalloc` or `tikv-jemallocator` crate | only as root | The crate doesn't call malloc but its own C functions, so the agent doesn't see them. memlive puts uprobes on those functions. Without root, memlive says that the allocator is not traced. |
| jemalloc or mimalloc as a shared library | yes, with or without root | The agent records each call and passes it on to the library. |
| tcmalloc or another malloc, linked into the executable | only as root | With uprobes on the functions in the executable. The program uses its own malloc instead of any library, also instead of the agent. Without root, memlive says that it is not traced. Under kernel lockdown, memory from `new` is left out (see [Requirements](#requirements-in-detail)). |
| Statically linked programs | only as root | With uprobes, because a static program cannot load the agent. |
| Programs that use musl, such as those of Alpine | only as root | With uprobes, because the agent only works with glibc. |
| A stripped program with a Rust allocator crate | no | Without its symbol table, memlive cannot find the functions to trace. It only recognizes the allocator by its messages, and says that it is not traced. |
| A Rust allocator that never calls malloc or other C functions (for example a bump allocator) | no | There is nothing that memlive can hook into. |
| Python | large objects, or all with `--python-objects` | Python keeps objects of up to 512 bytes in memory that it manages itself, and asks malloc for larger ones. With `--python-objects`, it asks malloc for every object. memlive shows the names of the Python functions (see [Python programs](#python-programs)). |
| Go | no | Go manages its memory itself. memlive tells you that it doesn't trace the allocations. |
| Java, JavaScript | no | The runtime keeps the objects in memory that it manages itself. You only see what the runtime asks malloc for. |

We test memlive with programs that use glibc, jemalloc, mimalloc and tcmalloc, and with Rust
programs that use the mimalloc and jemalloc crates. For each allocation site, memlive's numbers
match the ones that the programs count themselves.

**What only works with glibc.** The heap walk reads the internal records of glibc (2.30 to 2.44,
dynamic or static). Without it, you don't see the blocks from before memlive attached, and the Heap
tab cannot tell how much memory is free. If you start the program with `run`, you still see every
block, because memlive traces it from the first allocation.

### Python programs

With Python 3.13 or later, the allocation sites are the functions of your Python program, each with
its file:

```
 live   share   site
 3.8M   50%     note    crawler.py
 1.2M   16%     fetch   crawler.py
```

This needs no option. It works if memlive starts the program (`run`, `record`, `serve`), also for
its child processes (`-f`), and if you attach to a running program as root. You see the names
everywhere: in the Sites tab, in the call stacks, in the colors by site, in recordings and exports,
and in the report at the end.

- **memlive only sees large objects at first.** Python keeps objects of up to 512 bytes in memory
  that it manages itself: numbers, short strings, and most objects of your classes. It asks malloc
  only for larger ones, such as long strings, and the tables of lists and dictionaries. The Sites
  tab tells you about this. To see every object, start the program with `--python-objects`:

  ```
  memlive run --python-objects -- python3 program.py
  ```

  Python then asks malloc for every object. This makes the program slower: code that creates many
  objects, for example to read JSON, takes 6 to 12 times as long. Arithmetic takes hardly longer.
  The program also needs a little more memory. You cannot turn this on for a program that is already
  running. `python3 -I` and `python3 -E` ignore it.
- **A free-threaded Python** (`python3.14t`) manages the memory of all its objects itself, large
  ones too. The Sites tab is then almost empty, and `--python-objects` changes nothing. To see the
  objects, run your program with a normal Python.
- **The site is a function of your program.** If your function `load_rows` calls `json.loads`, the
  site is `load_rows`. Python's own library and installed packages (in `site-packages` or
  `dist-packages`) count as libraries. If only functions of libraries were running, the site is the
  innermost one.
- **The call stack shows every function.** The inspector shows it for a block, and `l` shows the
  callers of a site. C functions that Python called come first, and then the Python functions up to
  `<module>`, which is the code of a file outside of any function. The functions with which Python
  carries out an `import` are left out, as in Python's own tracebacks. The agent keeps up to 64
  Python functions of each stack, no matter what you give with `--frames`.
- **C extensions.** If your program has a C extension of its own, for example a `.so` file next to
  the script, its functions can be sites too. The functions of installed extensions are not.
- **`Python itself`** is the memory that Python allocated while no Python function was running, most
  of it as it started. Press `l` to see the C functions.
- **If a site is a C function of Python or of a library**, memlive could not tell which Python
  function was running. For example, a library can allocate memory in a thread of its own.
- **Two things only know C functions.** `record --level filtered --site` cannot pick a Python
  function: record everything, and look for the function in the replay. In a `jsonl` export,
  `frames` has a number of memlive's own for each Python function, and its name is in the
  `StackNames` line with the same `id`.

With older versions of Python, the sites are functions of the interpreter, such as
`_PyEval_EvalFrameDefault`, because these versions don't tell other programs where they keep the
call stack. The same is true for programs that contain Python in their own file, such as Blender,
and if memlive traces the allocations with uprobes instead of the agent. Python 3.12 can give
memlive the names in another way, which is slower:

```
PYTHONPERFSUPPORT=1 memlive run --site-skip Py --site-skip _Py \
    --site-skip python3 --site-skip libpython3 -- python3 program.py
```

The sites are then called `py::load_rows:/srv/app/rows.py`, for example. This only works without
`sudo`. If the program ends within a second, some functions can show up as addresses, such as
`0x72aa47c85b0a`.

## Recording, replay and export

### The rewind buffer

In every live session, memlive keeps a rewind buffer, so you can pause and go back in time with
the [time keys](#time). Press `$` to return to live. memlive keeps recording all the time.

- The buffer is a temporary file in your runtime directory (`/run/user/UID`, which is in RAM on
  most systems) or in the temporary directory. memlive deletes it when it ends.
- It takes 1 GiB at most (`--rewind-limit`). It also takes no more than half of the free space,
  or an eighth of the available memory if it is in RAM. With `-f` and with `view`, all processes
  share this limit: the program gets the largest part, and each child at least a 64th. When the
  buffer is full, its oldest part is dropped.
- The title of the timeline shows how large the buffer is, and whether it is in RAM or on disk.
  Help (`?`) also shows its limit, the reason for that limit, and its directory.
- Press Ctrl+S to save the buffer as a recording. memlive asks for a file name and suggests the
  name and ID of the program, such as `prog-1234.mlvr`, in the directory where you started
  memlive. `~/` stands for your home directory. The session goes on while memlive saves the copy,
  which takes a few seconds if the buffer is full. In that time, the buffer can become up to a
  quarter larger than its limit. The status line tells you when the copy is ready, and memlive
  lists all copies when it ends. With `--record`, Ctrl+S saves a copy of the recording so far.
- `--no-dvr` turns the buffer off.

### Recording

To keep a whole session, use `--record FILE` with `attach`, `top`, `run` or `view`, or record
without the interface:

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

`memlive record -p PID` records until the program ends, until the `--duration` is over, or until
you press Ctrl-C. memlive prints its progress every ten seconds. At the end it prints what the
program left in its heap (see [Leaks at the end of a run](#leaks-at-the-end-of-a-run)). If it
could not finish the recording, its exit status is not 0.

**A program that `memlive record` starts** (after `--`) runs as it does without memlive:

- The program keeps its input, its output and the terminal. memlive prints its own messages to
  standard error, so `memlive record -o out.mlvr -- cmd | wc -l` only counts the lines that the
  program prints. While the program uses the whole screen, as an editor does, memlive keeps its
  messages back.
- Ctrl-C goes to the program. Many programs need a moment to end after that, and memlive records
  until they have ended. If the program still runs two seconds later, memlive tells you so, and
  the next Ctrl-C ends the program. memlive doesn't do this for programs that react to single
  keys, such as an editor, a shell or Python's prompt: end these as you always do.
- memlive ends with the exit status of the program. If a signal ended the program, the same
  signal ends memlive.
- When the `--duration` is over, memlive ends the program. Its own exit status is then 0.

If memlive itself fails, it prints an error, and its exit status is one that programs rarely use:
127 if there is no such program, 126 if the program cannot be executed, and 125 for everything
else, such as a recording that is incomplete. `env` and `timeout` use the same numbers.

`memlive record` records one process. If this process starts others, as a shell script or `make`
does, memlive tells you at the end. To record all of them, each in a file of its own, use
`memlive run -f --record FILE -- PROGRAM`.

If the file from `-o` exists already, memlive replaces it, and says so. If another memlive is
still writing to it, or if memlive cannot write there, it stops before it starts the program.

You can write durations as a number of seconds, or with `ms`, `s`, `m` or `h` (`500ms`, `90s`,
`10m`). Sizes are in bytes, or with `K`, `M`, `G` or `T` (powers of 1024).

**Levels.**

- **Full** (the default) keeps every event.
- **Snapshots** (`--level snapshots`) only keeps a snapshot of the program every 10 seconds
  (or as often as `--every` says). This is for programs that you watch for hours. A replay then
  goes from one snapshot to the next.
- **Filtered** (`--level filtered`) only keeps some of the heap blocks: those allocated by a
  function (`--site`), by a thread (`--thread`), or from a minimum size on (`--min-alloc`). Frees
  and everything else are kept. A replay cannot tell whether the rest of the heap was in use or
  free.

**The flight recorder** (`--keep-last`) only keeps the last minutes in a temporary file, and
saves them when something happens. `--save-on` says what, and you can use it several times:

| `--save-on` | Saves when |
|---|---|
| `rss>2G`, `heap>1G`, `site:NAME>100M` | the program has more than this in RAM or in its heap, or one site has more than this |
| `mark`, `mark:LABEL` | the program sets a mark (see [Annotating your program](#annotating-your-program)) |
| `signal` | you send memlive a signal with `kill -USR1` |
| `crash`, `exit` | the program crashes, or ends |

Without `--save-on`, memlive saves on a crash or on the signal. Each time, it saves the last
minutes and the five seconds after (`--after`) to the file from `-o`, for example `leak.mlvr`,
then to `leak-2.mlvr` and so on. It never replaces a file: if `leak.mlvr` exists already, from an
earlier crash for example, memlive uses the next free number and tells you the name. Recording
goes on while memlive saves. If another trigger fires in that time, its events go into the next
file.

The last minutes are kept in a hidden file next to the output (`.leak.mlvr.rolling-PID`, with the
ID of memlive). memlive deletes it at the end. If it could not save, for example because the disk
is full, it keeps this file under the name of the next save, tells you where it is, and its exit
status is not 0. If everything was saved, memlive ends like the program that it started, so that
a service manager sees a crash and can start both again.
If memlive itself was killed, or the computer went down, the file is still there.
The next flight recorder with the same `-o` then keeps it in the same way, and `memlive repair`
makes a whole recording of it.

### Replay

With `-f`, every child process gets its own recording, named after the recording of the program
and the ID of the child (`out-1234.mlvr`, or `out-1234-2.mlvr` if there is such a file already).
`memlive replay` can show the recordings of a program and its children together, at the same
moment. Press `P` to switch between them.

- A recording contains a summary at its end, so that it opens at once, and `B` finds the history
  of an address quickly.
- If memlive was killed, or the file was cut short or damaged, you can still open the recording
  (see [A damaged recording](#a-damaged-recording)).
- Newer versions of memlive can open recordings from older ones, from format version 32 on. If a
  recording was made by a newer memlive or is too old, memlive says which version wrote it.

### A damaged recording

A recording consists of chunks with a few thousand events each, and every chunk has a checksum.
If memlive was killed or the file is damaged, memlive uses every chunk that is still complete:

- Where events are missing, the Events tab shows how many, and up to which time. memlive does
  not know what happened in them: a block that was freed in a missing part still looks live, and
  new memory is missing on the map. The header shows `INCOMPLETE` until the next snapshot in the
  recording, usually a few seconds later. From there on, everything is correct again.
- Help (`?`) lists the missing parts, and from when on everything is known again.
- Everything after the last complete chunk is lost. The status line says how much of the file
  could not be read.
- The beginning of a recording says which program was recorded, and when. If this part is damaged,
  memlive shows the rest, and tells you that the name, the command, the process ID or the start
  time may be wrong. If the format version in it is damaged, memlive cannot read anything.

A damaged recording takes longer to open, because memlive has to read every event again.
`memlive repair` makes a new recording that opens at once:

```
memlive repair out.mlvr                 # writes out-repaired.mlvr
memlive repair out.mlvr -o whole.mlvr
memlive repair out.mlvr --in-place      # replaces out.mlvr
```

It prints what is damaged and which events are missing, and the new recording says so too. The
damaged file stays as it is, unless you use `--in-place`. If `out-repaired.mlvr` exists already,
memlive writes `out-repaired-2.mlvr`. If the recording is not damaged, memlive writes nothing.
You can also repair a recording that memlive is still writing: you get a copy of the part so far,
but you cannot replace the file itself.

### What a recording holds

A recording contains what memlive saw:

- when and where it was made: the kernel, the boot ID of the machine, the processor architecture,
  the page size and the version of memlive;
- the ID, the name and the whole command line of the program;
- the paths of its files, which can contain the name of your home directory;
- the names of its threads, its child processes and the programs that it executed;
- the labels of its marks and the names of its memory pools;
- the names of the functions in its call stacks;
- the warnings that memlive printed.

A recording only contains the contents of memory if you saved them with `X`, and it never
contains the environment variables of the program. Still, a command line can contain a password.
Check a recording before you share it, or remove private data (see
[Leaving out private data](#leaving-out-private-data)).

### Export

`memlive export` can turn a recording into something that people without memlive can open:

| Format | What you get |
|---|---|
| `html` | a report as a single page: how the program ended, what it leaked, its memory over time, the allocation sites by live bytes and by growth with their call paths, the bad frees, and what is missing in the recording |
| `cast` | the replay as a terminal video |

It can also export the data for other tools:

| Format | What you get |
|---|---|
| `pprof` | the live heap by call stack. With `--range`, also what was allocated in that time and how much of it is still live at the end. Frames include files, lines and inlined functions (`pprof -list FUNCTION` shows the bytes by line), and the files with their build IDs |
| `chrome` | counters, threads and marks over time, as JSON for Perfetto or `chrome://tracing` |
| `csv` | the mappings and the live blocks |
| `jsonl` | all events, one JSON object per line, for your own scripts |

Use `--at` to choose the moment for `pprof` and `csv`, and the moment whose allocation sites a
report shows (by default, the end). Use `--range` to choose a part of the recording for `pprof`,
`jsonl` and `cast`. Both are in seconds from the start: `T1..T2`, `..T2` or `T1..`.

A recording of snapshots (`--level snapshots`) has no events. So `jsonl` and `pprof --range` do
not work with it, and `--at` takes the last snapshot before the moment that you choose.

memlive writes the file next to the recording, with the same name and the ending of the format
(`.html`, `.cast`, `.pb.gz`, `.json`, `.csv` or `.jsonl`). If there is such a file already,
memlive keeps it and adds a number to the new name (`out-2.html`). With `-o`, you choose the name,
and memlive replaces a file of that name. `-o -` writes to standard output, for another program
to read. For `pprof`, this must be a pipe or a file, because the format is binary.

**To compare two recordings**, for example of a program before and after a change, export both
for `pprof` and give both files to Go's `pprof`:

```
memlive export before.mlvr --format pprof --at 3.7 -o before.pb.gz
memlive export after.mlvr --format pprof --at 4.2 -o after.pb.gz
go tool pprof -top -diff_base=before.pb.gz after.pb.gz
```

This lists how much more or less memory each function holds in the second recording. The times
here are those of the peaks, when each program held the most memory. The report at the end of a
recording says when that was: `peak: 76.2 KiB live at +3.700s`.

**A report** is a single file that loads nothing from the internet and runs no scripts. You can
open it from your disk, an email or a bug tracker. It shows the same numbers as a replay. If
something is missing in the recording, the report says so at the top.

**A cast** has the format of asciinema. `asciinema play out.cast` plays it in a terminal, and
`agg out.cast out.gif` turns it into a GIF. It plays at the original speed, or faster if it would
take longer than a minute.

| Option | |
|---|---|
| `--size 120x44` | the size of the terminal in the video, in columns and rows |
| `--speed N` | how many times faster than the original it plays |
| `--range T1..T2` | the part of the recording that it shows |
| `--tab sites` | the tab that it shows (by default, the map) |
| `--color site` | how it colors the map, as with `c` |

#### Leaving out private data

With `--redact`, an export contains nothing personal about you:

- the arguments of the program are removed, and only its name is left;
- the names of home directories are replaced by `~`: `/home/NAME`, `/Users/NAME`, `/root` and
  your own. If another person's home directory has a space in its name, only the part before the
  space is removed;
- the labels of marks are replaced by `mark` (marks that memlive numbered keep their names);
- contents of memory that you saved with `X` are removed;
- the boot ID of your machine is removed, because its logs contain it too.

The names of programs, threads, functions, files and pools stay, and so do the kernel version and
the times, because the export would be useless without them. Check them before you share the
file.

`--format recording --redact` writes a recording without this data, `out-redacted.mlvr`. You can
replay and export it like any other.

### Ending

If you send memlive SIGTERM or close its terminal, it ends as if you had pressed `q`: it finishes
its recordings and ends the program if it started it. A program that `memlive record` started
notices too that the terminal was closed, and has two seconds to end by itself. With `nohup`,
`memlive record` keeps running after you close the terminal.

If you press Ctrl-C while `run` or `record` still prepares the program, memlive never starts it
and records nothing. It prints that it was interrupted, also to the file from `--log`.

## Core files

A core file contains the memory of a program, its threads and their registers at one moment. The
kernel writes one when a signal ends a program, and gdb's `gcore` writes one of a program that
keeps running. Open it with:

```
memlive core core.1234
```

You see it as a session that does not change. You don't need root, the program or gdb.

**What happened comes first.** Instead of the timeline, a panel shows which signal ended the
program, the address and what it means, which thread got the signal, and the call stack, with
files and lines if the program has debug information. If the program was ended by a library, the
panel names the function that the program called:

```
SIGABRT (6) ended the program: "free(): double free detected in tcache 2"
called by 7 functions of libc.so.6 ← tcache_double_free_verify ← boom crash.c:24 ← worker crash.c:28 ← …
```

The text in quotes is from glibc. It leaves it in the memory of the program when malloc finds a
damaged heap, when an assertion fails, or when a function notices that it would write past the end
of its buffer.

The map starts at the address of the signal if there is memory. A null or wild pointer points to
no memory, so the map then starts at the stack of the thread, with the variables and callers that
led there (press `x` to see the bytes). Press `E` to go back to it.

**What works as with a running program:**

- the map, colored by kind, permissions, file, arena or block size;
- the hex view, where you can follow pointers with `f`;
- the search with `/`, also for contents. It searches everything in the file and says how much of
  the memory is missing;
- the heap: when memlive opens the file, it walks the heap once, so the map shows the blocks, and
  the Heap tab works;
- `p` to find what points to a block, and `R` to see what keeps the memory alive and what leaked;
- `g` for addresses, mappings and functions;
- `S` to save the screen as a picture, so you can show the crash to others. You cannot export a
  report or a cast from a core file, only from a recording.

**The Threads tab** lists all threads. The thread that got the signal comes first. For each thread,
it shows the function where it was, and the first function of the program itself in its stack.
Below the list, you see the call stack and the registers of the selected thread, and what they point
to.

- The stack has a row for every function, including inlined ones, with the same numbers as in gdb.
  Each row shows the position in the program or library (such as `libc.so.6+0x9cf2`, which you can
  give to `addr2line`), the address of the instruction and the size of the frame. The first function
  of the program itself is bold, and functions of the C and C++ libraries are dim. If a function
  calls itself many times, this is a single row with the number of calls (`2031 × parse_list
  json.c:80`), so you can see how a stack overflow started. The row *signal: the kernel called
  the function above* shows where a signal handler was started.
- Press `l` to go into the stack. `j` and `k` choose a function, Enter shows its frame on the map, and
  `h` goes back. If there isn't enough room for both, `r` switches between the registers and the
  stack.
- If the cursor is on a stack, the inspector shows which function owns that part, and whether the
  return address is there. On a narrow terminal, the lines under the map name the function.

memlive does not guess the stacks. It uses the unwind information in the program and its libraries,
also for signal handlers and calls through a bad pointer. If that information or a part of the stack
is missing, the stack ends there and says why, for example because a library was updated since. The
panel then shows a `?` at the end of its call stack.

**What a core file doesn't contain**, memlive cannot show: which pages were in RAM, the names of the
threads (except of the main thread), which code allocated a block, and when anything happened. If
you press a key that needs this, memlive tells you why it does nothing. Three things look different:

- **Permissions** have three letters, because a core file doesn't say whether memory is private or
  shared. `?` stands for a permission that the file doesn't say. gdb marks all memory as readable and
  leaves out code. memlive then shows the permissions from the program file itself, and the
  inspector says so ("from its file's headers").
- **Contents that memlive doesn't have** are shown as `??`, and the inspector and the hex view say
  why. Core files leave out the code and constants of the program and its libraries, so memlive reads
  those from the files on your machine (see below).
- **Unlisted addresses**: gdb silently leaves out some memory, such as the kernel's own pages
  (`[vvar]`) and memory that the program marked as not to be dumped. memlive shows such addresses as
  *unlisted* instead of unmapped.

**The files of the program and its libraries** contain the code, the names of functions and the
unwind information. memlive looks for them at their original paths and next to the core file. It only
uses a file if it is from the same build: the build ID and the program headers must match the core
file. If you have updated the system or use another machine, tell memlive where to find them:

```
memlive core core.1234 --files ~/build --files ~/rootfs
```

In such a directory, memlive finds a file by its name, by the name that programs use for it
(`libz.so.1` for `libz.so.1.3.1`), or under its original path, as in a copy of that machine's file
system. These directories come before the original paths, so you can also use a build that still has
its debug information. memlive also looks for debug files there: by name (`prog.debug`, `main.dwo`),
by build ID (`.build-id`), and as under `/usr/lib/debug`. If a file is missing or from another
build, the panel and the Help tab say so.

**How to get a core file:**

| | |
|---|---|
| `ulimit -c unlimited`, then run the program | the kernel writes the file that `/proc/sys/kernel/core_pattern` names, usually `core`, unless it passes it to a program (see below) |
| `coredumpctl dump -o core` | the latest crash that systemd saved; give a PID or the name of a program to choose another one |
| `apport-unpack REPORT DIR` | a crash report of Ubuntu from `/var/crash`; the core file is `DIR/CoreDump` |
| `gcore -o core PID` | a running program, which keeps running; gdb writes `core.PID` |

**What can be missing.** The panel and the beginning of the Help tab (`?`, then Home) tell you:

- If the file was cut short, by `ulimit -c` or a full disk, memlive opens what is there.
- gdb stops at the first page of a mapping that it cannot read, and writes zeros for the rest. With
  glibc 2.42 or later and Linux 6.13 or later, this loses the stacks of all threads except the main
  thread, because they share a mapping with guard pages. memlive shows them as missing. The core
  files of the kernel don't have this problem.
- If `R` could not read some memory, it says so, because pointers to a block may be there.

If the file is compressed, memlive tells you the command that unpacks it. It cannot open core files
of 32-bit programs or of another type of processor.

## Options and environment

### What memlive collects, and what it costs

You can use these with `attach`, `top`, `run`, `record` and `serve`:

| Option | What it does |
|---|---|
| `--via auto\|ebpf\|poll` | how memlive follows mappings and threads: with eBPF, or by reading `/proc` |
| `--alloc-via auto\|agent\|uprobes` | how memlive traces allocations: with its agent or with eBPF uprobes |
| `--alloc state` | only keep the blocks that are live now, and read them once a second, without any history. This is for programs with millions of allocations per second, and needs eBPF. `--alloc off` doesn't trace allocations at all |
| `--min-alloc 4K` | ignore smaller allocations. memlive then cannot tell whether the rest of the heap is in use or free. This only works with uprobes, and with `record --level filtered`. The agent always reports every call, and memlive tells you so |
| `--frames N` | how many frames of each call stack the agent keeps (16 by default, 1 to 64). See [Call stacks](#call-stacks) |
| `--hz N` | how many times per second memlive reads the list of mappings (10 by default, 1 to 100) |
| `--smaps-every N` | how often memlive reads the RSS, PSS and swap of each mapping, in seconds (2 by default) |
| `--no-smaps`, `--no-pages` | don't read these numbers, or don't check which pages are in RAM |
| `--no-heap-walk` | don't walk the heap when memlive attaches |
| `--no-leak-scan` | don't stop the program at its exit to look for leaks. See [Leaks at the end of a run](#leaks-at-the-end-of-a-run) |
| `--debuginfod[=URL]` (also with `core`) | download the names of functions for stripped programs. See [Names of functions](#names-of-functions) |

### Recordings and child processes

Every command only accepts the options that it can use. If you use one in the wrong place, memlive
tells you where it belongs.

| Option | What it does | Commands |
|---|---|---|
| `-f` | also follow the child processes | `attach`, `top`, `run`, `serve` |
| `--record FILE`, `--no-dvr`, `--rewind-limit SIZE` | see [Recording](#recording-replay-and-export) | `attach`, `top`, `run` (and `view`) |
| `--log FILE` | write every message of the session to a file, with the time and the process | `attach`, `top`, `run`, `record` |

### Allocation sites

The site of a block is the first function in its call stack that is your program's own. memlive skips
malloc, `operator new`, and the functions of the C library and of the C++ and Rust standard libraries,
because they allocate memory for the code that called them. If your program allocates through its own
function (such as `xmalloc` or `g_malloc`), every block seems to come from that function. With
`--site-skip PREFIX`, memlive also skips functions whose name starts with PREFIX, so the callers of
your function become the sites:

```
memlive run --site-skip xmalloc --site-skip xstrdup -- ./prog
```

- You can use the option several times. Write the name as the code shows it, without a return type:
  `--site-skip Arena::` matches `Node* Arena::make<Node>()`, and `app::Arena` matches Rust's
  `<app::Arena as Clone>::clone`.
- If a program contains the C library itself (it is statically linked), memlive can recognize the
  library's functions only by their names. A few of them can then still appear as sites.
- This also applies to the code that made a mapping, in the Mappings tab and the inspector.
- You can use it with `attach`, `top`, `run`, `view`, `replay` and `export`, and with `record` for
  `--save-on site:` and for the report at the end. With `serve`, use it in the viewer instead.
- A recording contains the names of the functions, but not this option. Use it again when you replay
  or export the recording. The Help tab lists the prefixes in use at its beginning.

If the program has debug information, inlined functions can be sites too. Two allocations in the same
function belong to the same site, as in pprof. Press `L` in the Sites tab to split the sites by line
(`build tree.cc:57`).
This changes the Sites tab, its call paths, the map, solo mode and the leak scan. Growth is always
shown per function. Press `L` again to join the lines. Recordings contain the lines, so this also works
on a machine without the program.

### Options of the agent

You can use these with `run`, `record` and `serve`:

| Option | What it does |
|---|---|
| `--on-full drop` | if the agent has data that memlive has not read yet, drop it instead of making the program wait. memlive then counts the lost calls, and the heap view can be wrong. By default, the program waits and nothing is lost |
| `--unwind fp` | only use frame pointers for call stacks. See [Call stacks](#call-stacks) |
| `--no-free-stacks` | don't record the call stack of frees. This makes the agent about a tenth faster, but a double free then shows only one call stack |
| `--python-objects` | show the small objects of a Python program too. This makes the program slower. See [Python programs](#python-programs) |
| `--as-root` | with sudo, run the program as root too. By default, it runs as you (see [With or without root](#with-or-without-root)) |
| `--program-output FILE` (`run`, `record`) | write what the program prints to this file. memlive adds to the end of an existing file. You can also use a terminal, `/dev/null` or a named pipe. Without this option, `run` throws the program's output away, and `record` doesn't touch it. `run` doesn't have `-o` (`record` does), and memlive tells you which option you need instead |

### Environment variables

| Variable | What it does |
|---|---|
| `MEMLIVE_GRAPHICS=off` | always show the minimap as dots, never as a picture |
| `MEMLIVE_NO_MOUSE=1` | don't use the mouse (any value works) |
| `MEMLIVE_CELL_SCALE=2` | start with cells 2 times as wide and high as normal, or with `4` or `8` as many times (see [Larger cells](#larger-cells)) |
| `MEMLIVE_DEBUGINFOD=1` | always use `--debuginfod`, or give the servers instead of `1`. sudo removes environment variables, so use the option there |
| `MEMLIVE_REORDER_MS` | how long memlive waits for events from other threads, to show all events in the right order (60 ms by default). On a very slow or emulated machine, events can arrive later than that, and memlive then shows frees of unknown blocks. `MEMLIVE_REORDER_MS=200` waits longer, so everything appears a bit later |
| `NO_COLOR=1` | `memlive show` prints letters in place of colors (any value works) |
| `COLUMNS`, `LINES` | the size for which `memlive show` draws the map in a pipe. `watch` sets them |
| `COLORTERM=truecolor` (or `24bit`) | use 24-bit color; otherwise memlive uses 256 colors |
| `MEMLIVE_NO_EBPF=1` | when building: leave out the eBPF programs |
| `MEMLIVE_REQUIRE_EBPF=1` | when building: stop with an error if the eBPF programs or the agent cannot be built |

## Annotating your program

With `include/memlive.h`, a C or C++ program can name its own memory pools and set marks:

```c
#include "memlive.h"

void *p = my_pool_get(pool, n);
MLV_ALLOC("particles", p, n);
/* ... */
MLV_FREE("particles", p);
MLV_MARK("level loaded");
```

The Sites tab then lists every pool with its own color, and its blocks appear in the inspector and in
histories (`B`). Marks appear on the timeline, and a flight recorder can save when one is set
(`--save-on mark:LABEL`). Names and labels can be up to 64 bytes long.

You don't have to link anything:

- If memlive starts the program, its agent provides the functions that the macros call.
- Without memlive, these functions don't exist, and each macro only checks a null pointer.
- If memlive attaches as root, it uses probes in the macros (USDT probes, one `nop` each). If you
  define `MEMLIVE_NO_USDT`, the macros contain no probes.

## Troubleshooting

`memlive doctor PID` tells you what memlive can see of a process. In a session, the beginning of the
Help tab (`?`, then Home) lists what was lost and why. Some common problems:

- **`sudo: memlive: command not found`.** Install memlive where sudo looks for programs (see [Building
  and installing](#building-and-installing)), or use its path. The commands with `sudo` that memlive
  names in its messages have the path already, if they need it.
- **A program that needs root doesn't work with `sudo memlive run`.** memlive runs it as you, not as
  root. Add `--as-root` before the `--` if you trust the program.
- **You don't see any allocations without root.** `attach` can only trace allocations as root. The
  first message on the screen names the command. Or use `memlive run` to start the program instead.
  If `run` cannot trace them either, memlive tells you why:
  - a statically linked program cannot load the agent;
  - the loader of setuid and setgid programs ignores `LD_PRELOAD`;
  - a malloc in the executable replaces the agent.

  As root, memlive can trace all of these with uprobes, except a Rust allocator in a stripped program.
- **eBPF doesn't work, even as root.** Run `sudo memlive doctor`. It tells you whether memlive was built
  with its eBPF programs, whether kernel lockdown blocks them, and whether the kernel accepts them.
- **The hex view, a search, a heap walk or a pointer scan doesn't work.** To read the memory of a
  program, memlive needs permission to trace it (see `ptrace_scope` in
  [Requirements](#requirements-in-detail)). Heap walks, pointer scans and saving contents with `X` also
  have to stop the program. This doesn't work while a debugger or strace is attached, because only one
  program can trace a thread at a time.
- **memlive left out a part of the heap.** When memlive attaches, the heap walk may only take 100 ms.
  Press `A` to walk the whole heap.
- **On a slow machine, data is lost or memlive shows frees of unknown blocks.** Try `MEMLIVE_REORDER_MS`
  (see [Environment variables](#environment-variables)). By default, the program waits instead of losing
  anything (`--on-full`).
- **The kernel skipped some of memlive's eBPF programs.** This happens if another eBPF program runs on
  the same processor at that moment, for example from another monitoring tool, or when `--alloc state`
  reads the live blocks. Changes to mappings and threads can then be missing until memlive compares its
  map with `/proc` again. Allocations are not affected. Most kernels before Linux 6.7 don't tell memlive
  when they do this, and Help says so under *losses*.
- **memlive stopped tracing allocations when a thread ended.** memlive normally puts its uprobes on all
  threads of a program through the kernel's tracefs. Without tracefs, it can only use one thread, and the
  kernel removes the uprobes when that thread ends. memlive tells you about it. To avoid this, mount
  tracefs: `sudo mount -t tracefs nodev /sys/kernel/tracing`.
- **memlive refuses to open a recording.** It was made by a newer memlive, or by one before format
  version 32. The message says which version and commit wrote it. Open it with that version. If your
  version is older, you can also use a newer one.
- **Functions look like `libc.so.6+0x9cf2`, or have no lines.** The file has no names in it.
  `memlive doctor PID` lists such files, and `--debuginfod` downloads the names (see
  [Names of functions](#names-of-functions)).
- **The mouse doesn't work in tmux.** Add `set -g mouse on` to your tmux configuration.
- **`y` says that it copied something, but pasting gives nothing.** Some terminals don't accept text from
  programs, or only if you turn it on. tmux 3.2 and later passes the text on if memlive runs on the same
  machine. For older versions, or if memlive runs on another machine over ssh, add `set -s set-clipboard
  on` to your tmux configuration.
