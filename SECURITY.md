# Security

memlive often runs as root, and it reads data that other programs control.
This page explains what memlive trusts, how it handles each kind of input, and
where the limits are.

## In short

- **A program that you start with `sudo memlive` runs as you, not as root** (see
  [Programs that memlive starts](#programs-that-memlive-starts-with-sudo)). Only
  `--as-root` runs it as root. Never use that option for a program that you don't
  trust.
- **memlive itself is root then**, also its interface and the code that reads the
  program's files. To run only the collecting part as root, use `sudo memlive
  serve`, and `memlive view` as yourself. The collecting part still reads
  the program's files as root.
- **memlive does not connect to other machines**, with two exceptions:
  `--debuginfod` (see [What memlive sends](#what-memlive-sends-and-to-whom)),
  and `memlive view` with a command that connects, such as ssh (see [Through
  ssh](#through-ssh-or-into-a-container)).
- **Recordings can contain private data**: the command line of the program,
  the paths of its files, and the contents of memory if you saved them with
  `X`. Check a recording before you share it (see [What a recording
  holds](MANUAL.md#what-a-recording-holds)), or remove private data from it
  (see [Leaving out private data](MANUAL.md#leaving-out-private-data)).

## What memlive reads, and how

memlive assumes that the program it watches may be hostile, and so may
recordings and core files from other people. With sudo, it reads all of this as
root.

### The memory of the program

memlive reads memory as data (for heap walks, pointer scans, searches, the hex
view and the copy at the exit) and never executes it.

A heap walk checks every size and address before it uses it. It also has a time
limit, which covers everything from the moment it starts to stop the program's
threads until the last thread runs again, including all retries: 100 ms when
memlive attaches, one second with `W`. If the heap is damaged, manipulated or
too large, the walk ends early and says where, and the program continues. With
`A`, the walk has no time limit, but it still stops at the first record that
cannot be right.

When a program with memlive's agent exits, memlive copies the memory that the
program wrote, including its contents, and looks for leaks in the copy
(`--no-leak-scan` turns this off). This stops the threads for at most 100 ms,
and memlive copies each process only once. A copy of more than 64 MiB uses at
most half of the available memory, and never more than 2 GiB. memlive deletes
the copy as soon as the scan is done. It never records it or sends it to a
viewer.

### Text from the program and from `/proc`

This includes the name and command line of the program, the names of its
threads, the paths of its files, its functions and its marks. Everything in them
that could control a terminal (escape sequences, characters that change the
direction of text) is escaped when memlive prints it, and removed from the
interface. A field in a CSV file that could start a formula in a spreadsheet is
written as plain text. What `y` copies is always a single line without such
characters, so nothing runs by itself if you paste it into a shell or a debugger.
memlive never reads your clipboard.

In a report or a saved picture, the browser shows this text as it is and never as
HTML, and both files tell the browser not to run or load anything. A cast only contains colors, and the
positions of the characters that memlive draws.

### tmux

In tmux, memlive uses the `tmux` command to ask whether your terminal can show
images, and to copy with `y`. A tmux server can run programs when it is asked
something. With sudo, memlive therefore runs `tmux` as the user who ran sudo. If
there is no such user, root only asks a tmux server of its own.

### The files of the program

memlive reads the symbols, unwind information and probes of the executable and
its libraries, with sudo as root. It only opens the exact file that is mapped:
through `/proc/PID/map_files` as root, or otherwise inside the root directory of
the program. The file must be a regular file, must have the same inode as the
mapping, and must not be larger than 1 GiB. If a file was replaced since the
program mapped it, or if there is a link at its path (to a device, a named pipe
or another file), memlive doesn't read it.

If a file is cut short while memlive reads it, the kernel sends memlive a signal
(SIGBUS) that would normally end it. memlive catches this signal and stops reading
the file.

### Debug files

The names and lines of a stripped file are in a debug file. memlive looks for it
by the build ID of the file and by the name in its link. If that link contains a
path instead of a name, memlive ignores it, because it could point to any file. A
debug file must be a regular file of at most 1 GiB with the same build ID. For
files without a build ID, the checksum in the link must match. A debug file can
refer to another one that contains shared parts. memlive opens that one in the
same way and checks its build ID too.

A program that was compiled with `-gsplit-dwarf` contains the paths of its `.dwo`
files, and such a path can point to any file. memlive only opens regular files of
at most 1 GiB there, and only uses a file with the ID that the program names.

None of this proves who made a file, so memlive treats all of its contents as
untrusted data.

memlive unpacks compressed sections itself. It stops at 1 GiB, and at a quarter of
the available memory for all debug files together, no matter how large a file claims
to be. If memlive cannot read the debug information of a file, it uses only the
symbol table, or no names at all, and tells you so. The session continues.

### The memory shared with the agent

The program can write to this memory, and memlive reads it as root if you use
sudo. So memlive treats it as data from the program:

- all sizes come from memlive's own settings;
- if a record is inconsistent, it is counted as lost;
- a block at an address that no program can have is ignored, and memlive tells you so;
- a record cannot claim a time from before memlive started, or from the future;
- nobody can change the size of the memory files;
- memlive checks the file descriptors that it copies when it attaches;
- the agent checks that a file is memlive's before it writes to it;
- memlive only follows a child process if the kernel confirms that it belongs to
  the program: it is a child of a process that memlive follows, or it has this
  memory, which a process gets from its parent.

### Recordings from others

The memory that memlive uses to read a recording is limited by the size of the
recording: 1024 times its size, or at least 32 MiB (at least 144 MiB for saved
contents). memlive checks the sizes of every chunk before it reserves memory for
it, checks its CRC-32 before it unpacks it, and checks that the unpacked data has
the expected size. The header, the contents and any saved state of the program
must agree with each other. Damaged chunks are refused.

If a recording has no index, and with `repair`, memlive searches the file for the
chunks. If a file contains many false chunk headers, memlive reads at most four
times its size (and at least 64 MiB), and ignores the rest. Text from a recording
is treated like text from a program. Blocks at addresses that no program can have
are ignored. Apart from this, memlive trusts the numbers in a recording: for
example, a recording can claim that the program used a lot of memory, which makes
the replay use more memory too.

### Core files from others

memlive never executes anything from a core file, and checks every offset, number
and size before it uses it. It leaves out mappings that cannot exist, such as two
mappings at the same address, and tells you how many. It reads at most 1,048,576
program headers, 131,072 threads and 64 MiB of each note. It does not reserve
memory just because the file claims a size, so a small file that claims terabytes
opens with little memory. The heap walk uses at most half of the memory that is
available when it starts. A call stack is only followed upwards, for at most
524,288 frames per thread and 1,048,576 frames in total, and for at most
20 seconds. An expression in the unwind information may have at most 1000
operations, and an entry at most 1 MiB. memlive reads at most 1 KiB of the message
that glibc left when it ended the program, and treats it like all other text from
the program.

A core file names the program and its libraries. To show their code and the names
of their functions, `memlive core` looks for them at those paths on your machine,
next to the core file, and in the directories from `--files`. Such a path can point
to any file that you can read. memlive only opens regular files of at most 1 GiB. If
the build ID and the program headers of a file don't match the core file, memlive
only reads its ELF headers. This check tells one build from another, but a file can
be made to look like the right one. So a library that someone sends you together
with a core file is as untrusted as the core file itself, and memlive reads it just
as carefully.

`memlive core` doesn't need root, so there is no reason to run it with sudo.

## What memlive sends, and to whom

Nothing, to nobody, unless you ask for it. memlive itself contains no code that
uses the network. To watch a program on another machine, `memlive view` starts the
command that you give it, such as ssh, and talks to the other side through it (see
[Through ssh, or into a container](#through-ssh-or-into-a-container)).

With `--debuginfod`, or with the environment variable `MEMLIVE_DEBUGINFOD`,
memlive asks debuginfod servers for debug files. It uses the servers that you give
it, or the ones from `DEBUGINFOD_URLS` or `/etc/debuginfod`. Without the option or
`MEMLIVE_DEBUGINFOD`, memlive never asks a server, even if `DEBUGINFOD_URLS` is
set.

**What is sent:** only the build ID of a file, as part of a web address, and nothing
about you or the program. This happens once per session for each stripped program or
library in a call stack whose debug file is missing on your machine, including your
own stripped programs. The server sees your address and the time, and it can tell
which version of which program you use, if it knows the build ID.

**How:** memlive runs `curl` as the user who ran sudo, or as `nobody` if there is no
such user, but never as root. curl only uses HTTPS, also when a server redirects it,
except on your own machine. It ignores its configuration file and only gets `PATH` and
the variables for proxies and certificates from memlive's environment. It writes to a
file that memlive opened as that user, and the kernel limits that file to 1 GiB and to
half of the free space.

**What is recorded:** which files have no debug file and why, but not which server was
asked. Names from a server are in the recording like all other names. `--redact` keeps
the names of functions and files, but removes home directories from paths.

**What memlive accepts:** only ELF files with the right build ID. A server could still
send wrong names and lines for that build ID, so only use servers that you would also
use with your debugger. memlive reads downloaded debug files as carefully as all others.

## Programs that memlive starts with sudo

`sudo memlive run`, `record`, `serve` and `demo` start the program as the user who ran
sudo. It is the same with doas and pkexec.

- The program has the user ID, the group and all other groups of that user, and no
  capabilities. It has them before any of its code runs, and it cannot get root back. As
  always, a setuid program runs with the rights of its owner.
- memlive asks the program's dynamic loader which libraries the program will load. The
  program chooses that loader, so memlive runs it as the user too.
- `HOME`, `USER`, `LOGNAME` and `SHELL` are the user's, unless you set them yourself. The
  variables in which sudo, doas or pkexec names the user are removed. All others stay as
  they are, for example the `PATH` that sudo sets.
- From memlive, the program only inherits its input and output, and the open file with the
  agent's data. If no file can hold the agent's library, it inherits that one too.
- memlive also starts a small process as the user, a shell that only waits. It keeps the
  agent's files open, for the programs that your program executes. The kernel doesn't let
  them look for those files in memlive, which is root's. The process has nothing else of
  memlive's, and it ends when memlive does.
- sudo often makes a new terminal for the command that it runs, and gives it to root. While
  the program runs, this terminal belongs to the user, as the one that you typed the command
  in does.
- If memlive cannot make sense of the variable that names the user, or cannot become that
  user, it doesn't start the program.

The program is root in two cases: if you use `--as-root`, and if no such variable is there,
as after a login as root. `memlive view -- COMMAND` is different: it runs its command as the
user that memlive runs as, so with sudo as root.

## The agent's library

Programs that memlive traces load the agent, a small library, from a file in
`~/.cache/memlive`, or in `/run/memlive` if memlive runs as root. Whoever can change this
file can run code in those programs. So memlive only uses the file under these conditions:

- the directory and the file belong to the user who runs memlive (root for
  `/run/memlive`), and nobody else can write to them;
- the file has exactly the contents that memlive carries inside itself. memlive checks this
  each time, and writes the file again if it differs.

A program of the same user could still change the file after this check. But such a program
can already change the files that your shell runs when it starts.

## What memlive writes as root

Files that memlive writes belong to the user who ran sudo: recordings, exports,
downloaded debug files and the output of the program. memlive creates them as that
user, so only where that user may write, and never through a link. If the file exists
and belongs to root, or has a second name (a hard link), memlive refuses to use it. The
output of a program can also go to a terminal, `/dev/null` or a named pipe, if the user
may write to them.

## The socket of `serve`

The socket belongs to the user who started `memlive serve`, with mode 0600, so only that
user and root can connect. But this includes every program of that user, not only
`memlive view`. Any program of that user can connect and do everything that a viewer can
do, even if `ptrace_scope` does not allow it to trace the watched program itself.

All users share the temporary directory, so another user could put a socket there and
show you something false. Without a path, `memlive view` therefore only connects to a socket
that belongs to you or to root, and checks that the program at the other end does too.

### What a viewer can do

- Read any memory of the watched processes, up to 1 MiB per request, and search all of
  their memory in RAM.
- Copy memory at a mark, walk heaps and search for pointers. Each of these stops the
  threads of the program for a moment.
- Set marks.
- With `-f`, make `serve` follow a child of a watched process.
- Slow down the program and the other viewers. If a viewer reads too slowly, memlive
  waits for it, and the program waits with it. memlive disconnects a viewer that reads
  nothing for 30 seconds. Viewers that stop reading can therefore block the program for
  up to 30 seconds, and they can connect again after that.

### Which processes memlive serves

Only the program and the children that it follows:

- `serve` only follows a process if the kernel says, at that moment, that its parent is a
  process that it already follows. So it never follows a child whose parent has ended. It
  also never follows a process of another user, unless the program runs as root.
- It only loads the agent into a child that it has followed since its fork.
- When a process has ended, memlive sends nothing that was read with its ID, because the
  kernel can give the ID to a new process, maybe one of root's. It also sends no more
  events of that process, except the names for call stacks that were recorded before its
  end. `serve` tells you how many events it left out. Every request about such a process
  is answered with a message that it has ended.
- If a process starts to run as another user, for example after it executed a setuid
  program, memlive sends nothing more about it.

### What a viewer cannot do

- Add anything to the recorded data except marks, and copies of memory at marks, with
  labels of up to 256 bytes.
- Send a request larger than 64 KiB. The only exception is a leak scan, which can contain
  up to 2,097,152 blocks and takes up to 40 MiB.
- Run more than one scan or search at a time, with four more waiting. In total, `serve`
  only does one scan and one search at a time, no matter how many viewers there are. A
  search request is limited to a tenth of a second, 1024 bytes to search for, and 100,000
  matches.
- Make `serve` follow more than 16 processes, including the program itself.
- Connect if eight viewers are already connected.
- Stop `serve` from ending. `serve` ends on SIGTERM, Ctrl-C or when its terminal closes,
  and when its last viewer disconnects, unless you used `--stay`.

Eight connected viewers block all others, even if they don't read anything. `serve` only
disconnects a viewer that stops reading after it has waited 30 seconds for it. If the
program produces little data, the 8 MiB buffer for each viewer never fills up, so this
never happens.

### Known gaps

These two gaps will remain until memlive can identify a process by more than its ID:

- **Stopping the wrong process.** Heap walks, pointer scans and copies of memory stop the
  program by its ID. memlive checks the ID just before it stops the threads, and again
  after. If the program ends in the middle of this, and the kernel gives its ID to another
  process at once, memlive would stop that process. memlive lets it continue as soon as it
  notices that the program has ended: usually within a millisecond, at most after 2
  seconds. The kernel only gives an ID to another process this quickly after it has used
  all IDs once, or if root starts a process with that ID.
- **Noticing the end late.** If `serve` did not start the program, it only sees that the
  program has ended the next time it reads `/proc`: after a tenth of a second, or after a
  second with eBPF. If another process gets the ID in that time, memlive would collect its
  data instead.

## Through ssh, or into a container

`memlive view -- ssh HOST memlive serve --stdio PID` opens no port and no socket on
either machine. The connection is the one of ssh, with its encryption and its keys, and it
only has one viewer: the one that started the command.

- **Everyone who may run this command on the other machine can see what memlive can see
  there.** Without root, that is the same as if they ran memlive on that machine
  themselves.
- **If sudo allows a user to run `memlive`, the user is root on that machine**, because
  `memlive serve --stdio --as-root -- CMD` starts CMD as root. The script in [the
  manual](MANUAL.md#root-on-the-other-machine) only accepts a process ID and starts
  nothing. But it can still read the memory of every process on that machine, including
  keys and passwords. Only allow it for people who may see those.
- **The viewer doesn't trust the other side**, just as it doesn't trust the program. It
  limits the size of everything that it receives before it uses it. It removes everything
  that could control your terminal from the text, also from what the command prints to
  standard error, which plain ssh would pass on as it is. Still, the other machine can
  show you a program that doesn't exist, and it can make the viewer use up to 4 GiB of
  memory.
- **The command is yours.** memlive starts it exactly as you typed it, as you and without
  a shell. Nothing from the other side becomes part of it.

memlive on the other machine ends when the connection ends, and then stops the program if
it started it. If the connection hangs, the program continues until 8 MiB of data wait for
the viewer. After that, the program waits for half a minute at most, and then `serve`
disconnects and ends.

## If memlive itself dies

memlive can be killed at any moment, for example with `kill -9`, by the out-of-memory
killer, or when you close its terminal. These things protect your program:

- **An agent that is left behind stops by itself.** memlive sends the agent a heartbeat.
  If the program goes on allocating or freeing memory, and there is no heartbeat for five
  seconds, the agent stops recording and gives its memory back. If the agent was loaded
  into a running program, it also removes its hooks, so that no call goes through it any
  more.
- **A program at its exit continues.** At its exit, the program waits until memlive has
  copied its memory. It waits on a value in shared memory, which the kernel changes as soon
  as memlive ends, so the program continues. The kernel also lets all threads continue that
  memlive had stopped for the copy. If memlive still runs but doesn't answer, the program
  waits for a quarter of a second at most.
- **An interrupted attach doesn't break the program.** When memlive loads the agent into a
  running program, it uses one of the program's threads. Every function that memlive calls
  in that thread returns to a small piece of code that memlive put there. If memlive dies in
  the middle of this, the thread waits there until it notices that memlive is gone. Then its
  registers are restored and it continues. The only exception is the first millisecond,
  before this code can tell that memlive is gone: then this thread stops forever. With
  `--alloc-via uprobes`, memlive doesn't use any thread of the program.
