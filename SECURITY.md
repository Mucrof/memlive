# Security

memlive often runs as root and reads data it does not control. This page
says what it trusts, what it does with each input, and where the limits are.

## In short

- **Never start a program you do not trust with `sudo memlive run`**, nor
  with `sudo memlive record` or `sudo memlive serve` and the program after
  `--`: it runs as root. memlive does not yet give up root where it does
  not need it.
- **`sudo memlive attach` runs the interface, and the parsers of the
  program's files, as root.** To keep the interface out of root, collect
  with `sudo memlive serve PID` and view with `memlive view SOCKET` as
  yourself. The collector still parses the program's files as root.
- **memlive talks to no other machine** unless you give `--debuginfod` (see
  [What memlive sends](#what-memlive-sends-and-to-whom)), or have `memlive
  view` start a command that does, such as ssh (see [Through
  ssh](#through-ssh-or-into-a-container)).
- **Recordings can hold sensitive data**: the program's command line, the
  paths it maps, and any memory contents you kept with `X`. Look before you
  share one (see [What a recording
  holds](MANUAL.md#what-a-recording-holds)), or make one without them (see
  [Leaving out what is yours](MANUAL.md#leaving-out-what-is-yours)).

## What memlive reads, and what it does with it

memlive treats the program it watches as hostile, and recordings made by
others too: under sudo it reads what they hold as root.

### The program's memory

Read as data (heap walks, pointer scans, searches, the hex view, the copy
made at its exit), never run.

A heap walk checks every size and address it reads. It has a time limit,
counted from the moment it starts to stop the program's threads to the
moment it has let the last one go, every retry included: 100 ms when
attaching, and one second when asked for with `W`. A damaged or crafted
heap, or one too large, ends the walk early, saying where, and the threads
go on. `A` walks the whole heap however long that takes; a damaged heap
still ends it at the first record that cannot be valid.

As a program with the preload agent exits, memlive copies the memory it
wrote, contents included, and looks for leaks in the copy (`--no-leak-scan`
turns that off). The threads stand still for 100 ms at most, and a process
is copied once, whatever it asks for. A copy of more than 64 MiB takes at
most half of the memory available, and never more than 2 GiB. It is kept
only until memlive has looked through it, and is neither recorded nor sent
to a viewer.

### Text from the program and its `/proc` files

Its name, command line and threads' names, the paths it maps, its
functions and its marks are printed with anything a terminal would act on
(escape sequences, bidirectional-text controls) escaped, and taken out of
every frame of the interface. A CSV field that would start a spreadsheet
formula is written as text. What `y` copies is one line without any of it, so
that a paste into a shell or a debugger runs nothing by itself. memlive never
reads the clipboard.

In a report and in a saved screen it is text too, never markup, and either
tells the browser to run and load nothing. A cast holds nothing a terminal
would act on but the colors and the places of the characters memlive draws.

### tmux

In tmux, memlive asks tmux through its `tmux` command whether the terminal
shows images, and hands it what `y` copies. A tmux server can have the command
that asks it run a program. Under sudo the command therefore runs as the user
memlive works for, and root without such a user asks only a server of root's
own.

### The program's files

The executable and the libraries it maps are parsed for symbols, call frame
information and probes, as root under sudo. Each is opened as the very file
that is mapped: through `/proc/PID/map_files` as root, or inside the
program's root directory otherwise. It is read only if it is a regular file
of at most 1 GiB with the mapping's inode. A file replaced since it was
mapped, or a link put at its path (to a device, a FIFO or another file), is
never read in its place.

### Debug files

A stripped file's names and lines are in a debug file, which memlive looks for
by the file's build ID and by the name in its link. That name is only taken
where it is a name: a link that holds a path, which could lead to any file, is
not followed. What is found is opened as the program's files are, a regular
file of at most 1 GiB, and used only if it has the same build ID; for a file
that has none, only if its checksum is the one in the link. A debug file can
name another that it shares parts with, by a path and a build ID: that one is
opened in the same way, and used only if it has that build ID. None of this
says who made a file: what a debug file holds is data like the rest.

memlive inflates compressed sections itself, and stops at 1 GiB, and at a
quarter of the memory that is available for all such files together, whatever a
file claims to hold. A file whose debug information cannot be read, or on which
the parser gives up, names its functions by its symbol table alone, or not at
all. The session goes on and says so.

### The rings shared with the preload agent

The program can write to these, and memlive, which may run as root, reads
them as the program's data:

- every size comes from memlive's own settings;
- a record that does not add up is counted as lost;
- the memory files are sealed against resizing;
- the file descriptors copied when attaching are checked;
- a process that the records name as the program's child is followed only
  once the kernel confirms it is one.

### Recordings made by others

What reading a recording may take is bounded by its size: 1 024 times
its length, and at least 32 MiB (a capture of memory contents may take
144 MiB). A chunk's sizes are held to that before anything is made for
it, its CRC-32 is checked before it is decompressed, it must decompress
to exactly what it claims, and what it decodes into is held to the same
bound. What a chunk holds must agree with its header, and a keyframe's
model must hold together as one made by applying events does. A damaged
chunk is refused. In a recording without its index, and for `repair`, the
chunks after it are looked for by the bytes they begin with; places that
only look like chunks are read up to four times the file's length in all,
and at least 64 MiB, then the rest is left unread. Their text is
shown as a program's is. Otherwise, a crafted file is read as a genuine
one: what its events claim, as the pages a scan found in RAM, can still
make the replayed model large.

### Core files made by others

A core file is read as data: nothing in it is run. Every offset, count and
size in it is checked before use. Mappings that cannot be, such as two at
one place, are left out and counted; at most 1 048 576 program headers,
131 072 threads and 64 MiB of a note are read; and nothing is set aside for
what the file only claims to hold, so that a small file that claims
terabytes opens in little memory. The walk of its heap takes at most half of
the memory available when it starts. A thread's call stack is followed only
upwards, for at most 524 288 frames, all threads' for at most 1 048 576 and
for 20 seconds, with at most 1000 operations for an expression and 1 MiB for
an entry of the unwind information they come from. Of what glibc said before
it ended the program, at most 1 KiB is read, and shown as the program's other
text is.

A core file names the program and the libraries it had mapped. For the code
the core file leaves out and the names of functions, `memlive core` looks
those paths up on this machine, and their names in the core file's own
directory and in those given with `--files`. A path can lead anywhere you may
read. Only a regular file of at most 1 GiB is opened, and only its ELF
headers are read unless its build ID and program headers are those the core
file holds. That tells one build from another, but not a genuine file from
one made to look like it: a library that someone sends along with a core file
is as much their data as the core file is, and is read with the same care.

`memlive core` needs no root: there is no reason to run it with sudo.

## What memlive sends, and to whom

Nothing, to nobody, unless you say so. memlive has no code of its own that talks
to a network. To watch a program on another machine, `memlive view` starts the
command you give it, ssh for one, and talks through that to the memlive there
(see [Through ssh, or into a container](#through-ssh-or-into-a-container)).

With `--debuginfod`, or `MEMLIVE_DEBUGINFOD` in its environment, memlive asks
debuginfod servers for debug files: those you name, or else those the system
names in `DEBUGINFOD_URLS` or `/etc/debuginfod`. That variable alone, which
distributions set for everybody, makes memlive ask nothing.

**What is sent** is the build ID of a file, in the path of a web request, and
nothing else of the program, of you or of memlive. It is sent once in a session
for each stripped program and library that a call stack goes through and whose
debug file is not on this machine, your own stripped programs included. Whoever
runs the server sees from which address and when a build was asked for, and
which program of which version that is, if it is one they know.

**How.** `curl` asks, run as the user who ran sudo, or as `nobody` where root
works for no one else, never as root. It takes HTTPS only, also where a server
sends it on, except from this machine itself. It reads no configuration file,
and has nothing of memlive's environment but `PATH` and the variables that name
proxies and certificates. It writes into a file that memlive opened as that user,
which the kernel keeps within 1 GiB and half the space that is free.

**What is recorded** is which files got no debug file, and why, not which
server was asked. The names a server gave are in a recording like all others: an
export with `--redact` keeps the names of functions and files, and takes home
directories out of their paths.

**What comes** is kept only if it is an ELF file with the build ID that was asked
for. A server can still send what it likes under that build ID, such as wrong
names and lines, so ask only those you trust for your debugger too. What it sends
is read with the same care as other debug files.

## What memlive writes as root

Everything memlive writes belongs to the user who ran sudo. A recording,
an export, a debug file fetched or a program's output is created with that
user's identity, so only where they may write, and without following a link at
its name. An
existing file owned by root, or one with a second name (a hard link), is
refused. A program's output may also go to a terminal, `/dev/null` or a
named pipe the user may write to, which is written as it is.

## The `serve` socket

The socket of `serve` belongs to the user who ran it, with mode 0600: only
that user and root are served. But every process of that user is served,
not only `memlive view`. Any program they run can connect and do what a
viewer does, even where Yama's `ptrace_scope` would keep it from tracing
the program itself.

### What a viewer can do

- Read the memory of the processes served, anywhere, up to 1 MiB per
  request, and look for contents in all of it that is in RAM.
- Copy memory at a mark, walk their heaps and scan them for pointers. Each
  of these stops their threads for a moment.
- Set marks.
- With `-f`, have `serve` follow a child of a process served.
- Slow down the program and the other viewers. The stream waits for room
  with a viewer that reads slowly, and the program waits with it, as with a
  full ring. A viewer that has read nothing for 30 seconds is let go, so
  viewers that stop reading hold the stream for 30 seconds however many
  they are; but each may connect again.

### Which processes are served

Only the program and the children it follows:

- `serve` starts to follow a process only if the kernel names a process
  already served as its parent when a viewer asks. So a child whose parent
  has ended is not followed, nor a child of another user than the
  program's (unless the program is root's).
- It loads no agent into a child it did not follow from its fork.
- Once a process served has ended, nothing read, copied or walked by its
  pid reaches a viewer. The kernel later gives that pid to another process,
  perhaps one of root's. Nothing collected after its end reaches a viewer
  either, except the names of call stacks seen before it, which come from
  the program's own files (`serve` says how many events it left out). Every
  request about it is answered that the program has ended.
- Nothing of a process is sent from the moment it runs as another user,
  one its own may not read, as after it executes a set-user-ID program.

### What a viewer cannot do

- Put anything into the stream but marks, and copies of memory at marks,
  with labels of at most 256 bytes.
- Send a request of more than 64 KiB, except a leak scan of at most
  2 097 152 blocks, which takes up to 40 MiB.
- Have more than one scan or search made at a time for it, with 4 more
  waiting. `serve` also stops the program for only one scan at a time, and
  makes only one search at a time, whatever the number of viewers. A request
  to search takes about a tenth of a second, whatever it asks for: at most
  1024 bytes to look for, and 100,000 matches.
- Have `serve` follow more than 16 processes, the program included: as
  many as the interface shows.
- Be one of more than 8 viewers at once.
- Keep `serve` from ending when told to by SIGTERM, a hangup or Ctrl-C.
  `serve` also ends with its last viewer, unless `--stay` keeps it.

Eight viewers do hold every place for as long as they stay connected,
whether they read or not, and no other viewer is greeted meanwhile.
`serve` lets one that reads nothing go only once the stream has waited 30
seconds for it, which never happens while the program is too quiet to fill
the 8 MiB waiting for that viewer.

### Known gaps

Two gaps remain until the collectors hold a process by more than its pid:

- **Stopping a reused pid.** A pointer scan, a heap walk or a copy of
  memory stops the program's threads by its pid, and checks the pid just
  before and once it holds them. A process given that pid in the instant
  between the program's end and the stop would be stopped, and let go once
  `serve` sees the end: at most 2 seconds later, mostly within a
  millisecond. The kernel gives an ended program's pid to another process
  that soon only once the pids have wrapped around, or to a process root
  starts with that pid.
- **Seeing the end late.** For a process `serve` did not start, the end is
  seen only at the next look at `/proc`, a tenth of a second later, or a
  second later alongside eBPF. A process given the pid within that time
  would be collected in its place.

## Through ssh, or into a container

`memlive view -- ssh HOST memlive serve --stdio PID` opens nothing on either
machine, no port and no socket. The connection is ssh's, with its encryption
and its keys, and it has one viewer: the one that started the command.

- **Whoever may run the command there sees what memlive there sees.** Without
  root, that is what they could see by running memlive there themselves.
- **A sudo rule for `memlive` makes a user root there**: `memlive serve
  --stdio -- CMD` starts CMD as root. The script in [the
  manual](MANUAL.md#as-root-there) takes a process id alone and starts
  nothing. It still reads the memory of every process of that machine, keys
  and passwords included, so allow it only to people who may see those.
- **The viewer treats the other side as hostile**, as it does the program.
  What comes is bounded before it is decoded, as from a socket. Its text is
  shown without what a terminal would act on, and so is what the command prints
  to standard error, which plain ssh would hand to your terminal as it is. A
  machine that lies can still show a program that is not there, and make the
  viewer take up to 4 GiB of memory.
- **The command is yours.** memlive starts it as you typed it, as you, without
  a shell, and nothing from the other side becomes part of it.

The memlive there ends with the connection, and stops the program it started.
If the connection hangs instead, the program goes on until 8 MiB wait for the
viewer, and waits for half a minute at most: then `serve` gives the viewer up
and ends.

## If memlive itself dies

memlive can be killed at any moment (`kill -9`, the out-of-memory killer, a
closed terminal). Three mechanisms keep that from harming the program:

- **An agent left behind stops itself.** It watches memlive's heartbeat,
  and once that has stood still for five seconds it stops recording and
  gives its rings' memory back. If it was loaded into a running program, it
  also unhooks itself so that no call reaches it.
- **A program held at its exit goes on.** It waits there for memlive to copy
  its memory, on a word in shared memory that the kernel changes, waking the
  program, as soon as memlive's thread has ended. Threads that memlive had
  stopped for the copy are let go by the kernel as well. A memlive that is
  there but does not answer is waited for a quarter of a second at most.
- **An interrupted injection leaves the program running.** While loading
  the agent into a running program (attaching as root), memlive borrows
  one of its threads. Each call it makes there returns into a small stub
  rather than into nothing. If memlive dies mid-load, that thread waits in
  the stub, then gets its registers and signal mask back and carries on.
  Only a death in the first millisecond of a load, before the stub can
  tell that memlive is gone, leaves that thread parked for ever.
  `--alloc-via uprobes` borrows no thread.
