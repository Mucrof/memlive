//! The command line: its commands, their options, and the parsers of their values.

use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};
#[cfg(feature = "collect")]
use mlv_proc::PollConfig;
use mlv_tui::app::Tab;
use mlv_tui::palette::ColorMode;
use mlv_tui::share::cast::SIZES;

#[cfg(feature = "collect")]
use crate::attach::Given;
use crate::completions;
use crate::monotonic_ns;
use crate::rewind::invoking_user;

/// Examples under `memlive --help`.
const EXAMPLES: &str = "\
Examples:
  memlive demo                            learn memlive step by step, with example programs
  memlive run -- ./server --port 8080     start a program and watch it (no root needed)
  memlive top                             pick a running process from a list
  memlive show 1234                       print the map of a running process once
  sudo memlive ram                        show the RAM of the computer, and pick a program there
  sudo memlive attach 1234                watch a running process and its allocations
  memlive run --record s.mlvr -- ./prog   watch a program and save the session
  memlive record -o s.mlvr -- ./prog      record a program without the interface
  memlive view -- ssh HOST memlive serve --stdio 1234
                                          watch a process on another machine
  memlive replay s.mlvr                   open a recording
  memlive repair s.mlvr                   repair a damaged recording
  memlive core core.1234                  look at a core file after a crash
  memlive export s.mlvr --format html     create a report that opens in any browser
  memlive export s.mlvr --format pprof    export the live heap for pprof
  memlive doctor                          check what memlive can do on this machine";

/// The lessons under `memlive demo --help`.
#[cfg(feature = "collect")]
fn demo_lessons() -> String {
    let width = mlv_demo::SCENARIOS.iter().map(|s| s.name.len()).max().unwrap_or(0);
    let lines = mlv_demo::SCENARIOS.iter().map(|s| format!("  {:width$}  {}", s.name, s.title));
    format!("Lessons:\n{}", lines.collect::<Vec<_>>().join("\n"))
}

/// The names of the lessons, each with what it is about.
#[cfg(feature = "collect")]
fn lesson_names() -> clap::builder::PossibleValuesParser {
    let lesson = |s: &mlv_tui::tour::Scenario| clap::builder::PossibleValue::new(s.name).help(s.title);
    mlv_demo::SCENARIOS.iter().map(lesson).collect::<Vec<_>>().into()
}

#[derive(Parser)]
#[command(
    name = "memlive",
    version,
    about = "See the memory of a Linux process live, as a map that you can zoom into",
    after_help = EXAMPLES
)]
pub(super) struct Cli {
    #[command(subcommand)]
    pub(super) command: Command,
}

#[derive(Subcommand)]
pub(super) enum Command {
    #[cfg(feature = "collect")]
    /// Learn memlive step by step, with small example programs.
    ///
    /// Shows a list of lessons. Each lesson runs a small program that does one
    /// thing with its memory, such as leaking it, and shows you how to see
    /// that in memlive. At every step, a hint tells you what to look at and
    /// which key to press, and the program waits for you. Press `;` to go to
    /// the next step, and `q` to go back to the list. You don't need root.
    #[command(after_help = demo_lessons())]
    Demo {
        /// Start this lesson instead of showing the list.
        #[arg(value_parser = lesson_names(), hide_possible_values = true, value_name = "LESSON")]
        scenario: Option<String>,
    },
    #[cfg(feature = "collect")]
    /// Watch a running process.
    ///
    /// You don't need root to watch your own processes. memlive then reads /proc
    /// and shows the mappings, the pages and the threads. To see allocations too,
    /// run memlive as root. It then loads a small library, the agent, into the
    /// program, which costs well under a microsecond per call. If that is not
    /// possible, or with `--alloc-via uprobes`, memlive uses eBPF, which costs a
    /// few microseconds per call.
    #[command(after_help = "\
Examples:
  memlive attach 1234                     show the mappings and pages of process 1234
  sudo memlive attach 1234                show its allocations too
  memlive attach firefox                  watch the process with this name
  memlive attach --record s.mlvr 1234     save the session in a recording")]
    Attach {
        /// The process to watch: its ID, or the name of its program. Without it,
        /// memlive shows a list to pick from, like `top`.
        ///
        /// If no program has the name, memlive looks for it in the command lines,
        /// for example for server.py. If several processes match, memlive shows
        /// them in a list to pick from.
        #[arg(value_name = "PID|NAME")]
        process: Option<Given>,
        #[command(flatten)]
        poll: PollArgs,
        #[command(flatten)]
        session: SessionArgs,
        #[command(flatten)]
        site_rule: SiteArgs,
    },
    #[cfg(feature = "collect")]
    /// Pick a running process from a list.
    ///
    /// Shows your processes (or all processes, if you are root) with their memory,
    /// and how much it grew in the last ten seconds. Select one and press Enter to
    /// watch it. The options are the same as for `attach`.
    Top {
        #[command(flatten)]
        poll: PollArgs,
        #[command(flatten)]
        session: SessionArgs,
        #[command(flatten)]
        site_rule: SiteArgs,
    },
    #[cfg(feature = "collect")]
    /// Print the map of a process once.
    ///
    /// Prints the map as `attach` first shows it, what its colors mean, and the
    /// main figures. memlive only looks at the process: it doesn't stop it, and
    /// loads nothing into it. You don't need root for your own processes.
    #[command(after_help = "\
Examples:
  memlive show 1234                       print the map of process 1234
  memlive show firefox                    print the map of the process with this name
  memlive show firefox > map.txt          save it as plain text, with letters for colors
  watch -c memlive show --color always firefox
                                          print it again every two seconds")]
    Show {
        /// The process to show: its ID, or the name of its program.
        ///
        /// If no program has the name, memlive looks for it in the command lines,
        /// for example for server.py. If several processes match, memlive lists
        /// them with their IDs.
        #[arg(value_name = "PID|NAME")]
        process: Given,
        /// Draw the map for a terminal with this many columns and rows (default:
        /// the size of yours, or 80x24 in a pipe or a file).
        #[arg(long, value_name = "COLSxROWS", value_parser = parse_terminal_size)]
        size: Option<(u16, u16)>,
        /// When to use color. Without color, the map has a letter for each kind of
        /// memory.
        #[arg(long, value_enum, value_name = "WHEN", default_value_t = InColor::Auto)]
        color: InColor,
    },
    #[cfg(feature = "collect")]
    /// Show the RAM of the whole computer (needs root).
    ///
    /// Every cell is a piece of the RAM. Each of the programs that use the most of it
    /// has a color of its own. Other colors show the files that the kernel keeps in
    /// RAM, the kernel's own memory, and what is free. Go to a cell and press Enter to
    /// watch the program that has the most of it. The options are the same as for
    /// `attach`.
    Ram {
        #[command(flatten)]
        poll: PollArgs,
        #[command(flatten)]
        session: SessionArgs,
        #[command(flatten)]
        site_rule: SiteArgs,
    },
    #[cfg(feature = "collect")]
    /// Start a program and watch it from the beginning.
    ///
    /// memlive needs the terminal for its interface, so the program gets no input
    /// (/dev/null), and what it prints is thrown away unless you use
    /// --program-output. When you quit memlive, the program is stopped, but not the
    /// processes that it started. Press Ctrl+R to start the program again, for example
    /// once you have compiled it anew.
    #[command(after_help = "\
Examples:
  memlive run -- python3 script.py                 watch a program from the beginning
  memlive run --program-output out.log -- ./prog   save what the program prints
  memlive run -f -- make -j4                       watch its child processes too
  memlive run --record s.mlvr -- ./prog            save the session in a recording")]
    Run {
        /// Append everything the program prints to this file.
        ///
        /// It can also be a terminal, /dev/null or a named pipe.
        #[arg(long, value_name = "FILE")]
        program_output: Option<PathBuf>,
        /// Refused: `-o` names the file a command writes, a recording in
        /// `record`, while `run` writes none of its own (see
        /// [`refuse_output_in_run`]).
        #[arg(long, short = 'o', value_name = "FILE", hide = true, value_parser = refuse_output_in_run)]
        output: Option<PathBuf>,
        #[command(flatten)]
        poll: PollArgs,
        #[command(flatten)]
        session: SessionArgs,
        #[command(flatten)]
        site_rule: SiteArgs,
        #[command(flatten)]
        launch: LaunchArgs,
        /// The program and its arguments, after `--`.
        #[arg(required = true, trailing_var_arg = true)]
        command: Vec<OsString>,
    },
    #[cfg(feature = "collect")]
    /// Record a process without showing the interface.
    ///
    /// Use -p to record a running process, or give a program to start after `--`.
    /// Records until the process ends, until --duration is over, or until you press
    /// Ctrl-C. Open the file with `memlive replay`.
    ///
    /// A program that memlive starts runs as it does without memlive. It keeps its
    /// input, its output and the terminal, and memlive prints its own messages to
    /// standard error. Ctrl-C goes to the program, and memlive records until the
    /// program has ended. memlive then ends with the program's exit status. If
    /// memlive itself fails, its exit status is 125, or 126 if the program cannot be
    /// executed, or 127 if there is no such program. When --duration is over,
    /// memlive ends the program.
    #[command(after_help = "\
Examples:
  memlive record -o s.mlvr -- ./prog               record a program from its start
  memlive record -o s.mlvr -- ./prog | less        the pipe only gets the program's output
  sudo memlive record -p 1234 -o s.mlvr --duration 10m
                                                   record a running process for ten minutes
  memlive record -o s.mlvr --keep-last 5m --save-on 'rss>2G' -- ./prog
                                                   save the last five minutes once the program
                                                   uses more than 2 GiB of RAM")]
    Record {
        /// Record this running process instead of starting a program.
        #[arg(long, short = 'p', value_name = "PID", required_unless_present = "command")]
        pid: Option<u32>,
        /// The file for the recording, which memlive replaces if it exists already
        /// (but not with --keep-last).
        #[arg(long, short = 'o', value_name = "FILE")]
        output: PathBuf,
        /// Stop after this time, for example 90s, 10m or 1h.
        #[arg(long, value_name = "DURATION", value_parser = parse_duration_arg)]
        duration: Option<Duration>,
        /// Append everything the program prints to this file, instead of printing it
        /// here.
        ///
        /// It can also be a terminal, /dev/null or a named pipe.
        #[arg(long, value_name = "FILE")]
        program_output: Option<PathBuf>,
        /// How much to record.
        #[arg(long, value_enum, default_value_t = Level::Full)]
        level: Level,
        /// How often `--level snapshots` takes a snapshot.
        #[arg(long, value_name = "DURATION", value_parser = parse_duration_arg, default_value = "10s")]
        every: Duration,
        /// With `--level filtered`, record the blocks that this thread allocates.
        ///
        /// memlive also records when they are freed, no matter which thread frees
        /// them. Repeat the option for more threads.
        #[arg(long = "thread", value_name = "TID")]
        threads: Vec<u32>,
        /// With `--level filtered`, record the blocks that this function allocates.
        ///
        /// Give the exact name of the function, the end of its full name, or any
        /// part of it. Repeat the option for more functions.
        #[arg(long = "site", value_name = "FUNCTION")]
        sites: Vec<String>,
        /// Only keep the last part of the session, for example 10m, and save it
        /// when something happens.
        ///
        /// Use --save-on to say what that is. memlive then saves this much time
        /// before it, and --after after it, to the file given with -o. The next
        /// times, or if there is such a file already, it saves to NAME-2.mlvr,
        /// NAME-3.mlvr and so on.
        #[arg(long, value_name = "DURATION", value_parser = parse_duration_arg)]
        keep_last: Option<Duration>,
        /// With --keep-last, when to save: rss>SIZE, heap>SIZE, site:NAME>SIZE,
        /// mark, mark:LABEL, signal, crash or exit (default: crash and signal).
        ///
        /// rss>SIZE: the program uses more than SIZE of RAM. heap>SIZE: its live
        /// heap is larger than SIZE. site:NAME>SIZE: one allocation site has more
        /// than SIZE (NAME works as for --site). mark or mark:LABEL: the program
        /// sets a mark. signal: memlive receives SIGUSR1. crash: a signal ends the
        /// program. exit: the program ends. Repeat the option for several of them.
        #[arg(long = "save-on", value_name = "TRIGGER", requires = "keep_last")]
        save_on: Vec<String>,
        /// With --keep-last, how long to go on recording before saving (default:
        /// 5s).
        #[arg(long, value_name = "DURATION", value_parser = parse_duration_arg, requires = "keep_last")]
        after: Option<Duration>,
        /// Append every message to this file, with the time.
        ///
        /// Messages are about lost events, warnings, errors, and changes in how
        /// memlive collects its data. memlive also prints them, and stores them in
        /// the recording.
        #[arg(long, value_name = "FILE")]
        log: Option<PathBuf>,
        #[command(flatten)]
        poll: PollArgs,
        #[command(flatten)]
        site_rule: SiteArgs,
        #[command(flatten)]
        launch: LaunchArgs,
        /// The program to start and its arguments, after `--`.
        #[arg(trailing_var_arg = true, conflicts_with = "pid")]
        command: Vec<OsString>,
    },
    #[cfg(feature = "collect")]
    /// Collect data for a viewer in another terminal.
    ///
    /// Use this to watch a process as root without running the interface as root.
    /// Start `memlive serve` with sudo, and then run `memlive view` as yourself in
    /// another terminal.
    ///
    /// You can also give a program to start. The program then uses this terminal,
    /// which is useful for interactive programs such as a shell or Python. It
    /// starts when the first viewer connects.
    ///
    /// Several viewers can connect. When the last one quits, serve ends too, and
    /// stops the program if it started it. With --stay, it keeps running.
    ///
    /// To watch a process on another machine or in a container, use --stdio: see
    /// `memlive view --help`.
    #[command(after_help = "\
Examples:
  sudo memlive serve 1234     collect from process 1234 as root, for `memlive view`
                              in another terminal
  memlive serve python3       start an interactive program in this terminal
  memlive view -- ssh HOST memlive serve --stdio 1234
                              watch a process on another machine")]
    Serve {
        /// Watch this running process instead of starting a program.
        #[arg(long, short = 'p', value_name = "PID")]
        pid: Option<u32>,
        #[command(flatten)]
        serve: ServeArgs,
        #[command(flatten)]
        poll: PollArgs,
        #[command(flatten)]
        launch: LaunchArgs,
        /// The ID of the process to watch, or the program to start and its
        /// arguments.
        #[arg(
            value_name = "PID | PROGRAM",
            required_unless_present = "pid",
            conflicts_with = "pid",
            trailing_var_arg = true
        )]
        command: Vec<OsString>,
    },
    /// Show what `memlive serve` collects, on this machine or another.
    ///
    /// memlive finds a `memlive serve` of yours on this machine by itself, also one
    /// that you started with sudo. If there are several, or if you chose the socket
    /// yourself, give the socket that `memlive serve` printed.
    ///
    /// To watch a process on another machine, in a container or as another user, give
    /// a command after `--` that starts `memlive serve --stdio` there. memlive runs
    /// this command, without a shell, and talks to it directly. If ssh needs a
    /// password, it asks for it first.
    ///
    /// memlive must be installed on both sides, in the same version. When you quit,
    /// the other side stops too, and so does the program if memlive started it.
    #[command(after_help = "\
Examples:
  memlive view                show what your `memlive serve` collects
  memlive view -- ssh HOST memlive serve --stdio 1234
                              watch one of your processes on another machine
  memlive view -- ssh HOST sudo -n memlive serve --stdio 1234
                              watch any process there, and its allocations
                              (only if sudo doesn't ask for a password)
  memlive view -- ssh HOST memlive serve --stdio -- ./server --port 8080
                              start a program there and watch it
  memlive view -- podman exec -i NAME memlive serve --stdio 1
                              watch a process in a container (works with docker
                              and kubectl too)")]
    View {
        /// The socket that `memlive serve` printed. Give it if several `memlive serve`
        /// are running, or if you chose the socket yourself.
        #[arg(conflicts_with = "command")]
        socket: Option<PathBuf>,
        /// Save the session to this file. Open it with `memlive replay`.
        ///
        /// With `serve -f`, each child process gets its own file, with its process
        /// ID in the name.
        #[arg(long, value_name = "FILE", conflicts_with = "no_dvr")]
        record: Option<PathBuf>,
        /// Don't keep a rewind buffer. You then can't go back in time.
        #[arg(long)]
        no_dvr: bool,
        /// The largest size of the rewind buffer, for example 256M or 4G.
        #[arg(long, value_name = "SIZE", value_parser = parse_size_arg, conflicts_with = "no_dvr")]
        rewind_limit: Option<u64>,
        #[command(flatten)]
        site_rule: SiteArgs,
        /// The command that starts `memlive serve --stdio`, with its arguments.
        #[arg(last = true)]
        command: Vec<OsString>,
    },
    #[cfg(feature = "collect")]
    /// Look at a core file: the memory of a program that crashed.
    ///
    /// memlive shows which signal ended the program, at which address and in which
    /// thread, and the call stacks and registers of all threads. You can look at
    /// the mappings and at the contents of memory, search for text, bytes and
    /// numbers, see the blocks of the heap, and find out what points to an address.
    /// You don't need root.
    ///
    /// memlive opens core files that the kernel or `gcore` wrote, if they are from
    /// a 64-bit program of the same architecture as this machine. If something is
    /// not in the core file, memlive says so.
    #[command(after_help = "\
Examples:
  memlive core core.1234                  open a core file from the kernel (ulimit -c unlimited)
  gcore -o dump 1234; memlive core dump.1234
                                          look at a running program as it is now
  coredumpctl dump -o core; memlive core core
                                          open the latest crash that systemd saved
  memlive core core --files ~/build       also look for the program and its libraries there")]
    Core {
        /// The core file.
        file: PathBuf,
        /// Look for the program and its libraries in DIR.
        ///
        /// Use this if the program crashed on another machine, or if it was rebuilt
        /// since then. The files can be directly in DIR, or under their original
        /// paths, as in a copy of the other machine's file system. memlive only
        /// uses files that match exactly: it compares their build IDs. It always
        /// looks at the original paths and next to the core file too. Repeat the
        /// option for more directories.
        #[arg(long, value_name = "DIR")]
        files: Vec<PathBuf>,
        #[command(flatten)]
        names: NamesArgs,
    },
    /// Open recordings and play them.
    ///
    /// memlive also opens a recording that is damaged or was cut short, and shows
    /// what is left of it. `memlive repair` can repair it. If you give several
    /// recordings, memlive shows them as processes side by side; press P to switch
    /// between them.
    Replay {
        /// The .mlvr files.
        #[arg(required = true, value_name = "RECORDING")]
        files: Vec<PathBuf>,
        #[command(flatten)]
        site_rule: SiteArgs,
    },
    /// Repair a damaged recording.
    ///
    /// Use this if memlive was killed while it was recording, or if the file was
    /// damaged. You can open such a recording without repairing it, but that is
    /// slower every time. The repaired recording has everything that memlive can
    /// still read. Where events are missing, it says from when to when. Until the
    /// next snapshot after that, freed blocks can still look live. If the recording
    /// is not damaged, memlive doesn't write anything.
    #[command(after_help = "\
Examples:
  memlive repair s.mlvr                   write s-repaired.mlvr next to it
  memlive repair s.mlvr -o good.mlvr      write it to this file
  memlive repair s.mlvr --in-place        replace s.mlvr (its damaged parts are then gone)")]
    Repair {
        /// The .mlvr file.
        #[arg(value_name = "RECORDING")]
        file: PathBuf,
        /// The file to write, which memlive replaces if it exists already
        /// (default: a new file next to the recording, with `-repaired` added to
        /// its name).
        #[arg(long, short, value_name = "FILE")]
        output: Option<PathBuf>,
        /// Replace the damaged recording with the repaired one.
        #[arg(long, conflicts_with = "output")]
        in_place: bool,
    },
    /// Turn a recording into a report, or into data for other tools.
    ///
    /// For people who don't have memlive, create a report that opens in any browser
    /// (html), or a video of the terminal (cast). For other tools, export the live
    /// heap for pprof, the session for Perfetto (chrome), the mappings and live
    /// blocks (csv), or all events (jsonl).
    #[command(after_help = "\
Examples:
  memlive export s.mlvr --format html                 create a report in s.html
  memlive export s.mlvr --format cast --color site    create a video of the terminal in s.cast
  memlive export s.mlvr --format pprof                export the live heap at the end to s.pb.gz
  memlive export s.mlvr --format pprof --range 10..20 export what was allocated in seconds 10 to 20
  memlive export s.mlvr --format jsonl -o - | less    send all events to another program
  memlive export s.mlvr --format recording --redact   create a recording without arguments and
                                                      home directories in s-redacted.mlvr")]
    Export {
        /// The .mlvr file.
        #[arg(value_name = "RECORDING")]
        file: PathBuf,
        /// What to create from the recording.
        #[arg(long, value_enum)]
        format: ExportFormat,
        /// Export the state at this time, in seconds from the start (default: the
        /// end).
        ///
        /// This is for pprof, csv, and the list of allocation sites in a report.
        #[arg(long, conflicts_with = "range")]
        at: Option<f64>,
        /// Only export this time range, in seconds from the start: `T1..T2`, `..T2`
        /// or `T1..`.
        ///
        /// This is for pprof, jsonl and cast. For pprof, the file then has the
        /// blocks that were allocated after T1 and up to T2, and which of them were
        /// still live at T2.
        #[arg(long, value_parser = parse_range)]
        range: Option<(Option<f64>, Option<f64>)>,
        /// Leave out information about the person who made the recording.
        ///
        /// This removes the program's arguments, the names of home directories, the
        /// labels of marks, and memory contents. The names of programs, threads,
        /// functions and files stay.
        #[arg(long)]
        redact: bool,
        #[command(flatten)]
        cast: CastArgs,
        /// The file to write, which memlive replaces if it exists already, or `-`
        /// for standard output (default: a new file with the name of the recording
        /// and another extension).
        #[arg(long, short)]
        output: Option<PathBuf>,
        #[command(flatten)]
        site_rule: SiteArgs,
    },
    #[cfg(feature = "collect")]
    /// Check what memlive can do on this machine.
    ///
    /// Shows which kernel features and permissions are available and, as root, what
    /// it costs to trace an allocation. If you give a process, memlive also checks
    /// whether it can watch that one.
    Doctor {
        /// Also check this process.
        pid: Option<u32>,
    },
    /// Complete memlive's commands with the Tab key, in bash, zsh or fish.
    ///
    /// Prints a script for your shell. With it, the Tab key completes commands and
    /// options, the names and IDs of the processes that you can watch, and the
    /// names of recordings.
    #[command(after_help = completions::HOW)]
    Completions(completions::Asked),
}

/// When `show` prints in color, as with `ls` and `grep`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(super) enum InColor {
    /// On a terminal, unless NO_COLOR is set.
    Auto,
    /// Also in a pipe or a file.
    Always,
    /// Letters in place of colors.
    Never,
}

/// How changes to the address space and threads are followed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(super) enum Via {
    /// Use eBPF if memlive runs as root and the kernel allows it, otherwise read
    /// /proc.
    Auto,
    /// Use eBPF: shows every change, with its thread and exact time. Needs root.
    /// memlive still reads /proc every 2 seconds, to name files and to correct what
    /// eBPF cannot see.
    Ebpf,
    /// Only read /proc: works without root, but can miss very short changes.
    Poll,
}

/// Where the program's allocations come from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(super) enum AllocVia {
    /// Use the agent if the program is dynamically linked, otherwise uprobes (as
    /// root). memlive can only load the agent into a running program as root. As
    /// root, it also uses uprobes if the program has an allocator linked into it,
    /// as some Rust programs do.
    Auto,
    /// Use the agent, a small library inside the program. It costs tens to hundreds
    /// of nanoseconds per call. memlive loads it into a program that it starts (no
    /// root needed) or, as root, into a running one (x86-64 and aarch64).
    Agent,
    /// Use eBPF uprobes: they need root and cost a few microseconds per call, but
    /// they also work for statically linked programs. memlive also doesn't have to
    /// stop the program for a moment, as it does to load the agent.
    Uprobes,
}

/// What a thread of the program does when its ring to memlive is full.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(super) enum OnFull {
    /// Wait until memlive has read the buffer. Nothing is lost, but a program that
    /// allocates very fast is slowed down.
    Block,
    /// Drop the event. The program is not slowed down, but the heap view can be
    /// wrong. memlive shows how many events were dropped.
    Drop,
}

/// Frames of each call stack kept by default: as many as eBPF keeps.
pub(super) const DEFAULT_FRAMES: u32 = 16;

/// The most `--frames` allows: what the agent's records hold.
const MOST_FRAMES: i64 = 64;

#[cfg(feature = "collect")]
const _: () = assert!(MOST_FRAMES as usize == mlv_trace::agent::MOST_FRAMES);

#[derive(Args)]
pub(super) struct LaunchArgs {
    /// What the program does when the agent's buffer is full: wait, or drop the
    /// event.
    #[arg(long, value_enum, default_value_t = OnFull::Block)]
    pub(super) on_full: OnFull,
    /// How the agent finds the callers of each allocation.
    ///
    /// `auto` uses the information that compilers add for every function. It works
    /// whether or not the program has frame pointers. `fp` only uses frame
    /// pointers. It is a little faster, but it misses callers in code without them,
    /// and `gcc -O2` and Rust's release builds leave them out.
    #[arg(long, value_enum, default_value_t = Unwind::Auto)]
    pub(super) unwind: Unwind,
    /// Don't record the call stack of each free.
    ///
    /// memlive needs them to show both frees of a double free. Without them, the
    /// agent costs about a tenth less.
    #[arg(long)]
    pub(super) no_free_stacks: bool,
    /// Also show the small objects of Python programs.
    ///
    /// Python keeps objects of up to 512 bytes in memory that it manages itself, so
    /// memlive only sees the larger ones. With this option, Python asks malloc for
    /// every object: memlive sets PYTHONMALLOC=malloc for the program. That makes it
    /// slower: code that creates many objects takes 6 to 12 times as long.
    /// `python3 -I` and `python3 -E` ignore the setting.
    #[arg(long)]
    pub(super) python_objects: bool,
    /// With sudo, run the program as root too, and not only memlive.
    ///
    /// By default, `sudo memlive` runs the program as you: with your user, your
    /// groups and your home directory. Some programs need root for their work. As
    /// root, a program can change everything on this machine, so only use this
    /// option for a program that you trust.
    #[arg(long)]
    pub(super) as_root: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(super) enum Unwind {
    /// Use the call frame information (.eh_frame) of the program. Frame pointers
    /// are only used for code that has none, such as code made at run time. You can
    /// also write `dwarf`.
    #[value(alias = "dwarf")]
    Auto,
    /// Only use frame pointers: a little faster, but only exact if every function
    /// has one.
    Fp,
}

/// What `memlive record` keeps.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(super) enum Level {
    /// Record every event.
    Full,
    /// Record every event, but only the heap blocks chosen with --thread, --site
    /// and --min-alloc, and no heap walks.
    Filtered,
    /// Only record a snapshot at regular times (--every) and one at the end. This
    /// is for programs that you watch for hours or days. A replay then goes from
    /// one snapshot to the next.
    Snapshots,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(super) enum ExportFormat {
    /// A report on one page: how the program ended, what leaked, memory over time,
    /// allocation sites, bad frees and lost events (.html).
    Html,
    /// A video of the replay for asciinema. agg can turn it into a GIF (.cast).
    Cast,
    /// The live heap per call stack, for pprof (.pb.gz).
    Pprof,
    /// Memory, threads and marks over time, for Perfetto (.json).
    Chrome,
    /// Mappings and live blocks (.csv).
    Csv,
    /// All events, one JSON object per line, after the call stacks that were known
    /// at the start (.jsonl).
    Jsonl,
    /// A recording that you can send to someone, only with --redact
    /// (NAME-redacted.mlvr).
    Recording,
}

/// What a cast shows of a replay: options of `--format cast` alone.
#[derive(Args, Default)]
pub(super) struct CastArgs {
    /// The size of the terminal in columns and rows (default: 120x44).
    #[arg(long, value_name = "COLSxROWS", value_parser = parse_terminal_size, help_heading = CAST)]
    pub(super) size: Option<(u16, u16)>,
    /// How many times faster to play (default: real time, or faster if that takes
    /// more than a minute).
    #[arg(long, value_name = "N", value_parser = parse_speed, help_heading = CAST)]
    pub(super) speed: Option<f64>,
    /// The tab to show (default: the map).
    #[arg(long, value_enum, help_heading = CAST)]
    pub(super) tab: Option<CastTab>,
    /// What the colors of the map show, as with the key `c` (default: the kind of
    /// memory).
    #[arg(long, value_enum, help_heading = CAST)]
    pub(super) color: Option<CastColor>,
}

/// Above a cast's options in the help.
const CAST: &str = "Options for --format cast";

impl CastArgs {
    /// Whether one of them was given.
    pub(super) fn any(&self) -> bool {
        self.size.is_some() || self.speed.is_some() || self.tab.is_some() || self.color.is_some()
    }
}

/// A tab of the interface, for a cast.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(super) enum CastTab {
    Map,
    Mappings,
    Sites,
    Threads,
    Events,
    Heap,
}

impl CastTab {
    pub(super) fn tab(self) -> Tab {
        match self {
            CastTab::Map => Tab::Map,
            CastTab::Mappings => Tab::Mappings,
            CastTab::Sites => Tab::Sites,
            CastTab::Threads => Tab::Threads,
            CastTab::Events => Tab::Events,
            CastTab::Heap => Tab::Heap,
        }
    }
}

/// A color mode of the map, for a cast.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(super) enum CastColor {
    /// Heap, stack, anonymous memory, files.
    Kind,
    /// Whether memory can be read, written and executed.
    Permissions,
    /// The file that is mapped, or the kind of area.
    Object,
    /// In RAM, swapped out, huge pages.
    Pages,
    /// Pages that were written to recently, if the recording has this.
    Writes,
    /// Pages that were used recently, if the recording has this.
    Accesses,
    /// Pages that are shared (copy-on-write), if the recording has this.
    Sharing,
    /// The code that allocated the blocks.
    Site,
    /// The thread that allocated the blocks.
    Thread,
    /// The arenas of glibc's malloc.
    Arena,
    /// The age of the blocks.
    Age,
    /// The size of the blocks.
    Size,
}

impl CastColor {
    pub(super) fn mode(self) -> ColorMode {
        match self {
            CastColor::Kind => ColorMode::Kind,
            CastColor::Permissions => ColorMode::Perms,
            CastColor::Object => ColorMode::Object,
            CastColor::Pages => ColorMode::Pages,
            CastColor::Writes => ColorMode::Writes,
            CastColor::Accesses => ColorMode::Accesses,
            CastColor::Sharing => ColorMode::Sharing,
            CastColor::Site => ColorMode::Site,
            CastColor::Thread => ColorMode::Thread,
            CastColor::Arena => ColorMode::Arena,
            CastColor::Age => ColorMode::Age,
            CastColor::Size => ColorMode::Size,
        }
    }
}

/// A terminal's size, `120x44`, within what the interface can be drawn in.
fn parse_terminal_size(s: &str) -> Result<(u16, u16), String> {
    let (columns, rows) = s.split_once(['x', 'X']).ok_or("write the size as COLUMNSxROWS, for example 120x44")?;
    let side = |x: &str| x.trim().parse::<u16>().map_err(|_| format!("{x} is not a number"));
    let (columns, rows) = (side(columns)?, side(rows)?);
    let (least, most) = SIZES;
    if !(least.0..=most.0).contains(&columns) || !(least.1..=most.1).contains(&rows) {
        return Err(format!("the size must be between {}x{} and {}x{}", least.0, least.1, most.0, most.1));
    }
    Ok((columns, rows))
}

/// How many times faster a cast plays.
fn parse_speed(s: &str) -> Result<f64, String> {
    let speed: f64 = s.trim().trim_start_matches(['x', '×']).parse().map_err(|_| format!("{s} is not a number"))?;
    if !(0.01..=1e6).contains(&speed) {
        return Err("the speed must be between 0.01 and 1000000".into());
    }
    Ok(speed)
}

/// `T1..T2` in seconds, either end left out.
fn parse_range(s: &str) -> Result<(Option<f64>, Option<f64>), String> {
    let (a, b) = s.split_once("..").ok_or("write the range as T1..T2, ..T2 or T1.., in seconds")?;
    let side = |x: &str| -> Result<Option<f64>, String> {
        let x = x.trim().trim_end_matches('s');
        if x.is_empty() { Ok(None) } else { x.parse().map(Some).map_err(|_| format!("{x} is not a number of seconds")) }
    };
    let (a, b) = (side(a)?, side(b)?);
    if let (Some(a), Some(b)) = (a, b)
        && a >= b
    {
        return Err(format!("the range ends ({b}) before it starts ({a})"));
    }
    Ok((a, b))
}

/// What is kept of the program's allocations, whichever tracer sees them
/// ([`AllocVia`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(super) enum Alloc {
    /// Record every malloc, free and realloc, with its call stack and thread.
    Events,
    /// Only read the list of live blocks once per second (needs eBPF). This is for
    /// programs that allocate millions of times per second. memlive doesn't see
    /// what happens between two reads.
    State,
    /// Don't trace allocations.
    Off,
}

#[derive(Args, Clone)]
pub(super) struct PollArgs {
    /// How memlive finds out about new mappings and threads.
    #[arg(long, value_enum, default_value_t = Via::Auto)]
    pub(super) via: Via,
    /// How memlive traces allocations.
    #[arg(long, value_enum, default_value_t = AllocVia::Auto)]
    pub(super) alloc_via: AllocVia,
    /// What memlive records about allocations.
    #[arg(long, value_enum, default_value_t = Alloc::Events)]
    pub(super) alloc: Alloc,
    /// Don't trace allocations smaller than this, for example 4K.
    ///
    /// This makes tracing cheaper for programs with many small allocations. memlive
    /// then cannot tell whether the memory between the larger blocks is in use or
    /// free, and says so.
    ///
    /// The option only works with uprobes, because the agent reports every call.
    /// memlive tells you if it uses the agent. `memlive record --level filtered` then
    /// leaves the small allocations out of the recording.
    #[arg(long, value_name = "SIZE", value_parser = parse_size_arg)]
    pub(super) min_alloc: Option<u64>,
    /// How many callers to record for each allocation (1-64).
    ///
    /// Recursive programs, interpreters and compilers often need more than 16.
    /// memlive marks a call stack that was cut off. Each caller costs about 12 ns
    /// per call, and some memory. With uprobes, the limit is always 16 (8 with
    /// --alloc state). In a Python program, the agent always records up to 64
    /// Python functions.
    #[arg(long, value_name = "N", default_value_t = DEFAULT_FRAMES, value_parser = clap::value_parser!(u32).range(1..=MOST_FRAMES))]
    pub(super) frames: u32,
    /// How many times per second to read the list of mappings (1-100).
    #[arg(long, default_value_t = 10)]
    hz: u32,
    /// How often to read the RSS, PSS and swap of each mapping, in seconds.
    ///
    /// This is a lot of work for the kernel, so memlive does it less often than
    /// reading the list of mappings.
    #[arg(long, default_value_t = 2.0)]
    smaps_every: f64,
    /// Don't read the RSS, PSS and swap of each mapping.
    #[arg(long)]
    no_smaps: bool,
    /// Don't check which pages are in RAM. The map then has no shades.
    #[arg(long)]
    pub(super) no_pages: bool,
    /// Don't walk the heap when attaching.
    ///
    /// By default, memlive stops the program for 100 ms at most and reads malloc's
    /// own records, to find the blocks from before tracing started. If the heap is
    /// too large for that (more than about 150 MiB), memlive leaves it out and tells
    /// you. You can walk the heap at any time with W (1 second at most), or with A,
    /// which takes as long as it needs.
    #[arg(long)]
    pub(super) no_heap_walk: bool,
    /// Don't look for leaks when the program exits.
    ///
    /// By default, memlive stops the program for 100 ms at most when it exits,
    /// copies its memory, and lists the blocks that nothing points to any more.
    /// This needs the agent, and a program that calls exit or returns from main.
    #[arg(long)]
    pub(super) no_leak_scan: bool,
    #[command(flatten)]
    pub(super) names: NamesArgs,
}

/// Where the names of functions may come from: an option of the commands that
/// name them. What they show or record elsewhere is named already.
#[derive(Args, Clone)]
pub(super) struct NamesArgs {
    /// Download debug files from debuginfod servers, to get the names of functions
    /// in stripped programs and libraries.
    ///
    /// The servers learn which programs you run: memlive sends them the build ID of
    /// each stripped file in a call stack, if its debug file is not on this
    /// machine. Without this option, memlive never asks a server. You can give
    /// servers as https://HOST, separated by commas. Otherwise memlive asks the
    /// ones in DEBUGINFOD_URLS or /etc/debuginfod. This needs curl, which runs as
    /// you, not as root.
    #[arg(long, value_name = "URL", num_args = 0..=1, require_equals = true, default_missing_value = "")]
    pub(super) debuginfod: Option<String>,
}

/// The options of a session with the interface (`attach`, `top` and `run`):
/// what it keeps, and whether it follows the program's children.
#[derive(Args, Clone)]
pub(super) struct SessionArgs {
    /// Save the session to this file. Open it with `memlive replay`.
    #[arg(long, value_name = "FILE")]
    pub(super) record: Option<PathBuf>,
    /// Don't keep a rewind buffer. You then can't go back in time.
    #[arg(long, conflicts_with = "record")]
    pub(super) no_dvr: bool,
    /// The largest size of the rewind buffer, for example 256M or 4G.
    ///
    /// The default is 1 GiB. The buffer also never takes more than half of the free
    /// disk space or, if it is kept in RAM, an eighth of the available memory. With
    /// -f, all processes share this limit. When the buffer is full, its oldest part
    /// is dropped.
    #[arg(long, value_name = "SIZE", value_parser = parse_size_arg, conflicts_with_all = ["record", "no_dvr"])]
    pub(super) rewind_limit: Option<u64>,
    /// Follow child processes too.
    ///
    /// Each child process gets its own session; press P to switch between them. If
    /// memlive started the program, or runs as root, it traces a child from its
    /// fork, so you also see the memory and the blocks that it got from its parent.
    /// Otherwise, memlive follows a child as soon as it sees it. memlive shows 16
    /// processes at most, and new ones replace the oldest that have ended. With
    /// --record, each child gets its own file, with its process ID in the name.
    #[arg(long, short = 'f')]
    pub(super) follow_forks: bool,
    /// Append every message to this file, with the time and the process.
    ///
    /// Messages are about lost events, warnings, errors, and changes in how memlive
    /// collects its data.
    #[arg(long, value_name = "FILE")]
    pub(super) log: Option<PathBuf>,
}

/// `serve`'s own options.
#[derive(Args, Clone)]
pub(super) struct ServeArgs {
    /// Where to create the socket (default: in your runtime directory,
    /// /run/user/UID).
    #[arg(long, value_name = "PATH")]
    pub(super) socket: Option<PathBuf>,
    /// Talk to the viewer over standard input and output instead of a socket.
    ///
    /// This is for `memlive view -- ssh HOST memlive serve --stdio PID`. A program
    /// that memlive starts then gets no input (/dev/null), and messages go to
    /// standard error.
    #[arg(long, conflicts_with_all = ["socket", "stay"])]
    pub(super) stdio: bool,
    /// With --stdio, append everything the program prints to this file on its
    /// machine. Without this, the output is thrown away.
    #[arg(long, value_name = "FILE", requires = "stdio")]
    pub(super) program_output: Option<PathBuf>,
    /// Keep running after the last viewer quits, until you press Ctrl-C. A viewer
    /// can then connect again.
    #[arg(long)]
    pub(super) stay: bool,
    /// Follow child processes too. Each one gets its own session in the viewer;
    /// press P there to switch between them.
    #[arg(long, short = 'f')]
    pub(super) follow_forks: bool,
}

/// What tells an allocation's site in its call stack: an option of the
/// commands that show sites or act on them. A recording does not keep it,
/// so a replay or an export of one takes its own: the sites are told again
/// from the call stacks' names, which the recording keeps.
#[derive(Args, Clone)]
pub(super) struct SiteArgs {
    /// Don't count functions whose names start with PREFIX as allocation sites.
    ///
    /// Use this if the program has its own wrapper around malloc, such as xmalloc
    /// or g_malloc. Otherwise all blocks belong to the wrapper, and not to the code
    /// that called it. Repeat the option for more prefixes. A recording doesn't
    /// store this, so give it again for replay and export.
    #[arg(long = "site-skip", value_name = "PREFIX", value_parser = parse_site_prefix)]
    pub(super) site_skip: Vec<String>,
}

impl Command {
    /// The options of naming, where the command names functions.
    #[cfg(feature = "collect")]
    pub(super) fn names(&self) -> Option<&NamesArgs> {
        match self {
            Command::Attach { poll, .. }
            | Command::Top { poll, .. }
            | Command::Ram { poll, .. }
            | Command::Run { poll, .. }
            | Command::Record { poll, .. }
            | Command::Serve { poll, .. } => Some(&poll.names),
            Command::Core { names, .. } => Some(names),
            // The demo's program names itself.
            Command::View { .. }
            | Command::Replay { .. }
            | Command::Repair { .. }
            | Command::Export { .. }
            | Command::Doctor { .. }
            | Command::Show { .. }
            | Command::Demo { .. }
            | Command::Completions(_) => None,
        }
    }

    /// Whether the command starts a program and records it without the interface:
    /// memlive then ends as the program does (see [`crate::ending`]).
    pub(super) fn records_a_program(&self) -> bool {
        match self {
            #[cfg(feature = "collect")]
            Command::Record { pid, .. } => pid.is_none(),
            _ => false,
        }
    }

    /// The prefixes given with `--site-skip`.
    pub(super) fn site_skip(&self) -> &[String] {
        match self {
            #[cfg(feature = "collect")]
            Command::Attach { site_rule, .. }
            | Command::Top { site_rule, .. }
            | Command::Ram { site_rule, .. }
            | Command::Run { site_rule, .. }
            | Command::Record { site_rule, .. } => &site_rule.site_skip,
            Command::View { site_rule, .. } | Command::Replay { site_rule, .. } | Command::Export { site_rule, .. } => {
                &site_rule.site_skip
            }
            Command::Repair { .. } | Command::Completions(_) => &[],
            #[cfg(feature = "collect")]
            Command::Serve { .. }
            | Command::Doctor { .. }
            | Command::Core { .. }
            | Command::Show { .. }
            | Command::Demo { .. } => &[],
        }
    }
}

/// A prefix of `--site-skip`: a blank one would take every frame.
fn parse_site_prefix(s: &str) -> Result<String, String> {
    let prefix = s.trim();
    if prefix.is_empty() {
        return Err("give the start of a function's name, for example xmalloc".into());
    }
    Ok(prefix.to_owned())
}

/// Where an option belongs when it is given to a command that does not take
/// it: `record` and `serve` share the options of collection with `attach`,
/// `top`, `ram` and `run`, but not those of a session with the interface. Or a word:
/// `view` takes one, a socket, and a command after `--`.
fn belongs(command: &str, option: &str) -> Option<&'static str> {
    let option = option.split('=').next().unwrap_or(option);
    Some(match (command, option) {
        ("record", "--record" | "--no-dvr" | "--rewind-limit") => {
            "`memlive record` always writes the file given with -o. --record, --no-dvr and --rewind-limit only work \
             with attach, top, ram and run"
        }
        ("record", "-f" | "--follow-forks") => {
            "`memlive record` only records one process. To record child processes too, use `memlive run -f --record \
             FILE -- PROGRAM`, or `memlive attach -f --record FILE PID` for a program that is already running"
        }
        ("serve", "--record" | "--no-dvr" | "--rewind-limit") => {
            "use this option with `memlive view`, which has the rewind buffer and makes the recording"
        }
        ("serve", "--log") => "--log only works with attach, top, ram, run and record",
        ("serve", "--site-skip") => "use --site-skip with `memlive view`",
        ("attach" | "top" | "ram", "--python-objects") => {
            "Python only looks at this setting when it starts. Start the program with `memlive run --python-objects`"
        }
        ("view", "--debuginfod") => "use --debuginfod with `memlive serve`, on the machine where the program runs",
        ("replay" | "export", "--debuginfod") => {
            "a recording already has the names of its functions. Use --debuginfod when you record"
        }
        ("view", word) if !word.starts_with('-') => {
            "to start `memlive serve --stdio` with a command, put it after `--`: memlive view -- ssh HOST memlive \
             serve --stdio PID"
        }
        _ => return None,
    })
}

/// `e`, with a tip saying where an option belongs when `args` gave it to a
/// command that does not take it (see [`belongs`]), or what the full command is
/// when they begin with none.
pub(super) fn with_tip(mut e: clap::Error, args: &[OsString]) -> clap::Error {
    use clap::error::{ContextKind, ContextValue, ErrorKind};
    // The command: the first argument that is not an option.
    let command = args.iter().skip(1).map(|a| a.to_string_lossy()).find(|a| !a.starts_with('-'));
    let command = command.unwrap_or_default();
    let tip = match (e.kind(), e.get(ContextKind::InvalidArg)) {
        (ErrorKind::InvalidSubcommand, _) => crate::full_command::tip(args.get(1..).unwrap_or_default()),
        (ErrorKind::UnknownArgument, Some(ContextValue::String(option))) => belongs(&command, option).map(String::from),
        _ => None,
    };
    // clap guesses that `./server` is a slip for `serve`. The name of a file is none.
    if command.contains(['/', '.']) {
        e.remove(ContextKind::SuggestedSubcommand);
    }
    if let Some(tip) = tip {
        let mut tips = match e.get(ContextKind::Suggested) {
            Some(ContextValue::StyledStrs(tips)) => tips.clone(),
            _ => Vec::new(),
        };
        tips.push(tip.into());
        e.insert(ContextKind::Suggested, ContextValue::StyledStrs(tips));
    }
    e
}

/// Prints `e`, an error in the command line `args` or the help that they ask for,
/// and ends memlive.
pub(super) fn refuse(e: clap::Error, args: &[OsString]) -> ! {
    let e = with_tip(e, args);
    let _ = e.print();
    let status = match e.use_stderr() && was_to_record_a_program(args) {
        true => crate::ending::OWN_FAILURE.into(),
        false => e.exit_code(),
    };
    std::process::exit(status)
}

/// Whether `args`, which clap did not accept, were to record a program that memlive
/// starts, and not a process with -p.
fn was_to_record_a_program(args: &[OsString]) -> bool {
    let mut words = args.iter().skip(1).map(|a| a.to_string_lossy()).take_while(|a| a != "--");
    words.next().is_some_and(|command| command == "record")
        && !words.any(|a| a.starts_with("-p") || a.starts_with("--pid"))
}

/// `run -o`: refused, with where to go instead. `-o` names the file a
/// command writes: `record`'s recording, `export`'s export. In `run` it
/// named the program's output, so `memlive run -o out.mlvr -- prog`
/// recorded nothing and filled out.mlvr with what the program printed.
fn refuse_output_in_run(path: &str) -> Result<PathBuf, String> {
    Err(format!(
        "`memlive run` has no -o. To record the session, use --record {path}. To save what the program prints, use \
         --program-output {path}"
    ))
}

/// The file of `--log`, opened to append, for the user memlive works for.
#[cfg(feature = "collect")]
pub(super) fn message_log(path: Option<&std::path::Path>) -> Result<Option<mlv_tui::messages::MessageLog>> {
    let Some(path) = path else { return Ok(None) };
    let file = mlv_format::output::open(path, mlv_format::output::Existing::Append, invoking_user())
        .with_context(|| format!("cannot open the log {}", path.display()))?;
    Ok(Some(mlv_tui::messages::MessageLog::new(file, monotonic_ns)))
}

/// What `memlive serve` collects from: a running process, or a program to
/// start.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum ServeTarget {
    Pid(u32),
    Program(Vec<OsString>),
}

/// `serve`'s process: the one given with `-p`, else a lone number among the
/// arguments, else the program they name. A number followed by more
/// arguments is refused rather than started as a program: `serve 1234
/// --stay` would otherwise try to run a program named 1234, since what
/// follows a program's name is its own.
pub(super) fn serve_target(pid: Option<u32>, command: Vec<OsString>) -> Result<ServeTarget> {
    if let Some(pid) = pid {
        return Ok(ServeTarget::Pid(pid));
    }
    let number = command.first().and_then(|a| a.to_str()).and_then(|a| a.parse::<u32>().ok());
    match (number, command.len()) {
        (Some(pid), 1) => Ok(ServeTarget::Pid(pid)),
        (Some(pid), _) => bail!("put the process ID at the end (memlive serve --stay {pid}), or use -p {pid}"),
        (None, _) => Ok(ServeTarget::Program(command)),
    }
}

#[cfg(feature = "collect")]
impl PollArgs {
    pub(super) fn config(&self) -> Result<PollConfig> {
        if !(1..=100).contains(&self.hz) {
            bail!("--hz must be between 1 and 100");
        }
        if !self.smaps_every.is_finite() || self.smaps_every < 0.1 {
            bail!("--smaps-every must be at least 0.1 seconds");
        }
        Ok(PollConfig {
            interval: Duration::from_millis(1000 / self.hz as u64),
            smaps_interval: (!self.no_smaps).then(|| Duration::from_secs_f64(self.smaps_every)),
            whole_at_rest: Some(mlv_proc::rest::WHOLE_EVERY),
            publish_maps: None,
            always_sync: false,
            pending: None,
            fallback: None,
            exit: None,
            pin: None,
            launched: None,
            unseen_children: false,
            agent: None,
        })
    }
}

fn parse_size_arg(s: &str) -> Result<u64, String> {
    mlv_core::units::parse_size(s).ok_or_else(|| format!("{s} is not a size (examples: 64, 4K, 2M)"))
}

/// A duration: a number of seconds, or a number with ms, s, m or h.
fn parse_duration_arg(s: &str) -> Result<Duration, String> {
    let bad = || format!("{s} is not a duration (examples: 30, 90s, 10m, 1h, 500ms)");
    let (number, unit) = match s.find(|c: char| c.is_ascii_alphabetic()) {
        Some(i) => s.split_at(i),
        None => (s, "s"),
    };
    let n: f64 = number.trim().parse().map_err(|_| bad())?;
    let secs = match unit.trim() {
        "ms" => n / 1e3,
        "s" => n,
        "m" => n * 60.0,
        "h" => n * 3600.0,
        _ => return Err(bad()),
    };
    if !secs.is_finite() || secs <= 0.0 {
        return Err(bad());
    }
    Ok(Duration::from_secs_f64(secs))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "collect")]
    #[test]
    fn frames_default_to_16_and_go_from_1_to_64() {
        let frames = |extra: &[&str]| {
            let mut args = vec!["memlive", "record", "-o", "x.mlvr"];
            args.extend_from_slice(extra);
            args.extend(["--", "true"]);
            match Cli::try_parse_from(args).map(|c| c.command) {
                Ok(Command::Record { poll, .. }) => Ok(poll.frames),
                Ok(_) => unreachable!(),
                Err(e) => Err(e.kind()),
            }
        };
        assert_eq!(frames(&[]), Ok(16));
        assert_eq!(frames(&["--frames", "1"]), Ok(1));
        assert_eq!(frames(&["--frames", "64"]), Ok(64));
        for bad in ["0", "65", "-1", "lots"] {
            assert!(frames(&["--frames", bad]).is_err(), "{bad}");
        }
    }

    /// The command `args` parse into, or the kind of error and its text,
    /// with the tip memlive adds.
    fn parsed(args: &[&str]) -> Result<Command, (clap::error::ErrorKind, String)> {
        let args: Vec<OsString> = std::iter::once("memlive").chain(args.iter().copied()).map(OsString::from).collect();
        Cli::try_parse_from(&args)
            .map(|c| c.command)
            .map_err(|e| with_tip(e, &args))
            .map_err(|e| (e.kind(), e.to_string()))
    }

    /// `-o` names the file a command writes: `run` refuses it and says
    /// where to go, since in `run` it named the program's output, and
    /// `run -o out.mlvr` recorded nothing.
    #[cfg(feature = "collect")]
    #[test]
    fn run_refuses_o_and_names_the_options_meant() {
        for o in ["-o", "--output"] {
            let (_, text) = parsed(&["run", o, "out.mlvr", "--", "true"]).err().expect(o);
            assert!(text.contains("--record out.mlvr") && text.contains("--program-output out.mlvr"), "{text}");
        }
        match parsed(&["run", "--program-output", "out.log", "--", "true"]) {
            Ok(Command::Run { program_output, command, .. }) => {
                assert_eq!(program_output, Some(PathBuf::from("out.log")));
                assert_eq!(command, ["true"]);
            }
            _ => panic!("--program-output is run's"),
        }
    }

    /// Each command lists, and takes, only the options it uses: `record`
    /// writes the file of `-o` and follows no children, and `serve` keeps
    /// nothing of its own and shows nothing. An option a command does not
    /// take is refused as an option, never started as the program.
    #[cfg(feature = "collect")]
    #[test]
    fn each_command_takes_only_its_own_options() {
        use clap::error::ErrorKind::UnknownArgument;
        let record = ["record", "-o", "x.mlvr"];
        // Refused, with where each belongs.
        let refused = |args: &[&str], tip: &str| {
            let (kind, text) = parsed(args).err().unwrap_or_else(|| panic!("{args:?} parsed"));
            assert_eq!(kind, UnknownArgument, "{text}");
            assert!(text.contains(tip), "{args:?}: {text}");
        };
        for extra in [&["--record", "y.mlvr"][..], &["--no-dvr"], &["--rewind-limit=1G"], &["-f"]] {
            let args: Vec<&str> = record.iter().chain(extra).chain(&["--", "true"]).copied().collect();
            refused(&args, "tip: `memlive record` ");
        }
        for extra in [&["--record", "y.mlvr"][..], &["--no-dvr"], &["--rewind-limit", "1G"]] {
            let args: Vec<&str> = ["serve"].iter().chain(extra).chain(&["sleep", "1"]).copied().collect();
            refused(&args, "tip: use this option with `memlive view`");
        }
        refused(&["serve", "--log", "l", "sleep", "1"], "tip: --log only works with attach, top, ram, run and record");
        assert_eq!(parsed(&["run", "--bogus", "true"]).err().map(|e| e.0), Some(UnknownArgument));
        // What they do take.
        let args = ["record", "-o", "x.mlvr", "--log", "l", "--", "true"];
        assert!(matches!(parsed(&args), Ok(Command::Record { log: Some(_), .. })));
        let args = ["attach", "--record", "s.mlvr", "-f", "--log", "l", "1234"];
        assert!(matches!(parsed(&args), Ok(Command::Attach { process: Some(Given::Id(1234)), .. })));
        let args = ["attach", "--rewind-limit", "1G", "1234"];
        assert!(matches!(
            parsed(&args),
            Ok(Command::Attach { session: SessionArgs { rewind_limit: Some(_), .. }, .. })
        ));
        let args = ["top", "--no-dvr", "-f"];
        assert!(matches!(parsed(&args), Ok(Command::Top { session: SessionArgs { no_dvr: true, .. }, .. })));
        // What follows the program's name is the program's, options alike.
        match parsed(&["run", "--via", "poll", "sh", "-c", "echo --record"]) {
            Ok(Command::Run { command, .. }) => assert_eq!(command, ["sh", "-c", "echo --record"]),
            _ => panic!("a program and its arguments"),
        }
    }

    /// `view` takes a socket, or after `--` a command, whose own options and
    /// `--` are left to it, or neither. Without `--` it says where the command goes.
    #[test]
    fn view_takes_a_socket_or_a_command() {
        let view = |args: &[&str]| match parsed(&[&["view"][..], args].concat()) {
            Ok(Command::View { socket, record, command, .. }) => {
                Ok((socket, record, command.iter().map(|w| w.to_string_lossy().into_owned()).collect::<Vec<_>>()))
            }
            Ok(_) => unreachable!(),
            Err((_, text)) => Err(text),
        };
        assert_eq!(view(&["s.sock"]).unwrap(), (Some("s.sock".into()), None, vec![]));
        let command = ["kubectl", "exec", "-i", "pod", "--", "memlive", "serve", "--stdio", "--record", "1"];
        let given = view(&[&["--record", "r.mlvr", "--"][..], &command].concat()).unwrap();
        assert_eq!(given, (None, Some("r.mlvr".into()), command.map(String::from).to_vec()));
        assert_eq!(view(&[]).unwrap(), (None, None, vec![]));
        assert!(view(&["s.sock", "--", "ssh"]).is_err(), "not both");
        let text = view(&["ssh", "box", "memlive", "serve", "--stdio", "1"]).unwrap_err();
        assert!(text.contains("tip: to start `memlive serve --stdio` with a command, put it after `--`"), "{text}");
    }

    /// Over standard input and output there is one viewer, which comes once:
    /// no socket, and nothing to stay for. A program's output has a file of
    /// its own only there: else the program keeps the terminal.
    #[cfg(feature = "collect")]
    #[test]
    fn serve_listens_or_answers_the_one_that_started_it() {
        let stdio = |args: &[&str]| match parsed(&[&["serve"][..], args, &["sleep", "1"]].concat()) {
            Ok(Command::Serve { serve, .. }) => Ok((serve.stdio, serve.program_output)),
            Ok(_) => unreachable!(),
            Err((kind, _)) => Err(kind),
        };
        assert_eq!(stdio(&[]), Ok((false, None)));
        assert_eq!(stdio(&["--stdio", "-f", "--program-output", "o"]), Ok((true, Some("o".into()))));
        for with in [&["--stay"][..], &["--socket", "s"]] {
            assert_eq!(stdio(&[&["--stdio"], with].concat()), Err(clap::error::ErrorKind::ArgumentConflict));
        }
        assert!(stdio(&["--program-output", "o"]).is_err());
    }

    /// `serve` takes a lone number as a process id, as `-p` does, and
    /// anything else as the program to start, with or without `--`.
    #[cfg(feature = "collect")]
    #[test]
    fn serve_takes_a_pid_or_a_program() {
        let target = |args: &[&str]| match parsed(args) {
            Ok(Command::Serve { pid, command, serve, .. }) => serve_target(pid, command).map(|t| (t, serve.stay)),
            Ok(_) => unreachable!(),
            Err((_, text)) => Err(anyhow::anyhow!(text)),
        };
        let program = |a: &[&str]| ServeTarget::Program(a.iter().map(OsString::from).collect());
        assert_eq!(target(&["serve", "1234"]).unwrap(), (ServeTarget::Pid(1234), false));
        assert_eq!(target(&["serve", "--stay", "1234"]).unwrap(), (ServeTarget::Pid(1234), true));
        assert_eq!(target(&["serve", "-p", "1234", "--stay"]).unwrap(), (ServeTarget::Pid(1234), true));
        assert_eq!(target(&["serve", "sleep", "100"]).unwrap(), (program(&["sleep", "100"]), false));
        assert_eq!(target(&["serve", "--", "python3", "-i"]).unwrap(), (program(&["python3", "-i"]), false));
        assert_eq!(target(&["serve", "--stay", "python3", "-i"]).unwrap(), (program(&["python3", "-i"]), true));
        let late = target(&["serve", "1234", "--stay"]).unwrap_err().to_string();
        assert!(late.contains("put the process ID at the end") && late.contains("-p"), "{late}");
        assert!(target(&["serve"]).is_err(), "a process or a program is needed");
        assert!(target(&["serve", "-p", "1234", "sleep", "1"]).is_err(), "not both");
    }

    /// `--debuginfod` goes to the commands that name functions, alone or with
    /// servers behind `=`: what follows it otherwise is the command's own.
    #[cfg(feature = "collect")]
    #[test]
    fn debuginfod_goes_to_each_command_that_names_functions() {
        let asked = |args: &[&str]| parsed(args).map(|c| c.names().map(|n| n.debuginfod.clone())).map_err(|(_, t)| t);
        let commands = [
            vec!["attach", "1234"],
            vec!["top"],
            vec!["ram"],
            vec!["run", "true"],
            vec!["record", "-o", "r.mlvr", "true"],
            vec!["serve", "1234"],
            vec!["core", "core.1234"],
        ];
        for command in commands {
            assert_eq!(asked(&command), Ok(Some(None)), "{command:?}");
            for (option, value) in [("--debuginfod", ""), ("--debuginfod=https://a.example", "https://a.example")] {
                let args = [&command[..1], &[option], &command[1..]].concat();
                assert_eq!(asked(&args), Ok(Some(Some(value.into()))), "{args:?}");
            }
        }
        for command in [vec!["view", "s.sock"], vec!["replay", "r.mlvr"], vec!["doctor"]] {
            assert_eq!(asked(&command), Ok(None), "{command:?}");
            let text = asked(&[&command[..], &["--debuginfod"]].concat()).unwrap_err();
            assert!(text.contains("unexpected argument '--debuginfod'"), "{text}");
            let told = text.contains("use --debuginfod with") || text.contains("Use --debuginfod when");
            assert_eq!(told, command[0] != "doctor", "{text}");
        }
    }

    /// Every command that shows sites or acts on them takes `--site-skip`,
    /// repeated; `serve`, whose viewers show them, refuses it with where
    /// it belongs, and a blank prefix, which would take every frame, is
    /// refused.
    #[test]
    fn site_skip_goes_to_each_command_that_tells_sites() {
        let skip = |args: &[&str]| parsed(args).map(|c| c.site_skip().to_vec()).map_err(|(_, text)| text);
        let twice = ["--site-skip", "xmalloc", "--site-skip=g_malloc"];
        let mut commands: Vec<Vec<&str>> =
            vec![vec!["view", "s.sock"], vec!["replay", "r.mlvr"], vec!["export", "r.mlvr", "--format", "csv"]];
        if cfg!(feature = "collect") {
            commands.extend([
                vec!["attach", "1234"],
                vec!["top"],
                vec!["ram"],
                vec!["run", "--", "true"],
                vec!["record", "-o", "r.mlvr", "--", "true"],
            ]);
        }
        for command in commands {
            // Before the program, whose own arguments follow it.
            let at = command.iter().position(|a| *a == "--").unwrap_or(command.len());
            let mut args = command.clone();
            args.splice(at..at, twice);
            assert_eq!(skip(&args), Ok(vec!["xmalloc".to_string(), "g_malloc".to_string()]), "{args:?}");
            assert_eq!(skip(&command), Ok(Vec::new()), "{command:?}");
            let mut blank = command.clone();
            blank.splice(at..at, ["--site-skip", " "]);
            let text = skip(&blank).unwrap_err();
            assert!(text.contains("give the start of a function's name"), "{blank:?}: {text}");
        }
        if cfg!(feature = "collect") {
            let text = skip(&["serve", "--site-skip", "xmalloc", "sleep", "1"]).unwrap_err();
            assert!(text.contains("tip: use --site-skip with `memlive view`"), "{text}");
        }
    }

    /// Python is told as it starts whether it asks malloc for every object, so only the
    /// commands that start a program take the option for it.
    #[test]
    #[cfg(feature = "collect")]
    fn python_objects_goes_to_the_commands_that_start_a_program() {
        for command in [&["run"][..], &["serve"], &["record", "-o", "r.mlvr"]] {
            assert!(parsed(&[command, &["--python-objects", "--", "python3", "a.py"]].concat()).is_ok(), "{command:?}");
        }
        for command in [&["attach", "1234"][..], &["top"], &["ram"]] {
            let Err((_, text)) = parsed(&[command, &["--python-objects"]].concat()) else { panic!("{command:?}") };
            assert!(text.contains("Start the program with `memlive run --python-objects`"), "{text}");
        }
    }

    /// A cast's options are read as its terminal, its speed, its tab and its
    /// colors, and what no terminal could show is refused.
    #[test]
    fn a_cast_takes_a_terminal_and_a_speed() {
        let cast = |args: &[&str]| {
            let args: Vec<&str> = ["export", "r.mlvr", "--format", "cast"].iter().chain(args).copied().collect();
            parsed(&args).map(|c| match c {
                Command::Export { cast, .. } => cast,
                _ => unreachable!(),
            })
        };
        let Ok(given) = cast(&["--size", "100x30", "--speed", "2.5", "--tab", "sites", "--color", "site"]) else {
            panic!("a cast's options")
        };
        assert_eq!((given.size, given.speed), (Some((100, 30)), Some(2.5)));
        assert_eq!(given.tab.map(CastTab::tab), Some(Tab::Sites));
        assert_eq!(given.color.map(CastColor::mode), Some(ColorMode::Site));
        assert!(given.any() && !cast(&[]).is_ok_and(|c| c.any()));
        for refused in
            [["--size", "100"], ["--size", "10x5"], ["--size", "9999x50"], ["--speed", "0"], ["--speed", "nan"]]
        {
            assert!(cast(&refused).is_err(), "{refused:?}");
        }
    }

    /// `export -o -` names standard output; the writing is `export`'s.
    #[test]
    fn export_takes_a_dash_for_standard_output() {
        match parsed(&["export", "r.mlvr", "--format", "jsonl", "-o", "-"]) {
            Ok(Command::Export { output, .. }) => assert_eq!(output, Some(PathBuf::from("-"))),
            _ => panic!("export"),
        }
    }

    /// The two allocation options say different things from their first
    /// words: which tracer, and what is kept.
    #[test]
    fn the_allocation_options_are_told_apart() {
        use clap::CommandFactory;
        let cmd = Cli::command();
        let Some(attach) = cmd.find_subcommand("attach") else { return };
        let help = |id: &str| {
            let arg = attach.get_arguments().find(|a| a.get_id() == id).expect(id);
            arg.get_help().map(|h| h.to_string()).unwrap_or_default()
        };
        let (via, alloc) = (help("alloc_via"), help("alloc"));
        assert!(via.starts_with("How memlive traces"), "{via}");
        assert!(alloc.starts_with("What memlive records"), "{alloc}");
    }

    #[test]
    fn durations_take_units_and_default_to_seconds() {
        let secs = |s: &str| parse_duration_arg(s).map(|d| d.as_secs_f64());
        assert_eq!(secs("30"), Ok(30.0));
        assert_eq!(secs("90s"), Ok(90.0));
        assert_eq!(secs("10m"), Ok(600.0));
        assert_eq!(secs("1h"), Ok(3600.0));
        assert_eq!(secs("500ms"), Ok(0.5));
        assert_eq!(secs("1.5m"), Ok(90.0));
        for bad in ["", "m", "10x", "-3s", "0", "nan"] {
            assert!(parse_duration_arg(bad).is_err(), "{bad}");
        }
    }
}
