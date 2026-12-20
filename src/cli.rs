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

use crate::monotonic_ns;
use crate::rewind::invoking_user;

/// Examples under `memlive --help`.
const EXAMPLES: &str = "\
Examples:
  memlive demo                            learn memlive step by step, with example programs
  memlive run -- ./server --port 8080     start a program and watch it, without root
  memlive top                             pick a running process from a list
  sudo memlive attach 1234                watch a running process, its allocations too
  memlive run --record s.mlvr -- ./prog   keep the session in a recording
  memlive record -o s.mlvr -- ./prog      record without the interface
  memlive view -- ssh HOST memlive serve --stdio 1234
                                          watch a process on another machine
  memlive replay s.mlvr                   replay a recording
  memlive repair s.mlvr                   make a damaged or cut recording whole
  memlive core core.1234                  look at a program's memory as a crash left it
  memlive export s.mlvr --format html     a report of it that any browser opens
  memlive export s.mlvr --format pprof    the live heap per call stack, for pprof
  memlive doctor                          what memlive can see on this machine";

/// The lessons under `memlive demo --help`.
#[cfg(feature = "collect")]
fn demo_lessons() -> String {
    let width = mlv_demo::SCENARIOS.iter().map(|s| s.name.len()).max().unwrap_or(0);
    let lines = mlv_demo::SCENARIOS.iter().map(|s| format!("  {:width$}  {}", s.name, s.title));
    format!("Lessons:\n{}", lines.collect::<Vec<_>>().join("\n"))
}

#[derive(Parser)]
#[command(
    name = "memlive",
    version,
    about = "Live, zoomable memory-layout viewer for Linux processes",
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
        #[arg(value_parser = clap::builder::PossibleValuesParser::new(mlv_demo::SCENARIOS.iter().map(|s| s.name)),
              hide_possible_values = true, value_name = "LESSON")]
        scenario: Option<String>,
    },
    #[cfg(feature = "collect")]
    /// Watch a running process.
    ///
    /// Works without root for processes of the same user: the address-space
    /// map comes from `/proc/<pid>/maps`, which needs only read access.
    /// Allocations are traced only as root: by the preload agent, loaded into
    /// the program (well under a microsecond per call), or with eBPF uprobes
    /// (a few microseconds per call) where the agent cannot be loaded, or
    /// with `--alloc-via uprobes`.
    #[command(after_help = "\
Examples:
  memlive attach 1234                     the mappings and pages of process 1234
  sudo memlive attach 1234                its allocations too, through the agent or uprobes
  memlive attach --record s.mlvr 1234     keep the session in a recording")]
    Attach {
        /// Process id to watch; without one, pick it from a list, as `top`.
        pid: Option<u32>,
        #[command(flatten)]
        poll: PollArgs,
        #[command(flatten)]
        session: SessionArgs,
        #[command(flatten)]
        site_rule: SiteArgs,
    },
    #[cfg(feature = "collect")]
    /// Pick a process to watch from a list, by memory or by growth.
    ///
    /// Lists your processes (every process as root) with their resident
    /// memory and its growth over the last ten seconds; Enter watches the
    /// one selected, as `attach` would, with the options given here.
    Top {
        #[command(flatten)]
        poll: PollArgs,
        #[command(flatten)]
        session: SessionArgs,
        #[command(flatten)]
        site_rule: SiteArgs,
    },
    #[cfg(feature = "collect")]
    /// Start a program and watch it from its first instruction, like strace.
    ///
    /// The program's stdin is /dev/null and its output is discarded unless
    /// --program-output is given, because the interface owns the terminal.
    /// Quitting memlive terminates the program.
    #[command(after_help = "\
Examples:
  memlive run -- python3 script.py                 watch a program from its first instruction
  memlive run --program-output out.log -- ./prog   keep what the program prints
  memlive run -f -- make -j4                       follow the children it starts too
  memlive run --record s.mlvr -- ./prog            keep the session in a recording")]
    Run {
        /// Append the program's stdout and stderr to this file, or write
        /// them to this terminal, /dev/null or named pipe.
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
        /// The program and its arguments (put them after `--`).
        #[arg(required = true, trailing_var_arg = true)]
        command: Vec<OsString>,
    },
    #[cfg(feature = "collect")]
    /// Record a process without the interface.
    ///
    /// Records as long as the process runs, for --duration, or until
    /// Ctrl-C. Give a process with -p, or a program to start after `--`, as
    /// `run` does (it is terminated when recording stops). Replay the file
    /// with `memlive replay`.
    #[command(after_help = "\
Examples:
  memlive record -o s.mlvr -- ./prog               record a program from its start
  sudo memlive record -p 1234 -o s.mlvr --duration 10m
                                                   record a running process for ten minutes
  memlive record -o s.mlvr --keep-last 5m --save-on rss>2G -- ./prog
                                                   keep the five minutes before RSS passes 2 GiB")]
    Record {
        /// Process id to record, instead of starting a program.
        #[arg(long, short = 'p', value_name = "PID", required_unless_present = "command")]
        pid: Option<u32>,
        /// The recording to write.
        #[arg(long, short = 'o', value_name = "FILE")]
        output: PathBuf,
        /// Stop after this long, e.g. 90s, 10m or 1h.
        #[arg(long, value_name = "DURATION", value_parser = parse_duration_arg)]
        duration: Option<Duration>,
        /// Append a started program's stdout and stderr to this file, or
        /// write them to this terminal, /dev/null or named pipe.
        #[arg(long, value_name = "FILE")]
        program_output: Option<PathBuf>,
        /// What to keep: every event; only the heap blocks --thread, --site
        /// and --min-alloc select, with everything else; or only a snapshot
        /// of the program's memory every --every, for programs watched for
        /// hours or days (a replay then steps from one snapshot to the next).
        #[arg(long, value_enum, default_value_t = Level::Full)]
        level: Level,
        /// How often the snapshots level takes one.
        #[arg(long, value_name = "DURATION", value_parser = parse_duration_arg, default_value = "10s")]
        every: Duration,
        /// At the filtered level, keep the blocks this thread allocates
        /// (repeat it for several threads); their frees are kept whoever
        /// frees them.
        #[arg(long = "thread", value_name = "TID")]
        threads: Vec<u32>,
        /// At the filtered level, keep the blocks allocated through this
        /// function: its name as `g` takes one (exactly, or the end of a
        /// qualified name, else part of a name); repeat it for several.
        #[arg(long = "site", value_name = "FUNCTION")]
        sites: Vec<String>,
        /// The flight recorder: keep only the latest DURATION (e.g. 10m), and
        /// write a recording only when a trigger given with --save-on fires:
        /// the DURATION before it and --after after it, to the file given
        /// with -o (then NAME-2.mlvr and so on, one per trigger).
        #[arg(long, value_name = "DURATION", value_parser = parse_duration_arg)]
        keep_last: Option<Duration>,
        /// With --keep-last, what saves the recording (repeat for several):
        /// rss>SIZE (the program's resident memory), heap>SIZE (its live heap),
        /// site:NAME>SIZE (one site's live bytes, NAME as --site takes it),
        /// mark or mark:LABEL (a mark the program sets), signal (SIGUSR1 to
        /// memlive), crash (the program ends by a signal), exit (it ends).
        /// Without it: crash and signal. A limit fires when crossed upwards.
        #[arg(long = "save-on", value_name = "TRIGGER", requires = "keep_last")]
        save_on: Vec<String>,
        /// With --keep-last, how long to go on recording after a trigger
        /// before saving (default 5s).
        #[arg(long, value_name = "DURATION", value_parser = parse_duration_arg, requires = "keep_last")]
        after: Option<Duration>,
        /// Append each message of the recording to this file as it comes,
        /// with the time: what collection lost, the collectors' warnings and
        /// failures, and changes of the collection method. They are printed
        /// as they come and kept in the recording too.
        #[arg(long, value_name = "FILE")]
        log: Option<PathBuf>,
        #[command(flatten)]
        poll: PollArgs,
        #[command(flatten)]
        site_rule: SiteArgs,
        #[command(flatten)]
        launch: LaunchArgs,
        /// The program to start and its arguments (put them after `--`).
        #[arg(trailing_var_arg = true, conflicts_with = "pid")]
        command: Vec<OsString>,
    },
    #[cfg(feature = "collect")]
    /// Collect for a viewer in another terminal (`memlive view`).
    ///
    /// To watch a running process as root, run this with sudo (eBPF and
    /// stopping threads need root), then `memlive view SOCKET` as yourself:
    /// the interface then has your terminal and environment, and keeps its
    /// files as you. Or name a program to start, without root as with
    /// `run`: it keeps this terminal, which suits interactive programs (a
    /// shell, Python), and starts once the first viewer connects. Several
    /// viewers can connect, one after the other or at once: one that
    /// connects later starts from the state the program is in. Serve ends
    /// when the last viewer quits, and stops a program it started, as
    /// quitting `run` does, unless --stay keeps it collecting for a viewer
    /// to come back. With -f, the viewers follow the program's children
    /// through serve.
    ///
    /// With --stdio it serves the one viewer that starts it, on another
    /// machine through ssh or in a container: see `memlive view --help`.
    #[command(after_help = "\
Examples:
  sudo memlive serve 1234     collect from process 1234 as root; it prints the
                              `memlive view SOCKET` to run as yourself elsewhere
  memlive serve python3       start an interactive program on this terminal
  memlive view -- ssh HOST memlive serve --stdio 1234
                              watch a process of another machine on this one")]
    Serve {
        /// Process id to watch, instead of starting a program.
        #[arg(long, short = 'p', value_name = "PID")]
        pid: Option<u32>,
        #[command(flatten)]
        serve: ServeArgs,
        #[command(flatten)]
        poll: PollArgs,
        #[command(flatten)]
        launch: LaunchArgs,
        /// A process id to watch (a lone number), or the program to start
        /// and its arguments.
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
    /// Give the socket that `memlive serve` printed. Or give, after `--`, the
    /// command that starts `memlive serve --stdio` on another machine, in a
    /// container or as another user: memlive runs it, without a shell, and
    /// talks to it over its standard input and output. ssh asks for its
    /// password as always, before the interface takes the screen. memlive has
    /// to be installed on both sides, in the same version. Quitting ends what
    /// collects on the other side, with a program it started.
    #[command(after_help = "\
Examples:
  memlive view -- ssh HOST memlive serve --stdio 1234
                              watch a process of yours on another machine
  memlive view -- ssh HOST sudo -n memlive serve --stdio 1234
                              any process there, with its allocations: sudo has
                              to allow it without a password, for want of a
                              terminal to ask on
  memlive view -- ssh HOST memlive serve --stdio -- ./server --port 8080
                              start a program there and watch it from its start
  memlive view -- podman exec -i NAME memlive serve --stdio 1
                              a process in a container (docker, kubectl alike)")]
    View {
        /// The socket `memlive serve` printed.
        #[arg(required_unless_present = "command", conflicts_with = "command")]
        socket: Option<PathBuf>,
        /// Record what is shown to this file (replay it with `memlive
        /// replay`). With `serve -f`, a child's recording is named after
        /// it, with the child's pid.
        #[arg(long, value_name = "FILE", conflicts_with = "no_dvr")]
        record: Option<PathBuf>,
        /// Do not keep the temporary recording that lets you pause and
        /// rewind.
        #[arg(long)]
        no_dvr: bool,
        /// How large the rewind buffer may grow (as for `attach`).
        #[arg(long, value_name = "SIZE", value_parser = parse_size_arg, conflicts_with = "no_dvr")]
        rewind_limit: Option<u64>,
        #[command(flatten)]
        site_rule: SiteArgs,
        /// The command that starts `memlive serve --stdio`, with its
        /// arguments, in place of a socket.
        #[arg(last = true)]
        command: Vec<OsString>,
    },
    #[cfg(feature = "collect")]
    /// Look at a core file: a program's memory as a crash left it.
    ///
    /// Reads what the kernel wrote when a signal ended a program, or what
    /// `gcore` wrote of a running one, and needs no root: the mappings, the
    /// threads with their call stacks and registers, the hex view, a search for
    /// text, bytes and numbers, the blocks of glibc's heap, what points to an
    /// address, and the blocks nothing points to. The map starts at the crash,
    /// and the panel below says which signal it was, at what address, in which
    /// thread, and what had called the code there. What a core file does not
    /// hold is said to be unknown. It must be of a 64-bit program of this kind
    /// of machine.
    #[command(after_help = "\
Examples:
  memlive core core.1234                  a core file the kernel wrote (ulimit -c unlimited)
  gcore -o dump 1234; memlive core dump.1234
                                          a running program, as it is now
  coredumpctl dump -o core; memlive core core
                                          the latest crash systemd kept
  memlive core core --files ~/build       the program and its libraries are there")]
    Core {
        /// The core file.
        file: PathBuf,
        /// Look in DIR for the program and its libraries, which hold the code
        /// and the names that the core file lacks: for a crash on another
        /// machine, or of a program that was rebuilt, or whose debug
        /// information is in another copy. They can be right in DIR, or under
        /// the paths they had, as in a copy of that machine's file system.
        /// Repeat it for several. The paths they had and the core file's own
        /// directory are looked through without it. Only the very files are
        /// taken: their build IDs tell.
        #[arg(long, value_name = "DIR")]
        files: Vec<PathBuf>,
        #[command(flatten)]
        names: NamesArgs,
    },
    /// Replay recordings made with --record or `memlive record`.
    ///
    /// A recording cut short by a crash, or damaged, is shown with what is
    /// left of it (`repair` makes a whole one of that). Several recordings are
    /// shown as processes side by side (P switches), as when their children
    /// were followed with -f.
    Replay {
        /// The .mlvr files.
        #[arg(required = true)]
        files: Vec<PathBuf>,
        #[command(flatten)]
        site_rule: SiteArgs,
    },
    /// Make a whole recording of what a damaged one still holds.
    ///
    /// For a recording whose memlive was killed, or whose file was cut short
    /// or damaged. It opens without this, with what is left of it, but slowly:
    /// every event is read again. The new one opens as any does, in this
    /// memlive's format. Where events are missing, it says from when to when:
    /// what they did is unknown until the next snapshot after them (a block
    /// freed there looks live). A whole recording is left as it is, and nothing
    /// written.
    #[command(after_help = "\
Examples:
  memlive repair s.mlvr                   writes s-repaired.mlvr beside it
  memlive repair s.mlvr -o whole.mlvr     writes it there
  memlive repair s.mlvr --in-place        in place of s.mlvr, whose damaged chunks are then gone")]
    Repair {
        /// The .mlvr file.
        file: PathBuf,
        /// Where to write (default: beside the recording, its name followed by
        /// `-repaired`).
        #[arg(long, short, value_name = "FILE")]
        output: Option<PathBuf>,
        /// Put the repaired recording in place of the damaged one.
        #[arg(long, conflicts_with = "output")]
        in_place: bool,
    },
    /// Export a recording: a report to share, or data for other tools.
    ///
    /// To show to someone who has no memlive: a report as a page that any
    /// browser opens, or the replay as an asciinema cast. For other tools:
    /// the live heap as a pprof profile, or with --range what a window of
    /// time allocated; the whole session as a Chrome trace (Perfetto); the
    /// mappings and live blocks as CSV; or the events as JSON lines.
    #[command(after_help = "\
Examples:
  memlive export s.mlvr --format html                 a report for any browser, in s.html
  memlive export s.mlvr --format cast --color site    the replay, for asciinema or agg, in s.cast
  memlive export s.mlvr --format pprof                the live heap at the end, in s.pb.gz
  memlive export s.mlvr --format pprof --range 10..20 what seconds 10 to 20 allocated
  memlive export s.mlvr --format jsonl -o - | less    the events, to another program
  memlive export s.mlvr --format recording --redact   a recording without arguments and home
                                                      directories, in s-redacted.mlvr")]
    Export {
        /// The .mlvr file.
        file: PathBuf,
        #[arg(long, value_enum)]
        format: ExportFormat,
        /// The moment to export for pprof and CSV, and the one a report lists
        /// the allocation sites of, in seconds from the start of the recording
        /// (default: its end).
        #[arg(long, conflicts_with = "range")]
        at: Option<f64>,
        /// A window of time for pprof, JSON lines and a cast, in seconds from
        /// the start: `T1..T2`, `..T2` or `T1..`. pprof then gives, per call
        /// stack, the blocks and bytes allocated after T1 up to T2, and those
        /// of them still live at T2; JSON lines the events of the window; and
        /// a cast plays it alone.
        #[arg(long, value_parser = parse_range)]
        range: Option<(Option<f64>, Option<f64>)>,
        /// Leave out what tells of the person who recorded: the program's
        /// arguments, the names of home directories, labels of marks and
        /// memory contents. Names of programs, threads, functions and files
        /// stay.
        #[arg(long)]
        redact: bool,
        #[command(flatten)]
        cast: CastArgs,
        /// Where to write (default: the recording's name with the format's
        /// extension), or `-` for standard output.
        #[arg(long, short)]
        output: Option<PathBuf>,
        #[command(flatten)]
        site_rule: SiteArgs,
    },
    #[cfg(feature = "collect")]
    /// Report what memlive can observe on this machine.
    ///
    /// Which kernel features and privileges are available, what tracing an
    /// allocation costs (as root), and optionally whether a given process
    /// can be observed.
    Doctor {
        /// Also check this process.
        pid: Option<u32>,
    },
}

/// How changes to the address space and threads are followed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(super) enum Via {
    /// eBPF when running as root and the kernel allows it, else polling.
    Auto,
    /// eBPF tracepoints: every mmap, munmap, mprotect, brk and thread, with
    /// its thread and exact time. Needs root. /proc is still read every 2
    /// seconds to name files and to correct anything eBPF could not see.
    Ebpf,
    /// Polling /proc only (works without root; misses short-lived changes).
    Poll,
}

/// Where the program's allocations come from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(super) enum AllocVia {
    /// The preload agent when the program is dynamically linked, else
    /// uprobes when running as root. A running program takes the agent only
    /// as root. As root, uprobes also trace a program with an allocator
    /// linked into it (a Rust allocator crate), whose calls the agent would
    /// not see.
    Auto,
    /// The preload agent: put into a program memlive starts (LD_PRELOAD,
    /// no root needed), or loaded into a running program attached as root
    /// (x86-64 and aarch64): tens to hundreds of nanoseconds per call.
    Agent,
    /// eBPF uprobes: needs root, a few microseconds per call, but works for
    /// statically linked programs too, and stops none of the program's
    /// threads, which loading the agent into a running program does briefly.
    Uprobes,
}

/// What a thread of the program does when its ring to memlive is full.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(super) enum OnFull {
    /// Wait until memlive has read it: nothing is lost, but a program that
    /// allocates faster than memlive reads is slowed down to that pace.
    Block,
    /// Drop the call (counted and shown): the program runs freely, the heap
    /// view may be wrong.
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
    /// When the agent's ring of a thread is full: wait or drop.
    #[arg(long, value_enum, default_value_t = OnFull::Block)]
    pub(super) on_full: OnFull,
    /// How the agent walks call stacks: with the call frame information
    /// that compilers emit for every function (`auto`), exact whether or
    /// not the program keeps frame pointers (plain `gcc -O2` and Rust's
    /// release builds do not), or by frame pointers alone (`fp`), which
    /// costs a little less and loses or skips the frames of code without
    /// them.
    #[arg(long, value_enum, default_value_t = Unwind::Auto)]
    pub(super) unwind: Unwind,
    /// Do not record the call stack of each free. They are recorded so that
    /// a double free shows the stacks of both frees; leaving them out saves
    /// about a tenth of what the agent costs the program.
    #[arg(long)]
    pub(super) no_free_stacks: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(super) enum Unwind {
    /// The call frame information (.eh_frame) of the code on the stack,
    /// read by the agent inside the program, its rules cached per return
    /// address: whole stacks whether or not the program keeps frame
    /// pointers; frame pointers only for code that has none (made at run
    /// time). `dwarf` is another name for it.
    #[value(alias = "dwarf")]
    Auto,
    /// Frame pointers alone: a little cheaper, exact only where every
    /// function on the stack keeps one.
    Fp,
}

/// What `memlive record` keeps.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(super) enum Level {
    /// Every event.
    Full,
    /// Every event but the heap blocks --thread, --site and --min-alloc
    /// leave out, their frees, and heap walks.
    Filtered,
    /// A snapshot of the model every --every, and one at the end.
    Snapshots,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(super) enum ExportFormat {
    /// A report in one page: how the program ended, what leaked, memory over
    /// time, the allocation sites, the wrong frees and the losses (.html).
    Html,
    /// The replay as the interface draws it, in asciinema's format, which agg
    /// makes a GIF of (.cast).
    Cast,
    /// The live heap per call stack, gzipped protocol buffers (.pb.gz).
    Pprof,
    /// Counters, threads and marks over time, JSON (.json).
    Chrome,
    /// Mappings and live blocks (.csv).
    Csv,
    /// The events, one JSON object per line, after the call stacks known at
    /// the start (.jsonl).
    Jsonl,
    /// A recording to send to someone, only with --redact: memlive replays it
    /// as it does this one (NAME-redacted.mlvr).
    Recording,
}

/// What a cast shows of a replay: options of `--format cast` alone.
#[derive(Args, Default)]
pub(super) struct CastArgs {
    /// The terminal a cast is drawn for, in columns and rows (default:
    /// 120x44).
    #[arg(long, value_name = "COLSxROWS", value_parser = parse_terminal_size, help_heading = CAST)]
    pub(super) size: Option<(u16, u16)>,
    /// How many times faster than it was recorded a cast plays (default: as it
    /// was recorded, or as fast as it takes to play in a minute).
    #[arg(long, value_name = "N", value_parser = parse_speed, help_heading = CAST)]
    pub(super) speed: Option<f64>,
    /// The tab a cast shows (default: the map).
    #[arg(long, value_enum, help_heading = CAST)]
    pub(super) tab: Option<CastTab>,
    /// What the map's colors mean in a cast, as `c` changes it (default: the
    /// kind of memory).
    #[arg(long, value_enum, help_heading = CAST)]
    pub(super) color: Option<CastColor>,
}

/// Above a cast's options in the help.
const CAST: &str = "Options of --format cast";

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
    Stats,
    Malloc,
}

impl CastTab {
    pub(super) fn tab(self) -> Tab {
        match self {
            CastTab::Map => Tab::Map,
            CastTab::Mappings => Tab::Mappings,
            CastTab::Sites => Tab::Sites,
            CastTab::Threads => Tab::Threads,
            CastTab::Events => Tab::Events,
            CastTab::Stats => Tab::Stats,
            CastTab::Malloc => Tab::Malloc,
        }
    }
}

/// A color mode of the map, for a cast.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(super) enum CastColor {
    /// Heap, stack, anonymous memory, files.
    Kind,
    /// What may be done with the memory.
    Permissions,
    /// The file or the area behind it.
    Object,
    /// In RAM, swapped out, huge pages.
    Pages,
    /// Pages written lately, where the recording knows.
    Writes,
    /// Pages used lately, where the recording knows.
    Accesses,
    /// Pages shared by copy on write, where the recording knows.
    Sharing,
    /// The allocation site of the blocks.
    Site,
    /// The thread that allocated them.
    Thread,
    /// glibc's arenas.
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
    let (columns, rows) = s.split_once(['x', 'X']).ok_or("a terminal's size is COLSxROWS, such as 120x44")?;
    let side = |x: &str| x.trim().parse::<u16>().map_err(|_| format!("not a number of columns or rows: {x}"));
    let (columns, rows) = (side(columns)?, side(rows)?);
    let (least, most) = SIZES;
    if !(least.0..=most.0).contains(&columns) || !(least.1..=most.1).contains(&rows) {
        return Err(format!("a cast takes a terminal from {}x{} to {}x{}", least.0, least.1, most.0, most.1));
    }
    Ok((columns, rows))
}

/// How many times faster a cast plays.
fn parse_speed(s: &str) -> Result<f64, String> {
    let speed: f64 = s.trim().trim_start_matches(['x', '×']).parse().map_err(|_| format!("not a number: {s}"))?;
    if !(0.01..=1e6).contains(&speed) {
        return Err("a cast plays from 0.01 to 1000000 times as fast as it was recorded".into());
    }
    Ok(speed)
}

/// `T1..T2` in seconds, either end left out.
fn parse_range(s: &str) -> Result<(Option<f64>, Option<f64>), String> {
    let (a, b) = s.split_once("..").ok_or("a range is T1..T2 (seconds), ..T2 or T1..")?;
    let side = |x: &str| -> Result<Option<f64>, String> {
        let x = x.trim().trim_end_matches('s');
        if x.is_empty() { Ok(None) } else { x.parse().map(Some).map_err(|_| format!("not a number of seconds: {x}")) }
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
    /// Every malloc, free and realloc, with its stack and thread. With eBPF
    /// this costs the target a few microseconds per call.
    Events,
    /// Only the set of live blocks, read once per second (eBPF only): for
    /// programs that allocate millions of times per second. No history
    /// between reads.
    State,
    /// No allocation tracing.
    Off,
}

#[derive(Args, Clone)]
pub(super) struct PollArgs {
    /// How to follow changes to the address space and threads.
    #[arg(long, value_enum, default_value_t = Via::Auto)]
    pub(super) via: Via,
    /// Which tracer sees the program's allocations: the preload agent, put
    /// into a program memlive starts or, attaching as root, loaded into the
    /// running program; or eBPF uprobes on the allocator's functions.
    #[arg(long, value_enum, default_value_t = AllocVia::Auto)]
    pub(super) alloc_via: AllocVia,
    /// What is kept of the program's allocations (malloc, free, realloc):
    /// every call, only the set of live blocks, or nothing.
    #[arg(long, value_enum, default_value_t = Alloc::Events)]
    pub(super) alloc: Alloc,
    /// Do not trace allocations smaller than this (for example 4K), which
    /// lowers the cost for programs that make many small ones. Only uprobes
    /// leave them out: the preload agent reports every call, and memlive
    /// says so when it uses the agent (`memlive record --level filtered`
    /// then leaves them out of the recording).
    #[arg(long, value_name = "SIZE", value_parser = parse_size_arg)]
    pub(super) min_alloc: Option<u64>,
    /// How many frames of each call stack the preload agent keeps (1-64).
    /// A stack that goes deeper is cut there, and memlive marks it as cut:
    /// its outer callers are missing. Programs that recurse, interpreters and
    /// compilers, often go deeper than 16; each frame costs about 12 ns a
    /// call, and memlive's memory grows with the frames of each distinct
    /// stack. Uprobes keep 16 frames whatever this says (8 with --alloc
    /// state).
    #[arg(long, value_name = "N", default_value_t = DEFAULT_FRAMES, value_parser = clap::value_parser!(u32).range(1..=MOST_FRAMES))]
    pub(super) frames: u32,
    /// Snapshots of the mapping list per second (1-100).
    #[arg(long, default_value_t = 10)]
    hz: u32,
    /// Seconds between smaps samples (per-mapping RSS, PSS and swap).
    /// smaps makes the kernel walk the target's page tables, so it is
    /// sampled less often than the mapping list.
    #[arg(long, default_value_t = 2.0)]
    smaps_every: f64,
    /// Never read smaps (no per-mapping RSS).
    #[arg(long)]
    no_smaps: bool,
    /// Do not scan page tables (no residency shading or page states).
    #[arg(long)]
    pub(super) no_pages: bool,
    /// Do not walk the heap when attaching. A walk reads glibc's records of
    /// the heap while the program's threads are stopped, and finds the
    /// blocks allocated before tracing started, which are unknown otherwise
    /// until they are freed. The walk when attaching stops the program for
    /// 100 ms at most, stopping it included: a heap too large to walk in
    /// that time (half a million chunks, about) is left out, which the
    /// interface says. W walks the heap on request in any case, within
    /// 1 s, and A walks it whole, the program stopped as long as that
    /// takes.
    #[arg(long)]
    pub(super) no_heap_walk: bool,
    /// Do not look for leaks as the program exits. Otherwise memlive holds
    /// the program at its exit while it copies the memory the program wrote,
    /// its threads stopped for 100 ms at most, and tells which blocks nothing
    /// pointed to any more. It needs the preload agent, and a program that
    /// calls exit or returns from main.
    #[arg(long)]
    pub(super) no_leak_scan: bool,
    #[command(flatten)]
    pub(super) names: NamesArgs,
}

/// Where the names of functions may come from: an option of the commands that
/// name them. What they show or record elsewhere is named already.
#[derive(Args, Clone)]
pub(super) struct NamesArgs {
    /// Fetch the debug files that name the functions of stripped programs and
    /// libraries from debuginfod servers. They learn which programs run here:
    /// the build ID of each stripped file that a call stack goes through and
    /// whose debug file is not on this machine. Without this option nobody is
    /// asked. Give servers as https://HOST, several with commas between them;
    /// without any, those that the system names in DEBUGINFOD_URLS or
    /// /etc/debuginfod are asked. It needs curl, which runs as you, not as root.
    #[arg(long, value_name = "URL", num_args = 0..=1, require_equals = true, default_missing_value = "")]
    pub(super) debuginfod: Option<String>,
}

/// The options of a session with the interface (`attach`, `top` and `run`):
/// what it keeps, and whether it follows the program's children.
#[derive(Args, Clone)]
pub(super) struct SessionArgs {
    /// Record the session to this file (replay it with `memlive replay`).
    #[arg(long, value_name = "FILE")]
    pub(super) record: Option<PathBuf>,
    /// Do not keep the temporary recording that lets you pause and rewind
    /// a live session.
    #[arg(long, conflicts_with = "record")]
    pub(super) no_dvr: bool,
    /// How large the rewind buffer may grow, e.g. 256M or 4G: by default at
    /// most 1 GiB, and never more than half the free space where it is kept
    /// nor, where that is RAM, an eighth of the memory available, bounds the
    /// buffers of the processes followed with -f share. Once full, it keeps
    /// the latest part of the session.
    #[arg(long, value_name = "SIZE", value_parser = parse_size_arg, conflicts_with_all = ["record", "no_dvr"])]
    pub(super) rewind_limit: Option<u64>,
    /// Follow child processes: each process the program forks or spawns gets a
    /// session of its own, collected like the program's. A child of a program
    /// started with `memlive run`, or of one attached as root, is traced from
    /// its fork, and its session starts with its parent's memory, heap blocks
    /// included; otherwise it is followed from when it is first seen. P
    /// switches between them. At most 16 are shown; the oldest that have ended
    /// make room for new ones. With --record, a child's recording is named
    /// after the program's, with the child's pid.
    #[arg(long, short = 'f')]
    pub(super) follow_forks: bool,
    /// Append each message of the session to this file as it comes, with
    /// the time and the process: what collection lost, the collectors'
    /// warnings and failures, and changes of the collection method.
    #[arg(long, value_name = "FILE")]
    pub(super) log: Option<PathBuf>,
}

/// `serve`'s own options.
#[derive(Args, Clone)]
pub(super) struct ServeArgs {
    /// Where to listen (default: your runtime directory, /run/user/UID).
    #[arg(long, value_name = "PATH")]
    pub(super) socket: Option<PathBuf>,
    /// Serve the viewer that starts this command, over standard input and
    /// output, instead of listening: `memlive view -- ssh HOST memlive serve
    /// --stdio PID`. A program to start reads from /dev/null then, as under
    /// `run`, and messages go to standard error.
    #[arg(long, conflicts_with_all = ["socket", "stay"])]
    pub(super) stdio: bool,
    /// With --stdio, append a started program's stdout and stderr to this
    /// file, on the machine it runs on (they are discarded otherwise).
    #[arg(long, value_name = "FILE", requires = "stdio")]
    pub(super) program_output: Option<PathBuf>,
    /// Keep collecting when the last viewer quits, until Ctrl-C, so that a
    /// viewer can connect again and go on from the present.
    #[arg(long)]
    pub(super) stay: bool,
    /// Follow child processes: each process the program forks or spawns is
    /// collected like the program, and a viewer shows each in a session of
    /// its own (P switches between them).
    #[arg(long, short = 'f')]
    pub(super) follow_forks: bool,
}

/// What tells an allocation's site in its call stack: an option of the
/// commands that show sites or act on them. A recording does not keep it,
/// so a replay or an export of one takes its own: the sites are told again
/// from the call stacks' names, which the recording keeps.
#[derive(Args, Clone)]
pub(super) struct SiteArgs {
    /// Count functions whose names begin with PREFIX as part of allocating,
    /// as malloc is: a block's site is then the first caller outside them.
    /// For a program's own wrappers of malloc (xmalloc, g_malloc, PyMem_),
    /// whose blocks would otherwise all show as the wrapper's. Repeat it
    /// for several. A recording does not keep it: give it to replay and
    /// export again.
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
            | Command::Demo { .. } => None,
        }
    }

    /// The prefixes given with `--site-skip`.
    pub(super) fn site_skip(&self) -> &[String] {
        match self {
            #[cfg(feature = "collect")]
            Command::Attach { site_rule, .. }
            | Command::Top { site_rule, .. }
            | Command::Run { site_rule, .. }
            | Command::Record { site_rule, .. } => &site_rule.site_skip,
            Command::View { site_rule, .. } | Command::Replay { site_rule, .. } | Command::Export { site_rule, .. } => {
                &site_rule.site_skip
            }
            Command::Repair { .. } => &[],
            #[cfg(feature = "collect")]
            Command::Serve { .. } | Command::Doctor { .. } | Command::Core { .. } | Command::Demo { .. } => &[],
        }
    }
}

/// A prefix of `--site-skip`: a blank one would take every frame.
fn parse_site_prefix(s: &str) -> Result<String, String> {
    let prefix = s.trim();
    if prefix.is_empty() {
        return Err("give the start of a function's name, such as xmalloc: an empty one would take every frame".into());
    }
    Ok(prefix.to_owned())
}

/// Where an option belongs when it is given to a command that does not take
/// it: `record` and `serve` share the options of collection with `attach`,
/// `top` and `run`, but not those of a session with the interface. Or a word:
/// `view` takes one, a socket, and a command after `--`.
fn belongs(command: &str, option: &str) -> Option<&'static str> {
    let option = option.split('=').next().unwrap_or(option);
    Some(match (command, option) {
        ("record", "--record" | "--no-dvr" | "--rewind-limit") => {
            "`memlive record` writes the file given with -o: --record, --no-dvr and --rewind-limit are for attach, \
             top and run"
        }
        ("record", "-f" | "--follow-forks") => {
            "`memlive record` records one process: follow children with `memlive attach -f --record FILE`"
        }
        ("serve", "--record" | "--no-dvr" | "--rewind-limit") => {
            "`memlive view` records what it shows and keeps its own rewind buffer: give these to it"
        }
        ("serve", "--log") => "serve shows nothing, its viewers do: --log is for attach, top, run and record",
        ("serve", "--site-skip") => "serve's viewers tell the sites: give --site-skip to `memlive view`",
        ("view", "--debuginfod") => "functions are named where the program runs: give --debuginfod to `memlive serve`",
        ("replay" | "export", "--debuginfod") => {
            "a recording keeps the names that its functions had: give --debuginfod as you record"
        }
        ("view", word) if !word.starts_with('-') => {
            "a command that starts `memlive serve --stdio` goes after `--`: memlive view -- ssh HOST memlive serve \
             --stdio PID"
        }
        _ => return None,
    })
}

/// `e`, with a tip saying where an option belongs when `args` gave it to a
/// command that does not take it (see [`belongs`]).
pub(super) fn with_tip(mut e: clap::Error, args: &[OsString]) -> clap::Error {
    use clap::error::{ContextKind, ContextValue, ErrorKind};
    if e.kind() != ErrorKind::UnknownArgument {
        return e;
    }
    // The command: the first argument that is not an option.
    let command = args.iter().skip(1).map(|a| a.to_string_lossy()).find(|a| !a.starts_with('-'));
    let tip = match (command, e.get(ContextKind::InvalidArg)) {
        (Some(command), Some(ContextValue::String(option))) => belongs(&command, option),
        _ => None,
    };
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

/// `run -o`: refused, with where to go instead. `-o` names the file a
/// command writes: `record`'s recording, `export`'s export. In `run` it
/// named the program's output, so `memlive run -o out.mlvr -- prog`
/// recorded nothing and filled out.mlvr with what the program printed.
fn refuse_output_in_run(path: &str) -> Result<PathBuf, String> {
    Err(format!(
        "`memlive run` takes no -o: to record the session, give --record {path}; for what the program prints, \
         --program-output {path}"
    ))
}

/// The file of `--log`, opened to append, for the user memlive works for.
#[cfg(feature = "collect")]
pub(super) fn message_log(path: Option<&std::path::Path>) -> Result<Option<mlv_tui::messages::MessageLog>> {
    let Some(path) = path else { return Ok(None) };
    let file = mlv_format::output::open(path, mlv_format::output::Existing::Append, invoking_user())
        .with_context(|| format!("opening the log {}", path.display()))?;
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
        (Some(pid), _) => bail!(
            "a process id comes last, after serve's options (memlive serve --stay {pid}), or with -p anywhere: what \
             follows a program's name is the program's"
        ),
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
        })
    }
}

fn parse_size_arg(s: &str) -> Result<u64, String> {
    mlv_core::units::parse_size(s).ok_or_else(|| format!("not a size: {s} (examples: 64, 4K, 2M)"))
}

/// A duration: a number of seconds, or a number with ms, s, m or h.
fn parse_duration_arg(s: &str) -> Result<Duration, String> {
    let bad = || format!("not a duration: {s} (examples: 30, 90s, 10m, 1h, 500ms)");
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
            refused(&args, "tip: `memlive view` records what it shows");
        }
        refused(&["serve", "--log", "l", "sleep", "1"], "tip: serve shows nothing, its viewers do");
        assert_eq!(parsed(&["run", "--bogus", "true"]).err().map(|e| e.0), Some(UnknownArgument));
        // What they do take.
        let args = ["record", "-o", "x.mlvr", "--log", "l", "--", "true"];
        assert!(matches!(parsed(&args), Ok(Command::Record { log: Some(_), .. })));
        let args = ["attach", "--record", "s.mlvr", "-f", "--log", "l", "1234"];
        assert!(matches!(parsed(&args), Ok(Command::Attach { pid: Some(1234), .. })));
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
    /// `--` are left to it. Without `--` it says where the command goes.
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
        assert!(view(&[]).is_err(), "a socket or a command is needed");
        assert!(view(&["s.sock", "--", "ssh"]).is_err(), "not both");
        let text = view(&["ssh", "box", "memlive", "serve", "--stdio", "1"]).unwrap_err();
        assert!(text.contains("tip: a command that starts `memlive serve --stdio` goes after `--`"), "{text}");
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
        assert!(late.contains("a process id comes last") && late.contains("-p"), "{late}");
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
            assert_eq!(text.contains("give --debuginfod"), command[0] != "doctor", "{text}");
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
            assert!(text.contains("an empty one would take every frame"), "{blank:?}: {text}");
        }
        if cfg!(feature = "collect") {
            let text = skip(&["serve", "--site-skip", "xmalloc", "sleep", "1"]).unwrap_err();
            assert!(text.contains("tip: serve's viewers tell the sites"), "{text}");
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
        assert!(via.starts_with("Which tracer"), "{via}");
        assert!(alloc.starts_with("What is kept"), "{alloc}");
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
