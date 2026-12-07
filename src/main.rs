//! memlive: a live, zoomable memory-layout viewer for Linux processes.
//!
//! This binary only parses the command line and connects the pieces: a
//! collector from `mlv-proc` feeds events through a channel into the
//! interface from `mlv-tui`.

// Without the collectors, what only they use is left unused.
#![cfg_attr(not(feature = "collect"), allow(dead_code, unused_imports))]

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::{Arc, mpsc};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};
use mlv_core::Message;
use mlv_core::focus::Focus;
use mlv_format::{Header, Player, Reader, Recorder, WriterConfig};
#[cfg(feature = "collect")]
use mlv_proc::{
    PollConfig, Poller, ProcessMemory, ResidencyConfig, ResidencyWatcher, SharedMaps, doctor, launch, target,
};
use mlv_tui::history::RecordingInfo;
use mlv_tui::{App, TargetSummary};

#[cfg(feature = "collect")]
use crate::family::{Family, Feed};

#[cfg(feature = "collect")]
mod family;
mod remote;
#[cfg(feature = "collect")]
mod signals;

/// Prints a line on standard error, as `eprintln!` does, but a write that
/// fails is no panic. `record` prints to a terminal that can hang up
/// without a word to it, when the shell that leads its session ignores
/// SIGHUP, and it goes on recording then; `main` prints its error.
macro_rules! say {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr(), $($arg)*);
    }};
}

#[derive(Parser)]
#[command(name = "memlive", version, about = "Live, zoomable memory-layout viewer for Linux processes")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    #[cfg(feature = "collect")]
    /// Watch a running process.
    ///
    /// Works without root for processes of the same user: the address-space
    /// map comes from `/proc/<pid>/maps`, which needs only read access.
    /// Allocations are traced only as root: by the preload agent, loaded into
    /// the program (well under a microsecond per call), or with eBPF uprobes
    /// (a few microseconds per call) where the agent cannot be loaded, or
    /// with `--alloc-via uprobes`.
    Attach {
        /// Process id to watch; without one, pick it from a list, as `top`.
        pid: Option<u32>,
        #[command(flatten)]
        poll: PollArgs,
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
    },
    #[cfg(feature = "collect")]
    /// Start a program and watch it from its first instruction, like strace.
    ///
    /// The program's stdin is /dev/null and its output is discarded unless
    /// --output is given, because the interface owns the terminal. Quitting
    /// memlive terminates the program.
    Run {
        /// Append the program's stdout and stderr to this file, or write
        /// them to this terminal, /dev/null or named pipe.
        #[arg(long, short)]
        output: Option<PathBuf>,
        #[command(flatten)]
        poll: PollArgs,
        #[command(flatten)]
        launch: LaunchArgs,
        /// The program and its arguments (put them after `--`).
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<OsString>,
    },
    #[cfg(feature = "collect")]
    /// Record a process without the interface.
    ///
    /// Records as long as the process runs, for --duration, or until
    /// Ctrl-C. Give a process with -p, or a program to start after `--`, as
    /// `run` does (it is terminated when recording stops). Replay the file
    /// with `memlive replay`.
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
        #[command(flatten)]
        poll: PollArgs,
        #[command(flatten)]
        launch: LaunchArgs,
        /// The program to start and its arguments (put them after `--`).
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, conflicts_with = "pid")]
        command: Vec<OsString>,
    },
    #[cfg(feature = "collect")]
    /// Collect for a viewer in another terminal (`memlive view`).
    ///
    /// To watch a running process as root, run this with sudo (eBPF and
    /// stopping threads need root), then `memlive view SOCKET` as yourself:
    /// the interface then has your terminal and environment, and keeps its
    /// files as you. Or start a program after `--`, without root as with
    /// `run`: it keeps this terminal, which suits interactive programs (a
    /// shell, Python), and starts once the first viewer connects. Several
    /// viewers can connect, one after the other or at once: one that
    /// connects later starts from the state the program is in. Serve ends
    /// when the last viewer quits, and stops a program it started, as
    /// quitting `run` does, unless --stay keeps it collecting for a viewer
    /// to come back. With -f, the viewers follow the program's children
    /// through serve.
    Serve {
        /// Process id to watch, instead of starting a program.
        #[arg(required_unless_present = "command")]
        pid: Option<u32>,
        /// Where to listen (default: your runtime directory, /run/user/UID).
        #[arg(long, value_name = "PATH")]
        socket: Option<PathBuf>,
        /// Keep collecting when the last viewer quits, until Ctrl-C, so
        /// that a viewer can connect again and go on from the present.
        #[arg(long)]
        stay: bool,
        #[command(flatten)]
        poll: PollArgs,
        #[command(flatten)]
        launch: LaunchArgs,
        /// The program to start and its arguments (after `--`).
        #[arg(last = true, conflicts_with = "pid")]
        command: Vec<OsString>,
    },
    /// Show what `memlive serve` collects.
    View {
        /// The socket `memlive serve` printed.
        socket: PathBuf,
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
    },
    /// Replay recordings made with --record or `memlive record`.
    ///
    /// A recording cut short by a crash is recovered up to its last
    /// complete chunk. Several recordings are shown as processes side by
    /// side (P switches), as when their children were followed with -f.
    Replay {
        /// The .mlvr files.
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
    /// Export a recording for other tools (pprof, Perfetto, CSV, JSON lines).
    ///
    /// The live heap as a pprof profile, or with --range what a window of
    /// time allocated; the whole session as a Chrome trace (Perfetto); the
    /// mappings and live blocks as CSV; or the events as JSON lines.
    Export {
        /// The .mlvr file.
        file: PathBuf,
        #[arg(long, value_enum)]
        format: ExportFormat,
        /// The moment to export for pprof and CSV, in seconds from the start
        /// of the recording (default: its end).
        #[arg(long, conflicts_with = "range")]
        at: Option<f64>,
        /// A window of time for pprof and JSON lines, in seconds from the
        /// start: `T1..T2`, `..T2` or `T1..`. pprof then gives, per call
        /// stack, the blocks and bytes allocated after T1 up to T2, and those
        /// of them still live at T2; JSON lines the events of the window.
        #[arg(long, value_parser = parse_range)]
        range: Option<(Option<f64>, Option<f64>)>,
        /// Where to write (default: the recording's name with the format's
        /// extension).
        #[arg(long, short)]
        output: Option<PathBuf>,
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
enum Via {
    /// eBPF when running as root and the kernel allows it, else polling.
    Auto,
    /// eBPF tracepoints: every mmap, munmap, mprotect, brk and thread, with
    /// its thread and exact time. Needs root. /proc is still read once per
    /// second to name files and to correct anything eBPF could not see.
    Ebpf,
    /// Polling /proc only (works without root; misses short-lived changes).
    Poll,
}

/// Where the program's allocations come from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum AllocVia {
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
enum OnFull {
    /// Wait until memlive has read it: nothing is lost, but a program that
    /// allocates faster than memlive reads is slowed down to that pace.
    Block,
    /// Drop the call (counted and shown): the program runs freely, the heap
    /// view may be wrong.
    Drop,
}

/// Frames of each call stack kept by default: as many as eBPF keeps.
const DEFAULT_FRAMES: u32 = 16;
/// The most `--frames` allows: what the agent's records hold.
const MOST_FRAMES: i64 = 64;
#[cfg(feature = "collect")]
const _: () = assert!(MOST_FRAMES as usize == mlv_trace::agent::MOST_FRAMES);

#[derive(Args)]
struct LaunchArgs {
    /// When the agent's ring of a thread is full: wait or drop.
    #[arg(long, value_enum, default_value_t = OnFull::Block)]
    on_full: OnFull,
    /// How the agent walks call stacks: with the call frame information
    /// that compilers emit for every function (`auto`), exact whether or
    /// not the program keeps frame pointers (plain `gcc -O2` and Rust's
    /// release builds do not), or by frame pointers alone (`fp`), which
    /// costs a little less and loses or skips the frames of code without
    /// them.
    #[arg(long, value_enum, default_value_t = Unwind::Auto)]
    unwind: Unwind,
    /// Do not record the call stack of each free. They are recorded so that
    /// a double free shows the stacks of both frees; leaving them out saves
    /// about a tenth of what the agent costs the program.
    #[arg(long)]
    no_free_stacks: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum Unwind {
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
enum Level {
    /// Every event.
    Full,
    /// Every event but the heap blocks --thread, --site and --min-alloc
    /// leave out, their frees, and heap walks.
    Filtered,
    /// A snapshot of the model every --every, and one at the end.
    Snapshots,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum ExportFormat {
    /// The live heap per call stack, gzipped protocol buffers (.pb.gz).
    Pprof,
    /// Counters, threads and marks over time, JSON (.json).
    Chrome,
    /// Mappings and live blocks (.csv).
    Csv,
    /// The events, one JSON object per line, after the call stacks known at
    /// the start (.jsonl).
    Jsonl,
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

fn export(
    file: &Path,
    format: ExportFormat,
    at: Option<f64>,
    range: Option<(Option<f64>, Option<f64>)>,
    output: Option<PathBuf>,
) -> Result<()> {
    use std::io::Write as _;
    let mut player = Player::new(Reader::open(file)?);
    let (first, last) = player.time_range().context("the recording is empty")?;
    let moment = |s: f64| (first + (s.max(0.0) * 1e9) as u64).min(last);
    let t = at.map_or(last, moment);
    // A window is (from, to]: from the first event on when it starts at the
    // start of the recording.
    let window = range.map(|(a, b)| (a.map_or(first.saturating_sub(1), moment), b.map_or(last, moment)));
    if window.is_some() && matches!(format, ExportFormat::Chrome | ExportFormat::Csv) {
        bail!("--range applies to pprof and jsonl: chrome exports the whole session, csv one moment (--at)");
    }
    let ext = match format {
        ExportFormat::Pprof => "pb.gz",
        ExportFormat::Chrome => "json",
        ExportFormat::Csv => "csv",
        ExportFormat::Jsonl => "jsonl",
    };
    let out = output.unwrap_or_else(|| file.with_extension(ext));
    if same_file(file, &out) {
        bail!("{} is the recording exported: name another file with -o", out.display());
    }
    // The recording's times count from the machine's boot; pprof wants
    // the Unix time.
    let boot = boot_time_ns(player.reader().header());
    let unix_ns = |t: u64| (boot + t as i128).max(0) as u64;
    let no_heap = "this recording has no allocations (traced with eBPF as root, or by `memlive run`)";
    // A profile is small and made first; the other formats grow with the
    // recording or the heap, and are written as they are made, once nothing can
    // refuse them any more.
    let profile = match (format, window) {
        (ExportFormat::Pprof, None) => {
            player.seek_time(t)?;
            if player.model().heap().since_ns.is_none() {
                bail!(no_heap);
            }
            Some(mlv_format::export::pprof(player.model(), unix_ns(t))?)
        }
        (ExportFormat::Pprof, Some((from, to))) => {
            let w = mlv_format::export::window(&mut player, from, to)?;
            if player.model().heap().since_ns.is_none() {
                bail!(no_heap);
            }
            Some(mlv_format::export::pprof_window(player.model().heap(), &w, unix_ns(w.from_ns))?)
        }
        (ExportFormat::Csv, _) => {
            player.seek_time(t)?;
            None
        }
        _ => None,
    };
    // Replaced if it is a file of the user's; under sudo, written as them.
    let owner = invoking_user();
    let opened = mlv_format::output::open(&out, mlv_format::output::Existing::Replace, owner)?;
    let mut writer = std::io::BufWriter::with_capacity(1 << 20, opened);
    let mut events = None;
    let written = (|| -> Result<()> {
        match (format, window) {
            (ExportFormat::Pprof, _) => writer.write_all(profile.as_deref().unwrap_or_default())?,
            (ExportFormat::Csv, _) => mlv_format::export::csv(player.model(), &mut writer)?,
            (ExportFormat::Chrome, _) => mlv_format::export::chrome_trace(&mut player, 100_000_000, &mut writer)?,
            (ExportFormat::Jsonl, w) => {
                let (from, to) = w.unwrap_or((first.saturating_sub(1), last));
                events = Some(mlv_format::export::jsonl(&mut player, from, to, &mut writer)?);
            }
        }
        writer.flush()?;
        Ok(())
    })();
    if let Err(e) = written {
        // Part of an export would pass for all of it.
        let _ = mlv_format::output::as_owner(owner, || std::fs::remove_file(&out));
        return Err(e).with_context(|| format!("writing {} (removed)", out.display()));
    }
    let bytes = writer.get_ref().metadata().map_or(0, |m| m.len());
    let rel = |t: u64| t.saturating_sub(first) as f64 / 1e9;
    let when = match (format, window) {
        (ExportFormat::Chrome, _) => String::new(),
        (_, Some((from, to))) => format!(" for the window after +{:.3}s up to +{:.3}s", rel(from), rel(to)),
        (ExportFormat::Jsonl, None) => " for the whole recording".to_string(),
        _ => format!(" at +{:.1}s", rel(t)),
    };
    let size = mlv_core::units::format_size(bytes);
    match events {
        Some(n) => eprintln!("wrote {} ({size}, {n} events){when}", out.display()),
        None => eprintln!("wrote {} ({size}){when}", out.display()),
    }
    Ok(())
}

/// Whether `a` and `b` name the same file (both exist, and are one).
fn same_file(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (std::fs::metadata(a), std::fs::metadata(b)) {
        (Ok(a), Ok(b)) => (a.dev(), a.ino()) == (b.dev(), b.ino()),
        _ => false,
    }
}

/// How allocations are traced: by eBPF when attaching (needs root), by the
/// preload agent or eBPF when launching.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum Alloc {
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
struct PollArgs {
    /// How to follow changes to the address space and threads.
    #[arg(long, value_enum, default_value_t = Via::Auto)]
    via: Via,
    /// How to trace the program's allocations: through the preload agent,
    /// put into a program memlive starts, or, attaching as root, loaded into
    /// the running program; or with eBPF uprobes.
    #[arg(long, value_enum, default_value_t = AllocVia::Auto)]
    alloc_via: AllocVia,
    /// How to trace allocations (malloc and free).
    #[arg(long, value_enum, default_value_t = Alloc::Events)]
    alloc: Alloc,
    /// Do not trace allocations smaller than this (for example 4K), which
    /// lowers the cost for programs that make many small ones (eBPF only;
    /// `memlive record --level filtered` also leaves them out of what the
    /// preload agent reports).
    #[arg(long, value_name = "SIZE", value_parser = parse_size_arg)]
    min_alloc: Option<u64>,
    /// How many frames of each call stack the preload agent keeps (1-64).
    /// A stack that goes deeper is cut there, and memlive marks it as cut:
    /// its outer callers are missing. Programs that recurse, interpreters and
    /// compilers, often go deeper than 16; each frame costs about 12 ns a
    /// call, and memlive's memory grows with the frames of each distinct
    /// stack. Uprobes keep 16 frames whatever this says (8 with --alloc
    /// state).
    #[arg(long, value_name = "N", default_value_t = DEFAULT_FRAMES, value_parser = clap::value_parser!(u32).range(1..=MOST_FRAMES))]
    frames: u32,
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
    no_pages: bool,
    /// Record the session to this file (replay it with `memlive replay`).
    #[arg(long, value_name = "FILE")]
    record: Option<PathBuf>,
    /// Do not keep the temporary recording that lets you pause and rewind
    /// a live session.
    #[arg(long, conflicts_with = "record")]
    no_dvr: bool,
    /// How large the rewind buffer may grow, e.g. 256M or 4G: by default
    /// half the free space where it is kept, at most 1 GiB, and never more
    /// than that half. Once full, it keeps the latest part of the session.
    #[arg(long, value_name = "SIZE", value_parser = parse_size_arg, conflicts_with_all = ["record", "no_dvr"])]
    rewind_limit: Option<u64>,
    /// Follow child processes: each process the program forks or spawns gets a
    /// session of its own, collected like the program's. A child of a program
    /// started with `memlive run`, or of one attached as root, is traced from
    /// its fork, and its session starts with its parent's memory, heap blocks
    /// included; otherwise it is followed from when it is first seen. P
    /// switches between them. At most 16 are shown; the oldest that have ended
    /// make room for new ones. With --record, a child's recording is named
    /// after the program's, with the child's pid.
    #[arg(long, short = 'f')]
    follow_forks: bool,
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
    no_heap_walk: bool,
    /// Append each message of the session to this file as it comes, with
    /// the time and the process: what collection lost, the collectors'
    /// warnings and failures, and changes of the collection method. Not
    /// for serve, whose viewers show its messages.
    #[arg(long, value_name = "FILE")]
    log: Option<PathBuf>,
}

#[cfg(feature = "collect")]
impl PollArgs {
    /// The file of `--log`, opened to append, for the user memlive works for.
    fn message_log(&self) -> Result<Option<mlv_tui::messages::MessageLog>> {
        let Some(path) = &self.log else { return Ok(None) };
        let file = mlv_format::output::open(path, mlv_format::output::Existing::Append, invoking_user())
            .with_context(|| format!("opening the log {}", path.display()))?;
        Ok(Some(mlv_tui::messages::MessageLog::new(file, monotonic_ns)))
    }

    fn config(&self) -> Result<PollConfig> {
        if !(1..=100).contains(&self.hz) {
            bail!("--hz must be between 1 and 100");
        }
        if !self.smaps_every.is_finite() || self.smaps_every < 0.1 {
            bail!("--smaps-every must be at least 0.1 seconds");
        }
        Ok(PollConfig {
            interval: Duration::from_millis(1000 / self.hz as u64),
            smaps_interval: (!self.no_smaps).then(|| Duration::from_secs_f64(self.smaps_every)),
            publish_maps: None,
            always_sync: false,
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

/// Set by SIGINT, SIGTERM or SIGHUP while recording without the interface.
static STOP_RECORDING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

extern "C" fn stop_recording(_: libc::c_int) {
    STOP_RECORDING.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// What `memlive record` was asked for.
struct RecordArgs<'a> {
    path: &'a Path,
    duration: Option<Duration>,
    /// At the snapshots level, how often.
    snapshots: Option<Duration>,
    /// At the filtered level, which blocks to keep.
    filter: Option<mlv_core::filter::Filter>,
    /// The flight recorder.
    flight: Option<FlightArgs>,
}

/// What `--keep-last`, `--save-on` and `--after` asked for.
struct FlightArgs {
    keep: Duration,
    after: Duration,
    triggers: Vec<mlv_format::flight::Trigger>,
}

/// Set by SIGUSR1, which saves the flight recorder's window.
static FLIGHT_SIGNAL: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

extern "C" fn flight_signal(_: libc::c_int) {
    FLIGHT_SIGNAL.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// The flight recorder's rolling file: hidden, next to the first save, so
/// that saves are copies within one file system.
fn rolling_path(output: &Path) -> PathBuf {
    let name = output.file_name().map_or_else(|| "recording".into(), |n| n.to_string_lossy().into_owned());
    output.with_file_name(format!(".{name}.rolling-{}", std::process::id()))
}

/// Deletes the rolling files that flight recorders killed before they could
/// clean up left next to `output`: those whose memlive is gone.
fn remove_stale_rolling_files(output: &Path) {
    let name = output.file_name().map_or_else(|| "recording".into(), |n| n.to_string_lossy().into_owned());
    let prefix = format!(".{name}.rolling-");
    let dir = output.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let file = entry.file_name().to_string_lossy().into_owned();
        let Some(Ok(owner)) = file.strip_prefix(&prefix).map(str::parse::<u32>) else { continue };
        let comm = std::fs::read(format!("/proc/{owner}/comm")).map(|b| String::from_utf8_lossy(&b).into_owned());
        if owner != std::process::id() && comm.unwrap_or_default().trim() != "memlive" {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// Records `pid` into `path` without the interface (`memlive record`), until
/// the program exits, `duration` is over, or the user interrupts; with
/// `--keep-last`, as a flight recorder.
#[cfg(feature = "collect")]
fn record(
    pid: u32,
    poll: &PollArgs,
    mut target: TargetSummary,
    launch: Option<Launch>,
    args: RecordArgs,
) -> Result<()> {
    let RecordArgs { path, duration, snapshots, filter, flight } = args;
    if poll.record.is_some() || poll.no_dvr || poll.rewind_limit.is_some() {
        bail!("`memlive record` writes the file given with -o: --record, --no-dvr and --rewind-limit do not apply");
    }
    if poll.follow_forks {
        bail!("`memlive record` records one process: follow children with `memlive attach -f --record FILE`");
    }
    // The flight recorder rolls in a file next to where it saves, which
    // must be able to give back its oldest part.
    let rolling = flight.as_ref().map(|_| rolling_path(path));
    if let Some(rolling) = &rolling {
        remove_stale_rolling_files(path);
        let dir = rolling.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
        mlv_format::file::can_punch_holes(dir).context(
            "--keep-last rolls in a file whose oldest part is given back to the file system, which this one cannot \
             do (ext4, XFS, Btrfs and tmpfs can)",
        )?;
    }
    // SAFETY: the handlers only store into atomics, which is
    // async-signal-safe.
    unsafe {
        libc::signal(libc::SIGINT, stop_recording as *const () as libc::sighandler_t);
        if flight.is_some() {
            libc::signal(libc::SIGUSR1, flight_signal as *const () as libc::sighandler_t);
        }
    }
    // A closed terminal stops the recording too.
    signals::leave_on(&STOP_RECORDING, &[libc::SIGTERM, libc::SIGHUP]);
    let mut c = Collectors::start(pid, poll, &mut target, launch, false, None, None)?;
    let collected = c.collected.take().expect("not taken yet");
    // At the filtered level, a thread between the sequencer and the
    // recorder leaves out the blocks not asked for.
    let mut header = recording_header(&target);
    let (collected, filtering) = match filter {
        Some(filter) => {
            header.filter = Some(filter.describe());
            let finder = Arc::new(mlv_trace::inspect::ElfSymbols::of_process(pid));
            let mut filtering = mlv_core::filter::Filtering::new(filter, Some(finder));
            let (tx, rx) = mlv_core::pipeline();
            let thread = std::thread::Builder::new().name("mlv-filter".into()).spawn(move || {
                for msg in collected {
                    let msg = match msg {
                        Message::Events(events) => Message::Events(filtering.apply(events)),
                        other => other,
                    };
                    if tx.send(msg).is_err() {
                        return filtering;
                    }
                }
                let _ = tx.send(Message::Events(filtering.finish()));
                filtering
            })?;
            (rx, Some(thread))
        }
        None => (collected, None),
    };
    // What the recorder forwards, which the interface would show: read
    // here only to see the program exit.
    let (forward, rx) = mlv_core::pipeline();
    let cfg = WriterConfig {
        // The flight recorder's rolling file has a name memlive made up:
        // nothing that exists there is opened.
        exclusive: rolling.is_some(),
        owner: invoking_user(),
        snapshots_every: snapshots,
        forward_exit_only: true,
        // A flight recorder's saves hold a window: a summary of the whole
        // session would begin before it, and a replay makes its own.
        summarizer: flight.is_none().then_some(mlv_tui::history::summarizer as mlv_format::SummarizerFactory),
        ..WriterConfig::default()
    };
    let recorder = match (&flight, &rolling) {
        (Some(f), Some(rolling)) => {
            let config = mlv_format::flight::FlightConfig {
                keep: f.keep,
                after: f.after,
                triggers: f.triggers.clone(),
                output: path.to_path_buf(),
                signal: &FLIGHT_SIGNAL,
            };
            Recorder::spawn_flight(rolling, &header, cfg, collected, forward, config)
        }
        _ => Recorder::spawn(path, &header, cfg, collected, forward, None, None),
    }
    .with_context(|| format!("starting the recording at {}", path.display()))?;
    let stats = recorder.stats();
    // The program's own text, which may hold escape sequences.
    let what = mlv_core::text::printable(if target.cmdline.is_empty() { &target.name } else { &target.cmdline });
    match &flight {
        Some(f) => {
            let triggers: Vec<String> = f.triggers.iter().map(|t| t.describe()).collect();
            say!(
                "flight recorder: pid {pid} ({what}), keeping the last {:.0?}; saving it to {} (then -2, -3...) on: {}; \
                 events: {}",
                f.keep,
                path.display(),
                triggers.join(", "),
                target.events
            );
            if f.triggers.contains(&mlv_format::flight::Trigger::Signal) {
                say!("  save now with: kill -USR1 {}", std::process::id());
            }
        }
        None => say!("recording pid {pid} ({what}) to {}; events: {}", path.display(), target.events),
    }
    let level = match (snapshots, &header.filter) {
        (Some(every), _) => format!(", a snapshot every {every:.0?}"),
        (None, Some(kept)) => format!(", keeping heap {kept}"),
        (None, None) => String::new(),
    };
    say!("{}{level}; Ctrl-C stops", duration.map_or("until it exits".to_string(), |d| format!("for {d:.0?}")));
    let started = std::time::Instant::now();
    let mut last_report = started;
    let mut exit = None;
    let load = |a: &std::sync::atomic::AtomicU64| a.load(std::sync::atomic::Ordering::Relaxed);
    // What collection says, printed as it comes: each message once, the
    // losses at the end.
    let mut said = mlv_core::Ledger::default();
    let log = poll.message_log()?;
    loop {
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(msg) => exit = exit.or(record_message(&mut said, msg, log.as_ref(), pid, &target.name)),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
        for note in stats.take_notes() {
            say!("{}", mlv_core::text::printable_lines(&note));
        }
        if exit.is_some()
            || STOP_RECORDING.load(std::sync::atomic::Ordering::Relaxed)
            || duration.is_some_and(|d| started.elapsed() >= d)
        {
            break;
        }
        if last_report.elapsed() >= Duration::from_secs(10) {
            last_report = std::time::Instant::now();
            say!(
                "  {:.0} s: {} events, {}",
                started.elapsed().as_secs_f64(),
                load(&stats.events),
                mlv_core::units::format_size(load(&stats.bytes))
            );
        }
    }
    if let Some(why) = signals::stopped_by(false) {
        stopped_by(why, &c.sender(), log.as_ref(), pid, &target.name);
        // Printed and logged here: the ledger holds it before it comes back
        // from the recorder below.
        said.warning(monotonic_ns(), mlv_core::Collector::Interface, why.into());
        say!("{why}");
    }
    // What collection says as it stops is printed and logged too: the
    // readers of the agent's rings and of eBPF count what they lost in
    // their last round then, after the program's end. The collectors stop
    // in a thread of their own while this one reads what the recorder
    // passes on, until the recorder ends, so that the recorder never waits
    // for room.
    let mut c = Some(c);
    std::thread::scope(|s| {
        let stop = || {
            if let Some(c) = c.take() {
                c.stop();
            }
        };
        if std::thread::Builder::new().name("mlv-stop".into()).spawn_scoped(s, stop).is_ok() {
            for msg in &rx {
                record_message(&mut said, msg, log.as_ref(), pid, &target.name);
                for note in stats.take_notes() {
                    say!("{}", mlv_core::text::printable_lines(&note));
                }
            }
        }
    });
    if let Some(c) = c {
        // No thread could stop them: nobody reads what the recorder passes
        // on, which it then records without passing on, instead of waiting
        // for room while the collectors stop.
        drop(rx);
        c.stop();
    }
    let kept = match &rolling {
        // The flight recorder's saves are made; its rolling file goes.
        Some(rolling) => {
            let finished = recorder.finish();
            let _ = std::fs::remove_file(rolling);
            for note in stats.take_notes() {
                say!("{}", mlv_core::text::printable_lines(&note));
            }
            if let Err(e) = finished {
                say!("the flight recorder stopped: {e:#}");
            }
            None
        }
        None => finish_recording(Some(recorder), Some((path.to_path_buf(), true))),
    };
    if !said.losses().is_empty() {
        say!("lost: {}", said.summary());
    }
    match exit {
        Some(info) => say!("the program {}", info.sentence()),
        None if STOP_RECORDING.load(std::sync::atomic::Ordering::Relaxed) => say!("stopped"),
        None => say!("recorded for {:.0?}", started.elapsed()),
    }
    let complete = kept.as_ref().is_none_or(|k| k.complete);
    match (kept, snapshots) {
        (Some(k), Some(every)) if k.complete => say!(
            "kept a snapshot every {every:.0?} of the {} events seen ({}) in {}; replay with: memlive replay {}",
            load(&stats.events),
            mlv_core::units::format_size(load(&stats.bytes)),
            k.path.display(),
            k.path.display()
        ),
        (Some(k), _) => say!("{}", k.report),
        (None, _) => {}
    }
    if let Some(f) = filtering.and_then(|t| t.join().ok()) {
        let d = f.dropped;
        say!(
            "filtered: kept {} allocations; left out {} allocations, {} frees of blocks not kept or allocated before \
             recording, and {} heap walks",
            f.kept_allocs,
            d.allocs,
            d.frees,
            d.walks
        );
        if f.unannounced > 0 {
            say!(
                "warning: {} allocations were left out because their call stack was not announced within a second",
                f.unannounced
            );
        }
        if f.unmapped > 0 {
            say!(
                "warning: {} allocations were judged before /proc showed the program's mappings, which took more \
                 than a second: those through functions not known by then were left out",
                f.unmapped
            );
        }
        let missing = f.sites_not_found();
        if !missing.is_empty() {
            say!(
                "warning: no function named {} was found in the files the program mapped: nothing was kept through it",
                missing.join(" or ")
            );
        }
    }
    // Scripts and CI jobs see a recording that could not be finished, and
    // one that a fault stopped whole, as the sequencer's does: every layer
    // stopped, nothing after it was recorded.
    if !complete {
        bail!("the recording is incomplete");
    }
    if mlv_core::Layer::ALL.into_iter().all(|l| said.layer(l).is_some_and(|st| st.stopped.is_some())) {
        bail!("collection failed: a fault stopped every layer");
    }
    Ok(())
}

#[cfg(feature = "collect")]
fn summary(info: &target::TargetInfo, launched: bool) -> TargetSummary {
    TargetSummary {
        pid: info.pid,
        name: info.name.clone(),
        cmdline: info.cmdline.clone(),
        launched,
        residency: String::new(),
        events: String::new(),
        parent: None,
        arch: std::env::consts::ARCH.into(),
        page_size: page_size(),
    }
}

/// This machine's page size, for the header of recordings.
#[cfg(feature = "collect")]
fn page_size() -> u64 {
    // SAFETY: sysconf has no preconditions.
    u64::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).unwrap_or(0)
}

/// While eBPF reports every change, /proc snapshots only fill in what
/// events cannot know (file names of mappings whose descriptor was already
/// closed, mappings made by the kernel itself at exec, stack growth) and
/// correct anything missed. Once per second is enough for that.
#[cfg(feature = "collect")]
const RECONCILE_INTERVAL: Duration = Duration::from_secs(1);

/// Loads the preload agent into running process `pid` when attaching as
/// root. It is not loaded when:
///
/// - allocations are not traced (`--alloc off`), uprobes were asked for, or
///   `--alloc state` keeps the live blocks, which only eBPF reads;
/// - the program cannot take it: a statically linked one, one on musl, or one
///   whose executable defines malloc, stays with uprobes;
/// - an allocator linked into the program would escape it (a Rust allocator
///   crate's, whose calls never reach malloc): uprobes trace that program,
///   unless the agent was asked for;
/// - loading it fails: a program stopped by job control, say, is left
///   stopped, and uprobes trace it.
///
/// Says why when the agent was asked for, or when loading it failed, and what
/// traces the allocations then; and, whichever traces them, what neither
/// would see. Returns the agent once loaded, and whether memlive said what
/// traces the allocations in its stead.
#[cfg(feature = "collect")]
fn inject_agent(pid: u32, poll: &PollArgs, tx: &mpsc::SyncSender<Message>) -> (Option<mlv_trace::agent::Agent>, bool) {
    let warn = |text: String| {
        let _ = tx.send(Message::warning(monotonic_ns(), mlv_core::Collector::Setup, text));
    };
    // SAFETY: geteuid has no preconditions.
    let root = unsafe { libc::geteuid() } == 0;
    // What neither the agent nor uprobes would see, whichever traces the
    // program.
    let linked = (root && poll.alloc != Alloc::Off).then(|| mlv_trace::linked_allocators(&format!("/proc/{pid}/exe")));
    for text in linked.iter().flat_map(linked_unseen) {
        warn(text);
    }
    if poll.alloc_via == AllocVia::Uprobes || poll.alloc == Alloc::Off {
        return (None, false);
    }
    // Why the agent is not loaded is said when it was asked for by name, and
    // by default only when loading it fails.
    let asked = poll.alloc_via == AllocVia::Agent;
    if !root {
        // Nor can eBPF trace them without root, which the header says.
        if asked {
            warn(
                "the agent is loaded into a running program only as root (run memlive with sudo): allocations are \
                 not traced"
                    .into(),
            );
        }
        return (None, asked);
    }
    if poll.alloc == Alloc::State {
        if asked {
            warn(
                "the agent is not loaded: --alloc state reads the live blocks with eBPF, which the agent cannot".into(),
            );
        }
        return (None, false);
    }
    // What then traces the allocations: uprobes, where eBPF may run.
    let instead = if poll.via == Via::Poll || !mlv_trace::built_in() {
        "allocations are not traced"
    } else {
        "its allocations are traced with uprobes"
    };
    let not_loaded = |why: &str| warn(format!("the agent could not be loaded into the program ({why}): {instead}"));
    if let Some(why) = injection_blocker(pid) {
        if asked {
            not_loaded(why);
        }
        return (None, asked);
    }
    // An allocator linked into the program, which its code calls directly
    // (Rust's allocator crates): the agent sees none of its calls, which
    // uprobes on its functions see. Such a program is traced with uprobes, as
    // `run` traces it. Asked for by name, the agent is loaded all the same,
    // and memlive says what it misses.
    if let Some(linked) = &linked
        && !linked.probed.is_empty()
    {
        if !asked {
            return (None, false);
        }
        warn(linked_untraced(&linked.probed));
    }
    // Stacks are walked with the call frame information.
    let cfg = mlv_trace::agent::AgentConfig { max_frames: poll.frames, ..Default::default() };
    // A program under a seccomp filter is refused, the agent asked for by name
    // or not: the filter could kill the program.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    match mlv_trace::agent::Agent::inject(pid, &cfg) {
        Ok(agent) => return (Some(agent), false),
        // Killed meanwhile, as its threads stood stopped: why the loading
        // failed then says nothing of the program.
        Err(_) if mlv_proc::target::is_ending(pid) => {
            warn("the program ended while the agent was being loaded into it".into())
        }
        Err(e) => not_loaded(&format!("{e:#}")),
    }
    let _ = cfg;
    // Said above: what traces the allocations, or that the program ended. On
    // any other architecture `injection_blocker` refused the agent.
    (None, true)
}

/// Why the preload agent cannot be loaded into running process `pid`, if
/// it cannot.
#[cfg(feature = "collect")]
fn injection_blocker(pid: u32) -> Option<&'static str> {
    if !mlv_trace::agent::built_in() {
        return Some("this memlive was built without the preload agent");
    }
    if !cfg!(any(target_arch = "x86_64", target_arch = "aarch64")) {
        return Some("only on x86-64 and aarch64");
    }
    // Read as bytes: a path that is not UTF-8 is no reason to call the
    // program static.
    let maps = mlv_proc::mapped::read(pid).unwrap_or_default();
    let libc = maps.iter().find(|m| m.is_file() && mlv_proc::mapped::is_libc(m.file_name()));
    // Without a dynamic loader nothing can be opened in it; with a malloc
    // of its own, its own calls pass through no slot the agent could take.
    if libc.is_none() {
        Some("it is statically linked")
    } else if libc.is_some_and(|m| mlv_proc::mapped::is_musl(m.file_name())) {
        Some("its C library is musl, and the agent is built for glibc's")
    } else if mlv_trace::agent::defines_malloc(pid) {
        Some(mlv_trace::agent::OWN_MALLOC)
    } else {
        None
    }
}

/// What neither the agent nor uprobes traces of a program: an allocator linked
/// into it whose functions no symbol names, or any, when its file could not be
/// searched for one.
#[cfg(feature = "collect")]
fn linked_unseen(linked: &mlv_trace::Linked) -> Vec<String> {
    let mut texts = Vec::new();
    if !linked.unnamed.is_empty() {
        let (it, its) = if linked.unnamed.len() == 1 { ("it", "its") } else { ("them", "their") };
        texts.push(format!(
            "the allocations of {}, linked into the program (by a Rust allocator crate, most likely), are not \
             traced: the program calls {it} directly, never through malloc, which is all the agent sees, and its \
             file has no symbol table (it was stripped), so uprobes cannot find {its} functions either",
            linked.unnamed.join(" and ")
        ));
    }
    if let Some(why) = &linked.unread {
        texts.push(format!(
            "memlive could not look for an allocator linked into the program ({why}): one that the program calls \
             directly, never through malloc (a Rust allocator crate's), would not be traced"
        ));
    }
    texts
}

/// What the agent does not trace of a program that has allocators linked
/// into it.
#[cfg(feature = "collect")]
fn linked_untraced(linked: &[&str]) -> String {
    let (it, its) = if linked.len() == 1 { ("it", "its") } else { ("them", "their") };
    format!(
        "the allocations of {}, linked into the program (by a Rust allocator crate, most likely), are not traced: \
         the program calls {it} directly, never through malloc, which is all the agent sees; as root, uprobes on \
         {its} functions trace them",
        linked.join(" and ")
    )
}

/// Starts eBPF tracing if `via` asks for it and it is possible. Returns the
/// tracer, or why it is not used (for the header). For a launched program,
/// which has not started yet, allocations are left to the agent if it is
/// used, and the allocator of a static executable is probed in the file.
/// As root, says when nothing traces the allocations, unless `told`: the
/// agent not loaded into a running program said what traces them.
#[cfg(feature = "collect")]
#[allow(clippy::too_many_arguments, reason = "what the tracer of one program starts from, passed once")]
fn start_tracer(
    pid: u32,
    poll: &PollArgs,
    launch: Option<&Launch>,
    injected: bool,
    told: bool,
    tx: &mpsc::SyncSender<Message>,
    family: Option<&Arc<Family>>,
    exit: &Arc<mlv_proc::exit::ExitWatch>,
    pin: Option<&Arc<mlv_proc::target::Pin>>,
) -> Result<(Option<mlv_trace::Tracer>, String)> {
    let via = poll.via;
    let root = unsafe { libc::geteuid() } == 0;
    let agent = launch.is_some_and(|l| l.agent.is_some()) || injected;
    let warn = |text: String| {
        let _ = tx.send(Message::warning(monotonic_ns(), mlv_core::Collector::Setup, text));
    };
    // Without eBPF at all, as root. An agent not loaded said so already, with
    // what traces the allocations then; without root the header says why.
    let untraced = |why: &str| {
        if root && !agent && !told && poll.alloc != Alloc::Off {
            warn(format!("allocations are not traced: {why}"));
        }
    };
    match via {
        Via::Poll => {
            untraced("--via poll leaves out eBPF, whose uprobes trace them");
            return Ok((None, String::new()));
        }
        Via::Auto if !root => return Ok((None, "eBPF needs root".into())),
        Via::Auto if !mlv_trace::built_in() => {
            untraced("this memlive was built without eBPF, whose uprobes trace them");
            return Ok((None, "built without eBPF".into()));
        }
        _ => {}
    }
    let cfg = mlv_trace::TraceConfig {
        alloc: match poll.alloc {
            _ if agent => mlv_trace::AllocMode::Off,
            Alloc::Events => mlv_trace::AllocMode::Events,
            Alloc::State => mlv_trace::AllocMode::State,
            Alloc::Off => mlv_trace::AllocMode::Off,
        },
        min_alloc: poll.min_alloc.unwrap_or(0),
        allocator_objects: launch.map(|l| l.allocator_objects.clone()).unwrap_or_default(),
        program: launch.and_then(|l| l.program.clone()),
        from_start: launch.is_some(),
        agent_allocs: injected,
        exit: Some(exit.clone()),
        pin: pin.cloned(),
        ..Default::default()
    };
    // Children are followed from their fork: by the tracer, and for a
    // launched program, whose allocations the agent traces, by the agent
    // too, into the same stream.
    let streams = family.map(|f| f.clone() as Arc<dyn mlv_trace::Streams>);
    match mlv_trace::Tracer::start(pid, cfg, tx.clone(), streams) {
        Ok(t) => {
            if let Err(why) = &t.allocator
                && poll.alloc != Alloc::Off
                && !agent
            {
                warn(format!("allocations are not traced: {why}"));
            }
            if t.allocator.is_ok() && poll.alloc != Alloc::Off && !agent && poll.frames != DEFAULT_FRAMES {
                let kept = if poll.alloc == Alloc::State { 8 } else { 16 };
                warn(format!(
                    "--frames applies to the preload agent: uprobes keep {kept} frames of each call stack, and mark \
                     a stack cut there"
                ));
            }
            if !t.missing.is_empty() {
                warn(format!("eBPF: some detail is unavailable: {}", t.missing.join("; ")));
            }
            Ok((Some(t), String::new()))
        }
        Err(e) if via == Via::Auto => {
            // The fall back is a warning, not a loss: each poll reads the
            // address space whole.
            warn(format!("eBPF unavailable, polling /proc instead: {e:#}"));
            // Uprobes included, which an agent not loaded counted on.
            if poll.alloc != Alloc::Off && !agent {
                warn("allocations are not traced: eBPF is unavailable".into());
            }
            Ok((None, "eBPF failed, see doctor".into()))
        }
        Err(e) => Err(e),
    }
}

/// What `record` prints of `e` as it comes: the messages the ledger `said` did
/// not hold yet, which it now holds, with what a heap walk left out. A kind of
/// loss is said once, as it starts; `record` prints the totals at the end.
#[cfg(feature = "collect")]
fn record_says(said: &mut mlv_core::Ledger, e: &mlv_core::Event) -> Vec<String> {
    use mlv_core::Body;
    use mlv_core::ledger::NoteKind;
    let before = said.notes().len();
    match &e.body {
        Body::Lost { loss, count } => said.lost(e.ts_ns, *loss, *count),
        Body::Warning { from, text } => said.warning(e.ts_ns, *from, text.clone()),
        Body::Fault { from, stops, text } => said.fault(e.ts_ns, *from, *stops, text.clone()),
        Body::Collection { method } => said.collection(e.ts_ns, method.clone()),
        Body::HeapWalk(walk) => {
            walk.left_out().for_each(|t| said.warning(e.ts_ns, mlv_core::Collector::Walker, t.into()));
        }
        _ => return Vec::new(),
    }
    let said = said.notes().get(before..).unwrap_or_default();
    said.iter()
        .map(|n| match n.kind {
            NoteKind::Warning(c) => format!("warning: {}: {}", c.describe(), n.text),
            NoteKind::Fault(c) => format!("{} failed: {}", c.describe(), n.text),
            NoteKind::Loss(_) => format!("lost: {}", n.text),
            NoteKind::Collection => n.text.to_string(),
        })
        .collect()
}

/// Prints, and logs, what collection says in `msg` that the ledger `said`
/// did not hold yet (see [`record_says`]); returns the program's end, if
/// `msg` holds it.
#[cfg(feature = "collect")]
fn record_message(
    said: &mut mlv_core::Ledger,
    msg: Message,
    log: Option<&mlv_tui::messages::MessageLog>,
    pid: u32,
    name: &str,
) -> Option<mlv_core::ExitInfo> {
    match msg {
        Message::Events(events) => {
            for e in &events {
                for text in record_says(said, e) {
                    say!("{}", mlv_core::text::printable_lines(&text));
                    if let Some(log) = log {
                        log.write(e, pid, name, &text);
                    }
                }
            }
            events.iter().find_map(|e| match e.body {
                mlv_core::Body::Exit(info) => Some(info),
                _ => None,
            })
        }
        Message::Warning(w) => {
            say!("warning: {}", mlv_core::text::printable_lines(&w));
            None
        }
        // Only a recorder without a model asks it, which this one has.
        Message::KeyframeWanted(_) => None,
    }
}

/// Keeps `why` memlive stopped (see [`signals::stopped_by`]) as a warning
/// of the interface: in the session's stream, which the recording keeps,
/// and in the log of `--log`.
#[cfg(feature = "collect")]
fn stopped_by(
    why: &str,
    stream: &mpsc::SyncSender<Message>,
    log: Option<&mlv_tui::messages::MessageLog>,
    pid: u32,
    name: &str,
) {
    let note = mlv_core::Event::warning(monotonic_ns(), mlv_core::Collector::Interface, why);
    if let Some(log) = log {
        log.write(&note, pid, name, &format!("warning: {}: {why}", mlv_core::Collector::Interface.describe()));
    }
    let _ = stream.send(Message::Events(vec![note]));
}

/// CLOCK_MONOTONIC, the clock of every event (mlv-proc's, without needing
/// mlv-proc).
fn monotonic_ns() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: `ts` is a valid, writable timespec.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

fn recording_header(target: &TargetSummary) -> Header {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    Header {
        version: mlv_format::file::VERSION,
        // Who wrote it, which every build reads: this build, with the commit
        // build.rs found, the machine of the target, and how its changes were
        // collected.
        origin: mlv_format::Origin {
            tool: format!("memlive {}", env!("CARGO_PKG_VERSION")),
            commit: env!("MEMLIVE_COMMIT").into(),
            arch: target.arch.clone(),
            page_size: target.page_size,
            collection: target.events.clone(),
        },
        created_unix_ms: now.as_millis() as u64,
        monotonic_at_creation_ns: monotonic_ns(),
        host: format!("Linux {} {}", release.trim(), std::env::consts::ARCH),
        target_pid: target.pid,
        target_name: target.name.clone(),
        target_cmdline: target.cmdline.clone(),
        launched: target.launched,
        residency: target.residency.clone(),
        parent_pid: target.parent,
        filter: None,
    }
}

/// The user memlive works for when it runs as root through sudo, doas or
/// pkexec: their user and group IDs. The files memlive writes are handed
/// to them, and the rewind buffer is kept in their runtime directory.
fn invoking_user() -> Option<(u32, u32)> {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        return None;
    }
    let var = |k: &str| std::env::var(k).ok();
    if let (Some(uid), Some(gid)) = (var("SUDO_UID"), var("SUDO_GID")) {
        return Some((uid.parse().ok()?, gid.parse().ok()?));
    }
    if let Some(uid) = var("PKEXEC_UID") {
        return user_ids(User::Id(uid.parse().ok()?));
    }
    user_ids(User::Name(&std::ffi::CString::new(var("DOAS_USER")?).ok()?))
}

enum User<'a> {
    Id(u32),
    Name(&'a std::ffi::CStr),
}

/// A user's user and group IDs, from the user database.
fn user_ids(user: User) -> Option<(u32, u32)> {
    // SAFETY: passwd is plain data, which the lookup fills.
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0 as libc::c_char; 16 << 10];
    let mut found = std::ptr::null_mut();
    // SAFETY: both lookups write only into the buffers they are given.
    let status = unsafe {
        match user {
            User::Id(uid) => libc::getpwuid_r(uid, &mut pw, buf.as_mut_ptr(), buf.len(), &mut found),
            User::Name(name) => libc::getpwnam_r(name.as_ptr(), &mut pw, buf.as_mut_ptr(), buf.len(), &mut found),
        }
    };
    (status == 0 && !found.is_null()).then_some((pw.pw_uid, pw.pw_gid))
}

/// Where the temporary rewind recordings go: the runtime directory of the
/// user memlive works for, a RAM-backed tmpfs of their own on most systems,
/// else the temp directory. sudo, doas and pkexec remove `XDG_RUNTIME_DIR`
/// from the environment, but the directory is still at /run/user/UID; the
/// temp directory instead is shared by all users, often with a quota per
/// user, which the rewind buffer would eat into.
fn rewind_dir() -> PathBuf {
    if let Some((uid, _)) = invoking_user() {
        use std::os::unix::fs::MetadataExt;
        let dir = PathBuf::from(format!("/run/user/{uid}"));
        if std::fs::metadata(&dir).is_ok_and(|m| m.is_dir() && m.uid() == uid) {
            return dir;
        }
    }
    std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from).unwrap_or_else(std::env::temp_dir)
}

fn rewind_path(pid: u32) -> PathBuf {
    rewind_dir().join(format!("memlive-rewind-{pid}-{}.mlvr", std::process::id()))
}

/// Deletes rewind recordings left behind by memlive processes that no
/// longer run (killed by a signal or for lack of memory, they could not
/// clean up). Their names end in the pid of the memlive that wrote them; a
/// file that names this process is left from an earlier one with the same
/// pid, since this one has not written it yet.
fn remove_stale_rewind_files() {
    let Ok(entries) = std::fs::read_dir(rewind_dir()) else { return };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(rest) = name.strip_prefix("memlive-rewind-").and_then(|r| r.strip_suffix(".mlvr")) else { continue };
        let Some(Ok(owner)) = rest.rsplit('-').next().map(str::parse::<u32>) else { continue };
        // A buffer whose memlive is gone: its pid is free, or another
        // program's now. Where there is no /proc, none is known to live.
        let comm = std::fs::read(format!("/proc/{owner}/comm")).map(|b| String::from_utf8_lossy(&b).into_owned());
        let comm = comm.unwrap_or_default();
        if owner == std::process::id() || comm.trim() != "memlive" {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// How large a rewind buffer may grow.
#[derive(Clone, Copy, Debug, Default)]
struct RewindSize {
    /// What the user asked for (`--rewind-limit`).
    asked: Option<u64>,
    /// What the rewind buffers of the session's other processes may still
    /// grow by (with `-f`).
    reserved: u64,
}

/// How large the temporary rewind recording may grow: half of what can
/// still be written where it is kept, once the other buffers of the session
/// have taken what they may still grow by, and by default at most 1 GiB,
/// or what the user asked for if that is less than the half. What can be
/// written is the free space of the file system, or less when `owner`, who
/// will own the file, has a quota there that leaves less. It lives in RAM
/// on most systems, and a program allocating millions of times a second
/// fills that quickly.
fn rewind_limit(path: &Path, owner: u32, size: RewindSize) -> u64 {
    let dir = path.parent().unwrap_or(Path::new("/"));
    let Ok(c) = std::ffi::CString::new(dir.as_os_str().as_encoded_bytes()) else { return 256 << 20 };
    // SAFETY: a valid path and an out-parameter of the right type.
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    let free = if unsafe { libc::statvfs(c.as_ptr(), &mut st) } == 0 {
        st.f_bavail as u64 * st.f_frsize as u64
    } else {
        256 << 20
    };
    let room = quota_left(dir, owner).map_or(free, |left| left.min(free));
    size.asked.unwrap_or(1 << 30).min(room.saturating_sub(size.reserved) / 2)
}

/// Bytes `uid` may still write on the file system that holds `dir`, if a
/// quota limits that user there (as on a tmpfs mounted with `usrquota`).
#[cfg(target_os = "linux")]
fn quota_left(dir: &Path, uid: u32) -> Option<u64> {
    use std::os::fd::AsRawFd;
    const USRQUOTA: libc::c_int = 0;
    let d = std::fs::File::open(dir).ok()?;
    // SAFETY: dqblk is plain data, which the call fills.
    let mut q: libc::dqblk = unsafe { std::mem::zeroed() };
    // SAFETY: quotactl_fd (Linux 5.14) with an open descriptor of the file
    // system and an out-parameter of the type Q_GETQUOTA writes.
    let status = unsafe {
        libc::syscall(
            libc::SYS_quotactl_fd,
            d.as_raw_fd(),
            libc::QCMD(libc::Q_GETQUOTA, USRQUOTA),
            uid as libc::c_uint,
            &mut q as *mut libc::dqblk,
        )
    };
    if status != 0 || q.dqb_valid & libc::QIF_BLIMITS == 0 {
        return None;
    }
    // Limits are in blocks of 1 KiB; 0 means no limit. Writing beyond the
    // soft limit is refused once its grace time is over.
    let limit = [q.dqb_bhardlimit, q.dqb_bsoftlimit].into_iter().filter(|&l| l > 0).min()?;
    Some((limit * 1024).saturating_sub(q.dqb_curspace))
}

/// Quotas are read through Linux's quotactl_fd only.
#[cfg(not(target_os = "linux"))]
fn quota_left(_dir: &Path, _uid: u32) -> Option<u64> {
    None
}

/// A launched program, terminated if memlive fails before the poller (which
/// then owns it) starts.
#[cfg(feature = "collect")]
struct ChildGuard(Option<std::process::Child>);

#[cfg(feature = "collect")]
impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(child) = &mut self.0 {
            launch::terminate(child);
        }
    }
}

/// A program started by `memlive run`, held before it executes, with what
/// will trace it.
#[cfg(feature = "collect")]
struct Launch {
    held: launch::Held,
    /// The preload agent, when it traces the allocations.
    agent: Option<mlv_trace::agent::Agent>,
    /// For uprobes: the files whose allocator is probed before the program
    /// runs (its C library and malloc libraries, or a static executable).
    allocator_objects: Vec<String>,
    /// For uprobes: the program's file, for the allocators linked into it.
    program: Option<String>,
    /// Things the user should know about how the program is traced.
    notes: Vec<String>,
}

/// The header's description of a program memlive started, `pid`. It has
/// not executed yet, so /proc still shows a copy of memlive: it is
/// described from its command line.
#[cfg(feature = "collect")]
fn launched_summary(pid: u32, command: &[OsString]) -> TargetSummary {
    let name = Path::new(&command[0]).file_name().unwrap_or(&command[0]).to_string_lossy().into_owned();
    TargetSummary {
        pid,
        name,
        cmdline: command.iter().map(|a| a.to_string_lossy()).collect::<Vec<_>>().join(" "),
        launched: true,
        residency: String::new(),
        events: String::new(),
        parent: None,
        arch: std::env::consts::ARCH.into(),
        page_size: page_size(),
    }
}

/// Where a launched program's input and output go.
#[derive(Clone, Copy, Debug)]
#[cfg(feature = "collect")]
enum ProgramIo<'a> {
    /// Away from the terminal, which the interface owns: input from
    /// /dev/null, output appended to the file or discarded.
    Away(Option<&'a Path>),
    /// The terminal memlive was started from, which the program keeps:
    /// `memlive serve`, whose interface runs elsewhere.
    Terminal,
}

/// Prepares `memlive run`: decides how the allocations will be traced,
/// then forks the program and holds it before it executes.
#[cfg(feature = "collect")]
fn prepare_launch(command: &[OsString], io: ProgramIo, poll: &PollArgs, args: &LaunchArgs) -> Result<Launch> {
    let (program, rest) = command.split_first().context("no program given")?;
    let path = launch::resolve(program).with_context(|| format!("{}: command not found", program.to_string_lossy()))?;
    let file = launch::inspect_program(&path).ok();
    // SAFETY: geteuid has no preconditions.
    let root = unsafe { libc::geteuid() } == 0;
    // The libraries its loader will map: asked only of glibc's loader, and
    // not for a setuid program or one with file capabilities, since another
    // loader, or glibc's in secure mode, would run the program.
    let objects = match &file {
        Some(f) if f.dynamic && !f.privileged && f.glibc_loader() => launch::loaded_objects(&path),
        _ => Vec::new(),
    };
    // A dynamic loader other than glibc's (musl's, say) takes no agent,
    // built for glibc: preloaded, it would keep the program from starting.
    let loader_blocker: Option<String> = match &file {
        Some(f) if f.dynamic && !f.privileged && !f.glibc_loader() => Some(match (&f.loader, f.script) {
            (Some(loader), _) => {
                format!("it is built for glibc, and the program's dynamic loader, {}, is not glibc's", loader.display())
            }
            (None, true) => {
                "the interpreter the script's #! line names is statically linked, or could not be read".into()
            }
            (None, false) => "the program's dynamic loader could not be read".into(),
        }),
        _ => None,
    };
    let mut notes = Vec::new();
    // Why the agent cannot work for this program, if it cannot.
    let agent_blocker: Option<String> = match &file {
        _ if !mlv_trace::agent::built_in() => Some("this memlive was built without the preload agent".into()),
        None => None,
        Some(f) if !f.dynamic => Some("the program is statically linked, so LD_PRELOAD does not apply".into()),
        // Measured with glibc 2.43: a user without the program's file
        // capabilities runs it in the loader's secure mode, which ignores
        // LD_PRELOAD without a word.
        Some(f) if f.capabilities => Some(
            "the program has file capabilities (setcap), so for a user without them the loader runs it in secure \
             mode, which ignores LD_PRELOAD"
                .into(),
        ),
        Some(f) if f.privileged => Some("the program is setuid or setgid, so the loader ignores LD_PRELOAD".into()),
        Some(_) if loader_blocker.is_some() => loader_blocker.clone(),
        // A malloc library the agent follows; a malloc the program defines
        // itself is bound before any preloaded library.
        Some(_) if mlv_trace::defines_malloc(&path.to_string_lossy()) => Some(
            "the program defines malloc itself (an allocator linked into it), which the loader binds before any \
             preloaded library"
                .into(),
        ),
        Some(_) => None,
    };
    // Allocators linked into the program, which its code calls directly
    // (Rust's allocator crates): the agent sees none of their calls, so as root
    // uprobes trace the program instead, and without root memlive says what is
    // not traced. A script's are its interpreter's.
    let linked = match &file {
        Some(f) if !f.privileged && !f.script => mlv_trace::linked_allocators(&path.to_string_lossy()),
        _ => mlv_trace::Linked::default(),
    };
    let use_agent = poll.alloc != Alloc::Off
        && match poll.alloc_via {
            AllocVia::Agent => match agent_blocker {
                Some(why) => bail!("cannot use the preload agent: {why}"),
                None => true,
            },
            AllocVia::Uprobes => false,
            // State mode exists only in eBPF.
            AllocVia::Auto => {
                agent_blocker.is_none() && !(poll.alloc == Alloc::State && root) && !(root && !linked.probed.is_empty())
            }
        };
    if use_agent {
        if !linked.probed.is_empty() {
            notes.push(linked_untraced(&linked.probed));
        }
        notes.extend(linked_unseen(&linked));
        if poll.alloc == Alloc::State {
            notes.push("--alloc state needs eBPF (root); the agent reports every call instead".into());
        }
        if poll.min_alloc.is_some() {
            notes.push(
                "the agent reports every call: --min-alloc applies to eBPF, and to what `memlive record --level \
                 filtered` keeps"
                    .into(),
            );
        }
    } else if let Some(why) = loader_blocker.as_deref().filter(|_| poll.alloc_via == AllocVia::Auto) {
        // Said whatever traces the allocations instead.
        match (root, poll.alloc) {
            (_, Alloc::Off) => {}
            (true, Alloc::Events) => {
                notes.push(format!("the preload agent is not used: {why}; its allocations are traced with uprobes"))
            }
            (true, _) => {}
            (false, _) => notes.push(format!(
                "the preload agent is not used: {why}; allocations are not traced, since uprobes need root"
            )),
        }
    } else if poll.alloc != Alloc::Off && !root {
        let why = agent_blocker.as_deref().unwrap_or("--alloc-via uprobes was asked for");
        notes.push(format!("allocations are not traced: {why}, and uprobes need root"));
    } else if poll.alloc != Alloc::Off {
        notes.extend(linked_unseen(&linked));
    }
    let agent = if use_agent {
        let cfg = mlv_trace::agent::AgentConfig {
            drop_when_full: args.on_full == OnFull::Drop,
            unwind: args.unwind == Unwind::Auto,
            free_stacks: !args.no_free_stacks,
            max_frames: poll.frames,
            ..Default::default()
        };
        Some(mlv_trace::agent::Agent::create(&cfg)?)
    } else {
        None
    };
    // The files whose allocator uprobes probe, placed before the program
    // runs: a statically linked program's own executable, or the C library
    // a dynamically linked one will map, which need not be memlive's, after
    // the malloc libraries it will map (jemalloc, tcmalloc, mimalloc), which
    // take malloc over from it. Without an answer, the probes go on memlive's
    // C library, and the tracer moves them once it sees what is mapped.
    let allocator_objects: Vec<String> = match &file {
        Some(f) if !use_agent && !f.dynamic => vec![path.to_string_lossy().into_owned()],
        Some(f) if !use_agent && root && poll.alloc != Alloc::Off && !f.privileged => {
            let name = |p: &Path| p.to_string_lossy().into_owned();
            let mut files: Vec<String> =
                objects.iter().map(|(_, p)| name(p)).filter(|p| mlv_trace::is_malloc_library(p)).collect();
            files.extend(objects.iter().find(|(n, _)| n.starts_with("libc.so")).map(|(_, p)| name(p)));
            files
        }
        _ => Vec::new(),
    };
    // Allocators linked into the program are probed in its file, which
    // /proc does not show as the program's until it has executed.
    let program_file = (!use_agent).then(|| path.to_string_lossy().into_owned());
    let mut cmd = match io {
        ProgramIo::Away(output) => {
            // Appended to, if it is a file of the user's, or written as it is
            // if it is a terminal, /dev/null or a named pipe the user may
            // write.
            let file = output
                .map(|path| mlv_format::output::open_program_output(path, invoking_user()))
                .transpose()
                .context("opening the file for the program's output")?;
            launch::command(program, rest, file)?
        }
        ProgramIo::Terminal => launch::command_on_terminal(program, rest),
    };
    let mut inherit = Vec::new();
    if let Some(a) = &agent {
        for (k, v) in a.env() {
            cmd.env(k, v);
        }
        inherit = a.fds();
    }
    let held = launch::spawn_held(cmd, inherit).with_context(|| format!("starting {}", program.to_string_lossy()))?;
    if let Some(a) = &agent {
        a.set_target(held.pid());
    }
    Ok(Launch { held, agent, allocator_objects, program: program_file, notes })
}

/// The collectors of a session, from the program to the sequencer, and
/// what an interface, in this process or another (`memlive serve`), may ask
/// of them.
#[cfg(feature = "collect")]
struct Collectors {
    /// Into the sequencer: the collectors' channel, where marks go too.
    tx: Option<mpsc::SyncSender<Message>>,
    /// The sequencer's output, in timestamp order, for whoever consumes it.
    collected: Option<mpsc::Receiver<Message>>,
    sequencer: std::thread::JoinHandle<()>,
    /// What the interface shows, for the residency scanner.
    focus: Arc<Focus>,
    walker: Option<mlv_proc::heapwalk::HeapWalker>,
    /// Copies ranges of memory at marks (`X`).
    capturer: Option<mlv_proc::capture::Capturer>,
    pointers: Option<Arc<mlv_proc::pointers::ProcessPointers>>,
    residency: Option<ResidencyWatcher>,
    access: Option<mlv_proc::idle::AccessWatcher>,
    sharing: Option<mlv_proc::sharing::SharingWatcher>,
    poller: Option<Poller>,
    agent_reader: Option<mlv_trace::agent::AgentReader>,
    tracer: Option<mlv_trace::Tracer>,
    /// A child followed from its fork: its stream belongs to the family,
    /// which forgets it when the collectors stop.
    family: Option<(Arc<Family>, u32)>,
    /// The program's pin, which guards its pid for as long as anything
    /// here may stop the program's threads (see `Pin::guard`).
    _pin: Option<Arc<mlv_proc::target::Pin>>,
}

#[cfg(feature = "collect")]
impl Collectors {
    /// Starts the collectors for `pid`. With `launch`, the program is held
    /// before it executes: tracing is set up first, then it is released.
    /// `descendant` says that memlive may stop and read the process without
    /// root, being its ancestor: a child of a launched program. With
    /// `family`, the tracer and the agent follow the target's children
    /// from their fork. A child followed so comes with its `feed`: its events,
    /// from its parent's tracer and agent, and the sequencer that orders them.
    /// Fills in how events and residency are collected in `target`.
    fn start(
        pid: u32,
        poll: &PollArgs,
        target: &mut TargetSummary,
        launch: Option<Launch>,
        descendant: bool,
        family: Option<&Arc<Family>>,
        feed: Option<Feed>,
    ) -> Result<Collectors> {
        // Pages of 4 KiB, which memlive counts in.
        mlv_proc::target::check_page_size()?;
        let mut cfg = poll.config()?;
        // The program is pinned before anything collects from it: should it
        // end, another process may get its pid, which nothing is then to
        // take for it. The poller has a launched program's exit status instead.
        let (pin, unpinned) = match mlv_proc::target::Pin::new(pid) {
            Ok(pin) => (Some(Arc::new(pin)), None),
            Err(e) => (None, Some(e)),
        };
        // Nothing stops a thread by the pid once the program has ended (see
        // `Pin::guard`): a heap walk, a pointer scan or a copy of memory
        // asked for in the moment before the interface hears of the end
        // would otherwise stop the threads of a process given the pid, as
        // would the agent's injection. A launched program is guarded too:
        // the poller reaps it, which frees its pid.
        if let Some(pin) = &pin {
            pin.guard();
        }
        if launch.is_none() {
            cfg.pin = pin.clone();
        }
        // How the program ends: of one memlive did not start, its pin, made
        // while it runs, has the kernel keep the status for memlive.
        let exit = Arc::new(match (&launch, &pin, &unpinned) {
            (Some(_), _, _) => mlv_proc::exit::ExitWatch::launched(pid),
            (None, Some(pin), _) => mlv_proc::exit::ExitWatch::attached(pin.clone()),
            (None, None, why) => mlv_proc::exit::ExitWatch::unpinned(
                pid,
                why.as_ref().unwrap_or(&std::io::Error::from_raw_os_error(libc::ESRCH)),
            ),
        });
        cfg.exit = Some(exit.clone());
        let fed = feed.as_ref().map(|f| (f.ebpf, f.agent));
        // Collectors send into `tx`. The sequencer puts their events into
        // one timestamp order and sends them on to `collected`.
        let (tx, collected, sequencer) = match feed {
            Some(f) => {
                // The child's reconciler starts from what it inherited.
                let (sorted_tx, collected) = mlv_core::pipeline();
                let reconciler = f.seed.map(mlv_core::reconcile::Reconciler::with_shadow).unwrap_or_default();
                let window = mlv_core::sequencer::window_ns();
                let (sequencer, _) = mlv_proc::sequencer::spawn_from(f.events, sorted_tx, window, reconciler);
                (f.tx, collected, sequencer)
            }
            None => {
                let (tx, unsorted) = mlv_core::pipeline();
                let (sorted_tx, collected) = mlv_core::pipeline();
                let (sequencer, _seq_stats) =
                    mlv_proc::sequencer::spawn(unsorted, sorted_tx, mlv_core::sequencer::window_ns());
                (tx, collected, sequencer)
            }
        };
        // Without a pidfd (Linux before 5.3), nothing knows the program from
        // a process given its pid once it has ended.
        if let Some(e) = unpinned {
            let text = format!(
                "pidfd_open failed ({e}): should the program end, a process given its pid may be taken for it \
                 until collection stops"
            );
            let _ = tx.send(Message::warning(monotonic_ns(), mlv_core::Collector::Setup, text));
        }
        // eBPF first, so that nothing the target does from the first /proc
        // snapshot on is missed. A child followed from its fork is traced by
        // its parent's tracer and agent already. Attached as root, the agent
        // loaded into the running program takes the allocations, eBPF the rest.
        // Not into a child followed without a stream from its fork: it is named
        // by a pid, which names another process once the child has ended and
        // been reaped, and loading the agent changes the process it reaches (it
        // stops it with ptrace and maps a library into it), where tracing and
        // polling only read.
        let (injected, told) = match (&launch, fed, target.parent) {
            (None, None, None) => inject_agent(pid, poll, &tx),
            _ => (None, false),
        };
        let agent_injected = injected.is_some();
        // Its rings are read from now on, before eBPF starts: the agent
        // records from its loading, and stops by itself if memlive's
        // heartbeat stands still for a few seconds. Should starting the rest
        // fail, dropping the reader detaches it.
        let mut agent_reader = None;
        if let Some(agent) = injected {
            if let Some(f) = family {
                agent.follow_forks();
                f.set_streaming();
            }
            let streams = family.map(|f| f.clone() as Arc<dyn mlv_trace::Streams>);
            agent_reader = Some(agent.with_pin(pin.clone()).start(pid, tx.clone(), monotonic_ns, streams)?);
        }
        let (tracer, why_not) = match fed {
            Some(_) => (None, String::new()),
            None => start_tracer(pid, poll, launch.as_ref(), agent_injected, told, &tx, family, &exit, pin.as_ref())?,
        };
        if let (Some(f), Some(t)) = (family, &tracer)
            && t.follows_forks
        {
            f.set_streaming();
            f.set_ebpf_failed(t.failed());
        }
        let mut sources: Vec<String> = Vec::new();
        // The rate polling takes over at, should the eBPF reader fail.
        let polling = cfg.interval;
        if let Some(t) = &tracer {
            cfg.interval = RECONCILE_INTERVAL;
            cfg.always_sync = true;
            sources.push(
                match (&t.allocator, poll.alloc) {
                    (Ok(_), Alloc::State) => "eBPF + live blocks each 1s",
                    (Ok(_), _) => "eBPF + malloc",
                    (Err(_), _) => "eBPF",
                }
                .to_string(),
            );
            // The program's own annotations, through its USDT probes.
            if t.annotations > 0 {
                sources.push(format!("{} annotation probes", t.annotations));
            }
        }
        // Then the agent, and only then is a launched program let go.
        if agent_injected {
            sources.push("agent (malloc), loaded into the program".to_string());
        }
        let mut child = ChildGuard(match launch {
            Some(mut l) => {
                if let Some(agent) = l.agent.take() {
                    // Without eBPF, the agent also sees the program's own
                    // calls that change its address space.
                    if tracer.is_none() {
                        agent.report_mappings();
                    }
                    let what = if agent.reports_mappings() { "agent (malloc, mmap)" } else { "agent (malloc)" };
                    // With -f, the agent goes on in the program's children,
                    // followed from their fork.
                    if let Some(f) = family {
                        agent.follow_forks();
                        f.set_streaming();
                    }
                    let streams = family.map(|f| f.clone() as Arc<dyn mlv_trace::Streams>);
                    agent_reader = Some(agent.with_pin(pin.clone()).start(pid, tx.clone(), monotonic_ns, streams)?);
                    sources.push(what.to_string());
                }
                for note in l.notes.drain(..) {
                    let _ = tx.send(Message::warning(monotonic_ns(), mlv_core::Collector::Setup, note));
                }
                Some(l.held.release()?)
            }
            None => None,
        });
        if let Some((ebpf, agent)) = fed {
            if ebpf {
                cfg.interval = RECONCILE_INTERVAL;
                cfg.always_sync = true;
            }
            let by = match (ebpf, agent) {
                (true, true) => "eBPF + agent",
                (true, false) => "eBPF",
                _ => "agent",
            };
            sources.push(format!("{by} from the fork"));
        }
        let hz = 1000 / cfg.interval.as_millis().max(1);
        // When the eBPF reader fails, polling takes over what it traced,
        // and the agent goes on: in the target, and in each child it fed from
        // the fork.
        let ebpf_failed = match fed {
            Some((ebpf, _)) => family.filter(|_| ebpf).and_then(|f| f.ebpf_failed()),
            None => tracer.as_ref().map(|t| t.failed()),
        };
        cfg.fallback = ebpf_failed.map(|failed| {
            let agent: String = match fed {
                Some((_, true)) => "agent from the fork + ".into(),
                Some(_) => String::new(),
                None => sources.iter().filter(|s| s.starts_with("agent")).map(|s| format!("{s} + ")).collect(),
            };
            let hz = 1000 / polling.as_millis().max(1);
            mlv_proc::poller::Fallback {
                failed,
                interval: polling,
                method: format!("{agent}polling /proc {hz} Hz (the eBPF reader failed)"),
            }
        });
        target.events = match (&tracer, why_not.is_empty()) {
            _ if fed.is_some_and(|(ebpf, _)| ebpf) => format!("{} + /proc each 1s", sources.join(" + ")),
            (Some(_), _) => format!("{} + /proc each 1s", sources.join(" + ")),
            (None, true) => {
                format!("{}polling /proc {hz} Hz", sources.iter().map(|s| format!("{s} + ")).collect::<String>())
            }
            (None, false) => format!(
                "{}polling /proc {hz} Hz ({why_not})",
                sources.iter().map(|s| format!("{s} + ")).collect::<String>()
            ),
        };
        // How changes are collected, from the start: the ledger keeps it,
        // and a change later.
        let method = mlv_core::Body::Collection { method: target.events.as_str().into() };
        let _ =
            tx.send(Message::Events(vec![mlv_core::Event::new(monotonic_ns(), mlv_core::Source::Launcher, method)]));
        let focus = Arc::new(Focus::default());
        let maps = Arc::new(SharedMaps::default());
        // Residency first: it opens pagemap now, so a permission problem is
        // reported in the header rather than failing silently later.
        let residency = if poll.no_pages {
            target.residency = "off (--no-pages)".into();
            None
        } else {
            match ResidencyWatcher::spawn(
                pid,
                pin.clone(),
                ResidencyConfig::default(),
                maps.clone(),
                focus.clone(),
                tx.clone(),
            ) {
                Ok(w) => {
                    target.residency = w.method().label().into();
                    cfg.publish_maps = Some(maps.clone());
                    Some(w)
                }
                Err(e) => {
                    target.residency = format!("unavailable ({e:#})");
                    None
                }
            }
        };
        // Access heat and the copy-on-write view look at the mappings in
        // view, so they need them too.
        let access = residency
            .is_some()
            .then(|| mlv_proc::idle::AccessWatcher::spawn(pid, pin.clone(), maps.clone(), focus.clone(), tx.clone()));
        let sharing = residency
            .is_some()
            .then(|| mlv_proc::sharing::SharingWatcher::spawn(pid, pin.clone(), maps, focus.clone(), tx.clone()));
        // The heap walker and pointer scans stop the program's threads with
        // ptrace, which needs root or a program memlive started (or one of
        // its descendants). When attaching while allocations are traced,
        // the walker walks once right away, so that the blocks from before
        // tracing are known: what fits in 100 ms. SAFETY: geteuid has no
        // preconditions.
        let can_stop = unsafe { libc::geteuid() } == 0 || child.0.is_some() || descendant;
        let walker = can_stop.then(|| {
            let traced =
                (agent_injected || tracer.as_ref().is_some_and(|t| t.allocator.is_ok())) && poll.alloc != Alloc::Off;
            let at_start = traced && child.0.is_none() && !poll.no_heap_walk;
            mlv_proc::heapwalk::HeapWalker::spawn(pid, at_start, tx.clone(), monotonic_ns)
        });
        let pointers = can_stop.then(|| Arc::new(mlv_proc::pointers::ProcessPointers::new(pid).with_pin(pin.clone())));
        // Copies of memory contents stop the threads too.
        let capturer = can_stop.then(|| mlv_proc::capture::Capturer::spawn(pid, pin.clone(), tx.clone(), monotonic_ns));
        // The poller owns a launched child: it collects the exit status and
        // terminates the program when dropped.
        let poller = Poller::spawn(pid, cfg, child.0.take(), tx.clone());
        Ok(Collectors {
            tx: Some(tx),
            collected: Some(collected),
            sequencer,
            focus,
            walker,
            capturer,
            pointers,
            residency,
            access,
            sharing,
            poller: Some(poller),
            agent_reader,
            tracer,
            family: family.filter(|_| fed.is_some()).map(|f| (f.clone(), pid)),
            _pin: pin,
        })
    }

    fn sender(&self) -> mpsc::SyncSender<Message> {
        self.tx.clone().expect("present until stopped")
    }

    /// Stops what collects from the program: tracing, scans and polling,
    /// which hold kernel resources (an eBPF tracer about a hundred file
    /// descriptors). What the interface can still ask for, heap walks,
    /// copies of memory contents and marks, stays until
    /// [`Collectors::stop`].
    fn release_target(&mut self) {
        drop(self.access.take());
        drop(self.sharing.take());
        drop(self.residency.take());
        drop(self.poller.take());
        // The program is gone now: the agent's rings are read one last time.
        drop(self.agent_reader.take());
        drop(self.tracer.take());
    }

    /// Stops every collector, which drops the last senders: the sequencer
    /// releases what it holds and stops, which in turn lets a recorder
    /// write its index and footer. The interface must be gone: it holds
    /// senders of its own, for heap walks, copies of memory contents and
    /// marks.
    fn stop(mut self) {
        self.tx.take();
        // Events no interface took: nobody reads them, and the sequencer
        // must not wait for room for them.
        self.collected.take();
        if let Some((family, pid)) = self.family.take() {
            family.close(pid);
        }
        drop(self.walker.take());
        drop(self.capturer.take());
        self.release_target();
        mlv_core::fault::join(self.sequencer);
    }
}

/// Runs the interface on the collectors of `pid`, records the session if
/// asked (or into a temporary rewind buffer), and stops everything when the
/// user quits.
#[cfg(feature = "collect")]
fn watch(pid: u32, poll: &PollArgs, mut target: TargetSummary, launch: Option<Launch>) -> Result<()> {
    let launched = launch.is_some();
    // Told to stop, or its terminal closed, memlive leaves as when the user
    // quits. The interface reads keys raw: Ctrl-C is a key there, and SIGINT
    // comes from elsewhere, or during the start.
    signals::leave_on(&mlv_tui::LEAVE, &[libc::SIGTERM, libc::SIGHUP, libc::SIGINT]);
    // With -f, the tracer and the agent follow children from their fork.
    let family = poll.follow_forks.then(|| Arc::new(Family::default()));
    let mut c = Collectors::start(pid, poll, &mut target, launch, false, family.as_ref(), None)?;
    let collected = c.collected.take().expect("not taken yet");
    let record_path = record_path(poll, pid, None);
    let log = poll.message_log()?;
    let mut app = App::new(target.clone())
        .with_clock(monotonic_ns)
        .with_focus(c.focus.clone())
        .with_memory(Box::new(ProcessMemory::new(pid)))
        .with_symbols(Arc::new(mlv_trace::inspect::ElfSymbols::of_process(pid)));
    if let Some(log) = &log {
        app = app.with_log(log.clone());
    }
    if !mlv_proc::pagemap::soft_dirty_supported() {
        app = app.without_write_heat();
    }
    if let Some(f) = family.clone() {
        app = app.with_fork_snapshots(move |child| f.copies(child));
    }
    let size = RewindSize { asked: poll.rewind_limit, reserved: 0 };
    let (rx, recorder, limit) =
        start_recording(&target, record_path.as_ref(), size, collected, &mut app, c.sender(), None)?;
    if let Some(w) = &c.walker {
        app = app.with_heap_walker(w.requester(), true);
    }
    if let Some(k) = &c.capturer {
        app = app.with_capturer(k.requester());
    }
    if let Some(p) = &c.pointers {
        app = app.with_pointer_scanner(p.clone());
    }
    let mut follower = family.clone().map(|family| {
        let buffers = limit.zip(recorder.as_ref().map(Recorder::stats)).into_iter().collect();
        Follower::new(poll, launched, buffers, family, log.clone())
    });
    // The interface keeps the terminal, saying "stopping…", until the
    // collectors have stopped and the recordings are closed; what
    // collection said is printed after.
    let procs = mlv_tui::Processes::new(vec![(app, rx)]);
    let (result, mut stopping) =
        match mlv_tui::run_holding(procs, follower.as_mut().map(|f| f as &mut dyn mlv_tui::Follow)) {
            Ok(mut stopping) => (stopping.result.take().unwrap_or(Ok(())), Some(stopping)),
            Err(e) => (Err(e), None),
        };
    // Why the session ended, when it was not its user's choice, goes where
    // it can still be read: the recording and the log.
    let hung_up = mlv_tui::HUNG_UP.load(std::sync::atomic::Ordering::Relaxed);
    if let Some(why) = signals::stopped_by(hung_up) {
        stopped_by(why, &c.sender(), log.as_ref(), pid, &target.name);
    }
    signals::quiet_if_hung_up();
    // No new child from here on, and no reader waits for one nobody reads.
    if let Some(f) = &family {
        f.close_all();
    }
    // Stopping takes about a second with eBPF (detaching uprobes waits for
    // the kernel): the children's sessions stop in parallel with this one.
    let children = follower.map(|f| std::thread::spawn(move || f.finish()));
    c.stop();
    let mut kept = Vec::new();
    kept.extend(finish_recording(recorder, record_path));
    if let Some(children) = children {
        kept.extend(children.join().unwrap_or_default());
    }
    let ends = stopping.as_mut().map(|s| std::mem::take(&mut s.ends)).unwrap_or_default();
    drop(stopping);
    // The terminal may hang up after it was looked at, as the collectors
    // stop: a write that fails is no panic.
    {
        use std::io::Write as _;
        let _ = write!(std::io::stderr(), "{}", mlv_tui::messages::exit_report(&ends));
    }
    for k in &kept {
        say!("{}", k.report);
    }
    if kept.len() > 1 {
        let files: Vec<String> = kept.iter().map(|k| k.path.display().to_string()).collect();
        say!("replay them together with: memlive replay {}", files.join(" "));
    }
    result
}

/// Where the session of `pid` is recorded, and whether the file is kept:
/// the file given with --record (for a child, `parent`, named after it with
/// the child's pid), else a temporary rewind buffer, unless --no-dvr.
fn record_path(poll: &PollArgs, pid: u32, parent: Option<u32>) -> Option<(PathBuf, bool)> {
    record_path_for(poll.record.as_ref(), poll.no_dvr, pid, parent)
}

/// [`record_path`] for `record` and `no_dvr` given apart (`memlive view`).
fn record_path_for(record: Option<&PathBuf>, no_dvr: bool, pid: u32, parent: Option<u32>) -> Option<(PathBuf, bool)> {
    match (record, no_dvr) {
        (Some(path), _) if parent.is_none() => Some((path.clone(), true)),
        (Some(path), _) => {
            let stem = path.file_stem().unwrap_or(path.as_os_str()).to_string_lossy();
            let name = match path.extension() {
                Some(ext) => format!("{stem}-{pid}.{}", ext.to_string_lossy()),
                None => format!("{stem}-{pid}"),
            };
            Some((path.with_file_name(name), true))
        }
        (None, false) => Some((rewind_path(pid), false)),
        (None, true) => None,
    }
}

/// Starts sessions for the target's child processes when following them
/// (`-f`), and stops them once the interface is done. Each child is collected
/// as `memlive attach` would collect it, with the same options, as soon as it
/// is reported.
#[cfg(feature = "collect")]
struct Follower {
    poll: PollArgs,
    /// The children are memlive's descendants (those of a launched
    /// program), which it may stop and read without root.
    descendants: bool,
    /// The streams of children followed from their fork.
    family: Arc<Family>,
    /// The limits of the session's rewind buffers and how much each holds:
    /// a new buffer leaves room for what the others may still grow by.
    buffers: Vec<(u64, Arc<mlv_format::recorder::RecordingStats>)>,
    /// Collectors started in threads of their own come back here.
    started_tx: mpsc::Sender<Started>,
    started_rx: mpsc::Receiver<Started>,
    children: Vec<FollowedChild>,
    /// Children no longer shown, being stopped; each thread returns the
    /// recording it kept.
    finishing: Vec<std::thread::JoinHandle<Option<Kept>>>,
    /// `--log`, which the children's sessions write too.
    log: Option<mlv_tui::messages::MessageLog>,
}

/// A child's collectors, started for the child, with its target summary
/// and, for a child followed from its fork, its parent's model then.
#[cfg(feature = "collect")]
type Started = (u32, Result<(Collectors, TargetSummary, Option<mlv_core::Model>), String>);

#[cfg(feature = "collect")]
struct FollowedChild {
    pid: u32,
    collectors: Option<Collectors>,
    /// Once the child exited: the thread that stops what collected from it
    /// and gives the collectors back. That takes about a second with eBPF,
    /// more with uprobes, which the kernel detaches one after the other.
    releasing: Option<std::thread::JoinHandle<Collectors>>,
    recorder: Option<Recorder>,
    record: Option<(PathBuf, bool)>,
}

#[cfg(feature = "collect")]
impl FollowedChild {
    fn new(pid: u32, collectors: Collectors) -> FollowedChild {
        FollowedChild { pid, collectors: Some(collectors), releasing: None, recorder: None, record: None }
    }

    /// The child exited: stops what collects from it, in a thread of its
    /// own. Its session still shows the recording.
    fn release(&mut self) {
        if let Some(mut c) = self.collectors.take() {
            self.releasing = Some(std::thread::spawn(move || {
                c.release_target();
                c
            }));
        }
    }

    /// Stops the collectors, once the session is gone, and finishes the
    /// recording; returns it if kept.
    fn finish(mut self) -> Option<Kept> {
        let c = self.collectors.take().or_else(|| self.releasing.take().and_then(|t| t.join().ok()));
        if let Some(c) = c {
            c.stop();
        }
        finish_recording(self.recorder, self.record)
    }
}

#[cfg(feature = "collect")]
impl Follower {
    fn new(
        poll: &PollArgs,
        descendants: bool,
        buffers: Vec<(u64, Arc<mlv_format::recorder::RecordingStats>)>,
        family: Arc<Family>,
        log: Option<mlv_tui::messages::MessageLog>,
    ) -> Self {
        let (started_tx, started_rx) = mpsc::channel();
        Follower {
            poll: poll.clone(),
            descendants,
            family,
            buffers,
            started_tx,
            started_rx,
            children: Vec::new(),
            finishing: Vec::new(),
            log,
        }
    }

    fn reserved(&self) -> u64 {
        let held = |s: &mlv_format::recorder::RecordingStats| s.bytes.load(std::sync::atomic::Ordering::Relaxed);
        self.buffers.iter().map(|(limit, stats)| limit.saturating_sub(held(stats))).sum()
    }

    /// Gives a child's started collectors an interface and a recording,
    /// both starting from `inherited` for a child followed from its fork.
    fn open(
        &mut self,
        child: u32,
        mut c: Collectors,
        target: TargetSummary,
        inherited: Option<mlv_core::Model>,
    ) -> Result<(App, mpsc::Receiver<Message>)> {
        let collected = c.collected.take().expect("not taken yet");
        let record = record_path(&self.poll, child, target.parent);
        let family = self.family.clone();
        let mut app = App::new(target.clone())
            .with_clock(monotonic_ns)
            .with_focus(c.focus.clone())
            .with_memory(Box::new(ProcessMemory::new(child)))
            .with_symbols(Arc::new(mlv_trace::inspect::ElfSymbols::of_process(child)))
            .with_fork_snapshots(move |grandchild| family.copies(grandchild));
        if let Some(log) = &self.log {
            app = app.with_log(log.clone());
        }
        if !mlv_proc::pagemap::soft_dirty_supported() {
            app = app.without_write_heat();
        }
        if let Some(model) = &inherited {
            app = app.with_model(model.clone());
        }
        let size = RewindSize { asked: self.poll.rewind_limit, reserved: self.reserved() };
        let (rx, recorder, limit) =
            match start_recording(&target, record.as_ref(), size, collected, &mut app, c.sender(), inherited) {
                Ok(r) => r,
                Err(e) => {
                    c.stop();
                    return Err(e);
                }
            };
        if let (Some(limit), Some(r)) = (limit, &recorder) {
            self.buffers.push((limit, r.stats()));
        }
        if let Some(w) = &c.walker {
            app = app.with_heap_walker(w.requester(), true);
        }
        if let Some(k) = &c.capturer {
            app = app.with_capturer(k.requester());
        }
        if let Some(p) = &c.pointers {
            app = app.with_pointer_scanner(p.clone());
        }
        self.children.push(FollowedChild { recorder, record, ..FollowedChild::new(child, c) });
        Ok((app, rx))
    }

    /// Stops every child's collectors, in parallel, and finishes their
    /// recordings; returns the recordings kept.
    fn finish(mut self) -> Vec<Kept> {
        // Collectors still starting are stopped as they arrive. Without
        // this end of the channel, the wait ends when the last thread that
        // starts some is gone, also if it panicked without a word.
        drop(self.started_tx);
        for (pid, started) in self.started_rx.iter() {
            if let Ok((c, _, _)) = started {
                self.children.push(FollowedChild::new(pid, c));
            }
        }
        let stops: Vec<_> = self.children.into_iter().map(|c| std::thread::spawn(move || c.finish())).collect();
        stops.into_iter().chain(self.finishing).filter_map(|t| t.join().ok().flatten()).collect()
    }
}

#[cfg(feature = "collect")]
impl mlv_tui::Follow for Follower {
    fn follow(&mut self, child: u32, parent: u32, inherited: Option<mlv_core::Model>) {
        let (tx, poll, descendants) = (self.started_tx.clone(), self.poll.clone(), self.descendants);
        let family = self.family.clone();
        // A child followed from its fork has its events collected already,
        // and starts from its parent's model if it is a copy of it.
        let mut feed = family.take(child);
        let inherited = inherited.filter(|_| feed.as_ref().is_some_and(|f| f.copy));
        if let (Some(f), Some(model)) = (feed.as_mut(), &inherited) {
            f.seed = Some(model.address_space());
        }
        let start = move || {
            let info = match target::inspect(child) {
                Ok(info) => info,
                Err(e) => {
                    family.close(child);
                    return Err(e);
                }
            };
            let mut target = summary(&info, false);
            target.parent = Some(parent);
            let c = Collectors::start(child, &poll, &mut target, None, descendants, Some(&family), feed)?;
            anyhow::Ok((c, target, inherited))
        };
        // Whatever happens, one answer comes back for the child (or its
        // thread goes away, see `finish`).
        let spawned = std::thread::Builder::new().name("mlv-follow".into()).spawn(move || {
            let _ = tx.send((child, start().map_err(|e| format!("{e:#}"))));
        });
        if let Err(e) = spawned {
            let _ = self.started_tx.send((child, Err(format!("cannot start a thread: {e}"))));
        }
    }

    fn started(&mut self) -> Vec<(u32, Result<mlv_tui::sessions::Session, String>)> {
        let mut out = Vec::new();
        while let Ok((child, result)) = self.started_rx.try_recv() {
            let session = result.and_then(|(c, target, inherited)| {
                self.open(child, c, target, inherited).map_err(|e| format!("{e:#}"))
            });
            out.push((child, session));
        }
        out
    }

    fn decline(&mut self, child: u32) {
        self.family.close(child);
    }

    fn followable(&self, child: u32) -> bool {
        self.family.followable(child)
    }

    fn exited(&mut self, child: u32) {
        if let Some(c) = self.children.iter_mut().find(|c| c.pid == child) {
            c.release();
        }
    }

    fn unfollow(&mut self, child: u32) {
        if let Some(i) = self.children.iter().position(|c| c.pid == child) {
            let c = self.children.remove(i);
            self.finishing.push(std::thread::spawn(move || c.finish()));
        }
    }
}

/// What the interface reads, the recorder, and the size limit of a rewind
/// buffer.
type Recording = (mpsc::Receiver<Message>, Option<Recorder>, Option<u64>);

/// Records the stream `collected` into `record`, `(path, kept)`, if any,
/// and gives the interface what it needs to move through time and set
/// marks. A temporary rewind buffer is limited in size by `size`.
fn start_recording(
    target: &TargetSummary,
    record: Option<&(PathBuf, bool)>,
    size: RewindSize,
    collected: mpsc::Receiver<Message>,
    app: &mut App,
    marks: mpsc::SyncSender<Message>,
    initial: Option<mlv_core::Model>,
) -> Result<Recording> {
    let Some((path, kept)) = record else {
        *app = std::mem::replace(app, App::new(target.clone())).with_marks(marks);
        return Ok((collected, None, None));
    };
    let (to_ui, rx) = mlv_core::pipeline();
    // The recording belongs to the user memlive works for. The temporary
    // rewind buffer, whose name memlive chose, may be in a directory that
    // user can write while memlive runs as root: nothing that already
    // exists there is opened. It is capped; a recording asked for with
    // --record is not.
    let owner = invoking_user();
    // The recording of a live session takes its keyframes from the
    // interface's model rather than keep a model of its own: the interface
    // applies every event anyway. When the session ends, the interface hands
    // its model over to a recording that is kept, which goes on until the
    // collectors stop. A forked child's recording, which starts from its
    // parent's model, keeps one.
    let outside = initial.is_none();
    // A recording that is kept ends with the summary of its timeline, so
    // that replaying it later need not read all of it: the interface's
    // timeline, handed over with its model, or the writer's.
    let summarizer = (*kept && !outside).then_some(mlv_tui::history::summarizer as mlv_format::SummarizerFactory);
    let cfg = WriterConfig { exclusive: !*kept, owner, summarizer, ..WriterConfig::default() };
    // SAFETY: geteuid has no preconditions.
    let uid = owner.map_or_else(|| unsafe { libc::geteuid() }, |(uid, _)| uid);
    let limit = (!*kept).then(|| rewind_limit(path, uid, size));
    let (keyframes, outside_keyframes) = mpsc::channel();
    let header = recording_header(target);
    let recorder = if outside {
        Recorder::spawn_live(path, &header, cfg, collected, to_ui, limit, outside_keyframes)
    } else {
        Recorder::spawn(path, &header, cfg, collected, to_ui, limit, initial)
    }
    .with_context(|| format!("starting the recording at {}", path.display()))?;
    let player = Player::new(Reader::open_live(path, recorder.index())?);
    let info = RecordingInfo { path: path.clone(), stats: recorder.stats(), kept: *kept };
    let mut started = std::mem::replace(app, App::new(target.clone())).with_recording(player, info, marks);
    if outside {
        started = started.with_keyframes(keyframes);
    }
    *app = started;
    Ok((rx, Some(recorder), limit))
}

/// A recording that is kept, and what to tell the user about it once the
/// interface has given the terminal back.
struct Kept {
    path: PathBuf,
    report: String,
    /// Whether the file was finished: written to its end, with its index.
    complete: bool,
}

/// Finishes a recording once the stream has ended: returns a kept one, or
/// deletes a temporary rewind buffer.
fn finish_recording(recorder: Option<Recorder>, record: Option<(PathBuf, bool)>) -> Option<Kept> {
    let (Some(recorder), Some((path, kept))) = (recorder, record) else { return None };
    let stats = recorder.stats();
    let finished = recorder.finish();
    if !kept {
        let _ = std::fs::remove_file(&path);
        return None;
    }
    let bytes = stats.bytes.load(std::sync::atomic::Ordering::Relaxed);
    let events = stats.events.load(std::sync::atomic::Ordering::Relaxed);
    // Memory contents are recorded only when asked for, and a file that holds
    // some says so.
    let captures = stats.captures.load(std::sync::atomic::Ordering::Relaxed);
    let contents = match captures {
        0 => String::new(),
        n => format!(
            ", with the memory contents kept at {n} mark{} ({}): it holds whatever that memory held",
            if n == 1 { "" } else { "s" },
            mlv_core::units::format_size(stats.captured_bytes.load(std::sync::atomic::Ordering::Relaxed))
        ),
    };
    let mut report = match &finished {
        Ok(()) => format!(
            "recorded {events} events ({}) to {}{contents}; replay with: memlive replay {}",
            mlv_core::units::format_size(bytes),
            path.display(),
            path.display()
        ),
        Err(e) => format!("the recording at {} is incomplete: {e:#}", path.display()),
    };
    // What the recorder said once nobody watched any more.
    for note in stats.take_notes() {
        report.push_str(&format!("\n{}: {note}", path.display()));
    }
    Some(Kept { path, report, complete: finished.is_ok() })
}

/// Replays recordings, each shown as a process of its own (`P` switches):
/// a program's and those of the children it was followed with, on one
/// clock when they were made on the same boot of the machine.
fn replay(files: &[PathBuf]) -> Result<()> {
    let mut sessions = Vec::new();
    let mut boots = Vec::new();
    for file in files {
        let reader = Reader::open(file).with_context(|| format!("opening {}", file.display()))?;
        let (recovered, unread) = (reader.was_recovered(), reader.unread_bytes());
        let h = reader.header().clone();
        boots.push(boot_time_ns(&h));
        // How changes were collected, from the header.
        let recorded = match h.origin.collection.as_str() {
            "" => "recorded".to_string(),
            how => format!("recorded with {how}"),
        };
        let target = TargetSummary {
            pid: h.target_pid,
            name: h.target_name.clone(),
            cmdline: h.target_cmdline.clone(),
            launched: h.launched,
            residency: format!("recorded with {}", h.residency),
            events: match &h.filter {
                Some(kept) => format!("{recorded}, filtered: heap {kept} only"),
                None => recorded,
            },
            parent: h.parent_pid,
            arch: h.origin.arch.clone(),
            page_size: h.origin.page_size,
        };
        // The program's files are read where the recording says they were.
        let app = App::new(target);
        // `g` finds functions by name in the program's files, read where
        // the recording says they were: only where they were recorded.
        #[cfg(feature = "collect")]
        let app = app.with_symbols(Arc::new(mlv_trace::inspect::ElfSymbols::new(None)));
        let mut app = app.replaying(Player::new(reader));
        if recovered {
            let status = match unread {
                0 => format!("{} was not closed properly; every chunk was recovered", file.display()),
                n => format!(
                    "{} was not closed properly; recovered up to its last {} (a chunk cut short or damaged, and \
                     what follows it), which could not be read",
                    file.display(),
                    mlv_core::units::format_size(n)
                ),
            };
            app.set_status(status);
        }
        // Nothing is collected while replaying: the channel has no sender.
        let (_, rx) = mpsc::channel::<Message>();
        sessions.push((app, rx));
    }
    let n = sessions.len();
    let mut procs = mlv_tui::Processes::new(sessions);
    procs.shared_clock = same_boot(&boots);
    if n > 1 {
        let text = if procs.shared_clock {
            format!("{n} recordings on one clock: P shows the next at the same moment, and time moves for all")
        } else {
            format!(
                "{n} recordings made on different boots of the machine: their clocks have nothing in common, so each \
                 keeps a timeline of its own (P switches)"
            )
        };
        procs.shown().set_status(text);
    }
    mlv_tui::run_with(procs, None)
}

/// When the machine that made a recording booted, in nanoseconds since
/// 1970: the wall-clock time at its start less the monotonic clock's,
/// which counts from the boot. Event times are monotonic, so they compare
/// only between recordings of one boot.
fn boot_time_ns(h: &Header) -> i128 {
    h.created_unix_ms as i128 * 1_000_000 - h.monotonic_at_creation_ns as i128
}

/// Whether recordings were all made on one boot. The two clocks were read
/// one after the other, and the wall clock can be stepped by a few seconds
/// while the machine runs; another boot is at least the minute a reboot
/// takes away.
fn same_boot(boots: &[i128]) -> bool {
    const SLACK_NS: i128 = 5_000_000_000;
    boots.iter().all(|b| (b - boots[0]).abs() <= SLACK_NS)
}

/// The preload agent's part of `memlive doctor`: whether it is built in, and
/// whether it starts inside a program.
#[cfg(feature = "collect")]
fn agent_checks() -> (String, Vec<doctor::Check>) {
    use doctor::{Check, Status};
    let title = "Preload agent for `memlive run`".to_string();
    if !mlv_trace::agent::built_in() {
        let detail = "built without it (its build failed; see the build warnings)".into();
        return (title, vec![Check { label: "agent built in".into(), status: Status::No, detail }]);
    }
    let check = match mlv_trace::agent::self_test() {
        Ok(detail) => Check { label: "agent starts".into(), status: Status::Yes, detail },
        Err(e) => Check { label: "agent starts".into(), status: Status::No, detail: format!("{e:#}") },
    };
    (title, vec![check])
}

/// The eBPF part of `memlive doctor`: as root, it loads every program, so that
/// the kernel's verifier has its say.
#[cfg(feature = "collect")]
fn ebpf_checks() -> (String, Vec<doctor::Check>) {
    use doctor::{Check, Status};
    let check = |label: &str, status, detail: String| Check { label: label.into(), status, detail };
    let mut checks = Vec::new();
    let built = mlv_trace::built_in();
    checks.push(check(
        "programs built in",
        if built { Status::Yes } else { Status::No },
        if built {
            "this memlive contains its eBPF programs".into()
        } else {
            "built without nightly Rust or bpf-linker (see crates/mlv-ebpf/README.md)".into()
        },
    ));
    let lockdown = std::fs::read_to_string("/sys/kernel/security/lockdown").unwrap_or_default();
    if let Some(mode) = lockdown.split_whitespace().find(|w| w.starts_with('[')) {
        let ok = mode != "[confidentiality]";
        checks.push(check(
            "kernel lockdown",
            if ok { Status::Yes } else { Status::No },
            format!("{mode}: {}", if ok { "does not block tracing" } else { "blocks reading kernel memory from BPF" }),
        ));
    }
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        checks.push(check(
            "programs load",
            Status::Unknown,
            "run `sudo memlive doctor` to try loading them (tracefs and BPF need root)".into(),
        ));
        return ("eBPF tracing".into(), checks);
    }
    if !built {
        return ("eBPF tracing".into(), checks);
    }
    match mlv_trace::probe() {
        Ok(results) => {
            let ok = results.iter().filter(|(_, r)| r.is_ok()).count();
            checks.push(check(
                "programs load",
                if ok == results.len() { Status::Yes } else { Status::No },
                format!("{ok} of {} accepted by the kernel's verifier", results.len()),
            ));
            for (name, r) in results {
                if let Err(e) = r {
                    checks.push(check(&format!("  {name}"), Status::No, e));
                }
            }
        }
        Err(e) => checks.push(check("programs load", Status::No, format!("{e:#}"))),
    }
    // What tracing allocations will cost a program here, per call.
    match mlv_trace::uprobe_cost() {
        Ok(c) => checks.push(check(
            "uprobe cost",
            Status::Yes,
            format!(
                "{:.1} µs per malloc (entry and return probes), {:.1} µs per free, measured on memlive itself",
                c.entry_and_return_ns / 1e3,
                c.entry_ns / 1e3
            ),
        )),
        Err(e) => checks.push(check("uprobe cost", Status::Unknown, format!("not measured: {e:#}"))),
    }
    ("eBPF tracing".into(), checks)
}

/// The process the user picks from a list of those memlive may watch (all
/// of them as root), or None if they leave.
#[cfg(feature = "collect")]
fn pick_process() -> Result<Option<u32>> {
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    mlv_tui::picker::pick(uid)
}

/// Runs the command, and prints its error as Rust prints one returned by
/// `main`, through [`mlv_core::text::printable_lines`]: an error's context
/// may hold the program's text, such as its name or a file it maps, whose
/// escape sequences the terminal would act on.
fn main() -> std::process::ExitCode {
    // A collector's panic is its guard's to report, as a fault of the
    // session; others are told as Rust tells them, or, while the interface owns
    // the terminal, kept for after it.
    mlv_core::fault::install_hook();
    let result = run_command();
    for kept in mlv_core::fault::kept() {
        say!("memlive: {}", mlv_core::text::printable_lines(&kept));
    }
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            say!("Error: {}", mlv_core::text::printable_lines(&format!("{e:?}")));
            std::process::ExitCode::FAILURE
        }
    }
}

fn run_command() -> Result<()> {
    let cli = Cli::parse();
    #[cfg(feature = "collect")]
    launch::raise_open_files_limit();
    remove_stale_rewind_files();
    match cli.command {
        #[cfg(feature = "collect")]
        Command::Attach { pid, poll } => {
            poll.config()?;
            let Some(pid) = pid.map_or_else(pick_process, |pid| Ok(Some(pid)))? else { return Ok(()) };
            let info = target::inspect(pid)?;
            watch(pid, &poll, summary(&info, false), None)
        }
        #[cfg(feature = "collect")]
        Command::Top { poll } => {
            poll.config()?;
            let Some(pid) = pick_process()? else { return Ok(()) };
            let info = target::inspect(pid)?;
            watch(pid, &poll, summary(&info, false), None)
        }
        #[cfg(feature = "collect")]
        Command::Run { output, poll, launch, command } => {
            poll.config()?;
            let held = prepare_launch(&command, ProgramIo::Away(output.as_deref()), &poll, &launch)?;
            let pid = held.held.pid();
            watch(pid, &poll, launched_summary(pid, &command), Some(held))
        }
        #[cfg(feature = "collect")]
        Command::Record {
            pid,
            output,
            duration,
            program_output,
            level,
            every,
            threads,
            sites,
            keep_last,
            save_on,
            after,
            poll,
            launch,
            command,
        } => {
            poll.config()?;
            let flight = match keep_last {
                Some(keep) => {
                    let mut triggers =
                        save_on.iter().map(|s| mlv_format::flight::Trigger::parse(s)).collect::<Result<Vec<_>>>()?;
                    if triggers.is_empty() {
                        triggers = vec![mlv_format::flight::Trigger::Crash, mlv_format::flight::Trigger::Signal];
                    }
                    Some(FlightArgs { keep, after: after.unwrap_or(Duration::from_secs(5)), triggers })
                }
                None => None,
            };
            let snapshots = (level == Level::Snapshots).then_some(every);
            let filter = mlv_core::filter::Filter { threads, sites, min_size: poll.min_alloc.unwrap_or(0) };
            let filter = match level {
                Level::Filtered if filter.keeps_all() => {
                    bail!("--level filtered keeps the blocks that --thread, --site or --min-alloc select: give one")
                }
                Level::Filtered => Some(filter),
                _ if !filter.threads.is_empty() || !filter.sites.is_empty() => {
                    bail!("--thread and --site select what --level filtered keeps: add --level filtered")
                }
                _ => None,
            };
            let args = RecordArgs { path: &output, duration, snapshots, filter, flight };
            match pid {
                Some(pid) => {
                    let info = target::inspect(pid)?;
                    record(pid, &poll, summary(&info, false), None, args)
                }
                None => {
                    let held = prepare_launch(&command, ProgramIo::Away(program_output.as_deref()), &poll, &launch)?;
                    let pid = held.held.pid();
                    record(pid, &poll, launched_summary(pid, &command), Some(held), args)
                }
            }
        }
        #[cfg(feature = "collect")]
        Command::Serve { pid, socket, stay, poll, launch, command } => {
            poll.config()?;
            if poll.record.is_some() {
                bail!("--record belongs to `memlive view`, which records what it shows");
            }
            if poll.log.is_some() {
                bail!("--log belongs to `attach`, `run`, `top` and `record`: serve shows nothing, its viewers do");
            }
            match pid {
                Some(pid) => {
                    let info = target::inspect(pid)?;
                    remote::serve(remote::Served::Running(pid, summary(&info, false)), &poll, socket, stay)
                }
                None => remote::serve(remote::Served::Started(&command, &launch), &poll, socket, stay),
            }
        }
        Command::View { socket, record, no_dvr, rewind_limit } => remote::view(&socket, record, no_dvr, rewind_limit),
        Command::Replay { files } => replay(&files),
        Command::Export { file, format, at, range, output } => export(&file, format, at, range, output),
        #[cfg(feature = "collect")]
        Command::Doctor { pid } => {
            let mut report = doctor::run(pid);
            // After "Kernel features", before the target's own section.
            let at = report.sections.len().min(3);
            report.sections.insert(at, ebpf_checks());
            report.sections.insert(at, agent_checks());
            print!("{report}");
            Ok(())
        }
    }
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
