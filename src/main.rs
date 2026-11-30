//! mviewer: a live, zoomable memory-layout viewer for Linux processes.
//!
//! This binary only parses the command line and connects the pieces: a
//! collector from `mv-proc` feeds events through a channel into the
//! interface from `mv-tui`.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::{Arc, mpsc};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};
use mv_core::Message;
use mv_core::focus::Focus;
use mv_format::{Header, Player, Reader, Recorder};
use mv_proc::{
    PollConfig, Poller, ProcessMemory, ResidencyConfig, ResidencyWatcher, SharedMaps, doctor, launch, target,
};
use mv_tui::history::RecordingInfo;
use mv_tui::{App, TargetSummary};

#[derive(Parser)]
#[command(name = "mviewer", version, about = "Live, zoomable memory-layout viewer for Linux processes")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Watch a running process.
    ///
    /// Works without root for processes of the same user: the address-space
    /// map comes from /proc/<pid>/maps, which needs only read access.
    Attach {
        /// Process id to watch.
        pid: u32,
        #[command(flatten)]
        poll: PollArgs,
    },
    /// Start a program and watch it from its first instruction, like strace.
    ///
    /// The program's stdin is /dev/null and its output is discarded unless
    /// --output is given, because the interface owns the terminal. Quitting
    /// mviewer terminates the program.
    Run {
        /// Append the program's stdout and stderr to this file.
        #[arg(long, short)]
        output: Option<PathBuf>,
        #[command(flatten)]
        poll: PollArgs,
        /// The program and its arguments (put them after `--`).
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<OsString>,
    },
    /// Replay a recording made with --record (or recovered from a crash).
    Replay {
        /// The .mvr file.
        file: PathBuf,
    },
    /// Export a recording for other tools: the live heap as a pprof profile,
    /// the whole session as a Chrome trace (Perfetto), or the mappings and
    /// live blocks as CSV.
    Export {
        /// The .mvr file.
        file: PathBuf,
        #[arg(long, value_enum)]
        format: ExportFormat,
        /// The moment to export for pprof and CSV, in seconds from the start
        /// of the recording (default: its end).
        #[arg(long)]
        at: Option<f64>,
        /// Where to write (default: the recording's name with the format's
        /// extension).
        #[arg(long, short)]
        output: Option<PathBuf>,
    },
    /// Report which kernel features and privileges are available, and
    /// optionally whether a given process can be observed.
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum ExportFormat {
    /// The live heap per call stack, gzipped protocol buffers (.pb.gz).
    Pprof,
    /// Counters, threads and marks over time, JSON (.json).
    Chrome,
    /// Mappings and live blocks (.csv).
    Csv,
}

fn export(file: &Path, format: ExportFormat, at: Option<f64>, output: Option<PathBuf>) -> Result<()> {
    let mut player = Player::new(Reader::open(file)?);
    let (first, last) = player.time_range().context("the recording is empty")?;
    let t = at.map_or(last, |s| first + (s.max(0.0) * 1e9) as u64).min(last);
    let ext = match format {
        ExportFormat::Pprof => "pb.gz",
        ExportFormat::Chrome => "json",
        ExportFormat::Csv => "csv",
    };
    let out = output.unwrap_or_else(|| file.with_extension(ext));
    let bytes = match format {
        ExportFormat::Pprof => {
            player.seek_time(t)?;
            if player.model().heap().since_ns.is_none() {
                bail!("this recording has no allocations (they are traced with eBPF, as root)");
            }
            mv_format::export::pprof(player.model(), t)?
        }
        ExportFormat::Csv => {
            player.seek_time(t)?;
            mv_format::export::csv(player.model()).into_bytes()
        }
        ExportFormat::Chrome => mv_format::export::chrome_trace(&mut player, 100_000_000)?.into_bytes(),
    };
    std::fs::write(&out, &bytes).with_context(|| format!("writing {}", out.display()))?;
    give_to_sudo_user(&out);
    let when = match format {
        ExportFormat::Chrome => String::new(),
        _ => format!(" at +{:.1}s", (t - first) as f64 / 1e9),
    };
    eprintln!("wrote {} ({}){when}", out.display(), mv_core::units::format_size(bytes.len() as u64));
    Ok(())
}

/// How allocations are traced (needs eBPF).
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum Alloc {
    /// Every malloc, free and realloc, with its stack and thread. Costs the
    /// target a few microseconds per call.
    Events,
    /// Only the set of live blocks, read once per second: for programs that
    /// allocate millions of times per second. No history between reads.
    State,
    /// No allocation tracing.
    Off,
}

#[derive(Args)]
struct PollArgs {
    /// How to follow changes to the address space and threads.
    #[arg(long, value_enum, default_value_t = Via::Auto)]
    via: Via,
    /// How to trace allocations (malloc and free) when eBPF is used.
    #[arg(long, value_enum, default_value_t = Alloc::Events)]
    alloc: Alloc,
    /// Do not trace allocations smaller than this (for example 4K), which
    /// lowers the cost for programs that make many small ones.
    #[arg(long, value_name = "SIZE", value_parser = parse_size_arg)]
    min_alloc: Option<u64>,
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
    /// Record the session to this file (replay it with `mviewer replay`).
    #[arg(long, value_name = "FILE")]
    record: Option<PathBuf>,
    /// Do not keep the temporary recording that lets you pause and rewind
    /// a live session.
    #[arg(long, conflicts_with = "record")]
    no_dvr: bool,
}

impl PollArgs {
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
        })
    }
}

fn parse_size_arg(s: &str) -> Result<u64, String> {
    mv_core::units::parse_size(s).ok_or_else(|| format!("not a size: {s} (examples: 64, 4K, 2M)"))
}

fn summary(info: &target::TargetInfo, launched: bool) -> TargetSummary {
    TargetSummary {
        pid: info.pid,
        name: info.name.clone(),
        cmdline: info.cmdline.clone(),
        launched,
        residency: String::new(),
        events: String::new(),
    }
}

/// While eBPF reports every change, /proc snapshots only fill in what
/// events cannot know (file names of mappings whose descriptor was already
/// closed, mappings made by the kernel itself at exec, stack growth) and
/// correct anything missed. Once per second is enough for that.
const RECONCILE_INTERVAL: Duration = Duration::from_secs(1);

/// Starts eBPF tracing if `via` asks for it and it is possible. Returns the
/// tracer, or why it is not used (for the header).
fn start_tracer(pid: u32, poll: &PollArgs, tx: &mpsc::Sender<Message>) -> Result<(Option<mv_trace::Tracer>, String)> {
    let via = poll.via;
    let root = unsafe { libc::geteuid() } == 0;
    match via {
        Via::Poll => return Ok((None, String::new())),
        Via::Auto if !root => return Ok((None, "eBPF needs root".into())),
        Via::Auto if !mv_trace::built_in() => return Ok((None, "built without eBPF".into())),
        _ => {}
    }
    let cfg = mv_trace::TraceConfig {
        alloc: match poll.alloc {
            Alloc::Events => mv_trace::AllocMode::Events,
            Alloc::State => mv_trace::AllocMode::State,
            Alloc::Off => mv_trace::AllocMode::Off,
        },
        min_alloc: poll.min_alloc.unwrap_or(0),
        ..Default::default()
    };
    match mv_trace::Tracer::start(pid, cfg, tx.clone()) {
        Ok(t) => {
            if let Err(why) = &t.allocator
                && poll.alloc != Alloc::Off
            {
                let _ = tx.send(Message::Warning(format!("allocations are not traced: {why}")));
            }
            if !t.missing.is_empty() {
                let _ =
                    tx.send(Message::Warning(format!("eBPF: some detail is unavailable: {}", t.missing.join("; "))));
            }
            Ok((Some(t), String::new()))
        }
        Err(e) if via == Via::Auto => {
            let _ = tx.send(Message::Warning(format!("eBPF unavailable, polling /proc instead: {e:#}")));
            Ok((None, "eBPF failed, see doctor".into()))
        }
        Err(e) => Err(e),
    }
}

fn monotonic_ns() -> u64 {
    mv_proc::clock::monotonic_ns()
}

fn recording_header(target: &TargetSummary) -> Header {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    Header {
        version: mv_format::file::VERSION,
        tool: format!("mviewer {}", env!("CARGO_PKG_VERSION")),
        created_unix_ms: now.as_millis() as u64,
        monotonic_at_creation_ns: monotonic_ns(),
        host: format!("Linux {} {}", release.trim(), std::env::consts::ARCH),
        target_pid: target.pid,
        target_name: target.name.clone(),
        target_cmdline: target.cmdline.clone(),
        launched: target.launched,
        residency: target.residency.clone(),
    }
}

/// Where the temporary rewind recording goes: the per-user runtime
/// directory (a RAM-backed tmpfs on most systems), else the temp directory.
fn rewind_path(pid: u32) -> PathBuf {
    let dir = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
    dir.join(format!("mviewer-rewind-{pid}-{}.mvr", std::process::id()))
}

/// Under sudo, hands a recording to the user who ran sudo, so that it is
/// not left owned by root in their directory.
fn give_to_sudo_user(path: &Path) {
    let (Ok(uid), Ok(gid)) = (std::env::var("SUDO_UID"), std::env::var("SUDO_GID")) else { return };
    let (Ok(uid), Ok(gid)) = (uid.parse(), gid.parse()) else { return };
    let _ = std::os::unix::fs::chown(path, Some(uid), Some(gid));
}

/// Starts the collectors for `pid`, records the session if asked (or into
/// a temporary rewind buffer), runs the interface and stops everything when
/// the user quits. `child` is the launched program in `run` mode.
fn watch(pid: u32, poll: &PollArgs, mut target: TargetSummary, child: Option<std::process::Child>) -> Result<()> {
    let mut cfg = poll.config()?;
    // Collectors send into `tx`. The sequencer puts their events into one
    // timestamp order and sends them on, into the recorder if there is one,
    // which writes everything and forwards it to the interface's `rx`.
    let (tx, unsorted) = mpsc::channel::<Message>();
    let (sorted_tx, collected) = mpsc::channel::<Message>();
    let (sequencer, _seq_stats) = mv_proc::sequencer::spawn(unsorted, sorted_tx, mv_core::sequencer::DEFAULT_WINDOW_NS);
    // eBPF first, so that nothing the target does from the first /proc
    // snapshot on is missed.
    let (tracer, why_not) = start_tracer(pid, poll, &tx)?;
    target.events = if let Some(t) = &tracer {
        cfg.interval = RECONCILE_INTERVAL;
        cfg.always_sync = true;
        let heap = match (&t.allocator, poll.alloc) {
            (Ok(_), Alloc::State) => " + live blocks each 1s",
            (Ok(_), _) => " + malloc",
            (Err(_), _) => "",
        };
        format!("eBPF{heap} + /proc each 1s")
    } else {
        let hz = 1000 / cfg.interval.as_millis().max(1);
        if why_not.is_empty() { format!("polling /proc {hz} Hz") } else { format!("polling /proc {hz} Hz ({why_not})") }
    };
    let focus = Arc::new(Focus::default());
    let maps = Arc::new(SharedMaps::default());
    // Residency first: it opens pagemap now, so a permission problem is
    // reported in the header rather than failing silently later.
    let residency = if poll.no_pages {
        target.residency = "off (--no-pages)".into();
        None
    } else {
        match ResidencyWatcher::spawn(pid, ResidencyConfig::default(), maps.clone(), focus.clone(), tx.clone()) {
            Ok(w) => {
                target.residency = w.method().label().into();
                cfg.publish_maps = Some(maps);
                Some(w)
            }
            Err(e) => {
                target.residency = format!("unavailable ({e:#})");
                None
            }
        }
    };

    let record_path = match (&poll.record, poll.no_dvr) {
        (Some(path), _) => Some((path.clone(), true)),
        (None, false) => Some((rewind_path(pid), false)),
        (None, true) => None,
    };
    let mut app = App::new(target.clone())
        .with_clock(monotonic_ns)
        .with_focus(focus)
        .with_memory(Box::new(ProcessMemory::new(pid)));
    let (rx, recorder) = match &record_path {
        Some((path, kept)) => {
            let (to_ui, rx) = mpsc::channel::<Message>();
            let recorder = Recorder::spawn(path, &recording_header(&target), collected, to_ui)
                .with_context(|| format!("starting the recording at {}", path.display()))?;
            give_to_sudo_user(path);
            let player = Player::new(Reader::open_live(path, recorder.index())?);
            let info = RecordingInfo { path: path.clone(), stats: recorder.stats(), kept: *kept };
            app = app.with_recording(player, info, tx.clone());
            (rx, Some(recorder))
        }
        None => {
            app = app.with_marks(tx.clone());
            (collected, None)
        }
    };

    // The poller owns a launched child: it collects the exit status and
    // terminates the program when dropped.
    let poller = Poller::spawn(pid, cfg, child, tx);
    let result = mv_tui::run(app, rx);
    // Stopping the collectors drops the last senders, which lets the
    // recorder write its index and footer.
    drop(residency);
    drop(poller);
    drop(tracer);
    // With every collector gone, the sequencer releases what it holds and
    // stops, which in turn lets the recorder finish.
    let _ = sequencer.join();
    if let (Some(recorder), Some((path, kept))) = (recorder, record_path) {
        let stats = recorder.stats();
        let finished = recorder.finish();
        if kept {
            let bytes = stats.bytes.load(std::sync::atomic::Ordering::Relaxed);
            let events = stats.events.load(std::sync::atomic::Ordering::Relaxed);
            match &finished {
                Ok(()) => eprintln!(
                    "recorded {events} events ({}) to {}; replay with: mviewer replay {}",
                    mv_core::units::format_size(bytes),
                    path.display(),
                    path.display()
                ),
                Err(e) => eprintln!("the recording at {} is incomplete: {e:#}", path.display()),
            }
        } else {
            let _ = std::fs::remove_file(&path);
        }
    }
    result
}

fn replay(file: &Path) -> Result<()> {
    let reader = Reader::open(file)?;
    let recovered = reader.was_recovered();
    let h = reader.header().clone();
    let target = TargetSummary {
        pid: h.target_pid,
        name: h.target_name.clone(),
        cmdline: h.target_cmdline.clone(),
        launched: h.launched,
        residency: format!("recorded with {}", h.residency),
        events: "recorded".into(),
    };
    let mut app = App::new(target).replaying(Player::new(reader));
    if recovered {
        app.set_status(
            "this recording was not closed properly; everything up to the last complete chunk was recovered",
        );
    }
    // Nothing is collected while replaying: the channel has no sender.
    let (_, rx) = mpsc::channel::<Message>();
    mv_tui::run(app, rx)
}

/// The eBPF part of `mviewer doctor`: as root, it loads every program, so that
/// the kernel's verifier has its say.
fn ebpf_checks() -> (String, Vec<doctor::Check>) {
    use doctor::{Check, Status};
    let check = |label: &str, status, detail: String| Check { label: label.into(), status, detail };
    let mut checks = Vec::new();
    let built = mv_trace::built_in();
    checks.push(check(
        "programs built in",
        if built { Status::Yes } else { Status::No },
        if built {
            "this mviewer contains its eBPF programs".into()
        } else {
            "built without nightly Rust or bpf-linker (see crates/mv-ebpf/README.md)".into()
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
            "run `sudo mviewer doctor` to try loading them (tracefs and BPF need root)".into(),
        ));
        return ("eBPF tracing".into(), checks);
    }
    if !built {
        return ("eBPF tracing".into(), checks);
    }
    match mv_trace::probe() {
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
    ("eBPF tracing".into(), checks)
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Attach { pid, poll } => {
            poll.config()?;
            let info = target::inspect(pid)?;
            watch(pid, &poll, summary(&info, false), None)
        }
        Command::Run { output, poll, command } => {
            poll.config()?;
            let (program, args) = command.split_first().context("no program given")?;
            let child = launch::launch(program, args, output.as_deref())?;
            let pid = child.id();
            let info = match target::inspect(pid) {
                Ok(info) => info,
                // The program may already have exited (for example `true`).
                Err(_) => target::TargetInfo {
                    pid,
                    name: program.to_string_lossy().into_owned(),
                    cmdline: command.iter().map(|a| a.to_string_lossy()).collect::<Vec<_>>().join(" "),
                    exe: None,
                },
            };
            // We know exactly what we started; /proc/<pid>/cmdline can still
            // show the pre-exec state for a moment after the launch.
            let mut target = summary(&info, true);
            target.cmdline = command.iter().map(|a| a.to_string_lossy()).collect::<Vec<_>>().join(" ");
            watch(pid, &poll, target, Some(child))
        }
        Command::Replay { file } => replay(&file),
        Command::Export { file, format, at, output } => export(&file, format, at, output),
        Command::Doctor { pid } => {
            let mut report = doctor::run(pid);
            // After "Kernel features", before the target's own section.
            let at = report.sections.len().min(3);
            report.sections.insert(at, ebpf_checks());
            print!("{report}");
            Ok(())
        }
    }
}
