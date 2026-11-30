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
use mv_format::{Header, Player, Reader, Recorder, WriterConfig};
use mv_proc::{
    PollConfig, Poller, ProcessMemory, ResidencyConfig, ResidencyWatcher, SharedMaps, doctor, launch, target,
};
use mv_tui::history::RecordingInfo;
use mv_tui::{App, TargetSummary};

mod remote;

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
        #[command(flatten)]
        launch: LaunchArgs,
        /// The program and its arguments (put them after `--`).
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<OsString>,
    },
    /// Collect for a viewer that runs as you, in another process: run this
    /// with sudo (eBPF and stopping threads need root), then `mviewer view
    /// SOCKET` as yourself. The interface then has your terminal and
    /// environment, and keeps its files as you.
    Serve {
        /// Process id to watch.
        pid: u32,
        /// Where to listen (default: your runtime directory, /run/user/UID).
        #[arg(long, value_name = "PATH")]
        socket: Option<PathBuf>,
        #[command(flatten)]
        poll: PollArgs,
    },
    /// Show what `mviewer serve` collects.
    View {
        /// The socket `mviewer serve` printed.
        socket: PathBuf,
        /// Do not keep the temporary recording that lets you pause and
        /// rewind.
        #[arg(long)]
        no_dvr: bool,
        /// How large the rewind buffer may grow (as for `attach`).
        #[arg(long, value_name = "SIZE", value_parser = parse_size_arg, conflicts_with = "no_dvr")]
        rewind_limit: Option<u64>,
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

/// Where a launched program's allocations come from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum AllocVia {
    /// The preload agent when the program is dynamically linked, else
    /// uprobes when running as root.
    Auto,
    /// The preload agent (LD_PRELOAD): no root needed, about 50 ns per call.
    Agent,
    /// eBPF uprobes, as when attaching: needs root, a few microseconds per
    /// call, but works for statically linked programs too.
    Uprobes,
}

/// What a thread of the program does when its ring to mviewer is full.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum OnFull {
    /// Wait until mviewer has read it: nothing is lost, but a program that
    /// allocates faster than mviewer reads is slowed down to that pace.
    Block,
    /// Drop the call (counted and shown): the program runs freely, the heap
    /// view may be wrong.
    Drop,
}

#[derive(Args)]
struct LaunchArgs {
    /// How to trace the program's allocations.
    #[arg(long, value_enum, default_value_t = AllocVia::Auto)]
    alloc_via: AllocVia,
    /// When the agent's ring of a thread is full: wait or drop.
    #[arg(long, value_enum, default_value_t = OnFull::Block)]
    on_full: OnFull,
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
    give_to_invoking_user(&out);
    let when = match format {
        ExportFormat::Chrome => String::new(),
        _ => format!(" at +{:.1}s", (t - first) as f64 / 1e9),
    };
    eprintln!("wrote {} ({}){when}", out.display(), mv_core::units::format_size(bytes.len() as u64));
    Ok(())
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

#[derive(Args)]
struct PollArgs {
    /// How to follow changes to the address space and threads.
    #[arg(long, value_enum, default_value_t = Via::Auto)]
    via: Via,
    /// How to trace allocations (malloc and free).
    #[arg(long, value_enum, default_value_t = Alloc::Events)]
    alloc: Alloc,
    /// Do not trace allocations smaller than this (for example 4K), which
    /// lowers the cost for programs that make many small ones (eBPF only).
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
    /// How large the rewind buffer may grow, e.g. 256M or 4G: by default
    /// half the free space where it is kept, at most 1 GiB, and never more
    /// than that half. Once full, it keeps the latest part of the session.
    #[arg(long, value_name = "SIZE", value_parser = parse_size_arg, conflicts_with_all = ["record", "no_dvr"])]
    rewind_limit: Option<u64>,
    /// Do not walk the heap when attaching. A walk reads glibc's records of
    /// the heap while the program's threads are stopped for a few
    /// milliseconds, and finds the blocks allocated before tracing started,
    /// which are unknown otherwise until they are freed. W walks the heap
    /// on request in any case.
    #[arg(long)]
    no_heap_walk: bool,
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
/// tracer, or why it is not used (for the header). For a launched program,
/// which has not started yet, allocations are left to the agent if it is
/// used, and the allocator of a static executable is probed in the file.
fn start_tracer(
    pid: u32,
    poll: &PollArgs,
    launch: Option<&Launch>,
    tx: &mpsc::SyncSender<Message>,
) -> Result<(Option<mv_trace::Tracer>, String)> {
    let via = poll.via;
    let root = unsafe { libc::geteuid() } == 0;
    match via {
        Via::Poll => return Ok((None, String::new())),
        Via::Auto if !root => return Ok((None, "eBPF needs root".into())),
        Via::Auto if !mv_trace::built_in() => return Ok((None, "built without eBPF".into())),
        _ => {}
    }
    let agent = launch.is_some_and(|l| l.agent.is_some());
    let cfg = mv_trace::TraceConfig {
        alloc: match poll.alloc {
            _ if agent => mv_trace::AllocMode::Off,
            Alloc::Events => mv_trace::AllocMode::Events,
            Alloc::State => mv_trace::AllocMode::State,
            Alloc::Off => mv_trace::AllocMode::Off,
        },
        min_alloc: poll.min_alloc.unwrap_or(0),
        allocator_object: launch.and_then(|l| l.allocator_object.clone()),
        from_start: launch.is_some(),
        ..Default::default()
    };
    match mv_trace::Tracer::start(pid, cfg, tx.clone()) {
        Ok(t) => {
            if let Err(why) = &t.allocator
                && poll.alloc != Alloc::Off
                && !agent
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

/// The user mviewer works for when it runs as root through sudo, doas or
/// pkexec: their user and group IDs. The files mviewer writes are handed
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
/// user mviewer works for, a RAM-backed tmpfs of their own on most systems,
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
    rewind_dir().join(format!("mviewer-rewind-{pid}-{}.mvr", std::process::id()))
}

/// Deletes rewind recordings left behind by mviewer processes that no
/// longer run (killed by a signal or for lack of memory, they could not
/// clean up). Their names end in the pid of the mviewer that wrote them; a
/// file that names this process is left from an earlier one with the same
/// pid, since this one has not written it yet.
fn remove_stale_rewind_files() {
    let Ok(entries) = std::fs::read_dir(rewind_dir()) else { return };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(rest) = name.strip_prefix("mviewer-rewind-").and_then(|r| r.strip_suffix(".mvr")) else { continue };
        let Some(Ok(owner)) = rest.rsplit('-').next().map(str::parse::<u32>) else { continue };
        let comm = std::fs::read_to_string(format!("/proc/{owner}/comm")).unwrap_or_default();
        if owner == std::process::id() || comm.trim() != "mviewer" {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// How large the temporary rewind recording may grow: half of what can
/// still be written where it is kept, and by default at most 1 GiB, or
/// what the user `asked` for if that is less than the half. What can be
/// written is the free space of the file system, or less when `owner`, who
/// will own the file, has a quota there that leaves less. It lives in RAM
/// on most systems, and a program allocating millions of times a second
/// fills that quickly.
fn rewind_limit(path: &Path, owner: u32, asked: Option<u64>) -> u64 {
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
    asked.unwrap_or(1 << 30).min(room / 2)
}

/// Bytes `uid` may still write on the file system that holds `dir`, if a
/// quota limits that user there (as on a tmpfs mounted with `usrquota`).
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

/// A launched program, terminated if mviewer fails before the poller (which
/// then owns it) starts.
struct ChildGuard(Option<std::process::Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(child) = &mut self.0 {
            launch::terminate(child);
        }
    }
}

/// Under sudo (or doas, pkexec), hands an exported file to the user mviewer
/// works for, so that it is not left owned by root in their directory.
fn give_to_invoking_user(path: &Path) {
    if let Some((uid, gid)) = invoking_user() {
        let _ = std::os::unix::fs::chown(path, Some(uid), Some(gid));
    }
}

/// A program started by `mviewer run`, held before it executes, with what
/// will trace it.
struct Launch {
    held: launch::Held,
    /// The preload agent, when it traces the allocations.
    agent: Option<mv_trace::agent::Agent>,
    /// For uprobes on a statically linked program: the executable, whose
    /// own allocator is probed.
    allocator_object: Option<String>,
    /// Things the user should know about how the program is traced.
    notes: Vec<String>,
}

/// Prepares `mviewer run`: decides how the allocations will be traced,
/// then forks the program and holds it before it executes.
fn prepare_launch(command: &[OsString], output: Option<&Path>, poll: &PollArgs, args: &LaunchArgs) -> Result<Launch> {
    let (program, rest) = command.split_first().context("no program given")?;
    let path = launch::resolve(program).with_context(|| format!("{}: command not found", program.to_string_lossy()))?;
    let file = launch::inspect_program(&path).ok();
    // SAFETY: geteuid has no preconditions.
    let root = unsafe { libc::geteuid() } == 0;
    let mut notes = Vec::new();
    // Why the agent cannot work for this program, if it cannot.
    let agent_blocker = match &file {
        _ if !mv_trace::agent::built_in() => Some("this mviewer was built without the preload agent"),
        None => None,
        Some(f) if !f.dynamic => Some("the program is statically linked, so LD_PRELOAD does not apply"),
        Some(f) if f.privileged => Some("the program is setuid or setgid, so the loader ignores LD_PRELOAD"),
        Some(_) => None,
    };
    let use_agent = poll.alloc != Alloc::Off
        && match args.alloc_via {
            AllocVia::Agent => match agent_blocker {
                Some(why) => bail!("cannot use the preload agent: {why}"),
                None => true,
            },
            AllocVia::Uprobes => false,
            // State mode exists only in eBPF.
            AllocVia::Auto => agent_blocker.is_none() && !(poll.alloc == Alloc::State && root),
        };
    if use_agent {
        if poll.alloc == Alloc::State {
            notes.push("--alloc state needs eBPF (root); the agent reports every call instead".into());
        }
        if poll.min_alloc.is_some() {
            notes.push("--min-alloc applies to eBPF only; the agent reports every call".into());
        }
    } else if poll.alloc != Alloc::Off && !root {
        let why = agent_blocker.unwrap_or("--alloc-via uprobes was asked for");
        notes.push(format!("allocations are not traced: {why}, and uprobes need root"));
    }
    let agent = if use_agent {
        let cfg = mv_trace::agent::AgentConfig { drop_when_full: args.on_full == OnFull::Drop, ..Default::default() };
        Some(mv_trace::agent::Agent::create(&cfg)?)
    } else {
        None
    };
    let allocator_object = match &file {
        Some(f) if !use_agent && !f.dynamic => Some(path.to_string_lossy().into_owned()),
        _ => None,
    };
    let mut cmd = launch::command(program, rest, output)?;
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
    Ok(Launch { held, agent, allocator_object, notes })
}

/// The collectors of a session, from the program to the sequencer, and
/// what an interface, in this process or another (`mviewer serve`), may ask
/// of them.
struct Collectors {
    /// Into the sequencer: the collectors' channel, where marks go too.
    tx: Option<mpsc::SyncSender<Message>>,
    /// The sequencer's output, in timestamp order, for whoever consumes it.
    collected: Option<mpsc::Receiver<Message>>,
    sequencer: std::thread::JoinHandle<()>,
    /// What the interface shows, for the residency scanner.
    focus: Arc<Focus>,
    walker: Option<mv_proc::heapwalk::HeapWalker>,
    pointers: Option<Arc<mv_proc::pointers::ProcessPointers>>,
    residency: Option<ResidencyWatcher>,
    access: Option<mv_proc::idle::AccessWatcher>,
    sharing: Option<mv_proc::sharing::SharingWatcher>,
    poller: Option<Poller>,
    agent_reader: Option<mv_trace::agent::AgentReader>,
    tracer: Option<mv_trace::Tracer>,
}

impl Collectors {
    /// Starts the collectors for `pid`. With `launch`, the program is held
    /// before it executes: tracing is set up first, then it is released.
    /// Fills in how events and residency are collected in `target`.
    fn start(pid: u32, poll: &PollArgs, target: &mut TargetSummary, launch: Option<Launch>) -> Result<Collectors> {
        let mut cfg = poll.config()?;
        // Collectors send into `tx`. The sequencer puts their events into
        // one timestamp order and sends them on to `collected`.
        let (tx, unsorted) = mv_core::pipeline();
        let (sorted_tx, collected) = mv_core::pipeline();
        let (sequencer, _seq_stats) =
            mv_proc::sequencer::spawn(unsorted, sorted_tx, mv_core::sequencer::DEFAULT_WINDOW_NS);
        // eBPF first, so that nothing the target does from the first /proc
        // snapshot on is missed.
        let (tracer, why_not) = start_tracer(pid, poll, launch.as_ref(), &tx)?;
        let mut sources: Vec<String> = Vec::new();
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
        let mut agent_reader = None;
        let mut child = ChildGuard(match launch {
            Some(mut l) => {
                if let Some(agent) = l.agent.take() {
                    agent_reader = Some(agent.start(pid, tx.clone(), monotonic_ns)?);
                    sources.push("agent (malloc)".to_string());
                }
                for note in l.notes.drain(..) {
                    let _ = tx.send(Message::Warning(note));
                }
                Some(l.held.release()?)
            }
            None => None,
        });
        let hz = 1000 / cfg.interval.as_millis().max(1);
        target.events = match (&tracer, why_not.is_empty()) {
            (Some(_), _) => format!("{} + /proc each 1s", sources.join(" + ")),
            (None, true) => {
                format!("{}polling /proc {hz} Hz", sources.iter().map(|s| format!("{s} + ")).collect::<String>())
            }
            (None, false) => format!(
                "{}polling /proc {hz} Hz ({why_not})",
                sources.iter().map(|s| format!("{s} + ")).collect::<String>()
            ),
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
            .then(|| mv_proc::idle::AccessWatcher::spawn(pid, maps.clone(), focus.clone(), tx.clone()));
        let sharing =
            residency.is_some().then(|| mv_proc::sharing::SharingWatcher::spawn(pid, maps, focus.clone(), tx.clone()));
        // The heap walker and pointer scans stop the program's threads with
        // ptrace, which needs root or a program mviewer started. When
        // attaching while allocations are traced, the walker walks once
        // right away, so that the blocks from before tracing are known.
        // SAFETY: geteuid has no preconditions.
        let can_stop = unsafe { libc::geteuid() } == 0 || child.0.is_some();
        let walker = can_stop.then(|| {
            let traced = tracer.as_ref().is_some_and(|t| t.allocator.is_ok()) && poll.alloc != Alloc::Off;
            let at_start = traced && child.0.is_none() && !poll.no_heap_walk;
            mv_proc::heapwalk::HeapWalker::spawn(pid, at_start, tx.clone(), monotonic_ns)
        });
        let pointers = can_stop.then(|| Arc::new(mv_proc::pointers::ProcessPointers::new(pid)));
        // The poller owns a launched child: it collects the exit status and
        // terminates the program when dropped.
        let poller = Poller::spawn(pid, cfg, child.0.take(), tx.clone());
        Ok(Collectors {
            tx: Some(tx),
            collected: Some(collected),
            sequencer,
            focus,
            walker,
            pointers,
            residency,
            access,
            sharing,
            poller: Some(poller),
            agent_reader,
            tracer,
        })
    }

    fn sender(&self) -> mpsc::SyncSender<Message> {
        self.tx.clone().expect("present until stopped")
    }

    /// Stops every collector, which drops the last senders: the sequencer
    /// releases what it holds and stops, which in turn lets a recorder
    /// write its index and footer.
    fn stop(mut self) {
        self.tx.take();
        drop(self.walker.take());
        drop(self.access.take());
        drop(self.sharing.take());
        drop(self.residency.take());
        drop(self.poller.take());
        // The program is gone now: the agent's rings are read one last time.
        drop(self.agent_reader.take());
        drop(self.tracer.take());
        let _ = self.sequencer.join();
    }
}

/// Runs the interface on the collectors of `pid`, records the session if
/// asked (or into a temporary rewind buffer), and stops everything when the
/// user quits.
fn watch(pid: u32, poll: &PollArgs, mut target: TargetSummary, launch: Option<Launch>) -> Result<()> {
    let mut c = Collectors::start(pid, poll, &mut target, launch)?;
    let collected = c.collected.take().expect("not taken yet");
    let record_path = match (&poll.record, poll.no_dvr) {
        (Some(path), _) => Some((path.clone(), true)),
        (None, false) => Some((rewind_path(pid), false)),
        (None, true) => None,
    };
    let mut app = App::new(target.clone())
        .with_clock(monotonic_ns)
        .with_focus(c.focus.clone())
        .with_memory(Box::new(ProcessMemory::new(pid)));
    let (rx, recorder) =
        start_recording(&target, record_path.as_ref(), poll.rewind_limit, collected, &mut app, c.sender())?;
    if let Some(w) = &c.walker {
        app = app.with_heap_walker(w.requester());
    }
    if let Some(p) = &c.pointers {
        app = app.with_pointer_scanner(p.clone());
    }
    let result = mv_tui::run(app, rx);
    c.stop();
    finish_recording(recorder, record_path);
    result
}

/// Records the stream `collected` into `record`, `(path, kept)`, if any,
/// and gives the interface what it needs to move through time and set
/// marks. Returns what the interface reads, and the recorder.
fn start_recording(
    target: &TargetSummary,
    record: Option<&(PathBuf, bool)>,
    rewind_size: Option<u64>,
    collected: mpsc::Receiver<Message>,
    app: &mut App,
    marks: mpsc::SyncSender<Message>,
) -> Result<(mpsc::Receiver<Message>, Option<Recorder>)> {
    let Some((path, kept)) = record else {
        *app = std::mem::replace(app, App::new(target.clone())).with_marks(marks);
        return Ok((collected, None));
    };
    let (to_ui, rx) = mv_core::pipeline();
    // The recording belongs to the user mviewer works for. The temporary
    // rewind buffer, whose name mviewer chose, may be in a directory that
    // user can write while mviewer runs as root: nothing that already
    // exists there is opened. It is capped; a recording asked for with
    // --record is not.
    let owner = invoking_user();
    let cfg = WriterConfig { exclusive: !*kept, owner, ..WriterConfig::default() };
    // SAFETY: geteuid has no preconditions.
    let uid = owner.map_or_else(|| unsafe { libc::geteuid() }, |(uid, _)| uid);
    let limit = (!*kept).then(|| rewind_limit(path, uid, rewind_size));
    let recorder = Recorder::spawn(path, &recording_header(target), cfg, collected, to_ui, limit)
        .with_context(|| format!("starting the recording at {}", path.display()))?;
    let player = Player::new(Reader::open_live(path, recorder.index())?);
    let info = RecordingInfo { path: path.clone(), stats: recorder.stats(), kept: *kept };
    *app = std::mem::replace(app, App::new(target.clone())).with_recording(player, info, marks);
    Ok((rx, Some(recorder)))
}

/// Finishes a recording once the stream has ended: says where a kept one
/// is, and deletes a temporary rewind buffer.
fn finish_recording(recorder: Option<Recorder>, record: Option<(PathBuf, bool)>) {
    let (Some(recorder), Some((path, kept))) = (recorder, record) else { return };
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

/// The preload agent's part of `mviewer doctor`: whether it is built in, and
/// whether it starts inside a program.
fn agent_checks() -> (String, Vec<doctor::Check>) {
    use doctor::{Check, Status};
    let title = "Preload agent for `mviewer run`".to_string();
    if !mv_trace::agent::built_in() {
        let detail = "built without it (its build failed; see the build warnings)".into();
        return (title, vec![Check { label: "agent built in".into(), status: Status::No, detail }]);
    }
    let check = match mv_trace::agent::self_test() {
        Ok(detail) => Check { label: "agent starts".into(), status: Status::Yes, detail },
        Err(e) => Check { label: "agent starts".into(), status: Status::No, detail: format!("{e:#}") },
    };
    (title, vec![check])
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
    launch::raise_open_files_limit();
    remove_stale_rewind_files();
    match cli.command {
        Command::Attach { pid, poll } => {
            poll.config()?;
            let info = target::inspect(pid)?;
            watch(pid, &poll, summary(&info, false), None)
        }
        Command::Run { output, poll, launch, command } => {
            poll.config()?;
            let held = prepare_launch(&command, output.as_deref(), &poll, &launch)?;
            let pid = held.held.pid();
            // The program has not executed yet, so /proc still shows a copy
            // of mviewer: describe it from the command line.
            let name = Path::new(&command[0]).file_name().unwrap_or(&command[0]).to_string_lossy().into_owned();
            let target = TargetSummary {
                pid,
                name,
                cmdline: command.iter().map(|a| a.to_string_lossy()).collect::<Vec<_>>().join(" "),
                launched: true,
                residency: String::new(),
                events: String::new(),
            };
            watch(pid, &poll, target, Some(held))
        }
        Command::Serve { pid, socket, poll } => {
            poll.config()?;
            if poll.record.is_some() {
                bail!("--record belongs to `mviewer view`, which records what it shows");
            }
            let info = target::inspect(pid)?;
            remote::serve(pid, &poll, summary(&info, false), socket)
        }
        Command::View { socket, no_dvr, rewind_limit } => remote::view(&socket, no_dvr, rewind_limit),
        Command::Replay { file } => replay(&file),
        Command::Export { file, format, at, output } => export(&file, format, at, output),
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
