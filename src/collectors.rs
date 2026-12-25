//! What starts and feeds a live session: attaching (the agent loaded, eBPF started),
//! launching a program, the collectors, and watching a process.

use std::ffi::OsString;
use std::path::Path;
use std::sync::{Arc, OnceLock, mpsc};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use mlv_core::computer::Board;
use mlv_core::focus::Focus;
use mlv_core::ledger::UNTRACED;
use mlv_core::python::ALL_OBJECTS;
use mlv_core::{Message, Vma};
use mlv_proc::computer::{ComputerReader, Whose};
use mlv_proc::{Poller, ProcessMemory, ResidencyConfig, ResidencyWatcher, SharedMaps, launch, target};
use mlv_trace::operators::ProbeNew;
use mlv_tui::{App, TargetSummary};

use crate::cli::{Alloc, AllocVia, DEFAULT_FRAMES, LaunchArgs, OnFull, PollArgs, SessionArgs, Unwind, Via};
use crate::family::{Family, Feed};
use crate::follow::Follower;
use crate::left_running::Descendants;
use crate::monotonic_ns;
use crate::python;
use crate::record::{finish_recording, record_path, start_recording, stopped_by};
use crate::rewind::{Buffers, RewindSize, invoking_user};
use crate::run_as::{self, Lent, Person};
use crate::signals;

pub(super) fn summary(info: &target::TargetInfo, launched: bool) -> TargetSummary {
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
        boot: boot_id(),
    }
}

/// `app`, which offers to color the map by recent writes and by recent accesses only
/// as far as this machine's kernel tells memlive of them, and says in Help what else it
/// does not tell.
pub(crate) fn with_heat_of_this_kernel(mut app: App) -> App {
    // SAFETY: geteuid has no preconditions.
    app.untold_skips = unsafe { libc::geteuid() } == 0 && !mlv_trace::skips::are_counted();
    app.with_heat(mlv_proc::pagemap::soft_dirty_supported(), mlv_proc::idle::supported())
}

/// This machine's page size, for the header of recordings.
fn page_size() -> u64 {
    // SAFETY: sysconf has no preconditions.
    u64::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).unwrap_or(0)
}

/// The boot of this machine, as its kernel names it, for the same; empty where
/// it does not say.
fn boot_id() -> String {
    let id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap_or_default();
    id.trim().to_string()
}

/// While eBPF reports every change, /proc snapshots only fill in what
/// events cannot know (file names of mappings whose descriptor was already
/// closed, mappings made by the kernel itself at exec, stack growth) and
/// correct anything missed. Every 2 s is enough for that: reading the maps
/// of a program with 20 000 mappings takes 20 ms.
const RECONCILE_INTERVAL: Duration = Duration::from_secs(2);

/// How long the session of a child that had ended when memlive came to
/// follow it waits before it sends the child's end (see
/// [`Collectors::traced_only`]), stamped when memlive found the child gone.
/// The readers of its parent's tracer and agent may still hold records of
/// the child: the eBPF reader collects every 10 ms, later with a backlog. A
/// record that reaches the sequencer after the end has gone on is applied
/// after it, out of order.
const ENDED_GRACE: Duration = Duration::from_millis(250);

/// The end of child `pid`, which had ended when memlive came to follow it
/// and was found gone at `gone`: why its session holds only what was traced,
/// then the end, how it ended unknown (see [`Collectors::traced_only`]).
fn traced_only_end(pid: u32, gone: u64) -> Message {
    let why = format!(
        "process {pid} ended before memlive could follow it. This session only shows what memlive traced since the \
         fork. It does not show what only /proc tells: mappings that the kernel made itself (for example in an \
         exec), which pages were in RAM, and how the process ended. Its end is shown at the time when memlive \
         noticed it"
    );
    Message::Events(vec![
        mlv_core::Event::warning(gone, mlv_core::Collector::Setup, why),
        mlv_core::Event::new(gone, mlv_core::Source::Launcher, mlv_core::Body::Exit(Default::default())),
    ])
}

/// Why there is no leak scan at the exit of a program the agent is not in.
const UPROBES_HOLD_NOTHING: &str = "memlive traced the allocations with uprobes, and only the agent can stop a \
                                    program at its exit";

/// Said when the agent traces the allocations and `--alloc state` was given: the
/// table of live blocks that it reads is eBPF's.
const STATE_WITH_THE_AGENT: &str = "--alloc state needs eBPF (root), so the agent reports every call instead";

/// Said when the agent traces the allocations and `--min-alloc` was given:
/// only uprobes leave the small ones out.
const MIN_ALLOC_WITH_THE_AGENT: &str = "--min-alloc does not work with the agent, which reports every call. It only works with uprobes, and with \
     `memlive record --level filtered`";

/// Sends `msg`, what the collectors say as they start, without waiting for
/// room in the pipeline. Nothing reads the pipeline until they have started,
/// and the readers started first may have filled it already: the agent's
/// reader sends hundreds of messages a second for a program that allocates
/// at a steady pace. Waiting, memlive would never start, and the program
/// would wait for room in the agent's rings. Where there is no room, a
/// thread of its own waits for it. An event keeps its time, by which the
/// sequencer puts it in its place.
fn send_unblocked(tx: &mpsc::SyncSender<Message>, msg: Message) {
    if let Err(mpsc::TrySendError::Full(msg)) = tx.try_send(msg) {
        let tx = tx.clone();
        let _ = std::thread::Builder::new().name("mlv-setup".into()).spawn(move || tx.send(msg));
    }
}

/// Whether memlive can trace a program's allocations with uprobes: as root, and
/// where eBPF may run.
fn uprobes_work(poll: &PollArgs) -> bool {
    // SAFETY: geteuid has no preconditions.
    let root = unsafe { libc::geteuid() } == 0;
    root && poll.via != Via::Poll && mlv_trace::unusable().is_none()
}

/// Loads the preload agent into running process `pid` when attaching as
/// root. It is not loaded when:
///
/// - allocations are not traced (`--alloc off`), uprobes were asked for, or
///   `--alloc state` keeps the live blocks, which eBPF reads;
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
fn inject_agent(pid: u32, poll: &PollArgs, tx: &mpsc::SyncSender<Message>) -> (Option<mlv_trace::agent::Agent>, bool) {
    let warn = |text: String| send_unblocked(tx, Message::warning(monotonic_ns(), mlv_core::Collector::Setup, text));
    // SAFETY: geteuid has no preconditions.
    let root = unsafe { libc::geteuid() } == 0;
    // What neither the agent nor uprobes would see, whichever traces the
    // program.
    let exe = mlv_proc::target::memory_file(pid, "exe");
    let linked = (root && poll.alloc != Alloc::Off).then(|| mlv_trace::linked_allocators(&exe.to_string_lossy()));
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
        let as_root = "memlive can only load the agent into a running program as root (use sudo)";
        let why = mlv_trace::nothing_to_trace(&exe.to_string_lossy()).or(asked.then_some(as_root));
        if let Some(why) = why {
            warn(format!("{UNTRACED}: {why}"));
        }
        return (None, asked);
    }
    // What traces the allocations otherwise.
    let uprobes = uprobes_work(poll);
    if poll.alloc == Alloc::State {
        if !uprobes {
            warn(STATE_WITH_THE_AGENT.into());
        } else {
            if asked {
                warn("memlive does not use the agent, because --alloc state only works with eBPF".into());
            }
            return (None, false);
        }
    }
    let instead = if uprobes { "it traces the allocations with uprobes" } else { UNTRACED };
    let not_loaded =
        |why: &str| warn(format!("memlive could not load the agent into the program ({why}), so {instead}"));
    if let Some(why) = injection_blocker(pid) {
        if asked {
            not_loaded(why);
        }
        return (None, asked);
    }
    // An allocator linked into the program, which its code calls directly
    // (Rust's allocator crates): the agent sees none of its calls, which
    // uprobes on its functions see. Such a program is traced with uprobes, as
    // `run` traces it. Asked for by name, or where uprobes do not work, the
    // agent is loaded all the same, and memlive says what it misses.
    if let Some(linked) = &linked
        && !linked.probed.is_empty()
    {
        if !asked && uprobes {
            return (None, false);
        }
        warn(linked_untraced(&linked.probed));
    }
    // Stacks are walked with the call frame information.
    let cfg =
        mlv_trace::agent::AgentConfig { max_frames: poll.frames, exit_scan: !poll.no_leak_scan, ..Default::default() };
    // A program under a seccomp filter is refused, the agent asked for by name
    // or not: the filter could kill the program.
    match mlv_trace::agent::Agent::inject(pid, &cfg) {
        Ok(agent) => {
            if poll.min_alloc.is_some() {
                warn(MIN_ALLOC_WITH_THE_AGENT.into());
            }
            return (Some(agent), false);
        }
        // Killed meanwhile, as its threads stood stopped: why the loading
        // failed then says nothing of the program.
        Err(_) if mlv_proc::target::is_ending(pid) => {
            warn("the program ended while memlive was loading the agent into it".into())
        }
        Err(e) => not_loaded(&format!("{e:#}")),
    }
    // Said above: what traces the allocations, or that the program ended.
    (None, true)
}

/// Why the preload agent cannot be loaded into running process `pid`, if
/// it cannot.
fn injection_blocker(pid: u32) -> Option<&'static str> {
    if !mlv_trace::agent::built_in() {
        return Some("this memlive was built without the agent");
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
        Some("it uses the C library musl, but the agent only works with glibc")
    } else if mlv_trace::agent::defines_malloc(pid) {
        Some(mlv_trace::agent::OWN_MALLOC)
    } else {
        None
    }
}

/// What traces the allocations of running program `pid` when memlive
/// attaches to it as root with the default options, and why: the choice
/// [`inject_agent`] makes, told without making it (`memlive doctor PID`).
pub(super) enum AttachPath {
    /// The preload agent, loaded into the program.
    Agent,
    /// eBPF uprobes on the allocator's functions, for the reason given.
    /// `started`: the agent would trace the program if memlive started it.
    Uprobes { why: String, started: bool },
    /// Nothing, for the reason given.
    Untraced(String),
    /// Nothing, however memlive watches the program, for the reason given.
    Nothing(&'static str),
}

pub(super) fn attach_path(pid: u32) -> AttachPath {
    // What the agent cannot trace, uprobes do, where they work.
    let instead = |why: String, started: bool| match mlv_trace::uprobes_blocker(pid) {
        None => AttachPath::Uprobes { why, started },
        Some(no) => AttachPath::Untraced(format!("{why}. memlive cannot use uprobes either: {no}")),
    };
    let exe = mlv_proc::target::memory_file(pid, "exe");
    if let Some(why) = mlv_trace::nothing_to_trace(&exe.to_string_lossy()) {
        return AttachPath::Nothing(why);
    }
    if let Some(why) = injection_blocker(pid) {
        return instead(format!("memlive cannot load the agent, because {why}"), false);
    }
    let linked = mlv_trace::linked_allocators(&exe.to_string_lossy());
    if !linked.probed.is_empty() && mlv_trace::unusable().is_none() {
        let (names, it) = (linked.probed.join(" and "), if linked.probed.len() == 1 { "it" } else { "them" });
        let why = format!(
            "the program has {names} linked into it (probably by a Rust crate) and calls {it} directly, but the \
             agent only sees calls to malloc"
        );
        return instead(why, false);
    }
    if let Some(why) = mlv_trace::agent::load_blocker(pid) {
        return instead(format!("memlive cannot load the agent, because {why}"), true);
    }
    AttachPath::Agent
}

/// What neither the agent nor uprobes traces of a program: an allocator linked
/// into it whose functions no symbol names, or any, when its file could not be
/// searched for one.
fn linked_unseen(linked: &mlv_trace::Linked) -> Vec<String> {
    let mut texts = Vec::new();
    if !linked.unnamed.is_empty() {
        let it = if linked.unnamed.len() == 1 { "it" } else { "them" };
        texts.push(format!(
            "the allocations of {} are not traced. The program has {it} linked in (probably by a Rust crate) and \
             calls {it} directly, but the agent only sees calls to malloc. Uprobes don't work either, because the \
             program's file has no symbol table (it was stripped)",
            linked.unnamed.join(" and ")
        ));
    }
    if let Some(why) = &linked.unread {
        texts.push(format!(
            "memlive could not check whether the program has its own allocator linked in ({why}). If it has one, for \
             example from a Rust crate, its allocations are not traced"
        ));
    }
    texts
}

/// What the agent does not trace of a program that has allocators linked
/// into it.
fn linked_untraced(linked: &[&str]) -> String {
    let it = if linked.len() == 1 { "it" } else { "them" };
    format!(
        "the allocations of {} are not traced. The program has {it} linked in (probably by a Rust crate) and calls \
         {it} directly, but the agent only sees calls to malloc. To trace these allocations too, run memlive as \
         root: it then uses uprobes",
        linked.join(" and ")
    )
}

/// Starts eBPF tracing if `via` asks for it and it is possible. Returns the
/// tracer, or why it is not used (for the header). For a launched program,
/// which has not started yet, allocations are left to the agent if it is
/// used, and the allocator of a static executable is probed in the file.
/// As root, says when nothing traces the allocations, unless `told`: the
/// agent not loaded into a running program said what traces them.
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
    let warn = |text: String| send_unblocked(tx, Message::warning(monotonic_ns(), mlv_core::Collector::Setup, text));
    let because = |why: &str| {
        let program = launch.and_then(|l| l.program.clone());
        let program = program.unwrap_or_else(|| target::memory_file(pid, "exe").to_string_lossy().into_owned());
        warn(format!("{UNTRACED}: {}", mlv_trace::nothing_to_trace(&program).unwrap_or(why)));
    };
    // Without eBPF at all, as root. An agent not loaded said so already, with
    // what traces the allocations then; without root the header says why.
    let untraced = |why: &str| {
        if root && !agent && !told && poll.alloc != Alloc::Off {
            because(why);
        }
    };
    match via {
        Via::Poll => {
            untraced("memlive needs eBPF for this, and --via poll turns it off");
            return Ok((None, String::new()));
        }
        Via::Auto if !root => return Ok((None, "eBPF needs root".into())),
        Via::Auto => {
            if let Some(why) = mlv_trace::unusable() {
                untraced(&format!("memlive needs eBPF for this, but {why}"));
                let short =
                    if mlv_trace::built_in() { "no eBPF in a container or WSL 2" } else { "built without eBPF" };
                return Ok((None, short.into()));
            }
        }
        Via::Ebpf => {}
    }
    // Uprobes that are asked for by name go on C++'s operators new too, also where that
    // can harm the program.
    let probe_new = if poll.alloc_via == AllocVia::Uprobes { ProbeNew::Always } else { ProbeNew::IfHarmless };
    let cfg = mlv_trace::TraceConfig {
        alloc: match poll.alloc {
            _ if agent => mlv_trace::AllocMode::Off,
            Alloc::Events => mlv_trace::AllocMode::Events,
            Alloc::State => mlv_trace::AllocMode::State,
            Alloc::Off => mlv_trace::AllocMode::Off,
        },
        min_alloc: poll.min_alloc.unwrap_or(0),
        allocator_objects: launch.map(|l| l.allocator_objects.clone()).unwrap_or_default(),
        code_to_map: launch.map(|l| l.code_to_map.clone()).unwrap_or_default(),
        program: launch.and_then(|l| l.program.clone()),
        from_start: launch.is_some(),
        agent_allocs: injected,
        probe_new,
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
                because(why);
            }
            if t.allocator.is_ok() && poll.alloc != Alloc::Off && !agent && poll.frames != DEFAULT_FRAMES {
                let kept = if poll.alloc == Alloc::State { 8 } else { 16 };
                warn(format!(
                    "--frames only works with the agent. With uprobes, memlive keeps {kept} frames of each call \
                     stack, and marks the stacks that were cut off"
                ));
            }
            if !t.missing.is_empty() {
                warn(format!("eBPF: some details are not available: {}", t.missing.join("; ")));
            }
            Ok((Some(t), String::new()))
        }
        Err(e) if via == Via::Auto => {
            // The fall back is a warning, not a loss: each poll reads the
            // address space whole.
            warn(format!("eBPF is not available, so memlive reads /proc instead: {e:#}"));
            // Uprobes included, which an agent not loaded counted on.
            if poll.alloc != Alloc::Off && !agent {
                because("eBPF is not available");
            }
            Ok((None, "eBPF failed, see `memlive doctor`".into()))
        }
        Err(e) => Err(e),
    }
}

/// A launched program, terminated if memlive fails before the poller (which
/// then owns it) starts.
struct ChildGuard(Option<std::process::Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(child) = &mut self.0 {
            launch::terminate(child);
        }
    }
}

/// A program started by `memlive run`, held before it executes, with what
/// will trace it.
pub(super) struct Launch {
    pub(super) held: launch::Held,
    /// The preload agent, when it traces the allocations.
    agent: Option<mlv_trace::agent::Agent>,
    /// For uprobes: the files whose allocator is probed before the program
    /// runs (its C library and malloc libraries, or a static executable).
    allocator_objects: Vec<String>,
    /// For uprobes: the files whose code it will map, its own and its libraries.
    code_to_map: Vec<String>,
    /// For uprobes: the program's file, for the allocators linked into it.
    program: Option<String>,
    /// Whether it is a 32-bit program, which nothing traces.
    of_32_bits: bool,
    /// Things the user should know about how the program is traced.
    pub(super) notes: Vec<String>,
    /// Python programs ask malloc for every object (see [`python`]).
    python_objects: bool,
    /// As whom the program runs, if not as memlive.
    pub(super) person: Option<Person>,
    /// The terminal that the program runs in, if it was root's.
    lent: Option<Lent>,
    /// Called right before the program runs (see [`BeforeItRuns`]).
    pub(super) before_it_runs: Option<BeforeItRuns>,
}

/// What a mode does right before its program runs, given how memlive collects
/// from it ([`TargetSummary::events`]): what it prints then comes before anything
/// that the program prints. False has the program never run (see [`NeverRan`]).
pub(super) type BeforeItRuns = Box<dyn FnOnce(&str) -> bool>;

/// The error of [`Collectors::start`] when the program that memlive held was not to
/// run any more.
#[derive(Debug)]
pub(super) struct NeverRan;

impl std::fmt::Display for NeverRan {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("the program was never started")
    }
}

impl std::error::Error for NeverRan {}

impl Launch {
    /// Why the preload agent does not trace the program, if it does not.
    pub(super) fn without_agent(&self) -> Option<String> {
        self.agent.is_none().then(|| self.notes.join("; "))
    }
}

/// The header's description of a program memlive started, `pid`. It has
/// not executed yet, so /proc still shows a copy of memlive: it is
/// described from its command line.
pub(super) fn launched_summary(pid: u32, command: &[OsString]) -> TargetSummary {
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
        boot: boot_id(),
    }
}

/// Where a launched program's input and output go.
#[derive(Clone, Copy, Debug)]
pub(super) enum ProgramIo<'a> {
    /// Away from the terminal, which the interface owns: input from
    /// /dev/null, output appended to the file or discarded.
    Away(Option<&'a Path>),
    /// What memlive was started with, as if the shell had started the program:
    /// its terminal, or the shell's pipes and files. For `memlive serve`, whose
    /// interface runs elsewhere, and for `memlive record`, which has none. The
    /// output is appended to the file instead, if one is given.
    Own(Option<&'a Path>),
    /// Input from this pipe, output discarded: the program of `memlive demo`,
    /// which reads from it what it is asked to do.
    Asked(&'a std::io::PipeReader),
}

/// Prepares `memlive run`: decides how the allocations will be traced,
/// then forks the program and holds it before it executes.
pub(super) fn prepare_launch(
    command: &[OsString],
    io: ProgramIo,
    poll: &PollArgs,
    args: &LaunchArgs,
) -> Result<Launch> {
    let (program, rest) = command.split_first().context("there is no program to start")?;
    let person = Person::for_a_program(args.as_root)?;
    let user = person.as_ref().map(|person| &person.identity);
    let path = run_as::resolve(program, person.as_ref())?;
    let file = launch::inspect_program(&path).ok();
    // SAFETY: geteuid has no preconditions.
    let root = unsafe { libc::geteuid() } == 0;
    // The libraries its loader will map: asked only of glibc's loader, and
    // not for a setuid program or one with file capabilities, since another
    // loader, or glibc's in secure mode, would run the program.
    let library = mlv_trace::agent::library_on_disk();
    let (mut objects, lacks) = match &file {
        Some(f) if f.dynamic && !f.privileged && f.glibc_loader() => {
            launch::loaded_with(&path, library.as_deref(), user)
        }
        _ => Default::default(),
    };
    // The agent's library is one of them, or the program may not open it: a
    // profile of AppArmor forbids that. It gets a descriptor then.
    let all = objects.len();
    objects.retain(|(_, object)| Some(object) != library.as_ref());
    let library_inherited = all > 0 && objects.len() == all;
    // A dynamic loader other than glibc's (musl's, say) takes no agent,
    // built for glibc: preloaded, it would keep the program from starting. So would
    // glibc's, if the program brings one that is too old for the agent.
    let of_32_bits = file.as_ref().is_some_and(|f| f.of_32_bits);
    let loader_blocker: Option<String> = match &file {
        _ if of_32_bits => None,
        _ if lacks.is_some() => lacks.map(|lacks| format!("the agent needs {lacks}")),
        Some(f) if f.dynamic && !f.privileged && !f.glibc_loader() => Some(match (&f.loader, f.script) {
            (Some(loader), _) => {
                format!(
                    "the agent only works with glibc, but the program uses another dynamic loader, {}",
                    loader.display()
                )
            }
            (None, true) => {
                "the interpreter in the #! line of the script is statically linked, or memlive could not read it".into()
            }
            (None, false) => "memlive could not read the program's dynamic loader".into(),
        }),
        _ => None,
    };
    let mut notes = Vec::new();
    // Why the agent cannot work for this program, if it cannot.
    let agent_blocker: Option<String> = match &file {
        _ if of_32_bits => Some(mlv_trace::OF_32_BITS.into()),
        _ if !mlv_trace::agent::built_in() => Some("this memlive was built without the agent".into()),
        None => None,
        Some(f) if !f.dynamic => Some("the program is statically linked, so it cannot load the agent".into()),
        // Measured with glibc 2.43: a user without the program's file
        // capabilities runs it in the loader's secure mode, which ignores
        // LD_PRELOAD without a word.
        Some(f) if f.capabilities => Some(
            "the program has file capabilities (setcap), so the loader ignores LD_PRELOAD for users who don't have \
             them"
                .into(),
        ),
        Some(f) if f.privileged => Some("the program is setuid or setgid, so the loader ignores LD_PRELOAD".into()),
        Some(_) if loader_blocker.is_some() => loader_blocker.clone(),
        // A malloc library the agent follows; a malloc the program defines
        // itself is bound before any preloaded library.
        Some(_) if mlv_trace::defines_malloc(&path.to_string_lossy()) => {
            Some("the program has its own malloc, which the loader uses instead of a preloaded one".into())
        }
        Some(_) => objects
            .iter()
            .find_map(|(_, p)| mlv_trace::sanitizer(&p.to_string_lossy()))
            .map(|name| format!("the program was built with {name}, which does not work with a preloaded library")),
    };
    // Allocators linked into the program, which its code calls directly
    // (Rust's allocator crates): the agent sees none of their calls, so as root
    // uprobes trace the program instead, and without root memlive says what is
    // not traced. A script's are its interpreter's.
    let linked = match &file {
        Some(f) if !f.privileged && !f.script && !of_32_bits => mlv_trace::linked_allocators(&path.to_string_lossy()),
        _ => mlv_trace::Linked::default(),
    };
    let uprobes = uprobes_work(poll) && !of_32_bits;
    let use_agent = poll.alloc != Alloc::Off
        && match poll.alloc_via {
            AllocVia::Agent => match agent_blocker {
                Some(why) => bail!("memlive cannot use the agent: {why}"),
                None => true,
            },
            AllocVia::Uprobes => false,
            // State mode exists only in eBPF.
            AllocVia::Auto => {
                agent_blocker.is_none() && !(uprobes && (poll.alloc == Alloc::State || !linked.probed.is_empty()))
            }
        };
    if of_32_bits {
        if poll.alloc != Alloc::Off {
            notes.push(format!("{UNTRACED}: {}", mlv_trace::OF_32_BITS));
        }
    } else if use_agent {
        if !linked.probed.is_empty() {
            notes.push(linked_untraced(&linked.probed));
        }
        notes.extend(linked_unseen(&linked));
        if poll.alloc == Alloc::State {
            notes.push(STATE_WITH_THE_AGENT.into());
        }
        if poll.min_alloc.is_some() {
            notes.push(MIN_ALLOC_WITH_THE_AGENT.into());
        }
    } else if let Some(why) = loader_blocker.as_deref().filter(|_| poll.alloc_via == AllocVia::Auto) {
        // Said whatever traces the allocations instead.
        match (root, poll.alloc) {
            (_, Alloc::Off) => {}
            (true, Alloc::Events) if uprobes => {
                notes.push(format!("memlive uses uprobes instead of the agent to trace allocations: {why}"))
            }
            (true, _) => {}
            (false, _) => notes.push(format!("{UNTRACED}: {why}, and uprobes need root")),
        }
    } else if poll.alloc != Alloc::Off && !root {
        let why = agent_blocker.as_deref().unwrap_or("you chose --alloc-via uprobes");
        notes.push(match mlv_trace::nothing_to_trace(&path.to_string_lossy()) {
            Some(why) => format!("{UNTRACED}: {why}"),
            None => format!("{UNTRACED}: {why}, and uprobes need root"),
        });
    } else if poll.alloc != Alloc::Off {
        notes.extend(linked_unseen(&linked));
    }
    // Why eBPF does not trace them either is said once collection starts.
    if root
        && !uprobes
        && !of_32_bits
        && poll.alloc != Alloc::Off
        && let Some(why) = &agent_blocker
    {
        notes.push(format!("memlive cannot use the agent: {why}"));
    }
    let agent = if use_agent {
        let cfg = mlv_trace::agent::AgentConfig {
            drop_when_full: args.on_full == OnFull::Drop,
            unwind: args.unwind == Unwind::Auto,
            free_stacks: !args.no_free_stacks,
            max_frames: poll.frames,
            exit_scan: !poll.no_leak_scan,
            library_inherited,
            user: user.cloned(),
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
        Some(f) if !use_agent && uprobes && poll.alloc != Alloc::Off && !f.privileged => {
            let name = |p: &Path| p.to_string_lossy().into_owned();
            let mut files: Vec<String> =
                objects.iter().map(|(_, p)| name(p)).filter(|p| mlv_trace::is_malloc_library(p)).collect();
            files.extend(objects.iter().find(|(n, _)| n.starts_with("libc.so")).map(|(_, p)| name(p)));
            files
        }
        _ => Vec::new(),
    };
    let files = std::iter::once(&path).chain(objects.iter().map(|(_, object)| object));
    let code_to_map = files.map(|p| p.to_string_lossy().into_owned()).collect();
    // Allocators linked into the program are probed in its file, which
    // /proc does not show as the program's until it has executed.
    let program_file = (!use_agent).then(|| path.to_string_lossy().into_owned());
    // Appended to, if it is a file of the user's, or written as it is if it is a
    // terminal, /dev/null or a named pipe the user may write.
    let opened = |output: Option<&Path>| {
        output
            .map(|path| mlv_format::output::open_program_output(path, invoking_user()))
            .transpose()
            .context("cannot open the file for the program's output")
    };
    let mut cmd = match io {
        ProgramIo::Away(output) => launch::command(program, rest, opened(output)?)?,
        ProgramIo::Own(output) => {
            let mut cmd = launch::command_on_terminal(program, rest);
            if let Some(file) = opened(output)? {
                cmd.stdout(file.try_clone()?).stderr(file);
            }
            cmd
        }
        ProgramIo::Asked(input) => {
            let mut cmd = launch::command(program, rest, None)?;
            cmd.stdin(input.try_clone().context("cannot give the program its input")?);
            // On 64-bit ARM glibc's malloc asks for pages of 2 MiB for its
            // heap. The tour speaks of the pages of 4 KiB it has elsewhere.
            cmd.env("GLIBC_TUNABLES", "glibc.malloc.hugetlb=0");
            cmd
        }
    };
    let mut lent = None;
    if let Some(person) = &person {
        person.dress(&mut cmd);
        if let ProgramIo::Own(_) = io {
            lent = Lent::to(person);
        }
    }
    if args.python_objects
        && let Err(why) = python::show_objects(&mut cmd, &path)
    {
        notes.push(why.into());
    }
    let python_objects = python::shows_objects(&cmd);
    let mut inherit = Vec::new();
    if let Some(a) = &agent {
        cmd.envs(a.env());
        inherit = a.fds();
    }
    let held = launch::spawn_held_as(user.cloned(), cmd, inherit)
        .with_context(|| format!("cannot start {}", program.to_string_lossy()))?;
    if let Some(a) = &agent {
        a.set_target(held.pid());
    }
    let program = program_file;
    Ok(Launch {
        held,
        agent,
        allocator_objects,
        code_to_map,
        program,
        of_32_bits,
        notes,
        python_objects,
        person,
        lent,
        before_it_runs: None,
    })
}

/// Ends the program `launch` holds without letting it run, a signal having
/// asked memlive to leave while it prepared the program (see
/// `signals::asked_to_leave`): the program reads the end of its hold and
/// exits before it executes. Says so, and in the log of `--log` with why,
/// as `stopped_by` keeps it for a session that started.
pub(super) fn cancel_launch(launch: Launch, command: &[OsString], log: Option<&Path>) -> Result<()> {
    let pid = launch.held.pid();
    let name = launched_summary(pid, command).name;
    drop(launch);
    say_it_never_ran(pid, &name, log)
}

/// Says that a signal came before the program `name`, held as `pid`, was started.
pub(super) fn say_it_never_ran(pid: u32, name: &str, log: Option<&Path>) -> Result<()> {
    let said = format!("interrupted before {name} was started");
    say!("{}", mlv_core::text::printable(&said));
    if let Some(log) = crate::cli::message_log(log)? {
        let interface = mlv_core::Collector::Interface;
        let note = mlv_core::Event::warning(monotonic_ns(), interface, said.as_str());
        log.write(&note, pid, name, &format!("warning: {}: {said}", interface.describe()));
        if let Some(why) = signals::stopped_by(false) {
            log.write(&note, pid, name, &format!("warning: {}: {why}", interface.describe()));
        }
    }
    Ok(())
}

/// The collectors of a session, from the program to the sequencer, and
/// what an interface, in this process or another (`memlive serve`), may ask
/// of them.
pub(super) struct Collectors {
    /// Into the sequencer: the collectors' channel, where marks go too.
    tx: Option<mpsc::SyncSender<Message>>,
    /// The sequencer's output, in timestamp order, for whoever consumes it.
    pub(super) collected: Option<mpsc::Receiver<Message>>,
    sequencer: std::thread::JoinHandle<()>,
    /// What the interface shows, for the residency scanner.
    pub(super) focus: Arc<Focus>,
    pub(super) walker: Option<mlv_proc::heapwalk::HeapWalker>,
    /// Copies ranges of memory at marks (`X`).
    pub(super) capturer: Option<mlv_proc::capture::Capturer>,
    pub(super) pointers: Option<Arc<mlv_proc::pointers::ProcessPointers>>,
    residency: Option<ResidencyWatcher>,
    access: Option<mlv_proc::idle::AccessWatcher>,
    sharing: Option<mlv_proc::sharing::SharingWatcher>,
    poller: Option<Poller>,
    agent_reader: Option<mlv_trace::agent::AgentReader>,
    tracer: Option<mlv_trace::Tracer>,
    /// A child followed from its fork: its stream belongs to the family,
    /// which forgets it when the collectors stop.
    family: Option<(Arc<Family>, u32)>,
    /// Only the sequencer runs, on what was traced of a child that had
    /// ended (see [`Collectors::traced_only`]).
    pub(super) traced_only: bool,
    /// Reads the RAM of the computer while the interface shows it.
    computer: Option<ComputerReader>,
    /// The program's pin, which guards its pid for as long as anything
    /// here may stop the program's threads (see `Pin::guard`).
    pub(super) pin: Option<Arc<mlv_proc::target::Pin>>,
    /// The terminal that the program runs in, given back when the collectors stop.
    _lent: Option<Lent>,
}

impl Collectors {
    /// Starts the collectors for `pid`. With `launch`, the program is held
    /// before it executes: tracing is set up first, then it is released.
    /// `descendant` says that memlive may stop and read the process without
    /// root, being its ancestor: a child of a launched program. With
    /// `family`, the tracer and the agent follow the target's children
    /// from their fork. A child followed so comes with its `feed`: its events,
    /// from its parent's tracer and agent, and the sequencer that orders them.
    /// Fills in how events and residency are collected in `target`.
    pub(super) fn start(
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
        // How the program ends: its pin, made while it runs, has the kernel
        // keep the status for memlive, of one memlive did not start, and of
        // one it started that another reaps, leaving `wait` nothing to give.
        let exit = Arc::new(match (&launch, &pin, &unpinned) {
            (Some(_), pin, _) => mlv_proc::exit::ExitWatch::launched(pid, pin.clone()),
            (None, Some(pin), _) => mlv_proc::exit::ExitWatch::attached(pin.clone()),
            (None, None, why) => mlv_proc::exit::ExitWatch::unpinned(
                pid,
                why.as_ref().unwrap_or(&std::io::Error::from_raw_os_error(libc::ESRCH)),
            ),
        });
        cfg.exit = Some(exit.clone());
        let fed = feed.as_ref().map(|f| (f.ebpf, f.agent));
        let maps = Arc::new(SharedMaps::default());
        // Collectors send into `tx`. The sequencer puts their events into
        // one timestamp order and sends them on to `collected`.
        let (tx, collected, sequencer) = match feed {
            Some(f) => {
                // The child's reconciler starts from what it inherited.
                let (sorted_tx, collected) = mlv_core::pipeline();
                let reconciler = f.seed.map(mlv_core::reconcile::Reconciler::with_shadow).unwrap_or_default();
                let window = mlv_core::sequencer::window_ns();
                let (sequencer, _) =
                    mlv_proc::sequencer::spawn_from(f.events, sorted_tx, window, reconciler, maps.clone());
                (f.tx, collected, sequencer)
            }
            None => {
                let (tx, unsorted) = mlv_core::pipeline();
                let (sorted_tx, collected) = mlv_core::pipeline();
                let window = mlv_core::sequencer::window_ns();
                let reconciler = mlv_core::reconcile::Reconciler::default();
                let (sequencer, _) =
                    mlv_proc::sequencer::spawn_from(unsorted, sorted_tx, window, reconciler, maps.clone());
                (tx, collected, sequencer)
            }
        };
        // Without a pidfd (Linux before 5.3), nothing knows the program from
        // a process given its pid once it has ended.
        if let Some(e) = unpinned {
            let text = format!(
                "pidfd_open failed ({e}). If the program ends and another process gets the same process ID, memlive \
                 can confuse the two"
            );
            send_unblocked(&tx, Message::warning(monotonic_ns(), mlv_core::Collector::Setup, text));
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
        //
        // Nothing is loaded into a 32-bit program, and nothing traces or stops it:
        // its registers, its stacks and its heap are not as memlive reads them.
        let of_32_bits = launch.as_ref().map_or_else(|| mlv_proc::mapped::runs_32_bits(pid), |l| l.of_32_bits);
        if of_32_bits && launch.is_none() && fed.is_none() && poll.alloc != Alloc::Off {
            let text = format!("{UNTRACED}: {}", mlv_trace::OF_32_BITS);
            send_unblocked(&tx, Message::warning(monotonic_ns(), mlv_core::Collector::Setup, text));
        }
        let (injected, told) = match (&launch, fed, target.parent) {
            (None, None, None) if !of_32_bits => inject_agent(pid, poll, &tx),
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
            None if of_32_bits => (None, "32-bit program".into()),
            None => start_tracer(pid, poll, launch.as_ref(), agent_injected, told, &tx, family, &exit, pin.as_ref())?,
        };
        if let (Some(f), Some(t)) = (family, &tracer)
            && t.follows_forks
        {
            f.set_streaming();
            f.set_ebpf_failed(t.failed());
            f.set_pending_calls(t.pending_calls());
        }
        let mut sources: Vec<String> = Vec::new();
        // The rate polling takes over at, should the eBPF reader fail.
        let polling = cfg.interval;
        if let Some(t) = &tracer {
            cfg.interval = RECONCILE_INTERVAL;
            cfg.always_sync = true;
            cfg.pending = Some(t.pending_calls());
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
            sources.push(format!("{}, loaded into the program", python::traces("malloc", python::has_objects(pid))));
        }
        let mut lent = None;
        let held = match launch {
            Some(mut l) => {
                if let Some(agent) = l.agent.take() {
                    // Without eBPF, the agent also sees the program's own
                    // calls that change its address space.
                    if tracer.is_none() {
                        agent.report_mappings();
                    }
                    let what = if agent.reports_mappings() { "malloc, mmap" } else { "malloc" };
                    // With -f, the agent goes on in the program's children,
                    // followed from their fork.
                    if let Some(f) = family {
                        agent.follow_forks();
                        f.set_streaming();
                    }
                    let streams = family.map(|f| f.clone() as Arc<dyn mlv_trace::Streams>);
                    let reader = agent.with_pin(pin.clone()).start(pid, tx.clone(), monotonic_ns, streams)?;
                    // The programs that it executes, and its children execute,
                    // may not have the agent.
                    cfg.agent = Some(reader.presence());
                    if let Some(f) = family {
                        f.set_agent(reader.presence());
                    }
                    agent_reader = Some(reader);
                    sources.push(python::traces(what, l.python_objects));
                }
                for note in l.notes.drain(..) {
                    send_unblocked(&tx, Message::warning(monotonic_ns(), mlv_core::Collector::Setup, note));
                }
                lent = l.lent;
                Some((l.held, l.before_it_runs))
            }
            None => None,
        };
        if let Some((ebpf, agent)) = fed {
            cfg.agent = family.filter(|_| agent).and_then(|f| f.agent());
            if ebpf {
                cfg.interval = RECONCILE_INTERVAL;
                cfg.always_sync = true;
                cfg.pending = family.and_then(|f| f.pending_calls());
            }
            let by = match (ebpf, agent) {
                (true, true) => "eBPF + agent",
                (true, false) => "eBPF",
                _ => "agent",
            };
            let objects = if agent && python::has_objects(pid) { format!(", {ALL_OBJECTS}") } else { String::new() };
            sources.push(format!("{by} from the fork{objects}"));
        }
        // A child that the agent of its parent is not in.
        let alone = fed.is_none() && target.parent.is_some() && family.is_some_and(|f| f.streaming()) && !of_32_bits;
        if alone && tracer.is_none() && poll.alloc != Alloc::Off {
            let there =
                matches!(target::read_maps(pid), Ok(target::MapsRead::Live(v)) if v.iter().any(Vma::is_the_agents));
            let exe = target::memory_file(pid, "exe");
            let why = match injection_blocker(pid) {
                // Nobody watched the child, for one.
                _ if there => {
                    "memlive had stopped listening to the agent in this program before this session began".into()
                }
                Some(why) => mlv_trace::nothing_to_trace(&exe.to_string_lossy())
                    .map_or_else(|| format!("the agent did not start in this program, because {why}"), String::from),
                None => "the agent did not start in this program. It may have been started without LD_PRELOAD and the \
                         other variables that memlive put into its parent's environment"
                    .into(),
            };
            let text = format!("{UNTRACED}: {why}");
            send_unblocked(&tx, Message::warning(monotonic_ns(), mlv_core::Collector::Setup, text));
        }
        // Why there will be no figure of leaks, where nothing holds the
        // program at its exit to look for them.
        let agent_there = agent_reader.is_some() || fed.is_some_and(|(_, agent)| agent);
        if !agent_there && (tracer.is_some() || fed.is_some()) {
            let body = mlv_core::Body::ExitScan(Arc::new(mlv_core::leaks::ExitScan::nothing(UPROBES_HOLD_NOTHING)));
            let event = mlv_core::Event::new(monotonic_ns(), mlv_core::Source::Launcher, body);
            send_unblocked(&tx, Message::Events(vec![event]));
        }
        // When the eBPF reader fails, polling takes over what it traced,
        // and the agent goes on: in the target, and in each child it fed from
        // the fork.
        let hz = 1000 / polling.as_millis().max(1);
        let often = if hz == 1 { "once per second".to_string() } else { format!("{hz} times per second") };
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
            mlv_proc::poller::Fallback {
                failed,
                interval: polling,
                method: format!("{agent}/proc, read {often} (the eBPF reader failed)"),
                of_32_bits: format!("/proc, read {often} (32-bit program)"),
                beside: String::new(),
            }
        });
        target.events = match (&tracer, why_not.is_empty()) {
            _ if fed.is_some_and(|(ebpf, _)| ebpf) => format!("{} + /proc, read every 2 seconds", sources.join(" + ")),
            (Some(_), _) => format!("{} + /proc, read every 2 seconds", sources.join(" + ")),
            (None, true) => {
                format!("{}/proc, read {often}", sources.iter().map(|s| format!("{s} + ")).collect::<String>())
            }
            (None, false) => format!(
                "{}/proc, read {often} ({why_not})",
                sources.iter().map(|s| format!("{s} + ")).collect::<String>()
            ),
        };
        if let Some(fallback) = &mut cfg.fallback {
            fallback.beside.clone_from(&target.events);
        }
        // How changes are collected, from the start: the ledger keeps it,
        // and a change later. Where eBPF traces the address space, the event is
        // eBPF's: what a comparison with /proc corrects counts as drift from
        // then on, whether or not a call has been traced yet.
        let source = if cfg.fallback.is_some() { mlv_core::Source::Ebpf } else { mlv_core::Source::Launcher };
        let method = mlv_core::Body::Collection { method: target.events.as_str().into() };
        send_unblocked(&tx, Message::Events(vec![mlv_core::Event::new(monotonic_ns(), source, method)]));
        // All that watches a launched program from its first instruction is there.
        let mut child = ChildGuard(match held {
            Some((held, before)) => {
                if before.is_some_and(|before| !before(&target.events)) {
                    return Err(NeverRan.into());
                }
                Some(held.release()?)
            }
            None => None,
        });
        let focus = Arc::new(Focus::default());
        cfg.publish_maps = Some(maps.clone());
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
        let can_stop = (unsafe { libc::geteuid() } == 0 || child.0.is_some() || descendant) && !of_32_bits;
        let walker = can_stop.then(|| {
            let traced =
                (agent_injected || tracer.as_ref().is_some_and(|t| t.allocator.is_ok())) && poll.alloc != Alloc::Off;
            let at_start = traced && child.0.is_none() && !poll.no_heap_walk;
            let others = mlv_trace::allocators_beside_glibc;
            mlv_proc::heapwalk::HeapWalker::spawn(pid, at_start, others, tx.clone(), monotonic_ns)
        });
        let pointers = can_stop.then(|| {
            let symbols = Arc::new(mlv_trace::inspect::ElfSymbols::of_process(pid));
            let scans = mlv_proc::pointers::ProcessPointers::new(pid).with_pin(pin.clone()).with_names(symbols);
            let scans = scans.with_late_blocks(poll.alloc == Alloc::State && !agent_injected);
            Arc::new(scans.with_walks(tx.clone(), mlv_trace::allocators_beside_glibc))
        });
        // Copies of memory contents stop the threads too.
        let capturer = can_stop.then(|| mlv_proc::capture::Capturer::spawn(pid, pin.clone(), tx.clone(), monotonic_ns));
        if child.0.is_some() {
            cfg.launched = Some(target.name.as_str().into());
            // Without eBPF, only the poller tells of its child processes, unless
            // the agent follows them.
            cfg.unseen_children = tracer.is_none() && family.is_none();
        }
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
            traced_only: false,
            computer: None,
            pin,
            _lent: lent,
        })
    }

    /// The collectors of a child followed from its fork that had ended, its
    /// parent having reaped it, when its session came to start. Only the
    /// sequencer runs, on what the parent's tracer and agent traced of the
    /// child (`feed`). Nothing reads the child by its pid, which may name
    /// another process by now, and nothing stops it: no polling, no page
    /// residency, no heap walk, pointer scan or copy of memory. `target`
    /// and the ledger say so. The end is stamped when memlive found the
    /// child gone, and sent [`ENDED_GRACE`] later; how it ended is unknown.
    pub(super) fn traced_only(pid: u32, feed: Feed, family: &Arc<Family>, target: &mut TargetSummary) -> Collectors {
        let gone = monotonic_ns();
        let (sorted_tx, collected) = mlv_core::pipeline();
        let reconciler = feed.seed.map(mlv_core::reconcile::Reconciler::with_shadow).unwrap_or_default();
        let window = mlv_core::sequencer::window_ns();
        let maps = Arc::new(SharedMaps::default());
        let (sequencer, _) = mlv_proc::sequencer::spawn_from(feed.events, sorted_tx, window, reconciler, maps);
        let by = match (feed.ebpf, feed.agent) {
            (true, true) => "eBPF + agent",
            (true, false) => "eBPF",
            _ => "agent",
        };
        target.events = format!("{by} from the fork (the process ended before memlive could follow it)");
        target.residency = "unknown: the process ended before memlive could follow it".into();
        let tx = feed.tx;
        let method = mlv_core::Body::Collection { method: target.events.as_str().into() };
        send_unblocked(&tx, Message::Events(vec![mlv_core::Event::new(gone, mlv_core::Source::Launcher, method)]));
        let end_tx = tx.clone();
        let spawned = std::thread::Builder::new().name("mlv-ended".into()).spawn(move || {
            std::thread::sleep(ENDED_GRACE);
            let _ = end_tx.send(traced_only_end(pid, gone));
        });
        // Without a thread to wait in, the end goes at once.
        if spawned.is_err() {
            send_unblocked(&tx, traced_only_end(pid, gone));
        }
        Collectors {
            tx: Some(tx),
            collected: Some(collected),
            sequencer,
            focus: Arc::default(),
            walker: None,
            capturer: None,
            pointers: None,
            residency: None,
            access: None,
            sharing: None,
            poller: None,
            agent_reader: None,
            tracer: None,
            family: Some((family.clone(), pid)),
            traced_only: true,
            computer: None,
            pin: None,
            _lent: None,
        }
    }

    pub(super) fn sender(&self) -> mpsc::SyncSender<Message> {
        self.tx.clone().expect("present until stopped")
    }

    /// Looks for contents in the memory of `pid`, the process collected from,
    /// for as long as it has not ended.
    pub(super) fn searcher(&self, pid: u32) -> Arc<mlv_proc::search::ProcessContents> {
        Arc::new(mlv_proc::search::ProcessContents::new(pid).with_pin(self.pin.clone()))
    }

    /// Where the interface sees the RAM of the computer, with the pages of
    /// `pid`, the process collected from. The kernel tells only root of it.
    pub(super) fn computer(&mut self, pid: u32) -> Option<Arc<Board>> {
        // SAFETY: geteuid has no preconditions.
        if self.traced_only || unsafe { libc::geteuid() } != 0 {
            return None;
        }
        let board = Arc::new(Board::default());
        self.computer = Some(ComputerReader::spawn(Whose::Watched(pid, self.pin.clone()), board.clone()));
        Some(board)
    }

    /// Stops what collects from the program: tracing, scans and polling,
    /// which hold kernel resources (an eBPF tracer about a hundred file
    /// descriptors). What the interface can still ask for, heap walks,
    /// copies of memory contents and marks, stays until
    /// [`Collectors::stop`].
    pub(super) fn release_target(&mut self) {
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
    pub(super) fn stop(mut self) {
        self.tx.take();
        // Events no interface took: nobody reads them, and the sequencer
        // must not wait for room for them.
        self.collected.take();
        if let Some((family, pid)) = self.family.take() {
            family.close(pid);
        }
        drop(self.walker.take());
        // Someone may still hold it: a scan that has not ended.
        if let Some(pointers) = self.pointers.take() {
            pointers.end_walks();
        }
        drop(self.capturer.take());
        drop(self.computer.take());
        self.release_target();
        mlv_core::fault::join(self.sequencer);
    }
}

/// Runs the interface on the collectors of `pid`, records the session if
/// asked (or into a temporary rewind buffer), and stops everything when the
/// user quits. What there is to say then goes to standard error.
pub(super) fn watch(
    pid: u32,
    poll: &PollArgs,
    session: &SessionArgs,
    target: TargetSummary,
    launch: Option<Launch>,
) -> Result<()> {
    let name = target.name.clone();
    let ended = watch_with(pid, poll, session, target, launch, Turn::default())?;
    signals::end_at_once(&[libc::SIGTERM, libc::SIGHUP, libc::SIGINT]);
    crate::wrapped::report(&ended.report(&name));
    ended.result
}

/// What a session has besides, as one of several that this memlive shows one after the
/// other.
#[derive(Default)]
pub(super) struct Turn<'a> {
    /// Leads through the session (`memlive demo`).
    pub(super) tour: Option<mlv_tui::tour::Tour>,
    /// Whether its program could be started again now, for `Ctrl+R` (`memlive run`).
    pub(super) again: Option<mlv_tui::CanStart>,
    /// The terminal that the last run of the program left, which the interface takes as it
    /// starts, and what it says first.
    pub(super) on: Option<(&'a mut Option<mlv_tui::Between>, String)>,
}

/// A session that has ended, and what there is to say of it once the terminal is given
/// back: lines with their ends.
pub(super) struct Watched {
    /// How the interface ended.
    pub(super) result: Result<()>,
    /// Its messages, and what the heaps held of the programs that ended.
    pub(super) said: String,
    /// What it saved, and where that is.
    pub(super) files: String,
    /// What the program had started when memlive ended it.
    pub(super) left: Descendants,
    /// The terminal for the next run of the program, if the user asked for one.
    pub(super) terminal: Option<mlv_tui::Between>,
}

impl Watched {
    /// All there is to say of this session, whose program is called `name`.
    pub(super) fn report(&self, name: &str) -> String {
        [self.said.as_str(), &self.files, &self.left.line(name)].concat()
    }
}

/// As [`watch`], for a session that has more to it (see [`Turn`]). The caller says what
/// there is to say of it.
pub(super) fn watch_with(
    pid: u32,
    poll: &PollArgs,
    session: &SessionArgs,
    mut target: TargetSummary,
    launch: Option<Launch>,
    turn: Turn,
) -> Result<Watched> {
    let launched = launch.is_some();
    // A program started to be recorded does not run if it cannot be.
    if let Some(path) = &session.record {
        crate::record::check_recording_path(path)?;
    }
    // Told to stop, or its terminal closed, memlive leaves as when the user
    // quits. The interface reads keys raw: Ctrl-C is a key there, and SIGINT
    // comes from elsewhere, or during the start.
    signals::leave_on(&mlv_tui::LEAVE, &[libc::SIGTERM, libc::SIGHUP, libc::SIGINT]);
    crate::debuginfod::resume();
    // With -f, the tracer and the agent follow children from their fork.
    let family = session.follow_forks.then(|| Arc::new(Family::default()));
    let mut c = Collectors::start(pid, poll, &mut target, launch, false, family.as_ref(), None)?;
    let collected = c.collected.take().expect("not taken yet");
    let record_path = record_path(session, pid, None);
    let log = crate::cli::message_log(session.log.as_deref())?;
    let mut app = App::new(target.clone())
        .with_clock(monotonic_ns)
        .with_focus(c.focus.clone())
        .with_memory(Box::new(ProcessMemory::new(pid)))
        .with_contents(c.searcher(pid))
        .with_ripples(c.searcher(pid))
        .with_symbols(Arc::new(mlv_trace::inspect::ElfSymbols::of_process(pid)));
    if let Some(log) = &log {
        app = app.with_log(log.clone());
    }
    app = with_heat_of_this_kernel(app);
    // Said at once: the map alone looks as if nothing was missing. Of a program that
    // has nothing to trace, that is said instead.
    let exe = mlv_proc::target::memory_file(pid, "exe");
    let could = || mlv_trace::nothing_to_trace(&exe.to_string_lossy()).is_none();
    // SAFETY: geteuid has no preconditions.
    if !launched && poll.alloc != Alloc::Off && unsafe { libc::geteuid() } != 0 && could() {
        app.set_status(format!(
            "without root, memlive does not see the blocks of the heap. To see them, run: {}",
            crate::as_root::as_root(&format!("attach {pid}"))
        ));
    }
    if let Some(f) = family.clone() {
        app = app.with_fork_snapshots(move |child| f.copies(child));
    }
    // Followed children's buffers share the session's room with this one.
    let mut buffers = Buffers::default();
    let size = match family {
        Some(_) => buffers.next(session.rewind_limit),
        None => RewindSize { asked: session.rewind_limit, ..RewindSize::default() },
    };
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
    if let Some(board) = c.computer(pid) {
        app = app.with_computer(board);
    }
    let mut follower = family.clone().map(|family| {
        buffers.add(pid, limit, recorder.as_ref());
        Follower::new(poll, session, launched, buffers, family, log.clone())
    });
    // The interface keeps the terminal, saying "stopping…", until the
    // collectors have stopped and the recordings are closed; what
    // collection said is printed after. Told to leave as memlive started
    // its program (see `signals::from_the_start`), memlive shows none, on a
    // terminal that may have hung up: the sessions hand their models over
    // to the recordings that are kept, as when the interface leaves. A
    // terminal that hangs up as the interface takes it fails the interface,
    // its SIGHUP having asked to leave.
    let leave = || mlv_tui::LEAVE.load(std::sync::atomic::Ordering::Relaxed);
    let mut procs = mlv_tui::Processes::new(vec![(app, rx)]);
    (procs.tour, procs.again) = (turn.tour, turn.again);
    procs.name_of_child = Some(Box::new(|parent, child| {
        let status = mlv_proc::target::read_status(child).ok()?;
        (status.ppid == parent && !status.name.is_empty()).then_some(status.name)
    }));
    // What the program had started when memlive ended it.
    let ended_with = Arc::new(OnceLock::new());
    let program = c.pin.clone().filter(|_| launched);
    if let Some(pin) = program.clone() {
        let ended_with = ended_with.clone();
        procs.signal_program = Some(Box::new(move |sig| {
            ended_with.get_or_init(|| Descendants::of(&pin));
            let _ = pin.signal(sig);
        }));
    }
    let mut unseen = Vec::new();
    let (result, mut stopping) = if leave() {
        procs.leave();
        unseen = procs.ends();
        // Gone before the collectors stop, as the interface's sessions are:
        // the threads of the heap walker and of the copier wait for their
        // requests until then.
        drop(procs);
        (Ok(()), None)
    } else {
        let follow = follower.as_mut().map(|f| f as &mut dyn mlv_tui::Follow);
        let before = turn.on.and_then(|(terminal, says)| Some((terminal.take()?, says)));
        let ran = match before {
            Some((terminal, says)) => Ok(mlv_tui::run_on(terminal, procs, follow, says)),
            None => mlv_tui::run_holding(procs, follow),
        };
        match ran {
            Ok(mut stopping) => (stopping.result.take().unwrap_or(Ok(())), Some(stopping)),
            Err(_) if leave() => (Ok(()), None),
            Err(e) => (Err(e), None),
        }
    };
    // Why the session ended, when it was not its user's choice, goes where
    // it can still be read: the recording and the log.
    let hung_up = mlv_tui::HUNG_UP.load(std::sync::atomic::Ordering::Relaxed);
    if let Some(why) = signals::stopped_by(hung_up) {
        stopped_by(why, &c.sender(), log.as_ref(), pid, &target.name);
    }
    mlv_tui::quiet_if_hung_up();
    // No new child from here on, and no reader waits for one nobody reads.
    if let Some(f) = &family {
        f.close_all();
    }
    // Stopping takes about a second with eBPF (detaching uprobes waits for
    // the kernel): the children's sessions stop in parallel with this one.
    let children = follower.map(|f| std::thread::spawn(move || f.finish()));
    crate::debuginfod::stop();
    // Without the interface, stopping the collectors is what ends the program.
    if let Some(pin) = &program {
        ended_with.get_or_init(|| Descendants::of(pin));
    }
    c.stop();
    let mut kept = Vec::new();
    kept.extend(finish_recording(recorder, record_path));
    if let Some(children) = children {
        kept.extend(children.join().unwrap_or_default());
    }
    let ends = stopping.as_mut().map(|s| std::mem::take(&mut s.ends)).unwrap_or(unseen);
    // Without a next run, this gives the terminal back.
    let terminal = stopping.and_then(mlv_tui::Stopping::between);
    let mut files = String::new();
    let kept_reports = kept.iter().map(|k| k.report.as_str());
    for line in kept_reports.chain(ends.iter().flat_map(|e| &e.saved).map(String::as_str)) {
        files.push_str(line);
        files.push('\n');
    }
    if kept.len() > 1 {
        let paths: Vec<String> = kept.iter().map(|k| k.path.display().to_string()).collect();
        files.push_str(&format!("To replay them together: memlive replay {}\n", paths.join(" ")));
    }
    let late = family.as_ref().map_or(0, |f| f.late());
    if session.record.is_some() && late > 0 {
        files.push_str(&crate::record::without_recording(late));
        files.push('\n');
    }
    let left = ended_with.get().cloned().unwrap_or_default();
    Ok(Watched { result, said: mlv_tui::messages::exit_report(&ends), files, left, terminal })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Into a pipeline that is full and that nothing reads yet, a message
    /// goes without its sender waiting, once there is room.
    #[test]
    fn what_the_collectors_say_as_they_start_does_not_wait_for_room() {
        let (tx, rx) = mpsc::sync_channel(1);
        let say = |ts, text: &str| Message::warning(ts, mlv_core::Collector::Setup, text);
        send_unblocked(&tx, say(1, "first"));
        let started = std::time::Instant::now();
        send_unblocked(&tx, say(2, "second"));
        assert!(started.elapsed() < Duration::from_secs(1), "it waited");
        let times = |m: Message| match m {
            Message::Events(events) => events[0].ts_ns,
            _ => 0,
        };
        let got: Vec<u64> = (0..2).map(|_| times(rx.recv_timeout(Duration::from_secs(5)).expect("sent"))).collect();
        assert_eq!(got, [1, 2]);
    }
}
