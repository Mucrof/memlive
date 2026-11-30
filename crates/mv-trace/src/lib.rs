//! eBPF tracing for mviewer: the loader side.
//!
//! The kernel side (crate `mv-ebpf`, embedded at build time) reports every
//! system call of the target that changes its address space, and the
//! creation, exit, renaming and stack pointer of its threads. This crate
//! loads those programs, tells them which process to watch, and turns their
//! records into the same events every other collector produces.
//!
//! eBPF needs root (or CAP_BPF and CAP_PERFMON) on most systems. When it is
//! not available, [`Tracer::start`] fails with an explanation, and mviewer
//! keeps polling /proc instead.

pub mod agent;
pub mod bpf_stack;
pub mod calibrate;
pub mod inspect;
pub mod symbols;
pub mod tracefs;
pub mod translate;
pub mod usdt;

use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::SyncSender;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use std::collections::HashMap as StdHashMap;
use std::num::NonZeroU32;
use std::path::Path;

use aya::maps::{Array, HashMap, MapData, PerCpuArray, RingBuf};
use aya::programs::uprobe::UProbeScope;
use aya::programs::{TracePoint, UProbe};
use aya::{Ebpf, EbpfLoader};
use mv_core::{Body, Event, Message, Source};
use mv_ebpf_common::{AllocRecord, Config, LiveBlock, MapRecord, NoteRecord, Record, kind, role, rss};

use crate::symbols::Symbols;
use crate::translate::{FileInfo, Translator};

/// The compiled programs (empty when built without eBPF support).
static OBJECT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/mv-ebpf.o"));

/// Whether this build contains the eBPF programs.
pub fn built_in() -> bool {
    !OBJECT.is_empty()
}

/// The programs and where they attach: (program, category, tracepoint, required).
/// Without a required one the model would miss changes; the others add detail.
const ATTACH: &[(&str, &str, &str, bool)] = &[
    ("enter_mmap", "syscalls", "sys_enter_mmap", true),
    ("exit_mmap", "syscalls", "sys_exit_mmap", true),
    ("enter_munmap", "syscalls", "sys_enter_munmap", true),
    ("exit_munmap", "syscalls", "sys_exit_munmap", true),
    ("enter_mremap", "syscalls", "sys_enter_mremap", true),
    ("exit_mremap", "syscalls", "sys_exit_mremap", true),
    ("enter_mprotect", "syscalls", "sys_enter_mprotect", true),
    ("exit_mprotect", "syscalls", "sys_exit_mprotect", true),
    ("enter_pkey_mprotect", "syscalls", "sys_enter_pkey_mprotect", false),
    ("exit_pkey_mprotect", "syscalls", "sys_exit_pkey_mprotect", false),
    ("enter_brk", "syscalls", "sys_enter_brk", true),
    ("exit_brk", "syscalls", "sys_exit_brk", true),
    ("enter_madvise", "syscalls", "sys_enter_madvise", false),
    ("exit_madvise", "syscalls", "sys_exit_madvise", false),
    ("enter_clone", "syscalls", "sys_enter_clone", false),
    ("exit_clone", "syscalls", "sys_exit_clone", false),
    ("enter_clone3", "syscalls", "sys_enter_clone3", false),
    ("exit_clone3", "syscalls", "sys_exit_clone3", false),
    ("task_newtask", "task", "task_newtask", true),
    ("sched_process_exit", "sched", "sched_process_exit", true),
    ("sched_process_exec", "sched", "sched_process_exec", true),
    ("task_rename", "task", "task_rename", false),
    ("sched_switch", "sched", "sched_switch", false),
    ("rss_stat", "kmem", "rss_stat", false),
];

/// How allocations are traced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AllocMode {
    /// Not at all: no uprobes, no cost to malloc.
    Off,
    /// Every allocation and free, with its stack and thread.
    Events,
    /// Only the set of live blocks, kept in the kernel and read once per
    /// second: no history and frees timed to the second, but far less
    /// traffic for programs that allocate millions of times per second.
    State,
}

/// The allocation functions and their entry programs. The return of each is
/// handled by `alloc_return`.
const ALLOC_FUNCTIONS: &[(&str, &str)] = &[
    ("malloc", "malloc_enter"),
    ("calloc", "calloc_enter"),
    ("realloc", "realloc_enter"),
    ("reallocarray", "reallocarray_enter"),
    ("aligned_alloc", "aligned_alloc_enter"),
    ("memalign", "memalign_enter"),
    ("posix_memalign", "posix_memalign_enter"),
    ("valloc", "valloc_enter"),
    ("pvalloc", "pvalloc_enter"),
];

const FREE_FUNCTIONS: &[(&str, &str)] =
    &[("free", "free_entry"), ("free_sized", "free_sized_entry"), ("free_aligned_sized", "free_aligned_sized_entry")];

#[derive(Clone, Debug)]
pub struct TraceConfig {
    /// Size of the ring buffer between kernel and user side, in bytes (a
    /// power of two, at least one page).
    pub ring_bytes: u32,
    /// Minimum time between two stack-pointer samples of one thread.
    pub sp_interval: Duration,
    /// How often the memory counters are read from the kernel side.
    pub rss_interval: Duration,
    pub alloc: AllocMode,
    /// Allocations smaller than this are not traced.
    pub min_alloc: u64,
    /// Most live blocks state mode can hold.
    pub live_capacity: u32,
    /// The file whose allocator is probed: by default the C library the
    /// target has mapped. A launched program is probed before it runs, so
    /// its executable is named here when it is statically linked.
    pub allocator_object: Option<String>,
    /// The target has not started yet (it is launched): tracing covers it
    /// from its first instruction.
    pub from_start: bool,
}

impl Default for TraceConfig {
    fn default() -> Self {
        TraceConfig {
            ring_bytes: 16 << 20,
            sp_interval: Duration::from_millis(50),
            rss_interval: Duration::from_millis(50),
            alloc: AllocMode::Events,
            min_alloc: 0,
            live_capacity: 1 << 20,
            allocator_object: None,
            from_start: false,
        }
    }
}

/// Counters about the tracer itself.
#[derive(Debug, Default)]
pub struct TraceStats {
    pub records: AtomicU64,
    pub lost: AtomicU64,
}

/// Running eBPF programs. Dropping it detaches them.
pub struct Tracer {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    stats: Arc<TraceStats>,
    /// Programs that could not be attached, with the reason; tracing works
    /// without them, with less detail.
    pub missing: Vec<String>,
    /// Which C library's allocator is traced, or why none is.
    pub allocator: Result<String, String>,
    /// Annotation probe sites (USDT, from `include/mviewer.h`) attached in
    /// the program's files.
    pub annotations: usize,
    /// What a traced allocation call costs the program, as measured on
    /// this machine when tracing started (see `calibrate`), or why it could
    /// not be.
    pub uprobe_cost: Result<calibrate::UprobeCost, String>,
    /// Stops after the reader, which holds its sender.
    _symbols: Symbols,
}

/// Whether the file at `path` is a C library, by its name.
fn is_libc(path: &str) -> bool {
    let file = path.rsplit('/').next().unwrap_or("");
    file.starts_with("libc.so") || file.starts_with("libc-")
}

/// The C library `pid` uses, as a path that reaches it from our mount
/// namespace too (through /proc/<pid>/root).
fn libc_of(pid: u32) -> Option<String> {
    mapped_libc(pid).map(|(path, _)| format!("/proc/{pid}/root{path}"))
}

/// The C library `pid` maps, as its maps file names it, with the file's
/// device and inode.
fn mapped_libc(pid: u32) -> Option<(String, FileId)> {
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).ok()?;
    maps.lines().find_map(|l| {
        let mut f = l.split_whitespace();
        let (dev, inode, path) = (f.nth(3)?, f.next()?, f.next()?);
        if !is_libc(path) {
            return None;
        }
        let (major, minor) = dev.split_once(':')?;
        let dev = (u32::from_str_radix(major, 16).ok()?, u32::from_str_radix(minor, 16).ok()?);
        Some((path.to_string(), FileId { dev, inode: inode.parse().ok()? }))
    })
}

/// A file, as the kernel tells files apart: uprobes are placed on one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileId {
    dev: (u32, u32),
    inode: u64,
}

impl FileId {
    fn of(path: &str) -> Option<FileId> {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::metadata(path).ok()?;
        Some(FileId { dev: (libc::major(m.dev()), libc::minor(m.dev())), inode: m.ino() })
    }
}

/// The file whose allocator is probed.
#[derive(Clone, Debug)]
struct Probed {
    /// As the probes were attached to it.
    path: String,
    file: FileId,
}

/// How long after a launch or an exec the C library the program maps is
/// compared with the one probed: the dynamic loader maps it within
/// milliseconds, a busy machine may take longer.
const VERIFY_FOR: Duration = Duration::from_secs(10);
/// How often it is compared: at every collection of records during the
/// first second, since allocations go untraced until probes are moved to
/// another C library, and four times a second after that.
const VERIFY_SOON: Duration = Duration::from_secs(1);
const VERIFY_EVERY: Duration = Duration::from_millis(250);

/// The probes of `include/mviewer.h` (provider "mviewer"), with the eBPF
/// program that receives each.
const USDT_PROBES: &[(&str, &str)] =
    &[("pool_alloc", "usdt_pool_alloc"), ("pool_free", "usdt_pool_free"), ("mark", "usdt_mark")];

/// Most probe sites attached in one process.
const MAX_PROBE_SITES: usize = 4096;

/// Puts uprobes on the annotation probes of every executable file the
/// target has mapped, and returns how many it put. Files mapped later
/// (dlopen) are not looked at.
fn attach_annotations(ebpf: &mut Ebpf, pid: u32) -> usize {
    let Ok(maps) = std::fs::read_to_string(format!("/proc/{pid}/maps")) else { return 0 };
    let mut files: Vec<&str> = maps
        .lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            let perms = f.nth(1)?;
            let path = f.nth(3)?;
            (perms.contains('x') && path.starts_with('/')).then_some(path)
        })
        .collect();
    files.sort_unstable();
    files.dedup();
    let Some(scope) = NonZeroU32::new(pid).map(UProbeScope::OneProcess) else { return 0 };
    let mut attached = 0;
    for file in files {
        // Through the target's root, which is where its paths lead.
        let path = format!("/proc/{pid}/root{file}");
        let Ok(probes) = usdt::probes(Path::new(&path)) else { continue };
        for probe in probes.iter().filter(|p| p.provider == "mviewer") {
            let Some(&(_, prog)) = USDT_PROBES.iter().find(|(name, _)| *name == probe.name) else { continue };
            let Some(Ok(p)) = ebpf.program_mut(prog).map(<&mut UProbe>::try_from) else { continue };
            if p.fd().is_err() && p.load().is_err() {
                continue;
            }
            if attached < MAX_PROBE_SITES && p.attach([probe.offset], &path, scope).is_ok() {
                attached += 1;
            }
        }
    }
    attached
}

fn attach_allocator(ebpf: &mut Ebpf, pid: u32, object: Option<&str>) -> Result<String, String> {
    // A uprobe program on a private stack can crash the kernel (see
    // `bpf_stack`); the test of this crate keeps that from being built, and
    // this keeps a build with another compiler from attaching one.
    if let Some(why) = bpf_stack::private_stack_risk(OBJECT) {
        return Err(why);
    }
    let libc = match object {
        Some(path) => path.to_string(),
        None => libc_of(pid).ok_or("the target does not use a shared C library (static binary?)")?,
    };
    let scope = UProbeScope::OneProcess(NonZeroU32::new(pid).ok_or("pid 0")?);
    let mut attach = |prog: &str, symbol: &str| -> Result<(), String> {
        let p: &mut UProbe = ebpf
            .program_mut(prog)
            .ok_or_else(|| format!("{prog} missing from the object"))?
            .try_into()
            .map_err(|e| format!("{e}"))?;
        if p.fd().is_err() {
            p.load().map_err(|e| format!("the kernel rejected {prog}: {e}"))?;
        }
        p.attach([symbol], &libc, scope).map(|_| ()).map_err(|e| format!("{symbol}: {e}"))
    };
    for &(symbol, prog) in ALLOC_FUNCTIONS {
        // reallocarray, aligned_alloc and the rest exist in every glibc of
        // the last ten years, but other C libraries may lack some.
        if attach(prog, symbol).is_ok() {
            attach("alloc_return", symbol)?;
        } else if symbol == "malloc" {
            return Err(format!("cannot probe malloc in {libc}"));
        }
    }
    let mut frees = 0;
    for &(symbol, prog) in FREE_FUNCTIONS {
        // free_sized and free_aligned_sized are new in glibc 2.43.
        if attach(prog, symbol).is_ok() {
            frees += 1;
        }
    }
    if frees == 0 {
        return Err(format!("cannot probe free in {libc}"));
    }
    Ok(libc.split("/root").nth(1).unwrap_or(&libc).to_string())
}

/// The tracepoint layouts this kernel uses.
fn layout() -> Config {
    let get = |cat: &str, name: &str, field: &str| tracefs::offset(cat, name, field).unwrap_or(u32::MAX);
    Config {
        newtask_pid: get("task", "task_newtask", "pid"),
        newtask_comm: get("task", "task_newtask", "comm"),
        newtask_flags: get("task", "task_newtask", "clone_flags"),
        rename_pid: get("task", "task_rename", "pid"),
        rename_newcomm: get("task", "task_rename", "newcomm"),
        exit_group_dead: get("sched", "sched_process_exit", "group_dead"),
        rss_curr: get("kmem", "rss_stat", "curr"),
        rss_member: get("kmem", "rss_stat", "member"),
        rss_size: get("kmem", "rss_stat", "size"),
        // `struct pt_regs`: on x86-64, sp is the 20th 8-byte register slot.
        pt_regs_sp: if cfg!(target_arch = "x86_64") { 19 * 8 } else { u32::MAX },
        ..Config::default()
    }
}

/// The program break of `pid` now: the end of its `[heap]` mapping, or, if
/// it has none yet, where the heap will start (field 47 of `stat`).
fn current_brk(pid: u32) -> Option<u64> {
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).ok()?;
    let heap = maps.lines().find(|l| l.ends_with("[heap]")).and_then(|l| {
        let range = l.split_whitespace().next()?;
        u64::from_str_radix(range.split('-').nth(1)?, 16).ok()
    });
    heap.or_else(|| {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        // Fields after the command name, which is in parentheses and may
        // contain spaces: field 3 is the first one after ")".
        let rest = stat.rsplit_once(')')?.1;
        rest.split_whitespace().nth(47 - 3)?.parse().ok()
    })
}

/// The memory counters of `pid` from `/proc/<pid>/status`, as `RSS` slots.
fn status_counters(pid: u32) -> Vec<(u32, u64)> {
    let Ok(text) = std::fs::read_to_string(format!("/proc/{pid}/status")) else { return Vec::new() };
    let kb = |key: &str| {
        text.lines().find_map(|l| l.strip_prefix(key)?.trim().strip_suffix("kB")?.trim().parse::<u64>().ok())
    };
    [("RssFile:", rss::FILE), ("RssAnon:", rss::ANON), ("VmSwap:", rss::SWAP), ("RssShmem:", rss::SHMEM)]
        .into_iter()
        .filter_map(|(key, slot)| Some((slot, kb(key)? * 1024)))
        .collect()
}

pub(crate) fn resolve_fd(tgid: u32, fd: i32) -> Option<FileInfo> {
    use std::os::unix::fs::MetadataExt;
    let link = format!("/proc/{tgid}/fd/{fd}");
    let path = std::fs::read_link(&link).ok()?;
    let meta = std::fs::metadata(&link).ok()?;
    let dev = meta.dev();
    Some(FileInfo { path: path.to_string_lossy().into(), dev: (libc::major(dev), libc::minor(dev)), inode: meta.ino() })
}

fn load(cfg: &TraceConfig) -> Result<Ebpf> {
    if !built_in() {
        bail!("this mviewer was built without eBPF support (see crates/mv-ebpf/README.md)");
    }
    let ebpf = EbpfLoader::new()
        .map_max_entries("EVENTS", cfg.ring_bytes)
        .map_max_entries("LIVE", cfg.live_capacity)
        .load(OBJECT)
        .map_err(|e| {
            let hint = if unsafe { libc::geteuid() } != 0 { " (eBPF needs root: run mviewer with sudo)" } else { "" };
            anyhow::anyhow!("loading the eBPF programs: {e}{hint}")
        })?;
    Ok(ebpf)
}

/// Loads and verifies every program without attaching anything, and
/// reports which ones the kernel accepts. Used by `mviewer doctor`.
pub fn probe() -> Result<Vec<(String, Result<(), String>)>> {
    let mut ebpf = load(&TraceConfig::default())?;
    let mut out = Vec::new();
    for &(prog, cat, tp, _) in ATTACH {
        let result = if !tracefs::exists(cat, tp) {
            Err(format!("tracepoint {cat}:{tp} does not exist on this kernel"))
        } else {
            match ebpf.program_mut(prog).map(<&mut TracePoint>::try_from) {
                Some(Ok(p)) => p.load().map_err(|e| format!("{e}")),
                _ => Err("missing from the object".to_string()),
            }
        };
        out.push((prog.to_string(), result));
    }
    // The allocation probes (uprobes on the C library).
    let uprobes = ALLOC_FUNCTIONS.iter().chain(FREE_FUNCTIONS).map(|&(_, prog)| prog).chain(["alloc_return"]);
    for prog in uprobes {
        let result = match ebpf.program_mut(prog).map(<&mut UProbe>::try_from) {
            Some(Ok(p)) => p.load().map_err(|e| format!("{e}")),
            _ => Err("missing from the object".to_string()),
        };
        out.push((prog.to_string(), result));
    }
    Ok(out)
}

/// What a traced allocator call costs a program on this machine (see
/// `calibrate`), for `mviewer doctor`: loads the allocation programs and
/// measures them on mviewer itself.
pub fn uprobe_cost() -> Result<calibrate::UprobeCost> {
    let mut ebpf = load(&TraceConfig::default())?;
    for prog in ["free_entry", "malloc_enter", "alloc_return"] {
        let p: &mut UProbe = ebpf.program_mut(prog).context("missing from the object")?.try_into()?;
        p.load().with_context(|| format!("the kernel rejected {prog}"))?;
    }
    calibrate::measure(&mut ebpf).map_err(|e| anyhow::anyhow!(e))
}

impl Tracer {
    /// Starts tracing `pid`. Events go to `tx` as they are read.
    pub fn start(pid: u32, cfg: TraceConfig, tx: SyncSender<Message>) -> Result<Tracer> {
        let mut ebpf = load(&cfg)?;
        let mut layout = layout();
        layout.sp_interval_ns = cfg.sp_interval.as_nanos() as u64;
        layout.min_alloc = cfg.min_alloc;
        layout.alloc_state_mode = (cfg.alloc == AllocMode::State) as u32;
        Array::<_, Config>::try_from(ebpf.map_mut("CONFIG").context("CONFIG map")?)?.set(0, &layout, 0)?;

        let mut missing = Vec::new();
        for &(prog, cat, tp, required) in ATTACH {
            let attached = (|| -> Result<()> {
                let p: &mut TracePoint = ebpf.program_mut(prog).context("missing from the object")?.try_into()?;
                p.load().with_context(|| format!("the kernel rejected {prog}"))?;
                p.attach(cat, tp).with_context(|| format!("attaching to {cat}:{tp}"))?;
                Ok(())
            })();
            match attached {
                Ok(()) => {}
                Err(e) if required => return Err(e.context(format!("eBPF program {prog}"))),
                Err(e) => missing.push(format!("{prog}: {e:#}")),
            }
        }

        let object = cfg.allocator_object.clone().or_else(|| libc_of(pid));
        let allocator = match cfg.alloc {
            AllocMode::Off => Err("off".to_string()),
            _ => attach_allocator(&mut ebpf, pid, object.as_deref()),
        };
        let probed =
            allocator.as_ref().ok().and(object).and_then(|path| Some(Probed { file: FileId::of(&path)?, path }));
        // A launched program has not mapped its C library yet: whether it
        // maps the one probed is checked once it has.
        let verify_until =
            (cfg.from_start && probed.as_ref().is_some_and(|p| is_libc(&p.path))).then(|| Instant::now() + VERIFY_FOR);
        // The program's own annotations, where they are USDT probes in the
        // files it has mapped. A launched program has not mapped its own yet:
        // it gets the preload agent instead.
        let annotations = if allocator.is_ok() && !cfg.from_start { attach_annotations(&mut ebpf, pid) } else { 0 };
        // What each traced call will cost the program. State mode reports
        // no calls, so their cost cannot be added up.
        let uprobe_cost = match (&allocator, cfg.alloc) {
            (Ok(_), AllocMode::Events) => calibrate::measure(&mut ebpf),
            (Ok(_), _) => Err("not measured in state mode".to_string()),
            (Err(why), _) => Err(why.clone()),
        };

        // The kernel side only sees counters change from now on, so start
        // from their current values.
        let mut rss_map = Array::<_, u64>::try_from(ebpf.map_mut("RSS").context("RSS map")?)?;
        for (slot, bytes) in status_counters(pid) {
            rss_map.set(slot, &bytes, 0)?;
        }

        // Only now say which process to watch: everything is attached, so
        // nothing it does from here on is missed.
        HashMap::<_, u32, u32>::try_from(ebpf.map_mut("TARGETS").context("TARGETS map")?)?.insert(
            &pid,
            &role::TARGET,
            0,
        )?;
        let ring = RingBuf::try_from(ebpf.take_map("EVENTS").context("EVENTS map")?)?;
        let rss = Array::<_, u64>::try_from(ebpf.take_map("RSS").context("RSS map")?)?;
        let lost = PerCpuArray::<_, u64>::try_from(ebpf.take_map("LOST").context("LOST map")?)?;
        let live = HashMap::<_, u64, LiveBlock>::try_from(ebpf.take_map("LIVE").context("LIVE map")?)?;
        // Stacks come with allocations and with changes of the address space.
        let symbols = Symbols::spawn(pid, tx.clone(), mv_core_clock, Source::Ebpf);
        let translator = Translator::new(current_brk(pid), resolve_fd).with_symbolizer(symbols.sender());
        if allocator.is_ok() {
            // From here on every allocation is seen; older blocks are unknown.
            let body = Body::HeapTraced { from_start: cfg.from_start };
            let _ = tx.send(Message::Events(vec![Event::new(mv_core_clock(), Source::Ebpf, body)]));
        }

        let stop = Arc::new(AtomicBool::new(false));
        let stats = Arc::new(TraceStats::default());
        let state_mode = allocator.is_ok() && cfg.alloc == AllocMode::State;
        let launch_exec = cfg.from_start;
        let reader = Reader {
            ebpf,
            ring,
            rss,
            lost,
            live: state_mode.then_some(live),
            known: StdHashMap::new(),
            translator,
            tx,
            cfg,
            stats: stats.clone(),
            cost: uprobe_cost.clone().ok(),
            calls: CallCounts::default(),
            own_pid: std::process::id(),
            pid,
            probed,
            verify_until,
            launch_exec,
        };
        let flag = stop.clone();
        let thread = thread::Builder::new()
            .name("mv-ebpf".into())
            .spawn(move || reader.run(&flag))
            .context("spawning the eBPF reader thread")?;
        Ok(Tracer {
            stop,
            thread: Some(thread),
            stats,
            missing,
            allocator,
            annotations,
            uprobe_cost,
            _symbols: symbols,
        })
    }

    pub fn stats(&self) -> Arc<TraceStats> {
        self.stats.clone()
    }
}

impl Drop for Tracer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

struct Reader {
    /// Kept alive: dropping it detaches the programs.
    #[allow(dead_code, reason = "owns the attached programs")]
    ebpf: Ebpf,
    ring: RingBuf<MapData>,
    rss: Array<MapData, u64>,
    lost: PerCpuArray<MapData, u64>,
    /// State mode: the kernel's live blocks, and what the last scan found
    /// (address → size, time).
    live: Option<HashMap<MapData, u64, LiveBlock>>,
    known: StdHashMap<u64, (u64, u64)>,
    translator: Translator,
    tx: SyncSender<Message>,
    cfg: TraceConfig,
    stats: Arc<TraceStats>,
    /// What a traced call costs the program, when it was measured.
    cost: Option<calibrate::UprobeCost>,
    calls: CallCounts,
    /// mviewer's process, whose records are dropped (see `calibrate`).
    own_pid: u32,
    pid: u32,
    /// The file whose allocator is probed, if allocations are traced.
    probed: Option<Probed>,
    /// Until when the C library the program maps is to be compared with
    /// the one probed (after a launch, and after an exec).
    verify_until: Option<Instant>,
    /// A launched program is traced from before its exec, which is its
    /// start rather than a new program: that first exec is no epoch.
    launch_exec: bool,
}

/// Traced allocator calls so far, for what they cost the program.
#[derive(Default)]
struct CallCounts {
    /// Calls of allocation functions, probed at their entry and return.
    allocs: u64,
    /// Calls of free, probed at its entry.
    frees: u64,
}

/// How often the tracer's cost is reported.
const COST_EVERY: Duration = Duration::from_secs(1);

/// How often records are collected. The kernel side does not wake the
/// reader for each record (only when a lot is waiting), so this is also the
/// usual delay before an event is seen.
const POLL_MS: i32 = 10;

impl Reader {
    fn run(mut self, stop: &AtomicBool) {
        let mut last_counters = Instant::now();
        let mut last_scan = Instant::now();
        let mut last_cost = Instant::now();
        let mut last_verify = Instant::now();
        let mut rss_updates = 0u64;
        let mut lost_seen = 0u64;
        let mut batch = Vec::new();
        while !stop.load(Ordering::Relaxed) {
            let mut pfd = libc::pollfd { fd: self.ring.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            // SAFETY: one valid pollfd.
            unsafe { libc::poll(&mut pfd, 1, POLL_MS) };
            // An exec of the target among the records, handled once they
            // are read (the ring is borrowed meanwhile); its events carry
            // the exec's time, which orders them.
            let mut exec_at = None;
            while let Some(item) = self.ring.next() {
                if item.len() < 12 {
                    continue;
                }
                let kind = u32::from_ne_bytes(item[..4].try_into().expect("4 bytes"));
                // Every record starts with its kind, thread and process.
                // mviewer's own come from measuring what a probe costs.
                if u32::from_ne_bytes(item[8..12].try_into().expect("4 bytes")) == self.own_pid {
                    continue;
                }
                // SAFETY (both reads): the kernel side writes whole records of
                // the type its kind says; the ring gives no alignment
                // guarantee, hence unaligned reads.
                if kind == kind::ALLOC && item.len() >= size_of::<AllocRecord>() {
                    let r: AllocRecord = unsafe { std::ptr::read_unaligned(item.as_ptr().cast()) };
                    self.calls.allocs += 1;
                    self.translator.translate_alloc(&r, &mut batch);
                } else if matches!(
                    kind,
                    kind::MMAP | kind::MUNMAP | kind::MREMAP | kind::MPROTECT | kind::BRK | kind::MADVISE
                ) && item.len() >= size_of::<MapRecord>()
                {
                    let m: MapRecord = unsafe { std::ptr::read_unaligned(item.as_ptr().cast()) };
                    self.translator.translate_map(&m, &mut batch);
                } else if matches!(kind, kind::POOL_ALLOC | kind::POOL_FREE | kind::MARK)
                    && item.len() >= size_of::<NoteRecord>()
                {
                    let r: NoteRecord = unsafe { std::ptr::read_unaligned(item.as_ptr().cast()) };
                    self.translator.translate_note(&r, &mut batch);
                } else if item.len() >= size_of::<Record>() {
                    let r: Record = unsafe { std::ptr::read_unaligned(item.as_ptr().cast()) };
                    self.calls.frees += (kind == kind::FREE) as u64;
                    self.translator.translate(&r, &mut batch);
                    if kind == kind::EXEC && batch.last().is_some_and(|e| matches!(e.body, Body::Exec { .. })) {
                        exec_at = Some(r.ts_ns);
                    }
                }
                self.stats.records.fetch_add(1, Ordering::Relaxed);
            }
            if let Some(ts) = exec_at {
                if std::mem::take(&mut self.launch_exec) {
                    batch.retain(|e| e.ts_ns != ts || !matches!(e.body, Body::Exec { .. }));
                } else {
                    self.after_exec(ts, &mut batch);
                }
            }
            if let Some(until) = self.verify_until
                && (until.saturating_duration_since(Instant::now()) > VERIFY_FOR - VERIFY_SOON
                    || last_verify.elapsed() >= VERIFY_EVERY)
            {
                last_verify = Instant::now();
                self.verify_allocator(until);
            }
            if self.live.is_some() && last_scan.elapsed() >= Duration::from_secs(1) {
                last_scan = Instant::now();
                self.scan_live(&mut batch);
            }
            if last_counters.elapsed() >= self.cfg.rss_interval {
                last_counters = Instant::now();
                self.read_counters(&mut rss_updates, &mut lost_seen, &mut batch);
            }
            if let Some(cost) = self.cost
                && last_cost.elapsed() >= COST_EVERY
            {
                last_cost = Instant::now();
                // An estimate: each call reported, at the cost measured for
                // its kind of probe. Calls that report nothing (free of a
                // null pointer, calls inside the allocator) are not counted.
                let c = &self.calls;
                let ns = c.allocs as f64 * cost.entry_and_return_ns + c.frees as f64 * cost.entry_ns;
                let calls = c.allocs + c.frees;
                let body = Body::TracerCost { calls, sampled: calls, sampled_ns: ns as u64, blocked_ns: 0 };
                batch.push(Event::new(mv_core_clock(), Source::Ebpf, body));
            }
            if !batch.is_empty() && self.tx.send(Message::Events(std::mem::take(&mut batch))).is_err() {
                return;
            }
        }
    }

    /// The target executed a new program. Its allocations are traced from its
    /// first one, so the heap starts over with nothing unknown, as for a
    /// launched program; and the C library it maps is compared with the one
    /// probed, since it may be another.
    fn after_exec(&mut self, ts: u64, batch: &mut Vec<Event>) {
        if self.probed.is_none() {
            return;
        }
        batch.push(Event::new(ts, Source::Ebpf, Body::HeapTraced { from_start: true }));
        self.verify_until = Some(Instant::now() + VERIFY_FOR);
        // State mode: the old program's blocks are gone with its memory.
        if let Some(live) = &mut self.live {
            let keys: Vec<u64> = live.keys().filter_map(Result::ok).collect();
            for k in keys {
                let _ = live.remove(&k);
            }
            self.known.clear();
        }
    }

    /// Compares the C library the program maps with the one whose
    /// allocator is probed, until `until`. Probes on another file would never
    /// fire, and allocations would go untraced without a word: where the
    /// program maps another C library, or none (a statically linked program it
    /// executed), the probes are attached there too, and the user is told what
    /// was missed.
    fn verify_allocator(&mut self, until: Instant) {
        let Some(probed) = self.probed.clone() else {
            self.verify_until = None;
            return;
        };
        let target = match mapped_libc(self.pid) {
            Some((_, file)) if file == probed.file => {
                self.verify_until = None;
                return;
            }
            Some((path, _)) => format!("/proc/{}/root{path}", self.pid),
            // Not mapped yet; at the end, a program without one.
            None if Instant::now() < until => return,
            None => format!("/proc/{}/exe", self.pid),
        };
        self.verify_until = None;
        let Some(file) = FileId::of(&target).filter(|f| *f != probed.file) else { return };
        let shown = target.split("/root").nth(1).unwrap_or(&target).to_string();
        let was = probed.path.split("/root").nth(1).unwrap_or(&probed.path).to_string();
        let text = match attach_allocator(&mut self.ebpf, self.pid, Some(&target)) {
            Ok(_) => {
                self.probed = Some(Probed { path: target, file });
                format!(
                    "the program's allocator is in {shown}, not in {was}, which was probed: allocations are traced \
                     from now on, and earlier ones were missed"
                )
            }
            Err(why) => format!("allocations are not traced: the program's allocator is in {shown} ({why})"),
        };
        let _ = self.tx.send(Message::Warning(text));
    }

    /// State mode: compares the kernel's live blocks with the last scan.
    /// New blocks are reported with their allocation time; blocks that are
    /// gone are reported freed at the scan, the latest time they can have
    /// been freed.
    fn scan_live(&mut self, batch: &mut Vec<Event>) {
        let Some(live) = &self.live else { return };
        let now = mv_core_clock();
        let mut seen = StdHashMap::with_capacity(self.known.len());
        let mut fresh = Vec::new();
        for (addr, b) in live.iter().filter_map(Result::ok) {
            if self.known.get(&addr) != Some(&(b.size, b.ts_ns)) {
                fresh.push((addr, b));
            }
            seen.insert(addr, (b.size, b.ts_ns));
        }
        for (&addr, &(size, ts)) in &self.known {
            match seen.get(&addr) {
                Some(&same) if same == (size, ts) => {}
                // Freed, and the address given to a new block: the free
                // happened before that block's allocation, which is the
                // only bound known. Stamping it at the scan instead would
                // put it after the new block and remove that.
                Some(&(_, reborn)) => batch.push(Event::new(
                    reborn.saturating_sub(1),
                    Source::Ebpf,
                    Body::Free { addr, size: Some(size) },
                )),
                None => batch.push(Event::new(now, Source::Ebpf, Body::Free { addr, size: Some(size) })),
            }
        }
        for (addr, b) in fresh {
            let frames = &b.frames[..(b.nframes as usize).min(b.frames.len())];
            let stack = self.translator.intern(frames, b.ts_ns, batch);
            let mut e = Event::new(b.ts_ns, Source::Ebpf, Body::Alloc { addr, size: b.size, stack });
            e.tid = b.tid;
            batch.push(e);
        }
        self.known = seen;
    }

    fn read_counters(&mut self, rss_updates: &mut u64, lost_seen: &mut u64, batch: &mut Vec<Event>) {
        let now = mv_core_clock();
        let get = |i| self.rss.get(&i, 0).unwrap_or(0);
        let updates = get(rss::UPDATES);
        if updates != *rss_updates {
            *rss_updates = updates;
            let body =
                Body::Rss { file: get(rss::FILE), anon: get(rss::ANON), swap: get(rss::SWAP), shmem: get(rss::SHMEM) };
            batch.push(Event::new(now, Source::Ebpf, body));
        }
        let lost: u64 = self.lost.get(&0, 0).map(|v| v.iter().sum()).unwrap_or(0);
        if lost > *lost_seen {
            let count = lost - *lost_seen;
            *lost_seen = lost;
            self.stats.lost.store(lost, Ordering::Relaxed);
            batch.push(Event::new(now, Source::Ebpf, Body::Lost { count }));
            let _ = self.tx.send(Message::Warning(format!(
                "the eBPF ring buffer overflowed: {count} events lost; the map is corrected by the next /proc snapshot"
            )));
        }
    }
}

fn mv_core_clock() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: `ts` is a valid, writable timespec.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The uprobe programs run preemptible: on a private stack, which the
    /// kernel gives programs with 64 bytes of stack or more, a second run
    /// on the same CPU overwrites the first one's (see `bpf_stack`).
    #[test]
    fn uprobe_programs_stay_off_the_private_stack() {
        if !built_in() {
            return;
        }
        let programs = bpf_stack::program_stacks(OBJECT).expect("the eBPF object parses");
        for p in &programs {
            println!(
                "{:<12} {:<26} {:>4} bytes{}",
                p.section,
                p.name,
                p.depth,
                if p.calls_subprograms { ", calls subprograms" } else { "" }
            );
        }
        assert!(programs.iter().filter(|p| p.subprogram()).all(|p| !p.private_stack()), "subprograms are small");
        let uprobes: Vec<_> = programs.iter().filter(|p| p.preemptible()).collect();
        let expected = ALLOC_FUNCTIONS.len() + FREE_FUNCTIONS.len() + 1 + USDT_PROBES.len();
        assert_eq!(uprobes.len(), expected, "every allocation probe, alloc_return and the annotation probes");
        assert_eq!(bpf_stack::private_stack_risk(OBJECT), None);
        // The analysis does see large stacks: the tracepoint programs, which
        // the kernel never runs twice at once on a CPU, have them.
        assert!(programs.iter().any(|p| !p.preemptible() && p.private_stack()));
    }
}
