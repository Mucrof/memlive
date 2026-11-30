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

pub mod tracefs;
pub mod translate;

use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::Sender;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use aya::maps::{Array, HashMap, MapData, PerCpuArray, RingBuf};
use aya::programs::TracePoint;
use aya::{Ebpf, EbpfLoader};
use mv_core::{Body, Event, Message, Source};
use mv_ebpf_common::{Config, Record, role, rss};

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

#[derive(Clone, Debug)]
pub struct TraceConfig {
    /// Size of the ring buffer between kernel and user side, in bytes (a
    /// power of two, at least one page).
    pub ring_bytes: u32,
    /// Minimum time between two stack-pointer samples of one thread.
    pub sp_interval: Duration,
    /// How often the memory counters are read from the kernel side.
    pub rss_interval: Duration,
}

impl Default for TraceConfig {
    fn default() -> Self {
        TraceConfig {
            ring_bytes: 16 << 20,
            sp_interval: Duration::from_millis(50),
            rss_interval: Duration::from_millis(50),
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

fn resolve_fd(tgid: u32, fd: i32) -> Option<FileInfo> {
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
    let ebpf = EbpfLoader::new().map_max_entries("EVENTS", cfg.ring_bytes).load(OBJECT).map_err(|e| {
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
    Ok(out)
}

impl Tracer {
    /// Starts tracing `pid`. Events go to `tx` as they are read.
    pub fn start(pid: u32, cfg: TraceConfig, tx: Sender<Message>) -> Result<Tracer> {
        let mut ebpf = load(&cfg)?;
        let mut layout = layout();
        layout.sp_interval_ns = cfg.sp_interval.as_nanos() as u64;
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
        let translator = Translator::new(current_brk(pid), resolve_fd);

        let stop = Arc::new(AtomicBool::new(false));
        let stats = Arc::new(TraceStats::default());
        let reader = Reader { ebpf, ring, rss, lost, translator, tx, cfg, stats: stats.clone() };
        let flag = stop.clone();
        let thread = thread::Builder::new()
            .name("mv-ebpf".into())
            .spawn(move || reader.run(&flag))
            .context("spawning the eBPF reader thread")?;
        Ok(Tracer { stop, thread: Some(thread), stats, missing })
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
    translator: Translator,
    tx: Sender<Message>,
    cfg: TraceConfig,
    stats: Arc<TraceStats>,
}

/// How often records are collected. The kernel side does not wake the
/// reader for each record (only when a lot is waiting), so this is also the
/// usual delay before an event is seen.
const POLL_MS: i32 = 10;

impl Reader {
    fn run(mut self, stop: &AtomicBool) {
        let mut last_counters = Instant::now();
        let mut rss_updates = 0u64;
        let mut lost_seen = 0u64;
        let mut batch = Vec::new();
        while !stop.load(Ordering::Relaxed) {
            let mut pfd = libc::pollfd { fd: self.ring.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            // SAFETY: one valid pollfd.
            unsafe { libc::poll(&mut pfd, 1, POLL_MS) };
            while let Some(item) = self.ring.next() {
                if item.len() >= size_of::<Record>() {
                    // SAFETY: the kernel side writes whole `Record`s; the
                    // ring gives no alignment guarantee, hence unaligned.
                    let r: Record = unsafe { std::ptr::read_unaligned(item.as_ptr().cast()) };
                    self.translator.translate(&r, &mut batch);
                    self.stats.records.fetch_add(1, Ordering::Relaxed);
                }
            }
            if last_counters.elapsed() >= self.cfg.rss_interval {
                last_counters = Instant::now();
                self.read_counters(&mut rss_updates, &mut lost_seen, &mut batch);
            }
            if !batch.is_empty() && self.tx.send(Message::Events(std::mem::take(&mut batch))).is_err() {
                return;
            }
        }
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
