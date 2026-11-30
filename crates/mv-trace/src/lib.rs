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
pub mod inherit;
pub mod inspect;
pub mod symbols;
pub mod tracefs;
pub mod translate;
pub mod usdt;

use std::os::fd::{AsFd, AsRawFd};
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

use crate::inherit::InheritedProbes;
use crate::symbols::Symbols;
use crate::translate::{FileInfo, Translator};

/// Where the events of the target's child processes go when they are
/// followed from their fork. The tracer and the agent's reader then watch the
/// children along with the target, and send each one's events to a stream of
/// its own.
pub trait Streams: Send + Sync {
    /// `child`, a child process of `parent`, starts: as a copy of it
    /// (`copy`, a fork), or with a program of its own (it shared its
    /// parent's memory, as `vfork` and `posix_spawn` make it, and then
    /// executed one). `source` says who reports it (eBPF or the agent;
    /// both report the same child when a program is launched as root, and
    /// share its stream). Returns where its events go, or `None` if it is
    /// not followed. Called before any event of the child is read: the
    /// stream must exist by then, even if nothing reads it yet.
    fn open(&self, parent: u32, child: u32, copy: bool, source: Source) -> Option<SyncSender<Message>>;
}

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
    /// The target's children are followed from their fork.
    pub follows_forks: bool,
    /// Stops after the reader, which holds its sender.
    _symbols: Symbols,
}

/// Whether the file at `path` is a C library, by its name.
/// Reads a file of `/proc` as text, as `mv_proc::target::read_text` does:
/// paths and thread names in it need not be UTF-8, and bytes that are not
/// become U+FFFD rather than the whole file failing to read.
pub(crate) fn read_text(path: impl AsRef<Path>) -> std::io::Result<String> {
    let bytes = std::fs::read(path)?;
    Ok(String::from_utf8(bytes).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()))
}

/// The fields of a line of `/proc/<pid>/maps` these functions need. The
/// path is the rest of the line, which may hold spaces.
struct MapsLine<'a> {
    perms: &'a str,
    dev: &'a str,
    inode: &'a str,
    path: String,
}

fn maps_line(line: &str) -> Option<MapsLine<'_>> {
    let mut f = line.split_whitespace();
    let (_range, perms, _offset, dev, inode) = (f.next()?, f.next()?, f.next()?, f.next()?, f.next()?);
    Some(MapsLine { perms, dev, inode, path: f.collect::<Vec<_>>().join(" ") })
}

fn is_libc(path: &str) -> bool {
    let file = path.rsplit('/').next().unwrap_or("");
    file.starts_with("libc.so") || file.starts_with("libc-")
}

/// The C library `pid` uses, as a path that reaches it from our mount
/// namespace too (through /proc/<pid>/root).
/// The allocator `pid` calls malloc in: a malloc library it maps, which
/// takes malloc and free over from the C library (jemalloc, tcmalloc or
/// mimalloc, linked in or preloaded), else its C library. Programs that
/// link an allocator in statically (Rust's global allocators) are not
/// told apart here.
fn allocator_of(pid: u32) -> Option<String> {
    let maps = read_text(format!("/proc/{pid}/maps")).ok()?;
    let library = maps.lines().filter_map(maps_line).find(|l| is_malloc_library(&l.path)).map(|l| l.path);
    library.map(|path| format!("/proc/{pid}/root{path}")).or_else(|| libc_of(pid))
}

/// A library whose malloc and free replace the C library's.
fn is_malloc_library(path: &str) -> bool {
    let file = path.rsplit('/').next().unwrap_or("");
    ["libjemalloc.so", "libtcmalloc.so", "libtcmalloc_minimal.so", "libmimalloc.so"].iter().any(|l| file.starts_with(l))
}

fn libc_of(pid: u32) -> Option<String> {
    mapped_libc(pid).map(|(path, _)| format!("/proc/{pid}/root{path}"))
}

/// The C library `pid` maps, as its maps file names it, with the file's
/// device and inode.
fn mapped_libc(pid: u32) -> Option<(String, FileId)> {
    let maps = crate::read_text(format!("/proc/{pid}/maps")).ok()?;
    maps.lines().filter_map(maps_line).find_map(|l| {
        if !is_libc(&l.path) {
            return None;
        }
        let (major, minor) = l.dev.split_once(':')?;
        let dev = (u32::from_str_radix(major, 16).ok()?, u32::from_str_radix(minor, 16).ok()?);
        Some((l.path, FileId { dev, inode: l.inode.parse().ok()? }))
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
    let Ok(maps) = crate::read_text(format!("/proc/{pid}/maps")) else { return 0 };
    let mut files: Vec<String> = maps
        .lines()
        .filter_map(maps_line)
        .filter(|l| l.perms.contains('x') && l.path.starts_with('/'))
        .map(|l| l.path)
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

/// Puts the allocation probes on the C library of `pid` (or on `object`).
/// With `inherited`, through probes that the threads and processes it
/// creates inherit (see [`inherit`]), so that its child processes are
/// traced too.
fn attach_allocator(
    ebpf: &mut Ebpf,
    pid: u32,
    object: Option<&str>,
    inherited: Option<&mut InheritedProbes>,
) -> Result<String, String> {
    // A uprobe program on a private stack can crash the kernel (see
    // `bpf_stack`); the test of this crate keeps that from being built, and
    // this keeps a build with another compiler from attaching one.
    if let Some(why) = bpf_stack::private_stack_risk(OBJECT) {
        return Err(why);
    }
    let libc = match object {
        Some(path) => path.to_string(),
        // A program without a shared C library has its malloc in itself.
        None => allocator_of(pid).unwrap_or_else(|| format!("/proc/{pid}/exe")),
    };
    if let Some(probes) = inherited {
        attach_inherited(ebpf, pid, &libc, probes)?;
        return Ok(libc.split("/root").nth(1).unwrap_or(&libc).to_string());
    }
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
    let mut shown = libc.split("/root").nth(1).unwrap_or(&libc).to_string();
    // An allocator linked into the program itself, which it calls instead
    // of malloc (Rust's mimalloc and jemalloc crates).
    let exe = format!("/proc/{pid}/exe");
    for (name, set) in STATIC_ALLOCATORS {
        let mut probed = 0;
        for &(symbol, prog, ret) in *set {
            if attach_at(ebpf, prog, symbol, &exe, scope).is_ok() {
                probed += 1;
                if ret {
                    attach_at(ebpf, "alloc_return", symbol, &exe, scope)?;
                }
            }
        }
        if probed > 0 {
            shown = format!("{shown} and {name} in the program ({probed} functions)");
        }
    }
    Ok(shown)
}

/// Puts the uprobe program `prog` on `symbol` of the file at `path`.
fn attach_at(ebpf: &mut Ebpf, prog: &str, symbol: &str, path: &str, scope: UProbeScope) -> Result<(), String> {
    let p: &mut UProbe = ebpf
        .program_mut(prog)
        .ok_or_else(|| format!("{prog} missing from the object"))?
        .try_into()
        .map_err(|e| format!("{e}"))?;
    if p.fd().is_err() {
        p.load().map_err(|e| format!("the kernel rejected {prog}: {e}"))?;
    }
    p.attach([symbol], path, scope).map(|_| ()).map_err(|e| format!("{symbol}: {e}"))
}

/// Allocators that programs link in statically and call by names of their
/// own, not through malloc: what Rust's mimalloc and tikv-jemallocator
/// crates call (C functions, which the Rust caller cannot inline). Each
/// function with the probe that reads its arguments right (the size
/// first; for reallocations the block, then the size; for frees the block,
/// then the size if any) and whether its return is probed. The probes
/// count calls nested in a probed call once, so functions calling each
/// other are not reported twice.
/// A function of an allocator: its symbol, the probe on its entry, and
/// whether its return is probed too.
type Probe = (&'static str, &'static str, bool);

const STATIC_ALLOCATORS: &[(&str, &[Probe])] = &[
    (
        "mimalloc",
        &[
            ("mi_malloc", "malloc_enter", true),
            ("mi_malloc_aligned", "malloc_enter", true),
            ("mi_zalloc", "malloc_enter", true),
            ("mi_zalloc_aligned", "malloc_enter", true),
            ("mi_calloc", "calloc_enter", true),
            ("mi_realloc", "realloc_enter", true),
            ("mi_realloc_aligned", "realloc_enter", true),
            ("mi_free", "free_entry", false),
        ],
    ),
    (
        "jemalloc",
        &[
            ("_rjem_malloc", "malloc_enter", true),
            ("_rjem_mallocx", "malloc_enter", true),
            ("_rjem_calloc", "calloc_enter", true),
            ("_rjem_realloc", "realloc_enter", true),
            ("_rjem_rallocx", "realloc_enter", true),
            ("_rjem_free", "free_entry", false),
            ("_rjem_sdallocx", "free_sized_entry", false),
            ("_rjem_dallocx", "free_entry", false),
        ],
    ),
];

/// [`attach_allocator`] through tracefs, for probes the target's threads
/// pass on to what they create.
fn attach_inherited(ebpf: &mut Ebpf, pid: u32, libc: &str, probes: &mut InheritedProbes) -> Result<(), String> {
    let symbols: Vec<&str> = ALLOC_FUNCTIONS.iter().chain(FREE_FUNCTIONS).map(|&(s, _)| s).collect();
    let offsets = inherit::offsets(libc, &symbols).map_err(|e| format!("{e:#}"))?;
    let at = |s: &str| symbols.iter().position(|x| *x == s).and_then(|i| offsets[i]);
    let tids = inherit::threads(pid);
    let mut put_in = |path: &str, prog: &str, offset: u64, ret: bool| -> Result<(), String> {
        let p: &mut UProbe = ebpf
            .program_mut(prog)
            .ok_or_else(|| format!("{prog} missing from the object"))?
            .try_into()
            .map_err(|e| format!("{e}"))?;
        if p.fd().is_err() {
            p.load().map_err(|e| format!("the kernel rejected {prog}: {e}"))?;
        }
        let fd = p.fd().map_err(|e| format!("{e}"))?;
        probes.attach(fd.as_fd(), path, offset, ret, &tids).map_err(|e| format!("{e:#}"))
    };
    let mut put = |prog: &str, offset: u64, ret: bool| put_in(libc, prog, offset, ret);
    for &(symbol, prog) in ALLOC_FUNCTIONS {
        match at(symbol) {
            Some(offset) if put(prog, offset, false).is_ok() => put("alloc_return", offset, true)?,
            _ if symbol == "malloc" => return Err(format!("cannot probe malloc in {libc}")),
            _ => {}
        }
    }
    let frees =
        FREE_FUNCTIONS.iter().filter(|&&(symbol, prog)| at(symbol).is_some_and(|o| put(prog, o, false).is_ok()));
    if frees.count() == 0 {
        return Err(format!("cannot probe free in {libc}"));
    }
    drop(put);
    // An allocator linked into the program (see STATIC_ALLOCATORS). Its
    // children that run other programs are not probed there.
    let exe = format!("/proc/{pid}/exe");
    for (_, set) in STATIC_ALLOCATORS {
        let names: Vec<&str> = set.iter().map(|p| p.0).collect();
        let Ok(found) = inherit::offsets(&exe, &names) else { continue };
        for (&(_, prog, ret), offset) in set.iter().zip(found) {
            if let Some(offset) = offset
                && put_in(&exe, prog, offset, false).is_ok()
                && ret
            {
                put_in(&exe, "alloc_return", offset, true)?;
            }
        }
    }
    // Threads made while the events were opened one by one have only some
    // of them: open them all for those, until no new thread turns up.
    for _ in 0..16 {
        if probes.cover(&inherit::threads(pid)).map_err(|e| format!("{e:#}"))? == 0 {
            break;
        }
    }
    Ok(())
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
    let maps = crate::read_text(format!("/proc/{pid}/maps")).ok()?;
    let heap = maps.lines().find(|l| l.ends_with("[heap]")).and_then(|l| {
        let range = l.split_whitespace().next()?;
        u64::from_str_radix(range.split('-').nth(1)?, 16).ok()
    });
    heap.or_else(|| {
        let stat = crate::read_text(format!("/proc/{pid}/stat")).ok()?;
        // Fields after the command name, which is in parentheses and may
        // contain spaces: field 3 is the first one after ")".
        let rest = stat.rsplit_once(')')?.1;
        rest.split_whitespace().nth(47 - 3)?.parse().ok()
    })
}

/// The memory counters of `pid` from `/proc/<pid>/status`, as `RSS` slots.
fn status_counters(pid: u32) -> Vec<(u32, u64)> {
    let Ok(text) = crate::read_text(format!("/proc/{pid}/status")) else { return Vec::new() };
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
    /// Starts tracing `pid`. Events go to `tx` as they are read. With
    /// `streams`, the target's child processes are followed from their fork:
    /// each is watched with the target, and its events go where `streams` says.
    /// State mode does not follow them: its table of live blocks is keyed by
    /// address, which a forked child shares with its parent.
    pub fn start(
        pid: u32,
        cfg: TraceConfig,
        tx: SyncSender<Message>,
        streams: Option<Arc<dyn Streams>>,
    ) -> Result<Tracer> {
        let streams = streams.filter(|_| cfg.alloc != AllocMode::State);
        let mut ebpf = load(&cfg)?;
        let mut layout = layout();
        layout.sp_interval_ns = cfg.sp_interval.as_nanos() as u64;
        layout.min_alloc = cfg.min_alloc;
        layout.alloc_state_mode = (cfg.alloc == AllocMode::State) as u32;
        layout.follow_forks = streams.is_some() as u32;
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

        // Followed children need probes they inherit; without tracefs,
        // only the target's allocations are traced.
        let mut inherited = match (&streams, cfg.alloc) {
            (Some(_), AllocMode::Events) => match InheritedProbes::new() {
                Ok(p) => Some(p),
                Err(e) => {
                    missing.push(format!("allocations of child processes: {e:#}"));
                    None
                }
            },
            _ => None,
        };
        let object = cfg.allocator_object.clone().or_else(|| allocator_of(pid));
        let allocator = match cfg.alloc {
            AllocMode::Off => Err("off".to_string()),
            _ => attach_allocator(&mut ebpf, pid, object.as_deref(), inherited.as_mut()),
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
        let follows_forks = streams.is_some();
        let launch_exec = cfg.from_start;
        let target =
            Proc { tx: tx.clone(), translator, calls: CallCounts::default(), batch: Vec::new(), symbols: None };
        let reader = Reader {
            ebpf,
            ring,
            rss,
            lost,
            live: state_mode.then_some(live),
            known: StdHashMap::new(),
            followed: Followed {
                pid,
                procs: StdHashMap::from([(pid, target)]),
                owners: StdHashMap::new(),
                streams,
                heap_traced: allocator.is_ok(),
                unwatch: Vec::new(),
            },
            inherited,
            tx,
            cfg,
            stats: stats.clone(),
            cost: uprobe_cost.clone().ok(),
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
            follows_forks,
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

/// A process whose records the reader turns into events: the target, or
/// a child process followed from its fork, with an address space of its own and
/// so a translator of its own.
struct Proc {
    tx: SyncSender<Message>,
    translator: Translator,
    calls: CallCounts,
    /// Its events read so far in this round.
    batch: Vec<Event>,
    /// A child's own symbolizer, since what is mapped where may change
    /// differently in it after the fork. The target's belongs to the
    /// tracer.
    symbols: Option<Symbols>,
}

/// The processes a reader follows: the target, and when children are
/// followed, the child processes created since.
struct Followed {
    /// The target.
    pid: u32,
    /// The processes followed, by pid.
    procs: StdHashMap<u32, Proc>,
    /// Processes that share another's address space (made by `vfork` or
    /// `posix_spawn`, until they execute a program), with the followed
    /// process whose address space it is.
    owners: StdHashMap<u32, u32>,
    /// Where the events of child processes go, when they are followed.
    streams: Option<Arc<dyn Streams>>,
    /// Whether allocations are traced.
    heap_traced: bool,
    /// Processes to take out of the kernel side's targets.
    unwatch: Vec<u32>,
}

impl Followed {
    fn target(&mut self) -> &mut Proc {
        self.procs.get_mut(&self.pid).expect("the target is always followed")
    }

    /// Sends what each process's batch holds, the target's first, so that
    /// a child's stream is announced before its events can hold the reader
    /// up. False once the target's pipeline is gone. A child whose stream
    /// is gone (its session was closed, or never opened) is no longer
    /// followed.
    fn send(&mut self) -> bool {
        let target = self.target();
        if !target.batch.is_empty() && target.tx.send(Message::Events(std::mem::take(&mut target.batch))).is_err() {
            return false;
        }
        let mut gone = Vec::new();
        for (&pid, p) in self.procs.iter_mut().filter(|(pid, _)| **pid != self.pid) {
            if !p.batch.is_empty() && p.tx.send(Message::Events(std::mem::take(&mut p.batch))).is_err() {
                gone.push(pid);
            }
        }
        for pid in gone {
            self.unfollow(pid, false);
        }
        true
    }

    /// A process was created, executed a program or exited (`r`, a record
    /// of `owner`'s address space, already translated): keeps track of
    /// which processes are followed and whose address space each uses.
    fn lifecycle(&mut self, owner: u32, r: &Record) {
        let a = r.args;
        match r.kind {
            kind::TASK_NEW => {
                let (child, flags) = (a[0] as u32, a[1]);
                if flags & CLONE_THREAD != 0 {
                    return;
                }
                if flags & CLONE_VM != 0 {
                    self.owners.insert(child, owner);
                } else {
                    self.follow(owner, child, r.ts_ns, true);
                }
            }
            kind::EXEC if a[1] != 0 => {
                // It shared `owner`'s memory and now has its own, with the
                // program it executed: a child process (reported in the
                // owner's stream already).
                self.owners.remove(&r.tgid);
                self.follow(owner, r.tgid, r.ts_ns, false);
                if let Some(p) = self.procs.get_mut(&r.tgid) {
                    let name = translate::comm_name([a[2], a[3]]);
                    p.batch.push(Event::new(r.ts_ns, Source::Ebpf, Body::Exec { name }));
                }
            }
            kind::EXEC if owner != self.pid => {
                // A followed child executed a program: a new epoch, whose
                // allocations are traced from its first one, and whose
                // addresses hold other code.
                let traced = self.heap_traced;
                if let Some(p) = self.procs.get_mut(&owner) {
                    p.translator.forget_stacks();
                    if traced {
                        p.batch.push(Event::new(r.ts_ns, Source::Ebpf, Body::HeapTraced { from_start: true }));
                    }
                }
            }
            kind::TASK_EXIT => {
                let (tid, last) = (a[0] as u32, a[1] != 0);
                if r.tgid != owner && (last || tid == r.tgid) {
                    self.owners.remove(&r.tgid);
                } else if last && owner != self.pid {
                    // The child's last thread: nothing more will come, and
                    // the kernel side forgot it already.
                    self.unfollow(owner, true);
                }
            }
            _ => {}
        }
    }

    /// Follows `child`, a child process of `parent` created at `ts`, as a
    /// copy of it or (`copy` false) with a program of its own.
    fn follow(&mut self, parent: u32, child: u32, ts: u64, copy: bool) {
        let Some(streams) = &self.streams else { return };
        let Some(tx) = streams.open(parent, child, copy, Source::Ebpf) else {
            self.unwatch(child);
            return;
        };
        let symbols = Symbols::spawn(child, tx.clone(), mv_core_clock, Source::Ebpf);
        let translator = match self.procs.get(&parent) {
            Some(p) if copy => p.translator.fork(ts, Some(symbols.sender())),
            _ => Translator::new(None, resolve_fd).with_symbolizer(symbols.sender()),
        };
        let mut batch = Vec::new();
        if !copy && self.heap_traced {
            batch.push(Event::new(ts, Source::Ebpf, Body::HeapTraced { from_start: true }));
        }
        self.procs.insert(child, Proc { tx, translator, calls: CallCounts::default(), batch, symbols: Some(symbols) });
    }

    /// Stops following child `pid`: sends what it has, takes it out of the
    /// kernel side's targets unless it `exited` (they forget it then), and
    /// lets its symbolizer go in the background (it may wait for room in
    /// the child's stream).
    fn unfollow(&mut self, pid: u32, exited: bool) {
        let Some(mut p) = self.procs.remove(&pid) else { return };
        if !p.batch.is_empty() {
            let _ = p.tx.send(Message::Events(std::mem::take(&mut p.batch)));
        }
        self.owners.retain(|_, o| *o != pid);
        if !exited {
            self.unwatch(pid);
        }
        if let Some(symbols) = p.symbols.take() {
            let _ = thread::Builder::new().name("mv-symbols-end".into()).spawn(move || drop(symbols));
        }
    }

    /// Takes `pid` out of the processes the kernel side watches, once the
    /// records read so far are sent.
    fn unwatch(&mut self, pid: u32) {
        self.unwatch.push(pid);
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
    /// The target and the child processes followed with it.
    followed: Followed,
    /// Probes the target's threads pass on to the threads and processes
    /// they create (see [`inherit`]), when children are followed.
    inherited: Option<InheritedProbes>,
    /// The target's stream.
    tx: SyncSender<Message>,
    cfg: TraceConfig,
    stats: Arc<TraceStats>,
    /// What a traced call costs the program, when it was measured.
    cost: Option<calibrate::UprobeCost>,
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

const CLONE_VM: u64 = 0x100;
const CLONE_THREAD: u64 = 0x10000;

impl Reader {
    fn run(mut self, stop: &AtomicBool) {
        let mut last_counters = Instant::now();
        let mut last_scan = Instant::now();
        let mut last_cost = Instant::now();
        let mut last_verify = Instant::now();
        let mut rss_updates = 0u64;
        let mut lost_seen = 0u64;
        while !stop.load(Ordering::Relaxed) {
            let mut pfd = libc::pollfd { fd: self.ring.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            // SAFETY: one valid pollfd.
            unsafe { libc::poll(&mut pfd, 1, POLL_MS) };
            // An exec of the target among the records, handled once they
            // are read (the ring is borrowed meanwhile); its events carry
            // the exec's time, which orders them.
            let mut exec_at = None;
            // At most a batch per round, as the pipeline's stages take
            // them: under a steady stream the ring never empties, and the
            // events read would pile up here unsent. What is left is read
            // at once in the next round (the ring stays readable).
            let mut read = 0;
            while read < mv_core::MAX_BATCH {
                let Some(item) = self.ring.next() else { break };
                read += 1;
                if item.len() < 12 {
                    continue;
                }
                let kind = u32::from_ne_bytes(item[..4].try_into().expect("4 bytes"));
                // Every record starts with its kind, thread and process.
                // mviewer's own come from measuring what a probe costs.
                let tgid = u32::from_ne_bytes(item[8..12].try_into().expect("4 bytes"));
                if tgid == self.own_pid {
                    continue;
                }
                // The followed process whose address space it is.
                let f = &mut self.followed;
                let owner = if tgid == f.pid { tgid } else { f.owners.get(&tgid).copied().unwrap_or(tgid) };
                // A child that is not followed (any more): nothing to show.
                let Some(p) = f.procs.get_mut(&owner) else { continue };
                // SAFETY (all reads): the kernel side writes whole records of
                // the type its kind says; the ring gives no alignment
                // guarantee, hence unaligned reads.
                if kind == kind::ALLOC && item.len() >= size_of::<AllocRecord>() {
                    let r: AllocRecord = unsafe { std::ptr::read_unaligned(item.as_ptr().cast()) };
                    p.calls.allocs += 1;
                    p.translator.translate_alloc(&r, &mut p.batch);
                } else if matches!(
                    kind,
                    kind::MMAP | kind::MUNMAP | kind::MREMAP | kind::MPROTECT | kind::BRK | kind::MADVISE
                ) && item.len() >= size_of::<MapRecord>()
                {
                    let m: MapRecord = unsafe { std::ptr::read_unaligned(item.as_ptr().cast()) };
                    p.translator.translate_map(&m, &mut p.batch);
                } else if matches!(kind, kind::POOL_ALLOC | kind::POOL_FREE | kind::MARK)
                    && item.len() >= size_of::<NoteRecord>()
                {
                    let r: NoteRecord = unsafe { std::ptr::read_unaligned(item.as_ptr().cast()) };
                    p.translator.translate_note(&r, &mut p.batch);
                } else if item.len() >= size_of::<Record>() {
                    let r: Record = unsafe { std::ptr::read_unaligned(item.as_ptr().cast()) };
                    p.calls.frees += (kind == kind::FREE) as u64;
                    p.translator.translate(&r, &mut p.batch);
                    if matches!(kind, kind::TASK_NEW | kind::TASK_EXIT | kind::EXEC) {
                        if kind == kind::EXEC && owner == self.pid && r.args[1] == 0 {
                            exec_at = Some(r.ts_ns);
                        }
                        f.lifecycle(owner, &r);
                    }
                }
                self.stats.records.fetch_add(1, Ordering::Relaxed);
            }
            if let Some(ts) = exec_at {
                if std::mem::take(&mut self.launch_exec) {
                    let batch = &mut self.target().batch;
                    batch.retain(|e| e.ts_ns != ts || !matches!(e.body, Body::Exec { .. }));
                } else {
                    self.after_exec(ts);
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
                self.scan_live();
            }
            if last_counters.elapsed() >= self.cfg.rss_interval {
                last_counters = Instant::now();
                self.read_counters(&mut rss_updates, &mut lost_seen);
            }
            if let Some(cost) = self.cost
                && last_cost.elapsed() >= COST_EVERY
            {
                last_cost = Instant::now();
                // An estimate: each call reported, at the cost measured for
                // its kind of probe. Calls that report nothing (free of a
                // null pointer, calls inside the allocator) are not counted.
                for p in self.followed.procs.values_mut() {
                    let c = &p.calls;
                    let ns = c.allocs as f64 * cost.entry_and_return_ns + c.frees as f64 * cost.entry_ns;
                    let calls = c.allocs + c.frees;
                    let body = Body::TracerCost { calls, sampled: calls, sampled_ns: ns as u64, blocked_ns: 0 };
                    p.batch.push(Event::new(mv_core_clock(), Source::Ebpf, body));
                }
            }
            if !self.send() {
                return;
            }
        }
    }

    fn target(&mut self) -> &mut Proc {
        self.followed.target()
    }

    /// Sends what was read (see [`Followed::send`]); false once the
    /// target's pipeline is gone. Takes the processes no longer followed
    /// out of the kernel side's targets.
    fn send(&mut self) -> bool {
        let alive = self.followed.send();
        for pid in std::mem::take(&mut self.followed.unwatch) {
            // A new process may have the pid by now, and be followed.
            if self.followed.procs.contains_key(&pid) {
                continue;
            }
            if let Some(Ok(mut targets)) = self.ebpf.map_mut("TARGETS").map(HashMap::<_, u32, u32>::try_from) {
                let _ = targets.remove(&pid);
            }
        }
        alive
    }

    /// The target executed a new program. Its allocations are traced from its
    /// first one, so the heap starts over with nothing unknown, as for a
    /// launched program; and the C library it maps is compared with the one
    /// probed, since it may be another.
    fn after_exec(&mut self, ts: u64) {
        if self.probed.is_none() {
            return;
        }
        self.target().batch.push(Event::new(ts, Source::Ebpf, Body::HeapTraced { from_start: true }));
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
        let text = match attach_allocator(&mut self.ebpf, self.pid, Some(&target), self.inherited.as_mut()) {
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
    fn scan_live(&mut self) {
        let Some(live) = &self.live else { return };
        let target = self.followed.procs.get_mut(&self.pid).expect("the target is always followed");
        let batch = &mut target.batch;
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
            let stack = target.translator.intern(frames, b.ts_ns, batch);
            let mut e = Event::new(b.ts_ns, Source::Ebpf, Body::Alloc { addr, size: b.size, stack });
            e.tid = b.tid;
            batch.push(e);
        }
        self.known = seen;
    }

    /// The target's memory counters, and the records lost: those may have
    /// been of any process followed, so each is told.
    fn read_counters(&mut self, rss_updates: &mut u64, lost_seen: &mut u64) {
        let now = mv_core_clock();
        let get = |i| self.rss.get(&i, 0).unwrap_or(0);
        let updates = get(rss::UPDATES);
        if updates != *rss_updates {
            *rss_updates = updates;
            let body =
                Body::Rss { file: get(rss::FILE), anon: get(rss::ANON), swap: get(rss::SWAP), shmem: get(rss::SHMEM) };
            self.target().batch.push(Event::new(now, Source::Ebpf, body));
        }
        let lost: u64 = self.lost.get(&0, 0).map(|v| v.iter().sum()).unwrap_or(0);
        if lost > *lost_seen {
            let count = lost - *lost_seen;
            *lost_seen = lost;
            self.stats.lost.store(lost, Ordering::Relaxed);
            for p in self.followed.procs.values_mut() {
                p.batch.push(Event::new(now, Source::Ebpf, Body::Lost { count }));
                let _ = p.tx.send(Message::Warning(format!(
                    "the eBPF ring buffer overflowed: {count} events lost; the map is corrected by the next /proc \
                     snapshot"
                )));
            }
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
    fn malloc_libraries_are_told_apart_from_others() {
        assert!(is_malloc_library("/usr/lib/x86_64-linux-gnu/libjemalloc.so.2"));
        assert!(is_malloc_library("/usr/lib/libtcmalloc_minimal.so.4"));
        assert!(is_malloc_library("/opt/lib/libmimalloc.so.3.2"));
        assert!(!is_malloc_library("/usr/lib/x86_64-linux-gnu/libc.so.6"));
        assert!(!is_malloc_library("/usr/lib/libmalloc-helper.so"));
    }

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
