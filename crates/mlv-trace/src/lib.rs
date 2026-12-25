//! eBPF tracing for memlive: the loader side.
//!
//! The kernel side (crate `mlv-ebpf`, embedded at build time) reports every
//! system call of the target that changes its address space, and the
//! creation, exit, renaming and stack pointer of its threads. This crate
//! loads those programs, tells them which process to watch, and turns their
//! records into the same events every other collector produces.
//!
//! eBPF needs root (or CAP_BPF and CAP_PERFMON) on most systems. When it is
//! not available, [`Tracer::start`] fails with an explanation, and memlive
//! keeps polling /proc instead.

pub mod agent;
pub mod bpf_stack;
pub mod btf;
pub mod calibrate;
mod calls;
pub mod cfi;
pub mod codefile;
pub mod corestack;
mod cut_short;
mod demangle;
mod dwarf;
mod each_processor;
mod exits;
pub mod fetch;
pub mod frameless;
mod grace;
pub mod inherit;
pub mod inspect;
mod jumps;
mod keeper;
pub mod lastwords;
mod later;
mod library;
mod mapped_array;
pub mod operators;
pub mod python;
mod readable;
mod ring;
pub mod sandbox;
pub mod skips;
mod split;
pub mod symbols;
mod times;
pub mod tracefs;
pub mod translate;
mod unwinders;
pub mod usdt;

use std::ops::Range;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::SyncSender;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use std::collections::HashMap as StdHashMap;
use std::num::NonZeroU32;
use std::path::Path;

use aya::maps::{Array, HashMap, Map, MapData};
use aya::programs::uprobe::UProbeScope;
use aya::programs::{KProbe, TracePoint, UProbe};
use aya::{Ebpf, EbpfLoader};
use mlv_core::ledger::UNTRACED;
use mlv_core::{Body, Collector, Event, Layer, Layers, Loss, Message, Source, Vma};
use mlv_ebpf_common::{
    AllocRecord, AllocWindowRecord, Config, LiveBlock, MapRecord, MapWindowRecord, NoteRecord, Record, kind, lost,
    role, rss,
};

use mlv_proc::elffile::{ElfHeaders, of_32_bits};
use mlv_proc::mapped;
use mlv_proc::poller::PendingCalls;
use mlv_proc::target::{MapsRead, Pin};

use crate::calls::Calls;
use crate::cut_short::reading;
use crate::grace::Grace;
use crate::inherit::{InheritedProbes, Opened};
use crate::mapped_array::MappedArray;
use crate::operators::{Harm, ProbeNew};
use crate::ring::{Bell, Ring, Waiter};
use crate::symbols::{Reading, Symbols};
use crate::translate::{FileInfo, Headers, Translator};
use crate::unwinders::Throws;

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

    /// The streams open now of the children `source` reports: where that
    /// reader's failure is told too.
    fn opened(&self, _source: Source) -> Vec<SyncSender<Message>> {
        Vec::new()
    }
}

/// Runs `body`, the loop of the reader `from` (eBPF's or the agent's), as
/// [`mlv_core::fault::guard_sending`] does, its fault going to the target's
/// stream `tx`. Should it fail, `failed` then does what the failure calls
/// for at once, and the fault goes to the stream of every child the reader
/// reports through `streams` as well, since those lose what it collected
/// for them too. The children come last: a child's stream that no session reads
/// yet can keep the reader waiting for room until the interface follows the
/// child or lets it go.
pub(crate) fn guard_reader<T>(
    from: Collector,
    stops: Layers,
    clock: fn() -> u64,
    tx: &SyncSender<Message>,
    streams: Option<&dyn Streams>,
    failed: impl FnOnce(),
    body: impl FnOnce() -> T,
) -> Option<T> {
    let mut fault = None;
    let report = |f: Event| {
        let told = tx.send(Message::Events(vec![f.clone()])).is_ok();
        fault = Some(f);
        told
    };
    let ran = mlv_core::fault::guard(from, stops, clock, report, body);
    if ran.is_none() {
        failed();
    }
    if let Some(fault) = fault {
        for child in streams.map(|s| s.opened(from.source())).unwrap_or_default() {
            let _ = child.send(Message::Events(vec![fault.clone()]));
        }
    }
    ran
}

/// The compiled programs (empty when built without eBPF support).
static OBJECT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/mlv-ebpf.o"));

/// Whether this build contains the eBPF programs.
pub fn built_in() -> bool {
    !OBJECT.is_empty()
}

/// Why eBPF is of no use to this memlive, if so, whoever runs it.
pub fn unusable() -> Option<&'static str> {
    if !built_in() {
        Some("this memlive was built without eBPF")
    } else if mlv_proc::target::in_a_container() {
        // The eBPF programs are told the program's number as memlive knows it, and compare
        // it with the numbers of the first namespace: they would find nothing, or take the
        // events of another process for the program's.
        Some("memlive runs in a container or in WSL 2, and eBPF only knows the process IDs outside of it")
    } else {
        None
    }
}

/// Why root's uprobes would not trace the allocations of process `pid`, if so.
/// An ordinary user is not told what only root can try.
pub fn uprobes_blocker(pid: u32) -> Option<String> {
    if let Some(why) = unusable() {
        return Some(why.into());
    }
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 { probes_blocker(pid) } else { None }
}

/// Why memlive puts no probes on the functions of `pid`, if it must not.
fn probes_blocker(pid: u32) -> Option<String> {
    // A uprobe program on a private stack can crash the kernel (see
    // `bpf_stack`); the test of this crate keeps that from being built, and
    // this keeps a build with another compiler from attaching one.
    bpf_stack::private_stack_risk(OBJECT).or_else(|| sandbox::return_probes_blocker(pid))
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
    // A kernel without System V IPC has neither, and no such memory either.
    ("enter_shmat", "syscalls", "sys_enter_shmat", false),
    ("exit_shmat", "syscalls", "sys_exit_shmat", false),
    ("enter_shmdt", "syscalls", "sys_enter_shmdt", false),
    ("exit_shmdt", "syscalls", "sys_exit_shmdt", false),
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

/// C++'s operators new and delete, as malloc libraries define them
/// (jemalloc, tcmalloc and mimalloc all do): those call their allocator
/// directly, not malloc, so they are probed apart, each with the program
/// that reads its arguments (the size first; the block first, then its
/// size if given) and whether its return is probed. The C++ library's own
/// operators call malloc, which is probed already. An operator new whose
/// return is probed can throw through the kernel's trampoline, from which
/// `exception_raised` saves the program. Where that does not work, these operators
/// get no probes (see [`operators`]).
const CXX_OPERATORS: &[Probe] = &[
    ("_Znwm", "operator_new_enter", true),
    ("_Znam", "operator_new_enter", true),
    ("_ZnwmRKSt9nothrow_t", "operator_new_enter", true),
    ("_ZnamRKSt9nothrow_t", "operator_new_enter", true),
    ("_ZnwmSt11align_val_t", "operator_new_enter", true),
    ("_ZnamSt11align_val_t", "operator_new_enter", true),
    ("_ZnwmSt11align_val_tRKSt9nothrow_t", "operator_new_enter", true),
    ("_ZnamSt11align_val_tRKSt9nothrow_t", "operator_new_enter", true),
    ("_ZdlPv", "free_entry", false),
    ("_ZdaPv", "free_entry", false),
    ("_ZdlPvRKSt9nothrow_t", "free_entry", false),
    ("_ZdaPvRKSt9nothrow_t", "free_entry", false),
    ("_ZdlPvSt11align_val_t", "free_entry", false),
    ("_ZdaPvSt11align_val_t", "free_entry", false),
    ("_ZdlPvSt11align_val_tRKSt9nothrow_t", "free_entry", false),
    ("_ZdaPvSt11align_val_tRKSt9nothrow_t", "free_entry", false),
    ("_ZdlPvm", "free_sized_entry", false),
    ("_ZdaPvm", "free_sized_entry", false),
    ("_ZdlPvmSt11align_val_t", "free_sized_entry", false),
    ("_ZdaPvmSt11align_val_t", "free_sized_entry", false),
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
    pub alloc: AllocMode,
    /// Allocations smaller than this are not traced, which the events say
    /// ([`Body::SmallBlocksLeftOut`]). 0: all are.
    pub min_alloc: u64,
    /// Most live blocks state mode can hold.
    pub live_capacity: u32,
    /// The files whose allocator is probed: by default the malloc
    /// libraries and the C library the target has mapped. A launched
    /// program is probed before it runs, so the libraries it will map are
    /// named here, or its executable when it is statically linked.
    pub allocator_objects: Vec<String>,
    /// The files whose code a launched program will map: its own and its libraries.
    pub code_to_map: Vec<String>,
    /// The program's executable, where the allocators linked into it are
    /// probed: by default `/proc/PID/exe`, which a launched program does
    /// not show until it has executed (it is still a copy of memlive).
    pub program: Option<String>,
    /// The target has not started yet (it is launched): tracing covers it
    /// from its first instruction.
    pub from_start: bool,
    /// The preload agent, loaded into the running program, traces its
    /// allocations: `alloc` is off, but the program's annotations are traced as
    /// with uprobes, since its calls to the annotation API were bound at its
    /// start, to nothing.
    pub agent_allocs: bool,
    /// Entries of the eBPF programs' table of allocation calls in progress
    /// (`ALLOC_STATE`, 16384 by default): set smaller only to test that the
    /// calls it loses are counted.
    pub alloc_state_entries: Option<u32>,
    /// Whether C++'s operators new of malloc libraries are probed.
    pub probe_new: ProbeNew,
    /// Whether probes are opened on every thread through tracefs (see
    /// [`inherit`]): off, they are opened through perf on one thread, as
    /// where tracefs cannot be used. Set off only to test that.
    pub per_thread_probes: bool,
    /// Where to tell how the target ends.
    pub exit: Option<Arc<mlv_proc::exit::ExitWatch>>,
    /// The program, pinned when collection started (see [`Pin`]): once it
    /// has ended, its pid leaves the kernel side's targets at once, and
    /// nothing more is read by its pid. Without it, the target leaves them with
    /// its last thread, where the kernel says which thread is a process's last,
    /// unless that thread had exited before tracing started.
    pub pin: Option<Arc<Pin>>,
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
            allocator_objects: Vec::new(),
            code_to_map: Vec::new(),
            program: None,
            from_start: false,
            agent_allocs: false,
            alloc_state_entries: None,
            probe_new: ProbeNew::default(),
            per_thread_probes: true,
            exit: None,
            pin: None,
        }
    }
}

/// Counters about the tracer itself.
#[derive(Debug, Default)]
pub struct TraceStats {
    pub records: AtomicU64,
    pub lost: AtomicU64,
    /// Records under the program's pid stamped after its end, dropped: by
    /// then another process may have its pid (see `EndWatch`).
    pub after_end: AtomicU64,
    /// Runs of the programs that report changes, which the kernel skipped
    /// (see [`skips`]): of any process, the program's or another's.
    pub skipped_runs: AtomicU64,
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
    /// Annotation probe sites (USDT, from `include/memlive.h`) attached in
    /// the program's files.
    pub annotations: usize,
    /// What a traced allocation call costs the program, as measured on
    /// this machine when tracing started (see `calibrate`), or why it could
    /// not be.
    pub uprobe_cost: Result<calibrate::UprobeCost, String>,
    /// The target's children are followed from their fork.
    pub follows_forks: bool,
    /// Set when the reader failed: polling then takes over the address space.
    failed: Arc<AtomicBool>,
    pending: Arc<Calls>,
    /// Takes the program out of the kernel side's targets as it ends.
    _end_watch: Option<EndWatch>,
    /// Stops after the reader, which holds its sender.
    _symbols: Symbols,
    /// Wakes the reader, which may sleep until a record comes.
    bell: Bell,
}

/// Watches for the program's end through its pin, in a thread blocked on
/// the pidfd, which the kernel makes readable as the program's last thread
/// exits: the watch then notes the time and takes the program's pid out of
/// the kernel side's targets at once. The kernel side takes the target out
/// itself as its last thread exits, but not a program whose last thread had
/// exited before tracing started (a zombie when memlive attached, or one that
/// ended while the tracer was being set up): that exit came before the target
/// was in the map. Its pid stayed a target until the tracer stopped, and once
/// the program's parent had reaped it, eBPF traced the process given its pid in
/// the program's place. Records under the pid stamped after the time noted are
/// dropped by the reader.
struct EndWatch {
    /// An eventfd, written to stop the thread.
    stop: OwnedFd,
    thread: Option<JoinHandle<()>>,
}

impl EndWatch {
    /// Watches `pin`, the program `pid`, whose entry in the kernel side's
    /// targets `targets` holds; stores the time of its end in `end`.
    fn spawn(
        pin: Arc<Pin>,
        pid: u32,
        mut targets: HashMap<MapData, u32, u32>,
        end: Arc<AtomicU64>,
    ) -> Result<EndWatch> {
        // SAFETY: eventfd takes a count and flags, and returns a new
        // descriptor or -1.
        let fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error())
                .context("cannot create the eventfd that stops the watch of the end");
        }
        // SAFETY: a descriptor just made, which nothing else owns.
        let stop = unsafe { OwnedFd::from_raw_fd(fd) };
        let stop_fd = stop.as_raw_fd();
        let thread = thread::Builder::new()
            .name("mlv-ebpf-end".into())
            .spawn(move || {
                let pidfd = pin.fd().map(|fd| fd.as_raw_fd());
                let mut fds = [
                    libc::pollfd { fd: pidfd.unwrap_or(-1), events: libc::POLLIN, revents: 0 },
                    libc::pollfd { fd: stop_fd, events: libc::POLLIN, revents: 0 },
                ];
                // A pin by start time, on a kernel before 5.3, has no
                // descriptor to wait on: it is asked every 100 ms instead.
                let wait = if pidfd.is_some() { -1 } else { 100 };
                let ended = loop {
                    // SAFETY: two pollfds, which outlive the call; the
                    // stop's descriptor stays open until this thread is
                    // joined. A negative descriptor is left out.
                    if unsafe { libc::poll(fds.as_mut_ptr(), 2, wait) } < 0 {
                        if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                            continue;
                        }
                        break false;
                    }
                    if fds[0].revents & libc::POLLIN != 0 {
                        break true;
                    }
                    if fds[1].revents & libc::POLLIN != 0 {
                        break false;
                    }
                    if pidfd.is_none() && pin.ended() {
                        break true;
                    }
                };
                if ended {
                    // The time first: records stamped after it are dropped,
                    // those the kernel side writes until the removal too.
                    // The reader may have seen the end first (see
                    // `Reader::run`): the time it noted stays.
                    let _ = end.compare_exchange(0, mlv_core_clock(), Ordering::AcqRel, Ordering::Acquire);
                    let _ = targets.remove(&pid);
                }
            })
            .context("cannot start the thread that watches for the program's end")?;
        Ok(EndWatch { stop, thread: Some(thread) })
    }
}

impl Drop for EndWatch {
    fn drop(&mut self) {
        let one = 1u64;
        // SAFETY: writes the eight bytes of `one` to the eventfd.
        unsafe { libc::write(self.stop.as_raw_fd(), (&one as *const u64).cast(), 8) };
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// A handle of its own on the hash map `name` of `ebpf`, for another
/// thread: the kernel's map, through a second descriptor.
fn map_handle(ebpf: &Ebpf, name: &str) -> Result<HashMap<MapData, u32, u32>> {
    let Some(aya::maps::Map::HashMap(data)) = ebpf.map(name) else { bail!("{name}: no such hash map") };
    let fd = data.fd().as_fd().try_clone_to_owned().with_context(|| format!("cannot duplicate the {name} map"))?;
    Ok(HashMap::try_from(aya::maps::Map::HashMap(MapData::from_fd(fd)?))?)
}

/// When the kernel side wrote record `item` of `kind`: its `ts_ns`, which
/// is where every record has it but an annotation's. 0 if it is too short.
fn stamped(kind: u32, item: &[u8]) -> u64 {
    let at = match kind {
        kind::POOL_ALLOC | kind::POOL_FREE | kind::MARK => std::mem::offset_of!(NoteRecord, ts_ns),
        kind::ALLOC => std::mem::offset_of!(AllocRecord, ts_ns),
        _ => std::mem::offset_of!(Record, ts_ns),
    };
    item.get(at..at + 8).map_or(0, |b| u64::from_ne_bytes(b.try_into().expect("8 bytes")))
}

/// Reads a file of `/proc` as text, as `mlv_proc::target::read_text` does:
/// paths and thread names in it need not be UTF-8, and bytes that are not
/// become U+FFFD rather than the whole file failing to read.
pub(crate) fn read_text(path: impl AsRef<Path>) -> std::io::Result<String> {
    let bytes = std::fs::read(path)?;
    Ok(String::from_utf8(bytes).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()))
}

/// Whether the file at `path` is a C library, by its name (see
/// `mlv_proc::mapped::is_libc`).
fn is_libc(path: &str) -> bool {
    mapped::is_libc(path.rsplit('/').next().unwrap_or("").as_bytes())
}

/// The file mappings of `pid`, one for each file (the first), read as
/// bytes, whose names pass `wanted`.
fn mapped_files(pid: u32, wanted: impl Fn(&mapped::Mapping) -> bool) -> Vec<mapped::Mapping> {
    let Ok(maps) = mapped::read(pid) else { return Vec::new() };
    let mut files: Vec<mapped::Mapping> = Vec::new();
    for m in maps.into_iter().filter(|m| m.is_file() && wanted(m)) {
        if !files.iter().any(|f| f.same_file(&m)) {
            files.push(m);
        }
    }
    files
}

/// Whether process `pid` maps one of `files`.
fn maps_one_of(pid: u32, files: &[FileId]) -> bool {
    let alike = mapped_files(pid, |m| files.iter().any(|f| f.inode == m.inode));
    alike.iter().filter_map(|m| FileId::of(&probe_path(pid, m)?)).any(|id| files.contains(&id))
}

/// A path that leads uprobes, and the readers that take a path (aya,
/// blazesym), to the very file that mapping `m` of `pid` maps, once it is
/// confirmed as a regular file of the mapping's identity: the mapping's entry
/// in `/proc/PID/map_files`, which root may follow and the program cannot point
/// elsewhere; without that right, the path through the program's root if it
/// leads to the same file. None if the file cannot be confirmed.
fn probe_path(pid: u32, m: &mapped::Mapping) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    let file = mapped::open(pid, m, mapped::MAX_FILE_BYTES).ok()?;
    let same = |path: &str| std::fs::metadata(path).is_ok_and(|md| (md.dev(), md.ino()) == file.id());
    let map_file = format!("/proc/{pid}/map_files/{:x}-{:x}", m.start, m.end);
    if same(&map_file) {
        return Some(map_file);
    }
    // The root through a thread that has one (see
    // `mlv_proc::target::memory_thread`): uprobes follow the path once, as
    // they attach.
    let root = mlv_proc::target::memory_file(pid, "root");
    let through_root = format!("{}{}", root.display(), m.name());
    same(&through_root).then_some(through_root)
}

/// The files `pid` may call malloc in, as paths that reach them from our
/// mount namespace (see [`probe_path`]): the malloc libraries it maps
/// (jemalloc, tcmalloc, mimalloc, linked in or preloaded), whose malloc and
/// free take over from the C library's, then its C library, whose own run
/// when a malloc library is mapped without taking over (opened by a
/// plugin). A program without a shared C library has its malloc in itself.
/// Allocators linked into the program are probed apart (see
/// [`attach_allocator`]).
fn allocator_files(pid: u32) -> Vec<String> {
    let mut files: Vec<String> =
        mapped_files(pid, |m| is_malloc_library(&m.name())).iter().filter_map(|m| probe_path(pid, m)).collect();
    files.extend(libc_of(pid));
    if files.is_empty() {
        files.push(program_path(pid));
    }
    files
}

/// The path of process `pid`'s executable in /proc, through a thread that
/// shows its memory (see `mlv_proc::target::memory_thread`): a main thread
/// that exited while others run on has none.
fn program_path(pid: u32) -> String {
    mlv_proc::target::memory_file(pid, "exe").display().to_string()
}

/// Whether the program file at `path` defines malloc itself: an allocator
/// linked into it that replaces the C library's (a static tcmalloc), or a
/// static program's C library. The dynamic loader then binds every call of
/// malloc, the C library's own included, to the program's, before any
/// preloaded library: the preload agent never sees them.
pub fn defines_malloc(path: &str) -> bool {
    inherit::offsets(path, &["malloc"]).is_ok_and(|found| found[0].is_some())
}

/// Why nothing traces a 32-bit program. The agent is a 64-bit library, the probes
/// read the registers of a 64-bit program's calls, and the kernel has no tracepoints
/// for the system calls of others.
pub const OF_32_BITS: &str = "this is a 32-bit program, for which memlive only shows the map and what is in RAM";

/// Why nothing traces the allocations of the program file at `path`, neither the
/// agent nor uprobes, if the file tells: it is a 32-bit program, or one in Go,
/// which calls no malloc. Go's linker leaves a mark in it. C code can be linked
/// into it too, and then it has a malloc, or loads the C library.
pub fn nothing_to_trace(path: &str) -> Option<&'static str> {
    let file = mapped::open_in(None, Path::new(path), 0, mapped::MAX_FILE_BYTES).ok()?;
    if of_32_bits(&file) {
        return Some(OF_32_BITS);
    }
    let headers = ElfHeaders::read(&file)?;
    let in_go = headers.section(".go.buildinfo").is_some() && headers.section(".interp").is_none();
    (in_go && !defines_malloc(path)).then_some("the program is written in Go, which manages its memory itself")
}

/// Which of the blocks that the probes on the C library or malloc libraries
/// `files` and on the program file `program` report have glibc's chunk header
/// before them.
fn glibc_headers(files: &[String], program: &str) -> Headers {
    let other = |file: &String| {
        let path = shown_path(file);
        is_malloc_library(&path) || mapped::is_musl(path.rsplit('/').next().unwrap_or("").as_bytes())
    };
    if files.iter().any(other) {
        return Headers::None;
    }
    // The file of a static program defines malloc, which is glibc's if what
    // glibc keeps with it is there too.
    let linked = STATIC_ALLOCATORS.iter().flat_map(|(_, set)| set.iter().map(|p| p.0));
    let symbols: Vec<&str> = ["malloc", "__libc_mallopt"].into_iter().chain(linked).collect();
    let Ok(found) = inherit::offsets(program, &symbols) else { return Headers::All };
    let defined: Vec<bool> = found.iter().map(Option::is_some).collect();
    match (defined[0] && !defined[1], defined[2..].contains(&true)) {
        (true, _) => Headers::None,
        (false, true) => Headers::Some,
        (false, false) => Headers::All,
    }
}

/// The allocator other than the C library's that the program at `path`
/// will use, if any: a malloc library its loader maps (`objects`, as
/// `mlv_proc::launch::loaded_objects` lists them), or a malloc of its own.
/// Uprobes follow either, on the allocator's own functions and C++
/// operators; the preload agent follows a malloc library but cannot come before
/// a malloc of the program's own ([`defines_malloc`]).
pub fn other_allocator(path: &str, objects: &[(String, std::path::PathBuf)]) -> Option<String> {
    let library = objects.iter().map(|(_, p)| p.to_string_lossy()).find(|p| is_malloc_library(p));
    match library {
        Some(p) => Some(p.rsplit('/').next().unwrap_or(&p).to_string()),
        None => defines_malloc(path).then(|| "a malloc of its own".to_string()),
    }
}

/// The allocators of running program `pid` that are not glibc's malloc, whose
/// blocks a heap walk cannot find: the malloc libraries it maps, a malloc that
/// its file defines beside a shared C library's, and those linked into it (see
/// [`Linked`]). The program need not use them all.
pub fn allocators_beside_glibc(pid: u32) -> Vec<String> {
    let name = |m: &mapped::Mapping| m.name().rsplit('/').next().unwrap_or_default().to_string();
    let mut found: Vec<String> = mapped_files(pid, |m| is_malloc_library(&m.name())).iter().map(name).collect();
    // A static program's malloc is its C library's.
    if mapped_libc(pid).is_some() && agent::defines_malloc(pid) {
        found.push("the program's own malloc".into());
    }
    let linked = linked_allocators(&program_path(pid));
    found.extend(linked.probed.into_iter().chain(linked.unnamed).map(String::from));
    found
}

/// The allocators linked into a program file that its code calls
/// directly, never through malloc: mimalloc and jemalloc as Rust's allocator
/// crates build them into a program. The preload agent, which stands in for
/// malloc, sees none of their calls.
#[derive(Debug, Default, PartialEq)]
pub struct Linked {
    /// Those whose functions the file's symbols name: uprobes on them see
    /// the calls ([`STATIC_ALLOCATORS`]).
    pub probed: Vec<&'static str>,
    /// Those that a Rust program's file holds without a symbol table (it
    /// was stripped), found by their messages: nothing finds their
    /// functions, and nothing sees their calls.
    pub unnamed: Vec<&'static str>,
    /// Why the file could not be searched, if it could not: an allocator
    /// linked into it is not ruled out.
    pub unread: Option<String>,
}

/// The allocators linked into the program file at `path` (see [`Linked`]).
pub fn linked_allocators(path: &str) -> Linked {
    let mut linked = Linked::default();
    for (name, set) in STATIC_ALLOCATORS {
        let symbols: Vec<&str> = set.iter().map(|p| p.0).collect();
        match inherit::offsets(path, &symbols) {
            Ok(found) if found.iter().any(Option::is_some) => linked.probed.push(*name),
            Ok(_) => {}
            Err(e) => linked.unread = Some(format!("{e:#}")),
        }
    }
    if linked.probed.is_empty() && linked.unread.is_none() {
        match unnamed_allocators(path) {
            Ok(names) => linked.unnamed = names,
            Err(e) => linked.unread = Some(format!("reading {path}: {e}")),
        }
    }
    linked
}

/// The messages that mark the allocators of [`STATIC_ALLOCATORS`] in a
/// file without symbols: prefixes that every build of them prints with,
/// and so holds.
const ALLOCATOR_MESSAGES: &[(&str, &[u8])] = &[("mimalloc", b"mimalloc: error: "), ("jemalloc", b"<jemalloc>: ")];

/// What every Rust program built with the standard library holds: the
/// variable its panics read. A C program may link an allocator it does not
/// use (python3 links mimalloc, which it uses only when asked to); a Rust
/// program links one for its allocator crate.
const RUST_MARK: &[u8] = b"RUST_BACKTRACE";

/// The allocators of [`STATIC_ALLOCATORS`] that the program file at `path`
/// holds, if it is a Rust program without a symbol table: their messages
/// tell them. A file with a symbol table names their functions where it
/// has them.
fn unnamed_allocators(path: &str) -> std::io::Result<Vec<&'static str>> {
    let file = std::fs::File::open(path)?;
    if has_symbol_table(&file)? {
        return Ok(Vec::new());
    }
    let mut needles = vec![RUST_MARK];
    needles.extend(ALLOCATOR_MESSAGES.iter().map(|(_, message)| *message));
    let found = holds(file, &needles)?;
    if !found[0] {
        return Ok(Vec::new());
    }
    Ok(ALLOCATOR_MESSAGES.iter().zip(&found[1..]).filter(|(_, found)| **found).map(|((name, _), _)| *name).collect())
}

/// Whether the ELF file `file` has a symbol table (`.symtab`, which `strip`
/// removes): a section of type `SHT_SYMTAB`. A file that is not 64-bit
/// little-endian ELF has none.
fn has_symbol_table(file: &std::fs::File) -> std::io::Result<bool> {
    use std::os::unix::fs::FileExt;
    let mut ehdr = [0u8; 64];
    file.read_exact_at(&mut ehdr, 0)?;
    if &ehdr[..4] != b"\x7fELF" || ehdr[4] != 2 || ehdr[5] != 1 {
        return Ok(false);
    }
    let shoff = u64::from_le_bytes(ehdr[0x28..0x30].try_into().expect("8 bytes"));
    let (shentsize, shnum) =
        (u16::from_le_bytes([ehdr[0x3a], ehdr[0x3b]]), u16::from_le_bytes([ehdr[0x3c], ehdr[0x3d]]));
    // Section headers of ELF's own size, whatever the count (65535 at most).
    if shoff == 0 || shentsize != 64 {
        return Ok(false);
    }
    let mut table = vec![0u8; 64 * shnum as usize];
    file.read_exact_at(&mut table, shoff)?;
    const SHT_SYMTAB: u32 = 2;
    Ok(table.as_chunks::<64>().0.iter().any(|sh| u32::from_le_bytes([sh[4], sh[5], sh[6], sh[7]]) == SHT_SYMTAB))
}

/// Which of `needles` the bytes of `from` hold, read a piece at a time.
fn holds(mut from: impl std::io::Read, needles: &[&[u8]]) -> std::io::Result<Vec<bool>> {
    // The end of a piece kept for the next, should a needle span the two.
    let keep = needles.iter().map(|n| n.len()).max().unwrap_or(1) - 1;
    let mut found = vec![false; needles.len()];
    let mut piece = vec![0u8; 1 << 20];
    let mut len = 0;
    loop {
        let n = from.read(&mut piece[len..])?;
        if n == 0 {
            return Ok(found);
        }
        len += n;
        for (found, needle) in found.iter_mut().zip(needles) {
            *found = *found || piece[..len].windows(needle.len()).any(|w| w[0] == needle[0] && w == *needle);
        }
        let start = len.saturating_sub(keep);
        piece.copy_within(start..len, 0);
        len -= start;
    }
}

/// A library whose malloc and free replace the C library's.
pub fn is_malloc_library(path: &str) -> bool {
    let file = path.rsplit('/').next().unwrap_or("");
    ["libjemalloc.so", "libtcmalloc.so", "libtcmalloc_minimal.so", "libmimalloc.so"].iter().any(|l| file.starts_with(l))
        || sanitizer(path).is_some()
}

/// The sanitizer whose runtime the library at `path` is, if it is one: the
/// checks that gcc and clang build into a program with `-fsanitize=`. The
/// runtime has a malloc of its own, and the program starts it before
/// everything else, the C library included. AddressSanitizer's ends the program
/// if another library was loaded before it.
pub fn sanitizer(path: &str) -> Option<&'static str> {
    const NAMES: [(&str, &str); 4] = [
        ("asan", "AddressSanitizer"),
        ("hwasan", "HWAddressSanitizer"),
        ("lsan", "LeakSanitizer"),
        ("tsan", "ThreadSanitizer"),
    ];
    let file = path.rsplit('/').next().unwrap_or("");
    // gcc's is libasan.so.8, clang's libclang_rt.asan-x86_64.so.
    let name = file.strip_prefix("libclang_rt.").or_else(|| file.strip_prefix("lib"))?;
    let is = |short: &str| name.strip_prefix(short).is_some_and(|rest| rest.starts_with(['.', '-']));
    NAMES.iter().find(|(short, _)| is(short)).map(|(_, name)| *name)
}

/// The C library `pid` uses, as a path that reaches it from our mount
/// namespace too (see [`probe_path`]).
fn libc_of(pid: u32) -> Option<String> {
    mapped_libc(pid).and_then(|(m, _)| probe_path(pid, &m))
}

/// The C library `pid` maps, as [`libc_among`] says.
fn mapped_libc(pid: u32) -> Option<(mapped::Mapping, FileId)> {
    libc_among(mapped_files(pid, |m| mapped::is_libc(m.file_name())))
}

/// The C library among the mappings `files` of a process, with the file's device and
/// inode as its maps file gives them.
fn libc_among(files: Vec<mapped::Mapping>) -> Option<(mapped::Mapping, FileId)> {
    let m = files.into_iter().find(|m| mapped::is_libc(m.file_name()))?;
    let id = FileId { dev: m.dev, inode: m.inode };
    Some((m, id))
}

/// The malloc libraries among the mappings `files` of process `pid`.
fn malloc_libraries(pid: u32, files: &[mapped::Mapping]) -> Vec<(String, FileId)> {
    let libraries = files.iter().filter(|m| is_malloc_library(&m.name())).filter_map(|m| probe_path(pid, m));
    libraries.filter_map(|file| FileId::of(&file).map(|id| (file, id))).collect()
}

/// Whether this processor signs return addresses: aarch64's pointer
/// authentication, which code built with `-mbranch-protection` (Ubuntu's)
/// uses. A function then saves its return address signed, and the repair that
/// writes the original over the kernel's trampoline cannot sign it.
#[cfg(target_arch = "aarch64")]
pub fn signs_return_addresses() -> bool {
    /// The kernel's HWCAP_PACA: pointer authentication of addresses.
    const HWCAP_PACA: libc::c_ulong = 1 << 30;
    // SAFETY: getauxval has no preconditions.
    unsafe { libc::getauxval(libc::AT_HWCAP) & HWCAP_PACA != 0 }
}

/// Whether this processor signs return addresses: x86-64 never does.
#[cfg(target_arch = "x86_64")]
pub fn signs_return_addresses() -> bool {
    false
}

/// Puts `exception_raised` and `exception_caught` where an exception from the operators
/// new of `file` is raised and caught: there, and in the other files of the process, or
/// those that a launched program will map. Returns why one could still go unnoticed, if
/// it could (see [`unwinders`]).
fn probe_unwinders(ebpf: &mut Ebpf, sink: &mut Sink, file: &str) -> Option<Harm> {
    let own = probe_unwinder(ebpf, sink, file);
    let mut others = sink.set.code_to_map.clone();
    if others.is_empty() {
        others = code_files(sink.pid);
    }
    let others = others.iter().filter(|other| unwinders::serves_others(other));
    let all: Vec<_> = others.map(|other| probe_unwinder(ebpf, sink, other)).chain([own.clone()]).collect();
    if all.iter().any(Result::is_err) {
        Some(Harm::Refused)
    } else if all.contains(&Ok(Throws::Unnamed)) || own == Ok(Throws::WithLibrary) && !all.contains(&Ok(Throws::Itself))
    {
        Some(Harm::Unnamed)
    } else {
        None
    }
}

/// Puts those probes on the functions that `file` has, once for each file. Returns how
/// it throws exceptions.
fn probe_unwinder(ebpf: &mut Ebpf, sink: &mut Sink, file: &str) -> Result<Throws, String> {
    let Some(id) = FileId::of(file) else { return Ok(Throws::Nothing) };
    if let Some((_, throws)) = sink.set.unwinders.iter().find(|(probed, _)| *probed == id) {
        return Ok(*throws);
    }
    let (throws, places) = unwinders::of(file);
    for ((symbol, prog, ret), at) in unwinders::PROBES.into_iter().zip(places) {
        if let Some(at) = at {
            sink.put(ebpf, file, prog, symbol, at, ret)?;
        }
    }
    sink.set.unwinders.push((id, throws));
    Ok(throws)
}

/// The files that process `pid` maps code from.
fn code_files(pid: u32) -> Vec<String> {
    mapped_files(pid, mapped::Mapping::executable).iter().filter_map(|m| probe_path(pid, m)).collect()
}

/// Whether an allocator of process `pid`, its own or one of `libraries`, throws
/// exceptions with a library that is not among `code`, the files that it maps code from:
/// the loader maps a library before those that it needs itself.
fn waits_for_unwinder(pid: u32, code: &[mapped::Mapping], libraries: &[(String, FileId)]) -> bool {
    if code.iter().filter_map(|m| probe_path(pid, m)).any(|file| unwinders::raises(&file)) {
        return false;
    }
    let own = Some(program_path(pid)).filter(|program| defines_malloc(program));
    let mut files = libraries.iter().map(|(file, _)| file).chain(&own);
    files.any(|file| unwinders::of(file).0 == Throws::WithLibrary)
}

/// Puts into the kernel side's `FRAMELESS` map the operators new of the C++
/// libraries `pid` maps that keep no frame pointer (see [`frameless`]), for
/// the files not in `done`; and asks for windows of the stack with each
/// allocation where frames without frame pointers are to be unwound (see
/// `cfi`): with such a library, or where functions of the program's file, at
/// `program`, keep none.
fn fill_frameless(ebpf: &mut Ebpf, pid: u32, program: &str, done: &mut Vec<FileId>) {
    let entries = frameless::entries(pid, done, |m| FileId { dev: m.dev, inode: m.inode });
    // The program's own code, once per executable file.
    let program = FileId::of(program).filter(|id| !done.contains(id)).is_some_and(|id| {
        done.push(id);
        has_frameless(program)
    });
    if !entries.is_empty()
        && let Some(Ok(mut map)) = ebpf.map_mut("FRAMELESS").map(HashMap::<_, u64, u32>::try_from)
    {
        for &(at, distance) in &entries {
            // Full: the rest keep the walk's stacks.
            if map.insert(&at, &distance, 0).is_err() {
                break;
            }
        }
    }
    // A C++ library without frame pointers has other such functions
    // between the program and operator new; a program built so has them
    // all the way up, and a static one below or above the C library's.
    if (!entries.is_empty() || program)
        && let Some(Ok(mut config)) = ebpf.map_mut("CONFIG").map(Array::<_, Config>::try_from)
        && let Ok(mut c) = config.get(&0, 0)
    {
        c.stack_window = 1;
        let _ = config.set(0, &c, 0);
    }
}

/// Whether functions of the program's file at `path` keep no frame pointer.
/// The file is mapped, so that only the part that tells is read. Reading all
/// of a large one takes a tenth of a second, and the reader takes no records
/// meanwhile.
fn has_frameless(path: &str) -> bool {
    let Ok(file) = mapped::open_in(None, Path::new(path), 0, mapped::MAX_FILE_BYTES) else { return false };
    // SAFETY: the mapping is only read. Who may write the file can change it
    // meanwhile: what is read is checked as it is read, and `reading` takes a
    // file that is cut short.
    let Ok(map) = (unsafe { memmap2::Mmap::map(file.file()) }) else { return false };
    reading(|| frameless::functions(&map).frameless > 0).unwrap_or(false)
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

/// The probes of `include/memlive.h` (provider "memlive"), with the eBPF
/// program that receives each.
const USDT_PROBES: &[(&str, &str)] =
    &[("pool_alloc", "usdt_pool_alloc"), ("pool_free", "usdt_pool_free"), ("mark", "usdt_mark")];

/// Most probe sites attached in one process.
const MAX_PROBE_SITES: usize = 4096;

/// Puts uprobes on the annotation probes of every executable file the
/// target has mapped, and returns how many it put. Files mapped later
/// (dlopen) are not looked at.
fn attach_annotations(ebpf: &mut Ebpf, pid: u32, probes: &mut ProbeSet) -> usize {
    let files = mapped_files(pid, mapped::Mapping::executable);
    let mut sink = Sink::new(probes, pid);
    let mut attached = 0;
    for m in files {
        // The very file mapped, which in a container is its own.
        let Some(path) = probe_path(pid, &m) else { continue };
        let Ok(probes) = usdt::probes(Path::new(&path)) else { continue };
        for probe in probes.iter().filter(|p| p.provider == "memlive") {
            let Some(&(_, prog)) = USDT_PROBES.iter().find(|(name, _)| *name == probe.name) else { continue };
            if attached < MAX_PROBE_SITES && sink.put(ebpf, &path, prog, "", probe.offset, false).is_ok() {
                attached += 1;
            }
        }
    }
    match sink.finish(pid) {
        Ok(()) => attached,
        Err(_) => 0,
    }
}

/// Puts the allocation probes on `files`, the malloc libraries and C
/// library of `pid` (see [`allocator_files`]), each for the functions of
/// the malloc family it has, and with `program` (its executable) on the
/// allocators linked into it: its own malloc if it defines one (a static
/// tcmalloc), and those of [`STATIC_ALLOCATORS`]. The probes go where
/// `probes` says: through tracefs, on every thread, which pass them on to
/// the threads they create, and to their child processes when those are
/// followed (see [`inherit`]). Fails unless one of `files` has malloc and
/// free; what the program links in is probed where it can be, and its
/// probes that fail are left out. Returns what was probed, to show.
fn attach_allocator(
    ebpf: &mut Ebpf,
    pid: u32,
    files: &[String],
    program: Option<&str>,
    probes: &mut ProbeSet,
) -> Result<String, String> {
    if let Some(why) = probes_blocker(pid) {
        return Err(why);
    }
    let mut sink = Sink::new(probes, pid);
    let mut probed = Vec::new();
    let mut first_error = None;
    for file in files {
        match probe_family(ebpf, &mut sink, file, is_malloc_library(&shown_path(file))) {
            Ok(()) => probed.push(shown_path(file)),
            Err(e) => drop(first_error.get_or_insert(e)),
        }
    }
    if probed.is_empty() {
        return Err(first_error.unwrap_or_else(|| "memlive found no allocator in the program".to_string()));
    }
    let mut shown = probed.join(" and ");
    if let Some(program) = program {
        // A static program's malloc is among `files` already.
        let own = !files.iter().any(|f| f == program);
        shown.push_str(&probe_program(ebpf, &mut sink, program, own));
    }
    sink.finish(pid)?;
    Ok(shown)
}

/// Puts probes on the allocators linked into `program`: its own malloc if
/// it defines one (a static tcmalloc) and `own_malloc` (it is not probed
/// already as a static program's allocator), and those of
/// [`STATIC_ALLOCATORS`]. Returns what to add to what is shown.
fn probe_program(ebpf: &mut Ebpf, sink: &mut Sink, program: &str, own_malloc: bool) -> String {
    let mut shown = String::new();
    // A dynamic program only imports malloc: nothing is put then.
    if own_malloc && probe_family(ebpf, sink, program, true).is_ok() {
        shown.push_str(" and the program's own malloc");
    }
    for (name, set) in STATIC_ALLOCATORS {
        let symbols: Vec<&str> = set.iter().map(|p| p.0).collect();
        let at = sink.locate(program, &symbols);
        let mut n = 0;
        for (&probe, at) in set.iter().zip(at) {
            let put = at.is_some_and(|at| sink.put_function(ebpf, program, probe, at) == Ok(true));
            n += u32::from(put);
        }
        if n > 0 {
            shown.push_str(&format!(" and {name} in the program ({n} functions)"));
        }
    }
    shown
}

/// [`probe_program`] for `pid`'s program once it has executed, with
/// probes as [`attach_allocator`] puts them.
fn attach_program(ebpf: &mut Ebpf, pid: u32, own_malloc: bool, probes: &mut ProbeSet) -> Result<String, String> {
    if let Some(why) = probes_blocker(pid) {
        return Err(why);
    }
    let mut sink = Sink::new(probes, pid);
    let shown = probe_program(ebpf, &mut sink, &program_path(pid), own_malloc);
    sink.finish(pid)?;
    Ok(shown)
}

/// A file's path as shown, and as its name is told by: as the process
/// names it.
fn shown_path(file: &str) -> String {
    // A mapping's entry in map_files: the path the process's maps give it.
    if let Some((proc, range)) = file.split_once("/map_files/") {
        let pid = proc.strip_prefix("/proc/").and_then(|p| p.parse().ok());
        let start = range.split('-').next().and_then(|s| u64::from_str_radix(s, 16).ok());
        let named = pid.zip(start).and_then(|(pid, start)| {
            mapped::read(pid).ok()?.into_iter().find(|m| m.start == start).map(|m| m.name().into_owned())
        });
        return named.unwrap_or_else(|| file.to_string());
    }
    match file.split_once("/root") {
        Some((_, path)) => path.to_string(),
        None if file.ends_with("/exe") => "the program".to_string(),
        None => file.to_string(),
    }
}

/// The probes put on the target, wherever they went, kept by the tracer
/// for those it puts later.
struct ProbeSet {
    /// tracefs events on each of its threads, which pass them on (see
    /// [`inherit`]), where tracefs can be used.
    inherited: Option<InheritedProbes>,
    /// Why tracefs is not used, where it is not.
    why_not: Option<String>,
    /// The uprobes opened through perf instead, each for one thread of the
    /// target, with what it probes: all of them without tracefs, else the
    /// functions whose files do not give their offsets. The kernel takes
    /// them out of the process once that thread ends (see [`inherit`]).
    tied: Vec<(u32, String)>,
    /// Their perf events, but for those of functions that perf found by name.
    tied_events: Opened,
    probe_new: ProbeNew,
    /// The files whose operators new were left alone, and why (see [`operators`]).
    left_alone: Option<(Harm, Vec<FileId>)>,
    /// That an exception from an operator new that is probed would end the program,
    /// until it is told.
    would_end: Option<Harm>,
    /// The files whose operators new are probed, each with those probes among the events
    /// of `inherited`.
    operators: Vec<(FileId, Range<usize>)>,
    /// How often a function that allocates got its probes, or lost them.
    changes: usize,
    /// The files whose functions that raise and catch exceptions are probed, each with
    /// how it throws them (see [`probe_unwinder`]).
    unwinders: Vec<(FileId, Throws)>,
    /// See [`TraceConfig::code_to_map`]. Empty once the program maps its files.
    code_to_map: Vec<String>,
}

impl ProbeSet {
    /// Probes on every thread through tracefs where `cfg` allows it and tracefs can
    /// be used, passed on to the processes the threads create too when `children` are
    /// followed.
    fn new(children: bool, cfg: &TraceConfig) -> ProbeSet {
        let inherited = match cfg.per_thread_probes {
            true => InheritedProbes::new(children).map_err(|e| format!("{e:#}")),
            false => Err("memlive was told not to open them through tracefs".to_string()),
        };
        let (inherited, why_not) = match inherited {
            Ok(p) => (Some(p), None),
            Err(why) => (None, Some(why)),
        };
        ProbeSet {
            inherited,
            why_not,
            tied: Vec::new(),
            tied_events: Opened::default(),
            probe_new: cfg.probe_new,
            left_alone: None,
            would_end: None,
            operators: Vec::new(),
            changes: 0,
            unwinders: Vec::new(),
            code_to_map: cfg.code_to_map.clone(),
        }
    }

    /// Why an exception from an operator new would end the program wherever they are
    /// probed, if it would. To be asked for a file that has them: the kernel's log gets a
    /// line when it loads `exception_raised`.
    fn harm(&self, ebpf: &mut Ebpf) -> Option<Harm> {
        if self.probe_new == ProbeNew::Never {
            return Some(Harm::Refused);
        }
        if let Some((harm, _)) = self.left_alone.as_ref().filter(|(harm, _)| *harm != Harm::Unnamed) {
            return Some(*harm);
        }
        let described = btf::KernelOffsets::kernel().tell_return_addresses();
        Harm::of(signs_return_addresses(), described, || loaded(ebpf, unwinders::RAISED).is_err())
    }

    /// How many events are defined in tracefs.
    fn defined(&self) -> usize {
        self.inherited.as_ref().map_or(0, InheritedProbes::defined)
    }

    /// An exception from the operators new of `file` would end the program, for `harm`:
    /// leaves them alone, and takes their probes off if they have some. False if they are
    /// to be probed all the same.
    fn leave_alone(&mut self, file: FileId, harm: Harm) -> bool {
        if self.probe_new == ProbeNew::Always {
            self.would_end.get_or_insert(harm);
            return false;
        }
        for (_, events) in self.operators.extract_if(.., |(probed, _)| *probed == file) {
            if let Some(probes) = &mut self.inherited {
                self.changes += 1;
                probes.close(events);
            }
        }
        self.left_alone.get_or_insert((harm, Vec::new())).1.push(file);
        true
    }

    /// Whether the probes put through tracefs pass to child processes,
    /// which an uprobe opened through perf would not follow.
    fn children(&self) -> bool {
        self.inherited.as_ref().is_some_and(InheritedProbes::follows_children)
    }

    /// Keeps the probes of process `pid`, a child that is to be followed (see
    /// [`InheritedProbes::hold`]).
    fn hold(&mut self, pid: u32) {
        if let Some(probes) = self.inherited.as_mut().filter(|p| p.follows_children()) {
            probes.hold(pid);
        }
    }

    /// Process `pid` is not followed any more.
    fn let_go(&mut self, pid: u32) {
        if let Some(probes) = &mut self.inherited {
            probes.let_go(pid);
        }
    }

    /// The warning to give as thread `tid` of the target ends while others
    /// run on, if probes were tied to it.
    fn thread_ended(&mut self, tid: u32) -> Option<String> {
        let mut what: Vec<String> = Vec::new();
        self.tied.retain(|(t, probe)| {
            if *t == tid && !what.contains(probe) {
                what.push(probe.clone());
            }
            *t != tid
        });
        if what.is_empty() {
            return None;
        }
        let ended = format!("thread {tid}, which has ended, and the kernel removes such probes then");
        Some(match &self.why_not {
            Some(why) => format!(
                "allocations are no longer traced: memlive's uprobes belonged to {ended} (tracefs, which would avoid \
                 this, does not work: {why})"
            ),
            None => format!(
                "calls to {} are no longer traced: their uprobes belonged to {ended} (tracefs, which would avoid \
                 this, needs offsets that their files do not have)",
                what.join(", ")
            ),
        })
    }
}

/// The uprobe program `prog`, once the kernel has it.
fn loaded<'a>(ebpf: &'a mut Ebpf, prog: &str) -> Result<&'a mut UProbe, String> {
    let p: &mut UProbe = ebpf
        .program_mut(prog)
        .ok_or_else(|| format!("{prog} missing from the object"))?
        .try_into()
        .map_err(|e| format!("{e}"))?;
    if p.fd().is_err() {
        p.load().map_err(|e| format!("the kernel rejected {prog}: {e}"))?;
    }
    Ok(p)
}

/// Where a batch of probes goes: tracefs events opened on each of the
/// target's threads when the batch is done, or an uprobe opened through
/// perf on one of its threads.
struct Sink<'a> {
    set: &'a mut ProbeSet,
    pid: u32,
    /// The target's threads, listed as the batch started.
    tids: Vec<u32>,
    /// The thread an uprobe opened through perf is tied to: one that has
    /// not begun to exit, as the main thread may have.
    tied: u32,
}

impl<'a> Sink<'a> {
    fn new(set: &'a mut ProbeSet, pid: u32) -> Sink<'a> {
        let tids = if set.inherited.is_some() { inherit::threads(pid) } else { Vec::new() };
        Sink { set, pid, tids, tied: mlv_proc::target::memory_thread(pid) }
    }

    /// Where `symbols` are in `file`, as file offsets, which only defined
    /// symbols have: tracefs events need them, and functions that share
    /// one (aliases: mimalloc's free is also its operator delete[]) are
    /// probed once. An uprobe opened through perf finds its symbol by name,
    /// so one not found here is still tried that way (`Some(0)`, unknown),
    /// unless children are followed: they would not inherit it. None of a 32-bit
    /// file's is to be probed (see [`OF_32_BITS`]).
    fn locate(&self, file: &str, symbols: &[&str]) -> Vec<Option<u64>> {
        let opened = mapped::open_in(None, Path::new(file), 0, mapped::MAX_FILE_BYTES);
        if opened.is_ok_and(|file| of_32_bits(&file)) {
            return vec![None; symbols.len()];
        }
        let found = inherit::offsets(file, symbols).unwrap_or_else(|_| vec![None; symbols.len()]);
        if self.set.children() {
            return found;
        }
        found.into_iter().map(|o| Some(o.unwrap_or(0))).collect()
    }

    /// Puts the program `prog` on `symbol` of `file`, at offset `at` (0:
    /// unknown), on its return if `ret`. An annotation's probe has no
    /// symbol, only its offset.
    fn put(&mut self, ebpf: &mut Ebpf, file: &str, prog: &str, symbol: &str, at: u64, ret: bool) -> Result<(), String> {
        let p = loaded(ebpf, prog)?;
        if at != 0 {
            let fd = p.fd().map_err(|e| format!("{e}"))?.as_fd();
            if let Some(probes) = self.set.inherited.as_mut() {
                let children = prog == unwinders::RAISED;
                return probes.define(fd, prog, file, at, ret, children).map_err(|e| format!("{e:#}"));
            }
            let event = inherit::open_for(self.tied, fd, file, at, ret).map_err(|e| format!("{symbol}: {e:#}"))?;
            self.set.tied_events.add(vec![(0, event)], |_| unwinders::go_last(prog));
        } else {
            let scope = UProbeScope::OneProcess(NonZeroU32::new(self.tied).ok_or("pid 0")?);
            let attached = reading(|| p.attach([symbol], file, scope));
            attached.map_err(|e| format!("{symbol}: {e}"))?.map_err(|e| format!("{symbol}: {e}"))?;
        }
        let what = match symbol {
            "" => format!("the annotations of {}", shown_path(file)),
            _ => symbol.to_string(),
        };
        self.set.tied.push((self.tied, what));
        Ok(())
    }

    /// Puts `probe` on its function of `file`, at offset `at` (see [`Sink::put`]), on the
    /// return of one that allocates first (see "The order on a program that runs" in
    /// [`inherit`]). False if there is no such function, or if the kernel refuses the
    /// program for its entry. Fails if only its return could be probed.
    fn put_function(
        &mut self,
        ebpf: &mut Ebpf,
        file: &str,
        (symbol, prog, ret): Probe,
        at: u64,
    ) -> Result<bool, String> {
        if !ret {
            return Ok(self.put(ebpf, file, prog, symbol, at, false).is_ok());
        }
        loaded(ebpf, "alloc_return")?;
        if loaded(ebpf, prog).is_err() || self.put(ebpf, file, "alloc_return", symbol, at, true).is_err() {
            return Ok(false);
        }
        self.set.changes += 1;
        self.put(ebpf, file, prog, symbol, at, false).map(|()| true)
    }

    /// Opens the batch's tracefs events on the threads listed. Threads made
    /// meanwhile have only some of them: opens them all for those, until no
    /// new thread turns up.
    fn finish(&mut self, pid: u32) -> Result<(), String> {
        let Some(probes) = self.set.inherited.as_mut() else { return Ok(()) };
        probes.open(&self.tids).map_err(|e| format!("{e:#}"))?;
        for _ in 0..16 {
            if probes.cover(&inherit::threads(pid)).map_err(|e| format!("{e:#}"))? == 0 {
                break;
            }
        }
        Ok(())
    }
}

/// Puts the probes of the malloc family on `file`: each function of
/// [`ALLOC_FUNCTIONS`] (with its return) and [`FREE_FUNCTIONS`] it has,
/// and with `cxx` (another allocator than the C library) each of C++'s
/// operators ([`CXX_OPERATORS`]) that is to be probed. Fails, having put none of
/// them, if it has no malloc, and if it has no free.
fn probe_family(ebpf: &mut Ebpf, sink: &mut Sink, file: &str, cxx: bool) -> Result<(), String> {
    let symbols: Vec<&str> = ALLOC_FUNCTIONS.iter().chain(FREE_FUNCTIONS).map(|&(s, _)| s).collect();
    let at = sink.locate(file, &symbols);
    // Before any return is probed: an exception can pass its malloc too, if a new
    // handler that this calls throws one.
    let has_malloc = at[0].is_some_and(|at| at != 0);
    let operators = if cxx && has_malloc { operators_to_probe(ebpf, sink, file) } else { Vec::new() };
    let deletes = operators.iter().filter(|((_, prog, _), _)| *prog == "free_entry").map(|&(_, at)| at);
    let frees: Vec<u64> = deletes.chain(at[ALLOC_FUNCTIONS.len()]).collect();
    let jumps = if operators.is_empty() { Vec::new() } else { jumps::to_one_another(file, &frees) };
    // Offsets probed already: an alias is probed once, and a function that only jumps to
    // a probed one is not (see [`jumps`]).
    let mut probed = std::collections::HashSet::new();
    let mut first = |at: u64| at == 0 || (!jumps.contains(&at) && probed.insert(at));
    for (&(symbol, prog), &at) in ALLOC_FUNCTIONS.iter().zip(&at) {
        // reallocarray, aligned_alloc and the rest exist in every glibc of
        // the last ten years, but other C libraries may lack some.
        match at {
            Some(at) if !first(at) || sink.put_function(ebpf, file, (symbol, prog, true), at)? => {}
            _ if symbol == "malloc" => {
                let why = || format!("cannot probe malloc in {}", shown_path(file));
                return Err(nothing_to_trace(file).map_or_else(why, String::from));
            }
            _ => {}
        }
    }
    // free_sized and free_aligned_sized are new in glibc 2.43. An operator delete at the
    // place of one of these is not probed; these get their probes after the operators (see
    // "The order on a program that runs" in [`inherit`]).
    let frees = FREE_FUNCTIONS.iter().zip(&at[ALLOC_FUNCTIONS.len()..]);
    let frees: Vec<_> = frees.filter_map(|(f, at)| Some((f, at.filter(|&at| first(at))?))).collect();
    let start = sink.set.defined();
    let put = operators.iter().filter(|(_, at)| first(*at)).try_for_each(|&(probe, at)| {
        sink.put_function(ebpf, file, probe, at)?;
        Ok(())
    });
    if !operators.is_empty() {
        let events = start..sink.set.defined();
        sink.set.operators.extend(FileId::of(file).map(|id| (id, events)));
    }
    let mut probed_frees = 0;
    for (&(symbol, prog), at) in frees {
        probed_frees += u32::from(sink.put(ebpf, file, prog, symbol, at, false).is_ok());
    }
    if probed_frees == 0 {
        return Err(format!("cannot probe free in {}", shown_path(file)));
    }
    put
}

/// The operators of [`CXX_OPERATORS`] that `file` has, with where they are, unless
/// they are to be left alone (see [`operators`]). Puts the probes that let an exception
/// pass them.
fn operators_to_probe(ebpf: &mut Ebpf, sink: &mut Sink, file: &str) -> Vec<(Probe, u64)> {
    let symbols: Vec<&str> = CXX_OPERATORS.iter().map(|p| p.0).collect();
    let at = sink.locate(file, &symbols).into_iter().map(|at| at.unwrap_or(0));
    let found: Vec<(Probe, u64)> = CXX_OPERATORS.iter().copied().zip(at).filter(|(_, at)| *at != 0).collect();
    let has_new = found.iter().any(|((_, _, ret), _)| *ret);
    let Some(id) = FileId::of(file).filter(|_| has_new) else { return Vec::new() };
    let harm = sink.set.harm(ebpf).or_else(|| probe_unwinders(ebpf, sink, file));
    match harm {
        // The operators delete neither: they would tell of blocks that nobody knows.
        Some(harm) if sink.set.leave_alone(id, harm) => Vec::new(),
        _ => found,
    }
}

/// A function of an allocator: its symbol, the probe on its entry, and
/// whether its return is probed too.
type Probe = (&'static str, &'static str, bool);

/// Allocators that programs link in statically and call by names of their
/// own, not through malloc: what Rust's mimalloc and tikv-jemallocator
/// crates call (C functions, which the Rust caller cannot inline). Each
/// function with the probe that reads its arguments right (the size
/// first; for reallocations the block, then the size; for frees the block,
/// then the size if any) and whether its return is probed. The probes
/// count calls nested in a probed call once, so functions calling each
/// other are not reported twice.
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

/// The tracepoint layouts this kernel uses, and the offsets in its
/// structures (see [`btf::KernelOffsets`]). A field that an event of this kernel does not
/// have goes into `missing`: the kernel side takes it for 0.
fn layout(missing: &mut Vec<String>) -> Config {
    let mut get = |cat: &str, name: &str, field: &str| {
        let format = tracefs::format(cat, name).unwrap_or_default();
        tracefs::offset_in(&format, field).unwrap_or_else(|| {
            // Attaching to an event that the kernel does not have says so.
            if !format.is_empty() {
                missing.push(format!("this kernel's event {cat}:{name} has no field {field}"));
            }
            u32::MAX
        })
    };
    let program = btf::KernelOffsets::kernel();
    Config {
        newtask_pid: get("task", "task_newtask", "pid"),
        newtask_comm: get("task", "task_newtask", "comm"),
        newtask_flags: get("task", "task_newtask", "clone_flags"),
        rename_pid: get("task", "task_rename", "pid"),
        rename_newcomm: get("task", "task_rename", "newcomm"),
        // Many kernels do not say it: see `sched_process_exit` in the eBPF programs.
        exit_group_dead: tracefs::offset("sched", "sched_process_exit", "group_dead").unwrap_or(u32::MAX),
        rss_curr: get("kmem", "rss_stat", "curr"),
        rss_member: get("kmem", "rss_stat", "member"),
        rss_size: get("kmem", "rss_stat", "size"),
        pt_regs_sp: mlv_ebpf_common::arch::native::PT_REGS_STACK_POINTER,
        pt_regs_bp: mlv_ebpf_common::arch::native::PT_REGS_FRAME_POINTER,
        task_mm: program.task_mm,
        mm_exe_file: program.mm_exe_file,
        mm_vdso: program.mm_vdso,
        file_inode: program.file_inode,
        inode_ino: program.inode_ino,
        vma_start: program.vma_start,
        vma_end: program.vma_end,
        task_utask: program.task_utask,
        utask_returns: program.utask_returns,
        return_stack: program.return_stack,
        return_address: program.return_address,
        return_next: program.return_next,
        mm_xol: program.mm_xol,
        xol_address: program.xol_address,
        ..Config::default()
    }
}

/// The program break of `pid` now: the end of its `[heap]` mapping among
/// `maps`, its mappings, or, if it has none yet, where the heap will start
/// (field 47 of `stat`).
fn current_brk(pid: u32, maps: &[Vma]) -> Option<u64> {
    let heap = maps.iter().find(|v| v.name.as_deref() == Some("[heap]")).map(|v| v.end);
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
        bail!("this memlive was built without eBPF support (see crates/mlv-ebpf/README.md)");
    }
    if let Some(why) = unusable() {
        bail!("{why}");
    }
    let mut loader = EbpfLoader::new();
    loader.map_max_entries("EVENTS", cfg.ring_bytes).map_max_entries("LIVE", cfg.live_capacity);
    if let Some(entries) = cfg.alloc_state_entries {
        loader.map_max_entries("ALLOC_STATE", entries);
    }
    let ebpf = loader.load(OBJECT).map_err(|e| {
        let hint = if unsafe { libc::geteuid() } != 0 { " (eBPF needs root: run memlive with sudo)" } else { "" };
        anyhow::anyhow!("loading the eBPF programs: {e}{hint}")
    })?;
    Ok(ebpf)
}

/// Loads and verifies every program without attaching anything, and
/// reports which ones the kernel accepts. Used by `memlive doctor`.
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
/// `calibrate`), for `memlive doctor`: loads the allocation programs and
/// measures them on memlive itself.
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
        let files = if cfg.allocator_objects.is_empty() { allocator_files(pid) } else { cfg.allocator_objects.clone() };
        let program = cfg.program.clone().unwrap_or_else(|| program_path(pid));
        let headers = glibc_headers(&files, &program);
        let mut missing = Vec::new();
        let mut layout = layout(&mut missing);
        layout.sp_interval_ns = cfg.sp_interval.as_nanos() as u64;
        layout.min_alloc = cfg.min_alloc;
        layout.from_start = cfg.from_start as u32;
        layout.glibc_headers = (headers == Headers::All) as u32;
        layout.alloc_state_mode = (cfg.alloc == AllocMode::State) as u32;
        layout.follow_forks = streams.is_some() as u32;
        let follow = streams.is_some() && cfg.alloc == AllocMode::Events;
        let stay = inherit::stay_with_their_threads();
        layout.wake_at_forks = (follow && !stay) as u32;
        exits::configure(&mut layout);
        Array::<_, Config>::try_from(ebpf.map_mut("CONFIG").context("CONFIG map")?)?.set(0, &layout, 0)?;

        for &(prog, cat, tp, required) in ATTACH {
            let attached = (|| -> Result<()> {
                let p: &mut TracePoint = ebpf.program_mut(prog).context("missing from the object")?.try_into()?;
                p.load().with_context(|| format!("the kernel rejected {prog}"))?;
                p.attach(cat, tp).with_context(|| format!("cannot attach to {cat}:{tp}"))?;
                Ok(())
            })();
            match attached {
                Ok(()) => {}
                Err(e) if required => return Err(e.context(format!("eBPF program {prog}"))),
                // A system call this kernel does not have changes nothing:
                // System V shared memory without CONFIG_SYSVIPC.
                Err(_) if cat == "syscalls" && !tracefs::exists(cat, tp) => {}
                Err(e) => missing.push(format!("{prog}: {e:#}")),
            }
        }
        let on_each_processor = each_processor::open("syscalls", "sys_enter_shmdt").unwrap_or_else(|e| {
            missing.push(format!("enter_shmdt on every processor: {e:#}"));
            Vec::new()
        });
        if tracefs::exists("syscalls", "sys_enter_shmat") {
            let sizes = (|| -> Result<()> {
                let p: &mut KProbe = ebpf.program_mut("segment_size").context("missing from the object")?.try_into()?;
                p.load().context("the kernel rejected it")?;
                p.attach("shm_mmap", 0).context("cannot attach to shm_mmap")?;
                Ok(())
            })();
            if let Err(e) = sizes {
                let what = "segment_size (System V segments detached before memlive reads their size are not shown)";
                missing.push(format!("{what}: {e:#}"));
            }
        }
        if let Some(watch) = &cfg.exit {
            exits::attach(&mut ebpf, watch, &mut missing);
        }

        // Probes on every thread, which keep firing while any of the
        // target's threads runs, and which followed children inherit (see
        // `inherit`). Without tracefs, they are tied to one thread, and only
        // the target's allocations are traced.
        let mut probes = ProbeSet::new(follow, &cfg);
        if follow && let Some(why) = &probes.why_not {
            missing.push(format!("allocations of child processes: {why}"));
        }
        let allocator = match cfg.alloc {
            AllocMode::Off => Err("off".to_string()),
            _ => attach_allocator(&mut ebpf, pid, &files, Some(&program), &mut probes),
        };
        // The C library probed, to compare with the one the program maps,
        // or the static executable; and every file probed.
        let probed_files: Vec<FileId> =
            if allocator.is_ok() { files.iter().filter_map(|f| FileId::of(f)).collect() } else { Vec::new() };
        // C++ libraries whose operators new keep no frame pointer: a
        // launched program maps its own only later (`verify_allocator`).
        let mut frameless_files = Vec::new();
        if allocator.is_ok() {
            if let Some(w) = sandbox::warning() {
                let _ = tx.send(Message::warning(mlv_core_clock(), Collector::Ebpf, w));
            }
            fill_frameless(&mut ebpf, pid, &program, &mut frameless_files);
            if let Some(harm) = probes.would_end.take() {
                let _ = tx.send(Message::warning(mlv_core_clock(), Collector::Ebpf, harm.probed()));
            }
        }
        probes.code_to_map.clear();
        let probed = allocator
            .as_ref()
            .ok()
            .and_then(|_| files.iter().find(|f| is_libc(&shown_path(f))).or(files.last()))
            .and_then(|path| Some(Probed { file: FileId::of(path)?, path: path.clone() }));
        // A launched program has not mapped its C library yet: whether it
        // maps the one probed is checked once it has.
        let verify_until = (cfg.from_start && probed.as_ref().is_some_and(|p| is_libc(&shown_path(&p.path))))
            .then(|| Instant::now() + VERIFY_FOR);
        // The program's own annotations, where they are USDT probes in the
        // files it has mapped. A launched program has not mapped its own yet:
        // it gets the preload agent instead.
        let annotations = if (allocator.is_ok() || cfg.agent_allocs) && !cfg.from_start {
            attach_annotations(&mut ebpf, pid, &mut probes)
        } else {
            0
        };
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
        // And from now on, watch for its end, which may have come already.
        let end = Arc::new(AtomicU64::new(0));
        let end_watch = match &cfg.pin {
            Some(pin) => Some(EndWatch::spawn(pin.clone(), pid, map_handle(&ebpf, "TARGETS")?, end.clone())?),
            None => None,
        };
        let Some(Map::RingBuf(events)) = ebpf.take_map("EVENTS") else { bail!("the EVENTS map is missing") };
        let ring = Ring::new(events)?;
        let waiter = Waiter::new(ring.fd())?;
        let bell = waiter.bell();
        let rss = MappedArray::new(ebpf.take_map("RSS").context("RSS map")?).context("RSS map")?;
        let lost = MappedArray::new(ebpf.take_map("LOST").context("LOST map")?).context("LOST map")?;
        let ebpf_calls = ebpf.take_map("CALLS").context("CALLS map")?;
        let state_mode = allocator.is_ok() && cfg.alloc == AllocMode::State;
        // Where nobody reads it, it stays open in `ebpf`: the kernel takes no program with a
        // map that is closed, and some programs are loaded later.
        let live = match state_mode {
            true => Some(HashMap::<_, u64, LiveBlock>::try_from(ebpf.take_map("LIVE").context("LIVE map")?)?),
            false => None,
        };
        // Stacks come with allocations and with changes of the address space.
        let pin = cfg.pin.clone().or_else(|| Pin::new(pid).ok().map(Arc::new));
        let symbols = Symbols::spawn(pid, pin.clone(), tx.clone(), mlv_core_clock, Source::Ebpf, Default::default());
        let maps = match mlv_proc::target::read_maps(pid) {
            Ok(MapsRead::Live(vmas)) => vmas,
            _ => Vec::new(),
        };
        let mut translator = Translator::new(current_brk(pid, &maps), resolve_fd)
            .with_segments(mlv_proc::segments::attached_segment)
            .with_attached(&maps)
            .with_symbolizer(symbols.asker())
            .with_min_alloc(cfg.min_alloc, cfg.from_start);
        translator.headers = headers;
        let without_new = probes.left_alone.as_ref().map(|(harm, _)| *harm);
        if allocator.is_ok() {
            // From here on every allocation is seen; older blocks are unknown.
            let now = mlv_core_clock();
            let mut said: Vec<Event> = heap_traced(now, cfg.from_start, cfg.min_alloc).collect();
            said.extend(without_new.map(|harm| Event::warning(now, Collector::Ebpf, harm.left_alone())));
            let _ = tx.send(Message::Events(said));
        }

        let stop = Arc::new(AtomicBool::new(false));
        let stats = Arc::new(TraceStats::default());
        // The reader's fault stops the heap it traced; polling takes over
        // the address space and the threads.
        let stops =
            if allocator.is_ok() && cfg.alloc != AllocMode::Off { Layers::of(&[Layer::Heap]) } else { Layers::NONE };
        let fault_tx = tx.clone();
        let fault_streams = streams.clone();
        let follows_forks = streams.is_some();
        let launch_exec = cfg.from_start;
        let unwinder = cfi::Unwinder::pinned(pid, pin.clone(), Default::default());
        let (calls, batch) = (CallCounts::default(), Vec::new());
        let target = Proc {
            tx: tx.clone(),
            pin,
            translator,
            unwinder,
            calls,
            batch,
            symbols: None,
            without_new,
            mapped_code: None,
            family: pid,
            held: 0,
        };
        let exits = exits::Exits::new(cfg.exit.clone());
        let skips = skips::Skips::new(&ebpf);
        let reader = Reader {
            ebpf,
            _on_each_processor: on_each_processor,
            ring,
            rss,
            lost,
            skips,
            live,
            known: StdHashMap::new(),
            followed: Followed {
                pid,
                procs: StdHashMap::from([(pid, target)]),
                owners: StdHashMap::new(),
                streams,
                heap_traced: allocator.is_ok(),
                min_alloc: cfg.min_alloc,
                unwatch: Vec::new(),
                probes_stay: stay || !probes.children(),
                let_go: Vec::new(),
            },
            probes,
            tx,
            cfg,
            stats: stats.clone(),
            cost: uprobe_cost.clone().ok(),
            own_pid: std::process::id(),
            pid,
            probed,
            probed_files,
            frameless_files,
            code_seen: Vec::new(),
            program_probed: true,
            verify_until,
            launch_exec,
            exits,
            end,
            ended: false,
            after_end: 0,
            waiter,
            grace: {
                let bell = bell.clone();
                Grace::new("mlv-ebpf-grace", move || bell.ring())
            },
            quiet: Quiet::Reading,
        };
        let flag = stop.clone();
        let failed = Arc::new(AtomicBool::new(false));
        let calls = MappedArray::new(ebpf_calls).context("CALLS map")?;
        let pending = Arc::new(Calls::new(calls, failed.clone()));
        let failed_flag = failed.clone();
        let thread = thread::Builder::new()
            .name("mlv-ebpf".into())
            .spawn(move || {
                let children = fault_streams.as_deref();
                let failed = || failed_flag.store(true, Ordering::Release);
                guard_reader(Collector::Ebpf, stops, mlv_core_clock, &fault_tx, children, failed, || reader.run(&flag));
            })
            .context("cannot start the eBPF reader thread")?;
        Ok(Tracer {
            stop,
            thread: Some(thread),
            failed,
            pending,
            stats,
            missing,
            allocator,
            annotations,
            uprobe_cost,
            follows_forks,
            _end_watch: end_watch,
            _symbols: symbols,
            bell,
        })
    }

    pub fn stats(&self) -> Arc<TraceStats> {
        self.stats.clone()
    }

    /// Set when the reader fails.
    pub fn failed(&self) -> Arc<AtomicBool> {
        self.failed.clone()
    }

    /// Tells the calls in progress of the processes traced, for the poller
    /// (see `mlv_proc::PollConfig::pending`).
    pub fn pending_calls(&self) -> Arc<dyn PendingCalls> {
        self.pending.clone()
    }
}

impl Drop for Tracer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.bell.ring();
        if let Some(t) = self.thread.take() {
            mlv_core::fault::join(t);
        }
    }
}

/// Said of a child process if the end of another may have taken its probes out until it had
/// events of its own (see [`inherit`]).
pub const PROBES_GONE: &str = "memlive may have missed some of the first allocations of this process. Another process \
                               or thread ended right after the fork, and Linux before 6.12 can then remove memlive's \
                               probes for a moment";

/// A process whose records the reader turns into events: the target, or
/// a child process followed from its fork, with an address space of its own and
/// so a translator of its own.
struct Proc {
    tx: SyncSender<Message>,
    /// None if it was gone already: nothing is read by its pid then.
    pin: Option<Arc<Pin>>,
    translator: Translator,
    /// Walks its threads' stacks.
    unwinder: cfi::Unwinder,
    calls: CallCounts,
    /// Its events read so far in this round.
    batch: Vec<Event>,
    /// A child's own symbolizer, since what is mapped where may change
    /// differently in it after the fork. The target's belongs to the
    /// tracer.
    symbols: Option<Symbols>,
    /// Why the memory that its program allocates with `new` is not traced, once that
    /// was said of this program.
    without_new: Option<Harm>,
    /// When its program first mapped code since its mappings were last looked through
    /// for a file whose operators new were left alone.
    mapped_code: Option<u64>,
    /// The process that its family began with: those that inherited their events from one
    /// another, and can exchange them (see [`inherit`]). A child of the target's first
    /// thread begins one: that thread has events which none inherits.
    family: u32,
    /// When it had events of its own, which keep its probes. 0 once it was said that they
    /// may have been gone before that.
    held: u64,
}

/// That a program's allocations are traced from `ts` on, `from_start` if that is from
/// its first one; and which of its blocks are left out ([`TraceConfig::min_alloc`]).
fn heap_traced(ts: u64, from_start: bool, min_alloc: u64) -> impl Iterator<Item = Event> {
    let left_out = (min_alloc > 0).then_some(Body::SmallBlocksLeftOut { min_size: min_alloc });
    let said = std::iter::once(Body::HeapTraced { from_start }).chain(left_out);
    said.map(move |body| Event::new(ts, Source::Ebpf, body))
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
    /// The smallest block reported (`TraceConfig::min_alloc`).
    min_alloc: u64,
    /// Processes to take out of the kernel side's targets.
    unwatch: Vec<u32>,
    /// Whether the probes stay in a process whatever other processes end (see
    /// [`inherit`]).
    probes_stay: bool,
    /// Processes that are not followed any more, and need no events of their own.
    let_go: Vec<u32>,
}

impl Proc {
    /// Process `pid` has executed the program that `r` tells of. Its mappings
    /// are read at once: it can end or execute another program while the
    /// symbolizer is still busy with the names of the one before.
    fn started(&mut self, pid: u32, r: &Record) {
        let program = translate::exec_identity(&r.args);
        self.unwinder = cfi::Unwinder::pinned(pid, self.pin.clone(), program.unwrap_or_default());
        let reading = self.unwinder.read();
        self.translator.program_started(r.ts_ns, program, reading);
    }

    /// The mappings that process `child`, pinned by `pin`, started with, as this one, of
    /// process `pid`, forked it. Usually they were read before, for the names of this one's
    /// stacks. But right after an attach, its symbolizer may not have come to that yet. If
    /// the child has ended by now, this process still shows what it was a copy of.
    fn mappings_at_fork(&self, pid: u32, child: u32, pin: Option<&Pin>) -> Option<Reading> {
        let last = self.translator.last_read();
        last.or_else(|| Reading::take(child, pin)).or_else(|| Reading::take(pid, self.pin.as_deref()))
    }

    /// Its program started at `ts`: whether the operators new that it uses were left
    /// alone is not known yet.
    fn look_for_new(&mut self, ts: u64) {
        (self.without_new, self.mapped_code) = (None, Some(ts));
    }

    /// Says once of each program that memlive does not trace what it allocates with
    /// `new`, for `harm`, from `ts` on.
    fn say_without_new(&mut self, ts: u64, harm: Harm) {
        if self.without_new.replace(harm).is_none() {
            self.batch.push(Event::warning(ts, Collector::Ebpf, harm.left_alone()));
        }
    }
}

impl Followed {
    fn target(&mut self) -> &mut Proc {
        self.procs.get_mut(&self.pid).expect("the target is always followed")
    }

    /// Asks the symbolizers for the names of the stacks read, and tells them of
    /// the programs that started. The kernel side's records come in the order
    /// they were made, so the stacks go to be named in that order.
    fn ask_names(&mut self) {
        for p in self.procs.values_mut() {
            p.translator.send_names(None);
        }
    }

    /// Sends what each process's batch holds, the target's first, so that
    /// a child's stream is announced before its events can hold the reader
    /// up. False once the target's pipeline is gone. A child whose stream
    /// is gone (its session was closed, or never opened) is no longer
    /// followed.
    fn send(&mut self) -> bool {
        self.ask_names();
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
                    self.follow(owner, r.tid, child, r.ts_ns, true);
                }
            }
            kind::EXEC if a[1] != 0 => {
                // It shared `owner`'s memory and now has its own, with the
                // program it executed: a child process (reported in the
                // owner's stream already). Which thread created it is not known.
                self.owners.remove(&r.tgid);
                self.follow(owner, owner, r.tgid, r.ts_ns, false);
                if let Some(p) = self.procs.get_mut(&r.tgid) {
                    p.started(r.tgid, r);
                    let name = translate::comm_name([a[2], a[3]]);
                    p.batch.push(Event::new(r.ts_ns, Source::Ebpf, Body::Exec { name }));
                }
            }
            kind::EXEC if owner != self.pid => {
                // A followed child executed a program: a new epoch, whose
                // allocations are traced from its first one, and whose
                // addresses hold other code.
                let (traced, min_alloc) = (self.heap_traced, self.min_alloc);
                if let Some(p) = self.procs.get_mut(&owner) {
                    p.started(owner, r);
                    p.look_for_new(r.ts_ns);
                    if traced {
                        p.batch.extend(heap_traced(r.ts_ns, true, min_alloc));
                    }
                }
            }
            kind::EXEC => {
                // The target executed a program: its addresses hold other
                // code too. Its new epoch is marked once the records read
                // with this one are translated (`after_exec`).
                if let Some(p) = self.procs.get_mut(&owner) {
                    p.started(owner, r);
                }
            }
            kind::TASK_EXIT => {
                let (tid, last) = (a[0] as u32, a[1] != 0);
                if !self.probes_stay {
                    self.say_probes_gone(owner, tid, r.ts_ns);
                }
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

    /// Thread `tid` of `owner`'s address space ended at `ts`. Says of each other process of
    /// its family that did not have events of its own by then that its probes may have been
    /// gone (see [`inherit`]).
    fn say_probes_gone(&mut self, owner: u32, tid: u32, ts: u64) {
        let Some(family) = self.procs.get(&owner).map(|p| p.family).filter(|_| tid != self.pid) else { return };
        for (&pid, p) in &mut self.procs {
            if pid != self.pid && pid != tid && p.family == family && ts < p.held {
                p.held = 0;
                p.batch.push(Event::warning(ts, Collector::Ebpf, PROBES_GONE));
            }
        }
    }

    /// The process that `r` tells of if it is to be followed as a new one: a child process
    /// from its fork, or one that shared another's memory and executed a program.
    fn new_process(r: &Record) -> Option<u32> {
        match r.kind {
            kind::TASK_NEW => (r.args[1] & (CLONE_THREAD | CLONE_VM) == 0).then_some(r.args[0] as u32),
            kind::EXEC => (r.args[1] != 0).then_some(r.tgid),
            _ => None,
        }
    }

    /// Follows `child`, a child process of `parent` that its thread `creator` created at
    /// `ts`, as a copy of it or (`copy` false) with a program of its own.
    fn follow(&mut self, parent: u32, creator: u32, child: u32, ts: u64, copy: bool) {
        let Some(streams) = &self.streams else { return };
        let Some(tx) = streams.open(parent, child, copy, Source::Ebpf) else {
            self.unwatch(child);
            self.let_go.push(child);
            return;
        };
        let family = match self.procs.get(&parent) {
            Some(p) if creator != self.pid => p.family,
            _ => child,
        };
        let pin = Pin::new(child).ok().map(Arc::new);
        let symbols = Symbols::spawn(child, pin.clone(), tx.clone(), mlv_core_clock, Source::Ebpf, Default::default());
        let translator = match self.procs.get(&parent) {
            Some(p) if copy => {
                let reading = p.mappings_at_fork(parent, child, pin.as_deref());
                p.translator.fork(ts, Some(symbols.asker()), None, reading)
            }
            _ => Translator::new(None, resolve_fd)
                .with_segments(mlv_proc::segments::attached_segment)
                .with_symbolizer(symbols.asker())
                .with_min_alloc(self.min_alloc, true),
        };
        let unwinder = match self.procs.get(&parent) {
            Some(p) if copy => p.unwinder.copied(child, pin.clone()),
            _ => cfi::Unwinder::pinned(child, pin.clone(), Default::default()),
        };
        let mut batch = Vec::new();
        if !copy && self.heap_traced {
            batch.extend(heap_traced(ts, true, self.min_alloc));
        }
        let (calls, symbols) = (CallCounts::default(), Some(symbols));
        let mut p = Proc {
            tx,
            pin,
            translator,
            unwinder,
            calls,
            batch,
            symbols,
            without_new: None,
            mapped_code: Some(ts),
            family,
            held: mlv_core_clock(),
        };
        // The copy runs the same program, and its stream has none of the messages.
        if let Some(harm) = self.procs.get(&parent).filter(|_| copy).and_then(|p| p.without_new) {
            p.say_without_new(ts, harm);
        }
        self.procs.insert(child, p);
    }

    /// Stops following child `pid`: sends what it has, takes it out of the
    /// kernel side's targets unless it `exited` (they forget it then), and
    /// lets its symbolizer go in the background (it may wait for room in
    /// the child's stream).
    fn unfollow(&mut self, pid: u32, exited: bool) {
        let Some(mut p) = self.procs.remove(&pid) else { return };
        p.translator.send_names(None);
        if !p.batch.is_empty() {
            let _ = p.tx.send(Message::Events(std::mem::take(&mut p.batch)));
        }
        self.owners.retain(|_, o| *o != pid);
        self.let_go.push(pid);
        if !exited {
            self.unwatch(pid);
        }
        if let Some(symbols) = p.symbols.take() {
            let _ = thread::Builder::new().name("mlv-symbols-end".into()).spawn(move || drop(symbols));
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
    /// Kept open (see [`each_processor`]).
    _on_each_processor: Vec<OwnedFd>,
    ring: Ring,
    /// Read in place, not by lookups (see `mapped_array`).
    rss: MappedArray,
    lost: MappedArray,
    /// The runs of the programs the kernel skipped.
    skips: skips::Skips,
    /// State mode: the kernel's live blocks, and what the last scan found
    /// (address → size, time).
    live: Option<HashMap<MapData, u64, LiveBlock>>,
    known: StdHashMap<u64, (u64, u64)>,
    /// The target and the child processes followed with it.
    followed: Followed,
    /// The probes put on the target, and where they went.
    probes: ProbeSet,
    /// The target's stream.
    tx: SyncSender<Message>,
    cfg: TraceConfig,
    stats: Arc<TraceStats>,
    /// What a traced call costs the program, when it was measured.
    cost: Option<calibrate::UprobeCost>,
    /// memlive's process, whose records are dropped (see `calibrate`).
    own_pid: u32,
    pid: u32,
    /// The file whose allocator is probed, if allocations are traced.
    probed: Option<Probed>,
    /// Every file probed for the malloc family: a malloc library mapped
    /// later (opened by the program, or missed when a launch was resolved)
    /// is probed when it shows up.
    probed_files: Vec<FileId>,
    /// The C++ libraries and program files whose functions were looked at for
    /// frame pointers (see [`frameless`]).
    frameless_files: Vec<FileId>,
    /// The files with code, as mapped, that were looked at for functions that raise
    /// exceptions (see [`Reader::look_at_new_code`]).
    code_seen: Vec<FileId>,
    /// The allocators linked into the current program are probed: not yet
    /// after it executed another.
    program_probed: bool,
    /// Until when the C library the program maps is to be compared with
    /// the one probed (after a launch, and after an exec).
    verify_until: Option<Instant>,
    /// The program is launched and has not executed yet: that first exec is
    /// its start rather than a new program, no epoch. Until then it is a copy
    /// of memlive, and its pid shows memlive's files.
    launch_exec: bool,
    /// How the target ends.
    exits: exits::Exits,
    /// When the program ended, as its pin told (see [`EndWatch`]); 0
    /// until then.
    end: Arc<AtomicU64>,
    /// Whether the reader has seen the end: from then on it reads nothing
    /// by the program's pid.
    ended: bool,
    /// Records dropped as stamped after the end, not reported yet.
    after_end: u64,
    /// What the reader waits on between rounds.
    waiter: Waiter,
    /// Grace periods, without which the reader never sleeps for longer
    /// than [`POLL_MS`] (see [`Quiet::Settling`]).
    grace: Option<Grace>,
    /// How far the reader is in going to sleep until a record comes.
    quiet: Quiet,
}

/// How far the reader is in going to sleep until a record comes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Quiet {
    /// It reads every [`POLL_MS`], keeping the last record it read, so that
    /// no record wakes it (see `ring`).
    Reading,
    /// A round read nothing: the reader goes on so for another round, so
    /// that a program writing a record every few milliseconds wakes no one.
    Idle,
    /// A second round in a row read nothing, and the counters stood still:
    /// every record is given back, and the next one wakes the reader, as
    /// does a program that changes the counters with the ring empty. Such a
    /// program may have seen the ring as it was just before, though, so the
    /// reader goes on reading every [`POLL_MS`] until this grace period has
    /// ended (see `grace`): every program running then has ended, its
    /// counting seen, and the ones after see the ring empty.
    Settling(u64),
    /// It sleeps until woken, until a task of its own is due, or for
    /// [`ASLEEP_AT_MOST`].
    Asleep,
}

/// How long the reader sleeps at most while no record comes. The programs
/// count some losses without writing a record (a call whose state they
/// lost, see `mlv_ebpf_common::lost`), which wakes nobody: the counters are
/// read again by then.
const ASLEEP_AT_MOST: Duration = Duration::from_secs(1);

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

/// How often records are collected while they come. The kernel side does
/// not wake the reader for each of them (only when a lot is waiting, and at
/// a program's start), so this is also the usual delay before an event is
/// seen then. A reader that found nothing sleeps until a record comes (see
/// [`Reader::settle`]).
const POLL_MS: i32 = 10;

const CLONE_VM: u64 = 0x100;
const CLONE_THREAD: u64 = 0x10000;

impl Drop for Reader {
    /// The probes on returns go first: as long as the others are there, an exception
    /// passes a call in progress. Those that memlive opens itself see to it (see [`inherit`]).
    fn drop(&mut self) {
        if let Some(Ok(returns)) = self.ebpf.program_mut("alloc_return").map(<&mut UProbe>::try_from) {
            let _ = returns.unload();
        }
    }
}

impl Reader {
    fn run(mut self, stop: &AtomicBool) {
        let mut last_counters = Instant::now();
        let mut last_scan = Instant::now();
        let mut last_cost = Instant::now();
        let mut last_verify = Instant::now();
        let mut last_skips = Instant::now();
        let mut rss_updates = 0u64;
        let mut lost_seen = [0u64; lost::SLOTS as usize];
        // Whether the counters changed when last read: the reader keeps its
        // pace until they stand still.
        let mut moved = false;
        let mut wait = Some(Duration::ZERO);
        while !stop.load(Ordering::Relaxed) {
            self.waiter.wait(wait);
            // The grace period asked for as the reader gave every record
            // back has ended: the counters this round reads are the last
            // look before it sleeps.
            let settled = match self.quiet {
                Quiet::Settling(n) => self.grace.as_ref().is_some_and(|g| g.ended(n)),
                _ => false,
            };
            // The pin itself too, should the watch of the end not have run
            // yet: whichever notes the end first gives its time.
            if !self.ended && self.end.load(Ordering::Acquire) == 0 && self.cfg.pin.as_deref().is_some_and(Pin::ended) {
                let _ = self.end.compare_exchange(0, mlv_core_clock(), Ordering::AcqRel, Ordering::Acquire);
            }
            if !self.ended && self.end.load(Ordering::Acquire) != 0 {
                self.ended = true;
                stop_reading_by_pid(self.pid, &mut self.followed, &mut self.verify_until);
            }
            // The target's execs among the records, handled in their order
            // once they are read (the ring is borrowed meanwhile); their
            // events carry each exec's time, which orders them. Each exec
            // wakes the reader, but one read can still hold two: memlive's
            // launch of a program, and that program's own exec when it
            // starts another before the reader has taken the first.
            let mut execs = Vec::new();
            // At most a batch per round, as the pipeline's stages take
            // them: under a steady stream the ring never empties, and the
            // events read would pile up here unsent. What is left is read
            // at once in the next round (see `Reader::settle`).
            let mut read = 0;
            let mut wakes = 0;
            while read < mlv_core::MAX_BATCH {
                let Some(item) = self.ring.next() else { break };
                read += 1;
                if item.len() < 12 {
                    continue;
                }
                let kind = u32::from_ne_bytes(item[..4].try_into().expect("4 bytes"));
                // A program woke the reader for a change of the counters.
                if kind == kind::WAKE {
                    wakes += 1;
                    continue;
                }
                // Every record starts with its kind, thread and process.
                // memlive's own come from measuring what a probe costs.
                let tgid = u32::from_ne_bytes(item[8..12].try_into().expect("4 bytes"));
                if tgid == self.own_pid {
                    continue;
                }
                // The out-of-memory killer's marks, of any process: the
                // target's are told by its threads (`exits::Exits::mark`),
                // also once it has ended.
                if kind == kind::OOM_VICTIM {
                    if item.len() >= size_of::<Record>() {
                        // SAFETY: the kernel side writes a whole `Record`
                        // of this kind; the ring gives no alignment
                        // guarantee, hence an unaligned read.
                        let r: Record = unsafe { std::ptr::read_unaligned(item.as_ptr().cast()) };
                        self.exits.mark(&r);
                    }
                    continue;
                }
                // Once the program has ended, its pid may name another
                // process (see `EndWatch`): what comes stamped after the end
                // under its pid is not the program's.
                if tgid == self.pid {
                    let end = self.end.load(Ordering::Acquire);
                    if end != 0 && !self.ended {
                        self.ended = true;
                        stop_reading_by_pid(self.pid, &mut self.followed, &mut self.verify_until);
                    }
                    if end != 0 && stamped(kind, item) > end {
                        self.after_end += 1;
                        continue;
                    }
                }
                // The followed process whose address space it is.
                let f = &mut self.followed;
                let owner = if tgid == f.pid { tgid } else { f.owners.get(&tgid).copied().unwrap_or(tgid) };
                // A child that is not followed (any more): nothing to show.
                let Some(p) = f.procs.get_mut(&owner) else { continue };
                // SAFETY (all reads): the kernel side writes whole records of
                // the type its kind says; the ring gives no alignment
                // guarantee, hence unaligned reads.
                if kind == kind::ALLOC && item.len() >= size_of::<AllocWindowRecord>() {
                    let w: AllocWindowRecord = unsafe { std::ptr::read_unaligned(item.as_ptr().cast()) };
                    p.calls.allocs += 1;
                    let r = &w.a;
                    let stack = cfi::Stack {
                        frames: &r.frames[..(r.nframes as usize).min(r.frames.len())],
                        sp: w.sp,
                        fp: w.bp,
                        link: None,
                        words: &w.window,
                        probed: &[],
                    };
                    let walked = p.unwinder.walk(stack);
                    p.translator.translate_alloc_parts(
                        r.func,
                        r.tid,
                        r.entry_ns,
                        r.ts_ns,
                        r.args,
                        r.ret,
                        &walked,
                        &mut p.batch,
                    );
                } else if kind == kind::ALLOC && item.len() >= size_of::<AllocRecord>() {
                    let r: AllocRecord = unsafe { std::ptr::read_unaligned(item.as_ptr().cast()) };
                    p.calls.allocs += 1;
                    p.translator.translate_alloc(&r, &mut p.batch);
                } else if matches!(
                    kind,
                    kind::MMAP
                        | kind::MUNMAP
                        | kind::MREMAP
                        | kind::MPROTECT
                        | kind::BRK
                        | kind::MADVISE
                        | kind::SHMAT
                        | kind::SHMDT
                ) && item.len() >= size_of::<MapRecord>()
                {
                    let m: MapRecord = unsafe { std::ptr::read_unaligned(item.as_ptr().cast()) };
                    let whole = item.len() >= size_of::<MapWindowRecord>();
                    let w: Option<MapWindowRecord> =
                        whole.then(|| unsafe { std::ptr::read_unaligned(item.as_ptr().cast()) });
                    let walked = p.unwinder.walk(map_stack(&m, w.as_ref()));
                    p.unwinder.changed(&m.r);
                    if kind == kind::MMAP && translate::maps_code(&m.r) {
                        p.mapped_code.get_or_insert(m.r.ts_ns);
                    }
                    p.translator.translate_with_stack(&m.r, &walked, &mut p.batch);
                } else if matches!(kind, kind::POOL_ALLOC | kind::POOL_FREE | kind::MARK)
                    && item.len() >= size_of::<NoteRecord>()
                {
                    let r: NoteRecord = unsafe { std::ptr::read_unaligned(item.as_ptr().cast()) };
                    p.translator.translate_note(&r, &mut p.batch);
                } else if kind == kind::FREE && self.live.is_some() && item.len() >= size_of::<Record>() {
                    let r: Record = unsafe { std::ptr::read_unaligned(item.as_ptr().cast()) };
                    p.calls.frees += 1;
                    // Told once: the next scan does not find that it is gone.
                    self.known.remove(&r.args[0]);
                    p.translator.translate_unlisted_free(&r, &mut p.batch);
                } else if item.len() >= size_of::<Record>() {
                    let r: Record = unsafe { std::ptr::read_unaligned(item.as_ptr().cast()) };
                    p.calls.frees += (kind == kind::FREE) as u64;
                    p.translator.translate(&r, &mut p.batch);
                    self.exits.see(&r);
                    if matches!(kind, kind::TASK_NEW | kind::TASK_EXIT | kind::EXEC) {
                        if kind == kind::EXEC && owner == self.pid && r.args[1] == 0 {
                            execs.push(r.ts_ns);
                        }
                        // Before all else: its probes are not safe until then.
                        if let Some(child) = Followed::new_process(&r) {
                            self.probes.hold(child);
                        }
                        f.lifecycle(owner, &r);
                        // The uprobes opened through perf on a thread of the
                        // target stop firing once it ends (see `inherit`).
                        if kind == kind::TASK_EXIT
                            && owner == self.pid
                            && r.args[1] == 0
                            && let Some(w) = self.probes.thread_ended(r.args[0] as u32)
                        {
                            let _ = self.tx.send(Message::warning(mlv_core_clock(), Collector::Ebpf, w));
                        }
                    }
                }
                self.stats.records.fetch_add(1, Ordering::Relaxed);
            }
            // Before anything that takes time: a program that just started can
            // execute another soon, and its mappings are gone then.
            self.followed.ask_names();
            for ts in execs {
                if std::mem::take(&mut self.launch_exec) {
                    let batch = &mut self.target().batch;
                    batch.retain(|e| e.ts_ns != ts || !matches!(e.body, Body::Exec { .. }));
                    self.verify_until = self.verify_until.map(|_| Instant::now() + VERIFY_FOR);
                } else {
                    self.after_exec(ts);
                }
            }
            if let Some(until) = self.verify_until
                && !self.launch_exec
                && (until.saturating_duration_since(Instant::now()) > VERIFY_FOR - VERIFY_SOON
                    || last_verify.elapsed() >= VERIFY_EVERY)
            {
                last_verify = Instant::now();
                // It may leave the operators of a file alone that is mapped already.
                self.target().mapped_code.get_or_insert(mlv_core_clock());
                // While probes come or go, a return without a state is of a call that began
                // before the probe on its entry came, or after it went. memlive does not trace
                // such a call, so this is no loss. At any other time it is one.
                let (before, changes) = (self.lost.get(lost::STATE_HEAP), self.probes.changes);
                self.verify_allocator(until);
                if self.probes.changes != changes {
                    lost_seen[lost::STATE_HEAP as usize] += self.lost.get(lost::STATE_HEAP) - before;
                }
            }
            self.look_at_new_code();
            if self.live.is_some() && last_scan.elapsed() >= Duration::from_secs(1) {
                last_scan = Instant::now();
                self.scan_live();
            }
            // Every few rounds while records come; and as the reader wakes,
            // or a program woke it, and after the grace period, once it
            // sleeps until a record comes.
            if wakes > 0 || settled || self.quiet == Quiet::Asleep || last_counters.elapsed() >= self.cfg.rss_interval {
                last_counters = Instant::now();
                moved = self.read_counters(&mut rss_updates, &mut lost_seen);
            }
            if last_skips.elapsed() >= skips::EVERY {
                last_skips = Instant::now();
                self.read_skips();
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
                    p.batch.push(Event::new(mlv_core_clock(), Source::Ebpf, body));
                }
            }
            if !self.send() {
                return;
            }
            let due = [
                self.cost.is_some().then(|| last_cost + COST_EVERY),
                self.live.is_some().then(|| last_scan + Duration::from_secs(1)),
            ];
            wait = self.settle(read, read == wakes, moved, settled, due.into_iter().flatten().min());
        }
        // What was lost since the last reading.
        self.read_counters(&mut rss_updates, &mut lost_seen);
        self.read_skips();
        self.send();
    }

    fn target(&mut self) -> &mut Proc {
        self.followed.target()
    }

    /// After a round that read `read` records, all of them records of
    /// nothing if `only_wakes`, with the counters `moved` when last read, the
    /// round of a grace period's end if `settled`: how long the next wait
    /// lasts at most. `due` is when a task of the reader's own is due. While
    /// records come or the counters change, or verification watches the
    /// program's start, the reader keeps the last record and reads every
    /// [`POLL_MS`], at once if more came meanwhile; for a round that reads
    /// nothing too. A second one in a row gives every record back: a record
    /// written in full before woke nobody, and is read at once; one written
    /// after wakes the reader. The reader sleeps once the grace period it
    /// asks for has ended.
    ///
    /// A reader that had given every record back, and is woken by records of
    /// nothing alone, gives them back too: the record a program writes right
    /// after, as the mmap after the malloc whose new page woke the reader,
    /// wakes it again. Kept, a record of nothing would leave that one to the
    /// next look, 10 ms later. Once records come, the reader keeps the last
    /// again, so a program that changes its counters without pause wakes it
    /// twice at most, not at each change.
    fn settle(
        &mut self,
        read: usize,
        only_wakes: bool,
        moved: bool,
        settled: bool,
        due: Option<Instant>,
    ) -> Option<Duration> {
        let poll = Some(Duration::from_millis(POLL_MS as u64));
        if read > 0 || moved || self.verify_until.is_some() {
            let gave_back = matches!(self.quiet, Quiet::Settling(_) | Quiet::Asleep);
            if read > 0 && only_wakes && gave_back {
                self.ring.release();
            } else if read > 0 {
                self.ring.keep_last();
            }
            self.quiet = Quiet::Reading;
            return if read >= mlv_core::MAX_BATCH || self.ring.pending() { Some(Duration::ZERO) } else { poll };
        }
        let until_due =
            Some(due.map_or(ASLEEP_AT_MOST, |d| d.saturating_duration_since(Instant::now()).min(ASLEEP_AT_MOST)));
        match self.quiet {
            Quiet::Reading => {
                self.quiet = Quiet::Idle;
                poll
            }
            Quiet::Idle => {
                self.ring.release();
                if self.ring.pending() {
                    return Some(Duration::ZERO);
                }
                if let Some(grace) = &self.grace {
                    self.quiet = Quiet::Settling(grace.ask());
                }
                poll
            }
            Quiet::Settling(_) if settled => {
                self.quiet = Quiet::Asleep;
                until_due
            }
            Quiet::Settling(_) => poll,
            Quiet::Asleep => until_due,
        }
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
        for pid in std::mem::take(&mut self.followed.let_go) {
            if !self.followed.procs.contains_key(&pid) {
                self.probes.let_go(pid);
            }
        }
        alive
    }

    /// Looks through the mappings of each program that has mapped code since: tells of one
    /// that maps a file whose operators new were left alone, before it can have used
    /// them; and if operators new are probed, puts the probes that let an exception
    /// pass them on the files that came.
    fn look_at_new_code(&mut self) {
        let mut files = Vec::new();
        for (&pid, p) in &mut self.followed.procs {
            let Some(ts) = p.mapped_code.take().filter(|_| p.pin.as_deref().is_some_and(|pin| !pin.ended())) else {
                continue;
            };
            if let (None, Some((harm, files))) = (p.without_new, &self.probes.left_alone)
                && maps_one_of(pid, files)
            {
                p.say_without_new(ts, *harm);
            }
            if self.probes.operators.is_empty() {
                continue;
            }
            let id = |m: &mapped::Mapping| FileId { dev: m.dev, inode: m.inode };
            for m in mapped_files(pid, |m| m.executable() && !self.code_seen.contains(&id(m))) {
                self.code_seen.push(id(&m));
                files.extend(probe_path(pid, &m).filter(|file| unwinders::serves_others(file)));
            }
        }
        if files.is_empty() {
            return;
        }
        // For every process: another may map the file later.
        let mut sink = Sink::new(&mut self.probes, self.pid);
        sink.tids = self.followed.procs.keys().flat_map(|&pid| inherit::threads(pid)).collect();
        for file in files {
            let _ = probe_unwinder(&mut self.ebpf, &mut sink, &file);
        }
        let _ = sink.finish(self.pid);
    }

    /// The target executed a new program. Its allocations are traced from its
    /// first one, so the heap starts over with nothing unknown, as for a
    /// launched program; and the C library it maps is compared with the one
    /// probed, since it may be another.
    fn after_exec(&mut self, ts: u64) {
        if self.probed.is_none() {
            return;
        }
        let traced = heap_traced(ts, true, self.cfg.min_alloc);
        self.target().batch.extend(traced);
        self.target().look_for_new(ts);
        // Not once the program has ended: what it maps is read by its pid.
        self.verify_until = (!self.ended).then(|| Instant::now() + VERIFY_FOR);
        self.program_probed = false;
        // State mode: the old program's blocks are gone with its memory.
        if let Some(live) = &mut self.live {
            let keys: Vec<u64> = live.keys().filter_map(Result::ok).collect();
            for k in keys {
                let _ = live.remove(&k);
            }
            self.known.clear();
        }
    }

    /// Compares the allocators the program maps with those probed, until
    /// `until`. Probes on another file would never fire, and allocations would
    /// go untraced without a word: where the program maps another C library, or
    /// none (a statically linked program it executed), or a malloc library no
    /// probe is on, the probes are attached there too, and the user is told
    /// what was missed. Then the allocators linked into a program it executed
    /// are probed, which its file shows only once it has executed.
    fn verify_allocator(&mut self, until: Instant) {
        let Some(probed) = self.probed.clone() else {
            self.verify_until = None;
            return;
        };
        // Nothing is read or probed by the program's pid once it has ended,
        // which its pin tells before the reader may.
        if self.ended || self.cfg.pin.as_deref().is_some_and(Pin::ended) {
            self.verify_until = None;
            return;
        }
        if mapped::runs_32_bits(self.pid) {
            self.verify_until = None;
            let text = format!("{UNTRACED}: {OF_32_BITS}");
            let _ = self.tx.send(Message::warning(mlv_core_clock(), Collector::Ebpf, text));
            return;
        }
        // The loader may be mapping its libraries: all of this looks at the same ones.
        let code = mapped_files(self.pid, mapped::Mapping::executable);
        let libraries = malloc_libraries(self.pid, &code);
        // Before the program can throw an exception, its operators new get no probes.
        if Instant::now() < until && waits_for_unwinder(self.pid, &code, &libraries) {
            return;
        }
        self.recheck_operators(&libraries);
        self.probe_new_malloc_libraries(libraries);
        fill_frameless(&mut self.ebpf, self.pid, &program_path(self.pid), &mut self.frameless_files);
        let target = match libc_among(code) {
            Some((_, file)) if file == probed.file => None,
            Some((m, _)) => {
                let path = probe_path(self.pid, &m);
                if path.is_none() {
                    let text = format!(
                        "{UNTRACED}: memlive cannot confirm that {} is the C library that the program uses",
                        m.name()
                    );
                    let _ = self.tx.send(Message::warning(mlv_core_clock(), Collector::Ebpf, text));
                }
                path
            }
            // Not mapped yet; at the end, a program without one.
            None if Instant::now() < until => return,
            None => Some(program_path(self.pid)),
        };
        self.verify_until = None;
        // Another program, or one with another C library than foreseen.
        if target.is_some() || !self.program_probed {
            self.expect_headers(glibc_headers(&allocator_files(self.pid), &program_path(self.pid)));
        }
        if let Some(target) = target {
            self.move_allocator(&probed, target);
        }
        if !self.program_probed {
            self.program_probed = true;
            // A static program's malloc is probed already as its allocator.
            let own = FileId::of(&program_path(self.pid)).is_none_or(|f| !self.probed_files.contains(&f));
            let _ = attach_program(&mut self.ebpf, self.pid, own, &mut self.probes);
        }
        if let Some(harm) = self.probes.would_end.take() {
            let _ = self.tx.send(Message::warning(mlv_core_clock(), Collector::Ebpf, harm.probed()));
        }
    }

    /// From now on fewer blocks have glibc's header before them, if `headers`
    /// says so: neither the kernel side nor the reader then takes the word
    /// before a block for one.
    fn expect_headers(&mut self, headers: Headers) {
        if headers == Headers::All {
            return;
        }
        for p in self.followed.procs.values_mut().filter(|p| p.translator.headers != Headers::None) {
            p.translator.headers = headers;
        }
        if let Some(Ok(mut config)) = self.ebpf.map_mut("CONFIG").map(Array::<_, Config>::try_from)
            && let Ok(mut layout) = config.get(&0, 0)
        {
            layout.glibc_headers = 0;
            let _ = config.set(0, &layout, 0);
        }
    }

    /// Probes `target`, the allocator the program maps instead of the one
    /// `probed`, and says that what came before was missed.
    fn move_allocator(&mut self, probed: &Probed, target: String) {
        let Some(file) = FileId::of(&target).filter(|f| *f != probed.file) else { return };
        let (shown, was) = (shown_path(&target), shown_path(&probed.path));
        let text =
            match attach_allocator(&mut self.ebpf, self.pid, std::slice::from_ref(&target), None, &mut self.probes) {
                Ok(_) => {
                    self.probed = Some(Probed { path: target, file });
                    self.probed_files.push(file);
                    format!(
                        "the program's allocator is in {shown}, not in {was} as expected. Allocations are traced \
                         from now on, but memlive missed the earlier ones"
                    )
                }
                Err(why) => format!("{UNTRACED}: the program's allocator is in {shown} ({why})"),
            };
        let _ = self.tx.send(Message::warning(mlv_core_clock(), Collector::Ebpf, text));
    }

    /// The operators new of those `libraries` that the program before this one had too are
    /// probed already. This one can have other functions that raise their exceptions:
    /// puts the probes on those, or takes the operators' off.
    fn recheck_operators(&mut self, libraries: &[(String, FileId)]) {
        for (file, id) in libraries {
            if !self.probes.operators.iter().any(|(probed, _)| probed == id) {
                continue;
            }
            let mut sink = Sink::new(&mut self.probes, self.pid);
            let harm = probe_unwinders(&mut self.ebpf, &mut sink, file);
            let _ = sink.finish(self.pid);
            harm.map(|harm| self.probes.leave_alone(*id, harm));
        }
    }

    /// Probes the malloc `libraries` the program maps that no probe is on
    /// yet: one it opened, or one a launch did not foresee. Their earlier
    /// allocations were missed, which the user is told.
    fn probe_new_malloc_libraries(&mut self, libraries: Vec<(String, FileId)>) {
        for (file, id) in libraries {
            if self.probed_files.contains(&id) {
                continue;
            }
            self.probed_files.push(id);
            self.expect_headers(Headers::None);
            let shown = shown_path(&file);
            let text = match attach_allocator(
                &mut self.ebpf,
                self.pid,
                std::slice::from_ref(&file),
                None,
                &mut self.probes,
            ) {
                Ok(_) => format!(
                    "the program loaded {shown}, another malloc library. Its allocations are traced from now on, but \
                     memlive missed the earlier ones"
                ),
                Err(why) => {
                    format!(
                        "allocations through {shown}, another malloc library in the program, are not traced \
                             ({why})"
                    )
                }
            };
            let _ = self.tx.send(Message::warning(mlv_core_clock(), Collector::Ebpf, text));
        }
    }

    /// State mode: compares the kernel's live blocks with the last scan.
    /// New blocks are reported with their allocation time; blocks that are
    /// gone are reported freed at the scan, the latest time they can have
    /// been freed. Of blocks from before tracing started, which are in no scan,
    /// the kernel side reports each free.
    fn scan_live(&mut self) {
        let Some(live) = &self.live else { return };
        let target = self.followed.procs.get_mut(&self.pid).expect("the target is always followed");
        let batch = &mut target.batch;
        let now = mlv_core_clock();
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
                    Body::Free { addr, size: Some(size), stack: mlv_core::heap::NO_STACK },
                )),
                None => batch.push(Event::new(
                    now,
                    Source::Ebpf,
                    Body::Free { addr, size: Some(size), stack: mlv_core::heap::NO_STACK },
                )),
            }
        }
        for (addr, b) in fresh {
            let frames = translate::unsigned(&b.frames[..(b.nframes as usize).min(b.frames.len())]);
            let fixed = translate::with_caller(&frames, b.caller);
            let frames = fixed.as_deref().unwrap_or(&frames);
            let stack = target.translator.intern_capped(frames, mlv_ebpf_common::LIVE_FRAMES, b.ts_ns, batch);
            let mut e = Event::new(b.ts_ns, Source::Ebpf, Body::Alloc { addr, size: b.size, stack });
            e.tid = b.tid;
            batch.push(e);
        }
        self.known = seen;
    }

    /// The target's memory counters, and the losses of each kind (see
    /// `mlv_ebpf_common::lost`): those may have been of any process
    /// followed, so each is told, at the time of the latest loss. Whether
    /// anything changed.
    fn read_counters(&mut self, rss_updates: &mut u64, lost_seen: &mut [u64; lost::SLOTS as usize]) -> bool {
        let now = mlv_core_clock();
        let get = |i| self.rss.get(i);
        let updates = get(rss::UPDATES);
        let mut moved = false;
        // After the program's end they may be another process's.
        if updates != *rss_updates && !self.ended {
            *rss_updates = updates;
            moved = true;
            let body =
                Body::Rss { file: get(rss::FILE), anon: get(rss::ANON), swap: get(rss::SWAP), shmem: get(rss::SHMEM) };
            self.target().batch.push(Event::new(now, Source::Ebpf, body));
        }
        for slot in 0..lost::SLOTS {
            let total = self.lost.get(slot);
            let seen = &mut lost_seen[slot as usize];
            if total <= *seen {
                continue;
            }
            let count = total - *seen;
            *seen = total;
            moved = true;
            self.stats.lost.fetch_add(count, Ordering::Relaxed);
            let at = self.lost.get(lost::SLOTS + slot);
            let ts = if at > 0 && at <= now { at } else { now };
            let loss = ebpf_loss(slot);
            for p in self.followed.procs.values_mut() {
                p.batch.push(Event::new(ts, Source::Ebpf, Body::Lost { loss, count }));
            }
        }
        if self.after_end > 0 {
            let n = std::mem::take(&mut self.after_end);
            self.stats.after_end.fetch_add(n, Ordering::Relaxed);
            let text = format!(
                "memlive dropped {n} records that came after the program had ended: another process may have got its \
                 ID"
            );
            let _ = self.tx.send(Message::warning(now, Collector::Ebpf, text));
        }
        moved
    }

    /// Warns of the runs of the programs the kernel skipped since the last
    /// reading (see [`skips`]). Each process followed is told, since they
    /// may have been any process's.
    fn read_skips(&mut self) {
        let count = self.skips.read();
        if count == 0 {
            return;
        }
        self.stats.skipped_runs.fetch_add(count, Ordering::Relaxed);
        let text = if self.live.is_some() { skips::SKIPPED_STATE } else { skips::SKIPPED };
        let now = mlv_core_clock();
        for p in self.followed.procs.values_mut() {
            p.batch.push(Event::warning(now, Collector::Ebpf, text));
        }
    }
}

/// The stack of the thread that made the system call of `m`, with as much of it as
/// the kernel side sent: `w`, the record that `m` is a part of, or the registers
/// alone.
fn map_stack<'a>(m: &'a MapRecord, w: Option<&'a MapWindowRecord>) -> cfi::Stack<'a> {
    let words = match w {
        Some(w) => &w.window[..(w.words as usize).min(w.window.len())],
        // x86-64's word at the stack pointer.
        None if cfg!(target_arch = "x86_64") => std::slice::from_ref(&m.link),
        None => &[],
    };
    cfi::Stack {
        frames: &m.frames[..(m.nframes as usize).min(m.frames.len())],
        sp: m.sp,
        fp: m.bp,
        link: Some(m.link),
        words,
        probed: w.map_or(&[], |w| &w.probed),
    }
}

/// The program's end is known (see [`EndWatch`]): nothing more is read by
/// its pid `pid`, which may name another process by now. Its translator
/// looks no descriptor up, its unwinder reads no mappings, and the C
/// library it maps is no longer compared with the one probed. The
/// symbolizer, which has the pin, stops reading by itself.
fn stop_reading_by_pid(pid: u32, followed: &mut Followed, verify_until: &mut Option<Instant>) {
    if let Some(p) = followed.procs.get_mut(&pid) {
        p.translator.forget_descriptors();
        p.unwinder.freeze();
    }
    *verify_until = None;
}

/// The kind of loss the eBPF programs count in `slot`.
fn ebpf_loss(slot: u32) -> Loss {
    match slot {
        lost::RING_MAPS => Loss::EbpfRing(Layer::Mappings),
        lost::RING_THREADS => Loss::EbpfRing(Layer::Threads),
        lost::RING_THREAD_DETAILS => Loss::EbpfThreadDetails,
        lost::RING_HEAP => Loss::EbpfRing(Layer::Heap),
        lost::STATE_MAPS => Loss::EbpfState(Layer::Mappings),
        lost::STATE_THREADS => Loss::EbpfState(Layer::Threads),
        lost::STATE_HEAP => Loss::EbpfState(Layer::Heap),
        lost::FLIGHT_MAPS => Loss::EbpfInFlight(Layer::Mappings),
        lost::FLIGHT_THREADS => Loss::EbpfInFlight(Layer::Threads),
        lost::FLIGHT_HEAP => Loss::EbpfInFlight(Layer::Heap),
        lost::LIVE => Loss::EbpfLive,
        lost::CHILDREN => Loss::ChildNotFollowed,
        _ => Loss::EbpfUnmarked,
    }
}

fn mlv_core_clock() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: `ts` is a valid, writable timespec.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Go's linker leaves its mark in every program. Only one that is all Go has
    /// nothing to trace: one that loads the C library may call malloc.
    #[test]
    fn a_program_written_in_go_has_nothing_to_trace() {
        let Some(built) = mlv_testkit::programs::split_code() else { return };
        let data = std::fs::read(built).unwrap();
        let file = std::env::temp_dir().join(format!("mlv-trace-go-{}", std::process::id()));
        /// The name of a section, and its flags and contents; `None` removes it.
        type Change<'a> = (&'a str, Option<(u64, &'a [u8])>);
        let why = |changes: &[Change<'_>]| {
            std::fs::write(&file, mlv_testkit::elf::with_sections(&data, changes)).unwrap();
            nothing_to_trace(file.to_str().unwrap())
        };
        let mark = (".go.buildinfo", Some((0, &b"\xff Go buildinf:"[..])));
        let found = [why(&[]), why(&[mark]), why(&[mark, (".interp", None)])];
        let _ = std::fs::remove_file(&file);
        assert_eq!(found, [None, None, Some("the program is written in Go, which manages its memory itself")]);
    }

    /// The messages that mark an allocator are found wherever they lie in
    /// the file, across the end of a piece read too.
    #[test]
    fn messages_are_found_across_pieces() {
        let needles: [&[u8]; 3] = [b"RUST_BACKTRACE", b"mimalloc: error: ", b"<jemalloc>: "];
        let mut bytes = vec![0u8; 3 << 20];
        // Spanning the first piece's end, and at the very end.
        let at = (1 << 20) - 5;
        bytes[at..at + 14].copy_from_slice(needles[0]);
        let end = bytes.len() - needles[2].len();
        bytes[end..].copy_from_slice(needles[2]);
        assert_eq!(holds(&bytes[..], &needles).unwrap(), [true, false, true]);
        assert_eq!(holds(&b"mimalloc: error"[..], &needles).unwrap(), [false; 3], "a message cut short");
        // A reader that gives a few bytes at a time.
        struct Slow<'a>(&'a [u8]);
        impl std::io::Read for Slow<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let n = buf.len().min(7).min(self.0.len());
                buf[..n].copy_from_slice(&self.0[..n]);
                self.0 = &self.0[n..];
                Ok(n)
            }
        }
        assert_eq!(holds(Slow(&bytes), &needles).unwrap(), [true, false, true]);
    }

    /// A record of threads that did not fit in the eBPF ring keeps the
    /// threads degraded past a comparison with /proc only if no comparison
    /// can find what it lost: a thread's start or end, an exec. A name, a
    /// stack pointer or the stack a clone gave a thread, the next
    /// comparison or record corrects, so losing one must not keep the
    /// threads degraded for the rest of the session.
    #[test]
    fn only_a_lost_start_end_or_exec_keeps_the_threads_degraded_past_a_sync() {
        let heals = [
            (kind::TASK_NEW, false),
            (kind::TASK_EXIT, false),
            (kind::EXEC, false),
            (kind::TASK_RENAME, true),
            (kind::STACK_POINTER, true),
            (kind::CLONE, true),
            (kind::CLONE3, true),
        ];
        for (k, heals) in heals {
            let mut ledger = mlv_core::Ledger::default();
            ledger.lost(100, ebpf_loss(lost::thread_ring(k)), 1);
            ledger.synced(250, 101);
            assert_eq!(!ledger.layer(Layer::Threads).unwrap().is_marked(), heals, "a record of kind {k}");
        }
    }

    /// A reader that fails tells the target and every child it reports,
    /// which lose what it collected for them too: told nothing, a child's
    /// heap would go stale unmarked.
    #[test]
    fn a_readers_fault_reaches_every_child_it_reports() {
        struct Children(Vec<SyncSender<Message>>);
        impl Streams for Children {
            fn open(&self, _: u32, _: u32, _: bool, _: Source) -> Option<SyncSender<Message>> {
                None
            }
            fn opened(&self, source: Source) -> Vec<SyncSender<Message>> {
                assert_eq!(source, Source::Agent);
                self.0.clone()
            }
        }
        let (tx, target) = std::sync::mpsc::sync_channel(4);
        let (a, child_a) = std::sync::mpsc::sync_channel(4);
        let (b, child_b) = std::sync::mpsc::sync_channel(4);
        let children = Children(vec![a, b]);
        let heap = Layers::of(&[Layer::Heap]);
        let failed = std::cell::Cell::new(false);
        let ran = guard_reader(
            Collector::Agent,
            heap,
            || 7,
            &tx,
            Some(&children),
            || failed.set(true),
            || panic!("a ring went wrong"),
        );
        assert_eq!(ran, None::<()>);
        assert!(failed.get(), "what the failure calls for is done");
        for (who, rx) in [("the target", &target), ("child a", &child_a), ("child b", &child_b)] {
            let Ok(Message::Events(events)) = rx.try_recv() else { panic!("{who} was not told") };
            let [Event { ts_ns: 7, body: Body::Fault { from: Collector::Agent, stops, .. }, .. }] = &events[..] else {
                panic!("{who}: {events:?}")
            };
            assert_eq!(*stops, heap, "{who}");
        }
    }

    #[test]
    fn malloc_libraries_are_told_apart_from_others() {
        assert!(is_malloc_library("/usr/lib/x86_64-linux-gnu/libjemalloc.so.2"));
        assert!(is_malloc_library("/usr/lib/libtcmalloc_minimal.so.4"));
        assert!(is_malloc_library("/opt/lib/libmimalloc.so.3.2"));
        assert_eq!(sanitizer("/usr/lib/x86_64-linux-gnu/libasan.so.8"), Some("AddressSanitizer"));
        assert_eq!(sanitizer("/usr/lib/clang/21/lib/linux/libclang_rt.tsan-x86_64.so"), Some("ThreadSanitizer"));
        assert!(is_malloc_library("/usr/lib/x86_64-linux-gnu/liblsan.so.0"));
        assert_eq!(sanitizer("/usr/lib/x86_64-linux-gnu/libubsan.so.1"), None, "it has no malloc");
        assert!(!is_malloc_library("/usr/lib/x86_64-linux-gnu/libc.so.6"));
        assert!(!is_malloc_library("/usr/lib/libmalloc-helper.so"));
    }

    /// The uprobe programs run preemptible: on a private stack, which the
    /// kernel gives programs with 64 bytes of stack or more, a second run
    /// on the same CPU overwrites the first one's (see `bpf_stack`).
    #[test]
    fn uprobe_programs_stay_off_the_private_stack() {
        if !built_in() {
            return mlv_testkit::skip(mlv_testkit::Need::Ebpf, "memlive was built without eBPF");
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
        // The allocation and free probes, alloc_return, the annotation
        // probes, the entry of C++'s operators new, exception_raised,
        // exception_caught and exception_left.
        let expected = ALLOC_FUNCTIONS.len() + FREE_FUNCTIONS.len() + 1 + USDT_PROBES.len() + 4;
        assert_eq!(uprobes.len(), expected, "every allocation probe, alloc_return and the annotation probes");
        assert_eq!(bpf_stack::private_stack_risk(OBJECT), None);
        // The analysis does see large stacks: the tracepoint programs, which
        // the kernel never runs twice at once on a CPU, have them.
        assert!(programs.iter().any(|p| !p.preemptible() && p.private_stack()));
    }

    /// The compiler makes a call of what a processor has no instruction for,
    /// such as `__multi3` of a multiplication of 128 bits. No kernel has these
    /// functions, so an object that calls one does not load.
    #[test]
    fn the_ebpf_programs_call_no_function_of_the_compilers() {
        use object::{Object, ObjectSymbol};
        if !built_in() {
            return mlv_testkit::skip(mlv_testkit::Need::Ebpf, "memlive was built without eBPF");
        }
        let file = object::File::parse(OBJECT).expect("the eBPF object parses");
        let undefined = file.symbols().filter(|s| s.is_undefined());
        let missing: Vec<&str> = undefined.filter_map(|s| s.name().ok()).filter(|name| !name.is_empty()).collect();
        assert!(missing.is_empty(), "the eBPF programs call a function that the kernel does not have: {missing:?}");
    }
}
