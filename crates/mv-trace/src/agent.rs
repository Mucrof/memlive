//! The collector side of the preload agent.
//!
//! For `mviewer run`, mviewer creates two memory files before starting the
//! program: one holding the agent library (crate `mv-agent`, embedded in
//! mviewer at build time), which the program loads through LD_PRELOAD, and
//! one holding the rings the agent writes its records into (layout in
//! `mv_ebpf_common::agent`). The program inherits both descriptors.
//!
//! A reader thread here empties the rings every millisecond or so and turns
//! the records into the same events the eBPF programs produce (allocations,
//! and, when eBPF does not trace them, the program's calls that change its
//! address space), so that everything downstream (model, recording,
//! interface) is shared. It
//! also hands rings of exited threads back to the pool, answers the agent's
//! request to reset everything when the program executes another one, and
//! reports what the agent costs the program.

use std::collections::HashSet;
use std::ffi::CStr;
use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use mv_core::heap::FastMap;
use mv_core::{Body, Event, Message, Source};
use mv_ebpf_common::agent::{
    ENV_FD, FLAG_DROP_WHEN_FULL, FLAG_FOLLOW_FORKS, FLAG_FREE_STACKS, FLAG_TRACE_MAPPINGS, FLAG_UNWIND, FLAG_WINDOW,
    HEADER_BYTES, Header, MAGIC, MAX_FRAMES, RECORD_HEADER_BYTES, RING_FREE, RING_HEADER_BYTES, RING_RETIRED,
    RecordHeader, RingHeader, VERSION, WINDOW_PAYLOAD, ring_offset, total_bytes,
};
use mv_ebpf_common::{Record, WINDOW_WORDS, kind};

use crate::symbols::Symbols;
use crate::translate::{Translator, glibc_usable_size};

/// The agent library (empty when it could not be built).
static LIBRARY: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/libmv_agent.so"));

/// Whether this build contains the agent.
pub fn built_in() -> bool {
    !LIBRARY.is_empty()
}

#[derive(Clone, Debug)]
pub struct AgentConfig {
    /// Threads that can have a ring of their own at the same time; the
    /// others share the fallback ring.
    pub slots: u32,
    /// Bytes per thread ring (a power of two).
    pub ring_bytes: u32,
    /// Bytes of the shared fallback ring (a power of two).
    pub fallback_bytes: u32,
    /// Frames captured per allocation.
    pub max_frames: u32,
    /// One call in this many has its cost measured.
    pub sample_every: u32,
    /// When a ring is full, drop records (counted) instead of making the
    /// thread wait.
    pub drop_when_full: bool,
    /// Walk stacks with the C runtime's unwinder, for programs built
    /// without frame pointers (see [`FLAG_UNWIND`]).
    pub unwind: bool,
    /// Record the call stack of every free too (see [`FLAG_FREE_STACKS`]).
    pub free_stacks: bool,
    /// Send a window of the stack with each stack, from which the reader
    /// unwinds the frames of a C++ library without frame pointers (see
    /// [`FLAG_WINDOW`]): what `--unwind auto` takes where such a library
    /// loses frames, at a fraction of the unwind tables' cost.
    pub windows: bool,
}

impl Default for AgentConfig {
    fn default() -> Self {
        AgentConfig {
            slots: 128,
            ring_bytes: 1 << 20,
            fallback_bytes: 4 << 20,
            max_frames: 16,
            sample_every: 64,
            drop_when_full: false,
            unwind: false,
            // They cost 7 to 12% of the agent.
            free_stacks: true,
            windows: false,
        }
    }
}

/// The shared memory, mapped into mviewer.
struct Shared {
    ptr: *mut u8,
    len: usize,
    slots: u32,
    ring_bytes: u32,
}

// SAFETY: the memory is only accessed through atomics (control fields) or
// by the single reader thread (ring data), as the protocol prescribes.
unsafe impl Send for Shared {}
unsafe impl Sync for Shared {}

impl Drop for Shared {
    fn drop(&mut self) {
        // SAFETY: the mapping was created with this pointer and length.
        unsafe { libc::munmap(self.ptr.cast(), self.len) };
    }
}

impl Shared {
    fn header(&self) -> &Header {
        // SAFETY: the mapping starts with an initialized header.
        unsafe { &*(self.ptr as *const Header) }
    }

    /// Ring `i`; the fallback ring is `i == slots`.
    fn ring(&self, i: u32) -> &RingHeader {
        // SAFETY: i <= slots, so the ring header lies inside the mapping.
        unsafe { &*(self.ptr.add(ring_offset(i, self.ring_bytes)) as *const RingHeader) }
    }

    /// Copies `out.len()` bytes from ring `i` (of `size` bytes) at position
    /// `pos`, wrapping around its end.
    fn read(&self, i: u32, size: u64, pos: u64, out: &mut [u8]) {
        let at = (pos & (size - 1)) as usize;
        let first = out.len().min(size as usize - at);
        // SAFETY: both pieces lie inside ring i's data; the writer does not
        // touch bytes between tail and head.
        unsafe {
            let data = self.ptr.add(ring_offset(i, self.ring_bytes) + RING_HEADER_BYTES);
            std::ptr::copy_nonoverlapping(data.add(at), out.as_mut_ptr(), first);
            std::ptr::copy_nonoverlapping(data, out.as_mut_ptr().add(first), out.len() - first);
        }
    }
}

fn memfd(name: &CStr) -> Result<OwnedFd> {
    // SAFETY: valid name; the result is checked.
    let fd = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error()).context("creating a memory file");
    }
    // SAFETY: a fresh descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// The agent, prepared for a program that is about to start.
pub struct Agent {
    rings: OwnedFd,
    library: OwnedFd,
    shared: Arc<Shared>,
    unwind: bool,
}

impl Agent {
    pub fn create(cfg: &AgentConfig) -> Result<Agent> {
        if !built_in() {
            bail!("this mviewer was built without the preload agent");
        }
        if !cfg.ring_bytes.is_power_of_two() || !cfg.fallback_bytes.is_power_of_two() {
            bail!("ring sizes must be powers of two");
        }
        let library = memfd(c"libmv_agent.so")?;
        std::fs::File::from(library.try_clone()?).write_all(LIBRARY).context("writing the agent library")?;

        let rings = memfd(c"mviewer-agent-rings")?;
        let len = total_bytes(cfg.slots, cfg.ring_bytes, cfg.fallback_bytes);
        // SAFETY: plain calls on our own descriptor; results are checked.
        let ptr = unsafe {
            if libc::ftruncate(rings.as_raw_fd(), len as libc::off_t) != 0 {
                return Err(std::io::Error::last_os_error()).context("sizing the agent's rings");
            }
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                rings.as_raw_fd(),
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(std::io::Error::last_os_error()).context("mapping the agent's rings");
        }
        let shared = Shared { ptr: ptr.cast(), len, slots: cfg.slots, ring_bytes: cfg.ring_bytes };
        // SAFETY: the file is new, zero-filled and at least a header long;
        // nobody else maps it yet.
        unsafe {
            let h = &mut *(shared.ptr as *mut Header);
            h.magic = MAGIC;
            h.version = VERSION;
            h.slots = cfg.slots;
            h.ring_bytes = cfg.ring_bytes;
            h.fallback_bytes = cfg.fallback_bytes;
            h.flags = if cfg.drop_when_full { FLAG_DROP_WHEN_FULL } else { 0 }
                | if cfg.unwind { FLAG_UNWIND } else { 0 }
                | if cfg.free_stacks { FLAG_FREE_STACKS } else { 0 }
                | if cfg.windows { FLAG_WINDOW } else { 0 };
            h.max_frames = cfg.max_frames.min(MAX_FRAMES as u32);
            h.sample_every = cfg.sample_every.max(1);
        }
        const _: () = assert!(HEADER_BYTES >= size_of::<Header>());
        Ok(Agent { rings, library, shared: Arc::new(shared), unwind: cfg.unwind })
    }

    /// Environment variables for the program: the library in LD_PRELOAD
    /// (before any the user set) and the rings' descriptor. The library is
    /// named through /proc/self/fd, which in the program is its inherited
    /// copy of the descriptor.
    ///
    /// For working on the agent, MVIEWER_AGENT_LIBRARY names a library file
    /// to use instead: profilers can read its symbols, which they cannot
    /// from a memory file.
    pub fn env(&self) -> Vec<(String, String)> {
        let mut preload = match std::env::var("MVIEWER_AGENT_LIBRARY") {
            Ok(path) if !path.is_empty() => path,
            _ => format!("/proc/self/fd/{}", self.library.as_raw_fd()),
        };
        // The unwinder lives in libgcc_s, which C++ and Rust programs load
        // anyway; preloaded for the others, so that the agent finds it when
        // it is loaded, without loading anything itself.
        if self.unwind {
            preload = format!("{preload}:libgcc_s.so.1");
        }
        if let Ok(user) = std::env::var("LD_PRELOAD")
            && !user.trim().is_empty()
        {
            preload = format!("{preload}:{user}");
        }
        vec![("LD_PRELOAD".into(), preload), (ENV_FD.into(), self.rings.as_raw_fd().to_string())]
    }

    /// Descriptors the program must inherit (they are close-on-exec in
    /// mviewer).
    pub fn fds(&self) -> Vec<RawFd> {
        vec![self.rings.as_raw_fd(), self.library.as_raw_fd()]
    }

    /// Has the agent report the program's calls that change its address
    /// space: for when eBPF does not trace them. Must be called before the
    /// program is released.
    pub fn report_mappings(&self) {
        // SAFETY: as for `set_target`.
        unsafe { (*(self.shared.ptr as *mut Header)).flags |= FLAG_TRACE_MAPPINGS };
    }

    /// Whether the agent reports the program's calls that change its
    /// address space.
    pub fn reports_mappings(&self) -> bool {
        self.shared.header().flags & FLAG_TRACE_MAPPINGS != 0
    }

    /// Only this process records (its children inherit the environment).
    /// Must be called before the program is released.
    pub fn set_target(&self, pid: u32) {
        // SAFETY: the program is held before exec and has not mapped the
        // rings; releasing it (a pipe write) orders this store before its
        // reads.
        unsafe { (*(self.shared.ptr as *mut Header)).target_pid = pid };
    }

    /// Has the agent go on recording in the program's children, which
    /// `streams` then follows from their fork. Must be called before the
    /// program is released.
    pub fn follow_forks(&self) {
        // SAFETY: as for `set_target`.
        unsafe { (*(self.shared.ptr as *mut Header)).flags |= FLAG_FOLLOW_FORKS };
    }

    /// Starts reading the rings of process `pid`, before it is released.
    /// The program's events go to `tx`; with `streams`, those of each child
    /// it forks to a stream of the child's own (see [`Agent::follow_forks`]).
    pub fn start(
        self,
        pid: u32,
        tx: SyncSender<Message>,
        clock: fn() -> u64,
        streams: Option<Arc<dyn crate::Streams>>,
    ) -> Result<AgentReader> {
        let symbols = Symbols::spawn(pid, tx.clone(), clock, Source::Agent);
        let translator =
            Translator::new(None, crate::resolve_fd).with_source(Source::Agent).with_symbolizer(symbols.sender());
        // From here on every allocation is seen: the program has not run.
        let _ =
            tx.send(Message::Events(vec![Event::new(clock(), Source::Agent, Body::HeapTraced { from_start: true })]));
        let stop = Arc::new(AtomicBool::new(false));
        let shared = self.shared.clone();
        let target = Proc::new(tx, translator, None, None);
        let reader = Reader {
            shared: self.shared,
            procs: FastMap::from_iter([(pid, target)]),
            ignored: FastMap::default(),
            streams,
            clock,
            pid,
            started: Instant::now(),
            warned_absent: false,
            first_ring: 0,
            round: 0,
            unknown: 0,
        };
        let flag = stop.clone();
        let thread = thread::Builder::new()
            .name("mv-agent".into())
            .spawn(move || reader.run(&flag))
            .context("spawning the agent reader thread")?;
        Ok(AgentReader { stop, thread: Some(thread), shared, _fds: (self.rings, self.library), _symbols: symbols })
    }
}

/// Reads the agent's rings until dropped; then reads them one last time.
pub struct AgentReader {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    shared: Arc<Shared>,
    _fds: (OwnedFd, OwnedFd),
    /// Stops after the reader, which holds its sender.
    _symbols: Symbols,
}

impl AgentReader {
    /// How many program images have started the agent so far.
    pub fn images(&self) -> u32 {
        self.shared.header().images.load(Ordering::Relaxed)
    }
}

impl Drop for AgentReader {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Counters summed over rings.
#[derive(Clone, Copy, Debug, Default)]
struct Totals {
    calls: u64,
    lost: u64,
    sampled: u64,
    sampled_ns: u64,
    blocked_ns: u64,
}

impl Totals {
    fn add_ring(&mut self, r: &RingHeader) {
        self.calls += r.calls.load(Ordering::Relaxed);
        self.lost += r.lost.load(Ordering::Relaxed);
        self.sampled += r.sampled.load(Ordering::Relaxed);
        self.sampled_ns += r.sampled_ns.load(Ordering::Relaxed);
        self.blocked_ns += r.blocked_ns.load(Ordering::Relaxed);
    }
}

/// A process whose records the reader turns into events: the launched
/// program, or a child followed from its fork, with an address space and so a
/// translator of its own.
struct Proc {
    tx: SyncSender<Message>,
    translator: Translator,
    /// Events read and not sent yet: newer than a record still unread in
    /// one of its rings (see `Reader::horizon`).
    held: Vec<Event>,
    /// Counters of its rings that were given back (their thread exited).
    retired: Totals,
    reported_lost: u64,
    /// Program images it started the agent in; the target's first is its
    /// start, any later one a program it executed.
    images: u32,
    /// When it started (field 22 of its stat file), to tell it from a later
    /// process with its pid.
    started: Option<u64>,
    /// A child's own symbolizer; the target's belongs to the reader.
    symbols: Option<Symbols>,
    /// The call frame information of its files, for the windows of the
    /// stack the agent sends (FLAG_WINDOW), made on the first.
    unwinder: Option<crate::cfi::Unwinder>,
}

impl Proc {
    fn new(tx: SyncSender<Message>, translator: Translator, symbols: Option<Symbols>, started: Option<u64>) -> Proc {
        Proc {
            tx,
            translator,
            held: Vec::new(),
            retired: Totals::default(),
            reported_lost: 0,
            images: 0,
            started,
            symbols,
            unwinder: None,
        }
    }
}

/// When process `pid` started, in clock ticks since boot (field 22 of its
/// stat file), and whether it still runs (it is neither a zombie nor gone).
fn process_state(pid: u32) -> Option<(u64, bool)> {
    let stat = crate::read_text(format!("/proc/{pid}/stat")).ok()?;
    // Fields after the command name, which is in parentheses and may hold
    // spaces: field 3 (the state) is the first one after ")".
    let rest = stat.rsplit_once(')')?.1;
    let mut f = rest.split_whitespace();
    let state = f.next()?;
    let started = f.nth(22 - 4)?.parse().ok()?;
    Some((started, !matches!(state, "Z" | "X")))
}

struct Reader {
    shared: Arc<Shared>,
    /// The processes followed, by pid: the target and its children.
    procs: FastMap<u32, Proc>,
    /// Children that are not followed, whose records are dropped, with
    /// when each started, to tell it from a later process with its pid.
    ignored: FastMap<u32, Option<u64>>,
    /// Where the events of child processes go, when they are followed.
    streams: Option<Arc<dyn crate::Streams>>,
    clock: fn() -> u64,
    pid: u32,
    started: Instant,
    warned_absent: bool,
    /// The ring read first in the current round.
    first_ring: u32,
    /// Records read in the current round, against `MAX_BATCH`.
    round: usize,
    /// Records of a process the reader did not know, which went nowhere.
    unknown: u64,
}

/// Sends `msg`, waiting while the pipeline is full; false if it is gone.
/// While it waits, the heartbeat goes on: the program's threads wait for
/// room in their rings only while mviewer shows it is there, and a full
/// pipeline is mviewer asking them to wait (precision first), not mviewer
/// gone.
fn send_waiting(tx: &SyncSender<Message>, mut msg: Message, shared: &Shared, clock: fn() -> u64) -> bool {
    loop {
        match tx.try_send(msg) {
            Ok(()) => return true,
            Err(TrySendError::Disconnected(_)) => return false,
            Err(TrySendError::Full(m)) => {
                msg = m;
                shared.header().heartbeat_ns.store(clock(), Ordering::Relaxed);
                thread::sleep(Duration::from_millis(1));
            }
        }
    }
}

/// How long the reader sleeps between rounds at most: a thread whose ring
/// becomes half full wakes it earlier. While nothing arrives, longer.
const SLEEP: Duration = Duration::from_millis(2);
const IDLE_SLEEP: Duration = Duration::from_millis(10);

impl Reader {
    fn run(mut self, stop: &AtomicBool) {
        let mut last_report = Instant::now();
        loop {
            let stopping = stop.load(Ordering::Relaxed);
            let wake = self.shared.header().wake.load(Ordering::Acquire);
            self.shared.header().heartbeat_ns.store((self.clock)(), Ordering::Relaxed);
            self.round = 0;
            let records = self.drain();
            // The round filled up before the rings were empty: go on at once.
            let more = self.round >= mv_core::MAX_BATCH;
            if stopping || last_report.elapsed() >= Duration::from_secs(1) {
                last_report = Instant::now();
                self.report();
                self.reap();
            }
            if !self.send(stopping) {
                return;
            }
            if stopping {
                return;
            }
            if !more {
                self.sleep(wake, if records == 0 { IDLE_SLEEP } else { SLEEP });
            }
        }
    }

    /// Sends what each process has read, up to the oldest record still
    /// unread in one of its rings (everything when `all`), the target's
    /// first; false once the target's pipeline is gone. Waits while a
    /// pipeline is full: the rings then fill up, and the program's threads
    /// wait in turn. A child whose stream is gone (its session was closed,
    /// or never opened) is no longer followed.
    fn send(&mut self, all: bool) -> bool {
        let mut pids: Vec<u32> = self.procs.keys().copied().collect();
        pids.sort_unstable_by_key(|&p| p != self.pid);
        for pid in pids {
            let horizon = if all { None } else { self.horizon(pid) };
            let p = self.procs.get_mut(&pid).expect("listed");
            // Usually everything held is before the horizon: then it all
            // goes, and the list keeps room for the next round's events
            // (new lists every round cost page faults at this rate).
            let ready: Vec<Event> = match horizon {
                Some(h) if p.held.iter().any(|e| e.ts_ns >= h) => p.held.extract_if(.., |e| e.ts_ns < h).collect(),
                _ => {
                    let room = p.held.capacity();
                    std::mem::replace(&mut p.held, Vec::with_capacity(room))
                }
            };
            if ready.is_empty() || send_waiting(&p.tx, Message::Events(ready), &self.shared, self.clock) {
                continue;
            }
            if pid == self.pid {
                return false;
            }
            self.unfollow(pid);
        }
        true
    }

    /// Stops following child `pid`: its events go nowhere from now on, and
    /// its symbolizer stops in the background (it may wait for room in the
    /// child's stream).
    fn unfollow(&mut self, pid: u32) {
        let mut started = None;
        if let Some(mut p) = self.procs.remove(&pid) {
            started = p.started;
            if let Some(symbols) = p.symbols.take() {
                let _ = thread::Builder::new().name("mv-symbols-end".into()).spawn(move || drop(symbols));
            }
        }
        self.ignored.insert(pid, started);
    }

    /// Drops the records of `pid` from now on: a child not followed.
    fn ignore(&mut self, pid: u32) {
        self.ignored.insert(pid, process_state(pid).map(|(t, _)| t));
    }

    /// Whether `pid` is a child not followed, rather than a later process
    /// with its pid.
    fn is_ignored(&self, pid: u32) -> bool {
        match self.ignored.get(&pid) {
            None => false,
            Some(None) => true,
            Some(Some(started)) => process_state(pid).is_none_or(|(t, _)| t == *started),
        }
    }

    /// Sleeps for `timeout`, or until a thread bumps the wake word past
    /// `seen` (at once if it already has).
    fn sleep(&self, seen: u32, timeout: Duration) {
        let wake = &self.shared.header().wake;
        let ts = libc::timespec { tv_sec: 0, tv_nsec: timeout.as_nanos() as libc::c_long };
        // SAFETY: a futex wait on a valid, aligned word of the shared
        // mapping; it returns at once if the word no longer holds `seen`.
        unsafe { libc::syscall(libc::SYS_futex, wake.as_ptr(), libc::FUTEX_WAIT, seen, &ts) };
    }

    fn used(&self) -> u32 {
        self.shared.header().slots_used.load(Ordering::Acquire).min(self.shared.slots)
    }

    /// Reads every ring; returns the number of records read.
    ///
    /// When the pipeline cannot take everything at once (a round reads at
    /// most `MAX_BATCH` records), every ring gets its share, and the ring
    /// read first changes from round to round: otherwise the first rings
    /// would fill every round, and the threads writing the others would
    /// wait for ever.
    fn drain(&mut self) -> usize {
        let used = self.used();
        let mut records = 0;
        let share = (mv_core::MAX_BATCH / (used as usize + 1)).max(256);
        self.first_ring = if used == 0 { 0 } else { (self.first_ring + 1) % used };
        for i in (self.first_ring..used).chain(0..self.first_ring) {
            let quota = (self.round + share).min(mv_core::MAX_BATCH);
            records += self.drain_ring(i, quota);
            let r = self.shared.ring(i);
            if r.state.load(Ordering::Acquire) == RING_RETIRED
                && r.tail.load(Ordering::Relaxed) == r.head.load(Ordering::Acquire)
            {
                self.recycle(i);
            }
        }
        records + self.drain_ring(self.shared.slots, mv_core::MAX_BATCH)
    }

    /// The size of ring `i`'s data (the fallback ring is `i == slots`).
    fn size(&self, i: u32) -> u64 {
        if i == self.shared.slots { self.shared.header().fallback_bytes as u64 } else { self.shared.ring_bytes as u64 }
    }

    /// The time of the oldest record of process `pid` that is still unread
    /// in one of its rings or in the shared fallback ring, or `None` if
    /// those were read to their end.
    ///
    /// Each ring holds one thread's calls in their order, but the rings are
    /// read in turns, a share of each per round, when there is more than
    /// one round can take. A thread whose ring filled up while the pipeline
    /// was slow is then read behind the others, by as much as its ring
    /// holds, which can be far longer than the sequencer's window: a block
    /// another thread freed would be freed before its allocation arrived.
    /// So a process's events newer than its oldest unread record wait here
    /// until that ring has been read up to them.
    fn horizon(&self, pid: u32) -> Option<u64> {
        let slots = self.shared.slots;
        let own = (0..self.used()).filter(|&i| self.shared.ring(i).pid.load(Ordering::Relaxed) == pid);
        own.chain(std::iter::once(slots))
            .filter_map(|i| self.next_record(i).map(|(h, _)| h))
            .filter_map(|h| [h.entry_ns, h.ts_ns].into_iter().filter(|&t| t != 0).min())
            .min()
    }

    /// The first unread record of ring `i`, and its length.
    fn next_record(&self, i: u32) -> Option<(RecordHeader, usize)> {
        let r = self.shared.ring(i);
        let tail = r.tail.load(Ordering::Relaxed);
        if tail >= r.head.load(Ordering::Acquire) {
            return None;
        }
        let mut raw = [0u8; RECORD_HEADER_BYTES];
        self.shared.read(i, self.size(i), tail, &mut raw);
        // SAFETY: RecordHeader is plain integers; any bytes are valid.
        let h: RecordHeader = unsafe { std::ptr::read_unaligned(raw.as_ptr().cast()) };
        Some((h, h.len as usize))
    }

    /// Gives a ring whose thread is gone back to the pool, its counters to
    /// its process.
    fn recycle(&mut self, i: u32) {
        let shared = self.shared.clone();
        let r = shared.ring(i);
        if let Some(p) = self.procs.get_mut(&r.pid.load(Ordering::Relaxed)) {
            p.retired.add_ring(r);
        }
        for c in [&r.calls, &r.lost, &r.sampled, &r.sampled_ns, &r.blocked_ns, &r.head, &r.tail, &r.image_read] {
            c.store(0, Ordering::Relaxed);
        }
        r.tid.store(0, Ordering::Relaxed);
        r.pid.store(0, Ordering::Relaxed);
        r.state.store(RING_FREE, Ordering::Release);
    }

    /// Reads ring `i` until the round holds `quota` records.
    fn drain_ring(&mut self, i: u32, quota: usize) -> usize {
        let shared = self.shared.clone();
        let size = self.size(i);
        let r = shared.ring(i);
        let head = r.head.load(Ordering::Acquire);
        let mut records = 0;
        let mut raw = [0u8; RECORD_HEADER_BYTES + MAX_FRAMES * 8 + WINDOW_PAYLOAD];
        while self.round < quota {
            let tail = r.tail.load(Ordering::Relaxed);
            if tail >= head {
                break;
            }
            shared.read(i, size, tail, &mut raw[..RECORD_HEADER_BYTES]);
            // SAFETY: RecordHeader is plain integers; any bytes are valid.
            let h: RecordHeader = unsafe { std::ptr::read_unaligned(raw.as_ptr().cast()) };
            let len = h.len as usize;
            let frames = h.nframes as usize;
            // Annotations and names carry text after their frames.
            let text = h.payload as usize;
            let body = frames * 8 + text.next_multiple_of(8);
            if len != RECORD_HEADER_BYTES + body || body > MAX_FRAMES * 8 + WINDOW_PAYLOAD || tail + len as u64 > head {
                // Cannot happen with a well-behaved program; if it scribbled
                // over the ring, skip what is there rather than misread it.
                r.lost.fetch_add(1, Ordering::Relaxed);
                r.tail.store(head, Ordering::Release);
                break;
            }
            shared.read(i, size, tail + RECORD_HEADER_BYTES as u64, &mut raw[RECORD_HEADER_BYTES..len]);
            // The record is consumed before it is translated: translating
            // may read other rings, and this one again (see `adopt`).
            r.tail.store(tail + len as u64, Ordering::Release);
            let mut stack = [0u64; MAX_FRAMES];
            for (k, f) in stack[..frames].iter_mut().enumerate() {
                let at = RECORD_HEADER_BYTES + k * 8;
                *f = u64::from_ne_bytes(raw[at..at + 8].try_into().expect("8 bytes"));
            }
            let at = RECORD_HEADER_BYTES + frames * 8;
            // After the frames: a window of the stack for allocations and
            // frees (FLAG_WINDOW), text for annotations and names.
            let windowed = matches!(h.kind as u32, kind::ALLOC | kind::FREE) && text == WINDOW_PAYLOAD;
            let mut window = [0u64; 1 + WINDOW_WORDS];
            if windowed {
                for (k, w) in window.iter_mut().enumerate() {
                    *w = u64::from_ne_bytes(raw[at + k * 8..at + k * 8 + 8].try_into().expect("8 bytes"));
                }
            }
            let text = if text == 0 || windowed {
                String::new()
            } else {
                String::from_utf8_lossy(&raw[at..at + text]).into_owned()
            };
            self.translate(i, &h, &stack[..frames], windowed.then_some(&window), &text);
            self.round += 1;
            records += 1;
        }
        records
    }

    /// Reads every ring of process `pid` but `skip`, and the fallback ring,
    /// to their end.
    fn drain_rings_of(&mut self, pid: u32, skip: u32) {
        let slots = self.shared.slots;
        for i in (0..self.used()).filter(|&i| i != skip).chain(std::iter::once(slots)) {
            if i == slots || self.shared.ring(i).pid.load(Ordering::Relaxed) == pid {
                self.drain_ring(i, usize::MAX);
            }
        }
    }

    /// A record of a process the reader does not know: its first record,
    /// which says it was forked or started a program, is the next unread
    /// one of one of its rings, which the reader has not reached yet in
    /// this round. Reads that one now; true if the process is followed.
    fn adopt(&mut self, pid: u32, skip: u32) -> bool {
        let slots = self.shared.slots;
        let rings = (0..self.used()).filter(|&i| i != skip).chain(std::iter::once(slots).filter(|&i| i != skip));
        let first = rings.into_iter().find(|&i| {
            (i == slots || self.shared.ring(i).pid.load(Ordering::Relaxed) == pid)
                && self
                    .next_record(i)
                    .is_some_and(|(h, _)| h.pid == pid && matches!(h.kind as u32, kind::FORK | kind::IMAGE))
        });
        let Some(i) = first else { return false };
        // Exactly that record.
        self.drain_ring(i, self.round + 1);
        self.procs.contains_key(&pid)
    }

    /// Turns one record into events. `window` is the frame pointer register
    /// and the stack the agent sent after the frames, if it did.
    fn translate(
        &mut self,
        ring: u32,
        h: &RecordHeader,
        frames: &[u64],
        window: Option<&[u64; 1 + WINDOW_WORDS]>,
        text: &str,
    ) {
        let pid = h.pid;
        match h.kind as u32 {
            kind::FORK => return self.forked(h, text),
            kind::IMAGE => return self.image(ring, h, text),
            _ => {}
        }
        if !self.procs.contains_key(&pid) {
            if self.ignored.contains_key(&pid) {
                return;
            }
            if !self.adopt(pid, ring) {
                self.unknown += 1;
                return;
            }
        }
        let Some(p) = self.procs.get_mut(&pid) else { return };
        // The frames of a C++ library without frame pointers, unwound
        // from the window, the frame-pointer walk kept above them where it
        // still holds, as for eBPF's windows.
        let unwound = window
            .and_then(|w| p.unwinder.get_or_insert_with(|| crate::cfi::Unwinder::new(pid)).walk(frames, &w[1..], w[0]));
        let frames = unwound.as_deref().unwrap_or(frames);
        let batch = &mut p.held;
        match h.kind as u32 {
            kind::ALLOC => p.translator.translate_alloc_parts(
                h.func as u32,
                h.tid,
                h.entry_ns,
                h.ts_ns,
                h.args,
                h.ret,
                frames,
                batch,
            ),
            kind::FREE => {
                // With FLAG_FREE_STACKS the agent sends the free's stack.
                let stack = p.translator.intern(frames, h.entry_ns, batch);
                let body = Body::Free { addr: h.args[0], size: glibc_usable_size(h.args[1]), stack };
                batch.push(Event { ts_ns: h.entry_ns, tid: h.tid, src: Source::Agent, body });
            }
            // The annotation API.
            kind::POOL_ALLOC => {
                let stack = p.translator.intern(frames, h.ts_ns, batch);
                let body = Body::PoolAlloc { pool: text.into(), addr: h.args[0], size: h.args[1], stack };
                batch.push(Event { ts_ns: h.ts_ns, tid: h.tid, src: Source::Agent, body });
            }
            kind::POOL_FREE => {
                let body = Body::PoolFree { pool: text.into(), addr: h.args[0] };
                batch.push(Event { ts_ns: h.ts_ns, tid: h.tid, src: Source::Agent, body });
            }
            kind::MARK => {
                let body = Body::Mark { label: text.into() };
                batch.push(Event { ts_ns: h.ts_ns, tid: h.tid, src: Source::Agent, body });
            }
            // Threads the program started with pthread_create.
            kind::TASK_NEW => {
                let body = Body::ThreadStart { tid: h.args[0] as u32, name: text.into() };
                batch.push(Event { ts_ns: h.ts_ns, tid: h.tid, src: Source::Agent, body });
            }
            kind::TASK_EXIT => {
                let body = Body::ThreadExit { tid: h.args[0] as u32 };
                batch.push(Event { ts_ns: h.ts_ns, tid: h.tid, src: Source::Agent, body });
            }
            // Changes of the address space, unpacked into the kernel side's
            // arguments.
            kind::MMAP | kind::MUNMAP | kind::MREMAP | kind::MPROTECT | kind::BRK | kind::MADVISE => {
                let a = h.args;
                let args = match h.kind as u32 {
                    kind::MMAP => [h.ret, a[0], h.func as u64, a[1] & 0xffff_ffff, a[1] >> 32, a[2]],
                    _ => [a[0], a[1], a[2], 0, 0, 0],
                };
                let r = Record {
                    kind: h.kind as u32,
                    tid: h.tid,
                    tgid: pid,
                    flags: 0,
                    entry_ns: h.entry_ns,
                    ts_ns: h.ts_ns,
                    args,
                    ret: h.ret as i64,
                };
                p.translator.translate_with_stack(&r, frames, batch);
            }
            _ => {}
        }
    }

    /// A child was forked (its first record): its parent's stream reports
    /// it, and when children are followed and its parent is, it gets a
    /// stream of its own, and a translator that starts as a copy of its
    /// parent's.
    fn forked(&mut self, h: &RecordHeader, name: &str) {
        let (child, parent, forking) = (h.args[0] as u32, h.args[1] as u32, h.args[2] as u32);
        // A fork makes a new process, also where an earlier one had its pid.
        self.ignored.remove(&child);
        if self.procs.contains_key(&child) {
            return;
        }
        let Some(p) = self.procs.get_mut(&parent) else {
            self.ignore(child);
            return;
        };
        let fork = Body::Fork { child, name: name.into() };
        p.held.push(Event { ts_ns: h.ts_ns, tid: forking, src: Source::Agent, body: fork });
        let Some(tx) = self.streams.as_ref().and_then(|s| s.open(parent, child, true, Source::Agent)) else {
            self.ignore(child);
            return;
        };
        let symbols = Symbols::spawn(child, tx.clone(), self.clock, Source::Agent);
        let translator = self.procs[&parent].translator.fork(h.ts_ns, Some(symbols.sender()));
        let started = process_state(child).map(|(t, _)| t);
        let mut p = Proc::new(tx, translator, Some(symbols), started);
        p.unwinder = self.unwinder_for(child);
        self.procs.insert(child, p);
    }

    /// A process started a program with the agent loaded: the target's
    /// start; a followed process that executed another program, whose
    /// heap starts over, traced from its first block, and whose addresses
    /// hold other code; or a child that started a program of its own,
    /// followed as a new process.
    fn image(&mut self, ring: u32, h: &RecordHeader, name: &str) {
        let (pid, parent) = (h.args[0] as u32, h.args[1] as u32);
        let unwinder = self.unwinder_for(pid);
        if unwinder.is_some() {
            // The program waits for its mappings to have been read; the
            // record is consumed already, so the ring's tail is past it.
            let r = self.shared.ring(ring);
            r.image_read.store(r.tail.load(Ordering::Relaxed), Ordering::Release);
        }
        if let Some(p) = self.procs.get_mut(&pid) {
            p.images += 1;
            if pid == self.pid && p.images == 1 {
                p.unwinder = unwinder;
                return;
            }
            // What the previous program wrote comes first.
            self.drain_rings_of(pid, ring);
            let Some(p) = self.procs.get_mut(&pid) else { return };
            p.translator.forget_stacks();
            // Its addresses now belong to other files.
            p.unwinder = unwinder;
            p.held.push(Event::new(h.ts_ns, Source::Agent, Body::HeapTraced { from_start: true }));
            return;
        }
        if self.is_ignored(pid) {
            return;
        }
        self.ignored.remove(&pid);
        let Some(p) = self.procs.get_mut(&parent) else {
            self.ignore(pid);
            return;
        };
        p.held.push(Event::new(h.ts_ns, Source::Agent, Body::Fork { child: pid, name: name.into() }));
        let Some(tx) = self.streams.as_ref().and_then(|s| s.open(parent, pid, false, Source::Agent)) else {
            self.ignore(pid);
            return;
        };
        let symbols = Symbols::spawn(pid, tx.clone(), self.clock, Source::Agent);
        let translator =
            Translator::new(None, crate::resolve_fd).with_source(Source::Agent).with_symbolizer(symbols.sender());
        let started = process_state(pid).map(|(t, _)| t);
        let mut p = Proc::new(tx, translator, Some(symbols), started);
        p.images = 1;
        p.unwinder = self.unwinder_for(pid);
        p.held.push(Event::new(h.ts_ns, Source::Agent, Body::HeapTraced { from_start: true }));
        self.procs.insert(pid, p);
    }

    /// With windows of the stack (FLAG_WINDOW), what unwinds those of
    /// process `pid`, its mappings read now: when its first record comes,
    /// for which the agent wakes the reader, a short program still runs.
    fn unwinder_for(&self, pid: u32) -> Option<crate::cfi::Unwinder> {
        (self.shared.header().flags & FLAG_WINDOW != 0).then(|| crate::cfi::Unwinder::with_maps(pid))
    }

    /// Whether `pid` still runs, as the process followed under that pid.
    fn alive(&self, pid: u32) -> bool {
        match (process_state(pid), self.procs.get(&pid).and_then(|p| p.started)) {
            (Some((started, running)), Some(known)) => running && started == known,
            (Some((_, running)), None) => running,
            (None, _) => false,
        }
    }

    /// Gives back the rings of processes that ended: a process that exits
    /// runs no thread's destructors, so its threads never give their rings
    /// back. A followed child that ended, with its rings read, is no longer
    /// followed: its stream ends once its other collectors stop.
    fn reap(&mut self) {
        let mut dead: HashSet<u32> = HashSet::new();
        for i in 0..self.used() {
            let r = self.shared.ring(i);
            let pid = r.pid.load(Ordering::Relaxed);
            if pid == 0 || pid == self.pid || r.state.load(Ordering::Acquire) == RING_FREE {
                continue;
            }
            if dead.contains(&pid) || !self.alive(pid) {
                dead.insert(pid);
                self.drain_ring(i, usize::MAX);
                self.recycle(i);
            }
        }
        let gone: Vec<u32> =
            self.procs.keys().copied().filter(|&p| p != self.pid && (dead.contains(&p) || !self.alive(p))).collect();
        for pid in gone {
            // Its rings were given back above: their counters are in its
            // record now, with what it cost and lost since the last report.
            self.report_costs(pid);
            let p = self.procs.get_mut(&pid).expect("listed");
            let rest = std::mem::take(&mut p.held);
            if !rest.is_empty() {
                let _ = p.tx.send(Message::Events(rest));
            }
            self.unfollow(pid);
        }
    }

    /// The counters of process `pid`: of its rings, those given back, and
    /// for the target, the fallback ring's.
    fn totals(&self, pid: u32) -> Totals {
        let mut t = self.procs.get(&pid).map(|p| p.retired).unwrap_or_default();
        for i in 0..self.shared.slots {
            let r = self.shared.ring(i);
            if r.pid.load(Ordering::Relaxed) == pid && r.state.load(Ordering::Acquire) != RING_FREE {
                t.add_ring(r);
            }
        }
        if pid == self.pid {
            t.add_ring(self.shared.ring(self.shared.slots));
        }
        t
    }

    /// Reports what the agent cost process `pid` so far, and its losses,
    /// in its stream.
    fn report_costs(&mut self, pid: u32) {
        let now = (self.clock)();
        let t = self.totals(pid);
        let Some(p) = self.procs.get_mut(&pid) else { return };
        p.held.push(Event::new(
            now,
            Source::Agent,
            Body::TracerCost { calls: t.calls, sampled: t.sampled, sampled_ns: t.sampled_ns, blocked_ns: t.blocked_ns },
        ));
        if t.lost > p.reported_lost {
            let count = t.lost - p.reported_lost;
            p.reported_lost = t.lost;
            p.held.push(Event::new(now, Source::Agent, Body::Lost { count }));
            let warning = format!(
                "the agent dropped {count} allocator calls because a ring was full (--on-full drop, or mviewer \
                 read nothing for over a second)"
            );
            send_waiting(&p.tx, Message::Warning(warning), &self.shared, self.clock);
        }
    }

    /// Reports what the agent costs each process, and its losses.
    fn report(&mut self) {
        let pids: Vec<u32> = self.procs.keys().copied().collect();
        for pid in pids {
            self.report_costs(pid);
        }
        let target = self.procs.get(&self.pid).expect("the target is always followed");
        if !self.warned_absent && self.started.elapsed() >= Duration::from_secs(3) {
            self.warned_absent = true;
            let alive = std::path::Path::new(&format!("/proc/{}", self.pid)).exists();
            if alive && self.shared.header().images.load(Ordering::Relaxed) == 0 {
                let _ = target.tx.send(Message::Warning(
                    "the preload agent has not started in the program: it may not use the C library's malloc yet, \
                     or ignore LD_PRELOAD (setuid programs do)"
                        .into(),
                ));
            }
        }
        if self.unknown > 0 {
            let count = std::mem::take(&mut self.unknown);
            let _ = target.tx.send(Message::Warning(format!(
                "the agent wrote {count} records of processes mviewer did not know, which were dropped"
            )));
        }
    }
}

/// Starts `true` with the agent and reports whether the agent started in
/// it, for `mviewer doctor`.
pub fn self_test() -> Result<String> {
    let agent =
        Agent::create(&AgentConfig { slots: 2, ring_bytes: 1 << 16, fallback_bytes: 1 << 16, ..Default::default() })?;
    let program = ["/usr/bin/true", "/bin/true"]
        .into_iter()
        .find(|p| std::path::Path::new(p).exists())
        .context("no `true` program to try the agent with")?;
    let mut cmd = std::process::Command::new(program);
    for (k, v) in agent.env() {
        cmd.env(k, v);
    }
    let fds = agent.fds();
    // SAFETY: only async-signal-safe calls between fork and exec.
    unsafe {
        use std::os::unix::process::CommandExt;
        cmd.pre_exec(move || {
            for &fd in &fds {
                if libc::fcntl(fd, libc::F_SETFD, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            // The agent only records in the process it was prepared for.
            let pid = libc::getpid() as u32;
            let header = libc::mmap(
                std::ptr::null_mut(),
                HEADER_BYTES,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fds[0],
                0,
            );
            if header != libc::MAP_FAILED {
                (*(header as *mut Header)).target_pid = pid;
                libc::munmap(header, HEADER_BYTES);
            }
            Ok(())
        });
    }
    let status = cmd.status().context("running the test program")?;
    let images = agent.shared.header().images.load(Ordering::Relaxed);
    match (status.success(), images) {
        (true, 1) => Ok(format!("started inside {program}")),
        (false, _) => bail!("{program} failed with the agent loaded ({status})"),
        (true, _) => bail!("{program} ran, but the agent did not start in it"),
    }
}
