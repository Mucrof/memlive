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

use std::ffi::CStr;
use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::SyncSender;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use mv_core::{Body, Event, Message, Source};
use mv_ebpf_common::agent::{
    ENV_FD, FLAG_DROP_WHEN_FULL, FLAG_TRACE_MAPPINGS, HEADER_BYTES, Header, MAGIC, MAX_FRAMES, RECORD_HEADER_BYTES,
    RING_FREE, RING_HEADER_BYTES, RING_RETIRED, RecordHeader, RingHeader, VERSION, ring_offset, total_bytes,
};
use mv_ebpf_common::{Record, kind};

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
            h.flags = if cfg.drop_when_full { FLAG_DROP_WHEN_FULL } else { 0 };
            h.max_frames = cfg.max_frames.min(MAX_FRAMES as u32);
            h.sample_every = cfg.sample_every.max(1);
        }
        const _: () = assert!(HEADER_BYTES >= size_of::<Header>());
        Ok(Agent { rings, library, shared: Arc::new(shared) })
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

    /// Starts reading the rings of process `pid`, before it is released.
    pub fn start(self, pid: u32, tx: SyncSender<Message>, clock: fn() -> u64) -> Result<AgentReader> {
        let symbols = Symbols::spawn(pid, tx.clone(), clock, Source::Agent);
        let translator =
            Translator::new(None, crate::resolve_fd).with_source(Source::Agent).with_symbolizer(symbols.sender());
        // From here on every allocation is seen: the program has not run.
        let _ =
            tx.send(Message::Events(vec![Event::new(clock(), Source::Agent, Body::HeapTraced { from_start: true })]));
        let stop = Arc::new(AtomicBool::new(false));
        let shared = self.shared.clone();
        let reader = Reader {
            shared: self.shared,
            translator,
            tx,
            clock,
            pid,
            retired: Totals::default(),
            reported_lost: 0,
            started: Instant::now(),
            warned_absent: false,
            first_ring: 0,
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

struct Reader {
    shared: Arc<Shared>,
    translator: Translator,
    tx: SyncSender<Message>,
    clock: fn() -> u64,
    pid: u32,
    /// Counters of rings that were reset (their thread exited, or the
    /// program executed another).
    retired: Totals,
    reported_lost: u64,
    started: Instant,
    warned_absent: bool,
    /// The ring read first in the current round.
    first_ring: u32,
}

/// How long the reader sleeps between rounds at most: a thread whose ring
/// becomes half full wakes it earlier. While nothing arrives, longer.
const SLEEP: Duration = Duration::from_millis(2);
const IDLE_SLEEP: Duration = Duration::from_millis(10);

impl Reader {
    fn run(mut self, stop: &AtomicBool) {
        let mut batch = Vec::new();
        // Events read but not sent yet: newer than a record still unread
        // in some ring (see `horizon`).
        let mut held: Vec<Event> = Vec::new();
        let mut last_report = Instant::now();
        loop {
            let stopping = stop.load(Ordering::Relaxed);
            let wake = self.shared.header().wake.load(Ordering::Acquire);
            self.shared.header().heartbeat_ns.store((self.clock)(), Ordering::Relaxed);
            self.answer_reset(&mut batch);
            let records = self.drain(&mut batch);
            // The batch filled up before the rings were empty: go on at once.
            let more = batch.len() >= mv_core::MAX_BATCH;
            if stopping || last_report.elapsed() >= Duration::from_secs(1) {
                last_report = Instant::now();
                self.report(&mut batch);
            }
            held.append(&mut batch);
            match self.horizon() {
                Some(h) if !stopping => {
                    let (now, later): (Vec<Event>, Vec<Event>) = held.drain(..).partition(|e| e.ts_ns < h);
                    (batch, held) = (now, later);
                }
                _ => batch = std::mem::take(&mut held),
            }
            if !self.send(&mut batch) {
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

    /// Sends what `batch` holds; false once the pipeline is gone. Waits
    /// while the pipeline is full: the rings then fill up, and the
    /// program's threads wait in turn.
    fn send(&mut self, batch: &mut Vec<Event>) -> bool {
        if batch.is_empty() {
            return true;
        }
        let next = Vec::with_capacity(batch.len());
        self.tx.send(Message::Events(std::mem::replace(batch, next))).is_ok()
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

    /// Reads every ring; returns the number of records read.
    ///
    /// When the pipeline cannot take everything at once (a batch holds at
    /// most `MAX_BATCH` events), every ring gets its share, and the ring
    /// read first changes from round to round: otherwise the first rings
    /// would fill every batch, and the threads writing the others would
    /// wait for ever.
    fn drain(&mut self, batch: &mut Vec<Event>) -> usize {
        let used = self.shared.header().slots_used.load(Ordering::Acquire).min(self.shared.slots);
        let mut records = 0;
        let share = (mv_core::MAX_BATCH / (used as usize + 1)).max(256);
        self.first_ring = if used == 0 { 0 } else { (self.first_ring + 1) % used };
        for i in (self.first_ring..used).chain(0..self.first_ring) {
            let quota = (batch.len() + share).min(mv_core::MAX_BATCH);
            records += self.drain_ring(i, self.shared.ring_bytes as u64, batch, quota);
            let r = self.shared.ring(i);
            if r.state.load(Ordering::Acquire) == RING_RETIRED
                && r.tail.load(Ordering::Relaxed) == r.head.load(Ordering::Acquire)
            {
                self.recycle(i);
            }
        }
        let fallback = self.shared.header().fallback_bytes as u64;
        records + self.drain_ring(self.shared.slots, fallback, batch, mv_core::MAX_BATCH)
    }

    /// The time of the oldest record that is still unread in some ring, or
    /// `None` if every ring was read to its end.
    ///
    /// Each ring holds one thread's calls in their order, but the rings are
    /// read in turns, a share of each per round, when there is more than
    /// one batch can take. A thread whose ring filled up while the pipeline
    /// was slow is then read behind the others, by as much as its ring
    /// holds, which can be far longer than the sequencer's window: a block
    /// another thread freed would be freed before its allocation arrived.
    /// So events newer than the oldest unread record wait here until its
    /// ring has been read up to them.
    fn horizon(&self) -> Option<u64> {
        let used = self.shared.header().slots_used.load(Ordering::Acquire).min(self.shared.slots);
        let fallback = (self.shared.slots, self.shared.header().fallback_bytes as u64);
        let rings = (0..used).map(|i| (i, self.shared.ring_bytes as u64)).chain(std::iter::once(fallback));
        rings.filter_map(|(i, size)| self.next_record_ns(i, size)).min()
    }

    /// The time of the first unread record of ring `i`: its events are
    /// stamped no earlier than that.
    fn next_record_ns(&self, i: u32, size: u64) -> Option<u64> {
        let r = self.shared.ring(i);
        let tail = r.tail.load(Ordering::Relaxed);
        if tail >= r.head.load(Ordering::Acquire) {
            return None;
        }
        let mut raw = [0u8; RECORD_HEADER_BYTES];
        self.shared.read(i, size, tail, &mut raw);
        // SAFETY: RecordHeader is plain integers; any bytes are valid.
        let h: RecordHeader = unsafe { std::ptr::read_unaligned(raw.as_ptr().cast()) };
        [h.entry_ns, h.ts_ns].into_iter().filter(|&t| t != 0).min()
    }

    /// Gives a ring whose thread is gone back to the pool.
    fn recycle(&mut self, i: u32) {
        let r = self.shared.ring(i);
        self.retired.add_ring(r);
        for c in [&r.calls, &r.lost, &r.sampled, &r.sampled_ns, &r.blocked_ns, &r.head, &r.tail] {
            c.store(0, Ordering::Relaxed);
        }
        r.tid.store(0, Ordering::Relaxed);
        r.state.store(RING_FREE, Ordering::Release);
    }

    /// Reads ring `i` (of `size` bytes) until `batch` holds `quota` events.
    fn drain_ring(&mut self, i: u32, size: u64, batch: &mut Vec<Event>, quota: usize) -> usize {
        let shared = self.shared.clone();
        let r = shared.ring(i);
        let head = r.head.load(Ordering::Acquire);
        let mut tail = r.tail.load(Ordering::Relaxed);
        let mut records = 0;
        let mut raw = [0u8; RECORD_HEADER_BYTES + MAX_FRAMES * 8];
        while tail < head && batch.len() < quota {
            shared.read(i, size, tail, &mut raw[..RECORD_HEADER_BYTES]);
            // SAFETY: RecordHeader is plain integers; any bytes are valid.
            let h: RecordHeader = unsafe { std::ptr::read_unaligned(raw.as_ptr().cast()) };
            let len = h.len as usize;
            let frames = h.nframes as usize;
            // Annotations carry text after their frames.
            let text = h.payload as usize;
            let body = frames * 8 + text.next_multiple_of(8);
            if len != RECORD_HEADER_BYTES + body || body > MAX_FRAMES * 8 || tail + len as u64 > head {
                // Cannot happen with a well-behaved program; if it scribbled
                // over the ring, skip what is there rather than misread it.
                r.lost.fetch_add(1, Ordering::Relaxed);
                tail = head;
                break;
            }
            shared.read(i, size, tail + RECORD_HEADER_BYTES as u64, &mut raw[RECORD_HEADER_BYTES..len]);
            let mut stack = [0u64; MAX_FRAMES];
            for (k, f) in stack[..frames].iter_mut().enumerate() {
                let at = RECORD_HEADER_BYTES + k * 8;
                *f = u64::from_ne_bytes(raw[at..at + 8].try_into().expect("8 bytes"));
            }
            let at = RECORD_HEADER_BYTES + frames * 8;
            let text = String::from_utf8_lossy(&raw[at..at + text]).into_owned();
            self.translate(&h, &stack[..frames], &text, batch);
            tail += len as u64;
            records += 1;
        }
        r.tail.store(tail, Ordering::Release);
        records
    }

    fn translate(&mut self, h: &RecordHeader, frames: &[u64], text: &str, batch: &mut Vec<Event>) {
        match h.kind as u32 {
            kind::ALLOC => self.translator.translate_alloc_parts(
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
                let body = Body::Free { addr: h.args[0], size: glibc_usable_size(h.args[1]) };
                batch.push(Event { ts_ns: h.entry_ns, tid: h.tid, src: Source::Agent, body });
            }
            // The annotation API.
            kind::POOL_ALLOC => {
                let stack = self.translator.intern(frames, h.ts_ns, batch);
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
                    tgid: self.pid,
                    flags: 0,
                    entry_ns: h.entry_ns,
                    ts_ns: h.ts_ns,
                    args,
                    ret: h.ret as i64,
                };
                self.translator.translate_with_stack(&r, frames, batch);
            }
            _ => {}
        }
    }

    /// The program executed a new one, whose agent waits until every ring
    /// has been read and reset.
    fn answer_reset(&mut self, batch: &mut Vec<Event>) {
        let shared = self.shared.clone();
        let h = shared.header();
        let request = h.reset_request.load(Ordering::Acquire);
        if request == h.reset_done.load(Ordering::Relaxed) {
            return;
        }
        // What the previous program wrote last.
        while self.drain(batch) > 0 {
            self.send(batch);
        }
        for i in 0..self.shared.slots {
            self.recycle(i);
        }
        let fallback = shared.ring(shared.slots);
        self.retired.add_ring(fallback);
        for c in [&fallback.calls, &fallback.lost, &fallback.sampled, &fallback.sampled_ns, &fallback.blocked_ns] {
            c.store(0, Ordering::Relaxed);
        }
        fallback.head.store(0, Ordering::Relaxed);
        fallback.tail.store(0, Ordering::Relaxed);
        h.fallback_lock.store(0, Ordering::Relaxed);
        h.slots_used.store(0, Ordering::Relaxed);
        self.translator.forget_stacks();
        let ts = h.image_start_ns.load(Ordering::Relaxed);
        batch.push(Event::new(ts, Source::Agent, Body::HeapTraced { from_start: true }));
        h.reset_done.store(request, Ordering::Release);
    }

    fn totals(&self) -> Totals {
        let mut t = self.retired;
        for i in 0..=self.shared.slots {
            t.add_ring(self.shared.ring(i));
        }
        t
    }

    /// Reports the agent's cost and losses.
    fn report(&mut self, batch: &mut Vec<Event>) {
        let t = self.totals();
        let now = (self.clock)();
        batch.push(Event::new(
            now,
            Source::Agent,
            Body::TracerCost { calls: t.calls, sampled: t.sampled, sampled_ns: t.sampled_ns, blocked_ns: t.blocked_ns },
        ));
        if t.lost > self.reported_lost {
            let count = t.lost - self.reported_lost;
            self.reported_lost = t.lost;
            batch.push(Event::new(now, Source::Agent, Body::Lost { count }));
            let _ = self.tx.send(Message::Warning(format!(
                "the agent dropped {count} allocator calls because a ring was full (--on-full drop)"
            )));
        }
        if !self.warned_absent && self.started.elapsed() >= Duration::from_secs(3) {
            self.warned_absent = true;
            let alive = std::path::Path::new(&format!("/proc/{}", self.pid)).exists();
            if alive && self.shared.header().images.load(Ordering::Relaxed) == 0 {
                let _ = self.tx.send(Message::Warning(
                    "the preload agent has not started in the program: it may not use the C library's malloc yet, \
                     or ignore LD_PRELOAD (setuid programs do)"
                        .into(),
                ));
            }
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
