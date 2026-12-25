//! Allocation probes opened on every thread of the target, which pass them
//! on to the threads they create, and to the processes too when children
//! are followed.
//!
//! # The problem
//!
//! A uprobe opened through perf for a process is tied to one of its
//! threads: the perf event's target. The kernel lets a hit through only
//! when the memory of the thread that hit it is the memory of the target
//! thread of one of the probe's perf events (`uprobe_perf_filter`), and
//! otherwise takes the breakpoint out of the process. aya opens one perf
//! event, for the main thread. Two cases then go untraced without a word:
//!
//! - A main thread that ended with `pthread_exit` while other threads run
//!   on has let go of the memory. The next call takes the probe out:
//!   measured, none of 1 000 allocations made after the main thread ended
//!   were traced.
//! - A child the target forks has an address space of its own. The kernel
//!   takes the breakpoint out of the child the first time the child
//!   reaches it.
//!
//! # The way round it
//!
//! A uprobe defined in tracefs (`uprobe_events`) is opened as an event of
//! tracepoint type. The kernel keeps one filter for all the perf events
//! opened on such an event: a hit passes while any of their target threads
//! holds the memory. And perf events can be inherited by the tasks a task
//! creates; the kernel lets them be inherited without checking permissions
//! again, as it does for `perf stat -- PROGRAM`.
//!
//! So each probe is defined in tracefs and opened as a perf event for each
//! of the target's threads, with inheritance on. The kernel gives every
//! thread they create the same events before it runs. A probe then fires
//! in the target while any of its threads runs. When children are
//! followed, the processes they create inherit the events too, and a child
//! is traced from its first instruction. Otherwise the events pass to
//! threads alone (`inherit_thread`, Linux 5.13): a child would keep the
//! breakpoints and stop at each of its calls for nothing. Only the probe that lets an
//! exception pass the calls in progress goes to every child: a child begins in the
//! middle of those of the thread that made it (see [`crate::unwinders`]).
//!
//! # One event for each probe
//!
//! A tracefs event can hold several probes, which then share its filter,
//! its perf events and its eBPF programs. The nine allocation functions'
//! returns all run `alloc_return`, so with shared events a thread would take
//! 13 perf events on glibc rather than 21. But the kernel does not refuse to
//! remove such an event while it is in use: `unregister_trace_uprobe` looks
//! at that only for the last probe of an event. It frees the others while
//! they are still in the program. The next call that reaches one crashes the
//! kernel, with locks taken that every program needs to start. So each probe
//! has an event of its own, which the kernel keeps while a perf event uses it.
//!
//! # Where the eBPF program is attached
//!
//! The eBPF program goes to one more perf event of each tracefs event,
//! which is not inherited. A program attached to the tracefs event sees its
//! hits in every process the probe fires in, once per hit. But an inherited
//! perf event takes a reference to its parent's program, and when that
//! event goes, with a child that exited, the kernel takes the program off
//! the tracefs event for everybody. Measured: with the program on the
//! inherited events, a program's second child was not traced at all once
//! the first had exited.
//!
//! # Disabled events
//!
//! Every perf event stays disabled. The program runs from the tracefs
//! event, whatever the state of its perf events, which only feed its
//! filter. An enabled event goes in and out with its thread at each
//! context switch. Measured with 21 events on each thread of a program, a
//! context switch cost 4.4 µs more with them enabled, and 0.8 µs disabled.
//!
//! # Events that stay with their threads
//!
//! When the kernel switches from a thread to one that inherited its events, it
//! may have the two exchange their events, which is faster than to put away
//! the one's and take up the other's (`perf_event_context_sched_out`). But an
//! event stands in the filter for the thread that it was made for, whoever
//! has it. So the end of one of the two takes the other's events with it: a
//! process that still runs is no longer in the filter, and loses its probes.
//! That befalls a shell once a child of it has ended, and a daemon once its
//! parent has. Measured: one daemon of five.
//!
//! The kernel does not exchange events that are inherited and read with each
//! sample (`PERF_SAMPLE_READ`, for each thread: `PERF_SAMPLE_TID`). It takes
//! such events since Linux 6.12. These have no samples: only the exchange is
//! ruled out.
//!
//! On an older kernel, memlive opens every event once more for each process that
//! it follows, for that process alone ([`InheritedProbes::hold`]). Whichever
//! thread has such an event as it ends, the event stays in the filter until
//! memlive closes it. And the kernel exchanges no events of a thread that has
//! some which no other thread inherits. Only what happens before memlive has read
//! of the process can still take its probes out, until they come back with these
//! events. memlive says so then.
//!
//! # The order on a program that runs
//!
//! A program that a shell executes runs while the probes on its malloc come, one after
//! another, and each sees the calls from then on. An allocation function gets the one on
//! its return first. A call that begins before the one on the entry has no state then as
//! it returns, and nothing else comes of it. The other way round, nothing would see a call
//! return that began between the two: its state would stay, and each later call of its
//! thread would count as one inside it. The functions that free come last: a free looks
//! wrong if the allocation of its block was not seen. Probes that go while the program
//! runs on go in the opposite order.
//!
//! # The order at the end
//!
//! As long as the return of a function is probed, an exception that passes it needs the
//! probes of [`crate::unwinders`], or it ends the program. So those go last: taking all
//! probes off takes seconds. If memlive is killed, the kernel closes its files, the one
//! with the highest number first, so the perf events have their numbers in the same
//! order. None of them is a link of eBPF's: of those, the kernel first takes all programs
//! off, and only then the first probe.
//!
//! # Cleaning up
//!
//! The tracefs events are named after memlive's process and removed when
//! the probes are dropped, after the perf events (the kernel frees the
//! inherited ones with the event they came from). A thread that is ending
//! can hold its perf events a moment longer, so the removal is tried again
//! for up to a second. A memlive that was killed leaves its events behind.
//! They cost nothing without perf events, and the next memlive to define
//! probes removes those whose process does not exist any more. Events of a
//! process that does are left alone, whatever its name: a memlive can have
//! been renamed.

use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::fs::OpenOptions;
use std::io::Write;
use std::ops::Range;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use blazesym::inspect::Inspector;
use blazesym::inspect::source::{Elf, Source};

use crate::cut_short::reading;
use crate::unwinders;

const ROOTS: [&str; 2] = ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"];

/// The second, 72-byte version of `struct perf_event_attr`, which is all
/// these events need (`PERF_ATTR_SIZE_VER1`).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct PerfEventAttr {
    kind: u32,
    size: u32,
    config: u64,
    sample_period: u64,
    sample_type: u64,
    read_format: u64,
    /// Bit 0: disabled, bit 1: inherit, bit 35: inherit to threads alone.
    flags: u64,
    wakeup_events: u32,
    bp_type: u32,
    config1: u64,
    config2: u64,
}

const PERF_TYPE_SOFTWARE: u32 = 1;
const PERF_TYPE_TRACEPOINT: u32 = 2;
const PERF_COUNT_SW_DUMMY: u64 = 9;
const PERF_SAMPLE_TID: u64 = 1 << 1;
const PERF_SAMPLE_READ: u64 = 1 << 4;
const PERF_SAMPLE_RAW: u64 = 1 << 10;
/// Has the kernel leave an inherited event with its thread.
const STAY: u64 = PERF_SAMPLE_TID | PERF_SAMPLE_READ;
const FLAG_DISABLED: u64 = 1;
const FLAG_INHERIT: u64 = 1 << 1;
const FLAG_INHERIT_THREAD: u64 = 1 << 35;
const PERF_FLAG_FD_CLOEXEC: libc::c_ulong = 1 << 3;
/// `_IOW('$', 8, __u32)`.
const PERF_EVENT_IOC_SET_BPF: libc::c_ulong = 0x4004_2408;

const _: () = assert!(size_of::<PerfEventAttr>() == 72);

impl PerfEventAttr {
    /// An event that counts the hits of the tracepoint perf knows as `id`.
    pub(crate) fn counting(id: u64) -> PerfEventAttr {
        let size = size_of::<PerfEventAttr>() as u32;
        PerfEventAttr { kind: PERF_TYPE_TRACEPOINT, size, config: id, ..PerfEventAttr::default() }
    }
}

/// Numbers the groups of this process's probes: each tracer has its own.
static GROUPS: AtomicU32 = AtomicU32::new(0);

/// Where tracefs is mounted.
fn root() -> Result<&'static str> {
    ROOTS
        .into_iter()
        .find(|r| std::path::Path::new(&format!("{r}/uprobe_events")).exists())
        .context("tracefs has no uprobe_events (is it mounted, and is memlive root?)")
}

/// The file offsets of `symbols` in the ELF file at `path`, from its
/// dynamic symbol table (a stripped C library has no other).
pub fn offsets(path: &str, symbols: &[&str]) -> Result<Vec<Option<u64>>> {
    let inspector = Inspector::new();
    let mut elf = Elf::new(path);
    elf.debug_syms = false;
    let found = reading(|| inspector.lookup(&Source::Elf(elf), symbols));
    let found = found.with_context(|| format!("cannot read {path}"))?.with_context(|| format!("cannot read {path}"))?;
    Ok(found.iter().map(|syms| syms.iter().find_map(|s| s.file_offset)).collect())
}

/// Probes defined in tracefs and opened, inheritably, for some threads.
pub struct InheritedProbes {
    root: &'static str,
    group: String,
    /// Whether the processes the threads create inherit the events too
    /// (children are followed), or only their threads.
    processes: bool,
    /// Names of the events defined so far, within `group`, opened or not.
    events: Vec<String>,
    /// The events opened, by their place in `events`, with their perf attributes, to
    /// open them for threads found later.
    attrs: Vec<(usize, PerfEventAttr)>,
    /// The events of the batch being defined, not opened yet.
    pending: Vec<Pending>,
    /// The threads every event was opened for.
    covered: HashSet<u32>,
    /// The perf events, each with its event's place in `events`: one per event and
    /// thread, and each event's carrier.
    opened: Opened,
    /// Whether the kernel leaves the events with their threads.
    stay: bool,
    /// Where it does not: the perf events opened for each process that is followed, for
    /// it alone.
    held: HashMap<u32, Opened>,
}

/// An event that is defined, but not opened yet.
struct Pending {
    /// The event's place in `events`.
    event: usize,
    /// The program that its probe runs.
    program: OwnedFd,
    /// Whether the processes the threads create inherit it, as all if they are followed.
    processes: bool,
}

impl InheritedProbes {
    /// Probes whose events the threads of the target pass on to the threads
    /// they create, and with `processes`, to the processes too.
    pub fn new(processes: bool) -> Result<InheritedProbes> {
        let group = format!("memlive_{}_{}", std::process::id(), GROUPS.fetch_add(1, Ordering::Relaxed));
        let root = root()?;
        if !processes && !passes_to_threads_alone() {
            bail!("this kernel cannot pass perf events on to threads alone (Linux 5.13 can)");
        }
        remove_stale(root);
        Ok(InheritedProbes {
            root,
            group,
            processes,
            events: Vec::new(),
            attrs: Vec::new(),
            pending: Vec::new(),
            covered: Default::default(),
            opened: Opened::default(),
            stay: stay_with_their_threads(),
            held: HashMap::new(),
        })
    }

    /// Whether the processes the threads create inherit the events too.
    pub fn follows_children(&self) -> bool {
        self.processes
    }

    /// Opens every event for `pid` alone, a process that inherited them, if they do not
    /// stay with their threads.
    pub fn hold(&mut self, pid: u32) {
        if self.stay {
            return;
        }
        let mut opened = Vec::with_capacity(self.attrs.len());
        for &(event, attr) in &self.attrs {
            // It fails for a process that has ended.
            let Ok(fd) = open(&PerfEventAttr { flags: FLAG_DISABLED, ..attr }, Whose::Thread(pid)) else { break };
            opened.push((event, fd));
        }
        let mut held = Opened::default();
        held.add(opened, |event| unwinders::go_last(&self.events[event]));
        self.held.insert(pid, held);
    }

    /// Closes the events opened for `pid` alone.
    pub fn let_go(&mut self, pid: u32) {
        self.held.remove(&pid);
    }

    fn write_events(&self, line: &str) -> std::io::Result<()> {
        let mut f = OpenOptions::new().append(true).open(format!("{}/uprobe_events", self.root))?;
        f.write_all(line.as_bytes())
    }

    /// Puts `program` (a loaded uprobe program named `name`) at `offset` of
    /// the file at `path`, its entry, or with `ret`, the return of the
    /// function there. The probe is defined at once, and opened with the
    /// rest of its batch by [`InheritedProbes::open`]. With `processes`, it passes to
    /// the processes the threads create, whether they are followed or not.
    pub fn define(
        &mut self,
        program: BorrowedFd<'_>,
        name: &str,
        path: &str,
        offset: u64,
        ret: bool,
        processes: bool,
    ) -> Result<()> {
        if path.contains(char::is_whitespace) {
            bail!("tracefs cannot name {path}: it holds a space");
        }
        let program = program.try_clone_to_owned().context("cannot keep the program's descriptor")?;
        // No two probes have the same name: they would share an event.
        let event = format!("{name}{}_{}", if ret { "_r" } else { "" }, self.events.len());
        let line = format!("{}:{}/{event} {path}:{offset:#x}\n", if ret { 'r' } else { 'p' }, self.group);
        self.write_events(&line).with_context(|| format!("cannot define a uprobe at {path}:{offset:#x} in tracefs"))?;
        let processes = processes || self.processes;
        self.pending.push(Pending { event: self.events.len(), program, processes });
        self.events.push(event);
        Ok(())
    }

    /// How many events are defined.
    pub fn defined(&self) -> usize {
        self.events.len()
    }

    /// Takes the probes of the events from `events.start` on, up to `events.end`, off
    /// the target, the latest first.
    pub fn close(&mut self, events: Range<usize>) {
        self.attrs.retain(|(event, _)| !events.contains(event));
        for opened in self.held.values_mut().chain([&mut self.opened]) {
            opened.close(|event| events.contains(&event));
        }
    }

    /// Opens the events defined since the last batch for each thread of
    /// `tids`, which pass them on as [`InheritedProbes::new`] says, and
    /// gives each its program.
    pub fn open(&mut self, tids: &[u32]) -> Result<()> {
        let mut opened = Vec::new();
        let done = self.open_pending(tids, &mut opened);
        self.opened.add(opened, |event| unwinders::go_last(&self.events[event]));
        done?;
        self.covered.extend(tids.iter().copied());
        Ok(())
    }

    fn open_pending(&mut self, tids: &[u32], all: &mut Vec<(usize, OwnedFd)>) -> Result<()> {
        // Their programs' descriptors are closed at the end: each event gets a higher number
        // than the one before.
        let pending = std::mem::take(&mut self.pending);
        let sample_type = PERF_SAMPLE_RAW | if self.stay { STAY } else { 0 };
        for pending in &pending {
            let event = pending.event;
            let inherit = FLAG_INHERIT | if pending.processes { 0 } else { FLAG_INHERIT_THREAD };
            let id_path = format!("{}/events/{}/{}/id", self.root, self.group, self.events[event]);
            let id: u64 = std::fs::read_to_string(&id_path)
                .with_context(|| format!("cannot read {id_path}"))?
                .trim()
                .parse()
                .context("the event's id")?;
            let attr = PerfEventAttr {
                kind: PERF_TYPE_TRACEPOINT,
                size: size_of::<PerfEventAttr>() as u32,
                config: id,
                sample_period: 1,
                sample_type,
                flags: FLAG_DISABLED | inherit,
                wakeup_events: 1,
                ..PerfEventAttr::default()
            };
            let mut opened = Vec::with_capacity(tids.len() + 1);
            // The first thread whose event opened: one that runs. A main
            // thread that ended while others run on is still listed, as a
            // zombie, and refuses it.
            let mut first = None;
            for &tid in tids {
                match open(&attr, Whose::Thread(tid)) {
                    Ok(fd) => {
                        opened.push((event, fd));
                        first.get_or_insert(tid);
                    }
                    // A thread that exited since it was listed.
                    Err(e) if e.raw_os_error() == Some(libc::ESRCH) => {}
                    Err(e) => return Err(e).with_context(|| format!("cannot open the uprobe event for thread {tid}")),
                }
            }
            let Some(first) = first else { bail!("none of the target's threads exists any more") };
            // The program goes to the tracefs event through a perf event of
            // its own, which no thread or process inherits.
            let carrier = PerfEventAttr { flags: FLAG_DISABLED, ..attr };
            let carrier =
                open(&carrier, Whose::Thread(first)).context("cannot open the uprobe event that holds the program")?;
            give(&carrier, pending.program.as_fd())?;
            opened.push((event, carrier));
            all.append(&mut opened);
            self.attrs.push((event, attr));
        }
        Ok(())
    }

    /// Opens every event for the threads of `tids` that they were not
    /// opened for: threads the target created while the events were being
    /// opened one after another inherited only those opened before, and
    /// were not listed for those opened after. A thread that has an event
    /// twice runs the program once per hit (the program is on the carrier
    /// event, not on these). Returns how many threads were added.
    pub fn cover(&mut self, tids: &[u32]) -> Result<usize> {
        let new: Vec<u32> = tids.iter().copied().filter(|t| !self.covered.contains(t)).collect();
        let mut opened = Vec::new();
        let done = new.iter().try_for_each(|&tid| self.cover_thread(tid, &mut opened));
        self.opened.add(opened, |event| unwinders::go_last(&self.events[event]));
        done?;
        self.covered.extend(&new);
        Ok(new.len())
    }

    fn cover_thread(&self, tid: u32, opened: &mut Vec<(usize, OwnedFd)>) -> Result<()> {
        for (event, attr) in &self.attrs {
            match open(attr, Whose::Thread(tid)) {
                Ok(fd) => opened.push((*event, fd)),
                Err(e) if e.raw_os_error() == Some(libc::ESRCH) => break,
                Err(e) => return Err(e).with_context(|| format!("cannot open the uprobe event for thread {tid}")),
            }
        }
        Ok(())
    }
}

/// Perf events of probes, each with a number of its probe's. They are closed from the
/// last to the first (see "The order at the end").
#[derive(Default)]
pub(crate) struct Opened(Vec<(usize, OwnedFd)>);

impl Opened {
    /// Adds `events`: the probes that `go_last` in front.
    pub(crate) fn add(&mut self, events: Vec<(usize, OwnedFd)>, go_last: impl Fn(usize) -> bool) {
        let (last, others): (Vec<_>, Vec<_>) = events.into_iter().partition(|(probe, _)| go_last(*probe));
        self.0.splice(0..0, last);
        self.0.extend(others);
        let mut before = -1;
        for (_, fd) in &mut self.0 {
            if fd.as_raw_fd() < before
                && let Ok(moved) = above(fd, before)
            {
                *fd = moved;
            }
            before = before.max(fd.as_raw_fd());
        }
    }

    fn close(&mut self, which: impl Fn(usize) -> bool) {
        for i in (0..self.0.len()).rev() {
            if which(self.0[i].0) {
                self.0.remove(i);
            }
        }
    }
}

impl Drop for Opened {
    fn drop(&mut self) {
        self.close(|_| true);
    }
}

/// Another descriptor of the file of `fd`, with a higher number than `number`.
fn above(fd: &OwnedFd, number: RawFd) -> std::io::Result<OwnedFd> {
    // SAFETY: a plain call on our own descriptor; the result is checked.
    let fd = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, number + 1) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: a fresh descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Whether the kernel can pass perf events on to the threads a thread
/// creates and to no process (`inherit_thread`, Linux 5.13), tried with a
/// software event on the calling thread: an older kernel refuses the flag.
fn passes_to_threads_alone() -> bool {
    let attr = PerfEventAttr {
        kind: PERF_TYPE_SOFTWARE,
        size: size_of::<PerfEventAttr>() as u32,
        config: PERF_COUNT_SW_DUMMY,
        flags: FLAG_DISABLED | FLAG_INHERIT | FLAG_INHERIT_THREAD,
        ..PerfEventAttr::default()
    };
    open(&attr, Whose::Thread(0)).is_ok()
}

/// Whether the kernel can leave inherited events with their threads ([`STAY`], Linux
/// 6.12), tried as [`passes_to_threads_alone`] does.
pub fn stay_with_their_threads() -> bool {
    let attr = PerfEventAttr {
        kind: PERF_TYPE_SOFTWARE,
        size: size_of::<PerfEventAttr>() as u32,
        config: PERF_COUNT_SW_DUMMY,
        sample_type: STAY,
        flags: FLAG_DISABLED | FLAG_INHERIT,
        ..PerfEventAttr::default()
    };
    open(&attr, Whose::Thread(0)).is_ok()
}

/// Puts `program` at `offset` of the file at `path`, as [`InheritedProbes::define`] does,
/// without tracefs: for thread `tid`, which passes it on to no other.
pub(crate) fn open_for(tid: u32, program: BorrowedFd<'_>, path: &str, offset: u64, ret: bool) -> Result<OwnedFd> {
    let kind = std::fs::read_to_string("/sys/bus/event_source/devices/uprobe/type");
    let kind = kind.context("this kernel does not say how perf opens a uprobe")?;
    let path = CString::new(path)?;
    let attr = PerfEventAttr {
        kind: kind.trim().parse().context("the type of uprobes")?,
        size: size_of::<PerfEventAttr>() as u32,
        // Bit 0: the function's return.
        config: ret as u64,
        config1: path.as_ptr() as u64,
        config2: offset,
        ..PerfEventAttr::default()
    };
    let event = open(&attr, Whose::Thread(tid)).with_context(|| format!("cannot open a uprobe for thread {tid}"))?;
    give(&event, program)?;
    Ok(event)
}

/// Has the probe of `event` run `program`.
fn give(event: &OwnedFd, program: BorrowedFd<'_>) -> Result<()> {
    // SAFETY: a plain ioctl on our own descriptors.
    if unsafe { libc::ioctl(event.as_raw_fd(), PERF_EVENT_IOC_SET_BPF, program.as_raw_fd()) } != 0 {
        return Err(std::io::Error::last_os_error()).context("cannot give the uprobe event its eBPF program");
    }
    Ok(())
}

/// Whose hits a perf event counts.
#[derive(Clone, Copy)]
pub(crate) enum Whose {
    /// Thread `0`'s, wherever it runs; 0 is the calling thread.
    Thread(u32),
    /// Those of every thread that runs on processor `cpu`.
    Everyone { cpu: u32 },
}

/// Opens the perf event `attr`.
pub(crate) fn open(attr: &PerfEventAttr, whose: Whose) -> std::io::Result<OwnedFd> {
    let (tid, cpu) = match whose {
        Whose::Thread(tid) => (tid as libc::pid_t, -1),
        Whose::Everyone { cpu } => (-1, cpu as libc::c_int),
    };
    // SAFETY: a valid attribute block of the size it says; the result is
    // checked.
    let fd = unsafe {
        libc::syscall(libc::SYS_perf_event_open, attr as *const PerfEventAttr, tid, cpu, -1, PERF_FLAG_FD_CLOEXEC)
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: a fresh descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) })
}

impl Drop for InheritedProbes {
    fn drop(&mut self) {
        // The perf events first: an event in use cannot be removed.
        self.held.clear();
        self.opened.close(|_| true);
        let mut left = std::mem::take(&mut self.events);
        for _ in 0..20 {
            left.retain(|name| {
                let removed = self.write_events(&format!("-:{}/{name}\n", self.group));
                removed.is_err_and(|e| e.raw_os_error() == Some(libc::EBUSY))
            });
            if left.is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// Removes the events of memlive processes that do not exist any more. `root` is
/// where tracefs is mounted.
fn remove_stale(root: &str) {
    let events = format!("{root}/uprobe_events");
    let Ok(text) = std::fs::read_to_string(&events) else { return };
    for line in text.lines() {
        // `p:memlive_PID_N/EVENT PATH:OFFSET`.
        let Some((_, event)) = line.split_whitespace().next().and_then(|e| e.split_once(':')) else { continue };
        let Some(pid) = event.strip_prefix("memlive_").and_then(|r| r.split('_').next()?.parse::<u32>().ok()) else {
            continue;
        };
        let gone = std::path::Path::new(&format!("/proc/{pid}")).try_exists().is_ok_and(|there| !there);
        if gone && let Ok(mut f) = OpenOptions::new().append(true).open(&events) {
            let _ = f.write_all(format!("-:{event}\n").as_bytes());
        }
    }
}

/// The threads of process `pid`.
pub fn threads(pid: u32) -> Vec<u32> {
    let mut tids: Vec<u32> = std::fs::read_dir(format!("/proc/{pid}/task"))
        .map(|d| d.filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok()).collect())
        .unwrap_or_default();
    tids.sort_unstable();
    if tids.is_empty() {
        tids.push(pid);
    }
    tids
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The probes that let an exception pass go last, also those that were opened after
    /// others: memlive closes the last of its events first, and the kernel, if memlive is
    /// killed, the one with the highest number.
    #[test]
    fn the_numbers_of_the_events_follow_the_order_at_the_end() {
        let mut opened = Opened::default();
        for probes in [&[0, 1][..], &[2, 3, 4]] {
            let open = |&probe: &usize| (probe, std::fs::File::open("/dev/null").unwrap().into());
            opened.add(probes.iter().map(open).collect(), |probe| probe == 2 || probe == 3);
        }
        let numbers: Vec<_> = opened.0.iter().map(|(_, fd)| fd.as_raw_fd()).collect();
        assert!(numbers.is_sorted(), "{numbers:?}");
        assert_eq!(opened.0.iter().map(|(probe, _)| *probe).collect::<Vec<_>>(), [2, 3, 0, 1, 4]);
    }

    /// Only a process that does not exist any more has left its events behind. A
    /// memlive that runs can have any name, as this test has, and the kernel does
    /// not always refuse to remove what it uses.
    #[test]
    fn only_events_of_processes_that_are_gone_are_removed() {
        let mut ended = std::process::Command::new("true").spawn().unwrap();
        let mut runs = std::process::Command::new("sleep").arg("100").spawn().unwrap();
        ended.wait().unwrap();
        let dir = std::env::temp_dir().join(format!("memlive-test-events-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("uprobe_events");
        let events = [
            format!("p:memlive_{}_0/malloc_entry_0 /lib/libc.so.6:0x100", ended.id()),
            format!("p:memlive_{}_0/malloc_entry_0 /lib/libc.so.6:0x100", runs.id()),
            format!("p:memlive_{}_0/malloc_entry_0 /lib/libc.so.6:0x100", std::process::id()),
            "p:probe_libc/malloc /lib/libc.so.6:0x100".to_string(),
            format!("r:memlive_{}_1/alloc_return_r_4 /lib/libc.so.6:0x100", ended.id()),
        ];
        std::fs::write(&file, events.join("\n") + "\n").unwrap();
        remove_stale(dir.to_str().unwrap());
        let written = std::fs::read_to_string(&file).unwrap();
        let removed: Vec<_> = written.lines().skip(events.len()).map(str::to_string).collect();
        let _ = (runs.kill(), runs.wait(), std::fs::remove_dir_all(&dir));
        let of = |event: &str| format!("-:memlive_{}_{event}", ended.id());
        assert_eq!(removed, [of("0/malloc_entry_0"), of("1/alloc_return_r_4")]);
    }
}
