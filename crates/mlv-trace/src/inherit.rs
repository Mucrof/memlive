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
//! breakpoints and stop at each of its calls for nothing.
//!
//! # Probes that share an event
//!
//! A tracefs event can hold several probes, which then share its filter,
//! its perf events and its eBPF programs. The probes of one batch that run
//! the same program share an event: the nine allocation functions' returns
//! all run `alloc_return`, and `free` and every operator delete run
//! `free_entry`. A thread then takes a perf event per program rather than
//! per function: 13 rather than 21 on glibc. Probes are defined first and
//! opened as a batch ([`InheritedProbes::open`]): the kernel puts an
//! event's probes in place as the event is first opened, and a probe added
//! to an event in use stays out.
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
//! # Cleaning up
//!
//! The tracefs events are named after memlive's process and removed when
//! the probes are dropped, after the perf events (the kernel keeps an event
//! while a perf event uses it, and frees the inherited ones with the event
//! they came from). A memlive that was killed leaves its events behind;
//! they cost nothing without perf events, and the next one to define probes
//! removes them.

use std::collections::HashSet;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use blazesym::inspect::Inspector;
use blazesym::inspect::source::{Elf, Source};

use crate::cut_short::reading;

const ROOTS: [&str; 2] = ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"];

/// The first, 64-byte version of `struct perf_event_attr`, which is all
/// these events need (`PERF_ATTR_SIZE_VER0`).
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
}

const PERF_TYPE_SOFTWARE: u32 = 1;
const PERF_TYPE_TRACEPOINT: u32 = 2;
const PERF_COUNT_SW_DUMMY: u64 = 9;
const PERF_SAMPLE_RAW: u64 = 1 << 10;
const FLAG_DISABLED: u64 = 1;
const FLAG_INHERIT: u64 = 1 << 1;
const FLAG_INHERIT_THREAD: u64 = 1 << 35;
const PERF_FLAG_FD_CLOEXEC: libc::c_ulong = 1 << 3;
/// `_IOW('$', 8, __u32)`.
const PERF_EVENT_IOC_SET_BPF: libc::c_ulong = 0x4004_2408;

const _: () = assert!(size_of::<PerfEventAttr>() == 64);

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
    /// The perf attributes of the events opened, to open them for threads
    /// found later.
    attrs: Vec<PerfEventAttr>,
    /// The events of the batch being defined, not opened yet.
    pending: Vec<Pending>,
    /// How many batches were opened: names the next batch's events.
    batch: u32,
    /// The threads every event was opened for.
    covered: HashSet<u32>,
    /// The perf events: one per event and thread, and each event's carrier.
    fds: Vec<OwnedFd>,
}

/// An event being defined: the probes of a batch that run one program.
struct Pending {
    /// The program, and whether it runs at the functions' returns.
    key: (String, bool),
    /// The event's name within the group.
    name: String,
    /// The program's descriptor.
    program: OwnedFd,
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
            batch: 0,
            covered: Default::default(),
            fds: Vec::new(),
        })
    }

    /// Whether the processes the threads create inherit the events too.
    pub fn follows_children(&self) -> bool {
        self.processes
    }

    fn write_events(&self, line: &str) -> std::io::Result<()> {
        let mut f = OpenOptions::new().append(true).open(format!("{}/uprobe_events", self.root))?;
        f.write_all(line.as_bytes())
    }

    /// Puts `program` (a loaded uprobe program named `name`) at `offset` of
    /// the file at `path`, its entry, or with `ret`, the return of the
    /// function there. The probe is defined at once, and opened with the
    /// rest of its batch by [`InheritedProbes::open`].
    pub fn define(&mut self, program: BorrowedFd<'_>, name: &str, path: &str, offset: u64, ret: bool) -> Result<()> {
        if path.contains(char::is_whitespace) {
            bail!("tracefs cannot name {path}: it holds a space");
        }
        let key = (name.to_string(), ret);
        let known = self.pending.iter().position(|p| p.key == key);
        let event = match known {
            Some(i) => self.pending[i].name.clone(),
            None => format!("b{}_{name}{}", self.batch, if ret { "_r" } else { "" }),
        };
        let line = format!("{}:{}/{event} {path}:{offset:#x}\n", if ret { 'r' } else { 'p' }, self.group);
        self.write_events(&line).with_context(|| format!("cannot define a uprobe at {path}:{offset:#x} in tracefs"))?;
        if known.is_none() {
            let program = program.try_clone_to_owned().context("cannot keep the program's descriptor")?;
            self.events.push(event.clone());
            self.pending.push(Pending { key, name: event, program });
        }
        Ok(())
    }

    /// Opens the events defined since the last batch for each thread of
    /// `tids`, which pass them on as [`InheritedProbes::new`] says, and
    /// gives each its program.
    pub fn open(&mut self, tids: &[u32]) -> Result<()> {
        let mut inherit = FLAG_INHERIT;
        if !self.processes {
            inherit |= FLAG_INHERIT_THREAD;
        }
        for pending in std::mem::take(&mut self.pending) {
            let id_path = format!("{}/events/{}/{}/id", self.root, self.group, pending.name);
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
                sample_type: PERF_SAMPLE_RAW,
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
                        opened.push(fd);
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
            // SAFETY: a plain ioctl on our own descriptors.
            if unsafe { libc::ioctl(carrier.as_raw_fd(), PERF_EVENT_IOC_SET_BPF, pending.program.as_raw_fd()) } != 0 {
                return Err(std::io::Error::last_os_error()).context("cannot give the uprobe event its eBPF program");
            }
            opened.push(carrier);
            self.fds.extend(opened);
            self.attrs.push(attr);
        }
        self.covered.extend(tids.iter().copied());
        self.batch += 1;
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
        for &tid in &new {
            for attr in &self.attrs {
                match open(attr, Whose::Thread(tid)) {
                    Ok(fd) => self.fds.push(fd),
                    Err(e) if e.raw_os_error() == Some(libc::ESRCH) => break,
                    Err(e) => return Err(e).with_context(|| format!("cannot open the uprobe event for thread {tid}")),
                }
            }
            self.covered.insert(tid);
        }
        Ok(new.len())
    }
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
        self.fds.clear();
        // Removing an event by name removes every probe it holds.
        for name in &self.events {
            let line = format!("-:{}/{name}\n", self.group);
            for _ in 0..20 {
                match self.write_events(&line) {
                    Err(e) if e.raw_os_error() == Some(libc::EBUSY) => std::thread::sleep(Duration::from_millis(50)),
                    _ => break,
                }
            }
        }
    }
}

/// Removes the events of memlive processes that no longer run.
fn remove_stale(root: &str) {
    let Ok(text) = std::fs::read_to_string(format!("{root}/uprobe_events")) else { return };
    let mut removed = HashSet::new();
    for line in text.lines() {
        // `p:memlive_PID_N/EVENT PATH:OFFSET`, a line per probe.
        let Some((_, event)) = line.split_whitespace().next().and_then(|e| e.split_once(':')) else { continue };
        let Some(pid) = event.strip_prefix("memlive_").and_then(|r| r.split('_').next()?.parse::<u32>().ok()) else {
            continue;
        };
        let comm = crate::read_text(format!("/proc/{pid}/comm")).unwrap_or_default();
        if pid == std::process::id() || comm.trim() == "memlive" || !removed.insert(event.to_string()) {
            continue;
        }
        if let Ok(mut f) = OpenOptions::new().append(true).open(format!("{root}/uprobe_events")) {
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
