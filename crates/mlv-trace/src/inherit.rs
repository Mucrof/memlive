//! Allocation probes that the target's child processes inherit.
//!
//! # The problem
//!
//! A uprobe fires only in the address spaces it was opened for. aya opens
//! one for the target's process, so a child the target forks, which has an
//! address space of its own, is not traced, even with its process id among
//! the targets the eBPF programs watch. The kernel removes the breakpoint
//! from the child the first time the child reaches it.
//!
//! # The way round it
//!
//! Perf events can be inherited by the tasks a task creates. A uprobe
//! defined in tracefs (`uprobe_events`) is opened as an event of tracepoint
//! type, which the kernel lets children inherit without checking permissions
//! again, as it does for `perf stat -- PROGRAM`.
//!
//! So when children are followed, each probe is defined in tracefs and
//! opened as a perf event for each of the target's threads, with inheritance
//! on. The kernel then gives every thread and process they create the same
//! events before it runs, and the uprobe fires in those too: a child is
//! traced from its first instruction.
//!
//! # Where the eBPF program is attached
//!
//! The eBPF program goes to one more perf event of the probe, which is not
//! inherited. A program attached to the tracefs event sees its hits in every
//! process the probe fires in, once per hit. But an inherited perf event
//! takes a reference to its parent's program, and when that event goes,
//! with a child that exited, the kernel takes the program off the tracefs
//! event for everybody. Measured: with the program on the inherited events,
//! a program's second child was not traced at all once the first had exited.
//!
//! # Cleaning up
//!
//! The tracefs events are named after memlive's process and removed when
//! the probes are dropped, after the perf events (the kernel keeps an event
//! while a perf event uses it, and frees the inherited ones with the event
//! they came from). A memlive that was killed leaves its events behind;
//! they cost nothing without perf events, and the next one to define probes
//! removes them.

use std::fs::OpenOptions;
use std::io::Write;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use blazesym::inspect::Inspector;
use blazesym::inspect::source::{Elf, Source};

const ROOTS: [&str; 2] = ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"];

/// The first, 64-byte version of `struct perf_event_attr`, which is all
/// these events need (`PERF_ATTR_SIZE_VER0`).
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct PerfEventAttr {
    kind: u32,
    size: u32,
    config: u64,
    sample_period: u64,
    sample_type: u64,
    read_format: u64,
    /// Bit 0: disabled, bit 1: inherit.
    flags: u64,
    wakeup_events: u32,
    bp_type: u32,
    config1: u64,
}

const PERF_TYPE_TRACEPOINT: u32 = 2;
const PERF_SAMPLE_RAW: u64 = 1 << 10;
const FLAG_DISABLED: u64 = 1;
const FLAG_INHERIT: u64 = 1 << 1;
const PERF_FLAG_FD_CLOEXEC: libc::c_ulong = 1 << 3;
/// `_IO('$', 0)` and `_IOW('$', 8, __u32)`.
const PERF_EVENT_IOC_ENABLE: libc::c_ulong = 0x2400;
const PERF_EVENT_IOC_SET_BPF: libc::c_ulong = 0x4004_2408;

const _: () = assert!(size_of::<PerfEventAttr>() == 64);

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
    let found = inspector.lookup(&Source::Elf(elf), symbols).with_context(|| format!("reading {path}"))?;
    Ok(found.iter().map(|syms| syms.iter().find_map(|s| s.file_offset)).collect())
}

/// Probes defined in tracefs and opened, inheritably, for some threads.
pub struct InheritedProbes {
    root: &'static str,
    group: String,
    /// Names of the events defined so far, within `group`.
    events: Vec<String>,
    /// Their perf attributes, to open them for threads found later.
    attrs: Vec<PerfEventAttr>,
    /// The threads every event was opened for.
    covered: std::collections::HashSet<u32>,
    /// The perf events, one per probe and thread.
    fds: Vec<OwnedFd>,
}

impl InheritedProbes {
    pub fn new() -> Result<InheritedProbes> {
        let group = format!("memlive_{}_{}", std::process::id(), GROUPS.fetch_add(1, Ordering::Relaxed));
        let root = root()?;
        remove_stale(root);
        Ok(InheritedProbes {
            root,
            group,
            events: Vec::new(),
            attrs: Vec::new(),
            covered: Default::default(),
            fds: Vec::new(),
        })
    }

    fn define(&self, line: &str) -> std::io::Result<()> {
        let mut f = OpenOptions::new().append(true).open(format!("{}/uprobe_events", self.root))?;
        f.write_all(line.as_bytes())
    }

    /// Puts `program` (a loaded uprobe program) at `offset` of the file at
    /// `path`, its entry, or with `ret`, the return of the function there.
    /// The event is opened for each thread of `tids`, which pass it on to
    /// the threads and processes they create.
    pub fn attach(&mut self, program: BorrowedFd<'_>, path: &str, offset: u64, ret: bool, tids: &[u32]) -> Result<()> {
        if path.contains(char::is_whitespace) {
            bail!("tracefs cannot name {path}: it holds a space");
        }
        let name = format!("p{}", self.events.len());
        let line = format!("{}:{}/{name} {path}:{offset:#x}\n", if ret { 'r' } else { 'p' }, self.group);
        self.define(&line).with_context(|| format!("defining a uprobe at {path}:{offset:#x} in tracefs"))?;
        self.events.push(name.clone());
        let id_path = format!("{}/events/{}/{name}/id", self.root, self.group);
        let id: u64 = std::fs::read_to_string(&id_path)
            .with_context(|| format!("reading {id_path}"))?
            .trim()
            .parse()
            .context("the event's id")?;
        let attr = PerfEventAttr {
            kind: PERF_TYPE_TRACEPOINT,
            size: size_of::<PerfEventAttr>() as u32,
            config: id,
            sample_period: 1,
            sample_type: PERF_SAMPLE_RAW,
            flags: FLAG_DISABLED | FLAG_INHERIT,
            wakeup_events: 1,
            ..PerfEventAttr::default()
        };
        let mut opened = Vec::with_capacity(tids.len() + 1);
        for &tid in tids {
            match open(&attr, tid) {
                Ok(fd) => opened.push(fd),
                // A thread that exited since it was listed.
                Err(e) if e.raw_os_error() == Some(libc::ESRCH) => {}
                Err(e) => return Err(e).with_context(|| format!("opening the uprobe event for thread {tid}")),
            }
        }
        let Some(&first) = tids.iter().find(|_| !opened.is_empty()) else {
            bail!("none of the target's threads exists any more")
        };
        // The program goes to the tracefs event through a perf event of
        // its own, which no thread or process inherits.
        let carrier = PerfEventAttr { flags: FLAG_DISABLED, ..attr };
        let carrier = open(&carrier, first).context("opening the uprobe event that holds the program")?;
        // SAFETY: plain ioctls on our own descriptors.
        if unsafe { libc::ioctl(carrier.as_raw_fd(), PERF_EVENT_IOC_SET_BPF, program.as_raw_fd()) } != 0 {
            return Err(std::io::Error::last_os_error()).context("giving the uprobe event its eBPF program");
        }
        opened.push(carrier);
        for fd in &opened {
            // SAFETY: as above.
            if unsafe { libc::ioctl(fd.as_raw_fd(), PERF_EVENT_IOC_ENABLE, 0) } != 0 {
                return Err(std::io::Error::last_os_error()).context("enabling the uprobe event");
            }
        }
        self.fds.extend(opened);
        self.attrs.push(attr);
        self.covered.extend(tids.iter().copied());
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
                match open(attr, tid) {
                    Ok(fd) => {
                        // SAFETY: a plain ioctl on our own descriptor.
                        if unsafe { libc::ioctl(fd.as_raw_fd(), PERF_EVENT_IOC_ENABLE, 0) } != 0 {
                            return Err(std::io::Error::last_os_error()).context("enabling the uprobe event");
                        }
                        self.fds.push(fd);
                    }
                    Err(e) if e.raw_os_error() == Some(libc::ESRCH) => break,
                    Err(e) => return Err(e).with_context(|| format!("opening the uprobe event for thread {tid}")),
                }
            }
            self.covered.insert(tid);
        }
        Ok(new.len())
    }

    /// How many probes are defined.
    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }
}

/// Opens the perf event `attr` for thread `tid`.
fn open(attr: &PerfEventAttr, tid: u32) -> std::io::Result<OwnedFd> {
    // SAFETY: a valid attribute block of the size it says; the result is
    // checked.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_perf_event_open,
            attr as *const PerfEventAttr,
            tid as libc::pid_t,
            -1,
            -1,
            PERF_FLAG_FD_CLOEXEC,
        )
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
        for name in &self.events {
            let line = format!("-:{}/{name}\n", self.group);
            for _ in 0..20 {
                match self.define(&line) {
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
    for line in text.lines() {
        // `p:memlive_PID_N/pK PATH:OFFSET`
        let Some((_, event)) = line.split_whitespace().next().and_then(|e| e.split_once(':')) else { continue };
        let Some(pid) = event.strip_prefix("memlive_").and_then(|r| r.split('_').next()?.parse::<u32>().ok()) else {
            continue;
        };
        let comm = crate::read_text(format!("/proc/{pid}/comm")).unwrap_or_default();
        if pid == std::process::id() || comm.trim() == "memlive" {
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
