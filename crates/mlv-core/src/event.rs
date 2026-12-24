//! The event schema shared by every collector, the model and the recorder.
//! It grows as memlive learns to collect more.
//!
//! Timestamps follow the effect-timestamp rule: an event that removes something
//! is stamped at the moment just before the removal took effect (the entry of
//! `munmap`), an event that creates something just after (the return of
//! `mmap`). Memory can only be reused once it has been released, so the reuse
//! is always stamped later than the release, whatever threads and CPUs were
//! involved.

use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::contents::Capture;
use crate::heap::{NO_STACK, StackId};
use crate::leaks::ExitScan;
use crate::ledger::{Collector, Layers, Loss};
use crate::pages::PageRun;
use crate::stacks::FrameName;
use crate::vma::{Perms, Vma};
use crate::walk::HeapWalk;

/// One observation about the target.
///
/// An event takes 64 bytes. It is moved several times on its way (the
/// reader of the agent's rings, the sequencer, the recorder, the
/// interface), millions of times a second, so the bodies that would make
/// every event larger are boxed: a mapping, the process's counters and a
/// round of access heat. They are rare beside the allocator's events.
/// postcard and JSON write a box as the value it holds, and a variant
/// holding a structure as a variant with that structure's fields: boxing
/// changes neither recordings nor the wire.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Event {
    /// CLOCK_MONOTONIC nanoseconds at the moment the change took effect, or,
    /// for polled sources, the moment the snapshot was taken.
    pub ts_ns: u64,
    /// Thread that caused the change, when known (0 = unknown, as with polling).
    pub tid: u32,
    pub src: Source,
    pub body: Body,
}

/// The mappings of a process as `/proc/<pid>/maps` shows them (see
/// [`Body::VmaSync`]).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct VmaSnapshot {
    /// The mappings, sorted by address.
    pub vmas: Vec<Vma>,
    /// When reading them began.
    pub started_ns: u64,
    /// The calls in progress as reading began and as it ended, where a
    /// collector tells them.
    pub calls: Vec<PendingCall>,
}

/// A system call in progress that changes the address space. It may take
/// long: the kernel frees or fills gigabytes of pages in one, and a call
/// waits for another thread's to let go of the address space. /proc shows
/// what it did before any event tells it, or does not yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingCall {
    pub tid: u32,
    /// When the thread entered it. With `tid`, this tells one call from
    /// another.
    pub entry_ns: u64,
    pub change: PendingChange,
}

/// What a [`PendingCall`] changes. A call that moves memory has two: the
/// range it moves from, and the memory it maps somewhere.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PendingChange {
    /// What is mapped from the first address up to the second.
    Within(u64, u64),
    /// It maps this many bytes, where the kernel chooses.
    Somewhere(u64),
    /// It moves the end of the heap (the program's "break") here.
    Break(u64),
    /// It attaches the System V shared memory segment of this id
    /// (`shmat`), whose size is not among its arguments: where the program
    /// or the kernel places it, a mapping whose inode is the id (see
    /// [`crate::Vma::attached_at`]).
    Attach(u64),
    /// It detaches the System V segment attached at this address (`shmdt`):
    /// the pieces of it that lie at their offset from there.
    Detach(u64),
}

/// Which collector produced an event.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Source {
    /// Diff of two `/proc/<pid>/maps` (or task list) snapshots.
    ProcPoll,
    /// A page-table scan through `/proc/<pid>/pagemap`.
    PageScan,
    /// The launcher, for process start and exit.
    Launcher,
    /// Kernel tracepoints through eBPF: system calls that change the address
    /// space, and thread lifecycle.
    Ebpf,
    /// A correction computed by comparing a /proc snapshot with the model
    /// (see `reconcile`).
    Reconcile,
    /// The preload agent inside a launched program: allocations and frees.
    Agent,
    /// The heap walker, which reads glibc's own records of the heap while the
    /// program's threads are stopped.
    Walker,
}

/// A round of idle page tracking over `[start, end)` (see [`Body::Accesses`]).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AccessRound {
    pub start: u64,
    pub end: u64,
    pub tracked: Vec<(u64, u64)>,
    pub accessed: Vec<(u64, u64)>,
}

/// Process-wide memory counters from `/proc/<pid>/status`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counters {
    pub rss: u64,
    pub rss_anon: u64,
    pub rss_file: u64,
    pub rss_shmem: u64,
    pub swap: u64,
    /// Peak RSS ("high-water mark").
    pub rss_peak: u64,
    pub threads: u32,
}

/// Per-mapping usage from `/proc/<pid>/smaps`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmaUsage {
    pub start: u64,
    pub end: u64,
    pub rss: u64,
    pub pss: u64,
    pub swap: u64,
    pub anonymous: u64,
    pub anon_huge: u64,
    pub private: u64,
    pub shared: u64,
}

/// How the target ended. A parent learns it from `wait`; of a process
/// memlive attached to, memlive reads it while the process is a zombie, or
/// through a pidfd once its parent has reaped it, and as root from eBPF
/// (`mlv_proc::exit`). Both `code` and `signal` are `None` when the status
/// could not be known.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitInfo {
    /// Exit code passed to `exit()`, if the process exited normally.
    pub code: Option<i32>,
    /// Number of the signal that killed the process, if it was killed.
    pub signal: Option<i32>,
    /// The signal made it write a core dump.
    pub core_dumped: bool,
    /// The kernel's out-of-memory killer chose it, so that its SIGKILL came
    /// from there (as root, from the `oom:mark_victim` tracepoint): a status
    /// alone does not tell such a kill from `kill -9`.
    pub oom_killed: bool,
}

impl ExitInfo {
    /// From a status as `wait` reports it, which is how the kernel keeps it:
    /// the exit code in bits 8 to 15, or the signal in bits 0 to 6 and a
    /// core dump in bit 7.
    pub fn from_wait_status(status: i32) -> ExitInfo {
        let signal = status & 0x7f;
        match signal {
            0 => ExitInfo { code: Some((status >> 8) & 0xff), ..ExitInfo::default() },
            // 0x7f: stopped, not ended; anything else is a signal.
            0x7f => ExitInfo::default(),
            _ => ExitInfo { signal: Some(signal), core_dumped: status & 0x80 != 0, ..ExitInfo::default() },
        }
    }

    /// Whether the status is known.
    pub fn known(&self) -> bool {
        self.code.is_some() || self.signal.is_some()
    }

    /// How the process ended, as a header says it: "exited with code 3",
    /// "killed by SIGSEGV (11), core dumped", "killed by the out-of-memory
    /// killer (SIGKILL)", "ended (how is unknown)".
    pub fn describe(&self) -> String {
        let core = if self.core_dumped { ", core dumped" } else { "" };
        match (self.code, self.signal) {
            (Some(code), _) => format!("exited with code {code}"),
            (None, Some(9)) if self.oom_killed => "killed by the out-of-memory killer (SIGKILL)".to_string(),
            (None, Some(sig)) if self.oom_killed => {
                format!("killed by {} ({sig}){core}, chosen by the out-of-memory killer", signal_name(sig))
            }
            (None, Some(sig)) => format!("killed by {} ({sig}){core}", signal_name(sig)),
            (None, None) if self.oom_killed => "chosen by the out-of-memory killer (status unknown)".to_string(),
            (None, None) => "ended (memlive does not know how)".to_string(),
        }
    }

    /// The same, as words that follow "the program": "exited with code 3",
    /// "was killed by SIGSEGV (11)", "ended (how is unknown)".
    pub fn sentence(&self) -> String {
        let words = self.describe();
        if words.starts_with("killed") || words.starts_with("chosen") { format!("was {words}") } else { words }
    }
}

/// The name of a signal by its number, as Linux numbers them on x86-64 and
/// aarch64 (its generic numbering), or "signal".
pub fn signal_name(sig: i32) -> &'static str {
    const NAMES: [&str; 31] = [
        "SIGHUP",
        "SIGINT",
        "SIGQUIT",
        "SIGILL",
        "SIGTRAP",
        "SIGABRT",
        "SIGBUS",
        "SIGFPE",
        "SIGKILL",
        "SIGUSR1",
        "SIGSEGV",
        "SIGUSR2",
        "SIGPIPE",
        "SIGALRM",
        "SIGTERM",
        "SIGSTKFLT",
        "SIGCHLD",
        "SIGCONT",
        "SIGSTOP",
        "SIGTSTP",
        "SIGTTIN",
        "SIGTTOU",
        "SIGURG",
        "SIGXCPU",
        "SIGXFSZ",
        "SIGVTALRM",
        "SIGPROF",
        "SIGWINCH",
        "SIGIO",
        "SIGPWR",
        "SIGSYS",
    ];
    usize::try_from(sig).ok().and_then(|s| s.checked_sub(1)).and_then(|i| NAMES.get(i)).copied().unwrap_or("signal")
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Body {
    /// A mapping appeared. Anything already mapped in its range is replaced,
    /// which matches the kernel's `MAP_FIXED` semantics.
    ///
    /// Here and in the other events that change the address space (`Unmap`,
    /// `Protect`, `Remap`, `Discard`), `stack` is the call stack of the
    /// system call that made the change, when a tracer saw the call (eBPF
    /// as root, the preload agent in a launched program), and
    /// [`crate::heap::NO_STACK`] for a change found in /proc.
    Map {
        vma: Box<Vma>,
        stack: StackId,
    },
    /// `[start, start + len)` is no longer mapped. Partially covered mappings
    /// are split, exactly as `munmap` does.
    Unmap {
        start: u64,
        len: u64,
        stack: StackId,
    },
    /// Result of a residency scan of `[start, end)`: the pages in `runs`
    /// have the given flags, all other pages of the range are absent. The
    /// runs are sorted by address and do not overlap.
    PageRuns {
        start: u64,
        end: u64,
        runs: Vec<PageRun>,
    },
    /// A complete smaps sample. It replaces the previous sample; mappings
    /// that changed since are simply missing until the next one.
    Usage(Vec<VmaUsage>),
    Counters(Box<Counters>),
    ThreadStart {
        tid: u32,
        name: Arc<str>,
    },
    ThreadExit {
        tid: u32,
    },
    ThreadRename {
        tid: u32,
        name: Arc<str>,
    },
    /// The target is gone. The model keeps its last state for inspection.
    Exit(ExitInfo),
    /// A bookmark set by the user (or later by the target, through the
    /// annotation API), shown on the timeline.
    Mark {
        label: Arc<str>,
    },
    /// `mprotect`: the pages of `[start, start + len)` now have these access
    /// permissions. Only read, write and execute change; whether a mapping
    /// is shared is fixed when it is created.
    Protect {
        start: u64,
        len: u64,
        perms: Perms,
        stack: StackId,
    },
    /// `mremap`: the mapping at `[old_start, old_start + old_len)` now lies
    /// at `[new_start, new_start + new_len)`, which may be the same place,
    /// grown or shrunk. The event is stamped when the call returned (the
    /// creation of the new range); `begin_ns` is when it was entered, the
    /// moment the old range started to be released.
    Remap {
        old_start: u64,
        old_len: u64,
        new_start: u64,
        new_len: u64,
        begin_ns: u64,
        stack: StackId,
    },
    /// `madvise(MADV_DONTNEED)` and similar: the pages of the range were
    /// discarded and are no longer in RAM, although the range stays mapped.
    Discard {
        start: u64,
        len: u64,
        stack: StackId,
    },
    /// The stack given to a new thread, from `clone3` (exact) or `clone`
    /// (only the top is known; `start` is then 0). `tls` is the thread
    /// pointer, which glibc places at the top of the same mapping.
    ThreadStack {
        tid: u32,
        start: u64,
        end: u64,
        tls: u64,
    },
    /// The user-space stack pointer of a thread, sampled when the thread
    /// was switched off its CPU.
    StackPointer {
        tid: u32,
        sp: u64,
    },
    /// Resident memory of the process by kind, from the kernel's own
    /// counters (the `rss_stat` tracepoint), in bytes.
    Rss {
        file: u64,
        anon: u64,
        swap: u64,
        shmem: u64,
    },
    /// A collector lost `count` of something, in the units of the kind of
    /// loss: records that did not fit in a ring, calls whose state was lost,
    /// one record for each place a damaged ring was skipped from (see
    /// `Loss::unit`). Stamped with the time of the latest loss where the
    /// collector knows it, else when it counted them. The layer the kind makes
    /// wrong is degraded until it heals (see `ledger`).
    Lost {
        loss: Loss,
        count: u64,
    },
    /// A collector's message: something it could not do or collect, and
    /// why. Kept in the model's ledger and the recording.
    Warning {
        from: Collector,
        text: Arc<str>,
    },
    /// A collector failed and stopped: `text` says how, and where in memlive's
    /// code. `stops` are the layers no other collector feeds, which stay marked
    /// from now on.
    Fault {
        from: Collector,
        stops: Layers,
        text: Arc<str>,
    },
    /// How changes are collected from now on: at the start, and whenever that
    /// changes, as when polling takes over from a failed eBPF reader. It is an
    /// event of eBPF's ([`Source::Ebpf`]) where eBPF traces the address space.
    Collection {
        method: Arc<str>,
    },
    /// A complete `/proc/<pid>/maps` snapshot, read between its `started_ns`
    /// and the event's timestamp. It is not applied as such: it is compared
    /// with the model and turned into the corrections needed to make the two
    /// agree (see `reconcile::reconcile`). Recordings contain those
    /// corrections, never the snapshot.
    VmaSync(Box<VmaSnapshot>),
    /// The model was compared with a /proc snapshot and corrected; the
    /// corrections precede this event. `drift_bytes` counts the bytes whose
    /// mapping or permissions were wrong while the address space was being
    /// traced, which should not happen (names filled in later and growth of
    /// the main stack, which the kernel does without a system call, do not
    /// count). `started_ns` is when reading the snapshot began: losses
    /// before then are corrected (see `ledger`), and the removals among the
    /// corrections are stamped with it (see `reconcile::correction`).
    Synced {
        drift_bytes: u64,
        started_ns: u64,
    },
    /// Allocation tracing started now. When attaching, blocks allocated
    /// before are not known until they are freed (or the heap is walked). It
    /// starts again in a forked child that became known only some time after its fork.
    /// With `from_start`, tracing starts with a new program (launch, or the
    /// program executed another): no block is unknown, and the blocks of an
    /// earlier program are gone.
    HeapTraced {
        from_start: bool,
    },
    /// malloc and its relatives returned a block (stamped at the return).
    /// The event's thread made the call. An `addr` of 0 is a call that
    /// failed, also a realloc, which then leaves its block as it was.
    Alloc {
        addr: u64,
        size: u64,
        stack: StackId,
    },
    /// free (stamped at the entry). `size` is the block's usable size when
    /// known: given to free_sized, or read from glibc's chunk header, which
    /// is how blocks allocated before tracing still get a size. `stack` is
    /// the free's call stack when the collector captured one (the preload
    /// agent does), else `NO_STACK`.
    Free {
        addr: u64,
        size: Option<u64>,
        stack: StackId,
    },
    /// realloc moved or resized `old` into `new` (stamped at the return;
    /// `begin_ns` is the entry, when `old` started to be released). Either
    /// may be 0: realloc(NULL, n) allocates, realloc(p, 0) frees.
    Realloc {
        old: u64,
        new: u64,
        size: u64,
        begin_ns: u64,
        stack: StackId,
    },
    /// The frames of a call stack, innermost first, sent once per stack.
    /// `cut`: the outer callers are missing, because the stack went deeper
    /// than the frames kept, or because they were not found. A stack of
    /// exactly as many frames is not cut, and is another stack.
    Stack {
        id: StackId,
        frames: Vec<u64>,
        cut: bool,
    },
    /// What the symbolizer named a stack's frames by, innermost first: each
    /// frame's source, the functions at its address with their files and
    /// lines (see [`FrameName`]).
    StackNames {
        id: StackId,
        names: Vec<FrameName>,
    },
    /// What tracing allocations costs the program, counted since tracing
    /// started: allocator calls, how many of them had their cost measured
    /// and the total of those measurements, and the time threads waited for
    /// room in a full ring.
    TracerCost {
        calls: u64,
        sampled: u64,
        sampled_ns: u64,
        blocked_ns: u64,
    },
    /// Every chunk of the heap at the event's time, from a walk of the
    /// allocator's records (see `crate::walk`). Shared, because it can hold
    /// millions of chunks and events are cloned on their way.
    HeapWalk(Arc<HeapWalk>),
    /// The program allocated a block of its own pool (an arena or pool
    /// allocator of its own), and said so through the annotation API. Such
    /// blocks usually lie inside blocks it got from malloc.
    PoolAlloc {
        pool: Arc<str>,
        addr: u64,
        size: u64,
        stack: StackId,
    },
    /// The program freed a block of its own pool.
    PoolFree {
        pool: Arc<str>,
        addr: u64,
    },
    /// A round of idle page tracking over `[start, end)` (access heat), stamped
    /// when it looked. The pages of `tracked` were watched since the round
    /// before, and those of `accessed` among them were read or written in that
    /// time. Nothing is known of the other pages of the range: not in RAM,
    /// shared with another process (whose accesses would count as well), or not
    /// watched long enough yet. Both lists are sorted and disjoint.
    Accesses(Box<AccessRound>),
    /// Which pages of `[start, end)` in RAM share their frame with other
    /// mappings (the copy-on-write view): runs of pages with the number of
    /// mappings of their frames, a [`crate::pages::Sharers`] code. Pages of the
    /// range outside the runs are not in RAM.
    Sharing {
        start: u64,
        end: u64,
        runs: Vec<(u64, u64, u8)>,
    },
    /// The target has a new child process with an address space of its
    /// own: a fork, which starts as a copy of the target's, or a program it
    /// spawned (`vfork`, `posix_spawn`), once that program executes. eBPF
    /// stamps it when it happens; /proc snapshots when the child is first seen,
    /// and they also report the children that existed before memlive attached.
    /// `name` is the child's name when it was seen.
    Fork {
        child: u32,
        name: Arc<str>,
    },
    /// The target executed a new program, named `name` (its new command
    /// name), which starts a new epoch: the old program's memory is gone
    /// (eBPF reports that as the removal of the whole address space, before
    /// this event), and whatever comes after belongs to the new one. eBPF
    /// stamps it when it happens; /proc snapshots when they first see the
    /// new program.
    Exec {
        name: Arc<str>,
    },
    /// The contents of a range of memory, copied at a mark the user set
    /// with `X` while the program's threads were stopped, stamped when they
    /// stopped. Shared, because it holds up to
    /// [`crate::contents::MAX_CAPTURE_BYTES`] and events are cloned on their
    /// way. In a recording the stream keeps only its description, and the bytes
    /// lie in a chunk of their own.
    Contents(Arc<Capture>),
    /// The leak scan at the program's exit: its memory was copied, or why it
    /// was not, stamped when its threads stopped; then, at the same time or
    /// later, what the copy held. Shared, since it carries the copy until it
    /// is looked through (see [`crate::leaks`]).
    ExitScan(Arc<ExitScan>),
    /// `events` events are missing here, of the time from this one's to
    /// `until_ns`: the recording is damaged there. Nothing collects this: the
    /// reader of a damaged recording puts it where they were, and a recording
    /// made of that one keeps it. What the missing events did is unknown to
    /// the model until a snapshot made with them takes its place (see
    /// [`crate::Ledger::in_gap`]).
    Gap {
        until_ns: u64,
        events: u64,
    },
    /// From here on, memlive leaves out blocks smaller than `min_size` bytes, as it
    /// was asked to (`--min-alloc`). The program has more blocks than are told then,
    /// and one of them may lie wherever no block is known. It comes right after the
    /// [`Body::HeapTraced`] that it belongs to.
    SmallBlocksLeftOut {
        min_size: u64,
    },
}

impl Body {
    /// A mapping found in /proc, with no call stack.
    pub fn map(vma: Vma) -> Body {
        Body::Map { vma: Box::new(vma), stack: NO_STACK }
    }

    /// A removal found in /proc (or made by no particular call, as when the
    /// program executes another), with no call stack.
    pub fn unmap(start: u64, len: u64) -> Body {
        Body::Unmap { start, len, stack: NO_STACK }
    }

    /// Pages discarded, with no call stack known.
    pub fn discard(start: u64, len: u64) -> Body {
        Body::Discard { start, len, stack: NO_STACK }
    }

    /// The call stack of the system call that made this change of the
    /// address space, if it is one and the stack is known.
    pub fn call_stack(&self) -> Option<StackId> {
        match self {
            Body::Map { stack, .. }
            | Body::Unmap { stack, .. }
            | Body::Protect { stack, .. }
            | Body::Remap { stack, .. }
            | Body::Discard { stack, .. } => Some(*stack).filter(|&s| s != NO_STACK),
            _ => None,
        }
    }

    /// The address range this event changes, if it changes one. Used to
    /// notice when something happens to a watched cell.
    pub fn range(&self) -> Option<(u64, u64)> {
        match self {
            Body::Map { vma: v, .. } => Some((v.start, v.end)),
            Body::Unmap { start, len, .. } => Some((*start, start.saturating_add(*len))),
            Body::PageRuns { start, end, .. } => Some((*start, *end)),
            Body::Protect { start, len, .. } | Body::Discard { start, len, .. } => {
                Some((*start, start.saturating_add(*len)))
            }
            Body::Alloc { addr, size, .. } | Body::PoolAlloc { addr, size, .. } => {
                Some((*addr, addr.saturating_add((*size).max(1))))
            }
            Body::PoolFree { addr, .. } => Some((*addr, addr.saturating_add(1))),
            Body::Free { addr, size, .. } => Some((*addr, addr.saturating_add(size.unwrap_or(1).max(1)))),
            Body::Realloc { old, new, size, .. } => {
                let (a, b) = if *old == 0 {
                    (*new, *new)
                } else if *new == 0 {
                    (*old, *old)
                } else {
                    (*old, *new)
                };
                Some((a.min(b), a.max(b).saturating_add((*size).max(1))))
            }
            Body::Remap { old_start, old_len, new_start, new_len, .. } => Some((
                (*old_start).min(*new_start),
                old_start.saturating_add(*old_len).max(new_start.saturating_add(*new_len)),
            )),
            _ => None,
        }
    }
}

impl Body {
    /// The address ranges this event changes, exactly: unlike
    /// [`Body::range`], a moved mapping gives its old and its new place, not
    /// everything in between.
    pub fn ranges(&self) -> Vec<(u64, u64)> {
        match self {
            Body::Remap { old_start, old_len, new_start, new_len, .. } => {
                vec![(*old_start, old_start.saturating_add(*old_len)), (*new_start, new_start.saturating_add(*new_len))]
            }
            other => other.range().into_iter().collect(),
        }
    }

    /// Whether this event changes which mappings exist or their permissions.
    pub fn changes_vmas(&self) -> bool {
        matches!(self, Body::Map { .. } | Body::Unmap { .. } | Body::Protect { .. } | Body::Remap { .. })
    }

    /// Whether this event removes something. On equal timestamps, removals
    /// are ordered first.
    pub fn is_removal(&self) -> bool {
        matches!(
            self,
            Body::Unmap { .. }
                | Body::Discard { .. }
                | Body::ThreadExit { .. }
                | Body::Free { .. }
                | Body::PoolFree { .. }
        )
    }
}

impl Event {
    pub fn new(ts_ns: u64, src: Source, body: Body) -> Event {
        Event { ts_ns, tid: 0, src, body }
    }

    /// A collector's message at `ts_ns` (see [`Body::Warning`]).
    pub fn warning(ts_ns: u64, from: Collector, text: impl Into<Arc<str>>) -> Event {
        let mut text = text.into();
        if let std::borrow::Cow::Owned(plain) = crate::text::without_error_numbers(&text) {
            text = plain.into();
        }
        Event::new(ts_ns, from.source(), Body::Warning { from, text })
    }
}

/// How many messages each stage of the pipeline (collectors, sequencer,
/// recorder, interface) holds at its input before senders wait. A stage
/// that falls behind thus slows down the ones before it, back to the
/// collectors, instead of letting events pile up in memory: the preload
/// agent's reader then stops emptying the rings, and the program's threads
/// wait for room. Collectors cap their batches at [`MAX_BATCH`] events (80
/// bytes each), so each stage holds at most about 10 MiB waiting.
pub const PIPELINE_DEPTH: usize = 16;

/// Most events a collector puts in one message.
pub const MAX_BATCH: usize = 8192;

/// A channel between two stages of the pipeline (see [`PIPELINE_DEPTH`]).
pub fn pipeline() -> (std::sync::mpsc::SyncSender<Message>, std::sync::mpsc::Receiver<Message>) {
    std::sync::mpsc::sync_channel(PIPELINE_DEPTH)
}

/// How a warning that a mark asked for was not set starts (memlive serve
/// sends one when it cannot take a viewer's mark), so that the interface
/// knows the mark will not come, as [`crate::contents::NOT_KEPT`] says for
/// a copy of memory contents.
pub const MARK_NOT_SET: &str = "mark not set";

/// How a viewer's warning ends that says that its connection to `memlive serve`
/// is gone: the program may go on, but the view of it is no longer live, which
/// the interface then shows.
pub const NOTHING_MORE: &str = "nothing more will come";

/// What a collector sends to the viewer.
#[derive(Clone, Debug, PartialEq)]
pub enum Message {
    Events(Vec<Event>),
    /// Something about memlive's own pipeline, not about the program, that
    /// cannot go into the recording: the recorder's failures, the answer to a
    /// capture refused. Shown to the user, never silently dropped. A
    /// collector's warning about the program is an event instead
    /// ([`Body::Warning`]), so that the recording keeps it.
    Warning(String),
    /// From a recorder whose writer keeps no model: a keyframe is wanted from
    /// whoever applies the events, covering at least this many of them, which
    /// it has applied when it reads this.
    KeyframeWanted(u64),
}

impl Message {
    /// A collector's message at `ts_ns`, as an event (see [`Body::Warning`]).
    pub fn warning(ts_ns: u64, from: Collector, text: impl Into<Arc<str>>) -> Message {
        Message::Events(vec![Event::warning(ts_ns, from, text)])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A body larger than the others makes every event larger: such a body
    /// is boxed (see [`Event`]).
    #[test]
    fn an_event_takes_64_bytes() {
        assert_eq!(size_of::<Event>(), 64);
    }

    /// Statuses as `wait` and the kernel give them, and their words.
    #[test]
    fn exit_statuses_are_read_and_told() {
        let exited = ExitInfo::from_wait_status(3 << 8);
        assert_eq!((exited.code, exited.signal, exited.core_dumped), (Some(3), None, false));
        assert_eq!((exited.describe(), exited.sentence()), ("exited with code 3".into(), "exited with code 3".into()));
        let segv = ExitInfo::from_wait_status(11 | 0x80);
        assert_eq!((segv.code, segv.signal, segv.core_dumped), (None, Some(11), true));
        assert_eq!(segv.describe(), "killed by SIGSEGV (11), core dumped");
        assert_eq!(segv.sentence(), "was killed by SIGSEGV (11), core dumped");
        let oom = ExitInfo { oom_killed: true, ..ExitInfo::from_wait_status(9) };
        assert_eq!(oom.describe(), "killed by the out-of-memory killer (SIGKILL)");
        assert!(!ExitInfo::from_wait_status(0x137f).known(), "stopped by SIGSTOP: not an end");
        assert_eq!(ExitInfo::default().sentence(), "ended (memlive does not know how)");
        assert_eq!(
            (signal_name(1), signal_name(31), signal_name(0), signal_name(64)),
            ("SIGHUP", "SIGSYS", "signal", "signal")
        );
    }
}
