//! The event schema shared by every collector, the model and (later) the
//! recorder. It grows as mviewer learns to collect more.

use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::pages::PageRun;
use crate::vma::Vma;

/// One observation about the target.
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

/// Which collector produced an event.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Source {
    /// Diff of two `/proc/<pid>/maps` (or task list) snapshots.
    ProcPoll,
    /// A page-table scan through /proc/<pid>/pagemap.
    PageScan,
    /// The launcher, for process start and exit.
    Launcher,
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

/// How the target ended. Both fields are `None` when mviewer attached to a
/// process that is not its child, because only the parent can collect the
/// exit status.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitInfo {
    /// Exit code passed to `exit()`, if the process exited normally.
    pub code: Option<i32>,
    /// Number of the signal that killed the process, if it was killed.
    pub signal: Option<i32>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Body {
    /// A mapping appeared. Anything already mapped in its range is replaced,
    /// which matches the kernel's `MAP_FIXED` semantics.
    Map(Vma),
    /// `[start, start + len)` is no longer mapped. Partially covered mappings
    /// are split, exactly as `munmap` does.
    Unmap {
        start: u64,
        len: u64,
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
    Counters(Counters),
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
}

impl Body {
    /// The address range this event changes, if it changes one. Used to
    /// notice when something happens to a watched cell.
    pub fn range(&self) -> Option<(u64, u64)> {
        match self {
            Body::Map(v) => Some((v.start, v.end)),
            Body::Unmap { start, len } => Some((*start, start.saturating_add(*len))),
            Body::PageRuns { start, end, .. } => Some((*start, *end)),
            _ => None,
        }
    }
}

impl Event {
    pub fn new(ts_ns: u64, src: Source, body: Body) -> Event {
        Event { ts_ns, tid: 0, src, body }
    }
}

/// What a collector sends to the viewer.
#[derive(Clone, Debug, PartialEq)]
pub enum Message {
    Events(Vec<Event>),
    /// Something went wrong but collection continues (for example, a
    /// transient permission error after the target executed a setuid
    /// program). Shown to the user, never silently dropped.
    Warning(String),
}
