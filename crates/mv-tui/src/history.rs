//! Time: the timeline, looking at the past, and watching a cell.
//!
//! A live session normally shows the model as it is now. With a recording
//! running (by default a temporary one, "live DVR"), the user can stop
//! following the present and look at any earlier moment, while collection and
//! recording continue underneath. A replayed recording is the same thing
//! without a present to return to.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::path::PathBuf;
use std::sync::Arc;

use mv_core::{Body, Event, Model};
use mv_format::RecordingStats;

/// What the interface shows.
#[derive(Debug)]
pub enum Mode {
    /// The present, updated as events arrive.
    Live,
    /// A copy of the present taken when the user paused, in sessions without
    /// a recording (there is no past to move through).
    Frozen(Box<Model>),
    /// A moment of the recording, reconstructed by the player.
    History { playing: bool, speed: f64 },
}

/// The recording being written, for the timeline title.
#[derive(Clone, Debug)]
pub struct RecordingInfo {
    pub path: PathBuf,
    pub stats: Arc<RecordingStats>,
    /// False for the temporary recording behind live rewind, which is
    /// deleted when mviewer exits.
    pub kept: bool,
}

/// What the timeline draws: RSS over time, the marks, and the programs
/// the target executed.
#[derive(Debug, Default)]
pub struct Timeline {
    /// `(time, RSS)` samples from the counters events.
    pub samples: Vec<(u64, u64)>,
    pub marks: Vec<(u64, Arc<str>)>,
    /// Each exec of a new program: an epoch, with the program's name.
    pub execs: Vec<(u64, Arc<str>)>,
    pub start: Option<u64>,
    pub end: u64,
}

/// Keep the sample list bounded; halving it keeps the shape of the curve.
const MAX_SAMPLES: usize = 8192;

impl Timeline {
    pub fn observe(&mut self, e: &Event) {
        self.start.get_or_insert(e.ts_ns);
        self.end = self.end.max(e.ts_ns);
        match &e.body {
            Body::Counters(c) => {
                self.samples.push((e.ts_ns, c.rss));
                if self.samples.len() > MAX_SAMPLES {
                    self.samples = self.samples.iter().step_by(2).copied().collect();
                }
            }
            Body::Mark { label } => self.marks.push((e.ts_ns, label.clone())),
            // Reported by eBPF and again by /proc (see `Model::execs`).
            Body::Exec { name }
                if !self.execs.last().is_some_and(|(t, n)| n == name && e.ts_ns.abs_diff(*t) < 2_000_000_000) =>
            {
                self.execs.push((e.ts_ns, name.clone()))
            }
            _ => {}
        }
    }

    /// Seconds from the start of the session to `t`.
    pub fn rel(&self, t: u64) -> f64 {
        t.saturating_sub(self.start.unwrap_or(t)) as f64 / 1e9
    }

    /// First mark or exec after `t`, wrapping around to the first, with
    /// what it is ("mark 2", "exec ls").
    pub fn next_mark(&self, t: u64) -> Option<(u64, String)> {
        let mut all: Vec<(u64, String)> = self.marks.iter().map(|(t, l)| (*t, l.to_string())).collect();
        all.extend(self.execs.iter().map(|(t, n)| (*t, format!("exec {n}"))));
        all.sort();
        all.iter().find(|(m, _)| *m > t).or_else(|| all.first()).cloned()
    }
}

/// A cell whose changes stop playback ("a data breakpoint in time") or are
/// announced in live mode.
#[derive(Clone, Debug)]
pub struct Watch {
    pub addr: u64,
    pub len: u64,
    pub signature: u64,
    /// Times the cell changed while being watched.
    pub hits: u32,
}

impl Watch {
    pub fn new(model: &Model, addr: u64, len: u64) -> Watch {
        Watch { addr, len, signature: cell_signature(model, addr, len), hits: 0 }
    }

    /// Whether `event` touches the watched range.
    pub fn touches(&self, event: &Event) -> bool {
        event.body.ranges().iter().any(|&(s, e)| s < self.addr + self.len && e > self.addr)
    }

    /// Re-reads the cell after `event`; returns true if it changed.
    pub fn check(&mut self, model: &Model, event: &Event) -> bool {
        if !self.touches(event) {
            return false;
        }
        let sig = cell_signature(model, self.addr, self.len);
        if sig == self.signature {
            return false;
        }
        self.signature = sig;
        self.hits += 1;
        true
    }
}

/// Everything visible about a cell, condensed into a number: which
/// mappings cover it, with which permissions, the state of its pages, and
/// while allocations are traced, its blocks. Every allocation or free in
/// the cell changes the bytes it has allocated or known to be free.
pub fn cell_signature(model: &Model, addr: u64, len: u64) -> u64 {
    let mut h = DefaultHasher::new();
    for v in model.overlapping(addr, addr + len) {
        (v.start, v.end, v.perms, v.name.as_deref()).hash(&mut h);
    }
    let c = model.residency().counts(addr, addr + len);
    (c.known, c.present, c.swapped, c.zero, c.huge, c.file).hash(&mut h);
    if model.heap().since_ns.is_some() {
        let s = model.heap().summary(addr, addr + len);
        (s.allocated, s.count, s.known_free).hash(&mut h);
    }
    h.finish()
}

/// One-line description of an event, for status messages.
pub fn describe(e: &Event) -> String {
    match &e.body {
        Body::Map(v) => format!("mapped {:#x}-{:#x} {} {}", v.start, v.end, v.perms, v.display_name()),
        Body::Unmap { start, len } => format!("unmapped {:#x}-{:#x}", start, start + len),
        Body::PageRuns { .. } => "page residency changed".to_string(),
        Body::Mark { label } => format!("mark {label}"),
        Body::Fork { child, name } => format!("started child process {child} ({name})"),
        Body::Exec { name } => format!("executed {name}"),
        Body::Alloc { addr, size, .. } => format!("thread {} allocated {size} bytes at {addr:#x}", e.tid),
        Body::Free { addr, .. } => format!("thread {} freed the block at {addr:#x}", e.tid),
        Body::Realloc { old, new, size, .. } => {
            format!("thread {} reallocated {old:#x} to {size} bytes at {new:#x}", e.tid)
        }
        other => format!("{other:?}").chars().take(60).collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mv_core::vma::classify;
    use mv_core::{Perms, Source, Vma};

    #[test]
    fn a_watched_cell_changes_when_a_block_is_allocated_or_freed_in_it() {
        let mut model = Model::default();
        let perms = Perms::parse("rw-p").unwrap();
        let vma = Vma {
            start: 0x10000,
            end: 0x20000,
            perms,
            offset: 0,
            dev: (0, 0),
            inode: 0,
            name: None,
            kind: classify(perms, 0, None),
        };
        let ev = |ts, body| Event { ts_ns: ts, tid: 7, src: Source::Agent, body };
        model.apply(ev(1, Body::Map(vma)));
        model.apply(ev(2, Body::HeapTraced { from_start: true }));
        let mut watch = Watch::new(&model, 0x10000, 0x1000);
        for (ts, body) in
            [(3, Body::Alloc { addr: 0x10100, size: 64, stack: 0 }), (4, Body::Free { addr: 0x10100, size: None })]
        {
            let e = ev(ts, body);
            model.apply(e.clone());
            assert!(watch.check(&model, &e), "{} changes the cell", describe(&e));
        }
        assert_eq!(watch.hits, 2);
        // A block elsewhere does not.
        let e = ev(5, Body::Alloc { addr: 0x18000, size: 64, stack: 0 });
        model.apply(e.clone());
        assert!(!watch.check(&model, &e));
    }
}
