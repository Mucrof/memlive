//! The in-memory model of one target process, built only by applying events.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::event::{Body, Counters, Event, ExitInfo, VmaUsage};
use crate::pages::{PageRun, Residency};
use crate::vma::Vma;

/// How many structural events (maps, unmaps, thread changes) the model keeps
/// for the Events tab. Older entries are dropped; recording is the durable
/// history.
pub const EVENT_LOG_CAPACITY: usize = 10_000;

/// How many log entries a serialized model (a keyframe) keeps.
pub const KEYFRAME_LOG: usize = 500;

mod trimmed_log {
    use std::collections::VecDeque;

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use super::KEYFRAME_LOG;
    use crate::event::Event;

    pub fn serialize<S: Serializer>(log: &VecDeque<Event>, s: S) -> Result<S::Ok, S::Error> {
        let skip = log.len().saturating_sub(KEYFRAME_LOG);
        let tail: Vec<&Event> = log.iter().skip(skip).collect();
        tail.serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<VecDeque<Event>, D::Error> {
        Ok(Vec::<Event>::deserialize(d)?.into())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreadInfo {
    pub tid: u32,
    pub name: Arc<str>,
    pub first_seen_ns: u64,
}

/// The model serializes completely, so that recordings can store it as a
/// keyframe and replay can start from there instead of from the beginning.
/// Only the event log is shortened, to its last [`KEYFRAME_LOG`] entries,
/// because a keyframe is written every few seconds.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Model {
    vmas: BTreeMap<u64, Vma>,
    usage: HashMap<u64, VmaUsage>,
    /// When each mapping (keyed by start) first appeared. A residency scan
    /// that started earlier must not be applied to it.
    born: HashMap<u64, u64>,
    residency: Residency,
    /// Time of the most recent residency scan.
    last_scan_ns: Option<u64>,
    threads: BTreeMap<u32, ThreadInfo>,
    counters: Counters,
    mapped_bytes: u64,
    exited: Option<ExitInfo>,
    #[serde(with = "trimmed_log")]
    log: VecDeque<Event>,
    last_ts_ns: u64,
    generation: u64,
    applied: u64,
}

impl Model {
    pub fn apply(&mut self, event: Event) {
        self.last_ts_ns = self.last_ts_ns.max(event.ts_ns);
        self.generation += 1;
        self.applied += 1;
        let keep_in_log = match &event.body {
            Body::Map(vma) => {
                self.insert(vma.clone(), event.ts_ns);
                true
            }
            Body::Unmap { start, len } => {
                self.remove_range(*start, start.saturating_add(*len));
                true
            }
            Body::PageRuns { start, end, runs } => {
                self.apply_scan(event.ts_ns, *start, *end, runs);
                false
            }
            Body::Usage(sample) => {
                self.usage = sample.iter().map(|u| (u.start, *u)).collect();
                false
            }
            Body::Counters(c) => {
                self.counters = *c;
                false
            }
            Body::ThreadStart { tid, name } => {
                self.threads.insert(*tid, ThreadInfo { tid: *tid, name: name.clone(), first_seen_ns: event.ts_ns });
                true
            }
            Body::ThreadExit { tid } => {
                self.threads.remove(tid);
                true
            }
            Body::ThreadRename { tid, name } => {
                if let Some(t) = self.threads.get_mut(tid) {
                    t.name = name.clone();
                }
                true
            }
            Body::Exit(info) => {
                self.exited = Some(*info);
                true
            }
            Body::Mark { .. } => true,
        };
        if keep_in_log {
            if self.log.len() == EVENT_LOG_CAPACITY {
                self.log.pop_front();
            }
            self.log.push_back(event);
        }
    }

    /// Inserts a mapping, replacing whatever overlapped it (MAP_FIXED semantics).
    fn insert(&mut self, vma: Vma, ts_ns: u64) {
        if vma.is_empty() {
            return;
        }
        self.remove_range(vma.start, vma.end);
        self.mapped_bytes += vma.len();
        self.born.insert(vma.start, ts_ns);
        self.vmas.insert(vma.start, vma);
    }

    /// Applies a residency scan of `[start, end)` taken at `ts_ns`, but only
    /// to mappings that already existed when the scan started. A mapping
    /// created later may reuse the addresses of one that was scanned, and
    /// must not inherit its pages.
    fn apply_scan(&mut self, ts_ns: u64, start: u64, end: u64, runs: &[PageRun]) {
        self.last_scan_ns = Some(self.last_scan_ns.map_or(ts_ns, |t| t.max(ts_ns)));
        let pieces: Vec<(u64, u64)> = self
            .overlapping(start, end)
            .filter(|v| self.born.get(&v.start).is_none_or(|&b| b <= ts_ns))
            .map(|v| (v.start.max(start), v.end.min(end)))
            .collect();
        for (s, e) in pieces {
            // Runs are sorted and disjoint: find the ones inside this piece.
            let first = runs.partition_point(|r| r.end <= s);
            let last = first + runs[first..].partition_point(|r| r.start < e);
            self.residency.apply_scan(s, e, &runs[first..last]);
        }
    }

    /// Unmaps `[start, end)`, splitting mappings that straddle the boundaries.
    fn remove_range(&mut self, start: u64, end: u64) {
        if start >= end {
            return;
        }
        let keys: Vec<u64> = self.overlapping(start, end).map(|v| v.start).collect();
        for key in keys {
            let Some(v) = self.vmas.remove(&key) else { continue };
            self.usage.remove(&key);
            let born = self.born.remove(&key).unwrap_or(0);
            self.mapped_bytes -= v.len();
            for piece in [v.clipped(v.start, start), v.clipped(end, v.end)].into_iter().flatten() {
                self.mapped_bytes += piece.len();
                self.born.insert(piece.start, born);
                self.vmas.insert(piece.start, piece);
            }
        }
        self.residency.clear(start, end);
    }

    /// All mappings in address order.
    pub fn vmas(&self) -> impl DoubleEndedIterator<Item = &Vma> {
        self.vmas.values()
    }

    pub fn vma_count(&self) -> usize {
        self.vmas.len()
    }

    /// Mappings that intersect `[start, end)`, in address order.
    pub fn overlapping(&self, start: u64, end: u64) -> impl Iterator<Item = &Vma> {
        // Mappings never overlap each other, so at most one mapping that
        // starts before `start` can reach into the range: the last one.
        let before = self.vmas.range(..start).next_back().map(|(_, v)| v).filter(|v| v.end > start);
        let inside = self.vmas.range(start..end.max(start)).map(|(_, v)| v);
        before.into_iter().chain(inside)
    }

    pub fn vma_at(&self, addr: u64) -> Option<&Vma> {
        self.vmas.range(..=addr).next_back().map(|(_, v)| v).filter(|v| v.contains(addr))
    }

    /// First mapping that starts strictly after `addr`.
    pub fn next_vma(&self, addr: u64) -> Option<&Vma> {
        self.vmas.range(addr.saturating_add(1)..).next().map(|(_, v)| v)
    }

    /// Last mapping that starts strictly before `addr`.
    pub fn prev_vma(&self, addr: u64) -> Option<&Vma> {
        self.vmas.range(..addr).next_back().map(|(_, v)| v)
    }

    pub fn first_vma(&self) -> Option<&Vma> {
        self.vmas.values().next()
    }

    /// Usage numbers of `vma`, if the latest smaps sample covered exactly this
    /// mapping. (After a split the numbers would no longer be accurate.)
    pub fn usage(&self, vma: &Vma) -> Option<&VmaUsage> {
        self.usage.get(&vma.start).filter(|u| u.end == vma.end)
    }

    pub fn has_usage(&self) -> bool {
        !self.usage.is_empty()
    }

    /// Page residency of the whole address space.
    pub fn residency(&self) -> &Residency {
        &self.residency
    }

    /// Time of the most recent residency scan, if any has arrived.
    pub fn last_scan_ns(&self) -> Option<u64> {
        self.last_scan_ns
    }

    pub fn threads(&self) -> &BTreeMap<u32, ThreadInfo> {
        &self.threads
    }

    pub fn counters(&self) -> &Counters {
        &self.counters
    }

    /// Sum of all mapping sizes (what `ps` calls VSZ).
    pub fn mapped_bytes(&self) -> u64 {
        self.mapped_bytes
    }

    /// `Some` once the target is gone.
    pub fn exited(&self) -> Option<ExitInfo> {
        self.exited
    }

    pub fn event_log(&self) -> &VecDeque<Event> {
        &self.log
    }

    pub fn last_ts_ns(&self) -> u64 {
        self.last_ts_ns
    }

    /// Increases on every applied event; the UI redraws when it changes.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Number of events applied so far. A recording's position is the number
    /// of events applied, so this is how replay knows where a model stands.
    pub fn events_applied(&self) -> u64 {
        self.applied
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::Source;
    use crate::vma::{Perms, VmaKind};

    fn file_vma(start: u64, end: u64, offset: u64) -> Vma {
        Vma {
            start,
            end,
            perms: Perms::parse("r--p").unwrap(),
            offset,
            dev: (8, 1),
            inode: 77,
            name: Some("/lib/x.so".into()),
            kind: VmaKind::ReadOnly,
        }
    }

    fn ev(body: Body) -> Event {
        Event::new(10, Source::ProcPoll, body)
    }

    #[test]
    fn unmap_splits_straddling_mappings() {
        let mut m = Model::default();
        m.apply(ev(Body::Map(file_vma(0x1000, 0x9000, 0))));
        m.apply(ev(Body::Unmap { start: 0x3000, len: 0x2000 }));
        let got: Vec<_> = m.vmas().map(|v| (v.start, v.end, v.offset)).collect();
        assert_eq!(got, vec![(0x1000, 0x3000, 0), (0x5000, 0x9000, 0x4000)]);
        assert_eq!(m.mapped_bytes(), 0x6000);
    }

    #[test]
    fn map_replaces_overlap_like_map_fixed() {
        let mut m = Model::default();
        m.apply(ev(Body::Map(file_vma(0x1000, 0x9000, 0))));
        let mut anon = file_vma(0x2000, 0x4000, 0);
        anon.inode = 0;
        anon.name = None;
        anon.kind = VmaKind::Anon;
        m.apply(ev(Body::Map(anon)));
        let got: Vec<_> = m.vmas().map(|v| (v.start, v.end, v.kind)).collect();
        assert_eq!(
            got,
            vec![
                (0x1000, 0x2000, VmaKind::ReadOnly),
                (0x2000, 0x4000, VmaKind::Anon),
                (0x4000, 0x9000, VmaKind::ReadOnly),
            ]
        );
        assert_eq!(m.mapped_bytes(), 0x8000);
    }

    #[test]
    fn lookups_respect_boundaries() {
        let mut m = Model::default();
        m.apply(ev(Body::Map(file_vma(0x1000, 0x2000, 0))));
        m.apply(ev(Body::Map(file_vma(0x5000, 0x6000, 0))));
        assert_eq!(m.vma_at(0x1fff).map(|v| v.start), Some(0x1000));
        assert!(m.vma_at(0x2000).is_none());
        assert_eq!(m.next_vma(0x1000).map(|v| v.start), Some(0x5000));
        assert_eq!(m.prev_vma(0x5000).map(|v| v.start), Some(0x1000));
        let hits: Vec<_> = m.overlapping(0x1800, 0x5001).map(|v| v.start).collect();
        assert_eq!(hits, vec![0x1000, 0x5000]);
        assert_eq!(m.overlapping(0x2000, 0x5000).count(), 0);
    }

    #[test]
    fn usage_is_dropped_when_mapping_changes() {
        let mut m = Model::default();
        m.apply(ev(Body::Map(file_vma(0x1000, 0x3000, 0))));
        m.apply(ev(Body::Usage(vec![VmaUsage { start: 0x1000, end: 0x3000, rss: 4096, ..Default::default() }])));
        assert_eq!(m.usage(m.vma_at(0x1000).unwrap()).map(|u| u.rss), Some(4096));
        m.apply(ev(Body::Unmap { start: 0x2000, len: 0x1000 }));
        assert!(m.usage(m.vma_at(0x1000).unwrap()).is_none());
    }

    #[test]
    fn scans_apply_only_to_mappings_older_than_the_scan() {
        use crate::pages::{PageFlags, PageRun};
        let mut m = Model::default();
        m.apply(Event::new(10, Source::ProcPoll, Body::Map(file_vma(0x1000, 0x3000, 0))));
        m.apply(Event::new(30, Source::ProcPoll, Body::Map(file_vma(0x5000, 0x6000, 0))));
        let runs = vec![PageRun { start: 0x1000, end: 0x6000, flags: PageFlags(PageFlags::PRESENT) }];
        // Taken at t=20: the second mapping did not exist yet.
        m.apply(Event::new(20, Source::ProcPoll, Body::PageRuns { start: 0, end: 0x10000, runs }));
        assert_eq!(m.residency().counts(0x1000, 0x3000).present, 2);
        assert_eq!(m.residency().page(0x5000), None);
        // Unmapping forgets the pages.
        m.apply(ev(Body::Unmap { start: 0x1000, len: 0x1000 }));
        assert_eq!(m.residency().page(0x1000), None);
        assert!(m.residency().page(0x2000).is_some());
    }

    #[test]
    fn threads_and_exit_are_tracked() {
        let mut m = Model::default();
        m.apply(ev(Body::ThreadStart { tid: 5, name: "a".into() }));
        m.apply(ev(Body::ThreadRename { tid: 5, name: "b".into() }));
        assert_eq!(&*m.threads()[&5].name, "b");
        m.apply(ev(Body::ThreadExit { tid: 5 }));
        assert!(m.threads().is_empty());
        m.apply(ev(Body::Exit(ExitInfo { code: Some(3), signal: None })));
        assert_eq!(m.exited().and_then(|e| e.code), Some(3));
        assert_eq!(m.event_log().len(), 4);
    }
}
