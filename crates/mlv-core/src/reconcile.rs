//! Turning successive snapshots into events.
//!
//! Polled sources (the polling collector, and the periodic reconciliation that
//! backs up eBPF) observe *state*, while the model consumes *events*. These
//! functions bridge the two so that the rest of the pipeline only ever sees
//! events, whatever the source.

use std::collections::BTreeMap;
use std::sync::Arc;

use std::collections::VecDeque;

use crate::event::{Body, Event, PendingCall, PendingChange, Source, VmaSnapshot};
use crate::heap::NO_STACK;
use crate::model::Model;
use crate::pages::RangeSet;
use crate::vma::{Perms, Vma};

/// Diffs two snapshots of the mapping list, each sorted by start address.
///
/// Every mapping that is not present unchanged in `new` produces an `Unmap`,
/// every mapping of `new` that was not present unchanged in `old` produces a
/// `Map`. All removals come before all additions, so applying the result in
/// order to a model holding `old` yields exactly `new`, including when the
/// kernel merged, split or re-protected mappings between the snapshots. This
/// is also the order the effect-timestamp rule prescribes for events that share
/// a timestamp.
pub fn diff_vmas(old: &[Vma], new: &[Vma]) -> Vec<Body> {
    let mut removed = Vec::new();
    let mut added = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < old.len() || j < new.len() {
        match (old.get(i), new.get(j)) {
            (Some(o), Some(n)) if o.same_mapping(n) => {
                i += 1;
                j += 1;
            }
            (Some(o), Some(n)) if o.start < n.start => {
                removed.push(o);
                i += 1;
            }
            (Some(o), Some(n)) if n.start < o.start => {
                added.push(n);
                j += 1;
            }
            (Some(o), Some(n)) => {
                // Same start, different mapping (resized, re-protected, replaced).
                removed.push(o);
                added.push(n);
                i += 1;
                j += 1;
            }
            (Some(o), None) => {
                removed.push(o);
                i += 1;
            }
            (None, Some(n)) => {
                added.push(n);
                j += 1;
            }
            (None, None) => unreachable!(),
        }
    }
    removed
        .into_iter()
        .map(|v| Body::unmap(v.start, v.len()))
        .chain(added.into_iter().map(|v| Body::map(v.clone())))
        .collect()
}

/// Diffs two snapshots of the thread list (`tid -> name`).
pub fn diff_threads(old: &BTreeMap<u32, Arc<str>>, new: &BTreeMap<u32, Arc<str>>) -> Vec<Body> {
    let mut out = Vec::new();
    for tid in old.keys() {
        if !new.contains_key(tid) {
            out.push(Body::ThreadExit { tid: *tid });
        }
    }
    for (tid, name) in new {
        match old.get(tid) {
            None => out.push(Body::ThreadStart { tid: *tid, name: name.clone() }),
            Some(old_name) if old_name != name => out.push(Body::ThreadRename { tid: *tid, name: name.clone() }),
            Some(_) => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{Event, Source};
    use crate::model::Model;
    use crate::vma::{Perms, VmaKind};

    fn vma(start: u64, end: u64, perms: &str) -> Vma {
        let perms = Perms::parse(perms).unwrap();
        Vma {
            start,
            end,
            perms,
            offset: 0,
            dev: (0, 0),
            inode: 0,
            name: None,
            kind: crate::vma::classify(perms, 0, None),
        }
    }

    fn apply_all(model: &mut Model, bodies: Vec<Body>) {
        for b in bodies {
            model.apply(Event::new(1, Source::ProcPoll, b));
        }
    }

    #[test]
    fn identical_snapshots_produce_nothing() {
        let s = vec![vma(0x1000, 0x2000, "rw-p"), vma(0x5000, 0x9000, "r--p")];
        assert!(diff_vmas(&s, &s).is_empty());
    }

    #[test]
    fn diff_replays_split_merge_and_reprotect() {
        let old = vec![vma(0x1000, 0x9000, "rw-p"), vma(0x10000, 0x12000, "rw-p")];
        // mprotect split the first mapping in three; the second one grew.
        let new = vec![
            vma(0x1000, 0x3000, "rw-p"),
            vma(0x3000, 0x4000, "---p"),
            vma(0x4000, 0x9000, "rw-p"),
            vma(0x10000, 0x14000, "rw-p"),
            vma(0x20000, 0x21000, "r-xp"),
        ];
        let mut model = Model::default();
        apply_all(&mut model, diff_vmas(&[], &old));
        let bodies = diff_vmas(&old, &new);
        // Removals first.
        let first_map = bodies.iter().position(|b| matches!(b, Body::Map { .. })).unwrap();
        assert!(bodies[first_map..].iter().all(|b| matches!(b, Body::Map { .. })));
        apply_all(&mut model, bodies);
        let got: Vec<_> = model.vmas().map(|v| (v.start, v.end, v.perms)).collect();
        let want: Vec<_> = new.iter().map(|v| (v.start, v.end, v.perms)).collect();
        assert_eq!(got, want);
        assert!(model.vmas().all(|v| v.kind != VmaKind::Code || v.perms.exec));
    }

    #[test]
    fn thread_diff_reports_start_exit_rename() {
        let old: BTreeMap<u32, Arc<str>> = [(1, "main".into()), (2, "worker".into())].into();
        let new: BTreeMap<u32, Arc<str>> = [(1, "game".into()), (3, "io".into())].into();
        let d = diff_threads(&old, &new);
        assert!(d.contains(&Body::ThreadExit { tid: 2 }));
        assert!(d.contains(&Body::ThreadStart { tid: 3, name: "io".into() }));
        assert!(d.contains(&Body::ThreadRename { tid: 1, name: "game".into() }));
        assert_eq!(d.len(), 3);
    }
}

/// What it takes to make a model agree with a /proc snapshot.
#[derive(Debug, Default)]
pub struct Reconciliation {
    /// Removals first, then creations, each to be applied as [`correction`]
    /// stamps it.
    pub bodies: Vec<Body>,
    /// See [`Body::Synced`].
    pub drift_bytes: u64,
}

/// `body`, which a snapshot read from `started_ns` to `read_ns` calls for, as
/// an event. What the snapshot shows was there as it was read. What it lacks
/// was gone by then, but only what is as old as the start of the read: a
/// block allocated during it may lie in a mapping made after the snapshot
/// passed its place. A removal leaves alone what is newer than its stamp (see
/// [`Model::apply`]), so it is stamped with the start.
pub fn correction(body: Body, started_ns: u64, read_ns: u64) -> Event {
    let ts_ns = if body.is_removal() { started_ns.min(read_ns) } else { read_ns };
    Event::new(ts_ns, Source::Reconcile, body)
}

fn overlaps(skip: &[(u64, u64)], start: u64, end: u64) -> bool {
    skip.iter().any(|&(s, e)| s < end && e > start)
}

/// The parts of `[start, end)` outside every range of `skip`.
fn outside(skip: &[(u64, u64)], start: u64, end: u64) -> Vec<(u64, u64)> {
    let mut cut: Vec<(u64, u64)> = skip.iter().copied().filter(|&(s, e)| s < end && e > start).collect();
    cut.sort_unstable();
    let mut out = Vec::new();
    let mut pos = start;
    for (s, e) in cut {
        if s > pos {
            out.push((pos, s));
        }
        pos = pos.max(e);
    }
    if pos < end {
        out.push((pos, end));
    }
    out
}

/// The parts of `[start, end)` where `model` has no mapping that `has` takes.
fn lacking(model: &Model, start: u64, end: u64, has: impl Fn(&Vma) -> bool) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    let mut pos = start;
    for v in model.overlapping(start, end).filter(|v| has(v)) {
        if v.start > pos {
            out.push((pos, v.start));
        }
        pos = pos.max(v.end);
    }
    if pos < end {
        out.push((pos, end));
    }
    out
}

/// Whether the model has `want` over its whole range, possibly split into
/// several mappings: same permissions and backing, no hole.
fn consistent(model: &Model, want: &Vma) -> bool {
    let mut pos = want.start;
    for p in model.overlapping(want.start, want.end) {
        let same = p.perms == want.perms && p.inode == want.inode && p.dev == want.dev && p.named_as(want);
        if p.start > pos || !same {
            return false;
        }
        pos = p.end;
    }
    pos >= want.end
}

/// What tells the model of `v`, a mapping of a snapshot. Where the model has the
/// same file, `v` keeps the name that it has there (see [`Vma::named_as`]): a file
/// has one name in the model, whichever part of it changes.
fn told(model: &Model, v: Vma) -> Body {
    let same_file = |p: &&Vma| (p.dev, p.inode) == (v.dev, v.inode) && p.named_as(&v);
    let name = match model.overlapping(v.start, v.end).find(same_file) {
        Some(known) => known.name.clone(),
        None => v.name.clone(),
    };
    Body::map(Vma { name, ..v })
}

/// Whether the snapshot's mapping `v` is what a range of `skip` left of the
/// model's `p`: a call in progress that unmaps or changes part of a mapping
/// gives the rest other ends.
fn cut_from(p: &Vma, v: &Vma, skip: &[(u64, u64)]) -> bool {
    let cut = |at: u64| overlaps(skip, at, at.saturating_add(1));
    let starts = p.start == v.start || p.start < v.start && cut(v.start - 1);
    let ends = p.end == v.end || p.end > v.end && cut(v.end);
    starts && ends && p.clipped(v.start, v.end).is_some_and(|part| part.same_mapping(v))
}

/// `ranges` sorted, with those that overlap or touch joined into one.
fn joined(mut ranges: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    ranges.retain(|&(s, e)| s < e);
    ranges.sort_unstable();
    let mut out: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
    for (s, e) in ranges {
        match out.last_mut() {
            Some(last) if s <= last.1 => last.1 = last.1.max(e),
            _ => out.push((s, e)),
        }
    }
    out
}

/// The parts of `a` that are also in `b`, both as [`joined`] makes them.
fn common(a: &[(u64, u64)], b: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        let (s, e) = (a[i].0.max(b[j].0), a[i].1.min(b[j].1));
        if s < e {
            out.push((s, e));
        }
        if a[i].1 < b[j].1 {
            i += 1;
        } else {
            j += 1;
        }
    }
    out
}

/// Bytes of `want` the model has unmapped or mapped with other permissions,
/// leaving out those it has nothing at in ranges it has never known
/// (`unknown`, as [`joined`] makes it).
fn wrong_bytes(model: &Model, want: &Vma, unknown: &[(u64, u64)]) -> u64 {
    let right: u64 = model
        .overlapping(want.start, want.end)
        .filter(|p| p.perms == want.perms)
        .map(|p| p.end.min(want.end) - p.start.max(want.start))
        .sum();
    let mapped = |s: u64, e: u64| -> u64 { model.overlapping(s, e).map(|p| p.end.min(e) - p.start.max(s)).sum() };
    let unseen: u64 = common(unknown, &[(want.start, want.end)]).into_iter().map(|(s, e)| e - s - mapped(s, e)).sum();
    want.len() - right - unseen
}

/// What moving the program's break to `to` changes: what lies between there
/// and where the break was, which is the end of the heap in the model. A heap
/// may be several mappings, one after the other.
fn moved_break(model: &Model, to: u64) -> (u64, u64) {
    match model.vma_at(to).filter(|v| v.name.as_deref() == Some("[heap]")) {
        Some(heap) => {
            let mut end = heap.end;
            while let Some(next) = model.vma_at(end).filter(|next| next.name == heap.name) {
                end = next.end;
            }
            (to, end)
        }
        None => (model.prev_vma(to).map_or(0, |v| v.end), to),
    }
}

/// Where `calls`, in progress while `snapshot` was read, may have made it
/// differ from `model`, which no event has told of them yet. `changed` are
/// ranges left alone already, and `unknown` as for [`reconcile`].
///
/// The address of memory the kernel places is told only as its call returns.
/// It is memory that the snapshot shows and the model lacks: as much as the
/// calls map is left alone, and the next snapshot is compared there. What
/// the model has never known is not: the snapshot tells it, and that is no
/// drift.
fn pending_ranges(
    model: &Model,
    snapshot: &[Vma],
    calls: &[PendingCall],
    changed: &[(u64, u64)],
    unknown: &[(u64, u64)],
) -> Vec<(u64, u64)> {
    let mut out = changed.to_vec();
    let mut placed = 0u64;
    for call in calls {
        match call.change {
            PendingChange::Within(start, end) => out.push((start, end)),
            PendingChange::Somewhere(len) => placed = placed.saturating_add(len),
            PendingChange::Break(to) => out.push(moved_break(model, to)),
            // The segment's size is not among the call's arguments: what
            // the snapshot shows of the segment is what the call made.
            PendingChange::Attach(id) => out.extend(
                snapshot.iter().filter(|v| v.inode == id && v.attached_at().is_some()).map(|v| (v.start, v.end)),
            ),
            // What is left of the segment attached there, which the
            // snapshot may still show and the model still has.
            PendingChange::Detach(at) => out.extend(
                snapshot.iter().chain(model.vmas()).filter(|v| v.attached_at() == Some(at)).map(|v| (v.start, v.end)),
            ),
        }
    }
    out.retain(|&(s, e)| s < e);
    if placed == 0 {
        return out;
    }
    let told = joined(out.clone());
    for v in snapshot {
        for (s, e) in lacking(model, v.start, v.end, |_| true).into_iter().flat_map(|(s, e)| outside(&told, s, e)) {
            if e - s <= placed && !overlaps(unknown, s, e) {
                placed -= e - s;
                out.push((s, e));
            }
        }
    }
    out
}

/// Compares the model with a snapshot of the mapping list (sorted by
/// address) and returns the corrections. Ranges in `skip` changed while the
/// snapshot was being read, or a call in progress changes them, so the
/// snapshot may show them either before or after the change; they are left alone (only those exact ranges: the rest
/// of a mapping they belong to is still compared), and the next snapshot
/// covers them. A mapping the snapshot shows in a range of `unknown` (sorted
/// and disjoint) where the model has nothing is corrected but not counted
/// as drift: the model has never known what is there (see [`Reconciler`]).
///
/// A mapping of the snapshot that the model has exactly, or has but for an
/// end that a range of `skip` cut, is left alone, so reconciling an
/// up-to-date model produces nothing. Anything else is
/// re-reported as it appears in the snapshot. Applying that does not lose
/// what is known about the pages when only names or boundaries differ
/// (the kernel merges adjacent mappings that eBPF reported one by one), see
/// `Model::apply`.
pub fn reconcile(model: &Model, snapshot: &[Vma], skip: &[(u64, u64)], unknown: &[(u64, u64)]) -> Reconciliation {
    let mut maps = Vec::new();
    let mut unmaps = Vec::new();
    let mut drift = 0u64;
    let count_drift = model.can_drift();
    let counts = |v: &Vma| count_drift && v.name.as_deref() != Some("[stack]");
    for v in snapshot {
        if !overlaps(skip, v.start, v.end) {
            let mut pieces = model.overlapping(v.start, v.end);
            let exact = match (pieces.next(), pieces.next()) {
                (Some(p), None) => p.same_mapping(v) || cut_from(p, v, skip),
                _ => false,
            };
            if !exact {
                if counts(v) {
                    drift += wrong_bytes(model, v, unknown);
                }
                maps.push(told(model, v.clone()));
            }
            continue;
        }
        // Partly changed during the read: compare the rest, piece by piece.
        for (s, e) in outside(skip, v.start, v.end) {
            let Some(part) = v.clipped(s, e) else { continue };
            if !consistent(model, &part) {
                if counts(v) {
                    drift += wrong_bytes(model, &part, unknown);
                }
                maps.push(told(model, part));
            }
        }
    }
    // Whatever the model has that the snapshot does not.
    let mut i = 0;
    for p in model.vmas() {
        while i < snapshot.len() && snapshot[i].end <= p.start {
            i += 1;
        }
        let mut pos = p.start;
        let mut j = i;
        while pos < p.end {
            let next = snapshot.get(j).filter(|s| s.start < p.end);
            let gap_end = next.map_or(p.end, |s| s.start.max(pos));
            for (s, e) in outside(skip, pos, gap_end) {
                if count_drift && p.name.as_deref() != Some("[stack]") {
                    drift += e - s;
                }
                unmaps.push(Body::unmap(s, e - s));
            }
            match next {
                Some(s) => {
                    pos = pos.max(s.end);
                    j += 1;
                }
                None => break,
            }
        }
    }
    unmaps.extend(maps);
    Reconciliation { bodies: unmaps, drift_bytes: drift }
}

/// How long changes are remembered for [`Reconciler`]'s skip list: longer
/// than any snapshot takes to read.
const RECENT_NS: u64 = 5_000_000_000;

/// A change of the address space, at `ts_ns`.
struct Changed {
    ts_ns: u64,
    start: u64,
    end: u64,
    /// If all it did was to give the memory these permissions.
    perms: Option<Perms>,
}

/// Turns /proc snapshots into corrections, in the stream of ordered events
/// (it runs after the sequencer). It keeps its own copy of the address
/// space, updated with every event that passes, so that it compares each
/// snapshot with the model exactly as it was when the snapshot was taken.
pub struct Reconciler {
    shadow: Model,
    /// Recent changes, the corrections among them.
    recent: VecDeque<Changed>,
    /// The last snapshot, if it was read while nothing changed and the
    /// shadow needed no correction, with the shadow's table as it was then
    /// (see [`Model::vmas_generation`]). A program at rest is snapshotted
    /// over and over: a snapshot like this one, of a table that has not
    /// changed since, needs no comparison.
    clean: Option<(Vec<Vma>, u64)>,
    /// Where the model has never known what is mapped, sorted and disjoint.
    /// That is all of the address space until a first snapshot is
    /// compared, and again once the program has executed another, but what
    /// events map or unmap; then what of it each
    /// comparison left alone (it changed during the read), and what the
    /// model lacks of a mapping moved or grown from there (see
    /// `Reconciler::learn`). A model that lacks the mappings made before
    /// tracing started creates nothing for a mapping moved or grown from one
    /// of them: without this, the next comparison counts what it lacks as
    /// drift, although no event was missed. That comparison creates it,
    /// without counting it.
    unknown: Vec<(u64, u64)>,
    /// See [`Reconciler::take_rescan`].
    rescan: RangeSet,
    /// The shadow's table as the last comparison left it, if that one left
    /// no range alone (see [`Reconciler::uncompared`]).
    compared: Option<u64>,
    /// See [`Reconciler::take_look`].
    look: bool,
}

impl Default for Reconciler {
    fn default() -> Self {
        Reconciler {
            shadow: Model::address_space_only(),
            recent: VecDeque::new(),
            clean: None,
            unknown: vec![(0, u64::MAX)],
            rescan: RangeSet::default(),
            compared: None,
            look: false,
        }
    }
}

impl Reconciler {
    /// A reconciler whose copy of the address space starts as `shadow`
    /// (see `Model::address_space`): a forked child's starts with its
    /// parent's mappings, which a /proc snapshot must find gone once they
    /// are, also when the change that removed them was not traced.
    pub fn with_shadow(shadow: Model) -> Reconciler {
        Reconciler {
            shadow,
            recent: VecDeque::new(),
            clean: None,
            unknown: Vec::new(),
            rescan: RangeSet::default(),
            compared: None,
            look: false,
        }
    }

    /// The ranges where the model has never known what is mapped, sorted
    /// and disjoint: the next comparison corrects what it lacks there, and
    /// counts no drift for it.
    pub fn unknown(&self) -> &[(u64, u64)] {
        &self.unknown
    }

    /// Whether events changed the table since a snapshot was last compared
    /// with all of it. The next snapshot then has to be compared, also when
    /// it shows what the last one did: where events do not tell every
    /// change, they may have told one that another has undone. The agent
    /// tells the calls the program makes, not those the C library makes
    /// itself: of memory the program unmaps and `malloc` then maps again,
    /// it tells that it is unmapped.
    pub fn uncompared(&self) -> bool {
        self.compared != Some(self.shadow.vmas_generation())
    }

    /// Where the events passed since the last call made the model lose what
    /// it held of the pages: memory mapped, or moved to, whose pages it does
    /// not know, and memory the program gave back, whose pages it takes for
    /// gone. A scan made since may find these pages as the last scan did,
    /// the model having lost them in between; it has to be told them again.
    pub fn take_rescan(&mut self) -> RangeSet {
        std::mem::take(&mut self.rescan)
    }

    /// Whether /proc is to be read again at once, told once. The model lacks memory that a
    /// snapshot would show: the program has executed another, whose mappings no event tells,
    /// or a snapshot left alone what it has never known, because that was changing.
    pub fn take_look(&mut self) -> bool {
        std::mem::take(&mut self.look)
    }

    pub fn pass(&mut self, event: Event, out: &mut Vec<Event>) {
        match event.body {
            Body::VmaSync(snapshot) => {
                let VmaSnapshot { vmas, started_ns, calls } = *snapshot;
                // What changed during the read, and what a call in progress
                // then did, if it has returned since: the event of a removal
                // has the time the call was entered.
                let mut entered: Vec<u64> = calls.iter().map(|c| c.entry_ns).collect();
                entered.sort_unstable();
                let during = |t: u64| t >= started_ns || entered.binary_search(&t).is_ok();
                let (mut skip, mut protected) = (Vec::new(), Vec::new());
                for c in self.recent.iter().filter(|c| during(c.ts_ns)) {
                    let Some(perms) = c.perms else {
                        skip.push((c.start, c.end));
                        continue;
                    };
                    // The event tells the permissions, but not what is mapped there. Where the
                    // model has never known that, the snapshot does, perhaps with the
                    // permissions from before: the new ones are set once more after it.
                    skip.extend(outside(&self.unknown, c.start, c.end));
                    let protect = |(start, end)| Body::Protect { start, len: end - start, perms, stack: NO_STACK };
                    protected.extend(common(&self.unknown, &[(c.start, c.end)]).into_iter().map(protect));
                }
                if !calls.is_empty() {
                    skip = pending_ranges(&self.shadow, &vmas, &calls, &skip, &self.unknown);
                }
                let at = |body| correction(body, started_ns, event.ts_ns);
                let generation = self.shadow.vmas_generation();
                let quiet = skip.is_empty() && protected.is_empty();
                let same = quiet && self.clean.as_ref().is_some_and(|(v, g)| *g == generation && *v == vmas);
                let drift_bytes = if same {
                    0
                } else {
                    let r = reconcile(&self.shadow, &vmas, &skip, &self.unknown);
                    let clean = quiet && r.bodies.is_empty();
                    for body in r.bodies.into_iter().chain(protected) {
                        if let Body::Protect { start, len, perms, .. } = body {
                            let other = |v: &Vma| v.perms != Perms { shared: v.perms.shared, ..perms };
                            if !self.shadow.overlapping(start, start + len).any(other) {
                                continue;
                            }
                        }
                        // The model keeps the pages of memory it had, however
                        // the kernel merged, split or named it.
                        if let Body::Map { vma, .. } = &body {
                            let had = |v: &Vma| v.may_be_same_memory(vma);
                            for (s, e) in lacking(&self.shadow, vma.start, vma.end, had) {
                                self.rescan.insert(s, e);
                            }
                        }
                        // Two threads read /proc: the poller, and the one
                        // that reads a program at its exit. A snapshot whose
                        // reading began before this one's was over can show
                        // this range as it was.
                        self.remember(event.ts_ns, &body);
                        let e = at(body);
                        self.shadow.apply(e.clone());
                        out.push(e);
                    }
                    self.clean = clean.then(|| (vmas, self.shadow.vmas_generation()));
                    r.drift_bytes
                };
                self.compared = quiet.then(|| self.shadow.vmas_generation());
                // What this comparison left alone stays unknown: nothing,
                // when the snapshot is like the last and nothing changed
                // during its read.
                let unknown = common(&self.unknown, &joined(skip));
                // The next snapshot is wanted at once then, unless this one left alone just
                // what the last one did: a call that takes long is in progress there.
                self.look = !unknown.is_empty() && (self.look || unknown != self.unknown);
                self.unknown = unknown;
                let done = at(Body::Synced { drift_bytes, started_ns });
                self.shadow.apply(done.clone());
                out.push(done);
            }
            _ => {
                self.observe(&event);
                out.push(event);
            }
        }
    }

    /// Takes note of an event that is no snapshot, as [`Reconciler::pass`]
    /// does, for a caller that passes the event on itself: it goes on
    /// unchanged. A snapshot ([`Body::VmaSync`]) must go through `pass`.
    pub fn observe(&mut self, event: &Event) {
        debug_assert!(!matches!(event.body, Body::VmaSync(_)), "a snapshot observed, not passed");
        let body = &event.body;
        if body.changes_vmas() {
            self.remember(event.ts_ns, body);
        }
        match *body {
            Body::Map { ref vma, .. } => self.rescan.insert(vma.start, vma.end),
            Body::Discard { start, len, .. } => self.rescan.insert(start, start.saturating_add(len)),
            Body::Remap { old_start, old_len, new_start, new_len, .. } => {
                // Grown in place, the memory there was keeps its pages.
                let kept = if new_start == old_start { old_len } else { 0 };
                self.rescan.insert(new_start.saturating_add(kept), new_start.saturating_add(new_len));
            }
            _ => {}
        }
        // The shadow only needs the address space and whether it is
        // traced; residency and counters would only cost time.
        let needed = !matches!(
            body,
            Body::PageRuns { .. }
                | Body::Usage(_)
                | Body::Counters(_)
                | Body::Rss { .. }
                | Body::StackPointer { .. }
                | Body::Alloc { .. }
                | Body::Free { .. }
                | Body::Realloc { .. }
                | Body::Stack { .. }
                | Body::StackNames { .. }
        );
        let programs = self.shadow.execs().len();
        if needed {
            self.shadow.apply_ref(event);
        }
        // The kernel maps a new program, its loader and its stack without a system call
        // that events could tell. Of the program that memlive starts, no event says that
        // it is a new one, only that all memory before it is gone.
        let is_new = matches!(*body, Body::Unmap { start: 0, len: u64::MAX, .. });
        if is_new || self.shadow.execs().len() > programs {
            self.unknown = vec![(0, u64::MAX)];
            self.look = true;
        } else if body.changes_vmas() && !self.unknown.is_empty() {
            self.learn(body);
        }
    }

    /// Keeps where `body` changed the address space at `ts_ns`, for the
    /// snapshots whose reading began before.
    fn remember(&mut self, ts_ns: u64, body: &Body) {
        let perms = if let Body::Protect { perms, .. } = body { Some(*perms) } else { None };
        self.recent.extend(body.ranges().into_iter().map(|(start, end)| Changed { ts_ns, start, end, perms }));
        let horizon = ts_ns.saturating_sub(RECENT_NS);
        while self.recent.front().is_some_and(|c| c.ts_ns < horizon) {
            self.recent.pop_front();
        }
    }

    /// Narrows `unknown` with `body`, a change of the address space the
    /// shadow has just applied: what it maps or unmaps is known from then
    /// on, and so is where a mapping moved from. Of a mapping moved or grown
    /// from where the model knows nothing, the model creates nothing: what
    /// the shadow lacks of its new range is unknown.
    fn learn(&mut self, body: &Body) {
        let (known, moved) = match *body {
            Body::Map { .. } | Body::Unmap { .. } => (body.range().into_iter().collect(), None),
            Body::Remap { old_start, old_len, new_start, new_len, .. } => {
                let old = (old_start, old_start.saturating_add(old_len));
                let new = (new_start, new_start.saturating_add(new_len));
                (vec![old, new], overlaps(&self.unknown, old.0, old.1.max(old.0 + 1)).then_some(new))
            }
            _ => return,
        };
        let known = joined(known);
        let mut unknown: Vec<(u64, u64)> = self.unknown.iter().flat_map(|&(s, e)| outside(&known, s, e)).collect();
        if let Some((s, e)) = moved {
            unknown.extend(lacking(&self.shadow, s, e, |_| true));
        }
        self.unknown = joined(unknown);
    }
}

#[cfg(test)]
mod reconcile_tests {
    use super::*;
    use crate::heap::NO_STACK;
    use crate::pages::{PageFlags, PageRun};
    use crate::vma::{Perms, classify};

    fn anon(start: u64, end: u64, perms: &str) -> Vma {
        let perms = Perms::parse(perms).unwrap();
        Vma { start, end, perms, offset: 0, dev: (0, 0), inode: 0, name: None, kind: classify(perms, 0, None) }
    }

    fn traced(ts: u64, body: Body) -> Event {
        Event::new(ts, Source::Ebpf, body)
    }

    fn sync(ts: u64, started: u64, vmas: Vec<Vma>) -> Event {
        sync_with(ts, started, vmas, 0, &[])
    }

    /// As `sync`, read while calls entered at `entry_ns` that make `changes`
    /// were in progress.
    fn sync_with(ts: u64, started: u64, vmas: Vec<Vma>, entry_ns: u64, changes: &[PendingChange]) -> Event {
        let calls = changes.iter().map(|&change| PendingCall { tid: 7, entry_ns, change }).collect();
        let snapshot = VmaSnapshot { vmas, started_ns: started, calls };
        Event::new(ts, Source::ProcPoll, Body::VmaSync(Box::new(snapshot)))
    }

    fn ranges(m: &Model) -> Vec<(u64, u64, String)> {
        m.vmas().map(|v| (v.start, v.end, v.perms.to_string())).collect()
    }

    #[test]
    fn an_up_to_date_model_needs_no_correction() {
        let mut m = Model::default();
        m.apply(traced(10, Body::map(anon(0x1000, 0x3000, "rw-p"))));
        let r = reconcile(&m, &[anon(0x1000, 0x3000, "rw-p")], &[], &[]);
        assert!(r.bodies.is_empty());
    }

    #[test]
    fn merged_mappings_are_joined_without_losing_pages_or_counting_drift() {
        let mut rec = Reconciler::default();
        let mut out = Vec::new();
        rec.pass(sync(5, 4, vec![]), &mut out);
        // Two adjacent mmaps, which the kernel merges into one mapping.
        rec.pass(traced(10, Body::map(anon(0x1000, 0x3000, "rw-p"))), &mut out);
        rec.pass(traced(11, Body::map(anon(0x3000, 0x5000, "rw-p"))), &mut out);
        let runs = vec![PageRun { start: 0x1000, end: 0x5000, flags: PageFlags(PageFlags::PRESENT) }];
        rec.pass(Event::new(12, Source::PageScan, Body::PageRuns { start: 0x1000, end: 0x5000, runs }), &mut out);
        rec.pass(sync(20, 19, vec![anon(0x1000, 0x5000, "rw-p")]), &mut out);
        let mut model = Model::default();
        out.into_iter().for_each(|e| model.apply(e));
        assert_eq!(ranges(&model), vec![(0x1000, 0x5000, "rw-p".into())]);
        assert_eq!(model.residency().counts(0x1000, 0x5000).present, 4, "pages kept");
        assert_eq!((model.syncs(), model.drift_bytes()), (2, 0));
    }

    /// The kernel maps a program that is executed, its loader and its stack without a
    /// call that events tell. The first comparison after that brings them in, and
    /// counts none of it as missed. What events miss from then on counts again.
    #[test]
    fn what_the_kernel_maps_for_a_new_program_is_no_drift() {
        let mut rec = Reconciler::default();
        let mut model = Model::default();
        let mut pass = |event: Event| {
            let mut out = Vec::new();
            rec.pass(event, &mut out);
            out.into_iter().for_each(|e| model.apply(e));
            (model.syncs(), model.drift_bytes())
        };
        let old = anon(0x1000, 0x3000, "r-xp");
        pass(traced(5, Body::map(old.clone())));
        assert_eq!(pass(sync(10, 9, vec![old])), (1, 0));
        pass(traced(20, Body::unmap(0, u64::MAX)));
        pass(traced(20, Body::Exec { name: "next".into() }));
        // The loader maps a library: an event tells it.
        let library = anon(0x2_0000, 0x2_2000, "r--p");
        pass(traced(21, Body::map(library.clone())));
        let mut now = vec![anon(0x5000, 0x8000, "r-xp"), anon(0x1_0000, 0x1_4000, "r-xp"), library];
        // /proc shows the same exec, which is no other one.
        pass(Event::new(30, Source::ProcPoll, Body::Exec { name: "next".into() }));
        assert_eq!(pass(sync(30, 29, now.clone())), (2, 0));
        pass(Event::new(40, Source::ProcPoll, Body::Exec { name: "next".into() }));
        now.push(anon(0x3_0000, 0x3_1000, "rw-p"));
        assert_eq!(pass(sync(40, 39, now)), (3, 0x1000), "a mapping that no event told");
    }

    /// The first snapshot of a program often comes while its loader maps a library. What
    /// the kernel mapped for the program is not taken for what that call makes.
    #[test]
    fn a_new_program_has_its_mappings_while_its_loader_maps_a_library() {
        let exec = Body::Exec { name: "next".into() };
        for told in [vec![Body::unmap(0, u64::MAX)], vec![Body::unmap(0, u64::MAX), exec]] {
            let (mut rec, mut model) = (Reconciler::default(), Model::default());
            let mut pass = |event: Event| {
                let mut out = Vec::new();
                rec.pass(event, &mut out);
                out.into_iter().for_each(|e| model.apply(e));
                (ranges(&model), model.drift_bytes())
            };
            told.into_iter().for_each(|body| drop(pass(traced(20, body))));
            let program =
                vec![anon(0x5000, 0x6000, "r--p"), anon(0x6000, 0x8000, "r-xp"), anon(0x9000, 0xa000, "rw-p")];
            let all = program.iter().map(|v| (v.start, v.end, v.perms.to_string())).collect::<Vec<_>>();
            assert_eq!(
                pass(sync_with(30, 29, program.clone(), 28, &[PendingChange::Somewhere(0x4000)])),
                (all.clone(), 0)
            );
            assert_eq!(pass(sync(40, 39, program)), (all, 0));
        }
    }

    /// The loader protects part of a new program just as the first snapshot is read, which
    /// can show that memory with its old permissions or the new ones.
    #[test]
    fn memory_protected_during_the_first_look_is_shown_with_its_new_permissions() {
        let perms = |p| Perms::parse(p).unwrap();
        let protect = |p| Body::Protect { start: 0x9000, len: 0x1000, perms: perms(p), stack: NO_STACK };
        let program = |p| vec![anon(0x5000, 0x8000, "r-xp"), anon(0x9000, 0xa000, p), anon(0xa000, 0xb000, "rw-p")];
        for (calls, seen, set_again) in [
            (vec!["r--p"], "rw-p", 1),
            (vec!["r--p"], "r--p", 0),
            (vec!["---p", "r--p"], "rw-p", 2),
            (vec!["---p", "r--p"], "---p", 1),
        ] {
            let (mut rec, mut model) = (Reconciler::default(), Model::default());
            let mut pass = |event: Event| {
                let mut out = Vec::new();
                rec.pass(event, &mut out);
                let set = out.iter().filter(|e| e.src == Source::Reconcile && matches!(e.body, Body::Protect { .. }));
                let set = set.count();
                out.into_iter().for_each(|e| model.apply(e));
                (ranges(&model), model.drift_bytes(), set, rec.uncompared())
            };
            pass(traced(20, Body::unmap(0, u64::MAX)));
            calls.iter().zip(26..).for_each(|(p, at)| drop(pass(traced(at, protect(p)))));
            let all: Vec<_> = program("r--p").iter().map(|v| (v.start, v.end, v.perms.to_string())).collect();
            assert_eq!(pass(sync(30, 25, program(seen))), (all.clone(), 0, set_again, true), "{calls:?}, {seen}");
            assert_eq!(pass(sync(40, 39, program("r--p"))), (all, 0, 0, false));
        }
    }

    /// While the model lacks memory that a snapshot would show, one is asked for: after an
    /// exec, and where a snapshot left never-known memory alone. A call that stays in progress
    /// asks for no more than one.
    #[test]
    fn a_snapshot_is_asked_for_where_the_model_lacks_memory() {
        let mut rec = Reconciler::default();
        let mut look = |event: Event| {
            rec.pass(event, &mut Vec::new());
            (rec.take_look(), rec.take_look())
        };
        let program = || vec![anon(0x5000, 0x8000, "r-xp"), anon(0x9000, 0xa000, "rw-p")];
        let unmaps = [PendingChange::Within(0x9000, 0xa000)];
        assert_eq!(look(sync_with(10, 9, program(), 8, &unmaps)), (true, false), "left alone at the first");
        assert_eq!(look(sync_with(20, 19, program(), 8, &unmaps)), (false, false), "still in progress");
        assert_eq!(look(sync(30, 29, program())), (false, false), "all of it known");
        assert_eq!(look(sync_with(40, 39, program(), 38, &unmaps)), (false, false), "known, whatever changes it");
        assert_eq!(look(traced(50, Body::Exec { name: "next".into() })), (true, false));
        // As the poller tells an exec that nothing traces, with the snapshot that shows it.
        rec.pass(Event::new(60, Source::ProcPoll, Body::Exec { name: "last".into() }), &mut Vec::new());
        rec.pass(sync(60, 59, program()), &mut Vec::new());
        assert!(!rec.take_look(), "the snapshot has come already");
    }

    /// Where eBPF failed, or tells nothing of a program, the poller finds each change.
    #[test]
    fn what_the_poller_finds_alone_is_no_drift() {
        let mut model = Model::default();
        let collected = |src| Event::new(1, src, Body::Collection { method: "".into() });
        let mut maps = Vec::new();
        let mut found = |model: &mut Model| {
            let at = 0x1000 * (maps.len() as u64 + 1);
            maps.push(anon(at, at + 0x1000, "rw-p"));
            model.apply(sync(9, 8, maps.clone()));
            model.drift_bytes()
        };
        model.apply(collected(Source::Ebpf));
        assert_eq!([found(&mut model), found(&mut model)], [0, 0x1000]);
        model.apply(collected(Source::ProcPoll));
        assert_eq!(found(&mut model), 0x1000);
        model.apply(collected(Source::Ebpf));
        assert_eq!(found(&mut model), 0x2000);
    }

    /// The file that a program maps can be moved, deleted or replaced on the disk,
    /// as every build replaces the program that runs. /proc then gives it another
    /// name. Told as mappings, the program would seem to map its own code again.
    #[test]
    fn a_file_that_moves_on_the_disk_changes_no_mapping() {
        let file = |start: u64, end: u64, perms: &str, inode: u64, name: &str| {
            let v = anon(start, end, perms);
            let kind = classify(v.perms, inode, Some(name));
            Vma { offset: start - 0x1000, dev: (8, 1), inode, name: Some(name.into()), kind, ..v }
        };
        let mut rec = Reconciler::default();
        let mut told = |ts: u64, vmas: Vec<Vma>| {
            let mut out = Vec::new();
            rec.pass(sync(ts, ts - 1, vmas), &mut out);
            out.retain(|e| !matches!(e.body, Body::Synced { .. }));
            out.into_iter().map(|e| e.body).collect::<Vec<_>>()
        };
        let program = |name: &str| vec![file(0x1000, 0x3000, "r-xp", 7, name), file(0x3000, 0x5000, "rw-p", 7, name)];
        assert_eq!(told(10, program("/bin/prog")).len(), 2, "both parts of the program");
        assert_eq!(told(20, program("/bin/prog.old")), [], "moved");
        assert_eq!(told(30, program("/bin/prog.old (deleted)")), [], "and deleted");
        // What does change keeps the name that the rest has.
        let deleted = "/bin/prog (deleted)";
        let split = vec![
            file(0x1000, 0x3000, "r-xp", 7, deleted),
            file(0x3000, 0x4000, "r--p", 7, deleted),
            file(0x4000, 0x5000, "rw-p", 7, deleted),
        ];
        let want = [file(0x3000, 0x4000, "r--p", 7, "/bin/prog"), file(0x4000, 0x5000, "rw-p", 7, "/bin/prog")];
        assert_eq!(told(40, split.clone()), want.map(Body::map), "protected");
        assert_eq!(told(50, split.clone()), []);
        // The program executed the new file, which lies at the same address.
        let new = file(0x1000, 0x3000, "r-xp", 8, "/bin/prog");
        assert_eq!(told(60, [vec![new.clone()], split[1..].to_vec()].concat()), [Body::map(new)], "another file");
    }

    /// A file that tracing could not look up, as its descriptor was closed, gets
    /// its name from the snapshot.
    #[test]
    fn a_file_without_a_name_gets_the_one_in_proc() {
        let mut model = Model::default();
        let file = |inode: u64, name: &str| Vma { inode, name: Some(name.into()), ..anon(0x1000, 0x3000, "r--p") };
        model.apply(traced(10, Body::map(file(0, "[file, fd 3]"))));
        let named = file(7, "/lib/x");
        assert_eq!(reconcile(&model, std::slice::from_ref(&named), &[], &[]).bodies, [Body::map(named)]);
    }

    /// Where the reconciler says the pages are to be sent again is where
    /// the model lost them: compared with a model that knew every mapped
    /// page in RAM before each event.
    #[test]
    fn the_pages_the_model_loses_are_those_to_scan_again() {
        const END: u64 = 0x20000;
        let present = PageFlags(PageFlags::PRESENT);
        let mut rec = Reconciler::default();
        let mut model = Model::default();
        let mut pass = |ts: u64, what: &str, event: Event, want: &[(u64, u64)]| {
            let runs = vec![PageRun { start: 0, end: END, flags: present }];
            model.apply(Event::new(ts, Source::PageScan, Body::PageRuns { start: 0, end: END, runs }));
            let mut out = Vec::new();
            rec.pass(event, &mut out);
            out.into_iter().for_each(|e| model.apply(e));
            let lost = (0..END).step_by(0x1000).filter(|&page| {
                let known = model.residency().page(page).is_some_and(|f| f.has(PageFlags::PRESENT));
                model.vma_at(page).is_some() && !known
            });
            let mut set = RangeSet::default();
            lost.for_each(|page| set.insert(page, page + 0x1000));
            assert_eq!(set.iter().collect::<Vec<_>>(), want, "lost by the model: {what}");
            assert_eq!(rec.take_rescan().iter().collect::<Vec<_>>(), want, "to scan again: {what}");
            assert!(rec.take_rescan().is_empty(), "taken once");
        };
        let snapshot = vec![anon(0x1000, 0x5000, "rw-p"), anon(0x8000, 0x9000, "rw-p")];
        pass(10, "the first snapshot", sync(11, 10, snapshot), &[(0x1000, 0x5000), (0x8000, 0x9000)]);
        pass(20, "mapped again", traced(21, Body::map(anon(0x2000, 0x3000, "rw-p"))), &[(0x2000, 0x3000)]);
        let given_back = Body::Discard { start: 0x3000, len: 0x1000, stack: NO_STACK };
        pass(30, "given back", traced(31, given_back), &[(0x3000, 0x4000)]);
        pass(40, "unmapped", traced(41, Body::unmap(0x4000, 0x1000)), &[]);
        let remap = |old_start, old_len, new_start, new_len, at| {
            traced(at, Body::Remap { old_start, old_len, new_start, new_len, begin_ns: at, stack: NO_STACK })
        };
        pass(50, "grown in place", remap(0x8000, 0x1000, 0x8000, 0x3000, 51), &[(0x9000, 0xb000)]);
        pass(60, "shrunk in place", remap(0x8000, 0x3000, 0x8000, 0x2000, 61), &[]);
        pass(70, "moved", remap(0x8000, 0x2000, 0xc000, 0x2000, 71), &[(0xc000, 0xe000)]);
        // What the kernel merged, and beside it a mapping nothing told of.
        let snapshot = vec![anon(0x1000, 0x4000, "rw-p"), anon(0xc000, 0x10000, "rw-p")];
        pass(80, "a correction", sync(81, 80, snapshot), &[(0xe000, 0x10000)]);
        let readable = anon(0x1000, 0x4000, "r--p");
        let snapshot = vec![readable.clone(), anon(0xc000, 0x10000, "rw-p")];
        pass(90, "other permissions", sync(91, 90, snapshot), &[]);
        let file = Vma { inode: 7, name: Some("/lib/x".into()), ..anon(0xd000, 0xe000, "r--p") };
        let snapshot = vec![readable, anon(0xc000, 0xd000, "rw-p"), file, anon(0xe000, 0x10000, "rw-p")];
        pass(100, "a file where there was none", sync(101, 100, snapshot), &[(0xd000, 0xe000)]);
    }

    /// A snapshot like the last is compared again once events changed the
    /// table, and until a comparison leaves nothing alone.
    #[test]
    fn events_since_the_last_comparison_ask_for_another() {
        let mut rec = Reconciler::default();
        let mut out = Vec::new();
        let vmas = || vec![anon(0x1000, 0x3000, "rw-p"), anon(0x8000, 0x9000, "rw-p")];
        assert!(rec.uncompared(), "nothing compared yet");
        rec.pass(sync(10, 9, vmas()), &mut out);
        assert!(!rec.uncompared(), "what a snapshot corrects is as the snapshot says");
        rec.pass(Event::new(11, Source::Agent, Body::Mark { label: "x".into() }), &mut out);
        assert!(!rec.uncompared(), "an event that maps nothing");
        rec.pass(Event::new(20, Source::Agent, Body::unmap(0x1000, 0x2000)), &mut out);
        assert!(rec.uncompared(), "an event that does");
        rec.pass(sync(21, 19, vmas()), &mut out);
        assert!(rec.uncompared(), "what changed during the read was left alone");
        assert_eq!(ranges(&rec.shadow).len(), 1);
        rec.pass(sync(30, 29, vmas()), &mut out);
        assert!(!rec.uncompared());
        assert_eq!(ranges(&rec.shadow).len(), 2, "mapped again by a call that no event told");
    }

    /// The poller's reading of /proc can begin before the reading at the
    /// program's exit and be over after it. It then shows memory that had gone
    /// by the exit, and lacks what came.
    #[test]
    fn a_snapshot_read_around_another_undoes_nothing() {
        let (kept, gone) = (anon(0x1000, 0x3000, "rw-p"), anon(0x8000, 0x9000, "rw-p"));
        let came = anon(0x20000, 0x30000, "rw-p");
        let starts = |rec: &Reconciler| ranges(&rec.shadow).iter().map(|r| r.0).collect::<Vec<_>>();
        let mut rec = Reconciler::default();
        let mut out = Vec::new();
        rec.pass(sync(10, 9, vec![kept.clone(), gone.clone()]), &mut out);
        rec.pass(sync(31, 30, vec![kept.clone(), came]), &mut out);
        rec.pass(sync(35, 20, vec![kept.clone(), gone]), &mut out);
        assert_eq!(starts(&rec), [0x1000, 0x20000]);
        assert!(rec.uncompared(), "the next one is to be compared there");
        rec.pass(sync(41, 40, vec![kept]), &mut out);
        assert_eq!(starts(&rec), [0x1000]);
    }

    /// What a call in progress changes is left alone, whether the snapshot
    /// shows it done or not, and is no drift. The event that tells the call
    /// as it returns then changes the model, and the next snapshot agrees.
    /// The event of a removal may even go before the snapshot, which waits
    /// for its turn: it is stamped with the time the call was entered.
    #[test]
    fn a_call_in_progress_is_left_for_the_next_comparison() {
        use PendingChange::{Attach, Break, Detach, Somewhere, Within};
        let heap = |end: u64| Vma { name: Some("[heap]".into()), ..anon(0x1000, end, "rw-p") };
        // A System V segment, id `id`, attached at `at`: its piece from
        // `start` to `end`.
        let segment = |id: u64, at: u64, start: u64, end: u64, perms: &str| {
            let name: Arc<str> = format!("/SYSV{:08x} (deleted)", id + 0x100).into();
            let v = anon(start, end, perms);
            let kind = classify(v.perms, id, Some(&name));
            Vma { offset: start - at, dev: (0, 1), inode: id, name: Some(name), kind, ..v }
        };
        // The last two: segment 3 attached at 0x60000, its first pages made
        // read-only since.
        let before = || {
            vec![
                heap(0x5000),
                anon(0x10000, 0x14000, "rw-p"),
                anon(0x20000, 0x24000, "rw-p"),
                segment(3, 0x60000, 0x60000, 0x62000, "r--s"),
                segment(3, 0x60000, 0x62000, 0x68000, "rw-s"),
            ]
        };
        let with = |i: usize, v: Option<Vma>| {
            let mut vmas = before();
            vmas.splice(i..=i, v);
            vmas
        };
        let and = |v: Vma| {
            let mut vmas = [before(), vec![v]].concat();
            vmas.sort_by_key(|v| v.start);
            vmas
        };
        let moved = Body::Remap {
            old_start: 0x10000,
            old_len: 0x4000,
            new_start: 0x30000,
            new_len: 0x6000,
            begin_ns: 35,
            stack: 0,
        };
        let mut moved_to = [with(1, None), vec![anon(0x30000, 0x36000, "rw-p")]].concat();
        moved_to.sort_by_key(|v| v.start);
        let read_only = || anon(0x10000, 0x14000, "r--p");
        let protect = Body::Protect { start: 0x10000, len: 0x4000, perms: read_only().perms, stack: 0 };
        let placed = || anon(0x40000, 0x48000, "rw-p");
        let part = || anon(0x11000, 0x12000, "r--p");
        // The second mapping with that part of it gone, or changed.
        let holed = |part: Option<Vma>| {
            let rest = [Some(anon(0x10000, 0x11000, "rw-p")), part, Some(anon(0x12000, 0x14000, "rw-p"))];
            [vec![before().remove(0)], rest.into_iter().flatten().collect(), before()[2..].to_vec()].concat()
        };
        let attached = || segment(9, 0x70000, 0x70000, 0x74000, "rw-s");
        let replacing = || segment(9, 0x20000, 0x20000, 0x24000, "rw-s");
        let cases: Vec<(&str, Vec<PendingChange>, Vec<Vma>, Body)> = vec![
            ("munmap", vec![Within(0x10000, 0x14000)], with(1, None), Body::unmap(0x10000, 0x4000)),
            ("munmap of a part", vec![Within(0x11000, 0x12000)], holed(None), Body::unmap(0x11000, 0x1000)),
            ("mprotect of a part", vec![Within(0x11000, 0x12000)], holed(Some(part())), {
                Body::Protect { start: 0x11000, len: 0x1000, perms: part().perms, stack: 0 }
            }),
            ("mmap", vec![Somewhere(0x8000)], and(placed()), Body::map(placed())),
            ("mmap of a fixed address", vec![Within(0x40000, 0x48000)], and(placed()), Body::map(placed())),
            ("mprotect", vec![Within(0x10000, 0x14000)], with(1, Some(read_only())), protect),
            ("mremap", vec![Within(0x10000, 0x14000), Somewhere(0x6000)], moved_to, moved),
            ("a smaller heap", vec![Break(0x2000)], with(0, Some(heap(0x2000))), Body::unmap(0x2000, 0x3000)),
            ("a larger heap", vec![Break(0x9000)], with(0, Some(heap(0x9000))), {
                Body::map(Vma { start: 0x5000, ..heap(0x9000) })
            }),
            ("shmat", vec![Attach(9)], and(attached()), Body::map(attached())),
            ("shmat over a mapping", vec![Attach(9)], with(2, Some(replacing())), Body::map(replacing())),
            ("shmdt", vec![Detach(0x60000)], before()[..3].to_vec(), Body::unmap(0x60000, 0x8000)),
        ];
        for (call, changes, after, event) in cases {
            let removal = matches!(event, Body::Unmap { .. });
            // The snapshot shows the call's effect already, or does not yet.
            for (shown, told) in [(after.clone(), false), (before(), false), (after.clone(), true), (before(), true)] {
                if told && !removal {
                    continue;
                }
                let case = format!("{call}, shown: {}, told before: {told}", shown == after);
                let event = |ts| Event::new(ts, Source::Ebpf, event.clone());
                let mut rec = Reconciler::default();
                let mut out = Vec::new();
                // Only what eBPF traces can drift.
                rec.pass(Event::new(1, Source::Ebpf, Body::Mark { label: "traced".into() }), &mut out);
                rec.pass(sync(10, 9, before()), &mut out);
                if told {
                    rec.pass(event(35), &mut out);
                }
                out.clear();
                let agreed = shown == if told { after.clone() } else { before() };
                rec.pass(sync_with(40, 39, shown, 35, &changes), &mut out);
                let alone = matches!(out.as_slice(), [Event { body: Body::Synced { drift_bytes: 0, .. }, .. }]);
                assert!(alone, "{case}: {out:#?}");
                assert!(rec.uncompared() || agreed, "{case}: the next snapshot is to be compared there");
                if !told {
                    rec.pass(event(50), &mut out);
                }
                out.clear();
                rec.pass(sync(60, 59, after.clone()), &mut out);
                let agrees = matches!(out.last(), Some(Event { body: Body::Synced { drift_bytes: 0, .. }, .. }));
                assert!(agrees, "{case}, then told: {out:#?}");
                assert!(!rec.uncompared(), "{case}");
            }
        }
    }

    /// Of memory the kernel places, only as much is left alone as the calls
    /// in progress map. What else the model lacks is corrected, and drift.
    #[test]
    fn calls_in_progress_hide_no_more_than_they_map() {
        let mut rec = Reconciler::default();
        let mut out = Vec::new();
        let known = || anon(0x1000, 0x2000, "rw-p");
        rec.pass(Event::new(1, Source::Ebpf, Body::map(known())), &mut out);
        rec.pass(sync(10, 9, vec![known()]), &mut out);
        out.clear();
        let vmas = vec![known(), anon(0x10000, 0x18000, "rw-p"), anon(0x20000, 0x24000, "rw-p")];
        rec.pass(sync_with(20, 19, vmas, 18, &[PendingChange::Somewhere(0x4000)]), &mut out);
        let [Event { body: Body::Map { vma, .. }, .. }, Event { body: Body::Synced { drift_bytes, .. }, .. }] =
            out.as_slice()
        else {
            panic!("{out:#?}")
        };
        assert_eq!((vma.start, vma.end, *drift_bytes), (0x10000, 0x18000, 0x8000));
        // Attaching, the first snapshot tells all the model does not know.
        let mut rec = Reconciler::default();
        out.clear();
        rec.pass(sync_with(10, 9, vec![known()], 8, &[PendingChange::Somewhere(0x1000)]), &mut out);
        assert_eq!(ranges(&rec.shadow).len(), 1);
    }

    #[test]
    fn missed_changes_are_corrected_and_counted_as_drift() {
        let mut m = Model::default();
        m.apply(traced(10, Body::map(anon(0x1000, 0x3000, "rw-p"))));
        m.apply(sync(11, 10, vec![anon(0x1000, 0x3000, "rw-p")]));
        // eBPF missed an munmap of the first page and a new mapping.
        m.apply(sync(20, 19, vec![anon(0x2000, 0x3000, "rw-p"), anon(0x8000, 0x9000, "r--p")]));
        assert_eq!(ranges(&m), vec![(0x2000, 0x3000, "rw-p".into()), (0x8000, 0x9000, "r--p".into())]);
        assert_eq!(m.drift_bytes(), 0x2000, "one page wrongly mapped, one page missing");
    }

    #[test]
    fn a_forked_childs_reconciler_finds_inherited_mappings_gone() {
        // The parent had two mappings; its child inherits both, and one goes
        // without a traced call (the C library's own munmap, which the
        // preload agent does not see).
        let mut parent = Model::default();
        parent.apply(traced(10, Body::map(anon(0x1000, 0x3000, "rw-p"))));
        parent.apply(traced(11, Body::map(anon(0x8000, 0x9000, "rw-p"))));
        let mut child = parent.inherit(77, 0, 12);
        let mut rec = Reconciler::with_shadow(child.address_space());
        let mut out = Vec::new();
        rec.pass(sync(20, 19, vec![anon(0x1000, 0x3000, "rw-p")]), &mut out);
        out.into_iter().for_each(|e| child.apply(e));
        assert_eq!(ranges(&child), vec![(0x1000, 0x3000, "rw-p".into())]);
        // An empty shadow would leave it there: the snapshot only lists
        // what exists.
        let mut stale = parent.inherit(77, 0, 12);
        let mut out = Vec::new();
        Reconciler::default().pass(sync(20, 19, vec![anon(0x1000, 0x3000, "rw-p")]), &mut out);
        out.into_iter().for_each(|e| stale.apply(e));
        assert_eq!(stale.vmas().count(), 2);
    }

    #[test]
    fn ranges_changed_during_the_read_are_left_for_the_next_snapshot() {
        let mut rec = Reconciler::default();
        let mut out = Vec::new();
        rec.pass(traced(10, Body::map(anon(0x1000, 0x3000, "rw-p"))), &mut out);
        // The snapshot was read from 15 to 25; at 20 the mapping was
        // unmapped, but the snapshot read that part before the change.
        rec.pass(traced(20, Body::unmap(0x1000, 0x2000)), &mut out);
        out.clear();
        rec.pass(sync(25, 15, vec![anon(0x1000, 0x3000, "rw-p")]), &mut out);
        assert!(matches!(out.as_slice(), [Event { body: Body::Synced { drift_bytes: 0, .. }, .. }]), "{out:?}");
        // The same list read after the change: the page is still mapped,
        // whatever the unmap said.
        out.clear();
        rec.pass(sync(30, 26, vec![anon(0x1000, 0x3000, "rw-p")]), &mut out);
        assert!(out.iter().any(|e| matches!(e.body, Body::Map { .. })), "{out:?}");
    }

    /// Without root, only /proc shows the mapping that malloc makes for a
    /// large block. A snapshot that lacks it takes no block allocated since
    /// its read began: the block may lie there again. It takes an older one,
    /// whose free, made during the read, may arrive after the snapshot.
    #[test]
    fn a_snapshot_takes_no_block_allocated_during_its_read() {
        const LEN: u64 = 40 << 20;
        let (at, block) = (0x7f00_0000_0000, 0x7f00_0000_0010);
        let agent = |ts, body| Event { tid: 7, ..Event::new(ts, Source::Agent, body) };
        let alloc = |ts| agent(ts, Body::Alloc { addr: block, size: LEN - 0x1000, stack: 1 });
        let free = |ts| agent(ts, Body::Free { addr: block, size: None, stack: 2 });
        let mapped = || vec![anon(at, at + LEN, "rw-p")];
        for reconciled in [true, false] {
            let (mut rec, mut model) = (Reconciler::default(), Model::default());
            let mut pass = |event: Event| {
                let mut out = Vec::new();
                if reconciled {
                    rec.pass(event, &mut out)
                } else {
                    out.push(event)
                }
                out.into_iter().for_each(|e| model.apply(e));
                (model.heap().len(), model.heap().error_count(), model.vmas().count())
            };
            pass(agent(1, Body::HeapTraced { from_start: true }));
            pass(alloc(5));
            assert_eq!(pass(sync(10, 9, mapped())), (1, 0, 1));
            // Freed, and allocated again after the snapshot read from 12
            // to 18 passed its place.
            pass(free(11));
            pass(alloc(16));
            assert_eq!(pass(sync(18, 12, vec![])), (1, 0, 0), "reconciled: {reconciled}");
            assert_eq!(pass(free(20)), (0, 0, 0));
            // The free of 33 comes after the snapshot read from 31 to 37.
            pass(alloc(21));
            assert_eq!(pass(sync(30, 29, mapped())), (1, 0, 1));
            assert_eq!(pass(sync(37, 31, vec![])), (0, 0, 0), "reconciled: {reconciled}");
            assert_eq!(pass(free(33)), (0, 0, 0), "paired with the block the snapshot took");
            let total = model.heap().total();
            assert_eq!((total.allocs, total.frees, model.heap().threads()[&7].frees_done), (3, 3, 3));
        }
    }

    /// The bodies a snapshot passed at `ts` (read from `ts - 1`) turns into,
    /// applied to `model` too.
    fn synced(rec: &mut Reconciler, model: &mut Model, ts: u64, vmas: Vec<Vma>) -> Vec<Body> {
        let mut out = Vec::new();
        rec.pass(sync(ts, ts - 1, vmas), &mut out);
        out.iter().for_each(|e| model.apply_ref(e));
        out.into_iter().map(|e| e.body).collect()
    }

    /// What a comparison finds wrong counts as drift once eBPF traces, also
    /// before it has told of a first change; without eBPF it does not count.
    #[test]
    fn drift_counts_as_soon_as_ebpf_traces() {
        let ring = || anon(0x20000, 0x61000, "rw-s");
        for (src, expected) in [(Source::Ebpf, 0x41000), (Source::Launcher, 0)] {
            let (mut rec, mut model) = (Reconciler::default(), Model::default());
            let mut out = Vec::new();
            rec.pass(Event::new(1, src, Body::Collection { method: "as told".into() }), &mut out);
            out.iter().for_each(|e| model.apply_ref(e));
            let before = vec![anon(0x1000, 0x3000, "rw-p")];
            synced(&mut rec, &mut model, 10, before.clone());
            assert_eq!(model.drift_bytes(), 0, "the first comparison learns what was mapped before");
            synced(&mut rec, &mut model, 20, [before, vec![ring()]].concat());
            assert_eq!((model.drift_bytes(), model.vma_count()), (expected, 2), "{src:?}");
        }
    }

    #[test]
    fn a_snapshot_like_the_last_over_the_same_mappings_is_synced_alone() {
        let (mut rec, mut model) = (Reconciler::default(), Model::default());
        let at_rest = vec![anon(0x1000, 0x3000, "rw-p"), anon(0x8000, 0x9000, "r--p")];
        let alone = |bodies: &[Body]| matches!(bodies, [Body::Synced { drift_bytes: 0, .. }]);
        assert_eq!(synced(&mut rec, &mut model, 10, at_rest.clone()).len(), 3, "both mappings, then synced");
        for ts in [20, 30, 40] {
            assert!(alone(&synced(&mut rec, &mut model, ts, at_rest.clone())));
        }
        // A mapping the snapshots do not show, which eBPF reported wrongly.
        let mut out = Vec::new();
        rec.pass(traced(45, Body::map(anon(0x20000, 0x21000, "rw-p"))), &mut out);
        out.iter().for_each(|e| model.apply_ref(e));
        let bodies = synced(&mut rec, &mut model, 50, at_rest.clone());
        assert!(
            matches!(bodies.as_slice(), [Body::Unmap { .. }, Body::Synced { drift_bytes: 0x1000, .. }]),
            "{bodies:?}"
        );
        assert!(alone(&synced(&mut rec, &mut model, 60, at_rest.clone())));
        // Another list: compared.
        let bodies = synced(&mut rec, &mut model, 70, at_rest[..1].to_vec());
        assert!(matches!(bodies.as_slice(), [Body::Unmap { .. }, Body::Synced { .. }]), "{bodies:?}");
        assert_eq!(ranges(&model), vec![(0x1000, 0x3000, "rw-p".into())]);
        assert_eq!(model.syncs(), 7, "every snapshot synced");
    }

    fn moved(ts: u64, from: u64, to: u64, len: u64) -> Event {
        let body = Body::Remap {
            old_start: from,
            old_len: len,
            new_start: to,
            new_len: len,
            begin_ns: ts - 1,
            stack: NO_STACK,
        };
        traced(ts, body)
    }

    #[test]
    fn a_move_during_the_first_read_is_no_drift_at_the_next_comparison() {
        let mut rec = Reconciler::default();
        let mut out = Vec::new();
        // Mapped before tracing started, so the model never had it, and
        // moved at 20 while the first snapshot was read, from 15 to 25,
        // which shows it where it was: the move creates nothing, and the
        // comparison leaves both ranges alone.
        rec.pass(traced(12, Body::map(anon(0x20000, 0x21000, "r--p"))), &mut out);
        rec.pass(moved(20, 0x1000, 0x8000, 0x2000), &mut out);
        rec.pass(sync(25, 15, vec![anon(0x1000, 0x3000, "rw-p"), anon(0x20000, 0x21000, "r--p")]), &mut out);
        // Where it was is known to be empty since.
        assert_eq!(rec.unknown(), [(0x8000, 0xa000)]);
        rec.pass(sync(40, 35, vec![anon(0x8000, 0xa000, "rw-p"), anon(0x20000, 0x21000, "r--p")]), &mut out);
        let mut model = Model::default();
        out.into_iter().for_each(|e| model.apply(e));
        assert_eq!(ranges(&model), vec![(0x8000, 0xa000, "rw-p".into()), (0x20000, 0x21000, "r--p".into())]);
        assert_eq!((model.syncs(), model.drift_bytes()), (2, 0));
        assert!(rec.unknown().is_empty());
    }

    #[test]
    fn a_move_from_where_the_model_never_knew_is_no_drift_either() {
        let mut rec = Reconciler::default();
        let mut out = Vec::new();
        rec.pass(traced(12, Body::map(anon(0x20000, 0x21000, "r--p"))), &mut out);
        // A call protects it as the first snapshot is read: left alone.
        let read = vec![anon(0x1000, 0x3000, "rw-p"), anon(0x20000, 0x21000, "r--p")];
        rec.pass(sync_with(25, 15, read, 20, &[PendingChange::Within(0x1000, 0x3000)]), &mut out);
        assert_eq!(rec.unknown(), [(0x1000, 0x3000)]);
        rec.pass(
            traced(
                27,
                Body::Protect { start: 0x1000, len: 0x2000, perms: Perms::parse("r--p").unwrap(), stack: NO_STACK },
            ),
            &mut out,
        );
        // Then moved, and once more, before the next comparison.
        rec.pass(moved(30, 0x1000, 0x8000, 0x2000), &mut out);
        rec.pass(moved(32, 0x8000, 0xc000, 0x2000), &mut out);
        assert_eq!(rec.unknown(), [(0xc000, 0xe000)]);
        rec.pass(sync(40, 35, vec![anon(0xc000, 0xe000, "r--p"), anon(0x20000, 0x21000, "r--p")]), &mut out);
        let mut model = Model::default();
        out.into_iter().for_each(|e| model.apply(e));
        assert_eq!(ranges(&model), vec![(0xc000, 0xe000, "r--p".into()), (0x20000, 0x21000, "r--p".into())]);
        assert_eq!(model.drift_bytes(), 0);
        // Elsewhere, a mapping no event made is drift, as before.
        let mut out = Vec::new();
        let vmas = vec![anon(0xc000, 0xe000, "r--p"), anon(0x20000, 0x21000, "r--p"), anon(0x30000, 0x31000, "rw-p")];
        rec.pass(sync(60, 55, vmas), &mut out);
        assert!(matches!(out.last(), Some(Event { body: Body::Synced { drift_bytes: 0x1000, .. }, .. })), "{out:?}");
    }
}
