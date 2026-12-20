//! The filtered recording level: a recording that keeps the allocations of some
//! threads, of some call sites or of some sizes, and everything else the
//! program did.
//!
//! The filter sits between the sequencer and the recorder, so that the
//! recorder's model, from which keyframes are written, is the model of the
//! events it writes: a replay sees the kept blocks being allocated and
//! freed, and nothing of the others. A free is kept when the block it
//! frees was kept, whichever thread frees it; frees of blocks the filter
//! did not keep, or did not see allocated (before recording started), are
//! dropped, and so are heap walks, which describe the blocks of every site
//! and thread. What was dropped is counted.
//!
//! A site is named as `g` names a function (exactly, or as the end of a
//! qualified name, else as part of one), and an allocation belongs to it
//! when its call stack passes through the function: one of the stack's
//! return addresses lies in it. The functions are looked up in the files
//! the program maps, when their code is mapped; stacks seen before then
//! are judged again. Allocations wait for the first comparison with /proc
//! (`Synced`) of each program, which names every file mapped by then: a
//! launched program allocates before the first snapshot of its mappings
//! is read, and those allocations would otherwise be judged without the
//! code of its sites.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;

use crate::event::{Body, Event};
use crate::heap::{NO_STACK, StackId};
use crate::leaks::ExitScan;
use crate::symbols::{MappedFile, SymbolFinder, SymbolKind};
use crate::units::format_size;
use crate::vma::Vma;

/// What a filtered recording keeps of the allocator's calls.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Filter {
    /// Blocks allocated by these threads; by any thread if empty.
    pub threads: Vec<u32>,
    /// Blocks whose allocation's call stack passes through a function of
    /// one of these names; from anywhere if empty.
    pub sites: Vec<String>,
    /// Blocks of at least this many bytes.
    pub min_size: u64,
}

impl Filter {
    /// Whether it keeps everything.
    pub fn keeps_all(&self) -> bool {
        self.threads.is_empty() && self.sites.is_empty() && self.min_size == 0
    }

    /// What it keeps, in words, for the recording's header and reports.
    pub fn describe(&self) -> String {
        let mut parts = Vec::new();
        if !self.threads.is_empty() {
            let tids: Vec<String> = self.threads.iter().map(u32::to_string).collect();
            let word = if tids.len() == 1 { "thread" } else { "threads" };
            parts.push(format!("allocated by {word} {}", tids.join(", ")));
        }
        if !self.sites.is_empty() {
            let allocated = if parts.is_empty() { "allocated " } else { "" };
            parts.push(format!("{allocated}through {}", self.sites.join(" or ")));
        }
        if self.min_size > 0 {
            parts.push(format!("of at least {}", format_size(self.min_size)));
        }
        if parts.is_empty() { "every block".to_string() } else { format!("blocks {}", parts.join(", ")) }
    }
}

/// What a filter dropped.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Dropped {
    /// Allocations (and reallocations) it did not keep.
    pub allocs: u64,
    /// Frees of blocks it did not keep or did not see allocated.
    pub frees: u64,
    /// Heap walks.
    pub walks: u64,
}

/// How long an allocation waits for its call stack to be announced, in
/// the program's time, and how many events may wait with it.
const STACK_WAIT_NS: u64 = 1_000_000_000;
const MAX_HELD: usize = 1 << 20;

/// What an allocation waits for before it is judged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Wait {
    /// Its call stack's announcement.
    Stack,
    /// The first comparison of the program's mappings with /proc.
    Mappings,
}

/// A filter at work on one process's events.
pub struct Filtering {
    filter: Filter,
    threads: HashSet<u32>,
    finder: Option<Arc<dyn SymbolFinder>>,
    /// The files the program maps, for finding the sites' functions.
    files: Vec<MappedFile>,
    /// Files whose functions were looked up, by path and inode.
    searched: HashSet<(String, u64)>,
    /// The sites' functions, `[start, end)`.
    functions: Vec<(u64, u64)>,
    /// The frames of each stack seen, and whether it passes through a site.
    stacks: HashMap<StackId, (Vec<u64>, bool)>,
    /// The live blocks kept, by address.
    kept: HashSet<u64>,
    /// Events waiting, in order, behind an allocation whose stack has not
    /// been announced yet.
    held: VecDeque<Event>,
    /// Allocations judged without their stack, which was not announced in
    /// time: none were kept.
    pub unannounced: u64,
    /// Allocations judged before /proc showed the program's mappings,
    /// because that took longer than a second: kept only if the code of a
    /// site was known by then.
    pub unmapped: u64,
    /// Whether the mappings of the current program have been compared with
    /// /proc once (a `Synced` event since the start or the latest `Exec`).
    synced: bool,
    /// Allocations kept.
    pub kept_allocs: u64,
    pub dropped: Dropped,
    /// Sites no function was found for, in any file searched so far.
    found: HashSet<String>,
}

impl Filtering {
    /// `finder` looks the sites' functions up; without one, no stack
    /// passes through a site.
    pub fn new(filter: Filter, finder: Option<Arc<dyn SymbolFinder>>) -> Filtering {
        Filtering {
            threads: filter.threads.iter().copied().collect(),
            filter,
            finder,
            files: Vec::new(),
            searched: HashSet::new(),
            functions: Vec::new(),
            stacks: HashMap::new(),
            kept: HashSet::new(),
            held: VecDeque::new(),
            unannounced: 0,
            unmapped: 0,
            synced: false,
            kept_allocs: 0,
            dropped: Dropped::default(),
            found: HashSet::new(),
        }
    }

    pub fn filter(&self) -> &Filter {
        &self.filter
    }

    /// The sites no function has been found for so far.
    pub fn sites_not_found(&self) -> Vec<&str> {
        self.filter.sites.iter().filter(|s| !self.found.contains(*s)).map(String::as_str).collect()
    }

    /// The events to record, in order, of `events`. An allocation whose
    /// call stack has not been announced yet waits for it, and the events
    /// after it with it, for at most a second of the program's time: the
    /// sequencer orders events by time, and a stack is announced when its
    /// first use is read, which another thread's earlier use can precede.
    pub fn apply(&mut self, events: Vec<Event>) -> Vec<Event> {
        let mut out = Vec::with_capacity(events.len());
        for e in events {
            let ts = e.ts_ns;
            self.arrived(&e);
            self.held.push_back(e);
            self.release(ts, false, &mut out);
        }
        out
    }

    /// The events still held, at the end of the stream.
    pub fn finish(&mut self) -> Vec<Event> {
        let mut out = Vec::new();
        self.release(u64::MAX, true, &mut out);
        out
    }

    /// What is learned from an event as soon as it arrives: the code of the
    /// files mapped, and the stacks.
    fn arrived(&mut self, e: &Event) {
        match &e.body {
            Body::Map { vma, .. } => self.mapped(vma),
            Body::Exec { .. } => {
                // A new program: the old one's code is gone.
                self.files.clear();
                self.searched.clear();
                self.functions.clear();
                self.synced = false;
            }
            Body::Synced { .. } => self.synced = true,
            &Body::Unmap { start, len, .. } => self.unmapped(start, start.saturating_add(len)),
            Body::Stack { id, frames, .. } => {
                let through = self.through_site(frames);
                self.stacks.insert(*id, (frames.clone(), through));
            }
            _ => {}
        }
    }

    /// Why `e` cannot be judged yet, if it cannot: it is an allocation
    /// whose stack is not known yet, or made before the program's mappings
    /// are known.
    fn waits(&self, e: &Event) -> Option<Wait> {
        if self.filter.sites.is_empty() {
            return None;
        }
        let stack = match e.body {
            Body::Alloc { stack, .. } => stack,
            Body::Realloc { new, stack, .. } if new != 0 => stack,
            _ => return None,
        };
        if stack != NO_STACK && !self.stacks.contains_key(&stack) {
            Some(Wait::Stack)
        } else if !self.synced {
            Some(Wait::Mappings)
        } else {
            None
        }
    }

    /// Passes on the events held, in order, up to the first that still
    /// waits for its stack; with `all`, every one.
    fn release(&mut self, newest: u64, all: bool, out: &mut Vec<Event>) {
        while let Some(front) = self.held.front() {
            let overdue = all || newest.saturating_sub(front.ts_ns) > STACK_WAIT_NS || self.held.len() > MAX_HELD;
            if !overdue && self.waits(front).is_some() {
                break;
            }
            let e = self.held.pop_front().expect("checked above");
            match self.waits(&e) {
                Some(Wait::Stack) => self.unannounced += 1,
                Some(Wait::Mappings) => self.unmapped += 1,
                None => {}
            }
            self.decide(e, out);
        }
    }

    /// Passes `e` on, changed, or not.
    fn decide(&mut self, mut e: Event, out: &mut Vec<Event>) {
        match &e.body {
            Body::Exec { .. } => self.kept.clear(),
            &Body::Alloc { addr, size, stack } => {
                if !self.wanted(e.tid, size, stack) {
                    self.dropped.allocs += 1;
                    return;
                }
                self.kept.insert(addr);
                self.kept_allocs += 1;
            }
            &Body::Free { addr, .. } => {
                if !self.kept.remove(&addr) {
                    self.dropped.frees += 1;
                    return;
                }
            }
            &Body::Realloc { old, new, size, stack, .. } => {
                let old_kept = old != 0 && self.kept.remove(&old);
                let wanted = new != 0 && self.wanted(e.tid, size, stack);
                if new != 0 && !wanted {
                    self.dropped.allocs += 1;
                }
                if old != 0 && !old_kept {
                    self.dropped.frees += 1;
                }
                match (old_kept, wanted) {
                    (_, true) => {
                        self.kept.insert(new);
                        self.kept_allocs += 1;
                        // A block the recording never had becomes a new
                        // one, as realloc(NULL, size) makes.
                        if !old_kept && let Body::Realloc { old, .. } = &mut e.body {
                            *old = 0;
                        }
                    }
                    // The kept block was freed by moving it to a block that
                    // is not kept, or by realloc(p, 0).
                    (true, false) if new != 0 => {
                        // The realloc's call stack is the free's.
                        let stack = match e.body {
                            Body::Realloc { stack, .. } => stack,
                            _ => NO_STACK,
                        };
                        e.body = Body::Free { addr: old, size: None, stack };
                    }
                    (true, false) => {}
                    (false, false) => return,
                }
            }
            Body::HeapWalk(_) => {
                self.dropped.walks += 1;
                return;
            }
            // What points at a block kept may be one that is not.
            Body::ExitScan(scan) if scan.image().is_some() => {
                let why = format!(
                    "only {} were recorded, and memlive does not know what the others point to",
                    self.filter.describe()
                );
                e.body = Body::ExitScan(Arc::new(ExitScan::nothing(why)));
            }
            _ => {}
        }
        out.push(e);
    }

    fn wanted(&self, tid: u32, size: u64, stack: StackId) -> bool {
        (self.threads.is_empty() || self.threads.contains(&tid))
            && size >= self.filter.min_size
            && (self.filter.sites.is_empty() || self.stacks.get(&stack).is_some_and(|(_, through)| *through))
    }

    /// Whether a stack's return addresses pass through a site's function.
    /// A return address follows its call, so the byte before it is in the
    /// calling function even when the call is the function's last
    /// instruction.
    fn through_site(&self, frames: &[u64]) -> bool {
        frames.iter().any(|&f| {
            let pc = f.wrapping_sub(1);
            let i = self.functions.partition_point(|&(start, _)| start <= pc);
            i > 0 && pc < self.functions[i - 1].1
        })
    }

    /// Forgets the files mapped in `[start, end)`, and the sites' functions
    /// in their code: a program that maps and unmaps files all the time
    /// would grow the list without end, and another file mapped there later
    /// must not be taken for a site. A file unmapped everywhere is looked
    /// up again when it is mapped again.
    fn unmapped(&mut self, start: u64, end: u64) {
        if self.files.is_empty() || start >= end {
            return;
        }
        let before = self.files.len();
        self.files.retain(|f| f.end <= start || f.start >= end);
        if self.files.len() == before {
            return;
        }
        self.functions.retain(|&(s, e)| e <= start || s >= end);
        let files = &self.files;
        self.searched.retain(|(path, inode)| files.iter().any(|f| f.path == *path && f.inode == *inode));
    }

    /// Notes a mapping; when it maps a file's code, looks the sites up in
    /// that file.
    fn mapped(&mut self, vma: &Vma) {
        if self.filter.sites.is_empty() || self.finder.is_none() {
            return;
        }
        let Some(path) = vma.name.as_deref().filter(|n| n.starts_with('/') && !n.starts_with("/memfd:")) else {
            return;
        };
        if vma.inode == 0 {
            return;
        }
        let path = path.trim_end_matches(" (deleted)").to_string();
        self.files.push(MappedFile {
            path: path.clone(),
            start: vma.start,
            end: vma.end,
            offset: vma.offset,
            inode: vma.inode,
        });
        if !vma.perms.exec || !self.searched.insert((path.clone(), vma.inode)) {
            return;
        }
        let finder = self.finder.clone().expect("checked above");
        let maps: Vec<MappedFile> = self.files.iter().filter(|f| f.path == path).cloned().collect();
        let mut added = false;
        for site in &self.filter.sites {
            for f in finder.find(site, &maps).found {
                if f.kind == SymbolKind::Function && f.size > 0 {
                    self.functions.push((f.addr, f.addr.saturating_add(f.size)));
                    self.found.insert(site.clone());
                    added = true;
                }
            }
        }
        if added {
            self.functions.sort_unstable();
            self.functions.dedup();
            // Stacks seen before the code was known are judged again.
            let judged: Vec<(StackId, bool)> =
                self.stacks.iter().map(|(id, (frames, _))| (*id, self.through_site(frames))).collect();
            for (id, through) in judged {
                if let Some(s) = self.stacks.get_mut(&id) {
                    s.1 = through;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::Source;
    use crate::symbols::{FoundSymbol, SymbolSearch};
    use crate::vma::{Perms, VmaKind};

    /// Knows one function, `make_buffer` at 0x1100..0x1200 of /bin/demo.
    struct Finder;

    impl SymbolFinder for Finder {
        fn find(&self, name: &str, files: &[MappedFile]) -> SymbolSearch {
            let mut s = SymbolSearch::default();
            if name == "make_buffer" && files.iter().any(|f| f.path == "/bin/demo") {
                s.found.push(FoundSymbol {
                    name: "make_buffer(unsigned long)".into(),
                    addr: 0x1100,
                    size: 0x100,
                    kind: SymbolKind::Function,
                    path: "/bin/demo".into(),
                });
                s.exact = true;
            }
            s
        }
    }

    fn ev(tid: u32, body: Body) -> Event {
        Event { ts_ns: 1, tid, src: Source::Agent, body }
    }

    fn code() -> Event {
        let vma = Vma {
            start: 0x1000,
            end: 0x2000,
            perms: Perms::parse("r-xp").unwrap(),
            offset: 0,
            dev: (8, 1),
            inode: 7,
            name: Some("/bin/demo".into()),
            kind: VmaKind::Code,
        };
        ev(1, Body::map(vma))
    }

    /// The first comparison of the mappings with /proc.
    fn synced() -> Event {
        ev(0, Body::Synced { drift_bytes: 0, started_ns: 0 })
    }

    fn kinds(events: &[Event]) -> Vec<&'static str> {
        events
            .iter()
            .map(|e| match &e.body {
                Body::Alloc { .. } => "alloc",
                Body::Free { .. } => "free",
                Body::Realloc { old: 0, .. } => "realloc from nothing",
                Body::Realloc { .. } => "realloc",
                _ => "other",
            })
            .collect()
    }

    #[test]
    fn keeps_the_blocks_of_a_thread_and_their_frees_by_anyone() {
        let filter = Filter { threads: vec![2], ..Filter::default() };
        let mut f = Filtering::new(filter, None);
        let out = f.apply(vec![
            ev(1, Body::Alloc { addr: 0x10, size: 8, stack: 1 }),
            ev(2, Body::Alloc { addr: 0x20, size: 8, stack: 1 }),
            ev(1, Body::Free { addr: 0x20, size: None, stack: NO_STACK }),
            ev(2, Body::Free { addr: 0x10, size: None, stack: NO_STACK }),
            ev(2, Body::Free { addr: 0x30, size: None, stack: NO_STACK }),
        ]);
        assert_eq!(kinds(&out), ["alloc", "free"]);
        assert_eq!(f.dropped, Dropped { allocs: 1, frees: 2, walks: 0 });
    }

    #[test]
    fn keeps_the_blocks_allocated_through_a_function() {
        let filter = Filter { sites: vec!["make_buffer".into()], ..Filter::default() };
        let mut f = Filtering::new(filter, Some(Arc::new(Finder)));
        let out = f.apply(vec![
            code(),
            synced(),
            // Called from make_buffer, and from main elsewhere.
            ev(1, Body::Stack { id: 1, frames: vec![0x1180, 0x1500], cut: false }),
            ev(1, Body::Stack { id: 2, frames: vec![0x1500], cut: false }),
            // A return address just past the function's end: its last
            // instruction was the call.
            ev(1, Body::Stack { id: 3, frames: vec![0x1200], cut: false }),
            ev(1, Body::Alloc { addr: 0x10, size: 8, stack: 1 }),
            ev(1, Body::Alloc { addr: 0x20, size: 8, stack: 2 }),
            ev(1, Body::Alloc { addr: 0x30, size: 8, stack: 3 }),
        ]);
        let allocs: Vec<u64> = out
            .iter()
            .filter_map(|e| match e.body {
                Body::Alloc { addr, .. } => Some(addr),
                _ => None,
            })
            .collect();
        assert_eq!(allocs, [0x10, 0x30]);
        assert!(f.sites_not_found().is_empty());
    }

    #[test]
    fn allocations_before_the_first_snapshot_wait_for_the_code() {
        // A launched program allocates before /proc's first snapshot maps
        // its code: those allocations wait for it and are kept.
        let filter = Filter { sites: vec!["make_buffer".into()], ..Filter::default() };
        let mut f = Filtering::new(filter, Some(Arc::new(Finder)));
        let mut out = f.apply(vec![
            ev(1, Body::Stack { id: 1, frames: vec![0x1180], cut: false }),
            ev(1, Body::Alloc { addr: 0x10, size: 8, stack: 1 }),
            code(),
        ]);
        assert_eq!(kinds(&out), ["other"], "the stack passes, the allocation waits");
        out.extend(f.apply(vec![synced(), ev(1, Body::Alloc { addr: 0x20, size: 8, stack: 1 })]));
        assert_eq!(kinds(&out).iter().filter(|k| **k == "alloc").count(), 2);
        assert_eq!((f.dropped.allocs, f.unmapped), (0, 0));

        // A new program waits for its own first snapshot.
        let mut out = f.apply(vec![
            ev(1, Body::Exec { name: "demo".into() }),
            ev(1, Body::Alloc { addr: 0x30, size: 8, stack: 1 }),
        ]);
        assert_eq!(kinds(&out), ["other"]);
        out.extend(f.apply(vec![code(), synced()]));
        assert_eq!(kinds(&out), ["other", "alloc", "other", "other"]);
    }

    #[test]
    fn a_snapshot_that_never_comes_is_counted() {
        let filter = Filter { sites: vec!["make_buffer".into()], ..Filter::default() };
        let mut f = Filtering::new(filter, Some(Arc::new(Finder)));
        let at = |ts: u64, body: Body| Event { ts_ns: ts, tid: 1, src: Source::Agent, body };
        let mut out = f.apply(vec![
            at(1, Body::Stack { id: 1, frames: vec![0x1180], cut: false }),
            at(1, Body::Alloc { addr: 0x10, size: 8, stack: 1 }),
        ]);
        out.extend(f.apply(vec![at(2 + STACK_WAIT_NS, Body::Mark { label: "later".into() })]));
        assert_eq!(kinds(&out), ["other", "other"]);
        assert_eq!((f.unmapped, f.dropped.allocs), (1, 1));
    }

    #[test]
    fn an_allocation_waits_for_its_stack_to_be_announced() {
        let filter = Filter { sites: vec!["make_buffer".into()], ..Filter::default() };
        let mut f = Filtering::new(filter, Some(Arc::new(Finder)));
        let at = |ts: u64, body: Body| Event { ts_ns: ts, tid: 1, src: Source::Agent, body };
        let mut out = f.apply(vec![
            code(),
            synced(),
            // Another thread's use comes first in time, its announcement
            // later.
            at(10, Body::Alloc { addr: 0x10, size: 8, stack: 5 }),
            at(11, Body::Mark { label: "between".into() }),
        ]);
        assert_eq!(out.len(), 2, "only the mapping and the snapshot pass; the rest waits");
        out.extend(f.apply(vec![
            at(12, Body::Stack { id: 5, frames: vec![0x1180], cut: false }),
            at(12, Body::Alloc { addr: 0x20, size: 8, stack: 5 }),
        ]));
        assert_eq!(kinds(&out), ["other", "other", "alloc", "other", "other", "alloc"]);
        // A stack never announced: the allocation goes on a second later,
        // not kept.
        let mut out = f.apply(vec![at(20, Body::Alloc { addr: 0x30, size: 8, stack: 6 })]);
        out.extend(f.apply(vec![at(20 + 2 * STACK_WAIT_NS, Body::Mark { label: "later".into() })]));
        assert_eq!(kinds(&out), ["other"]);
        assert_eq!((f.unannounced, f.dropped.allocs), (1, 1));
        assert!(f.finish().is_empty());
    }

    #[test]
    fn reallocations_cross_the_filter_as_what_the_recording_saw() {
        let filter = Filter { min_size: 100, ..Filter::default() };
        let mut f = Filtering::new(filter, None);
        let out = f.apply(vec![
            ev(1, Body::Alloc { addr: 0x10, size: 8, stack: 1 }),
            // A small block grows past the threshold: a new block.
            ev(1, Body::Realloc { old: 0x10, new: 0x100, size: 200, begin_ns: 0, stack: 1 }),
            // A kept block grows: kept as it is.
            ev(1, Body::Realloc { old: 0x100, new: 0x400, size: 400, begin_ns: 0, stack: 1 }),
            // It shrinks below: it is freed, as far as the recording goes.
            ev(1, Body::Realloc { old: 0x400, new: 0x500, size: 50, begin_ns: 0, stack: 1 }),
            ev(1, Body::Free { addr: 0x500, size: None, stack: NO_STACK }),
        ]);
        assert_eq!(kinds(&out), ["realloc from nothing", "realloc", "free"]);
        assert_eq!(f.dropped, Dropped { allocs: 2, frees: 2, walks: 0 });
    }

    #[test]
    fn unmapped_files_and_their_functions_are_forgotten() {
        let filter = Filter { sites: vec!["make_buffer".into()], ..Filter::default() };
        let mut f = Filtering::new(filter, Some(Arc::new(Finder)));
        f.apply(vec![code(), synced()]);
        assert_eq!((f.files.len(), f.functions.len()), (1, 1));
        f.apply(vec![ev(1, Body::unmap(0x1000, 0x1000))]);
        assert!(f.files.is_empty() && f.functions.is_empty() && f.searched.is_empty());
        // Another file there is not taken for the site; the stack is judged
        // when it is announced, after the unmap.
        let out = f.apply(vec![
            ev(1, Body::Stack { id: 1, frames: vec![0x1180], cut: false }),
            ev(1, Body::Alloc { addr: 0x10, size: 8, stack: 1 }),
        ]);
        assert_eq!(kinds(&out), ["other"]);
        // Mapped again, it is looked up again.
        f.apply(vec![code()]);
        assert_eq!(f.functions.len(), 1);
    }

    #[test]
    fn describes_what_it_keeps() {
        let filter = Filter { threads: vec![12, 13], sites: vec!["grow".into()], min_size: 4096 };
        assert_eq!(filter.describe(), "blocks allocated by threads 12, 13, through grow, of at least 4 KiB");
        assert!(Filter::default().keeps_all());
    }
}
