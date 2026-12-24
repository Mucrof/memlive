//! What malloc has from the system, arena by arena, for the Heap tab: how much of
//! it is in blocks in use, how much is free but still in RAM, and how much
//! `malloc_trim(0)` would give back.
//!
//! The figures have three sources:
//!
//! - The model has the live blocks, and the mappings of each arena.
//! - [`mlv_core::ram`] counts what is in RAM. The sum over the arenas is what
//!   the tab says of all of them.
//! - The latest heap walk read malloc's own records. They say which regions
//!   belong to one arena, which threads use it, and what `malloc_trim(0)` would
//!   have given back at that moment.
//!
//! Without a walk, each region of a thread's arena is an arena for itself, and
//! the threads that use it are those with live blocks in it.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::time::{Duration, Instant};

use mlv_core::arena::{ARENA_SIZE, ArenaId};
use mlv_core::chunks::ArenaUse;
use mlv_core::ram::{Part, Ram};
use mlv_core::walk::{MallocReport, WalkedArena};
use mlv_core::{Model, Vma, VmaKind};

use crate::app::App;
use crate::footprint::thread_time;
use crate::heapview::malloc_report;
use crate::history::Mode;

/// While the moment shown moves on by itself, counting the arenas takes at most one
/// part in this many of the time.
const SHARE: u32 = 10;

/// A count that takes no longer than this is made for every frame.
const QUICK: Duration = Duration::from_millis(2);

/// The tab says how often the arenas are counted if the figures shown can be older
/// than this.
const OLD: Duration = Duration::from_secs(1);

/// What malloc has from the system.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Arenas {
    /// The main arena, then the others by address, then the blocks mapped on
    /// their own.
    pub rows: Vec<ArenaRow>,
    /// All of them together.
    pub sum: Figures,
    /// Whether it is the memory of glibc's malloc, so that what malloc adds to the
    /// blocks is known. Without a block and without a walk, memlive takes it to be.
    pub chunks: bool,
}

/// An arena, or the blocks mapped on their own.
#[derive(Clone, Debug, PartialEq)]
pub struct ArenaRow {
    pub id: ArenaId,
    /// Where it starts, or where the first of its mappings does.
    pub start: u64,
    /// Which one it is of the arenas in the latest walk's report.
    pub walked: Option<usize>,
    /// The threads that use it. `None` if memlive does not know of any.
    pub threads: Option<Vec<u32>>,
    pub figures: Figures,
}

/// What memory of malloc's is used for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Figures {
    pub used: ArenaUse,
    /// `None` if memlive has not read which of its pages are in RAM.
    pub in_ram: Option<InRam>,
    /// What `malloc_trim(0)` would have given back at the latest walk, if that is
    /// known.
    pub trim: Option<u64>,
    /// There can be blocks in it that memlive does not know: some of it is from
    /// before tracing started, and no walk read it, or blocks were left out on
    /// request.
    pub partly_unknown: bool,
}

/// What of it is in RAM, in bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InRam {
    /// Blocks in use, with what malloc adds to them.
    pub blocks: u64,
    pub free: u64,
    /// In use or free: memlive cannot tell.
    pub unknown: u64,
}

impl InRam {
    pub fn total(&self) -> u64 {
        self.blocks + self.free + self.unknown
    }
}

impl Figures {
    /// How much of the free memory lies outside its longest stretch: 0 if all of
    /// it is in one piece.
    pub fn fragmentation(&self) -> f64 {
        let ArenaUse { free, largest_free, .. } = self.used;
        if free == 0 { 0.0 } else { 1.0 - largest_free.min(free) as f64 / free as f64 }
    }

    /// Free memory that takes up no RAM.
    pub fn free_elsewhere(&self) -> u64 {
        self.in_ram.map_or(0, |ram| self.used.free.saturating_sub(ram.free))
    }

    fn add(&mut self, other: &Figures) {
        self.used.add(&other.used);
        if let Some(ram) = other.in_ram {
            let sum = self.in_ram.get_or_insert_default();
            sum.blocks += ram.blocks;
            sum.free += ram.free;
            sum.unknown += ram.unknown;
        }
        self.partly_unknown |= other.partly_unknown;
    }
}

impl ArenaRow {
    /// The blocks that malloc mapped on their own. They are in no arena.
    pub fn standalone(&self) -> bool {
        self.id == ArenaId::OnTheirOwn
    }
}

/// Whether the walk left `arena` out: a thread was changing it, or there was no
/// time for it.
pub fn left_out(arena: &WalkedArena) -> bool {
    arena.system_mem > 0 && arena.heaps.is_empty()
}

/// What `malloc_trim(0)` would have given back of `arena`; `None` if the walk did
/// not read all of it.
fn trim_of(arena: &WalkedArena) -> Option<u64> {
    (arena.trim_known && !left_out(arena)).then(|| arena.trim_resident())
}

/// Whether the walk showed that the heap is another allocator's: it was there
/// already, but glibc's malloc had no memory from the system.
fn of_another(model: &Model, report: &MallocReport) -> bool {
    let nothing = report.mapped == 0 && report.arenas.iter().all(|arena| arena.system_mem == 0);
    let there = |v: &Vma| v.kind == VmaKind::Heap && model.born_ns(v.start) < report.ts_ns;
    nothing && !report.arenas.is_empty() && model.vmas().any(there)
}

/// The start of the region of a thread's arena that holds `addr`.
fn region_of(addr: u64) -> u64 {
    addr - addr % ARENA_SIZE
}

/// Which arena a walked one is. A thread's arena can have several regions. The
/// first one holds its records, and gives it its name.
fn id_of(arena: &WalkedArena) -> ArenaId {
    if arena.main {
        return ArenaId::Main;
    }
    let mut regions = arena.heaps.iter().map(|heap| region_of(heap.0));
    let of_records = region_of(arena.state);
    // They are listed from the newest one back.
    let first = regions.clone().find(|&at| at == of_records).or_else(|| regions.next_back());
    ArenaId::At(first.unwrap_or(of_records))
}

impl Arenas {
    /// Those of `model`.
    pub fn of(model: &Model) -> Arenas {
        let heap = model.heap();
        let report = malloc_report(model).map(|report| &**report);
        let chunks = heap.in_glibc_chunks() && !report.is_some_and(|report| of_another(model, report));
        // What glibc's records say is nothing of another allocator's memory.
        let report = report.filter(|_| chunks);
        let walked = Walked::of(model, report);
        let ram = Ram::of(model);
        let arenas = model.arenas();
        let mut rows: HashMap<ArenaId, Counted> = HashMap::new();
        let mut count = |id: ArenaId, part: &Vma| {
            let (start, end) = (part.start, part.end);
            let in_ram = |what| ram.bytes_in(model, what, start, end);
            let row = rows.entry(id).or_insert_with(|| Counted::new(id, start));
            let reserved = part.perms.is_none();
            row.row.figures.add(&Figures {
                used: model.arena_use(part, id, chunks),
                in_ram: Some(InRam {
                    blocks: in_ram(Part::Blocks),
                    free: in_ram(Part::Free),
                    unknown: in_ram(Part::Unknown),
                }),
                trim: None,
                partly_unknown: !reserved && !heap.is_fresh(start, end),
            });
            row.read += if reserved { 0 } else { model.residency().read_in(start, end) };
            for (_, block) in heap.overlapping(start, end) {
                row.allocated(block.tid);
            }
        };
        for v in model.vmas() {
            walked.cut(v, arenas.of(v), &mut count);
        }
        let mut rows: Vec<ArenaRow> = rows.into_values().map(|row| row.finish(model, report)).collect();
        // No block is left in what malloc mapped for blocks on their own.
        rows.retain(|row| !row.standalone() || row.figures.used.blocks > 0);
        rows.sort_by_key(|row| (row.standalone(), row.id != ArenaId::Main, row.start));
        let mut sum = Figures::default();
        rows.iter().for_each(|row| sum.add(&row.figures));
        let read = report.filter(|report| !report.arenas.is_empty());
        sum.trim = read.and_then(|report| report.arenas.iter().map(trim_of).sum());
        Arenas { rows, sum, chunks }
    }
}

/// The memory that the latest walk found to be of an arena, besides `[heap]`:
/// `[start, end)` and whose it is, in address order.
///
/// The model knows the regions of arenas by their shape, but not which of them are of
/// the same arena. And where the main arena's heap cannot grow, malloc maps more
/// memory for it, which looks like any other.
#[derive(Default)]
struct Walked(Vec<(u64, u64, ArenaId)>);

/// Private memory without a file, which malloc's is.
fn anonymous(v: &Vma) -> bool {
    matches!(v.kind, VmaKind::Anon | VmaKind::Guard | VmaKind::Malloc)
}

/// Whether `[start, end)` is still mapped as malloc maps memory.
fn in_place(model: &Model, start: u64, end: u64) -> bool {
    let mut at = start;
    for v in model.overlapping(start, end) {
        if v.start > at || !anonymous(v) {
            return false;
        }
        at = v.end;
    }
    at >= end
}

impl Walked {
    fn of(model: &Model, report: Option<&MallocReport>) -> Walked {
        let mut parts = Vec::new();
        for arena in report.iter().flat_map(|report| &report.arenas) {
            let id = id_of(arena);
            parts.extend(arena.heaps.iter().map(|&(start, end)| match id {
                // Of a region, malloc uses only the first part yet.
                ArenaId::At(_) => (region_of(start), region_of(start).saturating_add(ARENA_SIZE), id),
                _ => (start, end, id),
            }));
        }
        parts.retain(|&(start, end, _)| in_place(model, start, end));
        parts.sort_unstable_by_key(|part| part.0);
        Walked(parts)
    }

    /// Calls `count` for each part of `v` that is of an arena. By its shape, `v` is
    /// memory of `by_shape`.
    fn cut(&self, v: &Vma, by_shape: Option<ArenaId>, count: &mut impl FnMut(ArenaId, &Vma)) {
        let mut part = |id: ArenaId, start: u64, end: u64| match (start, end) == (v.start, v.end) {
            true => count(id, v),
            false if start < end => count(id, &Vma { start, end, ..v.clone() }),
            false => {}
        };
        // What no walk has found. Regions in full use can be one mapping. Only a walk
        // tells which of them are of the same arena, so each counts as one.
        let unwalked = |part: &mut dyn FnMut(ArenaId, u64, u64), mut at: u64, end: u64| {
            while let Some(id) = by_shape.filter(|_| at < end) {
                let (id, next) = match id {
                    ArenaId::At(_) => (ArenaId::At(region_of(at)), region_of(at).saturating_add(ARENA_SIZE).min(end)),
                    id => (id, end),
                };
                part(id, at, next);
                at = next;
            }
        };
        let mut at = v.start;
        if anonymous(v) {
            let first = self.0.partition_point(|walked| walked.1 <= v.start);
            for &(start, end, whose) in self.0[first..].iter().take_while(|walked| walked.0 < v.end) {
                unwalked(&mut part, at, start);
                part(whose, start.max(at), end.min(v.end));
                at = end.min(v.end);
            }
        }
        unwalked(&mut part, at, v.end);
    }
}

/// An arena while its mappings are counted.
struct Counted {
    row: ArenaRow,
    /// How much of it a scan of its pages has read.
    read: u64,
    /// The threads that allocated its live blocks, and the last one seen.
    threads: HashSet<u32>,
    last: u32,
}

impl Counted {
    fn new(id: ArenaId, start: u64) -> Counted {
        let start = if let ArenaId::At(base) = id { base } else { start };
        let row = ArenaRow { id, start, walked: None, threads: None, figures: Figures::default() };
        Counted { row, read: 0, threads: HashSet::new(), last: 0 }
    }

    /// Thread `tid` allocated a live block in it.
    #[inline]
    fn allocated(&mut self, tid: u32) {
        if tid != self.last {
            self.last = tid;
            self.threads.insert(tid);
        }
    }

    fn finish(self, model: &Model, report: Option<&MallocReport>) -> ArenaRow {
        let Counted { mut row, read, threads: by_blocks, .. } = self;
        if read == 0 {
            row.figures.in_ram = None;
        }
        let arenas = report.map_or(&[][..], |report| &report.arenas);
        row.walked = arenas.iter().position(|arena| id_of(arena) == row.id);
        let walked = row.walked.map(|i| &arenas[i]);
        row.figures.trim = walked.and_then(trim_of);
        let running = |threads: Vec<u32>| -> Vec<u32> {
            let mut threads: Vec<u32> = threads.into_iter().filter(|tid| model.threads().contains_key(tid)).collect();
            threads.sort_unstable();
            threads
        };
        let by_blocks = running(by_blocks.into_iter().collect());
        // Where the walk found no arena of any thread, it did not know how to.
        let found = arenas.iter().any(|arena| !arena.threads.is_empty());
        row.threads = match walked.filter(|_| found).map(|arena| running(arena.threads.clone())) {
            Some(threads) if !threads.is_empty() || by_blocks.is_empty() => Some(threads),
            _ => Some(by_blocks).filter(|threads| !threads.is_empty()),
        };
        row
    }
}

/// The arenas as they were counted last.
pub(crate) struct Kept {
    arenas: Rc<Arenas>,
    /// The state of the model: its count of events and the moment of its last.
    of: (u64, u64),
    at: Instant,
    /// The CPU time that the count took.
    took: Duration,
}

impl App {
    /// The arenas of the model shown. They are counted again once it changed. For a
    /// large heap, that is not at every frame: a count looks at each live block.
    pub(crate) fn arenas(&self) -> Rc<Arenas> {
        let view = self.view();
        let of = (view.generation(), view.last_ts_ns());
        let now = self.now();
        let mut kept = self.heap.arenas.borrow_mut();
        if let Some(kept) = &*kept {
            if kept.of == of {
                return kept.arenas.clone();
            }
            // Otherwise the user went to this moment, and wants to know of it.
            let next = kept.at + kept.took * SHARE;
            if self.moves_on() && kept.took > QUICK && now < next {
                self.redraw_by(next);
                return kept.arenas.clone();
            }
        }
        let began = thread_time();
        let arenas = Rc::new(Arenas::of(view));
        *kept = Some(Kept { arenas: arenas.clone(), of, at: now, took: thread_time().saturating_sub(began) });
        arenas
    }

    /// How long it takes until the arenas are counted again, if that is more than a
    /// second.
    pub(crate) fn arenas_counted_every(&self) -> Option<Duration> {
        let took = self.heap.arenas.borrow().as_ref()?.took;
        Some(took * SHARE).filter(|&every| every > OLD && self.moves_on())
    }

    /// Whether the moment shown moves on by itself.
    fn moves_on(&self) -> bool {
        match self.mode {
            Mode::Live => self.is_live() && self.core.is_none() && self.view().exited().is_none(),
            Mode::History { playing, .. } => playing,
            Mode::Frozen(_) => false,
        }
    }
}

#[cfg(test)]
mod tests;
