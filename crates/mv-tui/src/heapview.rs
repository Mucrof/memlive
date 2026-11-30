//! Views of the allocator layer: allocation sites, arenas with their
//! fragmentation and bloat, and comparison with a baseline. Everything here is
//! computed from the model on demand.

use std::collections::HashMap;

use mv_core::heap::{Heap, StackId};
use mv_core::pages::PAGE_SIZE;
use mv_core::{Model, VmaKind};

/// What solo mode keeps: everything else is dimmed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Solo {
    Site(String),
    Thread(u32),
}

/// The name of the site of `stack`, or a placeholder while names are not
/// known yet.
pub fn site_name(heap: &Heap, stack: StackId) -> String {
    match heap.stack(stack) {
        None if stack == mv_core::heap::NO_STACK => "(no stack captured)".into(),
        Some(st) if st.site().is_some() => st.site().unwrap_or_default().to_string(),
        Some(st) if !st.frames.is_empty() && st.names.is_empty() => format!("(stack #{stack}, naming…)"),
        _ => format!("(stack #{stack})"),
    }
}

/// A short form of a C++ or Rust function name for tables: no argument list.
pub fn short_name(name: &str) -> &str {
    match name.find('(') {
        Some(i) if i > 0 => &name[..i],
        _ => name,
    }
}

/// One row of the Sites tab: every stack with the same site, together.
#[derive(Clone, Debug, Default)]
pub struct SiteRow {
    pub name: String,
    pub live_bytes: u64,
    pub live_count: u64,
    pub allocs: u64,
    pub frees: u64,
    pub allocated_bytes: u64,
    /// Live bytes now minus at the baseline, if there is one.
    pub growth: Option<i64>,
    /// Stacks of this site, for the inspector.
    pub stacks: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SiteSort {
    Live,
    Count,
    Churn,
    Growth,
}

impl SiteSort {
    pub fn next(self) -> SiteSort {
        match self {
            SiteSort::Live => SiteSort::Count,
            SiteSort::Count => SiteSort::Churn,
            SiteSort::Churn => SiteSort::Growth,
            SiteSort::Growth => SiteSort::Live,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            SiteSort::Live => "live bytes",
            SiteSort::Count => "live blocks",
            SiteSort::Churn => "allocations",
            SiteSort::Growth => "growth since baseline",
        }
    }
}

pub fn site_rows(heap: &Heap, baseline: Option<&Baseline>, sort: SiteSort) -> Vec<SiteRow> {
    let mut rows: HashMap<String, SiteRow> = HashMap::new();
    for (&stack, t) in heap.sites() {
        let name = site_name(heap, stack);
        let row = rows.entry(name.clone()).or_insert_with(|| SiteRow { name, ..Default::default() });
        row.live_bytes += t.live_bytes;
        row.live_count += t.live_count;
        row.allocs += t.allocs;
        row.frees += t.frees;
        row.allocated_bytes += t.allocated_bytes;
        row.stacks += 1;
    }
    if let Some(b) = baseline {
        let mut before: HashMap<String, u64> = HashMap::new();
        for (&stack, t) in b.heap.sites() {
            // Names from the current heap: stacks named after the baseline.
            *before.entry(site_name(heap, stack)).or_default() += t.live_bytes;
        }
        for (name, row) in rows.iter_mut() {
            row.growth = Some(row.live_bytes as i64 - before.get(name).copied().unwrap_or(0) as i64);
        }
    }
    let mut rows: Vec<SiteRow> = rows.into_values().filter(|r| r.allocs > 0).collect();
    rows.sort_by(|a, b| {
        let key = |r: &SiteRow| match sort {
            SiteSort::Live => r.live_bytes as i64,
            SiteSort::Count => r.live_count as i64,
            SiteSort::Churn => r.allocs as i64,
            SiteSort::Growth => r.growth.unwrap_or(0),
        };
        key(b).cmp(&key(a)).then_with(|| a.name.cmp(&b.name))
    });
    rows
}

/// The state of the heap at a moment, to compare with.
#[derive(Clone, Debug)]
pub struct Baseline {
    pub heap: Heap,
    pub ts_ns: u64,
}

/// One allocator arena, for the Stats tab.
#[derive(Clone, Debug, Default)]
pub struct ArenaRow {
    pub name: String,
    pub start: u64,
    pub end: u64,
    /// Bytes mapped with access (the reserved, inaccessible part of an arena
    /// does not count).
    pub usable: u64,
    pub resident: u64,
    pub live: u64,
    pub blocks: u64,
    /// The largest stretch without a live block.
    pub largest_free: u64,
    /// Whether the arena existed before tracing: its live figures miss the
    /// blocks allocated before.
    pub partly_unknown: bool,
    /// The row of blocks mapped on their own: fragmentation does not apply.
    pub standalone: bool,
}

impl ArenaRow {
    pub fn free(&self) -> u64 {
        self.usable.saturating_sub(self.live)
    }

    /// Free but still in RAM: resident pages beyond what live blocks need.
    pub fn bloat(&self) -> u64 {
        self.resident.saturating_sub(self.live)
    }

    /// External fragmentation: the share of free memory not in the largest
    /// free extent (0% when all free memory is in one piece).
    pub fn fragmentation(&self) -> f64 {
        let free = self.free();
        if free == 0 || self.standalone { 0.0 } else { 1.0 - self.largest_free.min(free) as f64 / free as f64 }
    }
}

/// glibc's per-thread arenas are 64 MiB-aligned regions (HEAP_MAX_SIZE on
/// 64-bit systems), so everything in one such block belongs to one arena.
const ARENA_ALIGN: u64 = 64 << 20;

/// Arenas of the allocator: the brk heap, each 64 MiB-aligned arena, and all
/// blocks mapped on their own, together.
pub fn arena_rows(model: &Model) -> Vec<ArenaRow> {
    let heap = model.heap();
    let mut rows: Vec<ArenaRow> = Vec::new();
    let mut large = ArenaRow { name: "blocks mapped on their own".into(), standalone: true, ..Default::default() };
    for v in model.vmas() {
        let allocator = matches!(v.kind, VmaKind::Heap | VmaKind::Malloc);
        let has_blocks = heap.overlapping(v.start, v.end).next().is_some();
        if !allocator && !has_blocks {
            continue;
        }
        let usable = if v.perms.is_none() { 0 } else { v.len() };
        let counts = model.residency().counts(v.start, v.end);
        let live = heap.allocated_in(v.start, v.end);
        let blocks = heap.overlapping(v.start, v.end).count() as u64;
        let partly_unknown = !heap.is_fresh(v.start, v.end);
        let key = v.start & !(ARENA_ALIGN - 1);
        let name = if v.name.as_deref() == Some("[heap]") {
            "main arena (brk heap)".to_string()
        } else if v.start % ARENA_ALIGN == 0
            || rows.last().is_some_and(|r| r.start == key && r.name != "main arena (brk heap)")
        {
            format!("arena at {key:#x}")
        } else {
            // A large block mapped by itself.
            large.usable += usable;
            large.resident += counts.present * PAGE_SIZE;
            large.live += live;
            large.blocks += blocks;
            large.partly_unknown |= partly_unknown;
            continue;
        };
        match rows.last_mut() {
            Some(r) if r.name == name => {
                r.end = v.end;
                r.usable += usable;
                r.resident += counts.present * PAGE_SIZE;
                r.live += live;
                r.blocks += blocks;
                r.partly_unknown |= partly_unknown;
            }
            _ => rows.push(ArenaRow {
                name,
                start: v.start,
                end: v.end,
                usable,
                resident: counts.present * PAGE_SIZE,
                live,
                blocks,
                largest_free: 0,
                partly_unknown,
                standalone: false,
            }),
        }
    }
    // Largest free extent: the longest stretch of an arena's usable memory
    // between live blocks.
    for r in rows.iter_mut() {
        let mut largest = 0u64;
        for v in model.overlapping(r.start, r.end).filter(|v| !v.perms.is_none()) {
            let mut pos = v.start;
            for (a, al) in heap.overlapping(v.start, v.end) {
                largest = largest.max(a.saturating_sub(pos));
                pos = pos.max(a + al.size);
            }
            largest = largest.max(v.end.saturating_sub(pos));
        }
        r.largest_free = largest;
    }
    if large.blocks > 0 {
        large.largest_free = 0;
        rows.push(large);
    }
    rows
}
