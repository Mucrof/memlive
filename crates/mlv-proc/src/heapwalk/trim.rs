//! What `malloc_trim(0)` would give back of the chunks a walk read.

use std::collections::HashMap;
use std::time::Instant;

use mlv_core::pages::PageFlags;
use mlv_core::walk::TrimRange;

use crate::heapwalk::arenas::Heaps;
use crate::heapwalk::chunks::Raw;
use crate::heapwalk::{CHUNK_HDR, HEAP_MAX, MINSIZE, PAGE, Unfinished};

/// Finds out how much of the ranges that `malloc_trim(0)` would give back is in
/// RAM: `in_ram` says it of one, `None` where it cannot tell. Past the walk's
/// `deadline`, what is left stays unknown.
pub(super) fn measure_trim(
    unfinished: &mut Unfinished,
    deadline: Instant,
    mut in_ram: impl FnMut(u64, u64) -> Option<u64>,
) {
    let Unfinished { walk, damaged, .. } = unfinished;
    for (i, arena) in walk.arenas.iter_mut().enumerate() {
        // Past the deadline nothing more is read, and an arena whose heaps
        // were not all classified, or are damaged, has no ranges worked out:
        // either way, what malloc_trim would give back of it is not known.
        let mut in_time = Instant::now() < deadline;
        let mut known = in_time && !damaged.contains(&i);
        for r in &mut arena.trim {
            in_time = in_time && Instant::now() < deadline;
            if !in_time {
                known = false;
                break;
            }
            match in_ram(r.start, r.end) {
                Some(bytes) => r.resident = bytes,
                None => known = false,
            }
        }
        arena.trim_known = known;
    }
}

/// [`measure_trim`] by the page map of process `pid`, while its threads are still
/// stopped, so that the figure is of the same moment as the records. Pages of the
/// kernel's shared zero page cost no RAM and are not counted.
pub(super) fn measure_trim_of(pid: u32, unfinished: &mut Unfinished, deadline: Instant) {
    let Ok(mut scanner) = crate::pagemap::PageScanner::open(pid) else { return };
    let mut runs = Vec::new();
    measure_trim(unfinished, deadline, |start, end| {
        runs.clear();
        scanner.scan(start, end, 0, &mut runs).ok()?;
        let in_ram = runs.iter().filter(|p| p.flags.has(PageFlags::PRESENT) && !p.flags.has(PageFlags::ZERO));
        Some(in_ram.map(|p| p.end.min(end).saturating_sub(p.start.max(start))).sum())
    });
}

/// glibc's default trim threshold, used when `mp_` was not found.
pub(super) const DEFAULT_TRIM_THRESHOLD: u64 = 128 << 10;

/// What `malloc_trim(0)` does, for computing what it would give back from the
/// chunks a walk read.
pub(super) struct Trim<'a> {
    /// A thread arena's top shrinks only when it is at least this large.
    pub(super) threshold: u64,
    /// The unit in which brk moves back: a page, or a transparent huge page
    /// when glibc is asked to use them.
    pub(super) brk_page: u64,
    pub(super) heap_info: u64,
    /// Where the brk heap ends (the program break, rounded up to a page).
    pub(super) brk_end: Option<u64>,
    pub(super) heaps: &'a Heaps,
}

impl Trim<'_> {
    /// The page ranges `malloc_trim(0)` would give back of one arena, whose
    /// heaps or segments hold `parts` (chunks in address order each),
    /// merged and in address order. As glibc does: the fast bins' chunks
    /// merge with their free neighbours first (`free` says which chunks
    /// are free then); every free chunk then gives back the whole pages
    /// past its first 48 bytes; then the top shrinks: the main arena's by
    /// moving brk back, when brk still ends where the top does, to 33 bytes
    /// (in whole pages); a thread arena's by unmapping its newest heaps
    /// while they hold nothing but the top, then by the end of its top in
    /// whole pages, when the top is at least the trim threshold. `None` once
    /// `late` says the walk's deadline has passed.
    pub(super) fn ranges<'r>(
        &self,
        main: bool,
        parts: impl Iterator<Item = &'r [Raw]>,
        free: &dyn Fn(&Raw) -> bool,
        late: &mut dyn FnMut() -> bool,
    ) -> Option<Vec<TrimRange>> {
        let mut ranges: Vec<(u64, u64)> = Vec::new();
        let mut top: Option<(u64, u64)> = None;
        // Per thread heap, the free chunk that ends it, before its
        // fenceposts: it becomes the top when a newer heap goes.
        let mut tails: HashMap<u64, u64> = HashMap::new();
        for chunks in parts {
            let mut run: Option<(u64, u64)> = None;
            for r in chunks {
                if late() {
                    return None;
                }
                if free(r) {
                    run = Some(run.map_or((r.addr, r.size()), |(p, n)| (p, n + r.size())));
                } else if r.top() {
                    top = Some(run.take().map_or((r.addr, r.size()), |(p, n)| (p, n + r.size())));
                } else if let Some((p, n)) = run.take() {
                    ranges.extend(free_pages(p, n));
                }
            }
            if let Some((p, n)) = run {
                ranges.extend(free_pages(p, n));
                tails.insert(p & !(HEAP_MAX - 1), n);
            }
        }
        if let Some((mut ts, mut tsz)) = top {
            let end = (ts + tsz).next_multiple_of(PAGE);
            if main {
                let extra = tsz.saturating_sub(MINSIZE + 1) / self.brk_page * self.brk_page;
                if self.brk_end == Some(end) && extra > 0 {
                    ranges.push(((ts + tsz - extra).next_multiple_of(PAGE), end));
                }
            } else {
                let mut h = ts & !(HEAP_MAX - 1);
                // Each heap once at most: damaged links could make a loop.
                let mut left = self.heaps.len();
                while ts == h + self.heap_info && left > 0 {
                    left -= 1;
                    let Some(&(_, prev, size)) = self.heaps.get(&h) else { break };
                    let Some(&(_, _, prev_size)) = self.heaps.get(&prev).filter(|_| prev != 0 && prev != h) else {
                        break;
                    };
                    // The fencepost and the free chunk before it, if any,
                    // become the top, when the older heap has room left.
                    let tail = tails.get(&prev).copied().unwrap_or(0);
                    let new_size = 2 * CHUNK_HDR + tail;
                    if new_size + (HEAP_MAX - prev_size) < MINSIZE + PAGE {
                        break;
                    }
                    ranges.push((h, h + size));
                    (ts, tsz, h) = (prev + prev_size - new_size, new_size, prev);
                }
                let extra = tsz.saturating_sub(MINSIZE + 1) / PAGE * PAGE;
                if tsz >= self.threshold && extra > 0 {
                    ranges.push((ts + tsz - extra, ts + tsz));
                }
            }
        }
        ranges.sort_unstable();
        let mut merged: Vec<TrimRange> = Vec::new();
        for (start, end) in ranges {
            match merged.last_mut() {
                Some(last) if start <= last.end => last.end = last.end.max(end),
                _ => merged.push(TrimRange { start, end, resident: 0 }),
            }
        }
        Some(merged)
    }
}

/// The whole pages `malloc_trim` gives back of a free chunk at `p` of
/// `size` bytes: those past its first 48 bytes (its header and list
/// links), if there is one.
fn free_pages(p: u64, size: u64) -> Option<(u64, u64)> {
    const KEPT: u64 = 48;
    if size <= PAGE - 1 + KEPT {
        return None;
    }
    let first = (p + KEPT).next_multiple_of(PAGE);
    let rest = size - (first - p);
    (rest >= PAGE).then(|| (first, first + rest / PAGE * PAGE))
}
