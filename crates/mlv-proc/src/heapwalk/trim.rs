//! What `malloc_trim(0)` would give back of the chunks a walk read, and
//! the blocks malloc mapped on their own.

use std::collections::{BTreeMap, HashMap};
use std::time::Instant;

use mlv_core::pages::PageFlags;
use mlv_core::walk::{HeapWalk, TrimRange};

use crate::heapwalk::chunks::Raw;
use crate::heapwalk::memory::Window;
use crate::heapwalk::{CHUNK_HDR, HEAP_MAX, IS_MMAPPED, MINSIZE, PAGE, SIZE_BITS};

/// Reads which pages of the ranges `malloc_trim(0)` would give back are in
/// RAM, while the threads are still stopped, so that the figure is of the same
/// moment as the records. Pages of the kernel's shared zero page cost no RAM
/// and are not counted. Past the walk's `deadline`, what is left stays unknown.
pub(super) fn measure_trim(pid: u32, walk: &mut HeapWalk, deadline: Instant) {
    let Ok(mut scanner) = crate::pagemap::PageScanner::open(pid) else { return };
    let mut runs = Vec::new();
    for arena in &mut walk.arenas {
        // Past the deadline nothing more is read, and an arena whose heaps
        // were not all classified has no ranges worked out: either way, what
        // malloc_trim would give back of it is not known.
        let mut in_time = Instant::now() < deadline;
        let mut known = in_time;
        for r in &mut arena.trim {
            in_time = in_time && Instant::now() < deadline;
            if !in_time {
                known = false;
                break;
            }
            runs.clear();
            match scanner.scan(r.start, r.end, 0, &mut runs) {
                Ok(_) => {
                    r.resident = runs
                        .iter()
                        .filter(|p| p.flags.has(PageFlags::PRESENT) && !p.flags.has(PageFlags::ZERO))
                        .map(|p| p.end.min(r.end).saturating_sub(p.start.max(r.start)))
                        .sum();
                }
                Err(_) => known = false,
            }
        }
        arena.trim_known = known;
    }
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
    /// The heaps of thread arenas: start -> (arena, previous heap, size).
    pub(super) heaps: &'a BTreeMap<u64, (u64, u64, u64)>,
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

/// Pages looked at for blocks mapped on their own in one walk, and after
/// the end of a block (or the start of an area) before the area is left:
/// they bound the time the threads stand still in an anonymous area that
/// holds no blocks.
pub(super) const MAPPED_SCAN_PAGES: u32 = 1 << 16;

pub(super) const MAPPED_RESYNC_PAGES: u32 = 64;

/// The block mapped on its own whose mapping starts at `pos`, a page that
/// is not past `end`: its chunk, the block's usable size as
/// malloc_usable_size gives it, and where its mapping ends. The chunk is
/// at `pos`, or, for a block aligned beyond 16 bytes (memalign and its
/// relatives), where the block meets the alignment, with its distance from
/// `pos` in its first word. Its mapping ends at a page boundary right
/// after the chunk (the block may use all but the header), or 16 bytes
/// after it, as glibc 2.43 maps them (a next chunk's header, whose first
/// word the block may use, as in an arena).
pub(super) fn mapped_block(w: &mut Window, pos: u64, end: u64) -> Option<(u64, u64, u64)> {
    // Sums are checked: a size that wrapped around the address space would end
    // the block before it starts, and the scan would go back.
    let at = |w: &mut Window, chunk: u64| -> Option<(u64, u64, u64)> {
        if chunk.checked_add(MINSIZE)? > end || w.u64(chunk)? != chunk - pos {
            return None;
        }
        let field = w.u64(chunk + 8)?;
        let size = field & !SIZE_BITS;
        if field & IS_MMAPPED == 0 || size < MINSIZE || !size.is_multiple_of(16) {
            return None;
        }
        let tight = chunk.checked_add(size)?;
        let loose = tight.checked_add(CHUNK_HDR)?;
        if tight <= end && tight.is_multiple_of(PAGE) {
            Some((chunk, size - CHUNK_HDR, tight))
        } else if loose <= end && loose.is_multiple_of(PAGE) {
            Some((chunk, size - CHUNK_HDR / 2, loose))
        } else {
            None
        }
    };
    // memalign's chunk lies where the block meets the alignment: at the
    // first multiple of it (less the header) past the mapping's start, or
    // one alignment further (older versions want a minimum chunk before
    // it). glibc made it by mapping a plain chunk first and moving it
    // there, keeping its end, and that first header stays at the start: the
    // aligned chunk is looked for only behind such a header, ending where
    // it does (so a page without a block costs a read or two), and the
    // chunk at the start is taken when there is none.
    let plain = at(w, pos)?;
    let mut align = 32u64;
    while pos.checked_add(align).is_some_and(|a| a < plain.2) {
        let chunk = (pos + CHUNK_HDR).next_multiple_of(align) - CHUNK_HDR;
        for chunk in [chunk, chunk + align] {
            if chunk > pos
                && let Some(found) = at(w, chunk)
                && found.2 == plain.2
            {
                return Some(found);
            }
        }
        let Some(next) = align.checked_mul(2) else { break };
        align = next;
    }
    Some(plain)
}
