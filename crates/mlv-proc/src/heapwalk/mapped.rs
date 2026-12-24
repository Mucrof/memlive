//! The blocks malloc mapped on their own, too large for an arena.
//!
//! Such a block's chunk starts at the start of its mapping, and says that it
//! was mapped and how long it is, which must agree with where the mapping ends
//! (see [`mapped_block`]). The kernel shows private anonymous mappings that
//! touch as one area: blocks, heaps of thread arenas, and what the program maps
//! for itself. A walk first follows each area from its start, block after
//! block, and looks at the next pages where nothing follows, for a while. malloc
//! counts the blocks it has mapped. Where it has more, as in a program with
//! memory of its own between them, [`search_every_page`] looks at the start of
//! every page that the program wrote.

use mlv_core::walk::{Chunk, ChunkState};

use crate::heapwalk::memory::Window;
use crate::heapwalk::{CHUNK_HDR, IS_MMAPPED, MINSIZE, PAGE, SIZE_BITS};

/// Pages looked at for blocks mapped on their own in one walk, and after
/// the end of a block (or the start of an area) before the area is left:
/// they bound the time the threads stand still in an anonymous area that
/// holds no blocks.
const MAPPED_SCAN_PAGES: u32 = 1 << 16;

const MAPPED_RESYNC_PAGES: u32 = 64;

/// How many pages [`search_every_page`] reads the start of in one system call: as many
/// places as one takes.
const HEADS: usize = 1024;

/// The memory [`search_every_page`] asks the kernel about in one question, for which
/// pages the program wrote: the kernel looks at each page there that has a page
/// table.
const SLICE: u64 = 1 << 30;

/// A block mapped on its own.
pub(super) struct Mapped {
    /// Its chunk, whose size gives the usable size that malloc_usable_size
    /// does. It counts as in use: a thread's cache can hold it too, which its
    /// lists tell.
    pub(super) chunk: Chunk,
    /// Its mapping.
    pub(super) region: (u64, u64),
}

/// The size of a chunk mapped on its own whose header is the words `before` and
/// `field`, `distance` bytes from the start of its mapping. `None` where they
/// are no such header.
fn mapped_size(before: u64, field: u64, distance: u64) -> Option<u64> {
    let size = field & !SIZE_BITS;
    let whole = size >= MINSIZE && size.is_multiple_of(16);
    (before == distance && field & SIZE_BITS == IS_MMAPPED && whole).then_some(size)
}

/// The block mapped on its own whose mapping starts at `pos`, a page that is
/// not past `end`. The chunk is at `pos`, or, for a block aligned beyond 16
/// bytes (memalign and its relatives), where the block meets the alignment,
/// with its distance from `pos` in its first word. Its mapping ends at a page
/// boundary right after the chunk (the block may use all but the header), or 16
/// bytes after it, as glibc 2.43 maps them (a next chunk's header, whose first
/// word the block may use, as in an arena).
pub(super) fn mapped_block(w: &mut Window, pos: u64, end: u64) -> Option<Mapped> {
    // Sums are checked: a size that wrapped around the address space would end
    // the block before it starts, and the scan would go back.
    let at = |chunk: u64, [before, field]: [u64; 2]| -> Option<Mapped> {
        if chunk.checked_add(MINSIZE)? > end {
            return None;
        }
        let size = mapped_size(before, field, chunk - pos)?;
        let tight = chunk.checked_add(size)?;
        let loose = tight.checked_add(CHUNK_HDR)?;
        let (usable, mapping_end) = if tight <= end && tight.is_multiple_of(PAGE) {
            (size - CHUNK_HDR, tight)
        } else if loose <= end && loose.is_multiple_of(PAGE) {
            (size - CHUNK_HDR / 2, loose)
        } else {
            return None;
        };
        let chunk = Chunk { addr: chunk, size: usable + CHUNK_HDR, state: ChunkState::Mapped };
        Some(Mapped { chunk, region: (pos, mapping_end) })
    };
    // memalign's chunk lies where the block meets the alignment: at the
    // first multiple of it (less the header) past the mapping's start, or
    // one alignment further (older versions want a minimum chunk before
    // it). glibc made it by mapping a plain chunk first and moving it
    // there, and that first header stays at the start: the aligned chunk is
    // looked for only behind such a header, within the size it has (so a page
    // without a block costs one small read), and the chunk at the start is taken
    // when there is none. The two need not end at the same place: realloc
    // changes the size of the aligned chunk, and where its mapping ends.
    //
    // The places are far apart, and only a header is read at each. Several alignments
    // lead to the same one.
    let head = w.heads(&[pos])[0];
    let first = mapped_size(head[0], head[1], 0)?.min(end - pos);
    let mut places = Vec::new();
    let mut align = 32u64;
    while align < first {
        let chunk = (pos + CHUNK_HDR).checked_next_multiple_of(align)? - CHUNK_HDR;
        places.extend([Some(chunk), chunk.checked_add(align)].into_iter().flatten());
        align *= 2;
    }
    places.retain(|&chunk| chunk > pos && chunk - pos < first);
    places.sort_unstable();
    places.dedup();
    let heads = w.heads(&places);
    let aligned = places.into_iter().zip(heads).find_map(|(chunk, head)| at(chunk, head));
    aligned.or_else(|| at(pos, head))
}

/// Goes along each of `areas`, parts of the program's anonymous memory, from its
/// start. `find` looks for something at a place, up to the end of its area, and says
/// where that ends: there it is asked next. Where it finds nothing, it is asked at the
/// next pages, for a while.
pub(super) fn along(w: &mut Window, areas: &[(u64, u64)], mut find: impl FnMut(&mut Window, u64, u64) -> Option<u64>) {
    let mut pages_left = MAPPED_SCAN_PAGES;
    for &(start, end) in areas {
        let (mut pos, mut search) = (start, MAPPED_RESYNC_PAGES);
        // Each block found, or page looked at, counts as a step: a program can
        // hold many blocks mapped on their own.
        while pos < end && search > 0 && pages_left > 0 && w.step(pos).is_ok() {
            if let Some(next) = find(w, pos, end) {
                (pos, search) = (next, MAPPED_RESYNC_PAGES);
                continue;
            }
            pos = (pos & !(PAGE - 1)) + PAGE;
            search -= 1;
            pages_left -= 1;
        }
    }
}

/// Looks for blocks at every page of `rest` that the program wrote, parts of
/// anonymous areas where none was found, until `missing` are found or the
/// walk's budget has run out.
pub(super) fn search_every_page(w: &mut Window, rest: &[(u64, u64)], missing: usize) -> Vec<Mapped> {
    let mut found: Vec<Mapped> = Vec::new();
    for &(start, end) in rest {
        let mut at = start.next_multiple_of(PAGE);
        while at < end {
            if w.step(at).is_err() {
                return found;
            }
            let to = end.min(at.saturating_add(SLICE));
            let parts = w.written(at, to);
            let mut pages = parts.iter().flat_map(|&(s, e)| (s..e).step_by(PAGE as usize));
            loop {
                // A block found is passed over.
                let heads: Vec<u64> = pages.by_ref().filter(|&page| page >= at).take(HEADS).collect();
                if heads.is_empty() {
                    break;
                }
                for (&page, [before, field]) in heads.iter().zip(w.heads(&heads)) {
                    if page < at || mapped_size(before, field, 0).is_none() {
                        continue;
                    }
                    if w.step(page).is_err() {
                        return found;
                    }
                    if let Some(block) = mapped_block(w, page, end) {
                        at = block.region.1;
                        found.push(block);
                        if found.len() == missing {
                            return found;
                        }
                    }
                }
                if w.step(heads[0]).is_err() {
                    return found;
                }
            }
            at = at.max(to);
        }
    }
    found
}
