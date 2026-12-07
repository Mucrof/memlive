//! glibc's chunk headers in the memory the hex view shows.
//!
//! glibc keeps each block in a chunk that starts 16 bytes before the block,
//! with two words of header:
//!
//! - The word just before the block holds the chunk's size. Its low three
//!   bits are flags: `PREV_INUSE` (the chunk before is in use),
//!   `IS_MMAPPED` (the chunk is mapped on its own) and the arena's.
//! - The word before that holds the size of the chunk before, but only
//!   while that chunk is free. While it is in use, glibc lends the word to
//!   its block as usable space: a 24-byte block in a 32-byte chunk ends in
//!   the next chunk's first word. A chunk mapped on its own has both words
//!   to itself.
//!
//! The model knows where live blocks start, not glibc's layout, and other
//! allocators put no header before their blocks. So a word counts as a
//! header only when the bytes agree: the size word before a live block must
//! give a chunk that fits the block. From such a chunk on, each next
//! chunk's size word follows from the size of the one before, which finds
//! the headers of free chunks and of blocks from before tracing too.

use mlv_core::Model;
use mlv_core::heap::{Allocation, Heap};
use mlv_core::pages::PAGE_SIZE;

/// Set in a chunk's size word when the chunk before it is in use.
const PREV_INUSE: u64 = 1;
/// Set in a chunk's size word when the chunk is mapped on its own.
const IS_MMAPPED: u64 = 2;
/// The flag bits of a size word.
const SIZE_BITS: u64 = 7;
/// Bytes of a word, glibc's `SIZE_SZ`.
const WORD: u64 = 8;
/// Bytes from a chunk's start to its block's.
const HEADER: u64 = 16;
/// The smallest chunk on 64-bit systems.
const MIN_CHUNK: u64 = 32;
/// glibc aligns chunks and their sizes to this on x86-64 and on aarch64.
const ALIGNMENT: u64 = 16;
/// Most chunks one walk steps through: about the chunks a screen of the
/// hex view can show, many times over. Every step goes at least
/// [`MIN_CHUNK`] bytes forward, so a walk ends anyway at the range's end.
const MAX_STEPS: usize = 4096;

/// The chunk size glibc gives a request of `size` bytes: room for the
/// request and the size word, aligned, and at least [`MIN_CHUNK`].
fn chunk_for(size: u64) -> u64 {
    size.saturating_add(WORD + ALIGNMENT - 1).max(MIN_CHUNK) & !(ALIGNMENT - 1)
}

/// Whether `field`, the word before a block of `size` bytes, is the size
/// word of a chunk that holds the block and ends within `room` bytes of
/// the chunk's start. A chunk in an arena is the size glibc gives the
/// request, or up to [`MIN_CHUNK`] bytes more: glibc keeps a remainder too
/// small to be a chunk of its own, as when realloc shrinks a block. A
/// block mapped on its own may sit anywhere in its chunk, past an offset
/// that aligns it.
fn holds(field: u64, size: u64, room: u64) -> bool {
    let chunk = field & !SIZE_BITS;
    if !chunk.is_multiple_of(ALIGNMENT) || chunk > room {
        return false;
    }
    if field & IS_MMAPPED != 0 {
        return chunk >= size.saturating_add(HEADER);
    }
    let want = chunk_for(size);
    chunk >= want && chunk - want < MIN_CHUNK
}

/// The blocks a walk starts from, for `[start, end)`: those whose size word
/// is in the range or up to a page before it, and the block that reaches
/// into the range from before it, whose size tells where the next chunk
/// starts.
fn walk_starts(heap: &Heap, start: u64, end: u64) -> Vec<(u64, &Allocation)> {
    let from = start.saturating_sub(PAGE_SIZE);
    let mut starts: Vec<(u64, &Allocation)> = heap.prev_before(start).filter(|(a, _)| *a >= from).into_iter().collect();
    for (a, al) in heap.overlapping(start, end.saturating_add(HEADER)) {
        if starts.last().is_none_or(|(last, _)| *last < a) {
            starts.push((a, al));
        }
    }
    starts
}

/// The pages [`chunk_headers`] reads for `[start, end)` beyond the range's
/// own: those of the size words of the blocks its walks start from.
pub fn header_pages(heap: &Heap, start: u64, end: u64) -> Vec<u64> {
    let mut pages: Vec<u64> = walk_starts(heap, start, end)
        .iter()
        .filter_map(|(a, _)| a.checked_sub(WORD))
        .map(|w| w - w % PAGE_SIZE)
        .filter(|p| *p < start - start % PAGE_SIZE || *p >= end)
        .collect();
    pages.dedup();
    pages
}

/// The addresses of the words of glibc's chunk headers in `[start, end)`,
/// in order. `word` gives the 8-byte word at an address where it was read,
/// and `None` where it was not: a walk stops there.
pub fn chunk_headers(model: &Model, start: u64, end: u64, word: impl Fn(u64) -> Option<u64>) -> Vec<u64> {
    let heap = model.heap();
    let mut found = Vec::new();
    for (a, al) in walk_starts(heap, start, end) {
        let Some(chunk) = a.checked_sub(HEADER) else { continue };
        let Some(vma) = model.vma_at(a).filter(|v| v.start <= chunk) else { continue };
        let Some(field) = word(chunk + WORD) else { continue };
        if !holds(field, al.size, vma.end - chunk) {
            continue;
        }
        if field & IS_MMAPPED != 0 {
            found.extend([chunk, chunk + WORD]);
            continue;
        }
        walk(heap, chunk, field, vma.end, end, &word, &mut found);
    }
    found.retain(|w| (start..end).contains(w));
    found.sort_unstable();
    found.dedup();
    found
}

/// Follows the chunks from the one at `chunk`, whose size word is `field`,
/// to the next live block's, which starts a walk of its own, or to `end`,
/// or to `limit`, the end of the mapping: each chunk's size word is a
/// header, and so is the word before it when the chunk before is free.
fn walk(
    heap: &Heap,
    mut chunk: u64,
    mut field: u64,
    limit: u64,
    end: u64,
    word: &impl Fn(u64) -> Option<u64>,
    found: &mut Vec<u64>,
) {
    for _ in 0..MAX_STEPS {
        found.push(chunk + WORD);
        if field & PREV_INUSE == 0 {
            found.push(chunk);
        }
        let next = chunk + (field & !SIZE_BITS);
        if next >= end || next + HEADER > limit {
            return;
        }
        // The next chunk is a live block's, whose own walk goes on from
        // it, or a live block covers its size word: then the bytes and
        // the model disagree (the program changed them since), and what
        // follows is not known.
        if heap.overlapping(next + WORD, next + HEADER + 1).next().is_some() {
            return;
        }
        let Some(next_field) = word(next + WORD) else { return };
        let size = next_field & !SIZE_BITS;
        if next_field & IS_MMAPPED != 0 || size < MIN_CHUNK || !size.is_multiple_of(ALIGNMENT) || size > limit - next {
            return;
        }
        (chunk, field) = (next, next_field);
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use mlv_core::vma::classify;
    use mlv_core::{Body, Event, Perms, Source, Vma};

    use super::*;

    const ARENA: u64 = 0x7f00_0000_0000;

    fn model(blocks: &[(u64, u64)]) -> Model {
        let mut m = Model::default();
        let perms = Perms::parse("rw-p").unwrap();
        let vma = Vma {
            start: ARENA,
            end: ARENA + 0x21000,
            perms,
            offset: 0,
            dev: (0, 0),
            inode: 0,
            name: None,
            kind: classify(perms, 0, None),
        };
        m.apply(Event::new(1, Source::ProcPoll, Body::map(vma)));
        m.apply(Event::new(1, Source::Agent, Body::HeapTraced { from_start: true }));
        for &(addr, size) in blocks {
            m.apply(Event::new(2, Source::Agent, Body::Alloc { addr, size, stack: 1 }));
        }
        m
    }

    /// Memory as glibc lays it out: a chunk per `(size, in use)`, from the
    /// arena's start, each size word with `PREV_INUSE` as glibc sets it, and
    /// a free chunk's size repeated in the next chunk's first word.
    fn arena(chunks: &[(u64, bool)]) -> HashMap<u64, u64> {
        let mut words = HashMap::new();
        let (mut at, mut before_in_use) = (ARENA, true);
        for &(size, in_use) in chunks {
            words.insert(at + WORD, size | if before_in_use { PREV_INUSE } else { 0 });
            if !before_in_use {
                // Set by the chunk before, which is free.
                assert!(words.contains_key(&at), "the free chunk's size is repeated");
            }
            if !in_use {
                words.insert(at + size, size);
            }
            (at, before_in_use) = (at + size, in_use);
        }
        words
    }

    #[test]
    fn the_size_word_before_each_block_is_a_header_and_the_word_before_it_only_after_a_free_chunk() {
        // A 24-byte block in a 32-byte chunk, which uses the next chunk's
        // first word; a free chunk of 64; a block of 64 in a chunk of 80;
        // then the top chunk.
        let words = arena(&[(32, true), (64, false), (80, true), (0x100, true)]);
        let m = model(&[(ARENA + 16, 24), (ARENA + 32 + 64 + 16, 64)]);
        let found = chunk_headers(&m, ARENA, ARENA + 0x200, |a| words.get(&a).copied().or(Some(0)));
        let free = ARENA + 32;
        let second = free + 64;
        let top = second + 80;
        // The free chunk's first word is the first block's last; the second
        // block's chunk follows a free chunk, which put its size there.
        assert_eq!(found, vec![ARENA + 8, free + 8, second, second + 8, top + 8]);
    }

    #[test]
    fn nothing_is_a_header_where_the_word_before_a_block_does_not_fit_it() {
        // Blocks of another allocator, side by side without headers: the
        // word before each holds data of the block before it.
        let m = model(&[(ARENA, 64), (ARENA + 64, 64), (ARENA + 128, 64)]);
        let data: HashMap<u64, u64> = (0..32).map(|i| (ARENA + 8 * i, 0x4141_4141_4141_4141)).collect();
        assert!(chunk_headers(&m, ARENA, ARENA + 0x100, |a| data.get(&a).copied()).is_empty());
        // Small numbers that do not fit either: a size of 64 before a
        // block of 64 would leave no room for its size word.
        let small: HashMap<u64, u64> = (0..32).map(|i| (ARENA + 8 * i, 64 | PREV_INUSE)).collect();
        assert!(chunk_headers(&m, ARENA, ARENA + 0x100, |a| small.get(&a).copied()).is_empty());
    }

    #[test]
    fn a_block_mapped_on_its_own_has_both_words_and_no_chunk_after_it() {
        let m = model(&[(ARENA + 16, 100 << 10)]);
        let words: HashMap<u64, u64> = [(ARENA, 0), (ARENA + 8, 0x22000 | IS_MMAPPED)].into();
        // The chunk would end past the mapping: not a header.
        assert!(chunk_headers(&m, ARENA, ARENA + 0x100, |a| words.get(&a).copied()).is_empty());
        let words: HashMap<u64, u64> = [(ARENA, 0), (ARENA + 8, 0x1a000 | IS_MMAPPED)].into();
        assert_eq!(chunk_headers(&m, ARENA, ARENA + 0x100, |a| words.get(&a).copied()), vec![ARENA, ARENA + 8]);
    }

    #[test]
    fn a_walk_starts_from_a_block_above_the_range_and_stops_where_the_bytes_were_not_read() {
        // A block of 1 KiB starting above the range, then free chunks.
        let words = arena(&[(0x410, true), (0x40, false), (0x40, true), (0x200, true)]);
        let m = model(&[(ARENA + 16, 0x400), (ARENA + 0x450 + 16, 0x30)]);
        let (start, end) = (ARENA + 0x400, ARENA + 0x500);
        assert_eq!(header_pages(m.heap(), start, end), Vec::<u64>::new(), "the block's header is on the range's page");
        let found = chunk_headers(&m, start, end, |a| words.get(&a).copied().or(Some(0)));
        assert_eq!(found, vec![ARENA + 0x418, ARENA + 0x450, ARENA + 0x458, ARENA + 0x498]);
        // Without the words of the first chunk, the walk from it finds
        // nothing: the free chunk's header stays unknown.
        let found = chunk_headers(&m, start, end, |a| (a >= start).then(|| words.get(&a).copied().unwrap_or(0)));
        assert_eq!(found, vec![ARENA + 0x450, ARENA + 0x458, ARENA + 0x498]);
    }
}
