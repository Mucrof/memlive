//! The steps along chunks: the walk over the headers of a heap or of a
//! segment of a main arena, the chunks it reads, and their index by
//! address.

use anyhow::Result;
use mlv_core::walk::Chunk;

use crate::heapwalk::memory::Window;
use crate::heapwalk::{CHUNK_HDR, HEAP_MAX, IS_MMAPPED, MINSIZE, NON_MAIN_ARENA, PAGE, PREV_INUSE, SIZE_BITS};

/// A chunk as the walk over the headers sees it, before the caches are
/// known: 24 bytes, as many as the [`Chunk`] it becomes in the walk's
/// result, which takes its place in memory once the program's threads go
/// on (see [`Unfinished`](super::Unfinished)).
#[derive(Clone, Copy, Debug)]
pub(super) struct Raw {
    pub(super) addr: u64,
    /// Its size, flags in the low bits a size leaves clear ([`IN_USE`],
    /// [`TOP`]), and in the highest 16 bits a fingerprint of its block's
    /// second word, which in a cached chunk is the tcache key (see
    /// [`fingerprint`]).
    pub(super) bits: u64,
    /// The first word of its block: in a free or cached chunk, the link to
    /// the next one (masked in a cached chunk).
    pub(super) link: u64,
}

/// In [`Raw::bits`]: the chunk is in use as far as its arena knows (the
/// next chunk's lowest bit); chunks in a thread's cache or a fast bin
/// count as in use.
pub(super) const IN_USE: u64 = 1;

/// In [`Raw::bits`]: the top chunk of its arena.
const TOP: u64 = 2;

/// In [`Raw::bits`]: the chunk is in a fast bin, free though it looks in
/// use.
pub(super) const FAST: u64 = 4;

/// The bits of [`Raw::bits`] that hold the size, whose lowest three bits
/// are the flags of its header (see [`SIZE_BITS`]): below 2^48, which no
/// mapping that holds a heap reaches (see [`chunk_end`]).
const RAW_SIZE: u64 = (1 << 48) - 8;

/// Where the fingerprint starts in [`Raw::bits`].
pub(super) const FINGERPRINT_AT: u32 = 48;

// The walk's result takes the place of the chunks read (see `Unfinished`).
const _: () = assert!(size_of::<Raw>() == size_of::<Chunk>() && align_of::<Raw>() == align_of::<Chunk>());

/// 16 bits of `word`, mixed from all of its: a chunk keeps them of its
/// block's second word instead of the word, 8 bytes less a chunk. A chunk
/// whose fingerprint is the key's has the word read again, which tells:
/// one chunk in 65 536 of the others has it too.
pub(super) fn fingerprint(word: u64) -> u64 {
    word.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> FINGERPRINT_AT
}

impl Raw {
    /// The chunk at `addr` of `size` bytes, with `flags`, whose block
    /// starts with the words `link` and `second`.
    pub(super) fn new(addr: u64, size: u64, flags: u64, link: u64, second: u64) -> Raw {
        Raw { addr, bits: size | flags | fingerprint(second) << FINGERPRINT_AT, link }
    }

    pub(super) fn size(&self) -> u64 {
        self.bits & RAW_SIZE
    }

    /// Whether the chunk is in use as far as the arena knows.
    pub(super) fn in_use(&self) -> bool {
        self.bits & IN_USE != 0
    }

    fn set_in_use(&mut self, in_use: bool) {
        self.bits = self.bits & !IN_USE | in_use as u64;
    }

    pub(super) fn top(&self) -> bool {
        self.bits & TOP != 0
    }

    pub(super) fn fast(&self) -> bool {
        self.bits & FAST != 0
    }

    /// The fingerprint of its block's second word.
    pub(super) fn fingerprint(&self) -> u64 {
        self.bits >> FINGERPRINT_AT
    }
}

/// The end of the chunk at `p` whose size field is `field`, if its size is
/// one glibc could have made (at least [`MINSIZE`], a multiple of 16) and it
/// ends by `end`. The sum is checked: the program's records can hold any
/// value, and a size that wrapped around the address space would move the
/// walk back. So each step moves forward by [`MINSIZE`] at least. A size of
/// 2^48 or more is none either: [`Raw`] has no room for it.
pub(super) fn chunk_end(p: u64, field: u64, end: u64) -> Option<u64> {
    let size = field & !SIZE_BITS;
    if size < MINSIZE || !size.is_multiple_of(16) || size > RAW_SIZE {
        return None;
    }
    p.checked_add(size).filter(|&next| next <= end)
}

/// Where a walk along the chunks of a heap ended.
#[derive(Debug, PartialEq)]
pub(super) enum End {
    /// At the heap's end.
    Heap,
    /// At this address, right after the fenceposts glibc leaves where the main
    /// arena goes on elsewhere: here the program moved the break itself
    /// (`sbrk`), and glibc went on behind the memory it took (see
    /// [`next_part`]).
    Break(u64),
    /// At the chunk at this address, where the heap is damaged, and how. The
    /// chunks before it hold together.
    Damage(u64, String),
}

/// Walks the chunks of `[start, end)` from `start`, adding them to `out`.
/// In the heap holding the arena's top chunk the walk must end exactly at
/// `top`; an older heap of a thread arena ends in a fencepost in its last
/// 32 bytes (a 16-byte chunk and a header of size 0). Each step moves
/// forward (see [`chunk_end`]), so at most (end − start) / MINSIZE chunks
/// are read, and the walk's budget is counted (see [`Window::step`]): an
/// error once it has run out, with `out` as it was.
///
/// A size written over with another that glibc could have made leads the walk
/// astray, and it breaks off some way behind the damage. The chunk after a free
/// one repeats that one's size: if the two disagreed on the way, the damage is
/// taken to be there.
pub(super) fn walk_chunks(
    w: &mut Window,
    out: &mut Vec<Raw>,
    start: u64,
    end: u64,
    top: Option<u64>,
) -> Result<End, String> {
    let first = out.len();
    let mut disagree = None;
    let ended = match along_chunks(w, out, start, end, top, &mut disagree) {
        Ok(ended @ (End::Heap | End::Break(_))) => return Ok(ended),
        Ok(End::Damage(at, why)) => match disagree {
            Some((chunks, before, why)) if before < at => {
                out.truncate(first + chunks);
                End::Damage(before, why)
            }
            _ => End::Damage(at, why),
        },
        Err(why) => {
            out.truncate(first);
            return Err(why);
        }
    };
    // Whether the last chunk is in use, the header after it says, which is
    // damaged: the chunk's links tell.
    if let Some(last) = out[first..].last_mut() {
        last.set_in_use(!in_a_bin(w, last));
    }
    Ok(ended)
}

/// [`walk_chunks`], with every chunk it read in `out`. `disagree` gets the first
/// place where a chunk does not repeat the size of the free one before it: how
/// many chunks were read before it, its address, and how.
fn along_chunks(
    w: &mut Window,
    out: &mut Vec<Raw>,
    start: u64,
    end: u64,
    top: Option<u64>,
    disagree: &mut Option<(usize, u64, String)>,
) -> Result<End, String> {
    let first = out.len();
    let mut p = start;
    // Chunks of MINSIZE bytes, then the top chunk or a fencepost.
    for _ in 0..=end.saturating_sub(start) / MINSIZE + 1 {
        w.step(p)?;
        let Some(field) = p.checked_add(8).and_then(|h| w.u64(h)) else {
            return Ok(End::Damage(p, "memlive could not read the chunk's header".into()));
        };
        let size = field & !SIZE_BITS;
        let read = out.len() - first;
        if read > 0 {
            let last = out.last_mut().expect("a chunk of this walk");
            last.set_in_use(field & PREV_INUSE != 0);
            if !last.in_use() && disagree.is_none() {
                let (is, says) = (last.size(), w.u64(p).unwrap_or(0));
                if is != says {
                    *disagree = Some((read, p, format!("the free chunk before it has {is:#x} bytes, not {says:#x}")));
                }
            }
        }
        if Some(p) == top {
            if p.checked_add(size) != Some(end) || size > RAW_SIZE {
                let why = format!("the top chunk's size field {field:#x} does not end at {end:#x}");
                return Ok(End::Damage(p, why));
            }
            out.push(Raw::new(p, size, TOP, 0, 0));
            return Ok(End::Heap);
        }
        if top.is_none()
            && (size == CHUNK_HDR && p.checked_add(2 * CHUNK_HDR) == Some(end)
                || size == 0 && p.checked_add(CHUNK_HDR) == Some(end))
        {
            // The fencepost glibc leaves at the end of an older heap when it
            // moves on to a newer one: a 16-byte chunk and a header of size 0
            // in the heap's last 32 bytes, or the latter alone in its last 16
            // when there was no room for more. A header of size 0 or 16
            // anywhere else is damage (zeros written over a header, say):
            // taken for the heap's end, it would leave what follows it
            // unwalked and unnamed, and the chunk before it taken for free.
            return Ok(End::Heap);
        }
        if top.is_some()
            && read > 0
            && field & !PREV_INUSE == CHUNK_HDR
            && let Some(behind) = behind_fenceposts(w, p)
        {
            return Ok(End::Break(behind));
        }
        let Some(next) = chunk_end(p, field, end).filter(|_| field & IS_MMAPPED == 0) else {
            return Ok(End::Damage(p, format!("the chunk's size field {field:#x} is impossible")));
        };
        if let Some(top) = top.filter(|&top| next > top) {
            let why = format!("the chunk's size field {field:#x} leads past the top chunk at {top:#x}");
            return Ok(End::Damage(p, why));
        }
        // Read now, while the window holds them: chains of cached chunks jump
        // across the heap, and following them through memory would read a
        // window per link.
        let link = w.u64(p + CHUNK_HDR).unwrap_or(0);
        let second = w.u64(p + CHUNK_HDR + 8).unwrap_or(0);
        out.push(Raw::new(p, size, IN_USE, link, second));
        p = next;
        if p >= end {
            return Ok(End::Heap);
        }
    }
    Ok(End::Damage(p, format!("there are more chunks than fit between {start:#x} and {end:#x}")))
}

/// Where the fenceposts end that start with the header of 16 bytes at `p`, if
/// they do at the end of a page, as the main arena's memory does. glibc leaves
/// two, each a header of 16 bytes, the second saying that the first is in use.
/// Where 48 bytes were left of the top chunk there are three: what is left
/// beside two is no chunk, but has a header.
fn behind_fenceposts(w: &mut Window, p: u64) -> Option<u64> {
    for behind in [p + 2 * CHUNK_HDR, p + 3 * CHUNK_HDR] {
        if w.u64(behind - 8) != Some(CHUNK_HDR | PREV_INUSE) {
            return None;
        }
        if behind.is_multiple_of(PAGE) {
            return Some(behind);
        }
    }
    None
}

/// Walks the part of the main arena that follows the fenceposts ending at
/// `from`, up to its top chunk at `top` or to other fenceposts, and says where it
/// starts and ends: `None` where none is found. The program can have taken any
/// number of bytes in between, and keep anything there, so the part is looked
/// for at every 16 bytes of the memory it wrote: the first place that holds what
/// glibc starts with, and from which the chunks fit (see [`SURE`]). That is
/// zeros, as the kernel gives them, and a chunk that says the one before it is
/// in use.
pub(super) fn next_part(
    w: &mut Window,
    out: &mut Vec<Raw>,
    from: u64,
    end: u64,
    top: u64,
) -> Result<Option<(u64, End)>, String> {
    let first = out.len();
    let last_page = top & !(PAGE - 1);
    for (s, e) in w.written(from, last_page + PAGE) {
        for at in (s.max(from)..e.min(top + 1)).step_by(16) {
            if at.is_multiple_of(PAGE) {
                w.step(at)?;
            }
            let field = w.u64(at + 8).filter(|field| field & SIZE_BITS == PREV_INUSE);
            if w.u64(at) != Some(0) || field.and_then(|field| chunk_end(at, field, end)).is_none() {
                continue;
            }
            match walk_chunks(w, out, at, end, Some(top))? {
                End::Damage(..) if out.len() - first < SURE => out.truncate(first),
                ended => return Ok(Some((at, ended))),
            }
        }
    }
    Ok(None)
}

/// Where a heap starts is searched for, the walk goes along the chunks from each
/// place that may be it. So many that fit, one after the other, do not come by
/// chance: the heap starts there, though it is damaged further on.
pub(super) const SURE: usize = 64;

/// Whether the chunk is in one of its arena's lists of free chunks: both its
/// neighbours there link back to it.
fn in_a_bin(w: &mut Window, chunk: &Raw) -> bool {
    let (next, previous) = (CHUNK_HDR, CHUNK_HDR + 8);
    let mut link = |chunk: u64, at: u64| chunk.checked_add(at).and_then(|link| w.word(link));
    let Some(before) = link(chunk.addr, previous) else { return false };
    link(chunk.link, previous) == Some(chunk.addr) && link(before, next) == Some(chunk.addr)
}

/// Walks a segment of a main arena whose memory is not contiguous, from
/// `start`: chunks of the main arena (neither mapped on their own nor
/// marked as another arena's, the first with the bit that says the chunk
/// before it is in use) up to the top chunk at `top`, which must end by
/// `end`, or up to the two fenceposts glibc leaves where a segment ends
/// when the arena moves on to memory elsewhere (two headers of 16 bytes,
/// the second saying the first is in use). Returns the chunks and where the
/// segment ends.
pub(super) fn walk_segment(w: &mut Window, start: u64, end: u64, top: u64) -> Result<(Vec<Raw>, u64), String> {
    let mut out: Vec<Raw> = Vec::new();
    let mut p = start;
    // As in `walk_chunks`: every step moves forward by MINSIZE at least.
    for _ in 0..=end.saturating_sub(start) / MINSIZE + 1 {
        w.step(p)?;
        let Some(field) = p.checked_add(8).and_then(|h| w.u64(h)) else {
            return Err(format!("unreadable chunk header at {p:#x}"));
        };
        let size = field & !SIZE_BITS;
        match out.last_mut() {
            Some(last) => last.set_in_use(field & PREV_INUSE != 0),
            None if field & PREV_INUSE == 0 => return Err(format!("no segment starts at {p:#x}")),
            None => {}
        }
        if field & (IS_MMAPPED | NON_MAIN_ARENA) != 0 {
            return Err(format!("chunk at {p:#x} is not the main arena's"));
        }
        if p == top {
            let Some(next) = chunk_end(p, field, end) else {
                return Err(format!(
                    "it is damaged at {p:#x} (the top chunk's size field {field:#x} does not fit before {end:#x})"
                ));
            };
            out.push(Raw::new(p, size, TOP, 0, 0));
            return Ok((out, next));
        }
        if size == CHUNK_HDR && !out.is_empty() && p.checked_add(2 * CHUNK_HDR).is_some_and(|e| e <= end) {
            return match w.u64(p + CHUNK_HDR + 8) {
                Some(next) if next == CHUNK_HDR | PREV_INUSE => Ok((out, p + 2 * CHUNK_HDR)),
                _ => Err(format!("a fencepost at {p:#x} without its pair")),
            };
        }
        let Some(next) = chunk_end(p, field, end) else {
            return Err(format!("it is damaged at {p:#x} (the chunk's size field {field:#x} is impossible)"));
        };
        let link = w.u64(p + CHUNK_HDR).unwrap_or(0);
        let second = w.u64(p + CHUNK_HDR + 8).unwrap_or(0);
        out.push(Raw::new(p, size, IN_USE, link, second));
        p = next;
        if p >= end {
            return Err(format!("the chunks from {start:#x} run past {end:#x}"));
        }
    }
    Err(format!("it is damaged at {p:#x} (there are more chunks than fit between {start:#x} and {end:#x})"))
}

/// Chunks walked in one go: a heap of a thread arena, the main arena's brk
/// heap, or a segment of a main arena that is not contiguous.
pub(super) struct Seg {
    /// Whose arena it is (an index into the walk's arenas).
    pub(super) arena: usize,
    /// Its chunks in the walk's list of them.
    pub(super) chunks: std::ops::Range<usize>,
    /// The memory the walk accounts for with it, and what its arena's
    /// heaps list of it.
    pub(super) region: (u64, u64),
    pub(super) heap: (u64, u64),
    /// How the walk's report names it.
    pub(super) name: String,
}

/// The chunks a walk read, by address. For a run of chunks close together, as a
/// heap of small blocks is, a bit for every 16 bytes says whether a chunk
/// starts there, and a count for every 64 bits how many start before them: an
/// address leads to its chunk in two reads of a map 1/128 the size of the
/// memory, built in one pass. A map of the chunks by address outgrew the
/// processor's caches: it took 0.6 s to build for 4 million chunks. A run whose
/// chunks lie farther apart, where the bits and their counts (12 bytes for 64
/// bits) would take more than 4 bytes a chunk, is cut into spans instead, no
/// more of them than chunks: an address leads to the chunks that start in its
/// span, among which its own is found by halves, as they are in address order.
/// Either takes 4 bytes a chunk at most, where a map took 20 to 40.
pub(super) struct Chunks<'a> {
    pub(super) raws: &'a [Raw],
    /// The runs in address order: where the first chunk and the last start,
    /// and how a chunk between is found.
    pub(super) runs: Vec<(u64, u64, Find)>,
    /// The bits of the runs that have them, and the chunks of the run
    /// before each word of them.
    pub(super) bits: Vec<u64>,
    pub(super) before: Vec<u32>,
    /// For each span of the runs cut into spans, the first of the run's
    /// chunks that starts in it or after it; after a run's last span, its
    /// number of chunks.
    pub(super) spans: Vec<u32>,
}

/// How a chunk of a run is found by its address. The run's first chunk is
/// at `first` in the walk's list.
pub(super) enum Find {
    /// Through the bits from `word` on.
    Bits { first: usize, word: usize },
    /// Through the spans from `span` on, each `1 << shift` bytes long.
    Spans { first: usize, span: usize, shift: u32 },
}

impl<'a> Chunks<'a> {
    /// The index of the chunks of `segs` (in address order) in `raws`, or
    /// `None` once `late` says the walk's deadline has passed.
    pub(super) fn new(raws: &'a [Raw], segs: &[&Seg], late: &mut dyn FnMut() -> bool) -> Option<Chunks<'a>> {
        let mut out = Chunks {
            raws,
            runs: Vec::with_capacity(segs.len()),
            bits: Vec::new(),
            before: Vec::new(),
            spans: Vec::new(),
        };
        for s in segs {
            let chunks = &raws[s.chunks.clone()];
            let (Some(first), Some(last)) = (chunks.first(), chunks.last()) else { continue };
            // Chunks are multiples of 16 bytes long (`chunk_end`). A word of
            // bits and its count take 12 bytes.
            let words = (last.addr - first.addr) / (16 * 64) + 1;
            let find = if 3 * words <= chunks.len() as u64 {
                let word = out.bits.len();
                out.bits.resize(word + words as usize, 0);
                for r in chunks {
                    if late() {
                        return None;
                    }
                    let bit = (r.addr - first.addr) / 16;
                    out.bits[word + (bit / 64) as usize] |= 1 << (bit % 64);
                }
                let mut n = 0;
                for w in &out.bits[word..] {
                    out.before.push(n);
                    n += w.count_ones();
                }
                Find::Bits { first: s.chunks.start, word }
            } else {
                // Spans of 1 KiB or more, a power of two, no more of them
                // than chunks.
                let range = last.addr - first.addr;
                let mut shift = 10;
                while (range >> shift) + 1 > chunks.len() as u64 {
                    shift += 1;
                }
                let span = out.spans.len();
                let mut k = 0;
                for g in 0..=range >> shift {
                    if late() {
                        return None;
                    }
                    while k < chunks.len() && (chunks[k].addr - first.addr) >> shift < g {
                        k += 1;
                    }
                    out.spans.push(k as u32);
                }
                out.spans.push(chunks.len() as u32);
                Find::Spans { first: s.chunks.start, span, shift }
            };
            out.runs.push((first.addr, last.addr, find));
        }
        Some(out)
    }

    /// The chunk at `addr`, with its place in the walk's list.
    pub(super) fn at(&self, addr: u64) -> Option<(usize, &'a Raw)> {
        let (start, last, find) = &self.runs[self.runs.partition_point(|r| r.0 <= addr).checked_sub(1)?];
        if addr > *last {
            return None;
        }
        let i = match find {
            Find::Bits { first, word } => {
                let off = addr - start;
                if !off.is_multiple_of(16) {
                    return None;
                }
                let w = word + (off / 16 / 64) as usize;
                let bit = off / 16 % 64;
                let bits = self.bits[w];
                if bits >> bit & 1 == 0 {
                    return None;
                }
                first + self.before[w] as usize + (bits & ((1 << bit) - 1)).count_ones() as usize
            }
            Find::Spans { first, span, shift } => {
                let g = span + ((addr - start) >> shift) as usize;
                let (lo, hi) = (first + self.spans[g] as usize, first + self.spans[g + 1] as usize);
                lo + self.raws[lo..hi].binary_search_by_key(&addr, |r| r.addr).ok()?
            }
        };
        Some((i, &self.raws[i]))
    }

    /// The chunk at `addr`.
    pub(super) fn get(&self, addr: u64) -> Option<&'a Raw> {
        self.at(addr).map(|(_, r)| r)
    }
}

/// A set of a walk's chunks, by their place in its list: a bit each.
pub(super) struct ChunkSet(Vec<u64>);

impl ChunkSet {
    pub(super) fn new(n: usize) -> ChunkSet {
        ChunkSet(vec![0; n.div_ceil(64)])
    }

    pub(super) fn contains(&self, i: usize) -> bool {
        self.0[i / 64] & 1 << (i % 64) != 0
    }

    /// The chunks in the set, in order.
    pub(super) fn iter(&self) -> impl Iterator<Item = usize> + '_ {
        self.0.iter().enumerate().flat_map(|(w, &bits)| {
            let mut left = bits;
            std::iter::from_fn(move || {
                (left != 0).then(|| {
                    let i = left.trailing_zeros() as usize;
                    left &= left - 1;
                    w * 64 + i
                })
            })
        })
    }

    /// Adds chunk `i`: whether it was not in the set yet.
    pub(super) fn insert(&mut self, i: usize) -> bool {
        let (w, bit) = (i / 64, 1u64 << (i % 64));
        let new = self.0[w] & bit == 0;
        self.0[w] |= bit;
        new
    }
}

/// The segment of a scattered main arena that holds `seed` (a chunk), in
/// the area `[start, end)`: segments start at page boundaries, so the
/// lowest page at or below `seed` from which a walk passes `seed` and ends
/// at the top chunk or at a segment's fenceposts. A walk from a later page
/// that happens to start a chunk succeeds too, which is why the lowest is
/// taken.
pub(super) fn segment_below(w: &mut Window, start: u64, end: u64, seed: u64, top: u64) -> Option<(u64, u64, Vec<Raw>)> {
    let highest = seed & !(PAGE - 1);
    let lowest = start.max(seed.saturating_sub(HEAP_MAX));
    if highest < lowest {
        return None;
    }
    // From the lowest page up, so that the first walk that succeeds is the
    // one wanted, and the search ends there.
    let first = highest - (highest - lowest) / PAGE * PAGE;
    for pos in (first..=highest).step_by(PAGE as usize) {
        if w.spent() {
            return None;
        }
        if let Ok((chunks, seg_end)) = walk_segment(w, pos, end, top)
            && seed < seg_end
        {
            return Some((pos, seg_end, chunks));
        }
    }
    None
}
