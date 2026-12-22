//! Which words of a copied memory may be the program's pointers, so that the
//! blocks they point at count as reachable.
//!
//! Every word is taken for a pointer unless something tells that the program
//! cannot follow it any more: a word too many hides a leak, a word too few
//! calls a block leaked that is not. What is left out here is what would hide
//! the leaks of nearly every program:
//!
//! - malloc's own records and the free chunks between blocks, which hold what
//!   the program left there ([`arenas`]);
//! - memory the program freed, where another allocator keeps it;
//! - the parts of thread stacks below what is in use, and the stacks of
//!   threads that have ended, which glibc keeps for the next ones
//!   ([`unused_stacks`]).
//!
//! Which mapping a word lies in says nothing: the kernel makes one of mappings
//! that touch, so that a block malloc mapped on its own can share one with the
//! thread-local storage of the main thread, or with memory that an interpreter
//! keeps its own objects in.
//!
//! Where memlive does not know every block of an arena, as after attaching to
//! a program whose heap it could not walk whole, what lies between the blocks
//! it knows may be blocks: there every word counts.

use crate::arena::ARENA_SIZE;
use crate::leaks::image::{Area, AreaKind, MemoryImage};
use crate::pages::PAGE_SIZE;

/// A block of glibc's malloc starts this far into its chunk.
pub(super) const CHUNK_HEADER: u64 = 16;

/// The size of the chunk glibc makes for a block of `size` bytes: the block,
/// its own size before it, and the first word of the next chunk, which is the
/// block's to use.
pub(super) fn chunk_for(size: u64) -> u64 {
    size.saturating_add(8 + 15).max(32) & !15
}

/// Where what malloc gave for the block `[start, end)` ends, if it lies in a
/// chunk of glibc's that fits it: pages of its own; or a chunk at most 16
/// bytes larger than it needs, where glibc would have had less than a chunk
/// left; or, from 1 KiB up, one from a thread's cache, which keeps the chunks
/// between two powers of two in one list (from glibc 2.42).
pub(super) fn usable_end(image: &MemoryImage, start: u64, end: u64) -> Option<u64> {
    let field = image.word(start.wrapping_sub(8));
    let (chunk, needed) = (field & !7, chunk_for(end - start));
    if !start.is_multiple_of(16) || chunk % 16 != 0 || chunk < needed {
        return None;
    }
    if field & 2 != 0 {
        return Some(start.saturating_add(chunk) - CHUNK_HEADER);
    }
    let cached = needed >= 1 << 10 && chunk.leading_zeros() == needed.leading_zeros();
    (chunk <= needed + 16 || cached).then(|| start + chunk - 8)
}

/// The memory glibc's malloc keeps its blocks in, `[start, end)` each, as
/// its own records in the copy show: the chunks of the main arena, followed
/// one by one from the start of the brk heap for as long as they make sense,
/// since a program can grow that heap for itself too; and the heaps of the
/// threads' arenas, told by the record each starts with.
pub(super) fn arenas(image: &MemoryImage) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    for a in &image.areas {
        match a.kind {
            AreaKind::Brk => {
                let end = chunks_end(image, a.start, a.end);
                if end > a.start {
                    out.push((a.start, end));
                }
            }
            AreaKind::Anonymous => {
                let mut at = a.start.next_multiple_of(ARENA_SIZE);
                while at < a.end {
                    if let Some(size) = thread_heap(image, at) {
                        out.push((at, a.end.min(at + size)));
                    }
                    at += ARENA_SIZE;
                }
            }
            _ => {}
        }
    }
    out
}

/// Where the chunks of the main arena that start at `start` end, at most at
/// `end`: the first place that is no chunk of it. Each starts with the size
/// of the one before it, then its own, whose three lowest bits are flags: the
/// chunk before is in use, the chunk is mapped on its own, it belongs to a
/// thread's arena.
fn chunks_end(image: &MemoryImage, start: u64, end: u64) -> u64 {
    let mut at = start;
    while at + 32 <= end {
        let field = image.word(at + 8);
        let size = field & !7;
        let own = field & 6 == 0 && (at > start || field & 1 != 0);
        if !own || size < 32 || !size.is_multiple_of(16) || size > end - at {
            break;
        }
        at += size;
    }
    at
}

/// The bytes in use of the heap of a thread's arena at `at`, if there is one
/// there: its record (`heap_info`) holds the address of the arena's state,
/// which lies right after the record of the arena's first heap, the arena's
/// previous heap, and the bytes in use and made accessible.
fn thread_heap(image: &MemoryImage, at: u64) -> Option<u64> {
    let [state, previous, size, accessible] = std::array::from_fn(|i| image.word(at + 8 * i as u64));
    let sound = size != 0
        && size.is_multiple_of(PAGE_SIZE)
        && size <= accessible
        && accessible <= ARENA_SIZE
        && previous.is_multiple_of(ARENA_SIZE)
        // The record takes 32 bytes, and 48 from glibc 2.35.
        && matches!(state % ARENA_SIZE, 0x20 | 0x30)
        && image.word(state - state % ARENA_SIZE) == state;
    sound.then_some(size)
}

/// How far from a thread's descriptor its fields are looked for: the whole
/// of it, which takes about 2 KiB, in glibc's versions so far.
const DESCRIPTOR: u64 = 4096;

/// The parts of the program's stacks that hold nothing of its frames: below
/// the stack pointer of each thread, and whole for a thread that has ended.
pub(super) fn unused_stacks(image: &MemoryImage) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    for t in &image.threads {
        let Some(area) = area_of(image, t.stack_from) else { continue };
        let low = match area.kind {
            AreaKind::MainStack => Some(area.start),
            AreaKind::Anonymous => stack_of(image, t.tp).filter(|&(_, end)| t.stack_from < end).map(|s| s.0),
            _ => None,
        };
        if let Some(low) = low.filter(|&low| low < t.stack_from) {
            out.push((low, t.stack_from));
        }
    }
    out.extend(ended_stacks(image));
    out
}

fn area_of(image: &MemoryImage, at: u64) -> Option<&Area> {
    let i = image.areas.partition_point(|a| a.end <= at);
    image.areas.get(i).filter(|a| a.start <= at)
}

/// The stack, `[start, end)` without its guard pages, of the thread whose
/// thread pointer is `tp`, as glibc notes it in the thread's descriptor: the
/// address and the size of the memory it allocated for the stack, and how much
/// of it, from its start, is the guard. The descriptor lies at the top of that
/// memory; on x86-64 the thread pointer is its start, on aarch64 its end.
/// `None` for a stack glibc did not allocate.
fn stack_of(image: &MemoryImage, tp: u64) -> Option<(u64, u64)> {
    let from = if cfg!(target_arch = "x86_64") { tp } else { tp.saturating_sub(DESCRIPTOR) };
    (from.next_multiple_of(8)..from.saturating_add(DESCRIPTOR)).step_by(8).find_map(|at| {
        let [start, size, guard] = std::array::from_fn(|i| image.word(at + 8 * i as u64));
        let end = start.checked_add(size)?;
        let sound = start != 0
            && [start, size, guard].iter().all(|v| v.is_multiple_of(PAGE_SIZE))
            && guard < size
            && (start + guard..end).contains(&tp)
            && end - tp <= 2 * DESCRIPTOR;
        sound.then_some((start + guard, end))
    })
}

/// The stacks of threads that have ended, up to their descriptors: glibc
/// keeps the stacks, with what the threads left on them, and gives them to
/// the threads started next. A descriptor is told by what glibc puts at its
/// start on x86-64: its own address, twice, and two random values that are
/// the same in every thread of the process, the ones that guard stacks and
/// saved pointers. What the descriptor itself holds still counts: the result
/// of a thread nobody has joined yet, say. On aarch64 nothing tells a
/// descriptor, and such a stack counts whole.
fn ended_stacks(image: &MemoryImage) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    if cfg!(not(target_arch = "x86_64")) {
        return out;
    }
    let guards = |at: u64| (image.word(at + 0x28), image.word(at + 0x30));
    let Some(of_process) = image.threads.iter().map(|t| guards(t.tp)).find(|g| g.0 != 0 && g.1 != 0) else {
        return out;
    };
    for a in image.areas.iter().filter(|a| a.kind == AreaKind::Anonymous) {
        image.for_each_word(a.start, a.end, |at, w| {
            if w == at
                && at % 64 == 0
                && image.word(at + 16) == at
                && guards(at) == of_process
                && !image.threads.iter().any(|t| t.tp == at)
                && let Some((low, _)) = stack_of(image, at)
            {
                out.push((low, at));
            }
        });
    }
    out
}

/// `ranges` in address order, those that overlap or touch joined.
pub(super) fn joined(mut ranges: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    ranges.sort_unstable();
    let mut out: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
    for (s, e) in ranges.into_iter().filter(|r| r.0 < r.1) {
        match out.last_mut() {
            Some(last) if s <= last.1 => last.1 = last.1.max(e),
            _ => out.push((s, e)),
        }
    }
    out
}
