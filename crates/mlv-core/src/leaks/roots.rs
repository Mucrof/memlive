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
//!   ([`Threads::unused`]).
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
use crate::leaks::keepers::Keeper;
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
/// chunk of glibc's that fits it, whose size is in `field`, the word before the
/// block: pages of its own; or a chunk at most 16 bytes larger than it needs,
/// where glibc would have had less than a chunk left; or, from 1 KiB up, one
/// from a thread's cache, which keeps the chunks between two powers of two in
/// one list (from glibc 2.42).
pub(super) fn usable_end(field: u64, start: u64, end: u64) -> Option<u64> {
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
///
/// In a program linked statically, the brk heap starts with the storage of the
/// main thread. The chunks are then followed from the first of the program's
/// `blocks` there.
pub(super) fn arenas(image: &MemoryImage, blocks: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    for a in &image.areas {
        match a.kind {
            AreaKind::Brk => {
                let from = |start| Some((start, chunks_end(image, start, a.end))).filter(|r| r.1 > r.0);
                out.extend(from(a.start).or_else(|| from(first_chunk(image, blocks, a)?)));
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

/// Where the chunk of the first of `blocks` in the brk heap `a` starts, or the free
/// one right before it.
fn first_chunk(image: &MemoryImage, blocks: &[(u64, u64)], a: &Area) -> Option<u64> {
    let first = blocks.get(blocks.partition_point(|b| b.0 < a.start + CHUNK_HEADER))?.0;
    let at = Some(first - CHUNK_HEADER).filter(|&at| at < a.end)?;
    // Only after a free chunk does a chunk start with the size of the one before it.
    let free = if image.word(at + 8) & 1 == 0 { image.word(at) } else { 0 };
    at.checked_sub(free).filter(|&start| start >= a.start)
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

/// Thread-local storage of this many modules at most: far more libraries than any
/// program loads.
const MOST_MODULES: u64 = 1 << 16;

/// Where the program's threads have their memory.
pub(super) struct Threads {
    /// The parts of their stacks that hold nothing of the program's frames: below
    /// the stack pointer of each thread, and whole for a thread that has ended.
    pub unused: Vec<(u64, u64)>,
    /// What they use, in address order, and as whose it counts. A stack is only
    /// told where glibc or the kernel say how far it goes: of any other, what
    /// lies above the stack pointer can be anything.
    pub used: Vec<(u64, u64, Keeper)>,
}

impl Threads {
    pub fn of(image: &MemoryImage) -> Threads {
        let mut out = Threads { unused: Vec::new(), used: Vec::new() };
        // The kernel's stack is the main thread's, also while that runs on another.
        let mut mains: Vec<(u64, u64)> =
            image.areas.iter().filter(|a| a.kind == AreaKind::MainStack).map(|a| (a.start, a.end)).collect();
        for t in &image.threads {
            let own = stack_of(image, t.tp);
            let storage = storage_of(image, t.tp, own);
            let on_mains = mains.iter().position(|m| (m.0..m.1).contains(&t.stack_from));
            if let Some((low, end)) = on_mains.map(|i| mains.remove(i)).or(own) {
                let from = if (low..end).contains(&t.stack_from) { t.stack_from } else { low };
                // The storage lies above the stack, in the same memory.
                let end = storage.iter().map(|s| s.0).filter(|&at| at >= from).fold(end, u64::min);
                out.unused.push((low, from));
                out.used.push((from, end, Keeper::Stack { tid: Some(t.tid) }));
            }
            out.used.extend(storage.into_iter().map(|(start, end)| (start, end, Keeper::Storage { tid: t.tid })));
        }
        out.used.extend(mains.into_iter().map(|(start, end)| (start, end, Keeper::Stack { tid: None })));
        for Ended { stack, counts } in ended_threads(image) {
            out.unused.extend([(stack.0, counts.0), (counts.1, stack.1)]);
            out.used.push((counts.0, counts.1, Keeper::Ended));
        }
        out.unused.retain(|r| r.0 < r.1);
        out.used.retain(|r| r.0 < r.1);
        out.used.sort_by_key(|r| r.0);
        out
    }
}

/// The thread-local storage of the thread whose thread pointer is `tp`, with the
/// thread's descriptor, in which glibc keeps the values of `pthread_setspecific`
/// and what the thread was started with. `own` is the memory of its stack, where
/// glibc allocated that.
///
/// glibc notes where the storage of each library is in a table of the thread (its
/// dtv): two words for each, the first of which is the address, and before them
/// all the number of entries. On x86-64 the storage that a thread begins with
/// lies right below its descriptor, on aarch64 right above. Of a thread whose
/// stack is not known, only that table tells that it is one of glibc's. The main
/// thread is one: its table is made before there is a heap, and lies outside it.
///
/// On aarch64 the descriptor lies between the stack and the thread pointer. Where
/// nothing tells its start ([`Sign::Locks`]), it counts as part of the stack.
fn storage_of(image: &MemoryImage, tp: u64, own: Option<(u64, u64)>) -> Vec<(u64, u64)> {
    let Some(area) = area_of(image, tp) else { return Vec::new() };
    let below = cfg!(target_arch = "x86_64");
    let table = image.word(if below { tp.saturating_add(8) } else { tp });
    let entries = Some(image.word(table.wrapping_sub(16))).filter(|&n| n <= MOST_MODULES).unwrap_or(0);
    let (low, end) = own.unwrap_or((area.start, area.end));
    let near = if below { low..tp } else { tp..end };
    let first = (1..=entries).map(|i| image.word(table.wrapping_add(16 * i))).filter(|at| near.contains(at)).min();
    let start = first.unwrap_or(tp).min(Sign::of(image, tp).map_or(tp, |sign| sign.descriptor(tp)));
    if own.is_some() {
        return vec![(start, end)];
    }
    if first.is_none() {
        return Vec::new();
    }
    let descriptor = (start, end.min(tp.saturating_add(DESCRIPTOR)));
    let table = (table - 16, table.saturating_add(16 * (entries + 1)));
    // As a rule the one follows the other.
    let rest = (table.0.max(descriptor.1), table.1);
    if (area.start..area.end).contains(&table.0) { vec![descriptor, rest] } else { vec![descriptor] }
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
        let (low, end) = (start.checked_add(guard)?, start.checked_add(size)?);
        let sound = start != 0
            && [start, size, guard].iter().all(|v| v.is_multiple_of(PAGE_SIZE))
            && guard < size
            && (low..end).contains(&tp)
            && end - tp <= 2 * DESCRIPTOR;
        sound.then_some((low, end))
    })
}

/// What a thread that has ended left behind: glibc keeps its stack, with all that the thread
/// had written there, and gives it to one of the threads started next.
struct Ended {
    /// The memory of the stack, `[start, end)` without its guard pages.
    stack: (u64, u64),
    /// The part of it that still counts, the thread's descriptor: it has the thread's result
    /// until another thread asks for that, for example.
    counts: (u64, u64),
}

/// What tells the descriptor of a thread from any other memory. One word in it is that
/// word's own address, and beside it lies what is the same in every thread of the process.
#[derive(Clone, Copy, PartialEq)]
enum Sign {
    /// On x86-64 the descriptor begins with its own address, and has it again in its third
    /// word. Then come two random values, the ones that guard stacks and saved pointers.
    Guards(u64, u64),
    /// On aarch64 its start tells nothing. But each descriptor has a list of the locks that
    /// the thread holds and that must not stay locked if it dies ("robust" ones). As a rule
    /// the list is empty ([`is_empty_list`]). The number says how far behind its start the
    /// thread pointer is.
    Locks(u64),
}

impl Sign {
    /// That of the thread whose thread pointer is `tp`.
    fn of(image: &MemoryImage, tp: u64) -> Option<Sign> {
        if cfg!(target_arch = "x86_64") {
            let guards = [0x28, 0x30].map(|at| image.word(tp.wrapping_add(at)));
            return guards.iter().all(|&guard| guard != 0).then_some(Sign::Guards(guards[0], guards[1]));
        }
        let mut places = (tp.saturating_sub(DESCRIPTOR).next_multiple_of(8)..tp).step_by(8);
        places.find(|&at| is_empty_list(image, at)).map(|at| Sign::Locks(tp - at))
    }

    /// The thread pointer of the thread with this sign at `at`, a word that is its own
    /// address, and what of the thread's memory counts once it has ended.
    fn at(self, image: &MemoryImage, at: u64) -> Option<(u64, (u64, u64))> {
        match self {
            Sign::Guards(..) => {
                let is_it = at.is_multiple_of(64) && image.word(at + 16) == at && Sign::of(image, at) == Some(self);
                // The descriptor ends where the memory does.
                is_it.then_some((at, (at, u64::MAX)))
            }
            Sign::Locks(behind) => {
                let tp = at.checked_add(behind)?;
                // The two words at the thread pointer are glibc's too: the first leads to the
                // table of the thread's storage. Behind them lies the storage itself, which is
                // gone.
                is_empty_list(image, at).then_some((tp, (self.descriptor(tp), tp.saturating_add(16))))
            }
        }
    }

    /// Where the descriptor starts of the thread with this sign whose thread pointer is `tp`,
    /// as far as it can point to a block.
    fn descriptor(self, tp: u64) -> u64 {
        match self {
            Sign::Guards(..) => tp,
            // Before the list are only links to other descriptors.
            Sign::Locks(behind) => tp.saturating_sub(behind + 8),
        }
    }
}

/// Whether an empty list of a thread's locks starts at `at`, as the C library and the kernel
/// have it: the place of its last lock, then that of the first, and then how far a lock lies
/// from the link to it. The places of an empty one are where the list starts.
fn is_empty_list(image: &MemoryImage, at: u64) -> bool {
    [at.wrapping_sub(8), at].iter().all(|&place| image.word(place) == at) && image.word(at + 8) as i64 == -32
}

/// The memory of the threads that have ended, as far as anything there still tells whose it
/// was. Of any other such stack, every word counts.
fn ended_threads(image: &MemoryImage) -> Vec<Ended> {
    let mut out = Vec::new();
    let Some(sign) = image.threads.iter().find_map(|t| Sign::of(image, t.tp)) else { return out };
    for a in image.areas.iter().filter(|a| a.kind == AreaKind::Anonymous) {
        image.for_each_word(a.start, a.end, |at, w| {
            if w == at
                && let Some((tp, (from, to))) = sign.at(image, at)
                && !image.threads.iter().any(|t| t.tp == tp)
                && let Some(stack) = stack_of(image, tp)
            {
                out.push(Ended { stack, counts: (from.max(stack.0), to.min(stack.1)) });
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

#[cfg(test)]
mod tests {
    use crate::leaks::Elsewhere;
    use crate::leaks::image::{Area, AreaKind, ImageThread};
    use crate::leaks::keepers::Keeper;
    use crate::leaks::tests::Program;
    use crate::pages::PAGE_SIZE;
    use crate::symbols::DataNames;

    /// The size of a thread's descriptor, as in glibc 2.43.
    const DESCRIPTOR: u64 = if cfg!(target_arch = "x86_64") { 0x940 } else { 0x720 };
    const STACK: u64 = 0x21000;

    /// Where a thread has what.
    struct Thread {
        stack: u64,
        tp: u64,
        descriptor: u64,
        /// Its own variables.
        storage: u64,
        /// The block with the table that says where these are.
        table: u64,
    }

    /// Lays a thread's memory out in `p` as glibc does it, from `stack` on.
    fn thread(p: &mut Program, stack: u64) -> Thread {
        p.areas.push(Area { start: stack, end: stack + STACK, kind: AreaKind::Anonymous });
        let table = p.malloc(64, 1);
        let is_x86 = cfg!(target_arch = "x86_64");
        let descriptor = stack + STACK - DESCRIPTOR - if is_x86 { 0 } else { 0x1000 };
        let tp = if is_x86 { descriptor } else { descriptor + DESCRIPTOR };
        let storage = if is_x86 { tp - 0x40 } else { tp + 0x40 };
        // One library has such variables. Its entry comes behind the number of entries.
        p.write(table, 1);
        p.write(table + 32, storage);
        if is_x86 {
            let words = [(0, tp), (8, table + 16), (0x10, tp), (0x28, 0xfeed_f00d_dead_be00), (0x30, 0x1234_5678_9abc)];
            words.iter().for_each(|&(at, word)| p.write(tp + at, word));
        } else {
            p.write(tp, table + 16);
        }
        let locks = descriptor + if is_x86 { 0x2e0 } else { 0xe0 };
        [(locks - 8, locks), (locks, locks), (locks + 8, -32i64 as u64)]
            .iter()
            .for_each(|&(at, word)| p.write(at, word));
        // Where the memory is, how large it is, and how much of it is the guard.
        for (i, word) in [stack, STACK, PAGE_SIZE].into_iter().enumerate() {
            p.write(descriptor + 0x698 + 8 * i as u64, word);
        }
        Thread { stack, tp, descriptor, storage, table }
    }

    /// glibc keeps the stack of a thread that has ended, with all that the thread wrote there.
    /// Of that, only the thread's descriptor still counts, which has its result.
    #[test]
    fn what_an_ended_thread_left_on_its_stack_keeps_nothing() {
        let mut p = Program::new(true);
        let threads = [0x7e00_0000_0000, 0x7e00_0100_0000].map(|stack| thread(&mut p, stack));
        let blocks = threads.each_ref().map(|t| {
            // Where a function had a variable, one of the thread's own, and its result.
            let places = [t.stack + STACK - 0x3000, t.storage, t.descriptor + 0x630];
            let [on_stack, stored, result] = places.map(|place| {
                let block = p.malloc(100, 1);
                p.write(place, block);
                block
            });
            [on_stack, stored, result, t.table]
        });
        let running = &threads[0];
        let stack_from = running.stack + 0x10000;
        p.threads.push(ImageThread { tid: 2, tp: running.tp, stack_from, registers: Vec::new() });
        let r = p.reach_with(Elsewhere::default(), DataNames::default());
        let kept_by = |block| match r.keepers.of(block) {
            Some(&[k]) => Some(r.keepers.kept[k as usize].keeper.clone()),
            _ => None,
        };
        let [of_running, of_ended] = blocks.map(|blocks| blocks.map(kept_by));
        let storage = || Some(Keeper::Storage { tid: 2 });
        assert_eq!(of_running, [Some(Keeper::Stack { tid: Some(2) }), storage(), storage(), storage()]);
        assert_eq!(of_ended, [None, None, Some(Keeper::Ended), Some(Keeper::Ended)]);
        assert_eq!(r.keepers.leaked.blocks, 2);
    }
}
