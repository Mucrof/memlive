use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use proptest::prelude::*;

use super::*;
use crate::leaks::tests::{DATA, Program};
use crate::leaks::{Elsewhere, KnownHeap};
use crate::symbols::DataNames;

/// Where the blocks of these tests lie.
const HEAP: u64 = 0x10_0000;

enum Page {
    InRam(Vec<u8>),
    SwappedOut,
    /// In RAM, but the kernel refuses to read it.
    Refused,
}

/// A program's memory, which it touched where a page is here.
#[derive(Default)]
struct Fake {
    pages: BTreeMap<u64, Page>,
    /// How often each page was read.
    reads: RefCell<BTreeMap<u64, u32>>,
}

impl Fake {
    fn write(&mut self, at: u64, word: u64) {
        let page = self.pages.entry(page_of(at)).or_insert_with(|| Page::InRam(vec![0; PAGE]));
        let Page::InRam(bytes) = page else { panic!("{at:#x} is not in RAM") };
        bytes[(at % PAGE_SIZE) as usize..][..8].copy_from_slice(&word.to_le_bytes());
    }

    fn put(&mut self, pages: &[u64], page: fn() -> Page) {
        self.pages.extend(pages.iter().map(|&at| (at, page())));
    }

    /// What `[start, end)` leads to among `blocks`: each block's address with
    /// the step that reached it, and what was left out.
    fn from(&mut self, blocks: &[(u64, u64)], start: u64, end: u64) -> (Vec<(u64, u32)>, LeftOut) {
        let live = LiveBlocks { at_ns: 7, blocks: blocks.to_vec() };
        let found = spread(self, &live, start, end, &Progress::default()).unwrap();
        assert!(!found.more && found.at_ns == 7 && found.check() == Ok(()), "{found:?}");
        (found.blocks.iter().map(|b| (b.start, b.step)).collect(), found.left_out)
    }
}

impl Memory for Fake {
    /// Looks at three pages at a time.
    fn next_part(&mut self, pos: u64, end: u64, parts: &mut Vec<(u64, u64)>) -> Result<u64, String> {
        assert!(pos < end && (pos | end).is_multiple_of(PAGE_SIZE), "{pos:#x}-{end:#x}");
        let stop = end.min(pos + 3 * PAGE_SIZE);
        for page in (pos..stop).step_by(PAGE) {
            match (self.pages.get(&page), parts.last_mut()) {
                (None | Some(Page::SwappedOut), _) => {}
                (_, Some(last)) if last.1 == page => last.1 += PAGE_SIZE,
                _ => parts.push((page, page + PAGE_SIZE)),
            }
        }
        Ok(stop)
    }

    fn left_out(&self, start: u64, end: u64) -> LeftOut {
        let swapped = self.pages.iter().filter(|(_, p)| matches!(p, Page::SwappedOut));
        let bytes = swapped.map(|(&at, _)| end.min(at + PAGE_SIZE).saturating_sub(start.max(at)));
        LeftOut { swapped: bytes.sum(), ..LeftOut::default() }
    }

    /// Reads up to the first page that it cannot.
    fn read(&self, at: u64, buf: &mut [u8]) -> Result<usize, Refused> {
        let mut n = 0;
        while n < buf.len() {
            let (page, from) = (page_of(at + n as u64), (at as usize + n) % PAGE);
            let Some(Page::InRam(bytes)) = self.pages.get(&page) else { break };
            let len = (PAGE - from).min(buf.len() - n);
            buf[n..n + len].copy_from_slice(&bytes[from..from + len]);
            *self.reads.borrow_mut().entry(page).or_default() += 1;
            n += len;
        }
        if n == 0 { Err(Refused::Page) } else { Ok(n) }
    }
}

/// `n` blocks of `size` bytes, one every `every` bytes.
fn row(n: u64, size: u64, every: u64) -> Vec<(u64, u64)> {
    (0..n).map(|i| (HEAP + i * every, HEAP + i * every + size)).collect()
}

#[test]
fn a_list_takes_a_step_for_each_node_and_a_tree_one_for_each_level() {
    let nodes = row(7, 32, 48);
    let at = |i: usize| nodes[i].0;
    let mut list = Fake::default();
    // Its nodes lie in another order than the one in which they are linked.
    let order = [2, 0, 5, 6, 1, 4, 3];
    order.windows(2).for_each(|two| list.write(at(two[0]) + 8, at(two[1])));
    let (blocks, _) = list.from(&nodes, at(2), at(2) + 1);
    let steps: Vec<u32> = blocks.iter().map(|b| b.1).collect();
    assert_eq!(steps, [1, 4, 0, 6, 5, 2, 3]);
    // From its middle on.
    assert_eq!(list.from(&nodes, at(1), at(1) + 1).0, [(at(1), 0), (at(3), 2), (at(4), 1)]);

    let mut tree = Fake::default();
    for i in 0..3 {
        tree.write(at(i), at(2 * i + 1));
        tree.write(at(i) + 8, at(2 * i + 2));
    }
    let live = LiveBlocks::from(nodes.clone());
    let found = spread(&mut tree, &live, at(0), at(0) + 1, &Progress::default()).unwrap();
    let held = |blocks| Held { bytes: 32 * blocks, blocks };
    assert_eq!(found.by_step(), [held(1), held(2), held(4)]);
}

/// Every aligned word that points into a block counts, wherever into it. A block
/// is reached by the shortest way, and once, whatever leads back to it.
#[test]
fn a_block_is_reached_by_any_pointer_into_it() {
    let nodes = row(6, 32, 64);
    let at = |i: usize| nodes[i].0;
    let mut memory = Fake::default();
    // To the last byte of one, and to the byte after another.
    memory.write(at(0), at(1) + 31);
    memory.write(at(0) + 8, at(2) + 32);
    // Not at a word's address.
    memory.write(at(0) + 20, at(3));
    // Back to the start, to itself, and to one by a longer way as well.
    memory.write(at(1), at(0));
    memory.write(at(1) + 8, at(1));
    memory.write(at(1) + 16, at(4));
    memory.write(at(4), at(5));
    memory.write(at(1) + 24, at(5));
    // After the end of the last one.
    memory.write(at(5) + 32, at(2));
    assert_eq!(memory.from(&nodes, at(0), at(0) + 1).0, [(at(0), 0), (at(1), 1), (at(4), 2), (at(5), 2)]);
    // One of no bytes has an address too.
    let empty = [nodes[0], (at(1), at(1))];
    memory.write(at(0), at(1));
    assert_eq!(memory.from(&empty, at(0), at(0) + 1).0, [(at(0), 0), (at(1), 1)]);
}

/// All blocks of a range start it. Where there are none, its words do, and
/// what they point to is a step away.
#[test]
fn a_range_starts_with_its_blocks_or_with_its_words() {
    let nodes = row(4, 32, 64);
    let at = |i: usize| nodes[i].0;
    let mut memory = Fake::default();
    memory.write(at(1), at(3));
    // A variable, beside another one.
    let variable = 0x8000;
    memory.write(variable, at(1));
    memory.write(variable + 8, at(2));
    assert_eq!(memory.from(&nodes, at(0) + 31, at(1) + 1).0, [(at(0), 0), (at(1), 0), (at(3), 1)]);
    assert_eq!(memory.from(&nodes, variable, variable + 8).0, [(at(1), 1), (at(3), 2)]);
    assert_eq!(memory.from(&nodes, variable + 64, variable + 128).0, []);
    assert_eq!(memory.from(&[], variable, variable + 8).0, []);
}

/// What is not in RAM is not read, nor what the kernel refuses. Both are
/// counted, of each block its own bytes. Memory never touched holds nothing.
#[test]
fn what_is_not_read_is_counted() {
    let page = |n: u64| HEAP + n * PAGE_SIZE;
    // The first block starts in RAM and ends in a page swapped out, where the
    // second one lies too, which ends in a page that is refused.
    let blocks = [(page(1) - 64, page(1) + 100), (page(1) + 128, page(2) + 24), (page(3), page(4) + 8)];
    let mut memory = Fake::default();
    memory.write(page(1) - 64, blocks[1].0);
    memory.write(page(1) - 56, blocks[2].0);
    memory.put(&[page(1)], || Page::SwappedOut);
    memory.put(&[page(2)], || Page::Refused);
    let (reached, left_out) = memory.from(&blocks, blocks[0].0, blocks[0].1);
    assert_eq!(reached.iter().map(|b| b.1).collect::<Vec<_>>(), [0, 1, 1]);
    assert_eq!(left_out, LeftOut { swapped: 100 + PAGE_SIZE - 128, unreadable: 24, unknown: 0 });
    assert_eq!(memory.reads.borrow().keys().copied().collect::<Vec<_>>(), [page(0)], "no other page was read");
}

/// A block of many pages is read in pieces, what the program touched of it.
#[test]
fn a_large_block_leads_on_from_every_page() {
    let large = (HEAP + 16, HEAP + 16 + 3 * PIECE as u64);
    let nodes: Vec<(u64, u64)> = (0..6).map(|i| (large.1 + 64 + 64 * i, large.1 + 96 + 64 * i)).collect();
    let blocks: Vec<(u64, u64)> = [large].into_iter().chain(nodes.iter().copied()).collect();
    let mut memory = Fake::default();
    // Its first word and its last, one at the end of a page, and one after
    // pages that are swapped out or refused.
    let far = HEAP + PIECE as u64;
    for (at, node) in [(large.0, 0), (large.1 - 8, 1), (far + PAGE_SIZE - 8, 2), (far + 4 * PAGE_SIZE, 3)] {
        memory.write(at, nodes[node].0);
    }
    memory.put(&[far + PAGE_SIZE, far + 2 * PAGE_SIZE], || Page::SwappedOut);
    memory.put(&[far + 3 * PAGE_SIZE], || Page::Refused);
    // Right before it and right after it.
    memory.write(large.0 - 8, nodes[4].0);
    memory.write(large.1, nodes[5].0);
    let (reached, left_out) = memory.from(&blocks, large.0, large.1);
    assert_eq!(reached[1..], [(nodes[0].0, 1), (nodes[1].0, 1), (nodes[2].0, 1), (nodes[3].0, 1)]);
    assert_eq!(left_out, LeftOut { swapped: 2 * PAGE_SIZE, unreadable: PAGE_SIZE, unknown: 0 });
}

/// glibc gives a block what is left of its chunk, and a program that asks how
/// much it got keeps pointers there.
#[test]
fn a_pointer_in_what_malloc_gave_on_top_counts() {
    let nodes = row(3, 24, 48);
    let mut memory = Fake::default();
    for node in &nodes {
        memory.write(node.0 - 8, 48 | 1);
    }
    memory.write(nodes[0].0 + 32, nodes[1].0);
    let steps = |memory: &mut Fake| memory.from(&nodes, nodes[0].0, nodes[0].1).0.len();
    assert_eq!(steps(&mut memory), 2);
    // Another allocator's.
    nodes.iter().for_each(|node| memory.write(node.0 - 8, 7));
    assert_eq!(steps(&mut memory), 1);
}

/// Addresses that no program has: a recording can be damaged.
#[test]
fn blocks_at_the_ends_of_the_address_space_do_no_harm() {
    let blocks = [(0, 64), (u64::MAX - 100, u64::MAX)];
    let mut memory = Fake::default();
    memory.write(8, u64::MAX - 50);
    assert_eq!(memory.from(&blocks, 0, 1).0, [(0, 0), (u64::MAX - 100, 1)]);
}

/// The nodes of a list come back to a page again and again, which is read once.
#[test]
fn pages_are_read_once() {
    const NODES: u64 = 2000;
    let nodes = row(NODES, 32, 48);
    let mut memory = Fake::default();
    for i in 0..NODES {
        memory.write(nodes[(i * 7 % NODES) as usize].0, nodes[((i + 1) * 7 % NODES) as usize].0);
    }
    let (reached, _) = memory.from(&nodes, HEAP, HEAP + 1);
    assert_eq!((reached.len(), reached.iter().map(|b| b.1).max()), (NODES as usize, Some(NODES as u32 - 1)));
    assert!(memory.reads.borrow().values().all(|&n| n == 1));
}

/// It ends at so many blocks, and says whether there are more.
#[test]
fn a_reading_ends_at_so_many_blocks() {
    let nodes = row(5, 32, 48);
    let mut memory = Fake::default();
    nodes.windows(2).for_each(|two| memory.write(two[0].0, two[1].0));
    let live = LiveBlocks::from(nodes);
    let mut upto = |most| {
        let progress = Progress::default();
        let found = spread_to(most, &mut memory, &live, HEAP, HEAP + 1, &progress).unwrap();
        (found.blocks.len(), found.more)
    };
    assert_eq!([upto(3), upto(5)], [(3, true), (5, false)]);
    let progress = Progress::default();
    progress.give_up();
    assert!(spread(&mut memory, &live, HEAP, HEAP + 1, &progress).is_err());
}

#[test]
fn blocks_that_make_no_sense_are_refused() {
    let of = |blocks: &[(u64, u64, u32)]| {
        let blocks = blocks.iter().map(|&(start, end, step)| Reached { start, end, step }).collect();
        Ripples { blocks, ..Ripples::default() }.check().is_ok()
    };
    assert!(of(&[]) && of(&[(1, 1, 0), (2, 9, 1)]));
    assert!(!of(&[(2, 9, 1), (1, 1, 0)]) && !of(&[(9, 2, 0)]) && !of(&[(1, 2, u32::MAX)]));
}

/// The steps by a walk with a queue, block by block.
fn by_a_queue(blocks: &[(u64, u64)], words: &BTreeMap<u64, u64>, from: usize) -> Vec<(u64, u32)> {
    let mut steps = BTreeMap::from([(from, 0)]);
    let mut todo = VecDeque::from([from]);
    while let Some(i) = todo.pop_front() {
        for (_, word) in words.range(blocks[i].0..blocks[i].1) {
            if let Some(to) = blocks.iter().position(|b| (b.0..b.1).contains(word))
                && !steps.contains_key(&to)
            {
                steps.insert(to, steps[&i] + 1);
                todo.push_back(to);
            }
        }
    }
    steps.into_iter().map(|(i, step)| (blocks[i].0, step)).collect()
}

proptest! {
    /// Whatever the pointers, the steps are those of a plain walk, and the
    /// blocks those that a leak scan can reach if nothing but a pointer to the
    /// first one is left.
    #[test]
    fn what_is_reached_is_what_a_leak_scan_reaches(
        sizes in prop::collection::vec(8..400u64, 1..40),
        pointers in prop::collection::vec(
            (any::<prop::sample::Index>(), any::<prop::sample::Index>(), any::<prop::sample::Index>()), 0..80),
        from in any::<prop::sample::Index>(),
    ) {
        let mut program = Program::new(true);
        let blocks: Vec<(u64, u64)> = sizes.iter().map(|&size| (program.malloc(size, 1), size)).collect();
        let blocks: Vec<(u64, u64)> = blocks.iter().map(|&(at, size)| (at, at + size)).collect();
        let mut words = BTreeMap::new();
        for (holder, target, place) in &pointers {
            let (holder, target) = (blocks[holder.index(blocks.len())], blocks[target.index(blocks.len())]);
            let slots = (holder.1 - holder.0) / 8;
            let into = place.index((target.1 - target.0) as usize) as u64;
            words.insert(holder.0 + 8 * place.index(slots as usize) as u64, target.0 + into);
        }
        words.iter().for_each(|(&at, &word)| program.write(at, word));
        let from = from.index(blocks.len());
        program.write(DATA, blocks[from].0);

        let mut memory = Fake::default();
        let image = program.image();
        image.for_each_word(0, u64::MAX, |at, word| memory.write(at, word));
        let heap = program.model.heap();
        let live = LiveBlocks::of(heap, 0);
        let found = spread(&mut memory, &live, blocks[from].0, blocks[from].1, &Progress::default()).unwrap();
        let steps: Vec<(u64, u32)> = found.blocks.iter().map(|b| (b.start, b.step)).collect();
        prop_assert_eq!(&steps, &by_a_queue(&blocks, &words, from));

        let scan = leaks::reach(&image, Elsewhere::default(), &KnownHeap::of(heap), |_| DataNames::default());
        let lost: BTreeSet<u64> = scan.unreachable.iter().map(|b| b.0).collect();
        let kept: Vec<u64> = blocks.iter().map(|b| b.0).filter(|at| !lost.contains(at)).collect();
        prop_assert_eq!(steps.iter().map(|b| b.0).collect::<Vec<_>>(), kept);
    }
}
