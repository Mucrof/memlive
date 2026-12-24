//! A heap walk that reaches the model after frees newer than it. A walk's event
//! is stamped when the program's threads were stopped and sent once they go on;
//! held up past the sequencer's window (the walker's thread kept off a
//! processor), it arrives after the program's newer events were released, and
//! the sequencer lets it through at once with its own time: a straggler.

use std::sync::Arc;

use mlv_core::heap::WALKED;
use mlv_core::sequencer::Sequencer;
use mlv_core::walk::{Chunk, ChunkState, HeapWalk};
use mlv_core::{Body, Event, Model, Source};

const MS: u64 = 1_000_000;

fn at(ts: u64, body: Body) -> Event {
    Event { tid: 1, ..Event::new(ts, Source::Agent, body) }
}

/// The program holds blocks A, B and C from before tracing, and X, which
/// tracing saw allocated; a walk at 10 ms finds all four in use. Then the
/// program frees A, B and X and allocates Y in the top chunk, and those
/// events reach the model before the walk: the walk brings none of the
/// freed blocks back, leaves Y its memory, and finds C.
#[test]
fn a_walk_delivered_after_newer_frees_brings_none_of_their_blocks_back() {
    let (a, b, c, x, y) = (0x1000u64, 0x1040, 0x1080, 0x10c0, 0x1110);
    let mut seq = Sequencer::new(60 * MS);
    let mut model = Model::default();
    let mut out = Vec::new();
    model.apply(at(2 * MS, Body::Alloc { addr: x + 16, size: 0x30, stack: 7 }));
    let chunk = |addr: u64, size: u64, state: ChunkState| Chunk { addr, size, state };
    let walk = HeapWalk {
        regions: vec![(0x1000, 0x2000)],
        chunks: vec![
            chunk(a, 0x40, ChunkState::InUse),
            chunk(b, 0x40, ChunkState::InUse),
            chunk(c, 0x40, ChunkState::InUse),
            chunk(x, 0x40, ChunkState::InUse),
            chunk(0x1100, 0xf00, ChunkState::Top),
        ],
        ..HeapWalk::default()
    };
    // The program's events after the walk arrive at 20 ms, and go out once
    // their window has passed.
    for e in [
        at(13 * MS, Body::Free { addr: a + 16, size: None, stack: 8 }),
        at(14 * MS, Body::Free { addr: b + 16, size: None, stack: 8 }),
        at(15 * MS, Body::Free { addr: x + 16, size: None, stack: 8 }),
        at(16 * MS, Body::Alloc { addr: y, size: 0x20, stack: 9 }),
    ] {
        assert!(seq.push(e, 20 * MS).is_none());
    }
    seq.release(81 * MS, &mut out);
    assert_eq!(out.len(), 4);
    for e in out.drain(..) {
        model.apply(e);
    }
    // The walk, stamped at 10 ms, arrives at 100 ms.
    let late = seq.push(Event::new(10 * MS, Source::Walker, Body::HeapWalk(Arc::new(walk))), 100 * MS);
    assert_eq!(seq.stragglers(), 1);
    model.apply(late.expect("let through at once"));
    let heap = model.heap();
    for (addr, what) in [(a, "A"), (b, "B"), (x, "X")] {
        assert!(heap.at(addr + 16).is_none(), "{what}, freed after the walk, came back");
    }
    assert_eq!(heap.at(c + 16).map(|(at, al)| (at, al.stack)), Some((c + 16, WALKED)), "C");
    assert_eq!(heap.at(y).map(|(at, al)| (at, al.stack)), Some((y, 9)), "Y");
    assert_eq!(heap.known_free_in(y, y + 0x20), 0, "Y's memory is not free");
    let summary = heap.last_walk.expect("applied");
    assert_eq!((summary.in_use, summary.found, summary.unguarded), (4, 1, 0));
}

/// A walk can come when the process has executed another program since. The blocks that
/// it found are gone, and the new program has none of them.
#[test]
fn a_walk_of_the_program_before_is_not_taken_in() {
    let chunks = vec![
        Chunk { addr: 0x1000, size: 0x40, state: ChunkState::InUse },
        Chunk { addr: 0x1040, size: 0xfc0, state: ChunkState::Top },
    ];
    let walk = Arc::new(HeapWalk { regions: vec![(0x1000, 0x2000)], chunks, ..HeapWalk::default() });
    let mut model = Model::default();
    model.apply(at(20 * MS, Body::Exec { name: "next".into() }));
    model.apply(Event::new(10 * MS, Source::Walker, Body::HeapWalk(walk.clone())));
    assert_eq!((model.heap().len(), model.heap().last_walk.is_none()), (0, true));
    model.apply(Event::new(30 * MS, Source::Walker, Body::HeapWalk(walk)));
    assert_eq!((model.heap().len(), model.heap().last_walk.map(|w| w.in_use)), (1, Some(1)));
}
