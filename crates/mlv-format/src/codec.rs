//! Encoding events and keyframes into chunk payloads.
//!
//! Events are written with postcard, a compact serde format in which every
//! integer is a variable-length number: small values take one byte. Two
//! transformations make the numbers small before that:
//!
//! - timestamps are stored as the difference to the previous event of the
//!   chunk, usually a few microseconds. The difference is signed: events
//!   are in timestamp order except for the rare one that arrived too late
//!   to be sorted in (see `mlv_core::sequencer`), and that one must keep its
//!   true time, because the model uses it to decide what it may change;
//! - residency scans are stored as gaps and lengths in pages instead of
//!   absolute addresses. A scan of a large process can hold a hundred
//!   thousand runs, and an absolute 47-bit address costs seven bytes, while
//!   "skip one page, then one page" costs two;
//! - the names of call stacks' frames are stored once a chunk, before its
//!   events, which name them by their place among those names. A program's
//!   stacks share most of their names: a compiler's recording held 201 MB
//!   of names in its events, of 12 220 functions (226 KB).
//!
//! The payload is then compressed with zstd, which removes most of what
//! remains, because consecutive scans and polls are very similar.
//!
//! The wire sends its batches of events in the same form ([`batch`]).

use std::sync::Arc;

use anyhow::{Context, Result};
use mlv_core::contents::Capture;
use mlv_core::heap::{FastMap, StackId};
use mlv_core::pages::{PAGE_SIZE, PageFlags, PageRun};
use mlv_core::{Body, Event, Model, Source};
use serde::{Deserialize, Serialize};

/// zstd level 2: on a keyframe of a million heap blocks, as small as level
/// 3 in half the time (67 against 123 ms for 14.4 MiB); on events, 3.7%
/// larger in three quarters of the time (82 against 111 ns per event).
const ZSTD_LEVEL: i32 = 2;

/// An event's body as stored. It is written from the event, borrowed
/// ([`StoredBodyOut`]), and read into this: the two must keep the same
/// variants, in the same order, with the same fields.
#[derive(Deserialize)]
enum StoredBody {
    Plain(Body),
    /// A residency scan of `[start, end)`. Each run is `(gap, length,
    /// flags)`: the number of pages between the end of the previous run (or
    /// `start`) and this run, and the run's length in pages.
    Runs {
        start: u64,
        end: u64,
        runs: Vec<(u64, u64, u8)>,
    },
    /// The names of a call stack's frames, as places among the names of
    /// the chunk.
    StackNames {
        id: StackId,
        names: Vec<u32>,
    },
}

#[derive(Serialize)]
enum StoredBodyOut<'a> {
    Plain(&'a Body),
    Runs { start: u64, end: u64, runs: Vec<(u64, u64, u8)> },
    StackNames { id: StackId, names: Vec<u32> },
}

#[derive(Deserialize)]
struct StoredEvent {
    /// Nanoseconds since the previous event (negative for a late event).
    /// postcard stores signed numbers in zigzag form, so small negative
    /// steps stay as small as positive ones.
    dt: i64,
    tid: u32,
    src: Source,
    body: StoredBody,
}

#[derive(Serialize)]
struct StoredEventOut<'a> {
    dt: i64,
    tid: u32,
    src: Source,
    body: StoredBodyOut<'a>,
}

/// A chunk's events as stored: the names of stack frames its events carry,
/// each once, then the events.
#[derive(Deserialize)]
struct StoredEvents {
    names: Vec<Arc<str>>,
    events: Vec<StoredEvent>,
}

#[derive(Serialize)]
struct StoredEventsOut<'a> {
    names: Vec<&'a str>,
    events: Vec<StoredEventOut<'a>>,
}

/// `events` (in order) in their stored form, their times relative to
/// `t_first`, the timestamp of the first one.
fn store(events: &[Event], t_first: u64) -> StoredEventsOut<'_> {
    let mut names = Vec::new();
    let mut places: FastMap<&str, u32> = FastMap::default();
    let mut prev = t_first;
    let events = events
        .iter()
        .map(|e| {
            let dt = e.ts_ns.wrapping_sub(prev) as i64;
            prev = e.ts_ns;
            let body = match &e.body {
                Body::PageRuns { start, end, runs } => {
                    StoredBodyOut::Runs { start: *start, end: *end, runs: pack_runs(*start, runs) }
                }
                Body::StackNames { id, names: frames } => {
                    let places = frames.iter().map(|name| {
                        *places.entry(&**name).or_insert_with(|| {
                            names.push(&**name);
                            names.len() as u32 - 1
                        })
                    });
                    StoredBodyOut::StackNames { id: *id, names: places.collect() }
                }
                other => StoredBodyOut::Plain(other),
            };
            StoredEventOut { dt, tid: e.tid, src: e.src, body }
        })
        .collect();
    StoredEventsOut { names, events }
}

/// The events stored as `stored`, the first at `t_first`. A stack frame
/// named by a place outside the chunk's names makes it an error: the chunk
/// was damaged or made by hand.
fn restore(stored: StoredEvents, t_first: u64) -> Result<Vec<Event>, String> {
    let StoredEvents { names, events } = stored;
    let mut ts = t_first;
    events
        .into_iter()
        .map(|s| {
            ts = ts.wrapping_add_signed(s.dt);
            let body = match s.body {
                StoredBody::Plain(b) => b,
                StoredBody::Runs { start, end, runs } => Body::PageRuns { start, end, runs: unpack_runs(start, &runs) },
                StoredBody::StackNames { id, names: places } => {
                    let named = places.iter().map(|&place| names.get(place as usize).cloned());
                    let frames: Option<Vec<Arc<str>>> = named.collect();
                    let frames =
                        frames.ok_or_else(|| format!("call stack {id} names a frame outside the chunk's names"))?;
                    Body::StackNames { id, names: frames }
                }
            };
            Ok(Event { ts_ns: ts, tid: s.tid, src: s.src, body })
        })
        .collect()
}

fn pack_runs(start: u64, runs: &[PageRun]) -> Vec<(u64, u64, u8)> {
    let mut prev = start;
    runs.iter()
        .map(|r| {
            let gap = r.start.saturating_sub(prev) / PAGE_SIZE;
            prev = r.end;
            (gap, (r.end - r.start) / PAGE_SIZE, r.flags.0)
        })
        .collect()
}

fn unpack_runs(start: u64, packed: &[(u64, u64, u8)]) -> Vec<PageRun> {
    let mut pos = start;
    packed
        .iter()
        .map(|&(gap, len, flags)| {
            let s = pos + gap * PAGE_SIZE;
            pos = s + len * PAGE_SIZE;
            PageRun { start: s, end: pos, flags: PageFlags(flags) }
        })
        .collect()
}

/// Encodes events (in order) relative to `t_first`, the timestamp of the
/// first one, and returns the uncompressed payload.
pub fn encode_events(events: &[Event], t_first: u64) -> Result<Vec<u8>> {
    postcard::to_stdvec(&store(events, t_first)).context("encoding events")
}

pub fn decode_events(raw: &[u8], t_first: u64) -> Result<Vec<Event>> {
    let stored: StoredEvents = postcard::from_bytes(raw).context("decoding events")?;
    restore(stored, t_first).map_err(anyhow::Error::msg).context("decoding events")
}

/// A batch of events in a frame of the wire, in the form chunks store
/// them, after the first event's time: for `#[serde(with = "...")]`.
pub mod batch {
    use serde::de::Error as _;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use super::{Event, StoredEvents, restore, store};

    pub fn serialize<S: Serializer>(events: &[Event], serializer: S) -> Result<S::Ok, S::Error> {
        let t_first = events.first().map_or(0, |e| e.ts_ns);
        (t_first, store(events, t_first)).serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<Event>, D::Error> {
        let (t_first, stored) = <(u64, StoredEvents)>::deserialize(deserializer)?;
        restore(stored, t_first).map_err(D::Error::custom)
    }
}

pub fn encode_model(model: &Model) -> Result<Vec<u8>> {
    postcard::to_stdvec(model).context("encoding a keyframe")
}

pub fn decode_model(raw: &[u8]) -> Result<Model> {
    postcard::from_bytes(raw).context("decoding a keyframe")
}

/// A capture of memory contents, with its bytes, for a chunk of its own.
pub fn encode_capture(capture: &Capture) -> Result<Vec<u8>> {
    postcard::to_stdvec(capture).context("encoding a capture of memory contents")
}

pub fn decode_capture(raw: &[u8]) -> Result<Capture> {
    postcard::from_bytes(raw).context("decoding a capture of memory contents")
}

pub fn compress(raw: &[u8]) -> Result<Vec<u8>> {
    zstd::bulk::compress(raw, ZSTD_LEVEL).context("compressing a chunk")
}

pub fn decompress(compressed: &[u8], raw_len: usize) -> Result<Vec<u8>> {
    zstd::bulk::decompress(compressed, raw_len).context("decompressing a chunk")
}

#[cfg(test)]
mod tests {
    use mlv_core::site::SiteRule;

    use super::*;

    fn label(s: &str) -> Arc<str> {
        Arc::from(s)
    }

    #[test]
    fn runs_round_trip_through_gaps_and_lengths() {
        let p = PageFlags(PageFlags::PRESENT);
        let runs = vec![
            PageRun { start: 0x10000, end: 0x12000, flags: p },
            PageRun { start: 0x20000, end: 0x21000, flags: PageFlags(PageFlags::SWAPPED) },
        ];
        let ev = Event::new(5, Source::PageScan, Body::PageRuns { start: 0x10000, end: 0x30000, runs });
        let raw = encode_events(std::slice::from_ref(&ev), 5).unwrap();
        assert_eq!(decode_events(&raw, 5).unwrap(), vec![ev]);
    }

    /// A chunk holds each name of a stack frame once, whatever the number
    /// of frames that have it; read back, its events share one string a
    /// name.
    #[test]
    fn a_chunk_holds_each_name_of_a_frame_once() {
        let long =
            label("void std::vector<Block, std::allocator<Block> >::_M_realloc_append<Block const&>(Block const&)");
        let evs: Vec<Event> = (1..=100)
            .map(|id| {
                let names = vec![label("malloc"), long.clone(), label(&format!("load_{id}(int)")), label("main")];
                Event::new(u64::from(id), Source::Agent, Body::StackNames { id, names })
            })
            .collect();
        let raw = encode_events(&evs, 1).unwrap();
        let held = |text: &str| raw.windows(text.len()).filter(|w| *w == text.as_bytes()).count();
        assert_eq!((held(&long), held("main"), held("load_7(int)")), (1, 1, 1));
        let back = decode_events(&raw, 1).unwrap();
        assert_eq!(back, evs);
        let name = |e: &Event, i: usize| match &e.body {
            Body::StackNames { names, .. } => names[i].clone(),
            other => panic!("{other:?}"),
        };
        assert!(Arc::ptr_eq(&name(&back[0], 1), &name(&back[99], 1)));
    }

    /// A chunk whose stack names a place outside the chunk's names, damaged
    /// or made by hand, is refused rather than read with frames unnamed.
    #[test]
    fn a_chunk_naming_a_place_outside_its_names_is_refused() {
        let stored = |place| StoredEventsOut {
            names: vec!["malloc", "main"],
            events: vec![StoredEventOut {
                dt: 0,
                tid: 1,
                src: Source::Agent,
                body: StoredBodyOut::StackNames { id: 3, names: vec![0, place] },
            }],
        };
        let raw = |place| postcard::to_stdvec(&stored(place)).unwrap();
        let read = decode_events(&raw(1), 5).unwrap();
        let names = vec![label("malloc"), label("main")];
        assert_eq!(read, [Event { ts_ns: 5, tid: 1, src: Source::Agent, body: Body::StackNames { id: 3, names } }]);
        let refused = decode_events(&raw(2), 5).unwrap_err();
        assert!(format!("{refused:#}").contains("outside the chunk's names"), "{refused:#}");
    }

    #[test]
    fn timestamps_are_restored_from_deltas() {
        // 120 arrived late and is stored behind 150, with its own time.
        let evs: Vec<Event> = [100, 150, 150, 120, 400]
            .iter()
            .map(|&t| Event::new(t, Source::ProcPoll, Body::Mark { label: label("x") }))
            .collect();
        let raw = encode_events(&evs, 100).unwrap();
        assert_eq!(decode_events(&raw, 100).unwrap(), evs);
    }

    /// The count of the stack table's frames, which spaces keyframes, is
    /// made again when a keyframe is read: it is not stored.
    #[test]
    fn a_keyframe_brings_back_the_count_of_stack_frames() {
        let mut model = Model::default();
        for (id, frames) in [(2, vec![0x10, 0x20, 0x30]), (4, vec![0x10])] {
            model.apply(Event::new(1, Source::Agent, Body::Stack { id, frames, cut: false }));
        }
        model.apply(Event::new(2, Source::Agent, Body::StackNames { id: 2, names: vec![label("f"), label("main")] }));
        assert_eq!(model.heap().stack_frames(), 4);
        let back = decode_model(&encode_model(&model).unwrap()).unwrap();
        assert_eq!((back.heap().stacks().len(), back.heap().stack_frames()), (2, 4));
    }

    /// The sums the heap keeps per group of pages are not stored either:
    /// read back, they are made again from the pages and the blocks, so
    /// that a cell summed a group at a time shows what it showed.
    #[test]
    fn a_keyframe_brings_back_the_sums_of_each_group_of_pages() {
        let mut model = Model::default();
        model.apply(Event::new(1, Source::Agent, Body::HeapTraced { from_start: true }));
        let base = 0x7f00_0000_0000u64;
        let alloc = |addr, size| Body::Alloc { addr, size, stack: 1 };
        // Small blocks, one freed; a block across two pages; a block of
        // 1 MiB, longer than a group of pages.
        for (i, body) in [
            alloc(base + 0x10, 100),
            alloc(base + 0x100, 300),
            alloc(base + 0xf00, 0x300),
            alloc(base + 0x4_0000, 1 << 20),
            Body::Free { addr: base + 0x10, size: None, stack: 0 },
        ]
        .into_iter()
        .enumerate()
        {
            model.apply(Event::new(2 + i as u64, Source::Agent, body));
        }
        let back = decode_model(&encode_model(&model).unwrap()).unwrap();
        back.heap().check_sums().unwrap();
        for (start, len) in [(base, 1 << 18), (base, 1 << 21), (base + 0x4_0000, 1 << 18)] {
            assert_eq!(back.heap().summary(start, start + len), model.heap().summary(start, start + len));
            assert_eq!(back.heap().largest_block(start, start + len), model.heap().largest_block(start, start + len));
        }
        assert_eq!(back.heap().summary(base, base + (1 << 21)).known_free, 100);
    }

    /// A keyframe holds the sites its writer's rule chose, which a reader
    /// given another rule must not show: each is chosen again, by the
    /// rule of the process that reads (here the built-in one, which this
    /// test binary never changes).
    #[test]
    fn a_keyframe_read_names_its_sites_by_the_readers_rule() {
        let mut model = Model::default();
        model.set_site_rule(SiteRule::skipping(["xmalloc"]));
        model.apply(Event::new(1, Source::Agent, Body::Stack { id: 1, frames: vec![0x10, 0x20], cut: false }));
        let names = vec![label("xmalloc"), label("parse_config(char const*)")];
        model.apply(Event::new(2, Source::Agent, Body::StackNames { id: 1, names }));
        assert_eq!(model.heap().stack(1).and_then(|s| s.site()), Some("parse_config(char const*)"));
        let back = decode_model(&encode_model(&model).unwrap()).unwrap();
        assert_eq!(back.site_rule(), &SiteRule::builtin());
        assert_eq!(back.heap().stack(1).and_then(|s| s.site()), Some("xmalloc"));
    }

    #[test]
    fn dense_scans_encode_compactly() {
        // Every other page of 1 GiB: 131 072 runs.
        let p = PageFlags(PageFlags::PRESENT);
        let runs: Vec<PageRun> = (0..131_072u64)
            .map(|i| 0x7f00_0000_0000 + 2 * i * PAGE_SIZE)
            .map(|s| PageRun { start: s, end: s + PAGE_SIZE, flags: p })
            .collect();
        let ev =
            Event::new(1, Source::PageScan, Body::PageRuns { start: 0x7f00_0000_0000, end: 0x7f00_4000_0000, runs });
        let raw = encode_events(&[ev], 1).unwrap();
        let packed = compress(&raw).unwrap();
        assert!(raw.len() < 131_072 * 4, "about three bytes per run before compression: {}", raw.len());
        assert!(packed.len() < 4096, "a regular pattern compresses to almost nothing: {}", packed.len());
    }
}
