//! Damaged recordings: one opens with every whole chunk it still holds, says
//! where events are missing and when its model is right again, and `repair`
//! makes a recording of that which opens as any other.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use mlv_core::contents::Capture;
use mlv_core::ledger::NoteKind;
use mlv_core::{Body, Collector, Event, Gap, Model, Source};
use mlv_format::damage::Hole;
use mlv_format::file::VERSION;
use mlv_format::repair::repair;
use mlv_format::{ChunkKind, ChunkMeta, Header, Player, Reader, Summarizer, Writer, WriterConfig, export};
use serde_json::Value;

use crate::sessions::{BASE, Rng, header, session, vma};

mod sessions;

const PAGE: u64 = 4096;

fn temp_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("memlive-test-{}-damaged-{name}.mlvr", std::process::id()))
}

/// A session of `n` events with a heap: mappings, threads and pages as in the
/// others', and blocks allocated and freed, with their call stacks.
fn heap_session(n: usize, seed: u64) -> Vec<Event> {
    let mut rng = Rng(seed);
    let mut events = session(n, seed);
    let traced = [
        Body::HeapTraced { from_start: true },
        Body::Map { vma: Box::new(vma(BASE + (1 << 40), BASE + (1 << 40) + 1024 * PAGE, "rw-p")), stack: 0 },
        Body::Stack { id: 1, frames: vec![0x40_1000, 0x40_2000], cut: false },
    ];
    for (e, body) in events.iter_mut().zip(traced) {
        (e.body, e.src) = (body, Source::Agent);
    }
    let mut live = Vec::new();
    for e in events.iter_mut().skip(3) {
        let body = match rng.below(4) {
            0 | 1 => {
                let addr = BASE + (1 << 40) + rng.below(1024 * PAGE / 64) * 64;
                live.push(addr);
                Body::Alloc { addr, size: 1 + rng.below(64), stack: 1 }
            }
            2 if !live.is_empty() => {
                let addr = live.swap_remove(rng.below(live.len() as u64) as usize);
                Body::Free { addr, size: None, stack: 1 }
            }
            _ => continue,
        };
        (e.body, e.src, e.tid) = (body, Source::Agent, 100 + rng.below(3) as u32);
    }
    events
}

/// Counts the events, as the interface's summary does over time.
struct Count(u64);

impl Summarizer for Count {
    fn observe(&mut self, _: &Model, _: &Event) {
        self.0 += 1;
    }

    fn finish(&mut self) -> Vec<u8> {
        format!("{} events", self.0).into_bytes()
    }
}

/// Small chunks and many snapshots, by the count of events alone.
fn config() -> WriterConfig {
    WriterConfig {
        keyframe_every: Duration::MAX,
        keyframe_every_events: 1000,
        chunk_events: 300,
        flush_every: Duration::MAX,
        summarizer: Some(|| Box::new(Count(0))),
        ..WriterConfig::default()
    }
}

/// A recording of `events`, as bytes, and the chunks it has.
struct Recorded {
    bytes: Vec<u8>,
    chunks: Vec<ChunkMeta>,
}

fn record(name: &str, events: &[Event]) -> Recorded {
    record_as(name, &header(), events)
}

fn record_as(name: &str, header: &Header, events: &[Event]) -> Recorded {
    let path = temp_path(name);
    let mut w = Writer::create(&path, header, config()).unwrap();
    events.iter().for_each(|e| w.push(e.clone()).unwrap());
    w.finish().unwrap();
    let chunks = Reader::open(&path).unwrap().chunks();
    let bytes = std::fs::read(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    Recorded { bytes, chunks }
}

/// Where the last chunk ends that is written before a recorder closes its file.
fn closing_begins(chunks: &[ChunkMeta]) -> usize {
    let last = chunks.iter().rfind(|c| !matches!(c.kind, ChunkKind::Summary | ChunkKind::Touches));
    last.unwrap().end() as usize
}

impl Recorded {
    fn of(&self, kind: ChunkKind) -> Vec<ChunkMeta> {
        self.chunks.iter().filter(|c| c.kind == kind).copied().collect()
    }

    /// Its bytes as a recorder that was killed leaves them.
    fn unclosed(&self) -> Vec<u8> {
        self.bytes[..closing_begins(&self.chunks)].to_vec()
    }
}

/// What a reader reads of the events, with the gaps among them.
fn events_of(reader: &mut Reader) -> Vec<Event> {
    let chunks = reader.chunks();
    let events = chunks.iter().filter(|c| c.kind == ChunkKind::Events);
    events.flat_map(|c| reader.read_events(c).unwrap()).collect()
}

/// A model but what it says of its own making: how many events it applied, its
/// log of them, and its ledger.
fn state(model: &Model) -> Value {
    let mut state = serde_json::to_value(model).unwrap();
    let fields = state.as_object_mut().unwrap();
    ["applied", "generation", "log", "ledger"].iter().for_each(|f| drop(fields.remove(*f).unwrap()));
    state
}

/// The state after the first `n` of `events`.
fn state_after(events: &[Event], n: usize) -> Value {
    let mut model = Model::default();
    events[..n].iter().for_each(|e| model.apply_ref(e));
    state(&model)
}

fn assert_same(a: &Value, b: &Value, what: &str) {
    if a != b {
        let differ = |k: &String| a[k] != b[k];
        let fields: Vec<&String> = a.as_object().unwrap().keys().filter(|k| differ(k)).collect();
        panic!("{what}: {fields:?} differ");
    }
}

/// Opens `bytes` as a file.
fn open(name: &str, bytes: &[u8]) -> Reader {
    let path = temp_path(name);
    std::fs::write(&path, bytes).unwrap();
    let reader = Reader::open(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    reader
}

/// Where a file has no whole chunk.
fn holes(reader: &Reader) -> Vec<(u64, u64)> {
    reader.holes().iter().map(|h| (h.bytes.start, h.bytes.end)).collect()
}

/// What `repair` makes of the recording `bytes`, opened again.
fn repaired(name: &str, bytes: &[u8]) -> Reader {
    let (from, to) = (temp_path(name), temp_path(&format!("{name}-repaired")));
    std::fs::write(&from, bytes).unwrap();
    let mut reader = Reader::open_to_repair(&from).unwrap();
    let header = reader.header().clone();
    repair(&mut reader, &header, &to, config()).unwrap();
    let reader = Reader::open(&to).unwrap();
    std::fs::remove_file(&from).unwrap();
    std::fs::remove_file(&to).unwrap();
    reader
}

/// A chunk of events with a byte of it changed, wherever that byte is, loses
/// its own events and no others. Their place is taken by one that says how
/// many are missing and until when. The model does not know what they did, says
/// so, and is right again from the next snapshot on.
#[test]
fn a_damaged_chunk_loses_its_own_events_alone() {
    let events = heap_session(9000, 5);
    let recorded = record("flip", &events);
    let damaged = recorded.of(ChunkKind::Events)[10];
    assert_eq!(damaged.count, 300);
    let (from, to) = (damaged.first_index as usize, (damaged.first_index + damaged.count as u64) as usize);
    let snapshot = *recorded.of(ChunkKind::Keyframe).iter().find(|k| k.first_index >= to as u64).unwrap();
    let end = damaged.end() - damaged.offset;
    // In the magic number, the kind, the count, the first event's number, the
    // times, the sizes, the checksum and what it holds.
    for at in [0, 4, 8, 12, 13, 20, 28, 36, 40, 44, 48, end / 2, end - 1] {
        let mut bytes = recorded.unclosed();
        bytes[(damaged.offset + at) as usize] ^= 0x41;
        let mut reader = open("flip-damaged", &bytes);
        assert!(reader.was_recovered() && !reader.was_closed());
        assert_eq!(holes(&reader), [(damaged.offset, damaged.end())], "{at}");
        let gap = Gap {
            from_ns: events[from - 1].ts_ns,
            until_ns: events[to].ts_ns,
            events: (to - from) as u64,
            right_ns: Some(snapshot.t_last),
        };
        assert_eq!(reader.gaps().copied().collect::<Vec<_>>(), [gap], "{at}");
        let read = events_of(&mut reader);
        let missing = Event::new(gap.from_ns, Source::Launcher, Body::Gap { until_ns: gap.until_ns, events: 300 });
        let expected: Vec<Event> = events[..from].iter().chain([&missing]).chain(&events[to..]).cloned().collect();
        assert!(read == expected, "{at}");
        // Up to the gap, and from the next snapshot on, it replays as it was.
        let mut player = Player::new(reader);
        let shift = to - from - 1;
        for n in [from - 5, from, snapshot.first_index as usize - shift, 5000 - shift, 9000 - shift] {
            let original = if n <= from { n } else { n + shift };
            player.seek_index(n as u64).unwrap();
            assert_eq!(player.position(), n as u64);
            assert_same(&state(player.model()), &state_after(&events, original), &format!("{at}: position {n}"));
            assert_eq!(player.model().ledger().in_gap(), None);
            assert_eq!(player.model().ledger().gaps().len(), usize::from(n > from));
        }
        // Between them, what is missing is told.
        player.seek_index(from as u64 + 2).unwrap();
        let ledger = player.model().ledger();
        assert_eq!(ledger.in_gap().map(|g| (g.from_ns, g.events)), Some((gap.from_ns, 300)));
        let note = ledger.notes().last().unwrap();
        assert!(
            note.kind == NoteKind::Gap && note.text.starts_with("300 events are missing in the next 0."),
            "{note:?}"
        );
    }
}

/// The model is the same however a moment is come to: forward through a gap,
/// back over it, or straight there, by position or by time. A snapshot that
/// sets it right does so from its own time on, not before.
#[test]
fn a_gap_replays_alike_from_every_side() {
    let events = heap_session(9000, 6);
    let recorded = record("sides", &events);
    let chunks = recorded.of(ChunkKind::Events);
    let mut bytes = recorded.unclosed();
    for c in [&chunks[7], &chunks[8], &chunks[20]] {
        bytes[c.offset as usize + 60] ^= 1;
    }
    let read = events_of(&mut open("sides-events", &bytes));
    let gaps: Vec<usize> = (0..read.len()).filter(|&i| matches!(read[i].body, Body::Gap { .. })).collect();
    assert_eq!(gaps.len(), 2);
    let mut through = Player::new(open("sides-through", &bytes));
    let mut straight = Player::new(open("sides-straight", &bytes));
    assert_eq!(through.total_events(), read.len() as u64);
    while through.step_forward().unwrap() {
        let n = through.position();
        if n.is_multiple_of(101) || gaps.iter().any(|&g| n.abs_diff(g as u64 + 1) < 2) {
            straight.seek_index(n).unwrap();
            assert_same(&state(straight.model()), &state(through.model()), &format!("position {n}"));
            assert_eq!(straight.model().ledger(), through.model().ledger(), "position {n}");
        }
    }
    assert_eq!(through.position(), read.len() as u64);
    let mut back = Player::new(open("sides-back", &bytes));
    back.seek_index(gaps[1] as u64 + 60).unwrap();
    for _ in 0..80 {
        back.step_back().unwrap();
        let n = back.position();
        straight.seek_index(n).unwrap();
        assert_same(&state(back.model()), &state(straight.model()), &format!("back at position {n}"));
        assert_eq!(straight.model().ledger(), back.model().ledger(), "back at position {n}");
    }
    // In time: from the gap's on, and between it and the snapshot after it.
    let gap = gaps[0];
    let Body::Gap { until_ns, .. } = read[gap].body else { unreachable!() };
    straight.seek_time(read[gap].ts_ns).unwrap();
    assert_eq!(straight.model().ledger().in_gap().map(|g| g.until_ns), Some(until_ns), "from its beginning on");
    let right = straight.reader().gaps().next().unwrap().right_ns.unwrap();
    straight.seek_time(right - 1).unwrap();
    assert!(straight.model().ledger().in_gap().is_some(), "until the snapshot");
    straight.seek_time(right).unwrap();
    assert_eq!(straight.model().ledger().in_gap(), None);
    assert_eq!(straight.model().ledger().gaps()[0].right_ns, Some(right));
}

/// What is lost at the start of a recording, at its end, and around a
/// snapshot; a damaged snapshot, which loses no event; and a stretch that is
/// not there any more, or twice.
#[test]
fn whatever_is_damaged_the_rest_is_found() {
    let events = heap_session(6000, 9);
    let recorded = record("where", &events);
    let (chunks, snapshots) = (recorded.of(ChunkKind::Events), recorded.of(ChunkKind::Keyframe));
    let began = header().monotonic_at_creation_ns;
    let damage = |at: &[&ChunkMeta]| {
        let mut bytes = recorded.unclosed();
        at.iter().for_each(|c| bytes[c.offset as usize + 50] ^= 0x10);
        bytes
    };
    let gaps = |reader: &Reader| reader.gaps().map(|g| (g.from_ns, g.until_ns, g.events)).collect::<Vec<_>>();
    let end = |c: &ChunkMeta| c.first_index + c.count as u64;

    // The first chunk holds the event the first snapshot is made after: the
    // recording begins with that one.
    assert_eq!((chunks[0].count, snapshots[0].first_index), (1, 1));
    let reader = open("where-start", &damage(&[&chunks[0]]));
    assert_eq!(gaps(&reader), [(began, snapshots[0].t_last, 1)]);
    let mut player = Player::new(reader);
    assert_eq!((player.earliest_index(), player.total_events()), (1, 6000));
    player.seek_index(6000).unwrap();
    assert_same(&state(player.model()), &state_after(&events, 6000), "from the first snapshot on");
    assert_eq!(player.model().ledger().gaps().len(), 1, "its snapshots say so");

    // That one too: what is missing begins with the recording.
    let reader = open("where-first", &damage(&[&chunks[0], &snapshots[0]]));
    assert_eq!(gaps(&reader), [(began, chunks[1].t_first, 1)]);
    assert_eq!(Player::new(reader).earliest_index(), 0);

    // The last chunks: nothing says how many events they held.
    let last = chunks.len() - 1;
    let reader = open("where-end", &damage(&[&chunks[last], &chunks[last - 1]]));
    let after: Vec<&ChunkMeta> = snapshots.iter().filter(|k| k.first_index > end(&chunks[last - 2])).collect();
    assert_eq!(reader.gaps().count(), after.len(), "a snapshot after them knows");
    let holes: Vec<Option<ChunkKind>> = reader.holes().iter().map(|h: &Hole| h.kind).collect();
    assert_eq!(holes, [Some(ChunkKind::Events); 2]);

    // A snapshot between two damaged chunks is right for its moment.
    let k = snapshots[3];
    let i = chunks.iter().position(|c| end(c) == k.first_index).unwrap();
    let reader = open("where-around", &damage(&[&chunks[i], &chunks[i + 1]]));
    let lost = [chunks[i].count as u64, chunks[i + 1].count as u64];
    assert_eq!(gaps(&reader), [(chunks[i - 1].t_last, k.t_last, lost[0]), (k.t_last, chunks[i + 2].t_first, lost[1])]);
    let mut player = Player::new(reader);
    player.seek_index(chunks[i].first_index + 1).unwrap();
    assert_same(&state(player.model()), &state_after(&events, k.first_index as usize), "at the snapshot");

    // A damaged snapshot loses no event.
    let mut reader = open("where-snapshot", &damage(&[&k]));
    assert_eq!((gaps(&reader).len(), reader.holes().len()), (0, 1));
    assert!(events_of(&mut reader) == events);

    // A stretch cut out of the file, and one that is in it twice.
    let mut bytes = recorded.unclosed();
    bytes.drain(chunks[4].offset as usize + 20..chunks[6].offset as usize + 20);
    let mut reader = open("where-cut", &bytes);
    let lost = end(&chunks[6]) - chunks[4].first_index;
    assert_eq!(reader.gaps().map(|g| g.events).collect::<Vec<_>>(), [lost]);
    assert_eq!(events_of(&mut reader).len() as u64, 6000 - lost + 1);
    let mut bytes = recorded.unclosed();
    let twice = bytes[chunks[4].offset as usize..chunks[6].offset as usize].to_vec();
    bytes.splice(chunks[8].offset as usize..chunks[8].offset as usize, twice);
    let mut reader = open("where-twice", &bytes);
    assert!(events_of(&mut reader) == events, "each event once");
    assert!(reader.holes().iter().all(|h| h.why.contains("does not fit its place")), "{:?}", reader.holes());
}

/// A repaired recording opens by its index, in this version. It holds the
/// events that were left, says where others are missing, and its model is at
/// every position what the damaged one's was, the ledger included.
#[test]
fn a_repaired_recording_replays_what_was_left() {
    let events = heap_session(9000, 11);
    let recorded = record("repair", &events);
    let chunks = recorded.of(ChunkKind::Events);
    let mut bytes = recorded.unclosed();
    for c in [&chunks[3], &chunks[4], &recorded.of(ChunkKind::Keyframe)[5], &chunks[22]] {
        bytes[c.offset as usize + 70] ^= 0x80;
    }
    bytes.truncate(chunks.last().unwrap().offset as usize + 99);
    let mut damaged = open("repair-damaged", &bytes);
    let mut whole = repaired("repair-me", &bytes);
    assert!(!whole.was_recovered() && whole.holes().is_empty() && whole.gaps().count() == 0);
    assert_eq!(whole.header().version, VERSION);
    let (left, mut kept) = (events_of(&mut damaged), events_of(&mut whole));
    let cut = kept.pop().unwrap();
    let Body::Warning { from: Collector::Recorder, text } = &cut.body else { panic!("{cut:?}") };
    assert_eq!(&**text, "the recording was cut short here, so everything after this is lost");
    assert!(kept == left);
    assert_eq!(kept.iter().filter(|e| matches!(e.body, Body::Gap { .. })).count(), 2);
    assert_eq!(whole.summary(), Some(format!("{} events", kept.len() + 1).into_bytes()));
    assert!(!whole.touches().is_empty());
    let (mut one, mut other) = (Player::new(damaged), Player::new(whole));
    for n in (0..left.len() as u64).step_by(211).chain([left.len() as u64]) {
        one.seek_index(n).unwrap();
        other.seek_index(n).unwrap();
        assert_same(&state(other.model()), &state(one.model()), &format!("position {n}"));
        assert_eq!(other.model().ledger(), one.model().ledger(), "position {n}");
    }
}

/// A recording that is whole has nothing to repair. One with an index is read
/// by it, whatever is damaged: `repair` looks at every chunk and finds what an
/// open does not, and reading the damaged chunk says what is wrong.
#[test]
fn a_damaged_chunk_behind_a_whole_index_is_found_by_repair() {
    let events = heap_session(3000, 3);
    let recorded = record("index", &events);
    let path = temp_path("index-file");
    std::fs::write(&path, &recorded.bytes).unwrap();
    let reader = Reader::open_to_repair(&path).unwrap();
    assert!(!reader.was_recovered() && reader.was_closed() && reader.holes().is_empty());
    assert_eq!(reader.chunks(), recorded.chunks);
    let damaged = recorded.of(ChunkKind::Events)[5];
    let mut bytes = recorded.bytes.clone();
    bytes[damaged.offset as usize + 64] ^= 2;
    std::fs::write(&path, &bytes).unwrap();
    let mut reader = Reader::open(&path).unwrap();
    assert!(!reader.was_recovered() && reader.holes().is_empty());
    let refused = format!("{:#}", reader.read_events(&damaged).unwrap_err());
    assert_eq!(
        refused,
        format!("the chunk at {} is damaged (checksum mismatch). `memlive repair` can save the rest", damaged.offset)
    );
    let reader = Reader::open_to_repair(&path).unwrap();
    assert_eq!(holes(&reader), [(damaged.offset, damaged.end())]);
    assert_eq!(reader.gaps().map(|g| g.events).collect::<Vec<_>>(), [300]);
    std::fs::remove_file(&path).unwrap();
    // With the index damaged, its chunks are found without it, and nothing was
    // cut short.
    let mut bytes = recorded.bytes.clone();
    bytes[recorded.chunks.last().unwrap().end() as usize + 50] ^= 2;
    let reader = open("index-damaged", &bytes);
    assert!(reader.was_recovered() && reader.was_closed());
    assert_eq!(reader.holes().iter().map(|h| h.kind).collect::<Vec<_>>(), [Some(ChunkKind::Index)]);
    assert_eq!(reader.chunks(), recorded.chunks);
    assert!(events_of(&mut repaired("index-repaired", &bytes)) == events, "no last words");
}

/// A recording of snapshots alone loses those that are damaged; the next one
/// says that some may be missing.
#[test]
fn snapshots_that_are_damaged_are_told_by_the_next() {
    let events = heap_session(4000, 8);
    let path = temp_path("snapshots");
    let cfg = WriterConfig { snapshots_every: Some(Duration::from_secs(1)), summarizer: None, ..config() };
    let mut w = Writer::create(&path, &header(), cfg).unwrap();
    events.iter().for_each(|e| w.push(e.clone()).unwrap());
    w.finish().unwrap();
    let snapshots = Reader::open(&path).unwrap().chunks();
    assert!(snapshots.len() > 5, "{}", snapshots.len());
    let mut bytes = std::fs::read(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    bytes.truncate(snapshots.last().unwrap().end() as usize);
    let mut first = bytes.clone();
    first[snapshots[0].offset as usize + 70] ^= 1;
    let gaps: Vec<Gap> = open("snapshots-first", &first).gaps().copied().collect();
    let (from_ns, until_ns) = (header().monotonic_at_creation_ns, snapshots[1].t_last);
    assert_eq!(gaps, [Gap { from_ns, until_ns, events: 0, right_ns: Some(until_ns) }]);
    bytes[snapshots[2].offset as usize + 70] ^= 1;
    for reader in [open("snapshots-damaged", &bytes), repaired("snapshots-repaired", &bytes)] {
        let mut player = Player::new(reader);
        assert!(player.snapshots_only());
        let mut seen = Vec::new();
        player
            .for_each_keyframe(usize::MAX, |t, m| {
                seen.push((t, m.ledger().gaps().to_vec(), m.ledger().in_gap().is_some()))
            })
            .unwrap();
        assert_eq!(seen.len(), snapshots.len() - 1);
        let (from_ns, until_ns) = (snapshots[1].t_last, snapshots[3].t_last);
        let gap = Gap { from_ns, until_ns, events: 0, right_ns: Some(until_ns) };
        assert_eq!((&seen[1].1, &seen[2].1, &seen[3].1), (&vec![], &vec![gap], &vec![gap]));
        assert!(seen.iter().all(|s| !s.2));
    }
}

/// Memory kept at marks stays with a recording that is repaired; what is
/// damaged of it is said at the end.
#[test]
fn memory_contents_are_kept_by_a_repair() {
    let mut events = heap_session(2000, 4);
    let mut capture = |i: usize, fill: u8| {
        let mut c = Capture::new(BASE, BASE + 2 * PAGE, format!("mark {i}").into());
        c.push_copied(BASE, &vec![fill; PAGE as usize]);
        events[i].body = Body::Contents(c.into());
        events[i].ts_ns
    };
    let (first, second) = (capture(500, 7), capture(1500, 9));
    let recorded = record("contents", &events);
    let contents = recorded.of(ChunkKind::Contents);
    let mut bytes = recorded.unclosed();
    bytes[contents[1].offset as usize + 50] ^= 4;
    let mut player = Player::new(repaired("contents-repaired", &bytes));
    let kept = player.capture(first).unwrap().unwrap();
    assert_eq!((&*kept.label, kept.bytes.len(), kept.bytes[0]), ("mark 500", PAGE as usize, 7));
    assert_eq!(player.capture(second).unwrap(), None);
    player.seek_index(player.total_events()).unwrap();
    assert_eq!(player.model().captures().len(), 2, "both were taken");
    let last = player.model().ledger().notes().last().unwrap().text.to_string();
    assert!(last.ends_with("; the memory contents saved at a mark were damaged and are lost"), "{last}");
}

/// A recording of an older version, written anew or repaired, comes out in the
/// newest one, whole: both replay to the same.
#[test]
fn an_older_recording_written_anew_replays_the_same() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let mut tried = 0;
    for version in mlv_format::file::OLDEST..=VERSION {
        for old in [dir.join(format!("v{version}.mlvr")), dir.join(format!("types/v{version}.mlvr"))] {
            let anew = temp_path(&format!("anew-{tried}"));
            let mut reader = Reader::open(&old).unwrap();
            let events = events_of(&mut reader);
            let header = reader.header().clone();
            export::recording(&mut reader, &header, &anew, config()).unwrap();
            // As if its recorder had been killed, and repaired.
            let bytes = std::fs::read(&old).unwrap();
            let again = repaired(&format!("mended-{tried}"), &bytes[..closing_begins(&reader.chunks())]);
            for (what, mut new, more) in [("anew", Reader::open(&anew).unwrap(), 0), ("repaired", again, 1)] {
                let what = format!("{what}, {}", old.display());
                assert!(!new.was_recovered() && new.holes().is_empty(), "{what}");
                assert_eq!(new.header().version, VERSION, "{what}");
                let mut read = events_of(&mut new);
                read.truncate(read.len() - more);
                assert!(read == events, "{what}");
                let (mut one, mut other) = (Player::new(reader.reopen().unwrap()), Player::new(new));
                // One that begins with a snapshot is numbered from there. Event
                // by event from its start, and up to a gap: its other snapshots
                // may lack what those of this version know.
                let begins = one.earliest_index();
                one.seek_index(begins).unwrap();
                let gap = events.iter().position(|e| matches!(e.body, Body::Gap { .. }));
                for n in (0..=gap.unwrap_or(events.len()) as u64).step_by(1 + events.len() / 40) {
                    while one.position() < begins + n {
                        assert!(one.step_forward().unwrap());
                    }
                    other.seek_index(n).unwrap();
                    assert_same(&state(other.model()), &state(one.model()), &format!("{what}, position {n}"));
                    assert_eq!(other.model().ledger(), one.model().ledger(), "{what}, position {n}");
                }
            }
            std::fs::remove_file(anew).unwrap();
            tried += 1;
        }
    }
}

/// What a biography may have missed is in it.
#[test]
fn a_biography_tells_of_events_missing() {
    let events = heap_session(4000, 12);
    let recorded = record("biography", &events);
    let mut bytes = recorded.unclosed();
    bytes[recorded.of(ChunkKind::Events)[6].offset as usize + 60] ^= 1;
    for reader in [&mut open("biography-damaged", &bytes), &mut repaired("biography-repaired", &bytes)] {
        // Nothing was ever mapped there.
        let found = mlv_format::biography::scan(reader, 0x1000, 0x2000, |_| true).unwrap();
        assert_eq!(found.events.len(), 1);
        assert!(matches!(found.events[0].1.body, Body::Gap { events: 300, .. }), "{:?}", found.events);
    }
}

/// Damage of any kind, wherever it falls: a recording opens or is refused, in
/// little time, and what it holds are events of the original in their order,
/// with a gap for those that are not there. A repaired one holds the same.
#[test]
fn damage_of_any_kind_leaves_events_as_they_were() {
    let events = heap_session(5000, 21);
    let recorded = record("any", &events);
    let places: std::collections::HashMap<String, usize> =
        events.iter().enumerate().map(|(i, e)| (format!("{e:?}"), i)).collect();
    assert_eq!(places.len(), events.len(), "no two events are alike");
    let path = temp_path("any-file");
    for seed in 0..120 {
        let mut rng = Rng(seed * 7919 + 1);
        let mut bytes = if seed % 3 == 0 { recorded.bytes.clone() } else { recorded.unclosed() };
        let start = recorded.chunks[0].offset as usize;
        for _ in 0..1 + rng.below(4) {
            let len = bytes.len();
            let at = start + rng.below((len - start) as u64) as usize;
            let reach = (at + 1 + rng.below(6000) as usize).min(len);
            match rng.below(6) {
                // Bits, a page of zeros or of noise, the end, a stretch gone,
                // and one copied elsewhere.
                0 | 1 => bytes[at] ^= 1 + rng.below(255) as u8,
                2 => bytes[at..reach].fill(0),
                3 => (at..reach).for_each(|i| bytes[i] = rng.below(256) as u8),
                4 if at > len / 2 => bytes.truncate(at),
                4 => drop(bytes.drain(at..reach)),
                _ => {
                    let copy = bytes[at..reach].to_vec();
                    let to = start + rng.below((len - start) as u64) as usize;
                    bytes.splice(to..to, copy);
                }
            }
        }
        std::fs::write(&path, &bytes).unwrap();
        let began = Instant::now();
        let reads = |reader: &mut Reader, last_words: bool| {
            let mut read = Vec::new();
            for c in reader.chunks().iter().filter(|c| c.kind == ChunkKind::Events) {
                read.extend(reader.read_events(c).map_err(|e| format!("{e:#}"))?);
            }
            if last_words && matches!(read.last().map(|e| &e.body), Some(Body::Warning { .. })) {
                read.pop();
            }
            Ok::<_, String>(read)
        };
        // Each event is the one its position and the gaps before it say.
        let told = |reader: &Reader, read: &[Event]| {
            let first = reader.chunks().first().copied();
            let mut next = first.filter(|c| c.kind == ChunkKind::Keyframe).map_or(0, |k| k.first_index as usize);
            for e in read {
                match &e.body {
                    Body::Gap { events, .. } => next += *events as usize,
                    _ => {
                        assert_eq!(places.get(&format!("{e:?}")), Some(&next), "seed {seed}: {e:?}");
                        next += 1;
                    }
                }
            }
            assert!(next <= events.len(), "seed {seed}");
        };
        let mut opened = Reader::open(&path).unwrap();
        // Behind a whole index, a damaged chunk is found when it is read.
        match reads(&mut opened, false) {
            Ok(read) => told(&opened, &read),
            Err(why) => assert!(!opened.was_recovered() && why.contains("is damaged"), "seed {seed}: {why}"),
        }
        let mut found = Reader::open_to_repair(&path).unwrap();
        let left = reads(&mut found, false).unwrap();
        told(&found, &left);
        let mut player = Player::new(found);
        let total = player.total_events();
        player.seek_index(total).unwrap();
        player.seek_index(rng.below(total + 1)).unwrap();
        let mut whole = repaired("any-repaired", &bytes);
        assert!(!whole.was_recovered() && whole.holes().is_empty(), "seed {seed}");
        assert!(reads(&mut whole, true).unwrap() == left, "seed {seed}");
        assert!(began.elapsed() < Duration::from_secs(10), "seed {seed}: {:?}", began.elapsed());
    }
    std::fs::remove_file(&path).unwrap();
}

/// The opening says which program was recorded and when, and no chunk depends on
/// it. A byte of it changed, whichever, loses no event and is told: the
/// recording says that these facts can be wrong, and so does one made of it.
/// Of the version's bytes, none is read as if nothing were.
#[test]
fn a_damaged_opening_is_told_and_loses_no_event() {
    let header = Header { target_name: "loader".into(), ..header() };
    let recorded = record_as("opening", &header, &heap_session(600, 3));
    let first = recorded.chunks[0].offset as usize;
    let whole = open("opening", &recorded.bytes);
    assert!(!whole.opening_is_damaged() && !whole.header().origin.doubtful);
    let path = temp_path("opening-changed");
    let changed = |at: usize, to: u8| {
        let mut bytes = recorded.bytes.clone();
        bytes[at] = to;
        std::fs::write(&path, &bytes).unwrap();
        Reader::open(&path)
    };
    for bit in 0..32 {
        let at = 8 + bit / 8;
        // As one of another version, no chunk's checksum is right.
        if let Ok(reader) = changed(at, recorded.bytes[at] ^ (1 << (bit % 8))) {
            assert!(reader.was_recovered() && reader.chunks().is_empty(), "bit {bit} of the version");
        }
    }
    let mut unknown = 0;
    for (at, byte) in recorded.bytes[..first].iter().enumerate().skip(12) {
        for to in [byte ^ 1, byte ^ 0x80] {
            let reader = changed(at, to).unwrap_or_else(|e| panic!("byte {at}: {e:#}"));
            assert!(reader.opening_is_damaged() && reader.header().origin.doubtful, "byte {at}");
            assert!(!reader.was_recovered() && reader.gaps().count() == 0, "byte {at}");
            unknown += usize::from(reader.header().target_name == "unknown");
            assert_eq!(Player::new(reader).total_events(), 600, "byte {at}");
        }
    }
    assert!(unknown > 0 && unknown < first, "{unknown} of {first} bytes");
    std::fs::remove_file(&path).unwrap();
    // The first letter of the name.
    let at = recorded.bytes[..first].windows(6).position(|w| w == b"loader").unwrap();
    let mut bytes = recorded.unclosed();
    bytes[at] ^= 1;
    let copy = repaired("opening-repaired", &bytes);
    assert!(!copy.opening_is_damaged() && copy.header().origin.doubtful);
    assert_eq!((&*copy.header().target_name, copy.header().target_pid), ("moader", header.target_pid));
}

/// A file made by hand so that looking for its chunks would take for ever: a
/// chunk said to begin in every few bytes, each reaching to the end; and one
/// far longer than what was ever written of it.
#[test]
fn looking_for_chunks_ends() {
    let recorded = record("ends", &heap_session(600, 2));
    let first = recorded.chunks[0].offset as usize;
    let path = temp_path("ends-file");
    let mut bytes = recorded.bytes[..first].to_vec();
    let len = 8 << 20;
    while bytes.len() < len {
        let claimed = len.saturating_sub(bytes.len() + 48) as u32;
        let mut h = b"MLVC".to_vec();
        h.extend([1, 0, 0, 0]);
        h.extend([0; 28]);
        h.extend(64u32.to_le_bytes());
        h.extend(claimed.to_le_bytes());
        h.extend([0; 4]);
        assert_eq!(h.len(), 48);
        bytes.extend(h);
    }
    std::fs::write(&path, &bytes).unwrap();
    let began = Instant::now();
    let reader = Reader::open(&path).unwrap();
    assert!(reader.chunks().is_empty() && reader.unread_bytes() as usize == bytes.len() - first);
    assert!(began.elapsed() < Duration::from_secs(5), "{:?}", began.elapsed());
    // A terabyte that was never written before the last chunk of events.
    let last = *recorded.of(ChunkKind::Events).last().unwrap();
    std::fs::write(&path, &recorded.bytes[..last.offset as usize]).unwrap();
    let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    let held = &recorded.bytes[last.offset as usize..last.end() as usize];
    if std::os::unix::fs::FileExt::write_all_at(&file, held, 1 << 40).is_ok() {
        let began = Instant::now();
        let reader = Reader::open(&path).unwrap();
        assert_eq!(holes(&reader), [(last.offset, 1 << 40)]);
        assert_eq!((reader.gaps().count(), Player::new(reader).total_events()), (0, 600));
        assert!(began.elapsed() < Duration::from_secs(5), "{:?}", began.elapsed());
    }
    std::fs::remove_file(&path).unwrap();
}
