//! End-to-end tests of recording and replay with a synthetic session.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use mlv_core::contents::Capture;
use mlv_core::ledger::NoteKind;
use mlv_core::pages::PAGE_SIZE;
use mlv_core::{Body, Collector, Counters, Event, Message, Model, Source};
use mlv_format::flight::{FlightConfig, Trigger};
use mlv_format::{ChunkKind, Player, Reader, Recorder, SaveRequest, Stop, Stopped, Writer, WriterConfig};

use crate::sessions::{BASE, Rng, header, session, vma};

mod sessions;

/// A description of a model that two equal models share. (The model does
/// not implement equality, and its hash maps serialize in arbitrary order.)
fn fingerprint(m: &Model) -> String {
    let mut out = format!("applied={} threads={:?} counters={:?}\n", m.events_applied(), m.threads(), m.counters());
    for v in m.vmas() {
        let c = m.residency().counts(v.start, v.end);
        out += &format!(
            "{:x}-{:x} {} known={} present={} swapped={}\n",
            v.start, v.end, v.perms, c.known, c.present, c.swapped
        );
    }
    out
}

fn reference(events: &[Event], n: usize) -> String {
    let mut m = Model::default();
    events[..n].iter().cloned().for_each(|e| m.apply(e));
    fingerprint(&m)
}

fn temp_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("memlive-test-{}-{name}.mlvr", std::process::id()))
}

/// The writer's configuration for tests that count keyframes or seek: a
/// keyframe at least every 4 000 events, by the count of events alone. The
/// default rule also takes one once 2 s of events have passed and the
/// events written since the last keyframe outweigh it, compressed; but how
/// much the writer's thread has compressed so far depends on the machine's
/// load, so the keyframes it allows differ from one run to the next.
fn keyframed() -> WriterConfig {
    WriterConfig { keyframe_every_events: 4_000, ..WriterConfig::default() }
}

fn write(path: &Path, events: &[Event]) {
    let mut w = Writer::create(path, &header(), keyframed()).unwrap();
    for e in events {
        w.push(e.clone()).unwrap();
    }
    w.finish().unwrap();
}

#[test]
fn replay_reaches_any_position_in_any_order() {
    let events = session(20_000, 7);
    let path = temp_path("positions");
    write(&path, &events);
    let reader = Reader::open(&path).unwrap();
    assert!(!reader.was_recovered());
    assert_eq!(reader.header().target_pid, 42);
    let keyframes = reader.chunks().iter().filter(|c| c.kind == mlv_format::ChunkKind::Keyframe).count();
    assert!(keyframes >= 3, "several keyframes over the session: {keyframes}");
    let mut player = Player::new(reader);
    assert_eq!(player.total_events(), events.len() as u64);
    // Forward, backward, far forward, to the very start and the very end.
    for n in [5_000usize, 1_234, 19_999, 0, 12_345, 12_346, 12_344, 20_000] {
        player.seek_index(n as u64).unwrap();
        assert_eq!(fingerprint(player.model()), reference(&events, n), "position {n}");
    }
    std::fs::remove_file(&path).unwrap();
}

/// A live session's writer keeps no model and takes keyframes from the
/// interface, which answers each request where it stands, after the batch that
/// made it due. The recording replays as one whose writer made its own. Losses,
/// collectors' failures and messages, and the collection method, make the
/// model's ledger, which keyframes carry: a replay shows at every position the
/// ledger the session had there, healed layers and collapsed messages included.
#[test]
fn the_ledger_replays_through_keyframes() {
    use mlv_core::{Collector, Layer, Layers, Loss};
    let mut events = session(20_000, 11);
    for (i, e) in events.iter_mut().enumerate() {
        e.body = match i % 1000 {
            100 => Body::Lost { loss: Loss::EbpfState(Layer::Mappings), count: 1 + i as u64 % 7 },
            200 => Body::Lost { loss: Loss::AgentRing, count: 3 },
            300 => Body::Warning { from: Collector::Poller, text: format!("warning {}", i / 3000).into() },
            400 => Body::Synced { drift_bytes: 0, started_ns: e.ts_ns - 1 },
            500 if i == 12_500 => Body::Fault {
                from: Collector::Pages,
                stops: Layers::of(&[Layer::Pages]),
                text: "the page scanner panicked".into(),
            },
            600 => {
                Body::Collection { method: if i < 10_000 { "eBPF" } else { "/proc, read 10 times per second" }.into() }
            }
            _ => continue,
        };
    }
    let path = temp_path("ledger");
    write(&path, &events);
    let reader = Reader::open(&path).unwrap();
    let keyframes = reader.chunks().iter().filter(|c| c.kind == ChunkKind::Keyframe).count();
    assert!(keyframes >= 3, "several keyframes over the session: {keyframes}");
    let mut player = Player::new(reader);
    for n in [0usize, 150, 5_150, 12_499, 12_501, 19_999, 20_000, 7_777] {
        player.seek_index(n as u64).unwrap();
        let mut m = Model::default();
        events[..n].iter().cloned().for_each(|e| m.apply(e));
        assert_eq!(player.model().ledger(), m.ledger(), "position {n}");
    }
    player.seek_index(20_000).unwrap();
    let ledger = player.model().ledger();
    assert_eq!(ledger.count(Loss::AgentRing), 60);
    assert_eq!(ledger.method().map(|(_, m)| m), Some("/proc, read 10 times per second"));
    // The mappings healed at the comparison after their last loss; the heap
    // waits for a heap walk; the page scanner's failure stops its layer.
    assert!(!ledger.layer(Layer::Mappings).unwrap().is_marked());
    assert!(ledger.layer(Layer::Heap).unwrap().degraded_since.is_some());
    assert_eq!(ledger.layer(Layer::Pages).unwrap().stopped.map(|(_, c)| c), Some(Collector::Pages));
    // Seven distinct warnings, each kept once with its count.
    let warnings = ledger.notes().iter().filter(|n| n.text.starts_with("warning")).count();
    assert_eq!(warnings, 7);
    std::fs::remove_file(&path).unwrap();
}

/// A model with a large stack table makes large keyframes, which come
/// further apart: every frame of its call stacks counts as many events
/// between two keyframes as four heap blocks do. The events here stay
/// within 2 s, so that the rule by time takes none.
#[test]
fn keyframes_are_spaced_by_the_frames_of_the_call_stacks() {
    let frames = |id: u32| (0..10).map(|i| 0x40_0000 + u64::from(id) * 0x100 + i).collect::<Vec<u64>>();
    let mut events: Vec<Event> = (1..=300)
        .map(|id| Event::new(1_000, Source::Agent, Body::Stack { id: id * 2, frames: frames(id), cut: false }))
        .collect();
    events.extend(
        (0..20_000u64).map(|i| Event::new(2_000 + i * 10_000, Source::ProcPoll, Body::Counters(Box::default()))),
    );
    for (name, outside) in [("spacing", false), ("spacing-outside", true)] {
        let path = temp_path(name);
        let cfg = WriterConfig { keyframe_every_events: 1_000, ..WriterConfig::default() };
        let mut w = Writer::create(&path, &header(), cfg).unwrap();
        let mut model = Model::default();
        if outside {
            w.keyframes_from_outside();
        }
        for e in &events {
            model.apply_ref(e);
            w.push(e.clone()).unwrap();
            if outside && w.keyframe_wanted().is_some() {
                let raw = mlv_format::codec::encode_model(&model).unwrap();
                let (blocks, frames) = (model.heap().len() as u64, model.heap().stack_frames());
                w.add_keyframe(raw, model.events_applied(), model.last_ts_ns(), blocks, frames).unwrap();
            }
        }
        w.finish().unwrap();
        assert_eq!(model.heap().stack_frames(), 3_000);
        let reader = Reader::open(&path).unwrap();
        let at: Vec<u64> =
            reader.chunks().iter().filter(|c| c.kind == ChunkKind::Keyframe).map(|c| c.first_index).collect();
        // The first keyframe comes with the first event, before the stacks;
        // then one every 3 000 events, not every 1 000.
        let gaps: Vec<u64> = at.windows(2).skip(1).map(|w| w[1] - w[0]).collect();
        assert!(at.len() >= 6 && gaps.iter().all(|&g| g >= 3_000), "{name}: keyframes at {at:?}");
        std::fs::remove_file(&path).unwrap();
    }
}

#[test]
fn keyframes_from_outside_replay_like_the_writers_own() {
    let events = session(20_000, 9);
    let path = temp_path("outside");
    let mut w = Writer::create(&path, &header(), keyframed()).unwrap();
    w.keyframes_from_outside();
    let mut model = Model::default();
    for batch in events.chunks(97) {
        for e in batch {
            model.apply_ref(e);
            w.push(e.clone()).unwrap();
        }
        if let Some(at) = w.keyframe_wanted() {
            assert!(model.events_applied() >= at);
            let raw = mlv_format::codec::encode_model(&model).unwrap();
            w.add_keyframe(
                raw,
                model.events_applied(),
                model.last_ts_ns(),
                model.heap().len() as u64,
                model.heap().stack_frames(),
            )
            .unwrap();
        }
    }
    w.finish().unwrap();
    let reader = Reader::open(&path).unwrap();
    let keyframes = reader.chunks().iter().filter(|c| c.kind == ChunkKind::Keyframe).count();
    assert!(keyframes >= 3, "several keyframes over the session: {keyframes}");
    let mut player = Player::new(reader);
    assert_eq!(player.total_events(), events.len() as u64);
    for n in [5_000usize, 1_234, 19_999, 0, 12_345, 12_346, 12_344, 20_000] {
        player.seek_index(n as u64).unwrap();
        assert_eq!(fingerprint(player.model()), reference(&events, n), "position {n}");
    }
    std::fs::remove_file(&path).unwrap();
}

/// A recording kept with `--record`: when the interface leaves, it hands its
/// model and summary over, and the writer goes on with them, making its own
/// keyframes. The recording replays exactly on both sides of the hand-over, and
/// its summary is the one handed over, having seen every event after it. A
/// model that applied other events than were recorded is refused, and the
/// recording goes on without one. Events handed over and events lent (as
/// the recorder lends them, encoded at once until the hand-over) give the
/// same recording.
#[test]
fn a_writer_goes_on_from_a_model_handed_over() {
    let events = session(20_000, 11);
    for lend in [false, true] {
        let path = temp_path(if lend { "take-over-lent" } else { "take-over" });
        let mut w = Writer::create(&path, &header(), keyframed()).unwrap();
        let push = |w: &mut Writer, e: &Event| {
            let pushed = if lend { w.push_ref(e) } else { w.push(e.clone()) };
            pushed.unwrap();
        };
        w.keyframes_from_outside();
        let mut model = Model::default();
        let cut = 9_991;
        for batch in events[..cut].chunks(97) {
            for e in batch {
                model.apply_ref(e);
                push(&mut w, e);
            }
            if w.keyframe_wanted().is_some() {
                let raw = mlv_format::codec::encode_model(&model).unwrap();
                w.add_keyframe(
                    raw,
                    model.events_applied(),
                    model.last_ts_ns(),
                    model.heap().len() as u64,
                    model.heap().stack_frames(),
                )
                .unwrap();
            }
        }
        let mut short = Model::default();
        events[..cut - 1].iter().for_each(|e| short.apply_ref(e));
        assert!(w.take_over(short, Box::new(Counting(0))).is_err(), "one event short");
        assert!(w.takes_keyframes_from_outside());
        w.take_over(model, Box::new(Counting(0))).unwrap();
        assert!(!w.takes_keyframes_from_outside());
        for e in &events[cut..] {
            push(&mut w, e);
            assert_eq!(w.keyframe_wanted(), None, "the writer makes its own keyframes now");
        }
        w.finish().unwrap();
        let mut reader = Reader::open(&path).unwrap();
        assert_eq!(reader.summary(), Some(20_000u64.to_le_bytes().to_vec()), "the summary saw every event");
        let after =
            reader.chunks().iter().filter(|c| c.kind == ChunkKind::Keyframe && c.first_index > cut as u64).count();
        assert!(after >= 2, "keyframes after the hand-over: {after}");
        let mut player = Player::new(reader);
        for n in [0usize, 5_000, cut - 1, cut, cut + 1, 15_000, 19_999, 20_000, 12_345] {
            player.seek_index(n as u64).unwrap();
            assert_eq!(fingerprint(player.model()), reference(&events, n), "lent {lend}, position {n}");
        }
        std::fs::remove_file(&path).unwrap();
    }
}

/// Under `run`, the recorder lends the writer each event it passes on, and a
/// writer whose keyframes come from outside encodes it at once, rather than
/// keep a copy for its thread to encode. The file is the one the events
/// handed over make, byte for byte, with a capture of memory contents among
/// them, whose bytes go to a chunk of their own and whose description stays
/// in the stream.
#[test]
fn events_lent_to_the_writer_are_written_as_those_handed_over() {
    let mut capture = Capture::new(BASE, BASE + 2 * PAGE_SIZE, "mark".into());
    capture.push_copied(BASE, &vec![0x5a; 2 * PAGE_SIZE as usize]);
    let mut events = session(10_000, 23);
    let t = events[6_000].ts_ns;
    events.insert(6_001, Event::new(t, Source::Launcher, Body::Contents(Arc::new(capture))));
    let write = |name: &str, lend: bool| {
        let path = temp_path(name);
        let mut w = Writer::create(&path, &header(), WriterConfig::default()).unwrap();
        w.keyframes_from_outside();
        for e in &events {
            let pushed = if lend { w.push_ref(e) } else { w.push(e.clone()) };
            pushed.unwrap();
        }
        assert_eq!(w.events_written(), events.len() as u64);
        assert_eq!(w.captures(), (1, 2 * PAGE_SIZE));
        w.finish().unwrap();
        let bytes = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        bytes
    };
    let (handed, lent) = (write("handed", false), write("lent", true));
    assert!(handed == lent, "{} bytes handed over, {} lent", handed.len(), lent.len());
    let path = temp_path("lent-read");
    std::fs::write(&path, &lent).unwrap();
    let reader = Reader::open(&path).unwrap();
    let kinds: Vec<ChunkKind> = reader.chunks().iter().map(|c| c.kind).collect();
    assert_eq!(kinds.iter().filter(|&&k| k == ChunkKind::Contents).count(), 1, "{kinds:?}");
    let mut player = Player::new(reader);
    assert_eq!(player.total_events(), events.len() as u64);
    let mut read = Vec::new();
    player.for_each_event(|e| read.push(e.clone())).unwrap();
    for (i, (r, e)) in read.iter().zip(&events).enumerate() {
        match (&r.body, &e.body) {
            (Body::Contents(read), Body::Contents(captured)) => {
                assert_eq!(i, 6_001);
                assert!(read.bytes.is_empty() && read.runs == captured.runs, "the description, without the bytes");
            }
            _ => assert_eq!(r, e, "event {i}"),
        }
    }
    std::fs::remove_file(&path).unwrap();
}

/// The interface answers a keyframe request where it stands, but the recorder
/// may have written chunks of later events by the time the answer comes, so the
/// keyframe follows them in the file. Every position still replays exactly.
#[test]
fn keyframes_that_come_late_replay_exactly() {
    let events = session(30_000, 17);
    let path = temp_path("late");
    let cfg = WriterConfig { chunk_events: 512, ..keyframed() };
    let mut w = Writer::create(&path, &header(), cfg).unwrap();
    w.keyframes_from_outside();
    let mut model = Model::default();
    // Answers made, each sent 2 000 events (four chunks) after it was made.
    let mut answers = std::collections::VecDeque::new();
    for (i, e) in events.iter().enumerate() {
        model.apply_ref(e);
        w.push(e.clone()).unwrap();
        if w.keyframe_wanted().is_some() {
            let raw = mlv_format::codec::encode_model(&model).unwrap();
            answers.push_back((i + 2_000, raw, model.events_applied(), model.last_ts_ns()));
        }
        if let Some((_, raw, applied, ts)) = answers.pop_front_if(|a| a.0 == i) {
            w.add_keyframe(raw, applied, ts, 0, 0).unwrap();
        }
    }
    w.finish().unwrap();
    let reader = Reader::open(&path).unwrap();
    let chunks = reader.chunks();
    let late = chunks
        .iter()
        .enumerate()
        .filter(|(i, k)| {
            k.kind == ChunkKind::Keyframe
                && chunks[..*i].iter().any(|c| c.kind == ChunkKind::Events && c.first_index > k.first_index)
        })
        .count();
    assert!(late >= 3, "keyframes after chunks of later events: {late}");
    let mut player = Player::new(reader);
    let mut rng = Rng(5);
    for _ in 0..60 {
        let n = rng.below(30_001) as usize;
        player.seek_index(n as u64).unwrap();
        assert_eq!(fingerprint(player.model()), reference(&events, n), "position {n}");
    }
    player.seek_index(30_000).unwrap();
    assert_eq!(player.position(), 30_000);
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn stepping_back_far_lands_on_every_position_exactly() {
    // Heap blocks too, whose model the fingerprint sums up.
    let mut events = session(8_000, 11);
    let mut ts = events.last().unwrap().ts_ns;
    events.push(Event::new(ts, Source::Agent, Body::HeapTraced { from_start: true }));
    for i in 0..4_000u64 {
        ts += 1_000;
        let addr = BASE + (i % 700) * 64;
        let body = if i % 3 == 2 {
            Body::Free { addr, size: None, stack: mlv_core::heap::NO_STACK }
        } else {
            Body::Alloc { addr, size: 48, stack: 1 }
        };
        events.push(Event::new(ts, Source::Agent, body));
    }
    let path = temp_path("step-back");
    let cfg = WriterConfig { keyframe_every_events: 3_000, ..WriterConfig::default() };
    let mut w = Writer::create(&path, &header(), cfg).unwrap();
    events.iter().for_each(|e| w.push(e.clone()).unwrap());
    w.finish().unwrap();
    let mut player = Player::new(Reader::open(&path).unwrap());
    player.seek_index(events.len() as u64).unwrap();
    let with_heap = |m: &Model| format!("{}heap {} {:?}\n", fingerprint(m), m.heap().len(), m.heap().total());
    let reference = |n: usize| {
        let mut m = Model::default();
        events[..n].iter().cloned().for_each(|e| m.apply(e));
        with_heap(&m)
    };
    // Across several anchors and keyframes.
    let mut n = events.len();
    for _ in 0..4_500 {
        assert!(player.step_back().unwrap());
        n -= 1;
        if n.is_multiple_of(997) || n % 3_000 <= 1 {
            assert_eq!(with_heap(player.model()), reference(n), "position {n}");
        }
    }
    // Any other move drops what stepping kept, and stepping starts over.
    player.seek_index(9_000).unwrap();
    player.step_back().unwrap();
    assert_eq!(with_heap(player.model()), reference(8_999));
    player.seek_index(1).unwrap();
    assert!(player.step_back().unwrap());
    assert!(!player.step_back().unwrap(), "nothing before the start");
    std::fs::remove_file(&path).unwrap();
}

/// A step can pass over events: the one asked for is found from any position, in
/// both directions, while the model stays where it is, and the step to it lands
/// where a replay from the start would.
#[test]
fn a_step_reaches_the_next_event_that_is_wanted() {
    let events = session(9_000, 5);
    let path = temp_path("steps");
    write(&path, &events);
    let mut player = Player::new(Reader::open(&path).unwrap());
    let wanted = |e: &Event| matches!(e.body, Body::Mark { .. });
    let marks: Vec<u64> = (0..events.len()).filter(|&i| wanted(&events[i])).map(|i| i as u64).collect();
    assert!(marks.len() > 3, "{marks:?}");
    for from in [0, 1, 4_001, 8_999, 9_000] {
        player.seek_index(from).unwrap();
        let next = player.next_where(from, wanted).unwrap();
        assert_eq!(next.as_ref().map(|(at, _)| *at), marks.iter().copied().find(|&at| at >= from), "after {from}");
        assert!(next.is_none_or(|(at, e)| e.ts_ns == events[at as usize].ts_ns));
        let last = player.last_where(0, from, wanted).unwrap().map(|(at, _)| at);
        assert_eq!(last, marks.iter().copied().rev().find(|&at| at < from), "before {from}");
        assert_eq!(player.position(), from, "looking moved the model");
        assert!(player.last_where(from, from, |_| true).unwrap().is_none(), "nothing lies in between");
    }
    // Back far and near, forward, to where it is, and past the end.
    for to in [8_990, 8_989, 8_000, 3_999, 4_500, 4_500, 0, 20_000] {
        player.step_to(to).unwrap();
        let at = to.min(9_000);
        assert_eq!(player.position(), at);
        assert_eq!(fingerprint(player.model()), reference(&events, at as usize), "position {at}");
    }
    std::fs::remove_file(&path).unwrap();
}

/// The first position with something to show is after the first look at the
/// program's mappings, all of it. Going there leaves a later position alone.
#[test]
fn a_recording_is_shown_from_its_first_mappings() {
    let mark = |ts, label: &str| Event::new(ts, Source::Launcher, Body::Mark { label: label.into() });
    let map = |ts, i: u64| {
        Event::new(ts, Source::ProcPoll, Body::map(vma(BASE + (i << 20), BASE + (i << 20) + 4096, "rw-p")))
    };
    let first = |name: &str, events: &[Event]| {
        let path = temp_path(name);
        write(&path, events);
        let mut player = Player::new(Reader::open(&path).unwrap());
        player.seek_index(0).unwrap();
        player.skip_blank_start().unwrap();
        let (at, shown) = (player.first_shown().unwrap(), player.model().vmas().count());
        assert_eq!(player.position(), at);
        player.seek_index(events.len() as u64).unwrap();
        player.skip_blank_start().unwrap();
        assert_eq!(player.position(), events.len() as u64, "it went back");
        std::fs::remove_file(&path).unwrap();
        (at, shown)
    };
    let begin = [mark(1, "a"), mark(2, "b")];
    let look = [map(500, 0), map(500, 1), map(500, 2)];
    let later = [mark(600, "c"), map(700, 3), mark(800, "d")];
    assert_eq!(first("shown", &[&begin[..], &look, &later].concat()), (5, 3));
    // Without any mapping, or with the first one long after the start, there is
    // nothing to skip to.
    let without = [&begin[..], &[mark(600, "c")]].concat();
    assert_eq!(first("shown-none", &without), (0, 0));
    let late = [&begin[..], &[map(60_000_000_000, 0), mark(60_000_000_001, "c")]].concat();
    assert_eq!(first("shown-late", &late), (0, 0));
}

#[test]
fn seeking_by_time_applies_exactly_the_events_up_to_that_time() {
    let events = session(5_000, 11);
    let path = temp_path("time");
    write(&path, &events);
    let mut player = Player::new(Reader::open(&path).unwrap());
    for i in [4_000usize, 100, 2_500] {
        let t = events[i].ts_ns;
        player.seek_time(t).unwrap();
        let n = events.iter().take_while(|e| e.ts_ns <= t).count();
        assert_eq!(fingerprint(player.model()), reference(&events, n), "time of event {i}");
        assert_eq!(player.playhead(), t);
    }
    // Stepping one event at a time in both directions.
    player.seek_index(1000).unwrap();
    player.step_forward().unwrap();
    assert_eq!(player.position(), 1001);
    player.step_back().unwrap();
    player.step_back().unwrap();
    assert_eq!(fingerprint(player.model()), reference(&events, 999));
    std::fs::remove_file(&path).unwrap();
}

/// A keyframe taken right after a late event (one stamped earlier than the
/// events before it) holds events later than that event: a seek by time
/// must not start from it when it seeks to a time before them.
#[test]
fn a_keyframe_after_a_late_event_is_not_taken_for_an_earlier_one() {
    let path = temp_path("late-event");
    let cfg = WriterConfig { keyframe_every_events: 3, ..WriterConfig::default() };
    let mut w = Writer::create(&path, &header(), cfg).unwrap();
    let times = [100, 200, 300, 150, 400, 500];
    for (i, &t) in times.iter().enumerate() {
        w.push(Event::new(t, Source::Launcher, Body::Mark { label: format!("m{i}").into() })).unwrap();
    }
    w.finish().unwrap();
    let mut player = Player::new(Reader::open(&path).unwrap());
    player.seek_time(160).unwrap();
    // As a replay from the start: up to the first event after 160.
    assert_eq!(player.position(), 1);
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn advance_stops_when_the_callback_says_so() {
    let events = session(3_000, 3);
    let path = temp_path("advance");
    write(&path, &events);
    let mut player = Player::new(Reader::open(&path).unwrap());
    let first_mark = events.iter().position(|e| matches!(e.body, Body::Mark { .. })).unwrap();
    let stop = player.advance_to(u64::MAX, |_, e| matches!(e.body, Body::Mark { .. })).unwrap();
    assert_eq!(stop, Stop::Callback);
    assert_eq!(player.position(), first_mark as u64 + 1);
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn a_truncated_file_recovers_every_complete_chunk() {
    let events = session(20_000, 5);
    let path = temp_path("truncated");
    write(&path, &events);
    let full = std::fs::read(&path).unwrap();
    // Cut the file at several points, including in the middle of chunks, as
    // a crash or `kill -9` of the writer would.
    for cut in [full.len() - 16, full.len() * 3 / 4, full.len() / 2 + 7, full.len() / 5] {
        let cut_path = temp_path(&format!("cut{cut}"));
        std::fs::write(&cut_path, &full[..cut]).unwrap();
        let reader = Reader::open(&cut_path).unwrap();
        assert!(reader.was_recovered());
        let mut player = Player::new(reader);
        let n = player.total_events();
        // Cutting only the footer loses nothing; deeper cuts lose the tail.
        assert!(n > 0 && n <= events.len() as u64, "cut at {cut}: {n} events");
        if cut < full.len() * 3 / 4 + 1 {
            assert!(n < events.len() as u64, "cut at {cut} must lose events");
        }
        player.seek_index(n).unwrap();
        assert_eq!(fingerprint(player.model()), reference(&events, n as usize), "cut at {cut}");
        std::fs::remove_file(&cut_path).unwrap();
    }
    std::fs::remove_file(&path).unwrap();
}

/// For the child process of the tests below: the file to write, the
/// level of the recording ("events" or "snapshots"), and when the file size
/// limit comes ("start", or "lowered" below what is written once 20 000
/// events were).
const UNDER_LIMIT: &str = "MLV_TEST_WRITE_UNDER_LIMIT";

/// The file size limit of the recordings below.
const LIMIT: u64 = 256 << 10;

/// The events the child process records.
fn limited_session() -> Vec<Event> {
    session(200_000, 31)
}

/// Writes a recording under a file size limit (`RLIMIT_FSIZE`), for the
/// tests below, in a process of its own: the limit holds for every thread of
/// a process. Prints what the writer says the file holds. Does nothing in a
/// test run of its own.
#[test]
fn write_under_a_file_size_limit() {
    let Ok(what) = std::env::var(UNDER_LIMIT) else { return };
    let what: Vec<&str> = what.split(',').collect();
    let (path, level, when) = (Path::new(what[0]), what[1], what[2]);
    let limit = |bytes: u64| {
        let limit = libc::rlimit { rlim_cur: bytes, rlim_max: libc::RLIM_INFINITY };
        // SAFETY: setrlimit reads a valid rlimit.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_FSIZE, &limit) }, 0);
    };
    let cfg = match level {
        "snapshots" => WriterConfig { snapshots_every: Some(Duration::from_millis(50)), ..Default::default() },
        _ => keyframed(),
    };
    if when == "start" {
        limit(LIMIT);
    }
    let mut w = Writer::create(path, &header(), cfg).unwrap();
    for (i, e) in limited_session().into_iter().enumerate() {
        if when == "lowered" && i == 20_000 {
            w.sync().unwrap();
            // A write past the limit fails then, and does not end the
            // process with SIGXFSZ.
            // SAFETY: ignoring a signal.
            unsafe { libc::signal(libc::SIGXFSZ, libc::SIG_IGN) };
            limit(w.bytes_written() / 2);
        }
        if w.push(e).is_err() {
            break;
        }
    }
    let stopped = w.finish().expect_err("the recording passes its limit").downcast::<Stopped>().expect("why");
    println!("stopped {} {} {}", stopped.events, stopped.ended, stopped.why);
}

/// Runs [`write_under_a_file_size_limit`] in a process of its own, and
/// returns the file it wrote, the position its events end at, whether it
/// ended properly and why it stopped.
fn written_under_limit(name: &str, level: &str, when: &str) -> (PathBuf, u64, bool, String) {
    let path = temp_path(name);
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "write_under_a_file_size_limit", "--nocapture", "--test-threads=1"])
        .env(UNDER_LIMIT, format!("{},{level},{when}", path.display()))
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{text}{}", String::from_utf8_lossy(&out.stderr));
    // libtest prints the test's name without a newline before its output.
    let said = text.split("stopped ").nth(1).expect("the writer says what the file holds");
    let words: Vec<&str> = said.lines().next().unwrap().splitn(3, ' ').collect();
    (path, words[0].parse().unwrap(), words[1] == "true", words[2].to_string())
}

/// A recording whose writing fails, here at the file size limit, ends
/// properly after the last chunk written whole: it opens without recovery,
/// with its index, holds every event of those chunks, and ends with a
/// warning of the recorder saying why, at the time the recording stopped.
/// The same holds of a full disk, whose test needs root (the program's
/// tests fill a small tmpfs).
#[test]
fn a_recording_stopped_by_the_file_size_limit_ends_properly() {
    let events = limited_session();
    let (path, kept, ended, why) = written_under_limit("limit", "events", "start");
    assert!(ended, "{why}");
    assert!(why.starts_with("the file would be larger than 256 KiB"), "{why}");
    let len = std::fs::metadata(&path).unwrap().len();
    assert!(len <= LIMIT && len > LIMIT / 2, "a file of {len} bytes under a limit of {LIMIT}");
    let mut reader = Reader::open(&path).unwrap();
    assert!(!reader.was_recovered(), "it opens by its index");
    let chunks = reader.chunks();
    for pair in chunks.windows(2) {
        assert_eq!(pair[0].end(), pair[1].offset, "chunks one after the other: {pair:?}");
    }
    let mut at = 0;
    for c in chunks.iter().filter(|c| c.kind == ChunkKind::Events) {
        assert_eq!(c.first_index, at, "events without a gap");
        at += u64::from(c.count);
    }
    let last = chunks.iter().rfind(|c| c.kind == ChunkKind::Events).unwrap();
    assert_eq!((last.first_index, last.count), (kept, 1), "the warning comes last");
    let warning = reader.read_events(last).unwrap();
    let text = format!("recording stopped: writing the recording failed: {why}");
    assert!(
        matches!(&warning[0].body, Body::Warning { from: Collector::Recorder, text: t } if **t == *text),
        "{warning:?}"
    );
    assert!(warning[0].ts_ns >= events[kept as usize - 1].ts_ns, "at the time it stopped, or after");
    assert!(kept > 1_000 && kept < events.len() as u64, "it holds what fits: {kept} events");
    let mut player = Player::new(reader);
    assert_eq!(player.total_events(), kept + 1);
    player.seek_index(kept).unwrap();
    assert_eq!(fingerprint(player.model()), reference(&events, kept as usize));
    player.seek_index(kept + 1).unwrap();
    let notes = player.model().ledger().notes();
    assert!(notes.iter().any(|n| n.kind == NoteKind::Warning(Collector::Recorder) && *n.text == *text), "{notes:?}");
    std::fs::remove_file(&path).unwrap();
}

/// At the snapshots level the recording ends properly too, without the
/// warning, which would make it one of events.
#[test]
fn a_recording_of_snapshots_stopped_by_the_file_size_limit_ends_properly() {
    let events = limited_session();
    let (path, kept, ended, why) = written_under_limit("limit-snapshots", "snapshots", "start");
    assert!(ended, "{why}");
    assert!(std::fs::metadata(&path).unwrap().len() <= LIMIT);
    let reader = Reader::open(&path).unwrap();
    assert!(!reader.was_recovered(), "it opens by its index");
    let mut player = Player::new(reader);
    assert!(player.snapshots_only());
    assert_eq!(player.total_events(), kept);
    assert!(kept > 0 && kept < events.len() as u64, "{kept}");
    player.seek_index(kept).unwrap();
    assert_eq!(fingerprint(player.model()), reference(&events, kept as usize));
    std::fs::remove_file(&path).unwrap();
}

/// Where the end cannot be written either (the limit came below what was
/// written), the file is cut after its last whole chunk, and recovery reads
/// every one of them.
#[test]
fn a_recording_whose_end_cannot_be_written_keeps_its_whole_chunks() {
    let events = limited_session();
    let (path, kept, ended, why) = written_under_limit("lowered", "events", "lowered");
    assert!(!ended, "{why}");
    let reader = Reader::open(&path).unwrap();
    assert!(reader.was_recovered(), "it has no index");
    assert_eq!(reader.unread_bytes(), 0, "cut after its last whole chunk");
    let mut player = Player::new(reader);
    assert_eq!(player.total_events(), kept);
    assert!(kept > 0 && kept <= 20_000, "{kept}");
    player.seek_index(kept).unwrap();
    assert_eq!(fingerprint(player.model()), reference(&events, kept as usize));
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn a_recording_can_be_read_while_it_is_written() {
    let events = session(10_000, 9);
    let path = temp_path("live");
    let cfg = WriterConfig { flush_every: Duration::ZERO, ..Default::default() };
    let mut w = Writer::create(&path, &header(), cfg).unwrap();
    let mut player = Player::new(Reader::open_live(&path, w.index()).unwrap());
    for e in &events[..6_000] {
        w.push(e.clone()).unwrap();
    }
    w.tick().unwrap();
    player.refresh();
    assert_eq!(player.total_events(), 6_000);
    player.seek_index(6_000).unwrap();
    assert_eq!(fingerprint(player.model()), reference(&events, 6_000));
    for e in &events[6_000..] {
        w.push(e.clone()).unwrap();
    }
    w.finish().unwrap();
    player.refresh();
    player.seek_index(10_000).unwrap();
    assert_eq!(fingerprint(player.model()), reference(&events, 10_000));
    std::fs::remove_file(&path).unwrap();
}

/// A rewind buffer that reaches its size limit gives back its oldest part
/// and keeps the latest: readers then start at a keyframe and see every
/// later moment exactly, and the file holds less on disk.
#[test]
fn a_recording_that_gives_back_its_oldest_part_still_replays_the_rest() {
    use std::os::unix::fs::MetadataExt;
    let events = session(20_000, 11);
    let path = temp_path("forget");
    let cfg = WriterConfig { flush_every: Duration::ZERO, keyframe_every_events: 2_000, ..Default::default() };
    let mut w = Writer::create(&path, &header(), cfg).unwrap();
    let mut player = Player::new(Reader::open_live(&path, w.index()).unwrap());
    for e in &events[..12_000] {
        w.push(e.clone()).unwrap();
    }
    w.tick().unwrap();
    // A viewer paused early in the recording.
    player.refresh();
    player.seek_index(1_000).unwrap();
    let blocks = std::fs::metadata(&path).unwrap().blocks();
    let kept = w.bytes_kept();
    let from = w.forget_oldest(kept / 2).unwrap().expect("something to give back");
    assert!(w.bytes_kept() <= kept / 2 + kept / 4, "kept {} of {kept}", w.bytes_kept());
    assert!(std::fs::metadata(&path).unwrap().blocks() < blocks, "the space was given back");
    assert_eq!(w.forget_oldest(kept).unwrap(), None, "nothing more to give back");

    player.refresh();
    let earliest = player.earliest_index();
    assert!(earliest > 1_000 && earliest < 12_000, "starts at a keyframe ({earliest})");
    assert_eq!(player.time_range().unwrap().0, from);
    // The paused viewer's moment is gone: playing on goes to the earliest
    // moment kept, and on from there.
    assert!(player.step_forward().unwrap());
    assert_eq!(player.position(), earliest);
    assert_eq!(fingerprint(player.model()), reference(&events, earliest as usize));
    assert!(player.step_forward().unwrap());
    assert_eq!(fingerprint(player.model()), reference(&events, earliest as usize + 1));
    // Seeks before it stop there, and the rest is exact.
    player.seek_index(0).unwrap();
    assert_eq!(player.position(), earliest);
    assert!(!player.step_back().unwrap());
    player.seek_time(0).unwrap();
    assert_eq!(player.position(), earliest);
    for e in &events[12_000..] {
        w.push(e.clone()).unwrap();
    }
    w.tick().unwrap();
    player.refresh();
    for target in [earliest + 7, 15_000, 20_000, earliest + 3] {
        player.seek_index(target).unwrap();
        assert_eq!(fingerprint(player.model()), reference(&events, target as usize), "at {target}");
    }
    let mut seen = 0;
    player.for_each_event(|_| seen += 1).unwrap();
    assert_eq!(seen, 20_000 - earliest, "every event kept");
    w.finish().unwrap();
    std::fs::remove_file(&path).unwrap();
}

/// A copy saved while the recording goes on holds every event recorded
/// before it was asked for, from the start, and none after, and replays as
/// the recording does. A second copy to the same name is refused, and the
/// first stays as it was.
#[test]
fn a_copy_saved_aside_holds_what_was_recorded_before_it_was_asked_for() {
    let events = session(20_000, 19);
    let path = temp_path("aside");
    let copy = temp_path("aside-copy");
    let _ = std::fs::remove_file(&copy);
    let mut w = Writer::create(&path, &header(), keyframed()).unwrap();
    for e in &events[..12_000] {
        w.push(e.clone()).unwrap();
    }
    let (tx, rx) = mpsc::channel();
    w.start_save_copy(&copy, tx.clone()).unwrap();
    for e in &events[12_000..] {
        w.push(e.clone()).unwrap();
    }
    let saved = rx.recv().unwrap().unwrap();
    assert_eq!((saved.events, saved.from_ns, saved.to_ns), (12_000, events[0].ts_ns, events[11_999].ts_ns));
    assert_eq!(saved.bytes, std::fs::metadata(&copy).unwrap().len());
    let first = std::fs::read(&copy).unwrap();
    w.start_save_copy(&copy, tx).unwrap();
    let refused = rx.recv().unwrap().unwrap_err();
    assert!(format!("{refused:#}").contains("exists already"), "{refused:#}");
    assert_eq!(std::fs::read(&copy).unwrap(), first, "the first copy as it was");
    w.finish().unwrap();

    let reader = Reader::open(&copy).unwrap();
    assert!(!reader.was_recovered(), "ended properly, with its index");
    let mut player = Player::new(reader);
    assert_eq!(player.total_events(), 12_000);
    for target in [0, 5_000, 12_000, 7] {
        player.seek_index(target).unwrap();
        assert_eq!(fingerprint(player.model()), reference(&events, target as usize), "at {target}");
    }
    let mut player = Player::new(Reader::open(&path).unwrap());
    player.seek_index(20_000).unwrap();
    assert_eq!(fingerprint(player.model()), reference(&events, 20_000), "the recording went on");
    std::fs::remove_file(&copy).unwrap();
    std::fs::remove_file(&path).unwrap();
}

/// 4 MiB of memory contents that do not compress. Eight of them make a copy
/// of a recording take long enough to be under way while other things happen.
fn incompressible(rng: &mut Rng, label: &str) -> Arc<Capture> {
    let mut c = Capture::new(BASE, BASE + (4 << 20), label.into());
    let bytes: Vec<u8> = (0..4 << 20).map(|_| rng.next() as u8).collect();
    c.push_copied(BASE, &bytes);
    Arc::new(c)
}

/// Giving back the oldest part of a recording waits for a copy that reads
/// it: a hole punched under the copy would leave zeros where its chunks
/// should be.
#[test]
fn space_given_back_during_a_copy_waits_for_it() {
    let mut rng = Rng(23);
    let mut events = session(8_000, 23);
    let mut captures = Vec::new();
    for i in (0..8).rev() {
        let c = incompressible(&mut rng, &format!("mark {i}"));
        let ts = events[1_000 * i].ts_ns;
        events.insert(1_000 * i + 1, Event::new(ts, Source::Launcher, Body::Contents(c.clone())));
        captures.push((ts, c));
    }
    let path = temp_path("copy-forget");
    let copy = temp_path("copy-forget-copy");
    let _ = std::fs::remove_file(&copy);
    let cfg = WriterConfig { keyframe_every_events: 1_000, ..WriterConfig::default() };
    let mut w = Writer::create(&path, &header(), cfg).unwrap();
    for e in &events {
        w.push(e.clone()).unwrap();
    }
    let (tx, rx) = mpsc::channel();
    w.start_save_copy(&copy, tx).unwrap();
    assert!(w.forget_oldest(w.bytes_kept() / 8).unwrap().is_some(), "most of the recording given back");
    let saved = rx.try_recv().expect("the copy was written before that").unwrap();
    assert_eq!(saved.events, events.len() as u64);
    w.finish().unwrap();

    let mut player = Player::new(Reader::open(&copy).unwrap());
    assert_eq!(player.contents_held().0, 8);
    for (ts, c) in &captures {
        assert_eq!(player.capture(*ts).unwrap().as_deref(), Some(&**c), "the capture at {ts}");
    }
    player.seek_index(events.len() as u64).unwrap();
    assert_eq!(fingerprint(player.model()), reference(&events, events.len()));
    std::fs::remove_file(&copy).unwrap();
    std::fs::remove_file(&path).unwrap();
}

/// Memory contents captured at a mark: the bytes go into a chunk of their own,
/// the stream and the model keep the description, keyframes carry it, and the
/// player reads the bytes back, also from a file whose writer was killed.
#[test]
fn captured_contents_are_kept_apart_and_read_back() {
    use mlv_core::contents::PageCopy;
    let capture = |label: &str, fill: u8| {
        let mut c = Capture::new(BASE, BASE + 4 * PAGE_SIZE, label.into());
        c.push_copied(BASE, &vec![fill; 2 * PAGE_SIZE as usize]);
        c.push_missing(BASE + 2 * PAGE_SIZE, BASE + 3 * PAGE_SIZE, PageCopy::NotInRam);
        c.push_copied(BASE + 3 * PAGE_SIZE, &(0..PAGE_SIZE).map(|i| i as u8).collect::<Vec<_>>());
        c.stopped_ns = 1234;
        Arc::new(c)
    };
    let (first, second) = (capture("mark 1", 0xaa), capture("mark 2", 0xbb));
    let mut events = session(10_000, 17);
    let (t1, t2) = (events[3_000].ts_ns, events[8_000].ts_ns);
    events.insert(8_001, Event::new(t2, Source::Launcher, Body::Contents(second.clone())));
    events.insert(3_001, Event::new(t1, Source::Launcher, Body::Contents(first.clone())));
    let path = temp_path("contents");
    let cfg = WriterConfig { keyframe_every_events: 1_000, ..Default::default() };
    let mut w = Writer::create(&path, &header(), cfg).unwrap();
    for e in &events {
        w.push(e.clone()).unwrap();
    }
    assert_eq!(w.captures(), (2, 6 * PAGE_SIZE));
    w.finish().unwrap();

    let reader = Reader::open(&path).unwrap();
    let contents: Vec<_> = reader.chunks().into_iter().filter(|c| c.kind == mlv_format::ChunkKind::Contents).collect();
    assert_eq!(contents.iter().map(|c| (c.t_first, c.first_index)).collect::<Vec<_>>(), [(t1, 3_001), (t2, 8_002)]);
    let mut player = Player::new(reader);
    let (held, bytes) = player.contents_held();
    assert!(held == 2 && bytes > 6 * PAGE_SIZE, "{held} captures, {bytes} bytes");
    // The stream holds each capture's description at its place.
    let mut at = Vec::new();
    let mut i = 0u64;
    player
        .for_each_event(|e| {
            if let Body::Contents(c) = &e.body {
                assert!(c.bytes.is_empty() && c.runs == first.runs, "a description, without the bytes");
                at.push(i);
            }
            i += 1;
        })
        .unwrap();
    assert_eq!(at, [3_001, 8_002]);
    // Between the two, the model knows the first; its bytes come from its
    // chunk, exactly as captured.
    player.seek_time(t1 + 1).unwrap();
    assert_eq!(player.model().captures().iter().map(|(t, _)| *t).collect::<Vec<_>>(), [t1]);
    assert_eq!(player.capture(t1).unwrap().as_deref(), Some(&*first));
    assert_eq!(player.capture(t1 + 1).unwrap(), None, "no capture at that moment");
    // At the end, from a keyframe written after both.
    let last_keyframe = player.reader().chunks().into_iter().rfind(|c| c.kind == mlv_format::ChunkKind::Keyframe);
    assert!(last_keyframe.unwrap().first_index > 8_002);
    player.seek_index(0).unwrap();
    player.seek_index(player.total_events()).unwrap();
    assert_eq!(player.model().captures().len(), 2);
    assert_eq!(fingerprint(player.model()), reference(&events, events.len()));
    assert_eq!(player.capture(t2).unwrap().as_deref(), Some(&*second));
    // A file without its index finds its contents chunks again.
    let full = std::fs::read(&path).unwrap();
    let cut_path = temp_path("contents-cut");
    std::fs::write(&cut_path, &full[..full.len() - 16]).unwrap();
    let reader = Reader::open(&cut_path).unwrap();
    assert!(reader.was_recovered());
    let mut player = Player::new(reader);
    assert_eq!(player.contents_held().0, 2);
    assert_eq!(player.capture(t2).unwrap().as_deref(), Some(&*second));
    std::fs::remove_file(&cut_path).unwrap();
    std::fs::remove_file(&path).unwrap();
}

/// A copy asked of the recorder holds every event it passed on before: the
/// interface shows only those, so a copy holds all it had shown when it
/// asked.
#[test]
fn the_recorder_saves_a_copy_of_what_it_passed_on() {
    let events = session(3_000, 29);
    let path = temp_path("recorder-save");
    let copy = temp_path("recorder-save-copy");
    let _ = std::fs::remove_file(&copy);
    let (in_tx, in_rx) = mpsc::channel();
    let (out_tx, out_rx) = mpsc::sync_channel(1 << 16);
    let recorder = Recorder::spawn(&path, &header(), WriterConfig::default(), in_rx, out_tx, None, None).unwrap();
    for chunk in events[..2_000].chunks(100) {
        in_tx.send(Message::Events(chunk.to_vec())).unwrap();
    }
    let mut shown = 0;
    while shown < 2_000 {
        if let Message::Events(e) = out_rx.recv().unwrap() {
            shown += e.len();
        }
    }
    let (reply, saved) = mpsc::channel();
    recorder.saver().send(SaveRequest { path: copy.clone(), reply }).unwrap();
    assert_eq!(saved.recv().unwrap().unwrap().events, 2_000);
    for chunk in events[2_000..].chunks(100) {
        in_tx.send(Message::Events(chunk.to_vec())).unwrap();
    }
    drop(in_tx);
    recorder.finish().unwrap();
    let mut player = Player::new(Reader::open(&copy).unwrap());
    assert_eq!(player.total_events(), 2_000);
    player.seek_index(2_000).unwrap();
    assert_eq!(fingerprint(player.model()), reference(&events, 2_000));
    std::fs::remove_file(&copy).unwrap();
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn the_recorder_forwards_everything_it_records() {
    let events = session(2_000, 13);
    let path = temp_path("recorder");
    let (in_tx, in_rx) = mpsc::channel();
    let (out_tx, out_rx) = mpsc::sync_channel(1 << 16);
    let recorder = Recorder::spawn(&path, &header(), WriterConfig::default(), in_rx, out_tx, None, None).unwrap();
    let stats = recorder.stats();
    for chunk in events.chunks(100) {
        in_tx.send(Message::Events(chunk.to_vec())).unwrap();
    }
    in_tx.send(Message::Warning("hello".into())).unwrap();
    drop(in_tx);
    recorder.finish().unwrap();
    let forwarded: Vec<Message> = out_rx.try_iter().collect();
    assert_eq!(forwarded.len(), 21);
    assert_eq!(stats.events.load(Ordering::Relaxed), 2_000);
    let mut player = Player::new(Reader::open(&path).unwrap());
    player.seek_index(2_000).unwrap();
    assert_eq!(fingerprint(player.model()), reference(&events, 2_000));
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn a_recording_started_from_a_model_replays_from_it() {
    // A forked child's recording starts from its parent's model.
    let mut parent = Model::default();
    session(500, 21).into_iter().for_each(|e| parent.apply(e));
    let start = parent.last_ts_ns();
    let child = parent.inherit(77, 100, start);
    let later: Vec<Event> = session(300, 22).into_iter().map(|e| Event { ts_ns: e.ts_ns + start, ..e }).collect();
    let path = temp_path("start-from");
    let (in_tx, in_rx) = mpsc::channel();
    let (out_tx, _out_rx) = mpsc::sync_channel(1 << 16);
    let recorder =
        Recorder::spawn(&path, &header(), WriterConfig::default(), in_rx, out_tx, None, Some(child.clone())).unwrap();
    in_tx.send(Message::Events(later.clone())).unwrap();
    drop(in_tx);
    recorder.finish().unwrap();
    let mut player = Player::new(Reader::open(&path).unwrap());
    player.seek_index(0).unwrap();
    assert_eq!(fingerprint(player.model()), fingerprint(&child), "the first keyframe is the model given");
    player.seek_index(300).unwrap();
    let mut expected = child;
    later.into_iter().for_each(|e| expected.apply(e));
    assert_eq!(fingerprint(player.model()), fingerprint(&expected));
    std::fs::remove_file(&path).unwrap();
}

/// The recording of a child begins with a snapshot of its parent at the fork, and
/// its first events can have the same time. An export of the whole recording holds
/// them.
#[test]
fn an_export_from_the_start_holds_the_events_of_the_first_moment() {
    const FORK: u64 = 10_000_000;
    let mut parent = Model::default();
    parent.apply(Event::new(1, Source::Agent, Body::HeapTraced { from_start: true }));
    let event = |ts_ns, body| Event { ts_ns, tid: 77, src: Source::Agent, body };
    let alloc = |ts_ns, addr| event(ts_ns, Body::Alloc { addr, size: 100, stack: 1 });
    let path = temp_path("first-moment");
    let mut w = Writer::create(&path, &header(), WriterConfig::default()).unwrap();
    w.start_from(parent.inherit(77, 100, FORK)).unwrap();
    let late = event(FORK, Body::HeapTraced { from_start: false });
    for e in [late, alloc(FORK, 0x1000), alloc(FORK + 5, 0x2000)] {
        w.push(e).unwrap();
    }
    w.finish().unwrap();
    let mut player = Player::new(Reader::open(&path).unwrap());
    for (from, events, allocated) in [(FORK - 1, 3, 200), (FORK, 1, 100)] {
        let mut out = Vec::new();
        let n = mlv_format::export::jsonl(&mut player, from, FORK + 5, &mut out).unwrap();
        assert_eq!(n, events, "the events after {from}: {}", String::from_utf8_lossy(&out));
        let w = mlv_format::export::window(&mut player, from, FORK + 5).unwrap();
        assert_eq!(w.stacks[&1].alloc_bytes, allocated, "bytes allocated after {from}");
    }
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn an_exclusive_recording_is_never_created_through_a_link() {
    let path = temp_path("exclusive");
    let target = temp_path("exclusive-target");
    std::fs::write(&target, b"precious").unwrap();
    let _ = std::fs::remove_file(&path);
    std::os::unix::fs::symlink(&target, &path).unwrap();
    let cfg = WriterConfig { exclusive: true, ..Default::default() };
    assert!(Writer::create(&path, &header(), cfg).is_err(), "something is at the path already");
    assert_eq!(std::fs::read(&target).unwrap(), b"precious", "the link's target is untouched");
    std::fs::remove_file(&path).unwrap();
    // With nothing there, it is created as usual.
    Writer::create(&path, &header(), cfg).unwrap().finish().unwrap();
    assert_eq!(Reader::open(&path).unwrap().header().target_pid, 42);
    for p in [&path, &target] {
        std::fs::remove_file(p).unwrap();
    }
}

/// The snapshots level keeps a keyframe now and then and no events: a
/// replay shows the program as each snapshot found it, and steps from one
/// to the next.
#[test]
fn a_recording_of_snapshots_moves_from_one_to_the_next() {
    let events = session(6_000, 21);
    let path = temp_path("snapshots");
    let span = events.last().unwrap().ts_ns - events[0].ts_ns;
    let every = Duration::from_nanos(span / 5);
    let cfg = WriterConfig { snapshots_every: Some(every), ..Default::default() };
    let mut w = Writer::create(&path, &header(), cfg).unwrap();
    for e in &events {
        w.push(e.clone()).unwrap();
    }
    assert_eq!(w.events_written(), events.len() as u64, "events seen");
    w.finish().unwrap();
    let mut player = Player::new(Reader::open(&path).unwrap());
    assert!(player.snapshots_only());
    assert_eq!(player.total_events(), events.len() as u64, "the last snapshot holds every event");
    let (first, last) = player.time_range().unwrap();
    assert_eq!((first, last), (events[0].ts_ns, events.iter().map(|e| e.ts_ns).max().unwrap()));
    // Each snapshot is the model after the events it had seen.
    let mut positions = Vec::new();
    player.seek_time(first).unwrap();
    loop {
        let n = player.position() as usize;
        assert_eq!(fingerprint(player.model()), reference(&events, n), "snapshot after {n} events");
        positions.push(n);
        if !player.step_forward().unwrap() {
            break;
        }
    }
    assert!(positions.len() >= 5 && positions.len() <= 8, "{positions:?}");
    assert_eq!(*positions.last().unwrap(), events.len());
    assert!(player.step_back().unwrap());
    assert_eq!(player.position() as usize, positions[positions.len() - 2]);
    // A time between two snapshots shows the earlier one.
    player.seek_time(first + span / 2).unwrap();
    let n = player.position() as usize;
    assert!(n < events.len() && events[n - 1].ts_ns <= first + span / 2);
    assert_eq!(fingerprint(player.model()), reference(&events, n));
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn a_window_tallies_what_was_allocated_in_it_and_what_of_that_is_still_live() {
    let at = |ts: u64, body| Event { ts_ns: ts * 1_000_000, tid: 7, src: Source::Agent, body };
    let alloc = |ts, addr, size, stack| at(ts, Body::Alloc { addr, size, stack });
    let free = |ts, addr| at(ts, Body::Free { addr, size: None, stack: mlv_core::heap::NO_STACK });
    let events = vec![
        at(1, Body::HeapTraced { from_start: true }),
        at(1, Body::Stack { id: 1, frames: vec![0x10], cut: false }),
        at(1, Body::StackNames { id: 1, names: vec!["make_a".into()] }),
        at(1, Body::Stack { id: 2, frames: vec![0x20], cut: false }),
        at(1, Body::StackNames { id: 2, names: vec!["make_b".into()] }),
        // Before the window: not counted, even when freed in it.
        alloc(2, 0x1000, 100, 1),
        // In the window (10 ms, 20 ms]: four allocations, one freed, one
        // moved by realloc (its old block is gone, its new one is live).
        alloc(10, 0x2000, 10, 1),
        alloc(11, 0x3000, 20, 1),
        alloc(12, 0x4000, 30, 2),
        free(13, 0x3000),
        free(14, 0x1000),
        at(15, Body::Realloc { old: 0x4000, new: 0x5000, size: 60, begin_ns: 15_000_000, stack: 2 }),
        alloc(20, 0x6000, 5, 2),
        // After it.
        alloc(21, 0x7000, 1000, 1),
    ];
    let path = temp_path("window");
    write(&path, &events);
    let mut player = Player::new(Reader::open(&path).unwrap());
    let w = mlv_format::export::window(&mut player, 10_000_000, 20_000_000).unwrap();
    let got: Vec<_> =
        w.stacks.iter().map(|(id, t)| (*id, t.alloc_count, t.alloc_bytes, t.live_count, t.live_bytes)).collect();
    // The allocation at exactly 10 ms was before the window: it starts after.
    assert_eq!(got, [(1, 1, 20, 0, 0), (2, 3, 95, 2, 65)]);
    let profile = mlv_format::export::pprof_window_profile(player.model(), &w, w.from_ns);
    let text = String::from_utf8_lossy(&profile);
    assert!(text.contains("alloc_space") && text.contains("inuse_space") && text.contains("make_b"));
    // The same window as JSON lines: the stacks first, then its events.
    let mut out = Vec::new();
    let n = mlv_format::export::jsonl(&mut player, 10_000_000, 20_000_000, &mut out).unwrap();
    let text = String::from_utf8(out).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(n, 6, "the events after 10 ms up to 20 ms: {text}");
    assert_eq!(lines.len(), 4 + 6);
    assert!(lines[1].contains(r#""kind":"StackNames""#) && lines[1].contains("make_a"), "{}", lines[1]);
    assert!(
        lines[4].contains(r#""kind":"Alloc""#)
            && lines[4].contains(r#""addr":12288"#)
            && lines[4].contains(r#""t":0.01"#),
        "{}",
        lines[4]
    );
    let _ = std::fs::remove_file(&path);
}

/// The names of a call stack are recorded a little after its first block, and
/// again once its debug information was fetched. A player that knows the end
/// has the last ones at every moment, however it gets there, and is where it
/// was asked to be. So has the export of a window that ends before they came.
#[test]
fn a_moment_has_the_names_that_were_recorded_later() {
    const MS: u64 = 1_000_000;
    let at = |ms: u64, body| Event { ts_ns: ms * MS, tid: 7, src: Source::Agent, body };
    let stack = |id: u32| Body::Stack { id, frames: vec![0x10, 0x20 + u64::from(id)], cut: false };
    let names = |site: &str| Body::StackNames { id: 1, names: vec!["malloc".into(), site.into()] };
    let mut events = vec![
        at(1, Body::HeapTraced { from_start: true }),
        at(10, stack(1)),
        at(10, Body::Alloc { addr: 0x1000, size: 64, stack: 1 }),
        // Nothing names this one.
        at(15, stack(3)),
        at(15, Body::Alloc { addr: 0x2000, size: 64, stack: 3 }),
        at(40, names("0x21")),
        at(90, names("load")),
    ];
    events.extend((0..20).map(|i| at(100 + i, Body::Alloc { addr: 0x3000 + i * 64, size: 64, stack: 1 })));
    let path = temp_path("late-names");
    let mut w =
        Writer::create(&path, &header(), WriterConfig { keyframe_every_events: 4, ..WriterConfig::default() }).unwrap();
    for e in &events {
        w.push(e.clone()).unwrap();
        w.sync().unwrap();
    }
    w.finish().unwrap();
    let reader = Reader::open(&path).unwrap();
    let early = |c: &&mlv_format::ChunkMeta| c.kind == ChunkKind::Keyframe && c.t_last < 90 * MS;
    assert!(reader.chunks().iter().filter(early).count() > 0, "a keyframe without the last names");

    let site = |p: &Player, id| p.model().heap().stack(id).and_then(|s| s.site().map(String::from));
    let mut player = Player::new(reader);
    player.seek_time(12 * MS).unwrap();
    assert_eq!((site(&player, 1), player.model().heap().names_to_come()), (None, true));
    player.seek_time(50 * MS).unwrap();
    assert_eq!(site(&player, 1).as_deref(), Some("0x21"));

    player.go_to_named_end().unwrap();
    assert_eq!(player.position(), events.len() as u64);
    for ms in [12, 119, 50, 12, 41, 95, 10] {
        player.seek_time(ms * MS).unwrap();
        assert_eq!(player.position(), events.iter().filter(|e| e.ts_ns <= ms * MS).count() as u64, "at {ms} ms");
        assert_eq!(site(&player, 1).as_deref(), Some("load"), "at {ms} ms");
        assert_eq!((site(&player, 3), player.model().heap().names_to_come()), (None, false), "at {ms} ms");
    }
    player.seek_index(events.len() as u64).unwrap();
    while player.position() > 2 {
        assert_eq!(site(&player, 1).as_deref(), Some("load"), "stepping back to {}", player.position());
        assert!(player.step_back().unwrap());
    }
    while player.step_forward().unwrap() {
        assert_eq!(site(&player, 1).as_deref(), Some("load"), "stepping forward to {}", player.position());
    }

    let mut out = Vec::new();
    let n = mlv_format::export::jsonl(&mut player, 5 * MS, 20 * MS, &mut out).unwrap();
    let text = String::from_utf8(out).unwrap();
    let last = text.lines().last().unwrap();
    assert_eq!((n, text.lines().count()), (4, 5), "{text}");
    assert!(last.contains(r#""kind":"StackNames""#) && last.contains(r#""id":1"#) && last.contains("load"), "{text}");
    let _ = std::fs::remove_file(&path);
}

/// A heap over 64 MiB with blocks allocated and freed at random, so that
/// each chunk of events touches a scattered part of it.
fn heap_session(n: usize, seed: u64) -> Vec<Event> {
    let mut rng = Rng(seed);
    let mut ts = 1_000_000_000u64;
    let mut live: Vec<u64> = Vec::new();
    let mut events = vec![Event::new(ts, Source::Launcher, Body::map(vma(BASE, BASE + (64 << 20), "rw-p")))];
    for _ in 0..n {
        ts += 1 + rng.below(1000);
        let body = if live.is_empty() || rng.below(2) == 0 {
            let addr = BASE + rng.below(1 << 20) * 64;
            live.push(addr);
            Body::Alloc { addr, size: 48, stack: 0 }
        } else {
            let addr = live.swap_remove(rng.below(live.len() as u64) as usize);
            Body::Free { addr, size: None, stack: mlv_core::heap::NO_STACK }
        };
        events.push(Event::new(ts, Source::Agent, body));
    }
    events
}

/// What each event chunk touched: a biography decodes only the chunks that can
/// hold events of its range, and finds exactly what a scan of every chunk
/// finds, in a finished recording and in a live one.
#[test]
fn biographies_skip_the_chunks_that_cannot_hold_their_range() {
    let events = heap_session(60_000, 11);
    let path = temp_path("touches");
    let cfg = WriterConfig { chunk_events: 1024, ..WriterConfig::default() };
    let mut w = Writer::create(&path, &header(), cfg).unwrap();
    let index = w.index();
    for e in &events {
        w.push(e.clone()).unwrap();
    }
    w.sync().unwrap();
    // Every chunk's events, decoded, for the reference.
    let mut reader = Reader::open_live(&path, index).unwrap();
    let all: Vec<(u64, Event)> = {
        let mut all = Vec::new();
        for meta in reader.chunks().into_iter().filter(|c| c.kind == ChunkKind::Events) {
            for (k, e) in reader.read_events(&meta).unwrap().into_iter().enumerate() {
                all.push((meta.first_index + k as u64, e));
            }
        }
        all
    };
    let check = |reader: &mut Reader, what: &str| {
        let mut skipped = 0;
        for (start, end) in
            [(BASE + 0x1000, BASE + 0x1040), (BASE + (1 << 25), BASE + (1 << 25) + 0x10000), (BASE, BASE + 64)]
        {
            let bio = mlv_format::biography::scan(reader, start, end, |_| true).unwrap();
            let expected: Vec<u64> =
                all.iter().filter(|(_, e)| mlv_format::biography::touches(e, start, end)).map(|(i, _)| *i).collect();
            assert_eq!(bio.events.iter().map(|(i, _)| *i).collect::<Vec<_>>(), expected, "{what}: {start:x}..{end:x}");
            skipped += bio.skipped_chunks;
        }
        assert!(skipped > 0, "{what}: no chunk was skipped");
    };
    check(&mut reader, "live");
    w.finish().unwrap();
    let mut reader = Reader::open(&path).unwrap();
    assert!(reader.chunks().iter().any(|c| c.kind == ChunkKind::Touches));
    check(&mut reader, "finished");
    std::fs::remove_file(&path).unwrap();
}

struct Counting(u64);

impl mlv_format::Summarizer for Counting {
    fn observe(&mut self, model: &Model, _: &Event) {
        self.0 = model.events_applied();
    }
    fn finish(&mut self) -> Vec<u8> {
        self.0.to_le_bytes().to_vec()
    }
}

/// A recording that is kept ends with its summarizer's summary.
#[test]
fn a_summary_is_stored_at_the_end() {
    let events = session(3_000, 5);
    let path = temp_path("summary");
    let cfg = WriterConfig { summarizer: Some(|| Box::new(Counting(0))), ..WriterConfig::default() };
    let mut w = Writer::create(&path, &header(), cfg).unwrap();
    for e in &events {
        w.push(e.clone()).unwrap();
    }
    w.finish().unwrap();
    let mut reader = Reader::open(&path).unwrap();
    assert_eq!(reader.summary(), Some(3_000u64.to_le_bytes().to_vec()));
    std::fs::remove_file(&path).unwrap();
    // Without a summarizer, none.
    write(&path, &events);
    assert_eq!(Reader::open(&path).unwrap().summary(), None);
    std::fs::remove_file(&path).unwrap();
}

/// A finished recording ends with chunks that hold no events (its summary
/// and what each chunk touched): every position is reached still, the
/// last ones too, whatever the number of chunks. (A search by position
/// over all the chunks once skipped the last ones for about half of the
/// possible numbers.)
#[test]
fn the_last_events_of_a_finished_recording_are_reached() {
    let events = session(3_000, 6);
    let path = temp_path("ends");
    for chunk_events in [64, 96, 128, 160, 192, 256] {
        let cfg = WriterConfig { summarizer: Some(|| Box::new(Counting(0))), chunk_events, ..WriterConfig::default() };
        let mut w = Writer::create(&path, &header(), cfg).unwrap();
        for e in &events {
            w.push(e.clone()).unwrap();
        }
        w.finish().unwrap();
        let reader = Reader::open(&path).unwrap();
        let kinds: Vec<ChunkKind> = reader.chunks().iter().rev().take(2).map(|c| c.kind).collect();
        assert_eq!(kinds, [ChunkKind::Touches, ChunkKind::Summary]);
        let mut player = Player::new(reader);
        for n in (2_400..=3_000).chain([0, 3_000]) {
            player.seek_index(n).unwrap();
            assert_eq!(player.position(), n, "{chunk_events} events a chunk");
        }
        assert_eq!(fingerprint(player.model()), reference(&events, 3_000));
        std::fs::remove_file(&path).unwrap();
    }
}

/// A session for the flight recorder: every tenth of a second the program's
/// resident memory has grown by 128 KiB, and a mapping appeared.
fn growing(seconds: u64, step: u64) -> Vec<Message> {
    let s = 1_000_000_000u64;
    (0..seconds * 10)
        .map(|i| {
            let ts = s + i * s / 10;
            let rss = i * step;
            let start = BASE + i * 0x10_0000;
            Message::Events(vec![
                Event::new(ts, Source::ProcPoll, Body::Counters(Box::new(Counters { rss, ..Default::default() }))),
                Event::new(ts + 1, Source::ProcPoll, Body::map(vma(start, start + 0x1000, "rw-p"))),
            ])
        })
        .collect()
}

/// The flight recorder keeps only its window, and saves it when the resident
/// memory crosses its limit: a compact recording of its own (no hole, nothing
/// before the window but the keyframe it starts from) that replays to the
/// moment of the crossing. A run whose limit is never crossed keeps nothing.
#[test]
fn the_flight_recorder_saves_the_window_before_a_threshold() {
    static SIGNAL: AtomicBool = AtomicBool::new(false);
    let s = 1_000_000_000u64;
    let rolling = temp_path("flight-rolling");
    let saved = temp_path("flight-saved");
    let _ = std::fs::remove_file(&saved);
    // A keyframe every second of the session (20 events).
    let cfg =
        WriterConfig { keyframe_every: Duration::from_millis(500), keyframe_every_events: 20, ..Default::default() };
    let flight = FlightConfig {
        keep: Duration::from_secs(3),
        after: Duration::ZERO,
        triggers: vec![Trigger::Rss(16 << 20)],
        output: saved.clone(),
        signal: &SIGNAL,
    };
    let (in_tx, in_rx) = mpsc::channel();
    let (out_tx, _out_rx) = mpsc::sync_channel(1 << 16);
    let recorder = Recorder::spawn_flight(&rolling, &header(), cfg, in_rx, out_tx, flight).unwrap();
    let stats = recorder.stats();
    // 128 KiB a tenth of a second: above 16 MiB at the 129th, 13.9 s.
    for m in growing(20, 128 << 10) {
        in_tx.send(m).unwrap();
    }
    drop(in_tx);
    recorder.finish().unwrap();
    let notes = stats.take_notes();
    assert_eq!(stats.saves.load(Ordering::Relaxed), 1, "{notes:#?}");
    assert!(
        notes.iter().any(|n| n.contains("the memory in RAM reached 16.1 MiB (the limit is 16 MiB) at +12.9s")),
        "{notes:#?}"
    );
    let reader = Reader::open(&saved).unwrap();
    let chunks = reader.chunks();
    let first = chunks.iter().find(|c| c.kind == ChunkKind::Keyframe).expect("a keyframe");
    assert_eq!(chunks[0].offset, first.offset, "the copy starts with its keyframe");
    let trigger = 13 * s + 9 * s / 10;
    assert!(first.t_last <= trigger - 3 * s && first.t_last >= trigger - 4 * s - s / 2, "window from {}", first.t_last);
    let last = chunks.iter().map(|c| c.t_last).max().unwrap();
    assert!((trigger..trigger + s).contains(&last), "it ends at the trigger: {last}");
    let file_len = std::fs::metadata(&saved).unwrap().len();
    let rolling_len = std::fs::metadata(&rolling).unwrap().len();
    assert!(file_len < rolling_len / 2, "compact: {file_len} bytes, the rolling file {rolling_len}");
    let mut player = Player::new(reader);
    player.seek_time(last).unwrap();
    assert!(player.model().counters().rss > 16 << 20, "it replays to the crossing");
    std::fs::remove_file(&saved).unwrap();
    std::fs::remove_file(&rolling).unwrap();

    // A save that waits longer than the program runs is made at the end,
    // and still holds the window before the trigger, and all after it.
    let flight = FlightConfig {
        keep: Duration::from_secs(3),
        after: Duration::from_secs(3600),
        triggers: vec![Trigger::Rss(16 << 20)],
        output: saved.clone(),
        signal: &SIGNAL,
    };
    let (in_tx, in_rx) = mpsc::channel();
    let (out_tx, _out_rx) = mpsc::sync_channel(1 << 16);
    let recorder = Recorder::spawn_flight(&rolling, &header(), cfg, in_rx, out_tx, flight).unwrap();
    for m in growing(20, 128 << 10) {
        in_tx.send(m).unwrap();
    }
    drop(in_tx);
    recorder.finish().unwrap();
    let chunks = Reader::open(&saved).unwrap().chunks();
    let first = chunks.iter().find(|c| c.kind == ChunkKind::Keyframe).expect("a keyframe");
    assert!(first.t_last <= trigger - 3 * s, "the window before the trigger: from {}", first.t_last);
    assert!(chunks.iter().map(|c| c.t_last).max().unwrap() >= 20 * s, "and everything after it");
    std::fs::remove_file(&saved).unwrap();
    std::fs::remove_file(&rolling).unwrap();

    // Never crossed: nothing kept.
    let flight = FlightConfig {
        keep: Duration::from_secs(3),
        after: Duration::ZERO,
        triggers: vec![Trigger::Rss(64 << 20)],
        output: saved.clone(),
        signal: &SIGNAL,
    };
    let (in_tx, in_rx) = mpsc::channel();
    let (out_tx, _out_rx) = mpsc::sync_channel(1 << 16);
    let recorder = Recorder::spawn_flight(&rolling, &header(), cfg, in_rx, out_tx, flight).unwrap();
    let stats = recorder.stats();
    for m in growing(10, 128 << 10) {
        in_tx.send(m).unwrap();
    }
    drop(in_tx);
    recorder.finish().unwrap();
    assert_eq!(stats.take_notes(), vec!["flight recorder: nothing was saved, because no trigger fired".to_string()]);
    assert!(!saved.exists());
    std::fs::remove_file(&rolling).unwrap();
}

/// A flight recorder that saves at once at each mark, and holds 32 MiB that
/// a save takes a while to copy; `send` gives it one event in a batch of its
/// own.
struct Marked {
    recorder: Recorder,
    input: mpsc::Sender<Message>,
    passed_on: mpsc::Receiver<Message>,
    rolling: PathBuf,
    saved: PathBuf,
    ts: u64,
}

impl Marked {
    fn start(name: &str) -> Marked {
        Marked::start_in(name, temp_path(name))
    }

    fn start_in(name: &str, saved: PathBuf) -> Marked {
        static SIGNAL: AtomicBool = AtomicBool::new(false);
        let rolling = temp_path(&format!("{name}-rolling"));
        let flight = FlightConfig {
            keep: Duration::from_secs(3600),
            after: Duration::ZERO,
            triggers: vec![Trigger::Mark(None)],
            output: saved.clone(),
            signal: &SIGNAL,
        };
        let (input, in_rx) = mpsc::channel();
        let (out_tx, passed_on) = mpsc::sync_channel(1 << 16);
        let recorder = Recorder::spawn_flight(&rolling, &header(), keyframed(), in_rx, out_tx, flight).unwrap();
        let mut marked = Marked { recorder, input, passed_on, rolling, saved, ts: 1_000_000_000 };
        let mut rng = Rng(29);
        for _ in 0..8 {
            marked.send(Body::Contents(incompressible(&mut rng, "kept")));
        }
        marked
    }

    fn send(&mut self, body: Body) {
        self.ts += 1_000_000;
        self.input.send(Message::Events(vec![Event::new(self.ts, Source::Launcher, body)])).unwrap();
    }

    fn mark(&mut self, label: &str) {
        self.send(Body::Mark { label: label.into() });
    }

    /// Waits until an event `is` that is passed on.
    fn wait_for(&self, is: impl Fn(&Body) -> bool) {
        loop {
            match self.passed_on.recv_timeout(Duration::from_secs(60)).expect("passed on") {
                Message::Events(events) if events.iter().any(|e| is(&e.body)) => return,
                _ => {}
            }
        }
    }

    /// Ends the recording: what the recorder said of each save, and where
    /// the saves are.
    fn finish(self) -> (Vec<String>, Vec<PathBuf>) {
        let stats = self.recorder.stats();
        drop(self.input);
        self.recorder.finish().unwrap();
        std::fs::remove_file(&self.rolling).unwrap();
        let said = stats.take_notes().into_iter().filter(|n| n.starts_with("flight recorder: saved ")).collect();
        let files = (1..).map(|n| mlv_format::output::numbered(&self.saved, n)).take_while(|p| p.exists()).collect();
        (said, files)
    }
}

/// The flight recorder passes the stream on while a save is written: a
/// recorder that copied its window itself would hold up the program watched
/// for as long, at the moment worth recording. An event sent after a trigger
/// comes out before the save is written; on a loaded machine a copy may be
/// faster once, so one of five saves has to show it.
#[test]
fn the_stream_goes_on_while_the_flight_recorder_saves() {
    let mut flight = Marked::start("flight-beside");
    let stats = flight.recorder.stats();
    let overtaken = (1..=5).any(|n| {
        flight.mark(&format!("mark {n}"));
        flight.send(Body::ThreadStart { tid: n, name: "after the mark".into() });
        flight.wait_for(|b| matches!(b, Body::ThreadStart { tid, .. } if *tid == n));
        let overtaken = stats.saves.load(Ordering::Relaxed) < u64::from(n);
        let deadline = Instant::now() + Duration::from_secs(60);
        while stats.saves.load(Ordering::Acquire) < u64::from(n) {
            assert!(Instant::now() < deadline, "save {n} was never written: {:?}", stats.take_notes());
            std::thread::sleep(Duration::from_millis(5));
        }
        overtaken
    });
    let (_, files) = flight.finish();
    files.iter().for_each(|f| std::fs::remove_file(f).unwrap());
    assert!(overtaken, "the stream waited for each of {} saves", files.len());
}

/// A rewind buffer that reaches its limit while Ctrl+S copies it passes the
/// stream on, and gives back its oldest part once the copy is written: a
/// recorder that waited for the copy would stop the interface and the
/// program for as long. The test sees the buffer past its limit before the
/// copy is written; on a loaded machine a copy may be faster once, so one of
/// five buffers has to show it.
#[test]
fn the_stream_goes_on_while_a_full_rewind_buffer_is_copied() {
    let path = temp_path("full-copied");
    let copy = temp_path("full-copied-copy");
    let mut rng = Rng(37);
    let kept = incompressible(&mut rng, "kept");
    let s = 1_000_000_000u64;
    let overtaken = (0..5).any(|_| {
        let _ = std::fs::remove_file(&copy);
        let (in_tx, in_rx) = mpsc::channel();
        let (out_tx, out_rx) = mpsc::sync_channel(1 << 16);
        // Eight times 4 MiB stay within the limit, nine pass it.
        let limit = 34 << 20;
        let recorder = Recorder::spawn(&path, &header(), keyframed(), in_rx, out_tx, Some(limit), None).unwrap();
        let stats = recorder.stats();
        // Sends one event and waits until it is passed on.
        let send = |ts: u64, body| {
            in_tx.send(Message::Events(vec![Event::new(ts, Source::Launcher, body)])).unwrap();
            loop {
                match out_rx.recv_timeout(Duration::from_secs(60)).expect("passed on") {
                    Message::Events(events) if events[0].ts_ns == ts => break,
                    _ => {}
                }
            }
        };
        (1..=8).for_each(|i| send(i * s, Body::Contents(kept.clone())));
        let (reply, outcome) = mpsc::channel();
        recorder.saver().send(SaveRequest { path: copy.clone(), reply }).unwrap();
        // Recorded before the request is served.
        send(9 * s, Body::ThreadStart { tid: 7, name: "worker".into() });
        send(10 * s, Body::Contents(kept.clone()));
        let mut ts = 11 * s;
        let overtaken = loop {
            let written = outcome.try_recv().is_ok();
            if written || stats.bytes.load(Ordering::Relaxed) >= limit {
                break !written;
            }
            send(ts, Body::ThreadRename { tid: 7, name: "worker".into() });
            ts += 1_000;
        };
        if overtaken {
            outcome.recv().unwrap().unwrap();
            let deadline = Instant::now() + Duration::from_secs(60);
            while stats.kept_from_ns.load(Ordering::Relaxed) == 0 {
                assert!(Instant::now() < deadline, "nothing was given back after the copy");
                std::thread::sleep(Duration::from_millis(5));
            }
            let mut player = Player::new(Reader::open(&copy).unwrap());
            assert_eq!(player.contents_held().0, 8);
            assert_eq!(player.capture(s).unwrap().as_deref(), Some(&*kept), "copied before it was given back");
        }
        drop(in_tx);
        recorder.finish().unwrap();
        overtaken
    });
    std::fs::remove_file(&copy).unwrap();
    std::fs::remove_file(&path).unwrap();
    assert!(overtaken, "the stream waited for each copy");
}

/// Triggers that fire while a save is written wait for it and go into the
/// next one together, so that a program that marks often does not have one
/// copy of the window written per mark, all at once. Every trigger is told
/// once, with a save that holds it.
#[test]
fn triggers_that_fire_during_a_save_go_into_the_next_one() {
    let mut flight = Marked::start("flight-joined");
    let labels: Vec<String> = (0..20).map(|i| format!("mark {i:02}")).collect();
    labels.iter().for_each(|l| flight.mark(l));
    let (said, files) = flight.finish();
    assert_eq!(said.len(), files.len(), "{said:#?}");
    assert!(files.len() < labels.len(), "no trigger joined another: {said:#?}");
    for l in &labels {
        assert_eq!(said.iter().filter(|s| s.contains(&format!("\"{l}\""))).count(), 1, "{l} in {said:#?}");
    }
    for (said, file) in said.iter().zip(&files) {
        let mut player = Player::new(Reader::open(file).unwrap());
        assert_eq!(player.contents_held().0, 8, "the whole window");
        let mut held = Vec::new();
        player
            .for_each_event(|e| {
                if let Body::Mark { label } = &e.body {
                    held.push(label.to_string());
                }
            })
            .unwrap();
        for l in labels.iter().filter(|l| said.contains(&format!("\"{l}\""))) {
            assert!(held.contains(l), "{l} is not in {}, which {said}", file.display());
        }
        std::fs::remove_file(file).unwrap();
    }
}

/// The saves of an earlier run, or whatever else is at the name given, stay:
/// a flight recorder that a supervisor starts again after each crash keeps
/// every crash. Its saves go to the next numbers that are free.
#[test]
fn the_flight_recorder_replaces_no_file() {
    let mut flight = Marked::start("flight-again");
    let named = |n| mlv_format::output::numbered(&flight.saved, n);
    let (first, third) = (named(1), named(3));
    let expected = [named(2), named(4)];
    for taken in [&first, &third] {
        std::fs::write(taken, b"an earlier crash").unwrap();
    }
    let stats = flight.recorder.stats();
    for n in 1..=2 {
        flight.mark(&format!("mark {n}"));
        let deadline = Instant::now() + Duration::from_secs(60);
        while stats.saves.load(Ordering::Acquire) < n {
            assert!(Instant::now() < deadline, "save {n} was never written: {:?}", stats.take_notes());
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    let (said, _) = flight.finish();
    for (n, (said, path)) in said.iter().zip(&expected).enumerate() {
        assert!(said.contains(&format!("memlive replay {} (mark \"mark {}\"", path.display(), n + 1)), "{said}");
        assert_eq!(Player::new(Reader::open(path).unwrap()).contents_held().0, 8, "{}", path.display());
        std::fs::remove_file(path).unwrap();
    }
    assert_eq!(said.len(), 2, "{said:#?}");
    for taken in [first, third] {
        assert_eq!(std::fs::read(&taken).unwrap(), b"an earlier crash");
        std::fs::remove_file(taken).unwrap();
    }
}

/// A save that fails is told and counted, and the rolling file is whole at
/// the end, for whoever keeps it then: it is the only copy, until a later save
/// succeeds.
#[test]
fn a_save_that_fails_leaves_the_rolling_file_whole() {
    for later_save in [false, true] {
        let dir = temp_path(&format!("flight-fails-{later_save}"));
        let _ = std::fs::remove_dir_all(&dir);
        let mut flight = Marked::start_in("flight-fails", dir.join("crash.mlvr"));
        let (stats, rolling) = (flight.recorder.stats(), flight.rolling.clone());
        flight.mark("lost");
        let deadline = Instant::now() + Duration::from_secs(60);
        while stats.saves_failed.load(Ordering::Acquire) == 0 {
            assert!(Instant::now() < deadline, "it never failed: {:?}", stats.take_notes());
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(stats.unsaved.load(Ordering::Relaxed));
        let said = stats.take_notes().join("\n");
        assert!(said.contains("crash.mlvr failed: cannot open"), "{said}");
        if later_save {
            std::fs::create_dir(&dir).unwrap();
            flight.mark("saved");
        }
        drop(flight.input);
        flight.recorder.finish().unwrap();
        assert_eq!(stats.saves_failed.load(Ordering::Relaxed), 1);
        assert_eq!(stats.unsaved.load(Ordering::Relaxed), !later_save);
        assert!(mlv_format::file::is_closed(&rolling));
        let mut player = Player::new(Reader::open(&rolling).unwrap());
        assert!(!player.reader().was_recovered());
        assert_eq!(player.contents_held().0, 8, "all that was recorded");
        let mut marks = Vec::new();
        player
            .for_each_event(|e| {
                if let Body::Mark { label } = &e.body {
                    marks.push(label.to_string());
                }
            })
            .unwrap();
        assert_eq!(marks.first().map(String::as_str), Some("lost"));
        std::fs::remove_file(&rolling).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// What the flight recorder gives back each second waits for no copy: while
/// one is written, nothing is given back, and what it copies stays whole.
#[test]
fn a_window_is_given_back_once_its_copy_is_written() {
    let path = temp_path("window-copy");
    let copy = temp_path("window-copy-copy");
    let mut rng = Rng(31);
    let mut w = Writer::create(&path, &header(), keyframed()).unwrap();
    let events = session(12_000, 31);
    for (i, e) in events.iter().enumerate() {
        if i % 1_500 == 0 {
            w.push(Event::new(e.ts_ns, Source::Launcher, Body::Contents(incompressible(&mut rng, "kept")))).unwrap();
        }
        w.push(e.clone()).unwrap();
    }
    let (first, last) = (events[0].ts_ns, events[11_999].ts_ns);
    let (tx, rx) = mpsc::channel();
    let under_way = (0..5).any(|_| {
        w.start_save_since(&copy, 1, 0, tx.clone()).unwrap();
        assert!(w.copying());
        let given_back = w.forget_before(last).unwrap();
        let done = rx.try_recv().ok();
        let under_way = done.is_none();
        let saved = done.unwrap_or_else(|| rx.recv().unwrap()).unwrap();
        if under_way {
            assert_eq!(given_back, None, "given back under a copy");
            assert_eq!((saved.events, saved.from_ns), (12_008, first), "no keyframe is that old: all of it");
        }
        std::fs::remove_file(saved.path).unwrap();
        under_way
    });
    assert!(under_way, "giving back waited for each copy");
    let deadline = Instant::now() + Duration::from_secs(60);
    while w.copying() {
        assert!(Instant::now() < deadline, "the copy never ended");
        std::thread::sleep(Duration::from_millis(1));
    }
    let from = w.forget_before(last).unwrap().expect("given back once the copy is written");
    assert!(from > first && from <= last);

    // A copy since a time starts at the keyframe at or before it, though
    // the recording keeps more.
    for e in session(12_000, 32) {
        w.push(Event { ts_ns: e.ts_ns + last, ..e }).unwrap();
    }
    w.sync().unwrap();
    let chunks: Vec<_> = w.index().lock().unwrap().chunks.clone();
    let keyframes: Vec<u64> = chunks.iter().filter(|c| c.kind == ChunkKind::Keyframe).map(|c| c.t_last).collect();
    let (at, next) = (keyframes[1], keyframes[2]);
    w.start_save_since(&copy, 1, next - 1, tx).unwrap();
    let saved = rx.recv().unwrap().unwrap();
    assert_eq!(saved.from_ns, at, "from the keyframe at or before {}: {keyframes:?}", next - 1);
    w.finish().unwrap();
    let mut player = Player::new(Reader::open(&copy).unwrap());
    let mut whole = Player::new(Reader::open(&path).unwrap());
    for player in [&mut player, &mut whole] {
        player.seek_time(u64::MAX).unwrap();
    }
    assert_eq!(fingerprint(player.model()), fingerprint(whole.model()), "both replay to the same end");
    std::fs::remove_file(&copy).unwrap();
    std::fs::remove_file(&path).unwrap();
}

/// The Chrome trace, written as it is made: one JSON object whose events are a
/// track for each thread from its start to its exit (or to the end), the marks,
/// the forks, and counters of memory and heap at the steps of recorded time
/// where they changed.
#[test]
fn a_chrome_trace_holds_threads_marks_and_counters() {
    let at = |ts_ms: u64, tid: u32, body| Event { ts_ns: ts_ms * 1_000_000, tid, src: Source::Ebpf, body };
    let events = vec![
        at(1, 1, Body::HeapTraced { from_start: true }),
        at(1, 1, Body::Counters(Box::new(Counters { rss: 4096, ..Default::default() }))),
        at(2, 1, Body::ThreadStart { tid: 7, name: "worker".into() }),
        at(3, 7, Body::Alloc { addr: 0x1000, size: 64, stack: 0 }),
        at(5, 1, Body::ThreadRename { tid: 7, name: "worker \"two\"".into() }),
        at(6, 1, Body::Mark { label: "loaded".into() }),
        at(7, 1, Body::Fork { child: 99, name: "child".into() }),
        at(8, 1, Body::ThreadExit { tid: 7 }),
        // Told again by /proc, once it has given itself a name.
        at(9, 1, Body::ThreadStart { tid: 8, name: "program".into() }),
        at(10, 1, Body::ThreadStart { tid: 8, name: "late".into() }),
        at(250, 1, Body::Counters(Box::new(Counters { rss: 8192, ..Default::default() }))),
    ];
    let path = temp_path("chrome");
    write(&path, &events);
    let mut player = Player::new(Reader::open(&path).unwrap());
    let mut out = Vec::new();
    mlv_format::export::chrome_trace(&mut player, 100_000_000, &mut out).unwrap();
    let trace: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let all = trace["traceEvents"].as_array().unwrap();
    let named = |name: &str| all.iter().filter(|e| e["name"] == name).collect::<Vec<_>>();
    let worker = named("worker \"two\"");
    assert_eq!(worker.len(), 1, "one track, under its last name");
    assert_eq!(
        (&worker[0]["ph"], worker[0]["ts"].as_f64(), worker[0]["dur"].as_f64()),
        (&"X".into(), Some(1000.0), Some(6000.0))
    );
    assert_eq!(named("late")[0]["dur"].as_f64(), Some(249_000.0 - 8000.0), "running to the end");
    assert_eq!(named("program").len(), 0);
    assert_eq!(named("loaded")[0]["ph"], "i");
    assert_eq!(named("child process 99 (child)").len(), 1);
    let told = |name: &str, value: &str| {
        named(name).iter().map(|e| (e["ts"].as_f64().unwrap(), e["args"][value].as_u64().unwrap())).collect::<Vec<_>>()
    };
    assert_eq!(told("memory", "rss"), [(0.0, 4096), (249_000.0, 8192)]);
    assert_eq!(told("heap", "live bytes"), [(0.0, 0), (100_000.0, 64), (249_000.0, 64)], "and the end");
    let _ = std::fs::remove_file(&path);
}

/// The elements of the Chrome trace of the recording at `path`, made with a
/// step of 100 ms.
fn traced(path: &Path) -> Vec<serde_json::Value> {
    let mut out = Vec::new();
    let mut player = Player::new(Reader::open(path).unwrap());
    mlv_format::export::chrome_trace(&mut player, 100_000_000, &mut out).unwrap();
    let mut trace: serde_json::Value = serde_json::from_slice(&out).unwrap();
    std::mem::take(trace["traceEvents"].as_array_mut().unwrap())
}

/// Start and length of each thread's track in `trace`, in milliseconds, with
/// its name.
fn tracks(trace: &[serde_json::Value]) -> Vec<(&str, f64, f64)> {
    let ms = |e: &serde_json::Value, of: &str| e[of].as_f64().unwrap() / 1000.0;
    let threads = trace.iter().filter(|e| e["ph"] == "X");
    threads.map(|e| (e["name"].as_str().unwrap(), ms(e, "ts"), ms(e, "dur"))).collect()
}

/// The recording of the latest part of a run, or of a child, starts from a
/// model: the threads that ran by then have their tracks, from its start.
#[test]
fn a_chrome_trace_of_a_later_part_has_the_threads_that_ran() {
    let at = |ts_ms: u64, body| Event { ts_ns: ts_ms * 1_000_000, tid: 7, src: Source::Ebpf, body };
    let start = |tid, name: &str| Body::ThreadStart { tid, name: name.into() };
    let mut before = Model::default();
    for (tid, name) in [(7, "main"), (8, "worker"), (9, "gone")] {
        before.apply(at(1, start(tid, name)));
    }
    before.apply(at(2, Body::ThreadExit { tid: 9 }));
    before.apply(at(1000, Body::Mark { label: "crash".into() }));
    before.restart_count();
    let path = temp_path("chrome-later");
    let mut w = Writer::create(&path, &header(), WriterConfig::default()).unwrap();
    w.start_from(before).unwrap();
    for (ms, body) in
        [(1010, start(10, "new")), (1020, Body::ThreadExit { tid: 8 }), (1050, Body::ThreadExit { tid: 10 })]
    {
        w.push(at(ms, body)).unwrap();
    }
    w.finish().unwrap();
    assert_eq!(tracks(&traced(&path)), [("worker", 0.0, 20.0), ("new", 10.0, 40.0), ("main", 0.0, 50.0)]);
    let _ = std::fs::remove_file(&path);
}

/// The trace of a recording of snapshots has what each of them knew: the
/// counters, the threads, and the marks and exits before it that it still has.
#[test]
fn a_chrome_trace_of_snapshots_has_what_they_knew() {
    let at = |ts_ms: u64, body| Event { ts_ns: ts_ms * 1_000_000, tid: 7, src: Source::Ebpf, body };
    let start = |tid, name: &str| Body::ThreadStart { tid, name: name.into() };
    let alloc = |addr| Body::Alloc { addr, size: 64, stack: 0 };
    let events = [
        at(1000, start(7, "main")),
        at(1100, Body::HeapTraced { from_start: true }),
        at(1200, start(8, "worker")),
        at(1300, alloc(0x1000)),
        at(1500, Body::Mark { label: "loaded".into() }),
        at(2000, alloc(0x2000)),
        at(2500, Body::ThreadExit { tid: 8 }),
        at(3000, alloc(0x3000)),
        at(3500, alloc(0x4000)),
    ];
    let path = temp_path("chrome-snapshots");
    let cfg = WriterConfig { snapshots_every: Some(Duration::from_secs(1)), ..Default::default() };
    let mut w = Writer::create(&path, &header(), cfg).unwrap();
    events.into_iter().try_for_each(|e| w.push(e)).unwrap();
    w.finish().unwrap();
    let trace = traced(&path);
    assert_eq!(tracks(&trace), [("worker", 200.0, 1300.0), ("main", 0.0, 2500.0)]);
    let live: Vec<(f64, u64)> = trace
        .iter()
        .filter(|e| e["name"] == "heap")
        .map(|e| (e["ts"].as_f64().unwrap() / 1000.0, e["args"]["live blocks"].as_u64().unwrap()))
        .collect();
    assert_eq!(live, [(1000.0, 2), (2000.0, 3), (2500.0, 4)]);
    assert_eq!(trace.iter().filter(|e| e["name"] == "loaded" && e["ts"] == 500_000.0).count(), 1);
    let _ = std::fs::remove_file(&path);
}

/// Time in which nothing happens takes nothing of a trace: not that of a quiet
/// day, nor the centuries between two events of a file made by hand.
#[test]
fn a_chrome_trace_passes_over_quiet_time() {
    const DAY: u64 = 24 * 3600 * 1_000_000_000;
    let at = |ts_ns: u64, body| Event { ts_ns, tid: 7, src: Source::Agent, body };
    let alloc = |addr: u64| Body::Alloc { addr, size: 64, stack: 0 };
    let events = vec![
        at(1000, Body::HeapTraced { from_start: true }),
        at(2000, alloc(0x1000)),
        at(DAY, alloc(0x2000)),
        at(DAY + 50, alloc(0x3000)),
        at(200_000 * DAY, alloc(0x4000)),
        at(u64::MAX - 1, alloc(0x5000)),
    ];
    let path = temp_path("quiet");
    write(&path, &events);
    let (done, trace) = mpsc::channel();
    let from = path.clone();
    std::thread::spawn(move || done.send(traced(&from)));
    let all = trace.recv_timeout(Duration::from_secs(20)).expect("the trace never ends");
    let live: Vec<u64> =
        all.iter().filter(|e| e["name"] == "heap").map(|e| e["args"]["live blocks"].as_u64().unwrap()).collect();
    assert_eq!(live, [0, 1, 3, 4, 5]);
    let _ = std::fs::remove_file(&path);
}
