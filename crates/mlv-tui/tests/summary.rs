//! A recording that is kept ends with the summary of its timeline, and a replay
//! of it starts from that summary, which holds what the live interface showed
//! of the same events.

use mlv_core::{Body, Counters, Event, Message, Perms, Source, Vma, VmaKind};
use mlv_format::{ChunkKind, Header, Origin, Player, Reader, Recorder, Writer, WriterConfig};
use mlv_tui::history::{Mark, RecordingInfo, Timeline};
use mlv_tui::{App, TargetSummary};

/// A thread's running totals: (time, allocations, frees).
type Points = Vec<(u64, u64, u64)>;

fn target() -> TargetSummary {
    TargetSummary {
        pid: 7,
        name: "demo".into(),
        cmdline: "demo".into(),
        launched: true,
        residency: String::new(),
        events: String::new(),
        parent: None,
        ..TargetSummary::default()
    }
}

fn events() -> Vec<Event> {
    let base = 0x7f00_0000_0000u64;
    let vma = Vma {
        start: base,
        end: base + (16 << 20),
        perms: Perms { read: true, write: true, exec: false, shared: false },
        offset: 0,
        dev: (0, 0),
        inode: 0,
        name: None,
        kind: VmaKind::Anon,
    };
    let mut ts = 1_000_000_000u64;
    let mut out = vec![
        Event::new(ts, Source::Launcher, Body::map(vma)),
        Event::new(ts, Source::Agent, Body::HeapTraced { from_start: true }),
    ];
    for i in 0..20_000u64 {
        ts += 37_000 + (i % 7) * 1000;
        let addr = base + (i % 3000) * 256;
        let body = match i % 5 {
            0..=2 => Body::Alloc { addr: addr + (i / 3000) * 64, size: 48 + i % 64, stack: 0 },
            3 => Body::Free {
                addr: addr + ((i / 3000).saturating_sub(1)) * 64,
                size: None,
                stack: mlv_core::heap::NO_STACK,
            },
            _ if i % 500 == 4 => Body::Mark { label: format!("phase {}", i / 500).into() },
            _ => Body::Counters(Box::new(Counters { rss: 1 << 20 | i, ..Counters::default() })),
        };
        out.push(Event { tid: 1 + (i % 3) as u32, ..Event::new(ts, Source::Agent, body) });
    }
    out
}

#[test]
fn a_replay_starts_from_the_summary_of_what_was_shown_live() {
    let events = events();
    let path = std::env::temp_dir().join(format!("memlive-tui-test-{}-summary.mlvr", std::process::id()));
    let origin = Origin { tool: "test".into(), ..Default::default() };
    let header = Header { version: mlv_format::file::VERSION, origin, target_pid: 7, ..Default::default() };
    let cfg = WriterConfig { summarizer: Some(mlv_tui::history::summarizer), ..WriterConfig::default() };
    let mut w = Writer::create(&path, &header, cfg).unwrap();
    for e in &events {
        w.push(e.clone()).unwrap();
    }
    w.finish().unwrap();

    let mut live = App::new(target());
    live.ingest(Message::Events(events));
    let replay = App::new(target()).replaying(Player::new(Reader::open(&path).unwrap()));
    std::fs::remove_file(&path).unwrap();
    same_timeline(&replay.timeline, &live.timeline);
}

/// Field by field: the threads are in a hash map, whose order differs from
/// one map to the next.
fn same_timeline(r: &Timeline, l: &Timeline) {
    assert!(!r.marks.is_empty() && !r.heap.is_empty() && !r.threads.is_empty());
    assert_eq!((&r.events, &r.rss, &r.heap, r.bucket_ns), (&l.events, &l.rss, &l.heap, l.bucket_ns));
    assert_eq!(
        (&r.marks, &r.execs, r.start, r.end, r.next_sample_ns),
        (&l.marks, &l.execs, l.start, l.end, l.next_sample_ns)
    );
    let threads = |t: &mlv_tui::history::Timeline| {
        let mut v: Vec<(u32, Points)> = t.threads.iter().map(|(&k, s)| (k, s.points.clone())).collect();
        v.sort_unstable_by_key(|(k, _)| *k);
        v
    };
    assert_eq!(threads(r), threads(l), "the replay's threads are the live ones");
}

/// A recording kept with `--record`: the interface makes its keyframes, and
/// when it leaves it hands its model and its timeline over to the recorder,
/// which records the events that come after (until the collectors stop) from
/// them. The replay's timeline is the one an interface that saw every event
/// shows, without the mark kept for the session only, and the recording replays
/// to its last event. The session keeps its start, from which the report at
/// exit counts the times of its messages.
#[test]
fn a_kept_recording_goes_on_from_the_interfaces_model_after_it_leaves() {
    let events = events();
    let path = std::env::temp_dir().join(format!("memlive-tui-test-{}-handover.mlvr", std::process::id()));
    let origin = Origin { tool: "test".into(), ..Default::default() };
    let header = Header { version: mlv_format::file::VERSION, origin, target_pid: 7, ..Default::default() };
    let (in_tx, in_rx) = std::sync::mpsc::channel();
    let (to_ui, rx) = mlv_core::pipeline();
    let (keyframes, outside) = std::sync::mpsc::channel();
    // A keyframe every thousand events, so that the interface makes some
    // and the writer some after it.
    let cfg = WriterConfig { keyframe_every_events: 1_000, ..WriterConfig::default() };
    let recorder = Recorder::spawn_live(&path, &header, cfg, in_rx, to_ui, None, outside).unwrap();
    let stats = recorder.stats();
    let player = Player::new(Reader::open_live(&path, recorder.index()).unwrap());
    let info = RecordingInfo { path: path.clone(), stats: stats.clone(), kept: true, limit: None, in_ram: false };
    let (marks, _marks) = std::sync::mpsc::sync_channel(16);
    let mut app = App::new(target()).with_recording(player, info, marks).with_keyframes(keyframes);
    let cut = 12_001;
    let mut sent = 0;
    for batch in events[..cut].chunks(500) {
        in_tx.send(Message::Events(batch.to_vec())).unwrap();
        sent += batch.len() as u64;
        while app.live().events_applied() < sent {
            app.ingest(rx.recv().unwrap());
        }
    }
    let t = app.live().last_ts_ns();
    app.timeline.marks.push(Mark { t, label: "for this session only".into(), own: true, session: true });
    let start = app.timeline.start.expect("the session has started");
    assert!(app.leave());
    app.hand_over(&rx);
    assert_eq!(app.end().start_ns, start, "the report at exit counts its times from the session's start");
    for batch in events[cut..].chunks(500) {
        in_tx.send(Message::Events(batch.to_vec())).unwrap();
    }
    drop(in_tx);
    recorder.finish().unwrap();
    assert_eq!(stats.take_notes(), Vec::<String>::new());

    let mut reader = Reader::open(&path).unwrap();
    assert!(reader.summary().is_some(), "the summary handed over is stored");
    let keyframes = |from: usize, to: usize| {
        reader
            .chunks()
            .iter()
            .filter(|c| c.kind == ChunkKind::Keyframe && (from as u64..to as u64).contains(&c.first_index))
            .count()
    };
    assert!(keyframes(1, cut) >= 10, "the interface's keyframes: {}", keyframes(1, cut));
    let after = keyframes(cut + 1, events.len() + 1);
    assert!(after >= 6, "the writer's own, after the hand-over: {after}");
    let mut live = App::new(target());
    live.ingest(Message::Events(events.clone()));
    let replay = App::new(target()).replaying(Player::new(Reader::open(&path).unwrap()));
    std::fs::remove_file(&path).unwrap();
    same_timeline(&replay.timeline, &live.timeline);
    assert!(replay.timeline.marks.iter().all(|m| m.label.as_ref() != "for this session only"));
    let (shown, expected) = (replay.view().heap().total(), live.live().heap().total());
    assert_eq!((shown.live_bytes, shown.live_count), (expected.live_bytes, expected.live_count));
    assert_eq!(replay.view().events_applied(), events.len() as u64);
}
