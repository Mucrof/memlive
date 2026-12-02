//! A recording that is kept ends with the summary of its timeline, and a replay
//! of it starts from that summary, which holds what the live interface showed
//! of the same events.

use mv_core::{Body, Counters, Event, Message, Perms, Source, Vma, VmaKind};
use mv_format::{Header, Player, Reader, Writer, WriterConfig};
use mv_tui::{App, TargetSummary};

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
                stack: mv_core::heap::NO_STACK,
            },
            _ if i % 500 == 4 => Body::Mark { label: format!("phase {}", i / 500).into() },
            _ => Body::Counters(Counters { rss: 1 << 20 | i, ..Counters::default() }),
        };
        out.push(Event { tid: 1 + (i % 3) as u32, ..Event::new(ts, Source::Agent, body) });
    }
    out
}

#[test]
fn a_replay_starts_from_the_summary_of_what_was_shown_live() {
    let events = events();
    let path = std::env::temp_dir().join(format!("mviewer-tui-test-{}-summary.mvr", std::process::id()));
    let header = Header { version: mv_format::file::VERSION, tool: "test".into(), target_pid: 7, ..Default::default() };
    let cfg = WriterConfig { summarizer: Some(mv_tui::history::summarizer), ..WriterConfig::default() };
    let mut w = Writer::create(&path, &header, cfg).unwrap();
    for e in &events {
        w.push(e.clone()).unwrap();
    }
    w.finish().unwrap();

    let mut live = App::new(target());
    live.ingest(Message::Events(events));
    let replay = App::new(target()).replaying(Player::new(Reader::open(&path).unwrap()));
    std::fs::remove_file(&path).unwrap();
    // Field by field: the threads are in a hash map, whose order differs
    // from one map to the next.
    let (r, l) = (&replay.timeline, &live.timeline);
    assert!(!r.marks.is_empty() && !r.heap.is_empty() && !r.threads.is_empty());
    assert_eq!((&r.events, &r.rss, &r.heap, r.bucket_ns), (&l.events, &l.rss, &l.heap, l.bucket_ns));
    assert_eq!(
        (&r.marks, &r.execs, r.start, r.end, r.next_sample_ns),
        (&l.marks, &l.execs, l.start, l.end, l.next_sample_ns)
    );
    let threads = |t: &mv_tui::history::Timeline| {
        let mut v: Vec<(u32, Points)> = t.threads.iter().map(|(&k, s)| (k, s.points.clone())).collect();
        v.sort_unstable_by_key(|(k, _)| *k);
        v
    };
    assert_eq!(threads(r), threads(l), "the replay's threads are the live ones");
}
