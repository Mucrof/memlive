//! Moving through time: replay, live rewind and watching a cell, driven
//! through the keys a user would press.

use std::sync::mpsc;
use std::time::Duration;

use mv_core::vma::classify;
use mv_core::{Body, Counters, Event, Message, Perms, Source, Vma};
use mv_format::{Header, Player, Reader, Writer, WriterConfig};
use mv_tui::history::{Mode, RecordingInfo};
use mv_tui::{App, TargetSummary};
use ratatui::crossterm::event::{KeyCode, KeyEvent};

const SEC: u64 = 1_000_000_000;

fn vma(start: u64, end: u64) -> Vma {
    let perms = Perms::parse("rw-p").unwrap();
    Vma { start, end, perms, offset: 0, dev: (0, 0), inode: 0, name: None, kind: classify(perms, 0, None) }
}

/// Ten seconds: one mapping per second at increasing addresses, plus
/// counters; at second 6 the mapping at 0x30000 is unmapped.
fn session() -> Vec<Event> {
    let mut v = Vec::new();
    for i in 0..10u64 {
        let ts = SEC + i * SEC;
        let start = 0x10000 * (i + 1);
        v.push(Event::new(ts, Source::ProcPoll, Body::Map(vma(start, start + 0x8000))));
        v.push(Event::new(ts, Source::ProcPoll, Body::Counters(Counters { rss: (i + 1) << 20, ..Default::default() })));
        if i == 6 {
            v.push(Event::new(ts + 1, Source::ProcPoll, Body::Unmap { start: 0x30000, len: 0x8000 }));
        }
    }
    v
}

fn key(c: char) -> KeyEvent {
    KeyEvent::from(KeyCode::Char(c))
}

fn temp(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("mviewer-tui-test-{}-{name}.mvr", std::process::id()))
}

fn record(path: &std::path::Path, events: &[Event]) {
    let mut w = Writer::create(path, &Header { version: 1, ..Default::default() }, WriterConfig::default()).unwrap();
    for e in events {
        w.push(e.clone()).unwrap();
    }
    w.finish().unwrap();
}

#[test]
fn replay_starts_at_the_end_and_moves_through_time() {
    let path = temp("replay");
    record(&path, &session());
    let mut app = App::new(TargetSummary::default()).replaying(Player::new(Reader::open(&path).unwrap()));
    assert_eq!(app.view().vma_count(), 9, "final state: ten mapped, one unmapped");
    assert_eq!(app.timeline.samples.len(), 10, "the timeline is built from the whole file");
    app.handle_key(key('^'));
    assert_eq!(app.view().vma_count(), 0, "start of the recording");
    // The start is the first event (second 1). Four seconds of playback at
    // 1x reach second 5, which includes the mapping created exactly then.
    app.handle_key(key(' '));
    for _ in 0..40 {
        app.tick(Duration::from_millis(100));
    }
    assert_eq!(app.view().vma_count(), 5);
    app.handle_key(key('<'));
    assert_eq!(app.view().vma_count(), 4, "one second back");
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn playback_stops_when_the_watched_cell_changes() {
    let path = temp("watch");
    record(&path, &session());
    let mut app = App::new(TargetSummary::default()).replaying(Player::new(Reader::open(&path).unwrap()));
    app.grid.fit = false;
    app.grid.bytes_per_cell = 4096;
    app.prepare_grid(16, 20);
    app.handle_key(key('^'));
    app.jump_to(0x30000);
    app.handle_key(key('w'));
    app.handle_key(key(' '));
    for _ in 0..200 {
        app.tick(Duration::from_millis(100));
        if matches!(app.mode, Mode::History { playing: false, .. }) {
            break;
        }
    }
    // First stop: the mapping at 0x30000 appears (second 3).
    assert!(app.view().vma_at(0x30000).is_some());
    assert_eq!(app.watch.as_ref().unwrap().hits, 1);
    app.handle_key(key(' '));
    for _ in 0..200 {
        app.tick(Duration::from_millis(100));
        if matches!(app.mode, Mode::History { playing: false, .. }) {
            break;
        }
    }
    // Second stop: it is unmapped again (second 7).
    assert!(app.view().vma_at(0x30000).is_none());
    assert_eq!(app.watch.as_ref().unwrap().hits, 2);
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn live_sessions_pause_rewind_and_return() {
    let path = temp("live");
    let events = session();
    let cfg = WriterConfig { flush_every: Duration::ZERO, ..Default::default() };
    let mut writer = Writer::create(&path, &Header { version: 1, ..Default::default() }, cfg).unwrap();
    let player = Player::new(Reader::open_live(&path, writer.index()).unwrap());
    let info = RecordingInfo { path: path.clone(), stats: Default::default(), kept: false };
    let (tx, _rx) = mpsc::channel();
    let mut app = App::new(TargetSummary::default()).with_recording(player, info, tx);
    // The recorder writes each event and the viewer receives it.
    for e in &events {
        writer.push(e.clone()).unwrap();
        app.ingest(Message::Events(vec![e.clone()]));
    }
    writer.tick().unwrap();
    assert!(app.following());
    app.handle_key(key(' '));
    assert!(!app.following(), "paused in the past");
    assert_eq!(app.view().vma_count(), 9);
    for _ in 0..5 {
        app.handle_key(key('<'));
    }
    assert_eq!(app.view().vma_count(), 5, "five seconds back, before the unmap");
    // The present keeps changing meanwhile.
    let late = Event::new(20 * SEC, Source::ProcPoll, Body::Map(vma(0x900000, 0x908000)));
    writer.push(late.clone()).unwrap();
    app.ingest(Message::Events(vec![late]));
    assert_eq!(app.view().vma_count(), 5, "the past does not move");
    app.handle_key(key('$'));
    assert!(app.following());
    assert_eq!(app.view().vma_count(), 10);
    writer.finish().unwrap();
    std::fs::remove_file(&path).unwrap();
}

fn screen(app: &mut App) -> String {
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    let mut term = Terminal::new(TestBackend::new(140, 40)).unwrap();
    term.draw(|f| mv_tui::ui::draw(f, app)).unwrap();
    let buf = term.backend().buffer().clone();
    (0..buf.area.height)
        .map(|y| (0..buf.area.width).map(|x| buf[(x, y)].symbol().to_string()).collect::<String>() + "\n")
        .collect()
}

/// Regression test: while paused, nothing on screen may change, however
/// much the present changes underneath. (The grid used to draw the contents
/// of its cells from the live model, and the timeline kept growing.)
#[test]
fn a_paused_screen_does_not_change_while_the_present_does() {
    use mv_core::pages::{PageFlags, PageRun};
    let path = temp("frozen");
    let cfg = WriterConfig { flush_every: Duration::ZERO, ..Default::default() };
    let mut writer = Writer::create(&path, &Header { version: 1, ..Default::default() }, cfg).unwrap();
    let player = Player::new(Reader::open_live(&path, writer.index()).unwrap());
    let info = RecordingInfo { path: path.clone(), stats: Default::default(), kept: false };
    let (tx, _rx) = mpsc::channel();
    let mut app = App::new(TargetSummary::default()).with_recording(player, info, tx);
    let mut feed = |app: &mut App, e: Event| {
        writer.push(e.clone()).unwrap();
        writer.tick().unwrap();
        app.ingest(Message::Events(vec![e]));
    };
    for e in session() {
        feed(&mut app, e);
    }
    app.handle_key(key(' '));
    assert_eq!(app.view().vma_count(), 9, "paused on the latest recorded state");
    let before = screen(&mut app);
    // The present moves on: the mappings grow, pages become resident,
    // RSS rises, and time passes.
    for i in 0..10u64 {
        let ts = 12 * SEC + i * SEC;
        let start = 0x10000 * (i + 1);
        feed(&mut app, Event::new(ts, Source::ProcPoll, Body::Map(vma(start, start + 0x10000))));
        let runs = vec![PageRun { start, end: start + 0x10000, flags: PageFlags(PageFlags::PRESENT) }];
        feed(&mut app, Event::new(ts, Source::PageScan, Body::PageRuns { start, end: start + 0x10000, runs }));
        feed(
            &mut app,
            Event::new(ts, Source::ProcPoll, Body::Counters(Counters { rss: 50 << 20, ..Default::default() })),
        );
    }
    let after = screen(&mut app);
    assert_eq!(before, after, "the paused screen changed");
    // Back in the present, the new state is shown.
    app.handle_key(key('$'));
    assert_ne!(screen(&mut app), after);
    std::fs::remove_file(&path).unwrap();
}
