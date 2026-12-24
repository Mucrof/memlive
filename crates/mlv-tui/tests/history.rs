//! Moving through time: replay, live rewind and watching a cell, driven
//! through the keys a user would press.

use std::sync::mpsc;
use std::time::{Duration, Instant};

use mlv_core::vma::classify;
use mlv_core::{Body, Counters, Event, Message, Perms, Source, Vma};
use mlv_format::{ChunkKind, Header, Player, Reader, SummarizerFactory, Writer, WriterConfig};
use mlv_tui::app::{LandedOn, Tab};
use mlv_tui::history::{BufferLimit, LimitBy, Mode, RecordingInfo};
use mlv_tui::palette::ColorMode;
use mlv_tui::{App, TargetSummary};
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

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
        v.push(Event::new(ts, Source::ProcPoll, Body::map(vma(start, start + 0x8000))));
        v.push(Event::new(
            ts,
            Source::ProcPoll,
            Body::Counters(Box::new(Counters { rss: (i + 1) << 20, ..Default::default() })),
        ));
        if i == 6 {
            v.push(Event::new(ts + 1, Source::ProcPoll, Body::unmap(0x30000, 0x8000)));
        }
    }
    v
}

fn key(c: char) -> KeyEvent {
    KeyEvent::from(KeyCode::Char(c))
}

fn temp(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("memlive-tui-test-{}-{name}.mlvr", std::process::id()))
}

fn record(path: &std::path::Path, events: &[Event]) {
    let mut w = Writer::create(path, &Header { version: 1, ..Default::default() }, WriterConfig::default()).unwrap();
    for e in events {
        w.push(e.clone()).unwrap();
    }
    w.finish().unwrap();
}

/// Memory without a block may be in use where a recording left blocks out: the Heap
/// tab does not call it free, and says why.
#[test]
fn a_recording_without_some_blocks_calls_no_memory_free() {
    let path = temp("filtered");
    let header = Header { version: 1, filter: Some("blocks of at least 600 B".into()), ..Default::default() };
    let mut w = Writer::create(&path, &header, WriterConfig::default()).unwrap();
    let perms = Perms::parse("rw-p").unwrap();
    let (kind, name) = (classify(perms, 0, Some("[heap]")), Some("[heap]".into()));
    let heap = Vma { start: 0x10000, end: 0x20000, perms, offset: 0, dev: (0, 0), inode: 0, name, kind };
    let by = |ts_ns, body| Event { ts_ns, tid: 7, src: Source::Agent, body };
    for event in [
        by(SEC, Body::HeapTraced { from_start: true }),
        by(SEC, Body::map(heap)),
        by(2 * SEC, Body::Alloc { addr: 0x10010, size: 0x2000, stack: 1 }),
        by(3 * SEC, Body::Free { addr: 0x10010, size: None, stack: 1 }),
    ] {
        w.push(event).unwrap();
    }
    w.finish().unwrap();
    let mut app = App::new(TargetSummary::default()).replaying(Player::new(Reader::open(&path).unwrap()));
    app.tab = Tab::Heap;
    let words = |app: &mut App| screen(app).split_whitespace().collect::<Vec<_>>().join(" ");
    let kept = "The recording only keeps blocks of at least 600 B.";
    let end = words(&mut app);
    let start = "malloc has 64K from the system. memlive does not know how much of it is in use. ";
    assert!(end.contains(&format!("{start}{kept}")), "{end}");
    let no_walks = "The recording has no heap walks, because it leaves blocks out.";
    assert!(end.contains(no_walks), "{end}");
    app.tab = Tab::Help;
    let help = words(&mut app);
    assert!(help.contains("heap walk none. The recording leaves blocks out, so it has no heap walks"), "{help}");
    app.tab = Tab::Heap;
    app.handle_key(key('^'));
    app.handle_key(key('>'));
    let then = words(&mut app);
    let start = "malloc has 64K from the system: 8K in use, and 56.0K that may be in use or free. ";
    assert!(then.contains(&format!("{start}{kept}")), "{then}");
    std::fs::remove_file(&path).unwrap();
}

/// So it is where memlive was told to leave out small blocks. The recording says it at
/// each moment, and has the heap walks.
#[test]
fn without_the_small_blocks_no_memory_is_called_free() {
    let path = temp("min-alloc");
    let perms = Perms::parse("rw-p").unwrap();
    let (kind, name) = (classify(perms, 0, Some("[heap]")), Some("[heap]".into()));
    let heap = Vma { start: 0x10000, end: 0x20000, perms, offset: 0, dev: (0, 0), inode: 0, name, kind };
    let by = |ts_ns, body| Event { ts_ns, tid: 7, src: Source::Ebpf, body };
    record(
        &path,
        &[
            by(SEC, Body::HeapTraced { from_start: true }),
            by(SEC, Body::SmallBlocksLeftOut { min_size: 4096 }),
            by(SEC, Body::map(heap)),
            by(2 * SEC, Body::Alloc { addr: 0x10010, size: 0x2000, stack: 1 }),
            by(3 * SEC, Body::Free { addr: 0x10010, size: None, stack: 1 }),
        ],
    );
    let mut app = App::new(TargetSummary::default()).replaying(Player::new(Reader::open(&path).unwrap()));
    let words = |app: &mut App| screen(app).split_whitespace().collect::<Vec<_>>().join(" ");
    let left_out = "--min-alloc leaves out blocks smaller than 4 KiB";
    app.tab = Tab::Heap;
    let end = words(&mut app);
    let start = "malloc has 64K from the system. memlive does not know how much of it is in use. ";
    assert!(end.contains(&format!("{start}{left_out}.")), "{end}");
    app.tab = Tab::Help;
    let help = words(&mut app);
    assert!(help.contains(&format!("but not all of them: {left_out}")), "{help}");
    app.tab = Tab::Events;
    let events = words(&mut app);
    assert!(events.contains(&format!("heap {left_out}")), "{events}");
    (app.grid.fit, app.grid.bytes_per_cell) = (false, 4096);
    app.jump_to(0x10000);
    let map = words(&mut app);
    assert!(map.contains("╱╱ heap that may be in use") && !map.contains("before tracing"), "{map}");
    app.tab = Tab::Heap;
    app.handle_key(key('^'));
    app.handle_key(key('>'));
    let then = words(&mut app);
    let start = "malloc has 64K from the system: 8K in use, and 56.0K that may be in use or free. Only a heap walk \
                 tells how much of that malloc_trim(0) would give back. ";
    assert!(then.contains(&format!("{start}{left_out}.")), "{then}");
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn replay_starts_at_the_end_and_moves_through_time() {
    let path = temp("replay");
    record(&path, &session());
    let mut app = App::new(TargetSummary::default()).replaying(Player::new(Reader::open(&path).unwrap()));
    assert_eq!(app.view().vma_count(), 9, "final state: ten mapped, one unmapped");
    let rss_read = app.timeline.rss.iter().filter(|e| !e.is_empty()).count();
    assert_eq!(rss_read, 10, "the timeline is built from the whole file");
    app.handle_key(key('^'));
    assert_eq!(app.view().vma_count(), 1, "the start, once memlive had looked at the program");
    // That is at second 1. Four seconds of playback at 1x reach second 5, which
    // includes the mapping created exactly then.
    app.handle_key(key(' '));
    for _ in 0..40 {
        app.tick(Duration::from_millis(100));
    }
    assert_eq!(app.view().vma_count(), 5);
    app.handle_key(key('<'));
    assert_eq!(app.view().vma_count(), 4, "one second back");
    std::fs::remove_file(&path).unwrap();
}

/// `,` and `.` go from one thing that the program did to the next, past what
/// memlive measured in between, and say what was undone or done: with the size
/// that the program asked for, and with names that came after the call stack.
#[test]
fn a_step_says_what_the_program_did() {
    let path = temp("steps");
    let at = |ms: u64| SEC + ms * 1_000_000;
    let by = |ms: u64, body| Event { ts_ns: at(ms), tid: 7, src: Source::Agent, body };
    let measured = |ms: u64| Event::new(at(ms), Source::ProcPoll, Body::Counters(Box::default()));
    let mapped = |start: u64| Event::new(at(2), Source::ProcPoll, Body::map(vma(start, start + 0x8000)));
    let events = vec![
        by(0, Body::HeapTraced { from_start: true }),
        by(0, Body::ThreadStart { tid: 7, name: "steps".into() }),
        measured(1),
        mapped(0x10000),
        mapped(0x40000),
        measured(10),
        by(20, Body::Stack { id: 1, frames: vec![0x11000, 0x12000], cut: false }),
        by(20, Body::StackNames { id: 1, names: vec!["make_node".into(), "main".into()] }),
        by(30, Body::Alloc { addr: 0x10100, size: 48, stack: 1 }),
        measured(40),
        by(50, Body::Free { addr: 0x10100, size: Some(56), stack: 1 }),
        measured(60),
        by(70, Body::ThreadExit { tid: 7 }),
        measured(80),
    ];
    record(&path, &events);
    let mut app = App::new(TargetSummary::default()).replaying(Player::new(Reader::open(&path).unwrap()));
    let said = |app: &mut App, c: char| {
        app.handle_key(key(c));
        app.status().unwrap_or_default().to_string()
    };
    let allocated = "thread 7 (steps) allocated 48 bytes at 0x10100 in make_node";
    let freed = "thread 7 (steps) freed 48 bytes at 0x10100 in make_node. It was allocated in make_node";
    assert_eq!(said(&mut app, ','), "before event 13: thread 7 (steps) ended");
    assert_eq!(said(&mut app, ','), format!("before event 11: {freed}"));
    assert_eq!(app.view().heap().len(), 1, "the block is live again");
    assert_eq!(said(&mut app, ','), format!("before event 9: {allocated}"));
    assert_eq!(app.view().heap().len(), 0);
    let start = "this is the start of the recording. Nothing is known from before it";
    assert_eq!(said(&mut app, ','), start);
    assert_eq!(app.view().vma_count(), 2, "a moment without the program is not shown");
    assert_eq!(said(&mut app, '.'), format!("after event 9: {allocated}"));
    assert_eq!(said(&mut app, '.'), format!("after event 11: {freed}"));
    assert_eq!(app.view().heap().len(), 0);
    assert_eq!(said(&mut app, '.'), "after event 13: thread 7 (steps) ended");
    let end = "this is the end of the recording. Nothing happened after it";
    assert_eq!([said(&mut app, '.'), said(&mut app, '.')], [end, end]);
    assert_eq!(app.playhead(), at(80));
    assert_eq!(said(&mut app, '^'), "", "it said so of the moment before");
    std::fs::remove_file(&path).unwrap();
}

/// A recording that lacks events says so wherever the replay stands: at their
/// place in the log, in the header until the next snapshot, which was made with
/// them, and at the recording's end in what was lost.
#[test]
fn a_damaged_recording_says_what_it_lacks() {
    let path = temp("damaged");
    let cfg = WriterConfig {
        keyframe_every: Duration::MAX,
        keyframe_every_events: 8,
        chunk_events: 4,
        flush_every: Duration::MAX,
        ..Default::default()
    };
    let mut w = Writer::create(&path, &Header { version: 1, ..Default::default() }, cfg).unwrap();
    session().into_iter().for_each(|e| w.push(e).unwrap());
    w.finish().unwrap();
    let chunks = Reader::open(&path).unwrap().chunks();
    let damaged = chunks.iter().find(|c| c.kind == ChunkKind::Events && c.first_index == 9).unwrap();
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[damaged.end() as usize - 1] ^= 1;
    bytes.truncate(chunks.last().unwrap().end() as usize);
    std::fs::write(&path, bytes).unwrap();
    let reader = Reader::open(&path).unwrap();
    let gaps: Vec<_> = reader.gaps().copied().collect();
    assert_eq!((gaps.len(), gaps[0].events), (1, 4));
    let incomplete = gaps[0].from_ns..gaps[0].right_ns.unwrap();
    assert!(incomplete.end - incomplete.start >= 3 * SEC, "{incomplete:?}");
    let mut app = App::new(TargetSummary::default()).replaying(Player::new(reader));
    let at = |ts: u64| format!("+{:.1}s", (ts - SEC) as f64 / 1e9);
    let (from, until, right) = (at(incomplete.start), at(gaps[0].until_ns), at(incomplete.end));
    app.tab = Tab::Help;
    let shown = screen(&mut app).replace('│', " ").split_whitespace().collect::<Vec<_>>().join(" ");
    let told = format!(
        "losses 4 events missing, because the recording is damaged there ({from} to {until}; memlive knows the state \
         again from {right} on)"
    );
    assert!(shown.contains(&told), "{told}: {shown}");
    assert!(shown.contains(&format!("{from} the recording: 4 events are missing in the next ")), "{shown}");
    app.tab = Tab::Events;
    assert!(screen(&mut app).contains("LOST   4 events missing until "), "{}", screen(&mut app));
    for t in (1..=10).rev().map(|s| s * SEC) {
        let shown = screen(&mut app);
        assert_eq!(shown.contains(" INCOMPLETE: 4 events missing "), incomplete.contains(&t), "{t}: {shown}");
        app.handle_key(key('<'));
    }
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
    let info = RecordingInfo { path: path.clone(), stats: Default::default(), kept: false, limit: None, in_ram: false };
    let (tx, _rx) = mpsc::sync_channel(16);
    let mut app = App::new(TargetSummary::default()).with_recording(player, info, tx);
    // The recorder writes each event and the viewer receives it.
    for e in &events {
        writer.push(e.clone()).unwrap();
        app.ingest(Message::Events(vec![e.clone()]));
    }
    writer.tick().unwrap();
    // A pause shows what the writer's thread has written. `tick` waits only
    // for the events it hands over itself, and a push that wrote a keyframe
    // has handed its events over already: without the wait, a pause on a
    // busy machine can miss the last chunk.
    writer.sync().unwrap();
    assert!(app.following());
    app.handle_key(key(' '));
    assert!(!app.following(), "paused in the past");
    assert_eq!(app.view().vma_count(), 9);
    for _ in 0..5 {
        app.handle_key(key('<'));
    }
    assert_eq!(app.view().vma_count(), 5, "five seconds back, before the unmap");
    // The present keeps changing meanwhile.
    let late = Event::new(20 * SEC, Source::ProcPoll, Body::map(vma(0x900000, 0x908000)));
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
    term.draw(|f| mlv_tui::ui::draw(f, app)).unwrap();
    let buf = term.backend().buffer().clone();
    (0..buf.area.height)
        .map(|y| (0..buf.area.width).map(|x| buf[(x, y)].symbol().to_string()).collect::<String>() + "\n")
        .collect()
}

/// The screen split into what tells the time (the header line, which
/// repeats where the view stands, and the timeline panel) and everything
/// else.
fn split_screen(screen: &str) -> (String, String) {
    let lines: Vec<&str> = screen.lines().collect();
    let top = lines.iter().position(|l| l.contains(" timeline · ")).expect("a timeline panel");
    // The panel is its title line, its curves and marks, and its bottom
    // border, which names the curves and their peaks.
    let end = top + lines[top..].iter().position(|l| l.starts_with('└')).expect("the panel's bottom border") + 1;
    let time = [&lines[..1], &lines[top..end]].concat().join("\n");
    let rest = [&lines[1..top], &lines[end..]].concat().join("\n");
    (time, rest)
}

/// Column of the playhead triangle in the timeline panel.
fn playhead_column(panel: &str) -> Option<usize> {
    panel.lines().find_map(|l| l.chars().position(|c| c == '▲'))
}

/// A live session fed with the ten-second session, through a live recording.
fn live_app() -> (App, Writer, std::path::PathBuf) {
    live_app_named("first")
}

fn live_app_named(name: &str) -> (App, Writer, std::path::PathBuf) {
    let path = temp(&format!("live-app-{name}-{:?}", std::thread::current().id()));
    let cfg = WriterConfig { flush_every: Duration::ZERO, ..Default::default() };
    let writer = Writer::create(&path, &Header { version: 1, ..Default::default() }, cfg).unwrap();
    let player = Player::new(Reader::open_live(&path, writer.index()).unwrap());
    let info = RecordingInfo { path: path.clone(), stats: Default::default(), kept: false, limit: None, in_ram: false };
    let (tx, _rx) = mpsc::sync_channel(16);
    let app = App::new(TargetSummary::default()).with_recording(player, info, tx);
    (app, writer, path)
}

/// Paused right after a new call path appeared, the view has no names for it.
/// They come while it stays paused, and then the view has them, at that moment
/// and at every other, with a recording and without one.
#[test]
fn a_paused_view_takes_the_names_that_come_later() {
    let site = |app: &App| mlv_tui::heapview::site_name(app.view().heap(), 5);
    let at = |ms: u64, body| Event::new(SEC + ms * 1_000_000, Source::Agent, body);
    let names = at(50, Body::StackNames { id: 5, names: vec!["malloc".into(), "make_node".into()] });
    let before = [
        at(0, Body::HeapTraced { from_start: true }),
        at(10, Body::Stack { id: 5, frames: vec![0x10, 0x20], cut: false }),
        at(10, Body::Alloc { addr: 0x1000, size: 64, stack: 5 }),
        at(20, Body::Alloc { addr: 0x2000, size: 64, stack: 5 }),
    ];
    let (mut recorded, mut writer, path) = live_app_named("late-names");
    for e in &before {
        writer.push(e.clone()).unwrap();
        recorded.ingest(Message::Events(vec![e.clone()]));
    }
    writer.tick().unwrap();
    writer.sync().unwrap();
    let mut unrecorded = App::new(TargetSummary::default());
    unrecorded.ingest(Message::Events(before.to_vec()));
    for app in [&mut recorded, &mut unrecorded] {
        app.handle_key(key(' '));
        assert!(!app.following());
        assert_eq!(site(app), "(stack #5, looking up names…)");
        let drawn = app.shown_key();
        app.ingest(Message::Events(vec![names.clone()]));
        assert_eq!(site(app), "make_node");
        assert_ne!(app.shown_key(), drawn, "a frame is due");
    }
    // Only the recording has other moments, and none of them has the names.
    for back in 1..=2 {
        recorded.handle_key(key(','));
        assert_eq!(recorded.player.as_ref().unwrap().position(), 4 - back);
    }
    recorded.handle_key(key('.'));
    assert_eq!(recorded.player.as_ref().unwrap().position(), 3);
    assert_eq!(site(&recorded), "make_node");
    drop(writer);
    std::fs::remove_file(&path).unwrap();
}

/// The timeline's title says at every width that a recording the user asked
/// for runs. Its name and its size stand there where they fit whole.
#[test]
fn the_timeline_says_rec_at_every_width() {
    let path = temp(&format!("kept-{:?}", std::thread::current().id()));
    let cfg = WriterConfig { flush_every: Duration::ZERO, ..Default::default() };
    let writer = Writer::create(&path, &Header { version: 1, ..Default::default() }, cfg).unwrap();
    let player = Player::new(Reader::open_live(&path, writer.index()).unwrap());
    let info = RecordingInfo { path: path.clone(), stats: Default::default(), kept: true, limit: None, in_ram: false };
    let (tx, _rx) = mpsc::sync_channel(16);
    let mut app = App::new(TargetSummary::default()).with_recording(player, info, tx);
    let named = format!(" · REC {} 0B ", path.file_name().unwrap().to_string_lossy());
    let mut widths_named = Vec::new();
    for w in 45..=160 {
        let mut term = ratatui::Terminal::new(ratatui::backend::TestBackend::new(w, 30)).unwrap();
        term.draw(|f| mlv_tui::ui::draw(f, &mut app)).unwrap();
        let buf = term.backend().buffer();
        let rows = (0..buf.area.height).map(|y| (0..w).map(|x| buf[(x, y)].symbol()).collect::<String>());
        let title = rows.into_iter().find(|r| r.starts_with("┌ timeline ")).expect("the timeline's title");
        if title.contains(&named) {
            widths_named.push(w);
        } else {
            assert!(title.contains(" · REC ") && !title.contains("REC memlive"), "at {w} columns: {title}");
        }
    }
    assert!(!widths_named.contains(&80) && widths_named.ends_with(&[159, 160]), "{widths_named:?}");
    drop(writer);
    std::fs::remove_file(&path).unwrap();
}

/// Help says how large the rewind buffer may grow, and what set that: here its
/// share, with the buffers of other processes, of an eighth of the memory
/// available.
#[test]
fn help_says_what_bounds_the_rewind_buffer() {
    let path = temp(&format!("bounded-{:?}", std::thread::current().id()));
    let cfg = WriterConfig { flush_every: Duration::ZERO, ..Default::default() };
    let writer = Writer::create(&path, &Header { version: 1, ..Default::default() }, cfg).unwrap();
    let player = Player::new(Reader::open_live(&path, writer.index()).unwrap());
    let limit = BufferLimit { bytes: 96 << 20, by: LimitBy::Memory { shared: true } };
    let info =
        RecordingInfo { path: path.clone(), stats: Default::default(), kept: false, limit: Some(limit), in_ram: true };
    let (tx, _rx) = mpsc::sync_channel(16);
    let mut app = App::new(TargetSummary::default()).with_recording(player, info, tx);
    app.handle_key(key('7'));
    let shown = screen(&mut app).replace('│', " ").split_whitespace().collect::<Vec<_>>().join(" ");
    let dir = path.parent().unwrap().display();
    let said =
        format!("rewind buffer 0B of at most 96M (its share of an eighth of the available memory), in RAM ({dir})");
    assert!(shown.contains(&said), "{said}: {shown}");
    drop(writer);
    std::fs::remove_file(&path).unwrap();
}

/// Records `e` and has the viewer receive it, once the writer's thread has
/// written it, so that a pause shows it (see `writer.sync()` in
/// `live_sessions_pause_rewind_and_return`).
fn feed(app: &mut App, writer: &mut Writer, e: Event) {
    writer.push(e.clone()).unwrap();
    writer.tick().unwrap();
    writer.sync().unwrap();
    app.ingest(Message::Events(vec![e]));
}

/// The names of a stack can take a while to find, and come when the heap has
/// grown since. Each size is shown from when the heap had it: in the interface,
/// in the curve that a recording keeps, and in a replay that draws it from the
/// events.
#[test]
fn the_heaps_curve_shows_no_size_before_the_heap_had_it() {
    const MS: u64 = 1_000_000;
    let ebpf = |ms, body| Event::new(ms * MS, Source::Ebpf, body);
    let events = [
        ebpf(1, Body::HeapTraced { from_start: true }),
        ebpf(2, Body::Alloc { addr: 0x1000, size: 10, stack: 1 }),
        ebpf(55, Body::Alloc { addr: 0x2000, size: 900, stack: 1 }),
        ebpf(3, Body::StackNames { id: 1, names: vec!["load".into()] }),
    ];
    let sizes = |app: &App| -> Vec<u64> { app.timeline.heap.iter().filter(|e| !e.is_empty()).map(|e| e.max).collect() };
    let (mut live, mut writer, path) = live_app_named("late-names");
    for e in &events {
        feed(&mut live, &mut writer, e.clone());
    }
    assert_eq!(sizes(&live), [10, 910], "live");
    drop(writer);
    std::fs::remove_file(&path).unwrap();
    for (what, summarizer) in [("kept", Some(mlv_tui::history::summarizer as SummarizerFactory)), ("read", None)] {
        let path = temp(&format!("late-names-{what}"));
        let cfg = WriterConfig { summarizer, ..Default::default() };
        let mut writer = Writer::create(&path, &Header { version: 1, ..Default::default() }, cfg).unwrap();
        for e in &events {
            writer.push(e.clone()).unwrap();
        }
        writer.finish().unwrap();
        let mut app = App::new(TargetSummary::default()).replaying(Player::new(Reader::open(&path).unwrap()));
        assert_eq!(app.tick_at(Instant::now()).is_none(), summarizer.is_some(), "drawn at once from the curve kept");
        while app.tick_at(Instant::now()).is_some() {
            app.tick(Duration::from_millis(1));
        }
        assert_eq!(sizes(&app), [10, 910], "{what}");
        std::fs::remove_file(&path).unwrap();
    }
}

/// Regression test: while paused, the map and everything outside the
/// timeline stay exactly as they were, however much the present changes
/// underneath: the grid must not draw the contents of its cells from the
/// live model. The timeline, on the contrary, keeps growing towards the present,
/// and says how far behind it the view is.
#[test]
fn a_paused_screen_does_not_change_while_the_present_does() {
    use mlv_core::pages::{PageFlags, PageRun};
    let (mut app, mut writer, path) = live_app();
    for e in session() {
        feed(&mut app, &mut writer, e);
    }
    app.handle_key(key(' '));
    assert_eq!(app.view().vma_count(), 9, "paused on the latest recorded state");
    let (panel_before, before) = split_screen(&screen(&mut app));
    assert!(panel_before.contains("PAST −0.0s behind live"), "{panel_before}");
    // The present moves on: the mappings grow, pages become resident,
    // RSS rises, and time passes.
    for i in 0..10u64 {
        let ts = 12 * SEC + i * SEC;
        let start = 0x10000 * (i + 1);
        feed(&mut app, &mut writer, Event::new(ts, Source::ProcPoll, Body::map(vma(start, start + 0x10000))));
        let runs = vec![PageRun { start, end: start + 0x10000, flags: PageFlags(PageFlags::PRESENT) }];
        feed(
            &mut app,
            &mut writer,
            Event::new(ts, Source::PageScan, Body::PageRuns { start, end: start + 0x10000, runs }),
        );
        let rss = Counters { rss: 50 << 20, ..Default::default() };
        feed(&mut app, &mut writer, Event::new(ts, Source::ProcPoll, Body::Counters(Box::new(rss))));
    }
    let (panel_after, after) = split_screen(&screen(&mut app));
    assert_eq!(before, after, "the paused map changed");
    // The session started at second 1 and the present is now second 21;
    // the view still stands at second 10.
    assert!(panel_after.contains("PAST −11.0s behind live"), "{panel_after}");
    assert!(panel_after.contains("session 20.0s"), "{panel_after}");
    // The playhead stays at second 10, which is now about halfway along.
    let (b, a) = (playhead_column(&panel_before).unwrap(), playhead_column(&panel_after).unwrap());
    assert!(a < b * 3 / 4, "the playhead moves left as the timeline grows: {b} -> {a}");
    // Back in the present, the new state is shown.
    app.handle_key(key('$'));
    assert_ne!(split_screen(&screen(&mut app)).1, after);
    writer.finish().unwrap();
    std::fs::remove_file(&path).unwrap();
}

/// With `T`, a paused timeline holds still too: what the panel and the
/// header say stays as it was while the present moves on, and grows again
/// once `T` lets it. The default stays as the previous test says.
#[test]
fn t_holds_the_timeline_still_while_paused() {
    let (mut app, mut writer, path) = live_app();
    for e in session() {
        feed(&mut app, &mut writer, e);
    }
    app.handle_key(key(' '));
    app.handle_key(key('T'));
    let (panel_before, _) = split_screen(&screen(&mut app));
    assert!(panel_before.contains("timeline held (T)"), "{panel_before}");
    for i in 0..10u64 {
        let ts = 12 * SEC + i * SEC;
        let rss = Counters { rss: (50 + i) << 20, ..Default::default() };
        feed(&mut app, &mut writer, Event::new(ts, Source::ProcPoll, Body::Counters(Box::new(rss))));
    }
    let (panel_after, _) = split_screen(&screen(&mut app));
    assert_eq!(panel_before, panel_after, "the held timeline moved");
    // Let it grow: it reaches the present, and says how far behind it is.
    app.handle_key(key('T'));
    let (grown, _) = split_screen(&screen(&mut app));
    assert!(grown.contains("PAST −11.0s behind live") && grown.contains("session 20.0s"), "{grown}");
    // Held again, then live: following the present, nothing is held.
    app.handle_key(key('T'));
    app.handle_key(key('$'));
    assert!(!app.timeline_held());
    let (live, _) = split_screen(&screen(&mut app));
    assert!(live.contains("LIVE"), "{live}");
    writer.finish().unwrap();
    std::fs::remove_file(&path).unwrap();
}

/// The playhead is visible from the start, at the right end of the timeline
/// while following the present, with no label drawn over it.
#[test]
fn the_playhead_is_visible_while_following_the_present() {
    let (mut app, mut writer, path) = live_app();
    for e in session() {
        feed(&mut app, &mut writer, e);
    }
    let (panel, _) = split_screen(&screen(&mut app));
    let width = panel.lines().next().unwrap().chars().count();
    let col = playhead_column(&panel).expect("the playhead is drawn");
    assert!(col + 3 >= width, "at the right end: column {col} of {width}\n{panel}");
    assert!(panel.contains("peak RSS "), "{panel}");
    writer.finish().unwrap();
    std::fs::remove_file(&path).unwrap();
}

/// How long a frame drawn since `before` waits for the next, which it asked for at
/// `at`: at least and at most, as a slow machine takes a while to draw one.
fn until(at: Option<Instant>, before: Instant) -> Option<(Duration, Duration)> {
    at.map(|at| (at.saturating_duration_since(Instant::now()), at.saturating_duration_since(before)))
}

/// Session time follows the clock, not only the events: a quiet target sends
/// no events for a while, and the time shown must not stop meanwhile. While
/// it moves it is shown in whole seconds, and each frame asks for the next
/// one as the next second begins; once the target has exited it stops, in
/// tenths, and asks for none.
#[test]
fn session_time_keeps_running_while_no_events_arrive() {
    use std::cell::Cell;
    use std::rc::Rc;
    let now = Rc::new(Cell::new(0u64));
    let clock = now.clone();
    let mut app = App::new(TargetSummary::default()).with_clock(move || clock.get());
    now.set(SEC);
    app.ingest(Message::Events(vec![Event::new(SEC, Source::ProcPoll, Body::map(vma(0x10000, 0x18000)))]));
    let before = Instant::now();
    let (panel, _) = split_screen(&screen(&mut app));
    assert!(panel.contains("LIVE +0s") && panel.contains("session 0s"), "{panel}");
    let next = until(app.chrome_at(), before).expect("a running clock asks for its next second");
    assert!(next.1 > Duration::from_millis(900) && next.0 <= Duration::from_secs(1), "{next:?}");
    now.set(8 * SEC + SEC / 2);
    let before = Instant::now();
    let (panel, _) = split_screen(&screen(&mut app));
    assert!(panel.contains("LIVE +7s") && panel.contains("session 7s"), "{panel}");
    let next = until(app.chrome_at(), before).expect("a running clock asks for its next second");
    assert!(next.1 > Duration::from_millis(400) && next.0 <= Duration::from_millis(500), "{next:?}");
    // Once the target has exited, the session ends with its last event.
    let exit = mlv_core::ExitInfo::from_wait_status(0);
    app.ingest(Message::Events(vec![Event::new(9 * SEC, Source::ProcPoll, Body::Exit(exit))]));
    now.set(30 * SEC);
    let (panel, _) = split_screen(&screen(&mut app));
    assert!(panel.contains("session 8.0s"), "{panel}");
    assert_eq!(app.chrome_at(), None, "a clock that stopped asks for frames");
}

/// A crash 9.5 s into [`session`], and what memlive tells of its own for 5 s after
/// it: each second, what tracing cost.
fn crashed_session() -> Vec<Event> {
    let died = SEC + 19 * SEC / 2;
    let mut events = session();
    let segv = mlv_core::ExitInfo::from_wait_status(0x80 | 11);
    events.push(Event::new(died, Source::ProcPoll, Body::Exit(segv)));
    let cost = Body::TracerCost { calls: 10, sampled: 1, sampled_ns: 300, blocked_ns: 0 };
    events.extend((1..=5).map(|i| Event::new(died + i * SEC, Source::Agent, cost.clone())));
    events
}

/// The two lines of the header and the timeline panel, as drawn now.
fn header_and_panel(app: &mut App) -> (String, String, String) {
    let (time, rest) = split_screen(&screen(app));
    let (header, panel) = time.split_once('\n').unwrap();
    (header.to_string(), rest.lines().next().unwrap().to_string(), panel.to_string())
}

/// The end of a program is the end of its timeline, however long memlive stays
/// open after it, and whatever it tells of its own then. The title says how the
/// program ended rather than LIVE, the header that its figures are those of the
/// end, and `'` goes there.
#[test]
fn the_timeline_ends_where_the_program_does() {
    let died = SEC + 19 * SEC / 2;
    let how = "killed by SIGSEGV (11), core dumped";
    let (app, mut writer, path) = live_app_named("crashed");
    let mut app = app.with_clock(|| 100 * SEC);
    for e in crashed_session() {
        feed(&mut app, &mut writer, e);
    }
    let at_end = |app: &mut App, title: &str| {
        let (header, counters, panel) = header_and_panel(app);
        assert!(header.contains(&format!("■ {how} ")) && !header.contains("LIVE"), "{header}");
        assert!(counters.starts_with(" at the end:  RSS 10M "), "{counters}");
        assert!(panel.contains(title) && panel.contains("■ the end") && !panel.contains("LIVE"), "{panel}");
    };
    let ended = format!("■ ENDED +9.5s: {how} · session 9.5s");
    at_end(&mut app, &ended);
    assert_eq!((app.present(), app.latest_shown()), (died, died));
    // Back in time, the view says how far it is from the end, which has a mark.
    app.handle_key(key('<'));
    let (header, counters, panel) = header_and_panel(&mut app);
    assert!(header.contains("❚❚ PAST 1.0s before the end"), "{header}");
    assert!(!counters.contains("at the end:"), "{counters}");
    let marks = panel.lines().rev().nth(1).unwrap();
    assert!(marks.ends_with("■│") && marks.contains('▲'), "{panel}");
    app.handle_key(key('\''));
    assert_eq!(app.status(), Some(format!("the program was {how} at +9.5s").as_str()));
    at_end(&mut app, &format!("❚❚ ENDED +9.5s: {how}"));
    // There is no present to come back to.
    let nothing = "this is the end of the program. Nothing happens after it (<: go back 1 s, ^: go to the start)";
    for k in ['$', '.', ' '] {
        app.handle_key(key(k));
        app.tick(Duration::from_millis(16));
        assert_eq!(app.status(), Some(nothing), "{k}");
    }
    // Played, the past goes on to the end and stops there.
    app.handle_key(key('<'));
    app.handle_key(key(' '));
    app.tick(Duration::from_millis(1100));
    assert_eq!((app.status(), app.following()), (Some(nothing), true));
    at_end(&mut app, &ended);
    drop(writer);
    std::fs::remove_file(&path).unwrap();
}

/// A viewer that connects once the program has ended shows its end, and no time
/// that goes on.
#[test]
fn a_viewer_that_comes_after_the_end_shows_it() {
    let mut model = mlv_core::Model::default();
    crashed_session().into_iter().for_each(|e| model.apply(e));
    let mut app = App::new(TargetSummary::default()).with_clock(|| 100 * SEC).with_model(model);
    let (_, counters, panel) = header_and_panel(&mut app);
    assert!(counters.starts_with(" at the end:  RSS 10M "), "{counters}");
    assert!(panel.contains("■ ENDED +0.0s: killed by SIGSEGV (11), core dumped · session 0.0s"), "{panel}");
    // It has no recording to go back in, and is offered no keys for that.
    app.handle_key(key('$'));
    assert_eq!(app.status(), Some("this is the end of the program. Nothing happens after it"));
}

/// A replay, too, ends where the program did, whether it starts from the summary kept
/// with the recording or reads the events.
#[test]
fn a_replay_ends_where_the_program_did() {
    let how = "killed by SIGSEGV (11), core dumped";
    for (what, summarizer) in [("kept", Some(mlv_tui::history::summarizer as SummarizerFactory)), ("read", None)] {
        let path = temp(&format!("crashed-{what}"));
        let cfg = WriterConfig { summarizer, ..Default::default() };
        let mut writer = Writer::create(&path, &Header { version: 1, ..Default::default() }, cfg).unwrap();
        for e in crashed_session() {
            writer.push(e).unwrap();
        }
        writer.finish().unwrap();
        let mut app = App::new(TargetSummary::default()).replaying(Player::new(Reader::open(&path).unwrap()));
        while app.tick_at(Instant::now()).is_some() {
            app.tick(Duration::from_millis(1));
        }
        let at_end = |app: &mut App| {
            let (header, counters, panel) = header_and_panel(app);
            assert!(header.contains(&format!("❚❚ REPLAY +9.5s ■ {how} ")), "{what}: {header}");
            assert!(counters.starts_with(" at the end:  RSS 10M "), "{what}: {counters}");
            assert!(panel.contains(&format!("❚❚ REPLAY +9.5s: {how} · session 9.5s")), "{what}: {panel}");
        };
        at_end(&mut app);
        app.handle_key(key('<'));
        let (_, counters, panel) = header_and_panel(&mut app);
        assert!(!counters.contains("at the end:"), "{what}: {counters}");
        assert!(panel.contains("❚❚ REPLAY +8.5s · session 9.5s") && panel.contains("■│"), "{what}: {panel}");
        // Playback stops at the end, with all that was recorded taken in.
        app.handle_key(key(' '));
        app.tick(Duration::from_millis(1100));
        assert_eq!(app.status(), Some("end of the recording"), "{what}");
        let player = app.player.as_ref().unwrap();
        assert_eq!(player.position(), player.total_events(), "{what}");
        at_end(&mut app);
        std::fs::remove_file(&path).unwrap();
    }
}

/// A child that ended while its parent runs on: its curves end there, and the
/// timeline goes on, empty, to the present that both share. Paused, the view
/// stays at that present.
#[test]
fn a_child_that_ended_leaves_the_rest_of_the_timeline_empty() {
    use std::cell::Cell;
    use std::rc::Rc;
    let now = Rc::new(Cell::new(SEC));
    let ((a, mut wa, pa), (b, mut wb, pb)) = (live_app_named("runs-on"), live_app_named("ended"));
    let (first, second) = (now.clone(), now.clone());
    let (mut a, mut b) = (a.with_clock(move || first.get()), b.with_clock(move || second.get()));
    for e in session() {
        feed(&mut a, &mut wa, e);
    }
    let rss = Counters { rss: 1 << 20, ..Default::default() };
    feed(&mut b, &mut wb, Event::new(2 * SEC, Source::ProcPoll, Body::Counters(Box::new(rss))));
    let exit = mlv_core::ExitInfo::from_wait_status(3 << 8);
    feed(&mut b, &mut wb, Event::new(6 * SEC, Source::ProcPoll, Body::Exit(exit)));
    now.set(21 * SEC);
    let mut procs = mlv_tui::Processes::new(vec![(a, mpsc::channel().1), (b, mpsc::channel().1)]);
    procs.handle_key(key('P'));
    procs.tick(Duration::ZERO);
    let (_, counters, panel) = header_and_panel(procs.shown());
    assert!(counters.starts_with(" at the end:  RSS 1M "), "{counters}");
    assert!(panel.contains("■ ENDED +5.0s: exited with code 3 · session 20s"), "{panel}");
    let rows: Vec<Vec<char>> = panel.lines().map(|l| l.chars().collect()).collect();
    let (rss, marks) = (&rows[1], &rows[rows.len() - 2]);
    let last = rss.iter().rposition(|c| *c == '█').expect("a curve");
    assert_eq!(marks.iter().position(|c| *c == '■'), Some(last), "the mark ends the curve: {panel}");
    assert!((rss.len() / 4).abs_diff(last) < 5, "5 s of 20: {panel}");
    assert!(marks.iter().collect::<String>().contains("■ exited with code 3"), "{panel}");
    procs.handle_key(key(' '));
    procs.tick(Duration::ZERO);
    assert!(procs.list.iter().all(|p| p.app.playhead() == 21 * SEC), "both stay at the present");
    now.set(24 * SEC);
    procs.tick(Duration::ZERO);
    let (header, _, panel) = header_and_panel(procs.shown());
    assert!(header.contains("❚❚ PAST −3s behind live"), "{header}");
    assert!(panel.contains("❚❚ PAST −3s behind live, ended +5.0s: exited with code 3"), "{panel}");
    drop((wa, wb));
    std::fs::remove_file(&pa).unwrap();
    std::fs::remove_file(&pb).unwrap();
}

/// Paused live, the header says how many seconds behind live the view is,
/// in whole seconds that go on with the clock while no event arrives, and
/// each frame asks for the next as it begins.
#[test]
fn the_paused_header_counts_the_seconds_behind_live() {
    use std::cell::Cell;
    use std::rc::Rc;
    let (app, mut writer, path) = live_app_named("behind");
    let now = Rc::new(Cell::new(SEC));
    let clock = now.clone();
    let mut app = app.with_clock(move || clock.get());
    for e in session() {
        feed(&mut app, &mut writer, e);
    }
    now.set(10 * SEC + SEC / 4);
    app.handle_key(key(' '));
    let screen_at = |app: &mut App| screen(app).lines().next().unwrap_or_default().to_string();
    let header = screen_at(&mut app);
    assert!(header.contains("PAST −0s behind live"), "{header}");
    now.set(13 * SEC + SEC / 2);
    let before = Instant::now();
    let header = screen_at(&mut app);
    assert!(header.contains("PAST −3s behind live"), "{header}");
    let next = until(app.chrome_at(), before).expect("the seconds behind live ask for the next one");
    assert!(next.0 <= Duration::from_millis(750), "{next:?}");
    writer.finish().unwrap();
    std::fs::remove_file(&path).unwrap();
}

/// A program can take seconds to start, and space works meanwhile. What is shown
/// is then the moment of pausing, though nothing has happened yet, and not the
/// start of the clock, which has run since the computer started.
#[test]
fn a_pause_before_the_first_event_is_at_the_present() {
    use std::cell::Cell;
    use std::rc::Rc;
    let (app, mut writer, path) = live_app_named("early");
    let now = Rc::new(Cell::new(60_000 * SEC));
    let clock = now.clone();
    let mut app = app.with_clock(move || clock.get());
    app.handle_key(key(' '));
    now.set(60_004 * SEC);
    feed(&mut app, &mut writer, Event::new(60_004 * SEC, Source::ProcPoll, Body::map(vma(0x10000, 0x18000))));
    let screen = screen(&mut app);
    let header = screen.lines().next().unwrap_or_default();
    assert!(header.contains("PAST −4s behind live"), "{header}");
    writer.finish().unwrap();
    std::fs::remove_file(&path).unwrap();
}

/// The full-screen timeline follows the present a column at a time: each
/// frame asks for the next once the present has moved by a column, and
/// once the process has exited, for none.
#[test]
fn the_full_timeline_follows_the_present_a_column_at_a_time() {
    use std::cell::Cell;
    use std::rc::Rc;
    let now = Rc::new(Cell::new(SEC));
    let clock = now.clone();
    let mut app = App::new(TargetSummary::default()).with_clock(move || clock.get());
    app.ingest(Message::Events(vec![Event::new(SEC, Source::ProcPoll, Body::map(vma(0x10000, 0x18000)))]));
    now.set(21 * SEC);
    app.handle_key(key('t'));
    let before = Instant::now();
    let shown = screen(&mut app);
    assert!(shown.contains("of 20s"), "{shown}");
    // 20 s over about 120 columns: some 170 ms a column.
    let next = until(app.redraw_at(), before).expect("following the present asks for frames");
    assert!(next.1 >= Duration::from_millis(100) && next.0 <= Duration::from_millis(250), "{next:?}");
    let exit = mlv_core::ExitInfo::from_wait_status(0);
    app.ingest(Message::Events(vec![Event::new(21 * SEC, Source::ProcPoll, Body::Exit(exit))]));
    screen(&mut app);
    app.clear_status();
    screen(&mut app);
    assert_eq!((app.redraw_at(), app.chrome_at()), (None, None), "the timeline of an ended process asked for frames");
}

/// A message on the status line asks for the frame that takes it away, four
/// seconds after it came.
#[test]
fn a_message_asks_for_the_frame_that_takes_it_away() {
    let mut app = App::new(TargetSummary::default());
    app.ingest(Message::Events(vec![Event::new(SEC, Source::ProcPoll, Body::map(vma(0x10000, 0x18000)))]));
    screen(&mut app);
    assert_eq!((app.redraw_at(), app.chrome_at()), (None, None), "nothing on screen changes with time");
    let before = Instant::now();
    app.set_status("a message");
    let shown = screen(&mut app);
    assert!(shown.contains("a message"), "{shown}");
    let expiry = until(app.chrome_at(), before).expect("the message asks for the frame that takes it away");
    assert!(expiry.1 > Duration::from_millis(3900) && expiry.0 <= Duration::from_secs(4), "{expiry:?}");
}

/// The biography of a cell lists every event that changed it, read from the
/// recording, and Enter shows the moment of one.
#[test]
fn a_cells_biography_tells_who_allocated_freed_and_reused_it() {
    let path = temp("biography");
    let at = |ts: u64, tid: u32, body| Event { ts_ns: ts * SEC, tid, src: Source::Agent, body };
    let events = vec![
        Event::new(SEC, Source::ProcPoll, Body::map(vma(0x10000, 0x20000))),
        at(1, 7, Body::HeapTraced { from_start: true }),
        at(2, 7, Body::Alloc { addr: 0x10100, size: 64, stack: 1 }),
        at(3, 8, Body::Alloc { addr: 0x18000, size: 64, stack: 1 }), // elsewhere
        at(3, 8, Body::Stack { id: 2, frames: vec![0x12340], cut: false }),
        at(3, 8, Body::StackNames { id: 2, names: vec!["release".into()] }),
        // The allocator had made the block larger.
        at(4, 9, Body::Free { addr: 0x10100, size: Some(72), stack: 2 }),
        at(5, 8, Body::Alloc { addr: 0x10100, size: 48, stack: 1 }),
        at(7, 9, Body::Free { addr: 0x10100, size: Some(56), stack: mlv_core::heap::NO_STACK }),
    ];
    record(&path, &events);
    let mut app = App::new(TargetSummary::default()).replaying(Player::new(Reader::open(&path).unwrap()));
    app.grid.fit = false;
    app.grid.bytes_per_cell = 256;
    app.jump_to(0x10100);
    app.handle_key(key('B'));
    assert_eq!(app.tab, mlv_tui::app::Tab::Events);
    for _ in 0..200 {
        app.tick(Duration::from_millis(5));
        if matches!(app.biography.as_ref().map(|b| &b.state), Some(mlv_tui::app::BiographyState::Done(_))) {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let Some(mlv_tui::app::BiographyState::Done(b)) = app.biography.as_ref().map(|b| &b.state) else {
        panic!("the history was not read");
    };
    let story: Vec<(u64, u32)> = b.events.iter().map(|(_, e)| (e.ts_ns / SEC, e.tid)).collect();
    assert_eq!(
        story,
        vec![(1, 0), (2, 7), (4, 9), (5, 8), (7, 9)],
        "the mapping, then alloc, free and reuse; not the block elsewhere"
    );
    // Who freed the block, and the size that was asked for.
    let shown = screen(&mut app);
    let freed: Vec<&str> =
        shown.lines().filter_map(|l| Some(l.split_once(" free ")?.1.trim_end_matches([' ', '│']))).collect();
    let told = |line: &str| line.split_whitespace().skip(1).collect::<Vec<_>>().join(" ");
    assert_eq!(
        freed.iter().map(|l| told(l)).collect::<Vec<_>>(),
        ["64B t9 release", "48B t9 (no call stack)"],
        "{shown}"
    );
    // The first free: the view moves to just after it, where the cell is empty.
    for _ in 0..2 {
        app.handle_key(KeyEvent::from(KeyCode::Up));
    }
    app.handle_key(KeyEvent::from(KeyCode::Enter));
    let what = "thread 9 freed 64 bytes at 0x10100 in release";
    assert!(app.status().is_some_and(|s| s.contains(&format!("just after: {what}"))), "{:?}", app.status());
    assert!(matches!(app.mode, Mode::History { .. }));
    assert_eq!(app.view().heap().len(), 1, "only the block elsewhere is live then");
    std::fs::remove_file(&path).unwrap();
}

/// The agent is not in the static program that the process executes, so memlive knows
/// none of its blocks. Its heap is drawn as mapped, not as empty, and before the exec
/// each heap shows its blocks: while following, back in time and in a replay.
#[test]
fn the_heap_of_an_untraced_program_is_not_drawn_as_empty() {
    const TRACED: u64 = 0x20000;
    const UNTRACED: u64 = 0x40000;
    let heap = |start| {
        let v = vma(start, start + 0x8000);
        Body::map(Vma { kind: classify(v.perms, 0, Some("[heap]")), name: Some("[heap]".into()), ..v })
    };
    let proc = |ts, body| Event::new(ts * SEC, Source::ProcPoll, body);
    let agent = |ts, body| Event { ts_ns: ts * SEC, tid: 7, src: Source::Agent, body };
    let (mut live, mut writer, path) = live_app_named("untraced-program");
    for e in [
        proc(1, heap(TRACED)),
        agent(1, Body::HeapTraced { from_start: true }),
        agent(2, Body::Alloc { addr: TRACED, size: 0x4000, stack: 1 }),
        proc(5, Body::Exec { name: "static".into() }),
        proc(5, Body::unmap(TRACED, 0x8000)),
        proc(5, heap(UNTRACED)),
        proc(8, Body::Mark { label: "end".into() }),
    ] {
        feed(&mut live, &mut writer, e);
    }
    // What the map draws for the heap's eight pages, and what is said of the last.
    let drawn = |app: &mut App, heap: u64| {
        (app.grid.fit, app.grid.borders) = (false, false);
        app.grid.bytes_per_cell = 0x1000;
        app.jump_to(heap + 0x7000);
        app.clear_status();
        let screen = screen(app);
        let row = screen.lines().find(|l| l.contains(&format!("{heap:012x}"))).unwrap_or_else(|| panic!("{screen}"));
        let cells = row.split_whitespace().nth(1).unwrap().chars().take(16).collect::<String>();
        let said = ["all mapped", "none in live blocks"].into_iter().filter(|said| screen.contains(said));
        (cells, said.collect::<Vec<_>>())
    };
    let traced = ("█".repeat(8) + "······[]", vec!["none in live blocks"]);
    let untraced = ("█".repeat(14) + "[]", vec!["all mapped"]);
    let both = |app: &mut App| {
        assert_eq!(drawn(app, UNTRACED), untraced);
        assert_eq!(app.first_data(UNTRACED, UNTRACED + 0x8000), Some((UNTRACED, LandedOn::Mapped)));
        // A mode for blocks can have been chosen while the program before ran.
        app.color_mode = ColorMode::Site;
        assert!(screen(app).contains("blocks not known") && !screen(app).contains("no live block"));
        app.color_mode = ColorMode::Kind;
        app.tab = Tab::Help;
        assert!(!screen(app).contains("memlive traced the program from its start"));
        app.tab = Tab::Map;
        "<<<<".chars().for_each(|c| app.handle_key(key(c)));
        assert_eq!(drawn(app, TRACED), traced);
    };
    both(&mut live);
    drop(writer);
    both(&mut App::new(TargetSummary::default()).replaying(Player::new(Reader::open(&path).unwrap())));
    std::fs::remove_file(&path).unwrap();
}

/// The full-screen timeline (`t`) has a cursor of its own: moving it
/// changes nothing shown until Enter brings the view to its moment.
#[test]
fn enter_in_the_full_screen_timeline_shows_the_moment_of_its_cursor() {
    use ratatui::crossterm::event::KeyCode;
    let path = temp("timeview");
    record(&path, &session());
    let mut app = App::new(TargetSummary::default()).replaying(Player::new(Reader::open(&path).unwrap()));
    app.handle_key(key('t'));
    assert!(app.time_view.is_some());
    // Seconds 1 to 10 across 100 columns (none drawn yet): the cursor goes
    // to the start, then 40 columns on, 3.6 seconds later.
    app.handle_key(KeyEvent::from(KeyCode::Home));
    for _ in 0..5 {
        app.handle_key(key('L'));
    }
    assert_eq!(app.view().vma_count(), 9, "moving the cursor shows nothing new");
    app.handle_key(KeyEvent::from(KeyCode::Enter));
    assert_eq!(app.playhead(), SEC + 40 * 90_000_000);
    assert_eq!(app.view().vma_count(), 4, "the mappings of seconds 1 to 4");
    assert_eq!(app.time_view.as_ref().unwrap().cursor, None, "the cursor is at the playhead again");
    // Playback keys still work, and the cursor follows the playhead.
    app.handle_key(key('>'));
    assert_eq!(app.view().vma_count(), 5);
    app.handle_key(key('t'));
    assert!(app.time_view.is_none());
    std::fs::remove_file(&path).unwrap();
}

/// A child's four seconds, from second 4 to 7 of its parent's session: a
/// mapping a second, at addresses of its own.
fn child_session() -> Vec<Event> {
    (0..4u64)
        .map(|i| {
            let start = 0x900000 + 0x10000 * i;
            Event::new(4 * SEC + i * SEC, Source::ProcPoll, Body::map(vma(start, start + 0x8000)))
        })
        .collect()
}

fn replayed(path: &std::path::Path, pid: u32) -> (App, mpsc::Receiver<Message>) {
    let target = TargetSummary { pid, name: format!("p{pid}"), ..TargetSummary::default() };
    let app = App::new(target).replaying(Player::new(Reader::open(path).unwrap()));
    (app, mpsc::channel().1)
}

/// Several recordings replayed on one clock: their times count from the first
/// one's start, the moment the process shown shows is the one every process
/// shows, `P` keeps it, and playback goes on past the end of a shorter
/// recording.
#[test]
fn recordings_replayed_together_share_one_clock() {
    let (parent, child) = (temp("shared-parent"), temp("shared-child"));
    record(&parent, &session());
    record(&child, &child_session());
    let mut procs = mlv_tui::Processes::new(vec![replayed(&parent, 10), replayed(&child, 11)]);
    procs.tick(Duration::ZERO);
    let c = &procs.list[1].app;
    assert_eq!(c.timeline.first(), Some(SEC), "the child's timeline begins where the parent's does");
    assert_eq!(c.timeline.rel(4 * SEC), 3.0, "and counts from there");
    assert_eq!(c.shared_end, 10 * SEC, "and ends with the parent's");
    // Both start at their ends; the parent goes back to its start, and the
    // child, which did not exist then, shows nothing yet.
    procs.handle_key(key('^'));
    procs.tick(Duration::ZERO);
    assert_eq!(procs.list[1].app.view().vma_count(), 0);
    assert_eq!(procs.list[1].app.playhead(), SEC);
    // Playing the parent moves the child: at second 6 it has three mappings.
    procs.handle_key(key(' '));
    for _ in 0..50 {
        procs.tick(Duration::from_millis(100));
    }
    procs.handle_key(key(' '));
    procs.tick(Duration::ZERO);
    let t = procs.list[0].app.playhead();
    assert_eq!(t, 6 * SEC);
    assert_eq!(procs.list[1].app.playhead(), t);
    assert_eq!(procs.list[1].app.view().vma_count(), 3);
    // P shows the child at that same moment, and the parent stays there.
    procs.handle_key(key('P'));
    procs.tick(Duration::ZERO);
    assert_eq!((procs.active, procs.shown().playhead()), (1, t));
    assert_eq!(procs.list[0].app.playhead(), t);
    // The child's recording ends at second 7; playing it goes on to the
    // parent's end, over the child's final state. P while playing goes on
    // playing the other process.
    procs.handle_key(key(' '));
    for i in 0..60 {
        procs.tick(Duration::from_millis(100));
        if i == 10 || i == 20 {
            procs.handle_key(key('P'));
            assert!(matches!(procs.shown().mode, Mode::History { playing: true, .. }), "still playing");
        }
    }
    assert_eq!(procs.shown().playhead(), 10 * SEC);
    assert_eq!(procs.shown().view().vma_count(), 4);
    assert_eq!(procs.list[0].app.view().vma_count(), 9, "the parent's final state");
    // Back at the parent's start, P to the child moves every process to
    // the child's start, since it had not started yet.
    procs.handle_key(key('P'));
    procs.handle_key(key('^'));
    procs.tick(Duration::ZERO);
    procs.handle_key(key('P'));
    procs.tick(Duration::ZERO);
    assert_eq!(procs.shown().playhead(), 4 * SEC);
    assert_eq!(procs.list[0].app.playhead(), 4 * SEC);
    assert!(procs.shown().status().unwrap_or_default().contains("It started at +3.000s"));
    std::fs::remove_file(&parent).unwrap();
    std::fs::remove_file(&child).unwrap();
}

/// Live sessions of a program and its child pause together: pausing the
/// one shown shows the other at the same moment of its rewind buffer, and
/// returning to the present returns both.
#[test]
fn live_processes_pause_together() {
    let (mut a, mut wa, pa) = live_app();
    let (mut b, mut wb, pb) = live_app_named("second");
    for e in session() {
        feed(&mut a, &mut wa, e);
    }
    for e in child_session() {
        feed(&mut b, &mut wb, e);
    }
    let mut procs = mlv_tui::Processes::new(vec![(a, mpsc::channel().1), (b, mpsc::channel().1)]);
    procs.tick(Duration::ZERO);
    procs.handle_key(key(' '));
    for _ in 0..3 {
        procs.handle_key(key('<'));
    }
    procs.tick(Duration::ZERO);
    let t = procs.list[0].app.playhead();
    assert!(!procs.list[1].app.following(), "the child paused with the parent");
    assert_eq!(procs.list[1].app.playhead(), t);
    procs.handle_key(key('$'));
    procs.tick(Duration::ZERO);
    assert!(procs.list[1].app.following(), "and returned to the present with it");
    wa.finish().unwrap();
    wb.finish().unwrap();
    std::fs::remove_file(&pa).unwrap();
    std::fs::remove_file(&pb).unwrap();
}

fn ctrl(c: char) -> KeyEvent {
    KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL)
}

/// A live session whose recorder takes the copies Ctrl+S asks for through
/// the receiver returned.
fn saving_app(name: &str) -> (App, Writer, std::path::PathBuf, mpsc::Receiver<mlv_format::SaveRequest>) {
    let path = temp(&format!("{name}-{:?}", std::thread::current().id()));
    let cfg = WriterConfig { flush_every: Duration::ZERO, ..Default::default() };
    let writer = Writer::create(&path, &Header { version: 1, ..Default::default() }, cfg).unwrap();
    let player = Player::new(Reader::open_live(&path, writer.index()).unwrap());
    let info = RecordingInfo { path: path.clone(), stats: Default::default(), kept: false, limit: None, in_ram: false };
    let (tx, _rx) = mpsc::sync_channel(16);
    let (saver, requests) = mpsc::channel();
    let target = TargetSummary { pid: 4242, name: "my prog".into(), ..Default::default() };
    let app = App::new(target).with_recording(player, info, tx).with_saver(saver);
    (app, writer, path, requests)
}

/// Ctrl+S saves the rewind buffer as a recording of its own. The prompt
/// offers a name made of the program's name and pid; the recorder (here
/// the test, as `mlv_format::Recorder` does) writes the copy beside the
/// recording while the session goes on; the copy replays from the
/// buffer's start to the moment Ctrl+S was pressed; and the report at exit
/// lists it.
#[test]
fn ctrl_s_saves_the_rewind_buffer_as_a_recording_of_its_own() {
    let (mut app, mut writer, path, requests) = saving_app("save");
    let copy = temp(&format!("save-copy-{:?}", std::thread::current().id()));
    let _ = std::fs::remove_file(&copy);
    let events = session();
    for e in &events[..12] {
        feed(&mut app, &mut writer, e.clone());
    }
    app.handle_key(ctrl('s'));
    assert_eq!(app.prompt.as_ref().map(|p| p.input.as_str()), Some("my_prog-4242.mlvr"), "a name offered");
    app.prompt.as_mut().unwrap().input = copy.display().to_string();
    app.handle_key(KeyEvent::from(KeyCode::Enter));
    assert!(app.prompt.is_none());
    let asked = format!("saving the rewind buffer to {}…", copy.display());
    assert_eq!(app.status(), Some(asked.as_str()));
    let request = requests.try_recv().expect("a copy asked of the recorder");
    assert_eq!(request.path, copy);
    writer.start_save_copy(&request.path, request.reply).unwrap();
    for e in &events[12..] {
        feed(&mut app, &mut writer, e.clone());
    }
    let deadline = Instant::now() + Duration::from_secs(30);
    while !app.status().is_some_and(|s| s.starts_with("saved")) {
        assert!(Instant::now() < deadline, "no word of the copy: {:?}", app.status());
        app.tick(Duration::ZERO);
        std::thread::sleep(Duration::from_millis(10));
    }
    let said = app.status().unwrap().to_string();
    let replay = format!(", +0.0s to +5.0s, to {}. To replay them: memlive replay {}", copy.display(), copy.display());
    assert!(said.starts_with("saved 12 events (") && said.ends_with(&replay), "{said}");
    let mut player = Player::new(Reader::open(&copy).unwrap());
    assert_eq!(player.total_events(), 12);
    player.seek_index(12).unwrap();
    assert_eq!(player.model().vmas().count(), 6, "the first six seconds' mappings");
    let saved = app.end().saved;
    assert_eq!(saved.len(), 1);
    assert!(saved[0].contains(" of pid 4242 (my prog), +0.0s to +5.0s, to "), "{}", saved[0]);
    drop(writer);
    std::fs::remove_file(&copy).unwrap();
    std::fs::remove_file(&path).unwrap();
}

/// Ctrl+S says why it saves nothing where there is nothing to save, or a
/// copy is being written; Esc at its prompt saves nothing.
#[test]
fn ctrl_s_says_why_it_saves_nothing() {
    let mut app = App::new(TargetSummary::default());
    app.handle_key(ctrl('s'));
    assert!(app.prompt.is_none());
    assert_eq!(app.status(), Some("there is nothing to save: this session has no rewind buffer (--no-dvr)"));
    app.replay = true;
    app.handle_key(ctrl('s'));
    assert_eq!(app.status(), Some("there is nothing to save: this recording is already a file"));

    let (mut app, writer, path, requests) = saving_app("save-nothing");
    app.handle_key(ctrl('s'));
    app.handle_key(KeyEvent::from(KeyCode::Esc));
    assert!(app.prompt.is_none() && requests.try_recv().is_err(), "Esc: nothing asked");
    app.handle_key(ctrl('s'));
    app.prompt.as_mut().unwrap().input = "  ".into();
    app.handle_key(KeyEvent::from(KeyCode::Enter));
    assert_eq!(app.status(), Some("not saved: you did not enter a file name"));
    assert!(requests.try_recv().is_err());
    app.handle_key(ctrl('s'));
    app.prompt.as_mut().unwrap().input = "elsewhere.mlvr".into();
    app.handle_key(KeyEvent::from(KeyCode::Enter));
    let _request = requests.try_recv().expect("asked");
    app.handle_key(ctrl('s'));
    assert!(app.prompt.is_none());
    assert_eq!(app.status(), Some("memlive is still saving to elsewhere.mlvr. Wait until this is done"));
    drop(writer);
    std::fs::remove_file(&path).unwrap();
}

/// The timeline on terminals of three sizes, and the mouse on it: what is
/// pointed at is found on the screen drawn.
mod pointed_at {
    use ratatui::crossterm::event::{MouseButton, MouseEvent, MouseEventKind};

    use super::*;

    const SIZES: [(u16, u16); 3] = [(80, 24), (120, 44), (250, 70)];
    const LEFT: MouseButton = MouseButton::Left;

    fn drawn(app: &mut App, (w, h): (u16, u16)) -> Vec<Vec<char>> {
        let mut term = ratatui::Terminal::new(ratatui::backend::TestBackend::new(w, h)).unwrap();
        term.draw(|f| mlv_tui::ui::draw(f, app)).unwrap();
        let buf = term.backend().buffer();
        (0..h).map(|y| (0..w).map(|x| buf[(x, y)].symbol().chars().next().unwrap_or(' ')).collect()).collect()
    }

    fn text(row: &[char]) -> String {
        row.iter().collect()
    }

    /// The row that holds `what`, and where in it that begins.
    fn find(rows: &[Vec<char>], what: &str) -> (u16, u16) {
        let found = rows.iter().enumerate().find_map(|(y, row)| {
            let row = text(row);
            row.find(what).map(|at| (row[..at].chars().count() as u16, y as u16))
        });
        found.unwrap_or_else(|| panic!("{what:?} is not on the screen"))
    }

    /// The panel's row of RSS, the first column of its curve, and the last.
    fn curve(rows: &[Vec<char>]) -> (u16, u16, u16) {
        let (_, title) = find(rows, "┌ timeline · ");
        assert!(text(&rows[title as usize + 1]).starts_with("│RSS "));
        (title + 1, 6, rows[0].len() as u16 - 2)
    }

    /// The column of the playhead, on the panel's row of marks.
    fn playhead(rows: &[Vec<char>]) -> u16 {
        find(rows, "▲").0
    }

    /// Does `kind` at `at`, at `seconds` after the start, with no more to come
    /// before the next frame.
    fn point(app: &mut App, kind: MouseEventKind, at: (u16, u16), seconds: f64) -> bool {
        point_on(app, kind, at, seconds) | app.catch_up()
    }

    fn point_on(app: &mut App, kind: MouseEventKind, (column, row): (u16, u16), seconds: f64) -> bool {
        thread_local!(static START: Instant = Instant::now());
        let now = START.with(|start| *start + Duration::from_secs_f64(seconds));
        app.handle_mouse_at(MouseEvent { kind, column, row, modifiers: KeyModifiers::NONE }, now)
    }

    fn replay(name: &str, events: &[Event]) -> App {
        let path = temp(name);
        record(&path, events);
        let app = App::new(TargetSummary::default()).replaying(Player::new(Reader::open(&path).unwrap()));
        std::fs::remove_file(&path).unwrap();
        app
    }

    /// A click on the timeline takes the playhead there, and a drag takes it
    /// along, wherever the pointer goes meanwhile: the moment shown is that of
    /// the column under it. On every tab, as the panel is.
    #[test]
    fn the_playhead_goes_where_the_timeline_is_clicked_and_dragged() {
        for (size, tab) in SIZES.into_iter().zip([Tab::Map, Tab::Mappings, Tab::Help]) {
            let mut app = replay(&format!("pointed-{}", size.0), &session());
            app.tab = tab;
            let rows = drawn(&mut app, size);
            let (y, first, last) = curve(&rows);
            assert_eq!(playhead(&rows), last, "at its end");
            let middle = first + (last - first) / 2;
            assert!(point(&mut app, MouseEventKind::Down(LEFT), (middle, y), 0.0));
            let rows = drawn(&mut app, size);
            assert_eq!(playhead(&rows), middle, "at {size:?}");
            assert_eq!(app.view().vma_count(), 5, "half of ten seconds: the mappings of seconds 1 to 5");
            assert!(app.status().unwrap().contains("paused (space: play"), "{:?}", app.status());
            // Off the panel, its column still counts.
            for (x, at) in [(middle + 7, middle + 7), (first + 1, first + 1), (0, first), (middle, middle)] {
                assert!(point(&mut app, MouseEventKind::Drag(LEFT), (x, 1), 1.0), "{x} at {size:?}");
                assert_eq!(playhead(&drawn(&mut app, size)), at, "{x} at {size:?}");
            }
            assert!(!point(&mut app, MouseEventKind::Drag(LEFT), (middle, y), 1.0), "it is there already");
            assert!(point(&mut app, MouseEventKind::Drag(LEFT), (size.0 - 1, 1), 1.0));
            assert_eq!(app.playhead(), 10 * SEC, "past the right end, the end of the recording");
            assert_eq!((app.tab, app.view().vma_count()), (tab, 9));
            // Let go, the playhead stays.
            point(&mut app, MouseEventKind::Up(LEFT), (middle, y), 1.0);
            assert!(!point(&mut app, MouseEventKind::Drag(LEFT), (middle, y), 1.0));
            assert_eq!(app.playhead(), 10 * SEC);
            // The curves' names and the border are no moment.
            for at in [(first - 1, y), (first, y - 1), (last + 1, y)] {
                assert!(!point(&mut app, MouseEventKind::Down(LEFT), at, 2.0), "{at:?} at {size:?}");
            }
        }
    }

    /// Of a drag that goes on faster than frames are drawn, only where it has come
    /// to is looked up in the recording. A key, or another click, counts from
    /// there.
    #[test]
    fn a_fast_drag_looks_up_one_moment() {
        let mut app = replay("fast", &session());
        let (y, first, last) = curve(&drawn(&mut app, SIZES[1]));
        point(&mut app, MouseEventKind::Down(LEFT), (last - 3, y), 0.0);
        let at = app.playhead();
        for x in (first..last - 3).rev() {
            assert!(!point_on(&mut app, MouseEventKind::Drag(LEFT), (x, y), 1.0));
            assert_eq!(app.playhead(), at);
        }
        point_on(&mut app, MouseEventKind::Up(LEFT), (first, y), 1.0);
        assert!(app.catch_up() && !app.catch_up());
        assert_eq!(app.playhead(), SEC, "the first moment recorded");
        point(&mut app, MouseEventKind::Down(LEFT), (first, y), 2.0);
        point_on(&mut app, MouseEventKind::Drag(LEFT), (first + (last - first) / 2, y), 3.0);
        app.handle_key(key('.'));
        assert_eq!(app.playhead(), 6 * SEC, "the event after the middle");
    }

    /// Of a running program, a click goes into the past, and one at the right
    /// end back to the present, as a drag there does. The playhead that a press
    /// finds where it is stays at its very event.
    #[test]
    fn the_right_end_of_the_timeline_is_the_present() {
        for size in SIZES {
            let (mut app, mut writer, path) = live_app_named(&format!("pointed-{}", size.0));
            for e in session() {
                feed(&mut app, &mut writer, e);
            }
            let (y, first, last) = curve(&drawn(&mut app, size));
            assert!(!point(&mut app, MouseEventKind::Down(LEFT), (last, y), 0.0), "the present is shown");
            assert!(app.following() && app.status().is_none());
            assert!(point(&mut app, MouseEventKind::Down(LEFT), (first + 3, y), 1.0));
            assert!(!app.following());
            assert_eq!(playhead(&drawn(&mut app, size)), first + 3, "at {size:?}");
            app.handle_key(key('.'));
            let (at, column) = (app.playhead(), playhead(&drawn(&mut app, size)));
            assert!(!point(&mut app, MouseEventKind::Down(LEFT), (column, y), 2.0));
            assert_eq!(app.playhead(), at, "where `.` took it");
            assert!(point(&mut app, MouseEventKind::Drag(LEFT), (last, y), 2.0));
            assert!(app.following(), "at {size:?}");
            assert!(point(&mut app, MouseEventKind::Drag(LEFT), (last - 4, y), 2.0));
            assert!(!app.following(), "and back into the past without letting go");
            point(&mut app, MouseEventKind::Up(LEFT), (last - 4, y), 2.0);
            drawn(&mut app, size);
            assert!(point(&mut app, MouseEventKind::Down(LEFT), (last, y), 3.0));
            assert!(app.following());
            writer.finish().unwrap();
            std::fs::remove_file(&path).unwrap();
        }
    }

    /// A click on a mark, or on its name, shows its very moment, which lies
    /// somewhere in its column. In the full-screen timeline it takes the cursor
    /// there.
    #[test]
    fn a_click_on_a_mark_goes_to_it() {
        let mut events = session();
        let marked = 4 * SEC + 567_890_123;
        let mark = |label: &str| Event::new(marked, Source::Launcher, Body::Mark { label: label.into() });
        events.insert(8, mark("before the fall"));
        for size in SIZES {
            let mut app = replay(&format!("marked-{}", size.0), &events);
            let (x, y) = find(&drawn(&mut app, size), "before the fall");
            for x in [x - 2, x, x + 14] {
                app.handle_key(key('^'));
                drawn(&mut app, size);
                assert!(point(&mut app, MouseEventKind::Down(LEFT), (x, y), x as f64));
                assert_eq!(app.playhead(), marked, "{x} at {size:?}");
                assert!(app.status().unwrap().contains("before the fall"), "{:?}", app.status());
            }
            app.handle_key(key('^'));
            app.handle_key(key('t'));
            let (x, y) = find(&drawn(&mut app, size), "◆ before the fall");
            assert!(point(&mut app, MouseEventKind::Down(LEFT), (x, y), 900.0));
            assert_eq!(app.time_view.as_ref().unwrap().cursor, Some(marked), "at {size:?}");
            assert_eq!(app.playhead(), SEC, "nothing else moved");
            assert!(point(&mut app, MouseEventKind::Down(LEFT), (x, y), 900.2));
            assert_eq!(app.playhead(), marked, "a double click shows it");
        }
    }

    /// In the full-screen timeline, a click moves the cursor, a drag takes it
    /// along, and a double click shows its moment, as Enter does. The wheel
    /// zooms at the moment under the pointer.
    #[test]
    fn the_full_screen_timeline_has_its_cursor_under_the_pointer() {
        for size in SIZES {
            let mut app = replay(&format!("full-{}", size.0), &session());
            app.handle_key(key('t'));
            let rows = drawn(&mut app, size);
            let (_, y) = find(&rows, " RSS memory in RAM");
            let (first, last) = (9, size.0 - 2);
            // The white triangle on the axis, left of the playhead's at the end.
            let cursor = |app: &mut App| {
                let rows = drawn(app, size);
                let axis =
                    rows.iter().find(|row| text(row).contains("─┬") && text(row).contains('▲')).expect("the axis");
                axis.iter().position(|c| *c == '▲').unwrap() as u16
            };
            let middle = first + (last - first) / 2;
            assert!(point(&mut app, MouseEventKind::Down(LEFT), (middle, y + 1), 0.0));
            assert_eq!((cursor(&mut app), app.playhead()), (middle, 10 * SEC), "at {size:?}");
            assert!(point(&mut app, MouseEventKind::Drag(LEFT), (middle - 9, y + 2), 1.0));
            assert_eq!((cursor(&mut app), app.playhead()), (middle - 9, 10 * SEC), "at {size:?}");
            point(&mut app, MouseEventKind::Up(LEFT), (middle - 9, y + 2), 1.0);
            let moment = app.time_view.as_ref().unwrap().cursor.unwrap();
            for at in [5.0, 5.2] {
                point(&mut app, MouseEventKind::Down(LEFT), (middle - 9, y + 2), at);
                drawn(&mut app, size);
            }
            assert_eq!(app.playhead(), moment, "at {size:?}");
            // The moment under the pointer stays there, zoom after zoom.
            let at = (first + (last - first) / 4, y + 2);
            for _ in 0..3 {
                assert!(point(&mut app, MouseEventKind::ScrollUp, at, 9.0));
                drawn(&mut app, size);
            }
            let view = app.time_view.clone().unwrap();
            let (cursor, (from, to)) = (view.cursor.unwrap(), view.window(SEC, 10 * SEC));
            assert_eq!(to - from, 9 * SEC / 8, "at {size:?}");
            let quarter = SEC + 9 * SEC / 4;
            assert!(
                cursor.abs_diff(quarter) < 9 * SEC / 50 && (from..to).contains(&cursor),
                "{cursor} in {from}..{to}"
            );
            let at_pointer = from + (to - from) * u64::from(at.0 - first) / u64::from(last - first + 1);
            assert!(cursor.abs_diff(at_pointer) < (to - from) / 30, "{cursor} in {from}..{to} at {size:?}");
        }
    }

    /// Without a recording there is no past to go to, paused or not, and the
    /// click says so.
    #[test]
    fn without_a_recording_the_timeline_says_why_it_stays() {
        let mut app = App::new(TargetSummary::default());
        app.ingest(Message::Events(session()));
        for paused in [false, true] {
            if paused {
                app.handle_key(key(' '));
            }
            let (y, first, _) = curve(&drawn(&mut app, SIZES[1]));
            let at = app.playhead();
            point(&mut app, MouseEventKind::Down(LEFT), (first + 9, y), if paused { 9.0 } else { 0.0 });
            assert!(app.status().unwrap().starts_with("this session has no recording"), "{:?}", app.status());
            assert_eq!((app.following(), app.playhead()), (!paused, at));
        }
    }

    /// What lies over the timeline takes the clicks: the whole inspector, and a
    /// long message, which a click clears.
    #[test]
    fn a_covered_timeline_takes_no_clicks() {
        for size in SIZES {
            let mut app = replay(&format!("covered-{}", size.0), &session());
            let (y, first, _) = curve(&drawn(&mut app, size));
            let at = (first + 9, y);
            app.handle_key(key('e'));
            drawn(&mut app, size);
            assert!(!point(&mut app, MouseEventKind::Down(LEFT), at, 0.0), "at {size:?}");
            app.handle_key(key('e'));
            app.set_status("a message as long as several rows of the screen ".repeat(size.0 as usize / 8));
            drawn(&mut app, size);
            assert!(point(&mut app, MouseEventKind::Down(LEFT), at, 5.0), "at {size:?}");
            assert_eq!((app.status(), app.playhead()), (None, 10 * SEC), "at {size:?}");
            drawn(&mut app, size);
            assert!(point(&mut app, MouseEventKind::Down(LEFT), at, 9.0), "at {size:?}");
            assert!(app.playhead() < 10 * SEC);
        }
    }
}
