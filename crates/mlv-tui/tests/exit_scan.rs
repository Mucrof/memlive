//! The leak scan at the program's exit, as the interface takes part in it: it
//! looks through the copy of the program's memory with its model, puts what it
//! finds into the stream for the recording, and says it after the run; and
//! the recorder does so itself once the interface has left.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use mlv_core::leaks::image::{Area, AreaKind, MemoryImage};
use mlv_core::leaks::{ExitScan, Held, Leaks, Lost, LostFrom, Outcome};
use mlv_core::{Body, Event, ExitInfo, FrameName, Message, Model, Source};
use mlv_format::{Header, Origin, Player, Reader, Recorder, WriterConfig};
use mlv_tui::history::RecordingInfo;
use mlv_tui::{App, TargetSummary};

const MS: u64 = 1_000_000;
const DATA: u64 = 0x4000_0000;
const KEPT: u64 = 0x5000_0000;
const LEAKED: u64 = 0x5000_1000;

fn event(ms: u64, body: Body) -> Event {
    Event { ts_ns: ms * MS, tid: 7, src: Source::Agent, body }
}

/// A program that allocates two blocks, one of which its data points at.
fn run() -> Vec<Event> {
    let stack = |id, name: &str| {
        let names = vec![FrameName::from("malloc"), FrameName::from(name)];
        [Body::Stack { id, frames: vec![1, u64::from(id)], cut: false }, Body::StackNames { id, names }]
    };
    let blocks = [(KEPT, 100, 1), (LEAKED, 200, 2)].map(|(addr, size, stack)| Body::Alloc { addr, size, stack });
    let bodies = [Body::HeapTraced { from_start: true }].into_iter().chain(stack(1, "keeps")).chain(stack(2, "leaks"));
    bodies.chain(blocks).enumerate().map(|(i, body)| event(1 + i as u64, body)).collect()
}

/// The copy of its memory made at its exit, and the exit.
fn end() -> Vec<Event> {
    let mut image = MemoryImage::with_room([(DATA, DATA + 4096)]);
    image.areas = vec![Area { start: DATA, end: DATA + 4096, kind: AreaKind::Other }];
    image.parts(4096)[0].room[..8].copy_from_slice(&KEPT.to_le_bytes());
    let scan = ExitScan::copied(image, 3 * MS);
    vec![
        event(50, Body::ExitScan(Arc::new(scan))),
        event(51, Body::Exit(ExitInfo { code: Some(0), ..ExitInfo::default() })),
    ]
}

/// What the scan finds of it.
fn leaks() -> Leaks {
    let leaked = Held { bytes: 200, blocks: 1 };
    let live = Held { bytes: 300, blocks: 2 };
    let lost = Lost { blocks: leaked, stacks: vec![LostFrom { stack: 2, blocks: leaked, with_them: Held::default() }] };
    Leaks { leaked, live, stacks: vec![(2, leaked)], complete: true, lost: Some(lost), ..Leaks::default() }
}

fn found(model: &Model) -> Option<Leaks> {
    match &model.exit_scan()?.outcome {
        Outcome::Found(leaks) => Some(leaks.clone()),
        _ => None,
    }
}

fn target() -> TargetSummary {
    TargetSummary { pid: 7, name: "demo".into(), ..TargetSummary::default() }
}

/// The first line of what is said of the heap after the run.
fn said(app: &App) -> Option<String> {
    app.end().heap.map(|h| h.lines[0].clone())
}

const SAID: &str = "leaked: 200 B in 1 block that nothing points to any more, out of 300 B in 2 blocks still live";

/// The interface looks through the copy beside its frames, and puts what it
/// found into the stream, whence its model takes it, as a replay's does.
#[test]
fn the_interface_puts_what_it_finds_into_the_stream() {
    let (marks, stream) = mpsc::sync_channel(16);
    let mut app = App::new(target()).with_marks(marks);
    app.ingest(Message::Events(run()));
    app.ingest(Message::Events(end()));
    assert_eq!(found(app.live()), None, "not looked through yet");
    assert!(app.tick_at(Instant::now()).is_some(), "the interface looks again soon");
    let deadline = Instant::now() + Duration::from_secs(10);
    let sent = loop {
        assert!(Instant::now() < deadline, "nothing was found");
        app.tick(Duration::from_millis(1));
        match stream.try_recv() {
            Ok(msg) => break msg,
            Err(_) => std::thread::sleep(Duration::from_millis(1)),
        }
    };
    assert_eq!(said(&app).as_deref(), Some(SAID), "told though the stream has not brought it back");
    app.ingest(sent);
    assert_eq!(found(app.live()), Some(leaks()));
    assert_eq!(said(&app).as_deref(), Some(SAID));
    assert!(app.status().is_some_and(|s| s.contains("200 B in 1 block leaked")), "{:?}", app.status());
}

/// A program that still runs when the interface leaves has nothing said of
/// its heap.
#[test]
fn a_program_that_still_runs_is_not_reported() {
    let mut app = App::new(target());
    app.ingest(Message::Events(run()));
    assert_eq!(said(&app), None);
}

fn temp(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("memlive-tui-test-{}-exit-{name}.mlvr", std::process::id()))
}

/// A session recorded to `path` with `--record`, its interface, and the
/// interface's stream. What the interface puts into the stream comes first to
/// the recorder, as through the sequencer.
fn recorded(path: &Path) -> (Recorder, mpsc::Sender<Message>, App, Receiver<Message>, std::thread::JoinHandle<()>) {
    let origin = Origin { tool: "test".into(), ..Default::default() };
    let header = Header { version: mlv_format::file::VERSION, origin, target_pid: 7, ..Default::default() };
    let (in_tx, in_rx) = mpsc::channel();
    let (to_ui, rx) = mlv_core::pipeline();
    let (keyframes, outside) = mpsc::channel();
    let recorder = Recorder::spawn_live(path, &header, WriterConfig::default(), in_rx, to_ui, None, outside).unwrap();
    let player = Player::new(Reader::open_live(path, recorder.index()).unwrap());
    let info =
        RecordingInfo { path: path.to_path_buf(), stats: recorder.stats(), kept: true, limit: None, in_ram: false };
    let (marks, from_ui) = mpsc::sync_channel(16);
    let app = App::new(target()).with_recording(player, info, marks).with_keyframes(keyframes);
    let forward = in_tx.clone();
    let relay = std::thread::spawn(move || from_ui.iter().for_each(|m| drop(forward.send(m))));
    (recorder, in_tx, app, rx, relay)
}

/// What a replay of the recording at `path` ends with.
fn replayed(path: &Path) -> Model {
    let mut player = Player::new(Reader::open(path).unwrap());
    player.seek_index(player.total_events()).unwrap();
    std::fs::remove_file(path).unwrap();
    player.model().clone()
}

/// The user quits as the program ends: the interface waits for what the copy
/// holds, says it, and the recording has it, after the events the interface
/// saw.
#[test]
fn an_interface_that_leaves_finishes_the_scan_first() {
    let path = temp("leaves");
    let (recorder, stream, mut app, rx, relay) = recorded(&path);
    stream.send(Message::Events(run())).unwrap();
    stream.send(Message::Events(end())).unwrap();
    while app.live().exited().is_none() {
        app.ingest(rx.recv().unwrap());
    }
    assert!(app.leave());
    app.hand_over(&rx);
    assert_eq!(said(&app).as_deref(), Some(SAID));
    drop((app, stream));
    relay.join().unwrap();
    recorder.finish().unwrap();
    assert_eq!(found(&replayed(&path)), Some(leaks()));
}

/// The program ends after the interface has left: the recorder, which goes on
/// with the interface's model, looks through the copy.
#[test]
fn the_recorder_looks_through_the_copy_once_the_interface_has_left() {
    let path = temp("alone");
    let (recorder, stream, mut app, rx, relay) = recorded(&path);
    stream.send(Message::Events(run())).unwrap();
    while app.live().heap().len() < 2 {
        app.ingest(rx.recv().unwrap());
    }
    assert!(app.leave());
    app.hand_over(&rx);
    assert_eq!(said(&app), None, "the program still runs");
    stream.send(Message::Events(end())).unwrap();
    drop((app, stream));
    relay.join().unwrap();
    recorder.finish().unwrap();
    assert_eq!(found(&replayed(&path)), Some(leaks()));
}

/// Without an interface (`memlive record`) the recorder looks through the
/// copy, records what it held, and hands back the model the report is made of.
#[test]
fn a_recorder_without_an_interface_hands_back_the_programs_end() {
    let path = temp("record");
    let origin = Origin { tool: "test".into(), ..Default::default() };
    let header = Header { version: mlv_format::file::VERSION, origin, target_pid: 7, ..Default::default() };
    let (in_tx, in_rx) = mpsc::channel();
    let (forward, rx) = mlv_core::pipeline();
    let cfg = WriterConfig { forward_exit_only: true, ..WriterConfig::default() };
    let recorder = Recorder::spawn(&path, &header, cfg, in_rx, forward, None, None).unwrap();
    in_tx.send(Message::Events(run())).unwrap();
    in_tx.send(Message::Events(end())).unwrap();
    drop(in_tx);
    let passed: Vec<Event> = rx
        .iter()
        .flat_map(|m| match m {
            Message::Events(events) => events,
            _ => Vec::new(),
        })
        .collect();
    assert!(matches!(passed[..], [Event { body: Body::Exit(_), .. }]), "{passed:?}");
    let (finished, model) = recorder.finish_and_model();
    finished.unwrap();
    let model = model.expect("the recording has the program's end");
    assert_eq!(found(&model), Some(leaks()));
    let report = mlv_tui::heap_end::HeapEnd::of(&model, 0, None).expect("the heap was traced");
    assert_eq!((report.ended.as_str(), report.lines[0].as_str()), ("exited with code 0", SAID));
    let replay = replayed(&path);
    assert_eq!(found(&replay), Some(leaks()));
    assert_eq!(mlv_tui::heap_end::HeapEnd::of(&replay, 0, None), Some(report), "a replay says the same");
}
