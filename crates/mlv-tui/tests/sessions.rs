//! Several processes in one interface: a child reported by the target gets a
//! session of its own, the process bar lists both, and `P` switches between
//! them.

use std::cell::Cell;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::mpsc::{self, SyncSender};
use std::time::{Duration, Instant};

use mlv_core::vma::classify;
use mlv_core::{Body, Event, Message, Perms, Source, Vma};
use mlv_tui::app::Tab;
use mlv_tui::{App, Follow, Processes, TargetSummary};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};

fn target(pid: u32, name: &str, parent: Option<u32>) -> TargetSummary {
    TargetSummary { pid, name: name.into(), parent, ..TargetSummary::default() }
}

fn heap(start: u64) -> Event {
    let perms = Perms::parse("rw-p").unwrap();
    let name: Option<Arc<str>> = Some("[heap]".into());
    let kind = classify(perms, 0, name.as_deref());
    Event::new(
        1,
        Source::ProcPoll,
        Body::map(Vma { start, end: start + 0x21000, perms, offset: 0, dev: (0, 0), inode: 0, name, kind }),
    )
}

/// Follows a child by giving it an interface fed through a channel the test
/// keeps; its sessions start when the test says so.
#[derive(Default)]
struct FakeFollow {
    asked: Vec<(u32, u32)>,
    ready: Vec<(u32, u32)>,
    feeds: Vec<SyncSender<Message>>,
    exited: Vec<u32>,
    unfollowed: Vec<u32>,
    declined: Vec<u32>,
}

/// The children from this one on have ended before memlive could follow them.
const SHORT: u32 = 88;

impl FakeFollow {
    fn start_all(&mut self) {
        self.ready.extend(self.asked.iter().copied());
    }
}

impl Follow for FakeFollow {
    fn follow(&mut self, child: u32, parent: u32, _name: &str, _inherited: Option<mlv_core::Model>) {
        self.asked.push((child, parent));
    }

    fn decline(&mut self, child: u32) {
        self.declined.push(child);
    }

    fn started(&mut self) -> Vec<(u32, Result<mlv_tui::sessions::Session, String>)> {
        let ready = std::mem::take(&mut self.ready);
        ready
            .into_iter()
            .map(|(child, parent)| {
                if child == 66 {
                    return (child, Err("no process with pid 66".to_string()));
                }
                let (tx, rx) = mpsc::sync_channel(4);
                tx.send(Message::Events(vec![heap(0x7000_0000)])).unwrap();
                self.feeds.push(tx);
                let mut app = App::new(target(child, "worker", Some(parent)));
                app.traced_only = child >= SHORT;
                (child, Ok((app, rx)))
            })
            .collect()
    }

    fn exited(&mut self, child: u32) {
        self.exited.push(child);
    }

    fn unfollow(&mut self, child: u32) {
        self.unfollowed.push(child);
    }
}

fn screen(procs: &mut Processes, w: u16, h: u16) -> String {
    let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
    term.draw(|f| procs.draw(f)).unwrap();
    let buf = term.backend().buffer().clone();
    let mut out = String::new();
    for y in 0..h {
        for x in 0..w {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    println!("{out}");
    out
}

fn key(c: char) -> KeyEvent {
    KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE)
}

#[test]
fn a_reported_child_gets_a_session_and_p_switches_to_it() {
    let (tx, rx) = mpsc::sync_channel(4);
    let mut parent = App::new(target(42, "server", None));
    parent.tab = Tab::Mappings;
    let mut procs = Processes::new(vec![(parent, rx)]);
    let mut follow = FakeFollow::default();
    tx.send(Message::Events(vec![
        heap(0x5555_0000_0000),
        Event::new(2, Source::Ebpf, Body::Fork { child: 66, name: "gone".into() }),
        Event::new(3, Source::Ebpf, Body::Fork { child: 77, name: "server".into() }),
    ]))
    .unwrap();
    procs.ingest(Instant::now() + Duration::from_secs(1));
    procs.follow_children(Some(&mut follow));
    assert_eq!(follow.asked, vec![(66, 42), (77, 42)], "each new child is asked for once");
    assert_eq!(procs.list.len(), 1, "sessions arrive once their collectors started");
    // Reported again (a /proc snapshot after eBPF) while starting: not
    // followed twice.
    tx.send(Message::Events(vec![Event::new(4, Source::ProcPoll, Body::Fork { child: 77, name: "server".into() })]))
        .unwrap();
    procs.ingest(Instant::now() + Duration::from_secs(1));
    follow.start_all();
    procs.follow_children(Some(&mut follow));
    assert_eq!(follow.asked.len(), 2);
    assert_eq!(procs.list.len(), 2, "the child that is gone gets no session");
    procs.ingest(Instant::now() + Duration::from_secs(1));

    let first = screen(&mut procs, 140, 30);
    let bar = first.lines().next().unwrap();
    assert!(bar.contains("42 server") && bar.contains("77 worker"), "{bar}");
    assert!(first.contains("pid 42 · attach"), "the parent is shown");
    assert!(first.contains("cannot follow child process 66 (gone)"), "the message of 77 is not over it");

    procs.handle_key(key('P'));
    assert_eq!(procs.active, 1);
    let second = screen(&mut procs, 140, 30);
    assert!(second.contains("pid 77 · child of 42"), "the child is shown");
    assert!(second.contains("Mappings"));
    assert_eq!(procs.shown().tab, Tab::Mappings, "the child's view starts as its parent's");
    assert!(second.contains("[heap]"), "its own stream is applied");
    // The look goes along when switching; where each looks does not.
    procs.handle_key(key('1'));
    procs.handle_key(key('c'));
    let mode = procs.shown().color_mode;
    procs.handle_key(key('-'));
    let zoom = procs.shown().grid.bytes_per_cell;
    procs.handle_key(key('P'));
    assert_eq!(procs.active, 0, "P wraps around");
    assert_eq!(procs.shown().color_mode, mode);
    assert_ne!(procs.shown().grid.bytes_per_cell, zoom);
}

/// The bar shows that a child has a session. So that is said over the same of another
/// child, but not over any other message.
#[test]
fn a_child_is_not_told_of_over_another_message() {
    let (tx, rx) = mpsc::sync_channel(4);
    let mut procs = Processes::new(vec![(App::new(target(42, "server", None)), rx)]);
    let mut follow = FakeFollow::default();
    let mut starts = |procs: &mut Processes, child: u32| {
        let fork = Body::Fork { child, name: "worker".into() };
        tx.send(Message::Events(vec![Event::new(3, Source::Ebpf, fork)])).unwrap();
        procs.ingest(Instant::now() + Duration::from_secs(1));
        procs.follow_children(Some(&mut follow));
        follow.start_all();
        procs.follow_children(Some(&mut follow));
        follow.asked.clear();
        procs.shown().status().unwrap_or_default().to_string()
    };
    assert!(starts(&mut procs, 77).starts_with("following child process 77 (worker)"));
    assert!(starts(&mut procs, SHORT).starts_with("child process 88 (worker) ended before"));
    assert!(starts(&mut procs, 78).starts_with("following child process 78 (worker)"));
    procs.shown().set_status("saved");
    assert_eq!([starts(&mut procs, 79), starts(&mut procs, SHORT + 1)], ["saved", "saved"]);
}

/// Without `-f`, a child is announced, by the name of the program that it executes. At
/// the fork it still has its parent's name, so memlive waits a moment.
#[test]
fn without_follow_a_child_is_only_announced() {
    type NameOf = Box<dyn Fn(u32, u32) -> Option<String>>;
    let announced = |forked_as: &str, name_of_child: Option<NameOf>| {
        let (tx, rx) = mpsc::sync_channel(4);
        let mut procs = Processes::new(vec![(App::new(target(42, "server", None)), rx)]);
        procs.name_of_child = name_of_child;
        let fork = Body::Fork { child: 77, name: forked_as.into() };
        tx.send(Message::Events(vec![Event::new(3, Source::Ebpf, fork)])).unwrap();
        procs.ingest(Instant::now() + Duration::from_secs(1));
        procs.follow_children(None);
        assert_eq!(procs.list.len(), 1);
        assert!(!screen(&mut procs, 140, 30).contains("started child process"), "its name is not known yet");
        let at = procs.tick_at(Instant::now()).expect("the loop comes back to tell of it");
        std::thread::sleep(at.saturating_duration_since(Instant::now()));
        procs.follow_children(None);
        let s = screen(&mut procs, 140, 30);
        assert!(!s.lines().next().unwrap().contains("processes"), "no process bar for one process");
        s
    };
    let notes: NameOf = Box::new(|parent, child| (parent == 42 && child == 77).then(|| "notes".into()));
    let s = announced("server", Some(notes));
    let how = "To watch child processes too, start memlive with -f";
    assert!(s.contains(&format!("process 42 started child process 77 (notes). {how}")), "{s}");
    // Of a child that has ended, or on another machine, there is only the name at the
    // fork. Its parent's name says nothing about it.
    let s = announced("server", Some(Box::new(|_, _| None)));
    assert!(s.contains(&format!("process 42 started child process 77. {how}")), "{s}");
    let s = announced("ls", None);
    assert!(s.contains(&format!("process 42 started child process 77 (ls). {how}")), "{s}");
}

/// A viewer of `memlive serve` whose collector went away: nothing more
/// will come, and the header says so rather than LIVE. The timeline ends there:
/// nobody knows what the program does after it.
#[test]
fn a_live_view_whose_stream_ended_says_so() {
    let now = Rc::new(Cell::new(1));
    let clock = now.clone();
    let (tx, rx) = mpsc::sync_channel(4);
    let app = App::new(target(42, "server", None)).with_clock(move || clock.get());
    let mut procs = Processes::new(vec![(app, rx)]);
    tx.send(Message::Events(vec![heap(0x5555_0000_0000)])).unwrap();
    procs.ingest(Instant::now() + Duration::from_secs(1));
    now.set(3_000_000_001);
    let shown = screen(&mut procs, 140, 30);
    assert!(shown.lines().next().unwrap().contains("● LIVE ") && shown.contains("● LIVE +3s · session 3s"), "{shown}");
    drop(tx);
    procs.ingest(Instant::now() + Duration::from_secs(1));
    now.set(9_000_000_001);
    let shown = screen(&mut procs, 140, 30);
    assert!(shown.lines().next().unwrap().contains("■ NO MORE DATA ") && !shown.contains("LIVE"), "{shown}");
    assert!(shown.contains("■ NO MORE DATA +3.0s · session 3.0s"), "{shown}");
}

/// So does one that lost its connection to serve, which it says in a warning
/// while its stream stays open, for what it has to be saved. The warning of a
/// process that sent something has a time, and is kept with its messages.
#[test]
fn a_view_that_lost_its_connection_is_no_longer_live() {
    let text = format!("memlive serve has ended: {}", mlv_core::NOTHING_MORE);
    let timed = Message::warning(3, mlv_core::Collector::Interface, text.as_str());
    for (lost, unread) in [(timed, 1), (Message::Warning(text), 0)] {
        let (tx, rx) = mpsc::sync_channel(4);
        let mut procs = Processes::new(vec![(App::new(target(42, "server", None)), rx)]);
        tx.send(Message::Events(vec![heap(0x5555_0000_0000)])).unwrap();
        tx.send(lost).unwrap();
        procs.ingest(Instant::now() + Duration::from_secs(1));
        let shown = screen(&mut procs, 140, 30);
        let header = shown.lines().next().unwrap();
        assert!(header.contains("NO MORE DATA") && !header.contains("LIVE"), "{header}");
        assert!(shown.contains(&format!("memlive serve has ended: {}", mlv_core::NOTHING_MORE)), "{shown}");
        assert_eq!(procs.shown().unread(), unread);
    }
}

/// What comes over a slow connection shows the program as it was, and the header
/// says how long ago, until the events come in time again.
#[test]
fn a_view_that_shows_events_late_says_how_late() {
    const S: u64 = 1_000_000_000;
    let now = Rc::new(Cell::new(100 * S));
    let clock = now.clone();
    let (tx, rx) = mpsc::sync_channel(4);
    let app = App::new(target(42, "server", None)).with_clock(move || clock.get());
    let mut procs = Processes::new(vec![(app, rx)]);
    let steps = [(100, 97, "● LIVE "), (101, 101, "● LIVE "), (103, 91, "● LIVE, 12s late "), (105, 104, "● LIVE ")];
    for (at, happened, says) in steps {
        now.set(at * S);
        tx.send(Message::Events(vec![Event { ts_ns: happened * S, ..heap(0x5555_0000_0000 + at * 0x100_0000) }]))
            .unwrap();
        procs.ingest(Instant::now() + Duration::from_secs(1));
        let shown = screen(&mut procs, 140, 30);
        let header = shown.lines().next().unwrap();
        assert!(header.contains(&format!("{says}cell")), "{header}");
    }
}

#[test]
fn the_bar_keeps_the_shown_process_when_they_do_not_all_fit() {
    let mut sessions = Vec::new();
    let mut feeds = Vec::new();
    for pid in 100..112 {
        let (tx, rx) = mpsc::sync_channel(1);
        feeds.push(tx);
        sessions.push((App::new(target(pid, "a-rather-long-name", None)), rx));
    }
    let mut procs = Processes::new(sessions);
    for _ in 0..9 {
        procs.handle_key(key('P'));
    }
    let s = screen(&mut procs, 100, 20);
    let bar = s.lines().next().unwrap();
    assert!(bar.contains("109 a-rather-long-name"), "{bar}");
    assert!(bar.contains('‹') && bar.contains('›'), "the others are counted: {bar}");
}

#[test]
fn an_ended_child_makes_room_for_a_new_one() {
    let (tx, rx) = mpsc::sync_channel(64);
    let mut procs = Processes::new(vec![(App::new(target(42, "server", None)), rx)]);
    let mut follow = FakeFollow::default();
    let fork = |child: u32| Event::new(child as u64, Source::Ebpf, Body::Fork { child, name: "server".into() });
    let max = mlv_tui::sessions::MAX_PROCESSES as u32;
    tx.send(Message::Events((1..max).map(|c| fork(100 + c)).collect())).unwrap();
    procs.ingest(Instant::now() + Duration::from_secs(1));
    procs.follow_children(Some(&mut follow));
    follow.start_all();
    procs.follow_children(Some(&mut follow));
    assert_eq!(procs.list.len(), max as usize, "full");
    // One more while every child runs: not followed.
    tx.send(Message::Events(vec![fork(200)])).unwrap();
    procs.ingest(Instant::now() + Duration::from_secs(1));
    procs.follow_children(Some(&mut follow));
    assert!(!follow.asked.iter().any(|&(c, _)| c == 200));
    // The second child exits: its session stays a while, then the next
    // child takes its place.
    let ended = [
        Body::HeapTraced { from_start: true },
        Body::Alloc { addr: 0x1000, size: 24, stack: 0 },
        Body::Exit(Default::default()),
    ];
    let ended = ended.map(|body| Event::new(9, Source::ProcPoll, body)).to_vec();
    follow.feeds[1].send(Message::Events(ended)).unwrap();
    procs.ingest(Instant::now() + Duration::from_secs(1));
    tx.send(Message::Events(vec![fork(201)])).unwrap();
    procs.ingest(Instant::now() + Duration::from_secs(1));
    procs.follow_children(Some(&mut follow));
    assert_eq!(follow.exited, vec![102], "its collectors can stop");
    assert!(follow.unfollowed.is_empty(), "an ended child's session is kept for a while");
    assert!(!follow.asked.iter().any(|&(c, _)| c == 201));
    assert!(follow.declined.contains(&201));
    procs.keep_ended = Duration::ZERO;
    tx.send(Message::Events(vec![fork(202)])).unwrap();
    procs.ingest(Instant::now() + Duration::from_secs(1));
    procs.follow_children(Some(&mut follow));
    assert_eq!(follow.unfollowed, vec![102]);
    assert!(follow.asked.iter().any(|&(c, _)| c == 202));
    assert!(procs.list.iter().all(|p| p.app.target.pid != 102));
    // What its heap held is in the report at the end all the same.
    procs.leave();
    let heaps: Vec<(u32, String)> =
        procs.ends().into_iter().filter_map(|e| Some((e.pid, e.heap?.lines.swap_remove(0)))).collect();
    let [(102, said)] = &heaps[..] else { panic!("{heaps:?}") };
    assert!(said.starts_with("24 B in 1 block still live"), "{said}");
}

/// Once the user quit, the status line says that the program memlive started
/// is being ended, whichever process is shown, rather than stand still for a
/// second without a word. One that has ended already, or that memlive did not
/// start, is not spoken of.
#[test]
fn quitting_says_that_the_program_is_being_ended() {
    let said = |launched: bool, ended: bool| {
        let (tx, rx) = mpsc::sync_channel(4);
        let (_child, of_child) = mpsc::sync_channel(4);
        let parent = App::new(target(42, "server", None));
        let mut procs = Processes::new(vec![(parent, rx), (App::new(target(43, "worker", Some(42))), of_child)]);
        procs.handle_key(key('P'));
        // A prompt a signal to memlive left open.
        procs.handle_key(key('g'));
        if launched {
            procs.signal_program = Some(Box::new(|_| ()));
        }
        if ended {
            let exit = Event::new(9, Source::ProcPoll, Body::Exit(Default::default()));
            tx.send(Message::Events(vec![exit])).unwrap();
        }
        procs.ingest(Instant::now() + Duration::from_secs(1));
        procs.stopping();
        let s = screen(&mut procs, 80, 30);
        assert!(s.contains("stopping…") && s.contains("child of 42"), "{s}");
        s.contains("stopping server. If it has not exited after a second, memlive kills it")
    };
    assert!(said(true, false));
    assert!(!said(true, true) && !said(false, false));
}

/// A click on a process in the bar shows it, one on the count of those that do
/// not fit the nearest of them, and one on the key of the next that one. While
/// something is typed into a prompt, the bar takes none.
#[test]
fn a_click_on_the_bar_shows_that_process() {
    let sessions = (0..12).map(|i| (App::new(target(100 + i, "worker", None)), mpsc::channel().1)).collect();
    let mut procs = Processes::new(sessions);
    // Each comes long after the one before, and is the first of two presses, the
    // second of which does nothing: the bar can have another process there then.
    let mut now = Instant::now();
    let mut click = |procs: &mut Processes, text: &str, w: u16, h: u16| {
        let bar = screen(procs, w, h).lines().next().unwrap().to_string();
        let at = bar.find(text).unwrap_or_else(|| panic!("{text:?} is not in {bar:?}"));
        let column = bar[..at].chars().count() as u16;
        let kind = MouseEventKind::Down(MouseButton::Left);
        let press = MouseEvent { kind, column, row: 0, modifiers: KeyModifiers::NONE };
        now += Duration::from_secs(5);
        let (acted, shown) = (procs.handle_mouse_at(press, now), procs.active);
        screen(procs, w, h);
        assert!(!procs.handle_mouse_at(press, now + Duration::from_millis(200)), "{text}");
        assert_eq!(procs.active, shown, "{text}");
        (acted, shown)
    };
    for (w, h, fit) in [(80, 24, 4), (250, 70, 12)] {
        procs.active = 0;
        assert_eq!(click(&mut procs, "102 worker", w, h), (true, 2), "at {w}×{h}");
        assert!(procs.shown().status().unwrap().starts_with("process 102 "), "{:?}", procs.shown().status());
        assert_eq!(click(&mut procs, "102 worker", w, h), (false, 2), "it is shown");
        assert_eq!(click(&mut procs, "P next", w, h), (true, 3));
        assert_eq!(click(&mut procs, "processes", w, h), (false, 3));
        if fit < 12 {
            let bar = screen(&mut procs, w, h).lines().next().unwrap().to_string();
            let hidden = (0..12).filter(|i| !bar.contains(&format!("{} worker", 100 + i))).collect::<Vec<_>>();
            let after = *hidden.iter().find(|&&i| i > 3).unwrap();
            assert_eq!(click(&mut procs, "›", w, h), (true, after));
        }
        procs.active = 3;
        procs.handle_key(key('/'));
        assert_eq!(click(&mut procs, "102 worker", w, h), (false, 3));
        procs.handle_key(KeyEvent::from(KeyCode::Esc));
    }
}
