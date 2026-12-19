//! A saved screen, of a session in which every text the program chooses
//! tries to get out of the place it is put in.

use std::path::PathBuf;
use std::sync::Arc;

use mlv_core::contents::Capture;
use mlv_core::leaks::ExitScan;
use mlv_core::walk::HeapWalk;
use mlv_core::{
    Body, Collector, Counters, Event, ExitInfo, FrameName, Layers, Loss, Perms, Source, SourceLine, Vma, VmaKind,
};
use mlv_format::{Header, Origin, Player, Reader, Writer, WriterConfig};
use mlv_tui::app::Tab;
use mlv_tui::history::Moment;
use mlv_tui::share::screen::{Screen, off_screen};
use mlv_tui::{App, Processes, TargetSummary};
use ratatui::crossterm::event::{KeyCode, KeyEvent};

const S: u64 = 1_000_000_000;
const ARENA: u64 = 0x7f00_0000_0000;

/// Ends an element and an attribute, starts a script in each, and has a
/// terminal retitle itself, set its clipboard and write backwards.
const HOSTILE: &str = "x\"'></title></text><script>alert(1)</script><img src=x onerror=alert(2)>&lt;\u{1b}]0;t\u{7}\u{1b}]52;c;eA==\u{7}\u{9b}2J\u{202e}z";

/// The bytes of the program's memory that the session keeps.
const KEPT: &[u8; 16] = b"kept-with-X-0123";

/// A directory of a test's own, removed when dropped.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!("memlive-share-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        Dir(dir)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn vma(start: u64, len: u64, name: &str, inode: u64) -> Vma {
    Vma {
        start,
        end: start + len,
        perms: Perms { read: true, write: true, exec: false, shared: false },
        offset: 0,
        dev: (8, 1),
        inode,
        name: Some(name.into()),
        kind: if inode == 0 { VmaKind::Heap } else { VmaKind::ReadOnly },
    }
}

/// Twenty seconds of a program that calls everything `text`: 200 blocks of
/// 1 KiB from a site that only grows, as many of 64 bytes from one that
/// frees them, a double free, marks, and losses at the end.
fn session(text: &str) -> Vec<Event> {
    let text: Arc<str> = text.into();
    let source = |function: String| {
        let file = Some(format!("/src/{text}.c").into());
        FrameName::new(vec![SourceLine { function: function.into(), file, line: 12 }]).unwrap()
    };
    let name_stack = |id, function: &str| {
        let names =
            vec![FrameName::from("malloc"), source(format!("{function} {text}")), source(format!("main {text}"))];
        [
            Body::Stack { id, frames: vec![0x1010, 0x1020 + u64::from(id) * 16, 0x1030], cut: id == 2 },
            Body::StackNames { id, names },
        ]
    };
    let mut kept = Capture::new(ARENA, ARENA + 4096, text.clone());
    kept.push_copied(ARENA, &KEPT.repeat(256));
    let mut out = vec![
        Event::new(S, Source::ProcPoll, Body::map(vma(0x1000, 0x1000, &format!("/lib/{text}.so"), 9))),
        Event::new(S, Source::ProcPoll, Body::map(vma(ARENA, 1 << 20, "[heap]", 0))),
        Event::new(S, Source::ProcPoll, Body::ThreadStart { tid: 7, name: text.clone() }),
        Event::new(S, Source::Agent, Body::HeapTraced { from_start: true }),
    ];
    for (id, function) in [(1, "grows"), (2, "frees"), (3, "twice")] {
        out.extend(name_stack(id, function).map(|b| Event::new(S, Source::Agent, b)));
    }
    let agent = |ts, body| Event { tid: 7, ..Event::new(ts, Source::Agent, body) };
    for i in 0..200u64 {
        let t = S + (i + 1) * S / 10;
        out.push(agent(t, Body::Alloc { addr: ARENA + 0x1000 + i * 2048, size: 1024, stack: 1 }));
        out.push(agent(t + 1, Body::Alloc { addr: ARENA + 0x9_0000, size: 64, stack: 2 }));
        out.push(agent(t + 2, Body::Free { addr: ARENA + 0x9_0000, size: None, stack: 3 }));
        // Much is given back at the end, and the kernel forgets the peak.
        let rss = (2 << 20) + if i < 190 { i * 4096 } else { 0 };
        let counters = Counters { rss, rss_peak: rss, threads: 1, ..Default::default() };
        out.push(Event::new(t + 3, Source::ProcPoll, Body::Counters(Box::new(counters))));
    }
    let end = S + 20 * S + 10;
    out.extend([
        agent(end, Body::Free { addr: ARENA + 0x9_0000, size: None, stack: 3 }),
        agent(end + 1, Body::PoolAlloc { pool: text.clone(), addr: ARENA + 0x8_0000, size: 32, stack: 1 }),
        Event::new(end + 2, Source::Agent, Body::Mark { label: text.clone() }),
        Event::new(end + 3, Source::Launcher, Body::Mark { label: text.clone() }),
        Event::new(end + 4, Source::ProcPoll, Body::Contents(Arc::new(kept))),
        Event::new(end + 5, Source::ProcPoll, Body::Fork { child: 8, name: text.clone() }),
        Event::new(end + 6, Source::ProcPoll, Body::ThreadRename { tid: 7, name: text.clone() }),
        Event::new(
            end + 7,
            Source::Agent,
            Body::HeapWalk(Arc::new(HeapWalk {
                skipped: vec![text.to_string()],
                glibc: text.to_string(),
                ..Default::default()
            })),
        ),
        Event::warning(end + 8, Collector::Agent, text.clone()),
        Event::new(end + 9, Source::ProcPoll, Body::Collection { method: text.clone() }),
        Event::new(end + 10, Source::ProcPoll, Body::Collection { method: format!("{text} 2").into() }),
        Event::new(end + 11, Source::Agent, Body::Lost { loss: Loss::AgentRing, count: 12 }),
        Event::new(
            end + 12,
            Source::ProcPoll,
            Body::Fault { from: Collector::Walker, stops: Layers::NONE, text: text.clone() },
        ),
        Event::new(end + 13, Source::ProcPoll, Body::ExitScan(Arc::new(ExitScan::nothing(text.clone())))),
        Event::new(end + S, Source::ProcPoll, Body::Exit(ExitInfo { code: Some(3), ..Default::default() })),
    ]);
    out
}

/// The session of [`session`] as a recording.
fn recording(dir: &Dir, text: &str) -> PathBuf {
    recorded(dir, text, WriterConfig { keyframe_every_events: 100, ..WriterConfig::default() })
}

fn recorded(dir: &Dir, text: &str, cfg: WriterConfig) -> PathBuf {
    let path = dir.0.join("s.mlvr");
    let origin = Origin { tool: "memlive 0".into(), collection: text.into(), page_size: 4096, ..Default::default() };
    let header = Header {
        version: mlv_format::file::VERSION,
        origin,
        created_unix_ms: 1_000_000_000_000,
        host: text.into(),
        target_pid: 7,
        target_name: text.into(),
        target_cmdline: format!("./{text} --level {text}"),
        launched: true,
        residency: text.into(),
        ..Default::default()
    };
    let cfg = WriterConfig { summarizer: Some(mlv_tui::history::summarizer), ..cfg };
    let mut writer = Writer::create(&path, &header, cfg).unwrap();
    session(text).into_iter().try_for_each(|e| writer.push(e)).unwrap();
    writer.finish().unwrap();
    path
}

/// A replay of it, as `memlive replay` opens one.
fn replay(reader: Reader) -> App {
    let h = reader.header();
    let target = TargetSummary {
        pid: h.target_pid,
        name: h.target_name.clone(),
        cmdline: h.target_cmdline.clone(),
        launched: h.launched,
        ..TargetSummary::default()
    };
    let mut app = App::new(target);
    app.truecolor = true;
    app.replaying(Player::new(reader))
}

/// The names of the elements `markup` starts, each once.
fn elements(markup: &str) -> Vec<String> {
    let name = |s: &str| s.chars().take_while(|c| c.is_ascii_alphanumeric()).collect::<String>();
    let mut names: Vec<String> = markup.split('<').skip(1).map(name).filter(|n| !n.is_empty()).collect();
    names.sort();
    names.dedup();
    names
}

/// Holds `markup` to the elements memlive writes, with the hostile text in
/// it as text.
fn only_has(markup: &str, allowed: &[&str]) {
    let strange: Vec<String> = elements(markup).into_iter().filter(|e| !allowed.contains(&e.as_str())).collect();
    assert!(strange.is_empty(), "elements of nobody's: {strange:?}");
    assert!(!markup.contains("onerror=alert(2)>"), "a tag ends with the program's text");
    assert!(markup.contains("&lt;script&gt;alert(1)&lt;/script&gt;"), "the text is shown as it is");
    let acted_on: Vec<char> = markup.chars().filter(|&c| c != '\n' && mlv_core::text::is_unsafe(c)).collect();
    assert!(acted_on.is_empty(), "{acted_on:?}");
}

fn press(procs: &mut Processes, code: KeyCode) {
    procs.handle_key(KeyEvent::from(code));
}

/// Draws the screen as the terminal does, and gives its text.
fn draw(procs: &mut Processes) -> String {
    let cells = off_screen((150, 44), |f| procs.draw(f));
    Screen { cells, title: String::new() }.text()
}

/// Answers the prompt with `name`.
fn type_name(procs: &mut Processes, name: &str) {
    let offered = procs.list[0].app.prompt.as_ref().expect("a name is asked for").input.chars().count();
    (0..offered).for_each(|_| press(procs, KeyCode::Backspace));
    name.chars().for_each(|c| press(procs, KeyCode::Char(c)));
    press(procs, KeyCode::Enter);
}

/// `S` saves the screen as it was when it was pressed, on any tab, in either
/// format, under a name asked for, and never over a file that is there.
/// Whatever the program is called, the file holds it as text.
#[test]
fn a_screen_is_saved_as_it_is() {
    let dir = Dir::new("screen");
    let app = replay(Reader::open(&recording(&dir, HOSTILE)).unwrap());
    let mut procs = Processes::new(vec![(app, std::sync::mpsc::channel().1)]);
    const PICTURE: &[&str] = &["xml", "svg", "title", "rect", "path", "g", "text"];
    for (i, tab) in Tab::ALL.into_iter().enumerate() {
        press(&mut procs, KeyCode::Char(char::from(b'1' + i as u8)));
        assert_eq!(procs.list[0].app.tab, tab);
        let before = draw(&mut procs);
        press(&mut procs, KeyCode::Char('S'));
        assert!(draw(&mut procs).contains("save this screen as (.svg or .html"), "{tab:?}");
        let path = dir.0.join(format!("{tab:?}.html"));
        type_name(&mut procs, path.to_str().unwrap());
        assert!(draw(&mut procs).contains("saved this screen ("), "{tab:?}: {}", draw(&mut procs));
        let html = std::fs::read_to_string(&path).unwrap();
        only_has(&html, &[PICTURE, &["html", "head", "meta", "style", "body", "details", "summary", "pre"]].concat());
        let text = html.split("<pre>\n").nth(1).unwrap().split("\n</pre>").next().unwrap();
        assert_eq!(text, mlv_tui::share::escaped(before.trim_end_matches('\n')).replace("\\u{a}", "\n"), "{tab:?}");
        // The same name again: the file stays.
        press(&mut procs, KeyCode::Char('S'));
        type_name(&mut procs, path.to_str().unwrap());
        assert!(draw(&mut procs).contains("exists already"), "{}", draw(&mut procs));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), html);
    }
    // A picture alone, which a name without an extension gives too.
    press(&mut procs, KeyCode::Char('S'));
    type_name(&mut procs, dir.0.join("picture").to_str().unwrap());
    let svg = std::fs::read_to_string(dir.0.join("picture.svg")).unwrap();
    assert!(svg.starts_with("<?xml"), "{svg}");
    only_has(&svg, PICTURE);
    press(&mut procs, KeyCode::Char('S'));
    type_name(&mut procs, "picture.png");
    assert!(draw(&mut procs).contains("not as .png: nothing saved"), "{}", draw(&mut procs));
    // What was saved is said again after the session, with the moment it
    // shows, though another is shown by the time it has a name.
    procs.list[0].app.follow_moment(Moment::At(S + 5 * S));
    draw(&mut procs);
    press(&mut procs, KeyCode::Char('S'));
    procs.list[0].app.follow_moment(Moment::At(S + 7 * S));
    type_name(&mut procs, dir.0.join("fifth.svg").to_str().unwrap());
    let saved = procs.ends().remove(0).saved;
    assert_eq!(saved.len(), Tab::ALL.len() + 2, "{saved:?}");
    assert!(saved.last().unwrap().contains(") at +5.0s ("), "{saved:?}");
    assert!(std::fs::read_to_string(dir.0.join("fifth.svg")).unwrap().contains("(pid 7) at +5.0s</title>"));
}

/// At every width the question for the file's name is whole, with the name
/// offered, and says it if bytes of the program's memory were left out.
#[test]
fn the_question_for_a_name_leaves_room_for_it() {
    let dir = Dir::new("question");
    let mut app = replay(Reader::open(&recording(&dir, "demo")).unwrap());
    app.follow_moment(Moment::At(S + 20 * S + 20));
    app.jump_to(ARENA);
    let mut procs = Processes::new(vec![(app, std::sync::mpsc::channel().1)]);
    let asked = |procs: &mut Processes, width: u16| {
        let draw = |procs: &mut Processes| off_screen((width, 24), |f| procs.draw(f));
        draw(procs);
        press(procs, KeyCode::Char('S'));
        let text = Screen { cells: draw(procs), title: String::new() }.text();
        press(procs, KeyCode::Esc);
        text.lines().last().unwrap().to_string()
    };
    for left_out in [false, true] {
        if left_out {
            press(&mut procs, KeyCode::Char('x'));
        }
        for width in 60..=200 {
            let line = asked(&mut procs, width);
            assert!(line.starts_with("save ") && line.ends_with(": demo-7.svg█"), "at {width}: {line}");
            assert_eq!(line.contains("kept with X"), left_out, "at {width}: {line}");
        }
        let at_80 = match left_out {
            false => "save this screen as (.svg or .html; Esc: not saved): demo-7.svg█",
            true => "save screen without contents kept with X as: demo-7.svg█",
        };
        assert_eq!(asked(&mut procs, 80), at_80);
    }
}

/// The bytes of memory a recording kept with `X` show in the hex view, and
/// are left out of the screen saved from it, which says so.
#[test]
fn a_saved_screen_leaves_out_memory_kept_in_a_recording() {
    let dir = Dir::new("kept");
    let mut app = replay(Reader::open(&recording(&dir, "demo")).unwrap());
    app.follow_moment(Moment::At(S + 20 * S + 20));
    app.jump_to(ARENA);
    let mut procs = Processes::new(vec![(app, std::sync::mpsc::channel().1)]);
    draw(&mut procs);
    press(&mut procs, KeyCode::Char('x'));
    let kept = std::str::from_utf8(KEPT).unwrap();
    // The inspector reads them as numbers.
    let number = format!("{:016x}", u64::from_le_bytes(KEPT[..8].try_into().unwrap()));
    let shown = draw(&mut procs);
    assert!(shown.contains(kept) && shown.contains(&number), "{shown}");
    press(&mut procs, KeyCode::Char('S'));
    assert!(draw(&mut procs).contains("without the memory contents kept with X"), "{}", draw(&mut procs));
    let path = dir.0.join("hex.html");
    type_name(&mut procs, path.to_str().unwrap());
    let html = std::fs::read_to_string(&path).unwrap();
    let hex: String = KEPT.iter().map(|b| format!("{b:02x} ")).collect();
    assert!(!html.contains(kept) && !html.contains(hex.trim()) && !html.contains("6b 65 70"), "{html}");
    assert!(!html.contains(&number), "{html}");
    assert!(html.contains("memory kept at demo"), "the hex view itself is there: {html}");
    assert!(draw(&mut procs).contains(kept), "the terminal shows them on");
}
