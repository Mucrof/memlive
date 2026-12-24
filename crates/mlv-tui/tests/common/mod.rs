#![allow(dead_code, reason = "each test uses a part of it")]

//! A program with a row for every list, and with its recording, for the tests
//! that press keys and look at the screen.

use std::fmt;
use std::ops::Deref;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, sync_channel};
use std::time::{Duration, Instant};

use mlv_core::computer::{BLOCK, Board, Page, Pages, Picture, Ram, Use};
use mlv_core::contents::CaptureRequest;
use mlv_core::leaks::keepers::{Keeper, Keepers, Kept};
use mlv_core::leaks::moment::HeapAsker;
use mlv_core::leaks::{Held, KnownHeap};
use mlv_core::memory::MemoryReader;
use mlv_core::pages::{PageFlags, PageRun};
use mlv_core::pointers::{Holder, PointerHit, PointerScanner, Pointers, Reachability};
use mlv_core::vma::classify;
use mlv_core::walk::{HeapWalk, WalkedArena};
use mlv_core::{Body, Event, Message, Perms, Source, Vma};
use mlv_format::{Header, Player, Reader, SaveRequest, Writer, WriterConfig};
use mlv_tui::app::Tab;
use mlv_tui::history::RecordingInfo;
use mlv_tui::{App, TargetSummary, ui};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use ratatui::style::{Color, Style};

pub const S: u64 = 1_000_000_000;
pub const EXE: u64 = 0x5555_5555_4000;
pub const DATA: u64 = 0x5555_5555_9000;
pub const HEAP: u64 = 0x5555_5557_0000;
pub const LIB: u64 = 0x7f00_1000_0000;
pub const STACKS: u64 = 0x7f00_2000_0000;
/// The region of a thread's arena.
pub const ARENA: u64 = 0x7f00_3000_0000;

/// The program's variable, which points to the first block.
pub const SESSIONS: u64 = DATA + 0x100;

pub fn block(i: u64) -> u64 {
    HEAP + 0x1000 * (i + 1)
}

pub fn map(ts: u64, start: u64, len: u64, perms: &str, name: &str) -> Event {
    let perms = Perms::parse(perms).unwrap();
    let kind = classify(perms, 0, Some(name));
    let v = Vma { start, end: start + len, perms, offset: 0, dev: (0, 0), inode: 0, kind, name: Some(name.into()) };
    Event::new(ts, Source::ProcPoll, Body::map(v))
}

/// What a scan finds: a pointer in each block, one in the variable, and one that
/// thread 2 has in a register.
pub struct Scans;

impl PointerScanner for Scans {
    fn who_points(&self, start: u64, _: u64, _: usize) -> Result<Pointers, String> {
        let hits = (0..6).map(|i| PointerHit { holder: Holder::Memory(block(i)), value: start });
        Ok(Pointers { hits: hits.collect(), ..Pointers::default() })
    }

    fn reachability(&self, _: &KnownHeap, _: Option<&HeapAsker>) -> Result<Reachability, String> {
        let some = |blocks, bytes| Held { blocks, bytes };
        let variable =
            Keeper::Variable { name: "sessions".into(), path: "/bin/shop".into(), start: SESSIONS, end: SESSIONS + 8 };
        let keeps = |keeper, at, all| Kept { keeper, at, all, only: all };
        let mut keepers = Keepers::default();
        keepers.kept =
            vec![keeps(variable, Some(SESSIONS), some(3, 900)), keeps(Keeper::Registers { tid: 2 }, None, some(1, 50))];
        (keepers.leaked, keepers.live) = (some(2, 400), some(6, 1350));
        (keepers.all_known, keepers.glibcs) = (true, true);
        let unreachable = vec![(block(4), block(4) + 200), (block(5), block(5) + 200)];
        let with_them = vec![some(0, 0); 2];
        let keepers = Arc::new(keepers);
        Ok(Reachability { unreachable, with_them, blocks: 6, reachable: 4, keepers, ..Reachability::default() })
    }
}

/// Each word of memory points 0x1000 further.
struct Bytes;

impl MemoryReader for Bytes {
    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<usize, String> {
        for (i, b) in buf.iter_mut().enumerate() {
            let at = addr + i as u64;
            *b = ((at & !7) + 0x1000).to_le_bytes()[at as usize % 8];
        }
        Ok(buf.len())
    }
}

/// What is on the screen: the text, in rows, and how each cell of it looks.
#[derive(Clone, PartialEq, Eq)]
pub struct Screen {
    text: String,
    looks: Vec<Style>,
    width: usize,
}

impl Screen {
    /// The words that are black on gray, as what a search found is.
    pub fn marked(&self) -> Vec<String> {
        let is_marked = |look: &Style| (look.fg, look.bg) == (Some(Color::Black), Some(Color::Gray));
        let mut words = vec![String::new()];
        for (row, looks) in self.text.lines().zip(self.looks.chunks(self.width)) {
            for (c, look) in row.chars().zip(looks) {
                match is_marked(look) {
                    true => words.last_mut().unwrap().push(c),
                    false if words.last().is_some_and(|word| !word.is_empty()) => words.push(String::new()),
                    false => {}
                }
            }
        }
        words.retain(|word| !word.is_empty());
        words
    }
}

impl Deref for Screen {
    type Target = str;

    fn deref(&self) -> &str {
        &self.text
    }
}

impl fmt::Display for Screen {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

/// With the rows that have a background, as the selected one of a list has.
impl fmt::Debug for Screen {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f)?;
        for (row, looks) in self.text.lines().zip(self.looks.chunks(self.width)) {
            let first = looks[looks.len() / 2].bg.map(|color| format!("{color:?}")).unwrap_or_default();
            writeln!(f, "{row} {}", first.replace("Reset", ""))?;
        }
        Ok(())
    }
}

/// A program with a row for every list, and its recording, which goes with it.
pub struct Session {
    pub app: App,
    /// The columns and rows of its screen.
    pub size: (u16, u16),
    /// Where the RAM of its computer is drawn.
    board: Arc<Board>,
    writer: Writer,
    path: PathBuf,
    _asked: (Receiver<Message>, Receiver<CaptureRequest>, mpsc::Receiver<SaveRequest>),
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

impl Session {
    pub fn new() -> Session {
        static MADE: AtomicU64 = AtomicU64::new(0);
        let made = MADE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("memlive-keys-{}-{made:05}.mlvr", std::process::id()));
        let cfg = WriterConfig { flush_every: Duration::ZERO, ..Default::default() };
        let writer = Writer::create(&path, &Header { version: 1, ..Default::default() }, cfg).unwrap();
        let player = Player::new(Reader::open_live(&path, writer.index()).unwrap());
        let info =
            RecordingInfo { path: path.clone(), stats: Default::default(), kept: false, limit: None, in_ram: false };
        let ((mark, marks), (copy, copies), (save, saves)) = (sync_channel(16), sync_channel(16), mpsc::channel());
        let target = TargetSummary { pid: 100, name: "shop".into(), launched: true, ..TargetSummary::default() };
        let app = App::new(target)
            .with_recording(player, info, mark)
            .with_capturer(copy)
            .with_saver(save)
            .with_pointer_scanner(Arc::new(Scans))
            .with_memory(Box::new(Bytes));
        let board = Arc::new(Board::default());
        let app = app.with_computer(board.clone());
        let mut session = Session { app, size: (120, 40), board, writer, path, _asked: (marks, copies, saves) };
        session.happens(events());
        session.screen();
        session.app.clear_status();
        session
    }

    /// The program did this, and the recording has it.
    pub fn happens(&mut self, events: Vec<Event>) {
        events.iter().for_each(|e| self.writer.push(e.clone()).unwrap());
        self.writer.tick().unwrap();
        self.app.ingest(Message::Events(events));
    }

    /// The screen, once what it looks for is there.
    pub fn screen(&mut self) -> Screen {
        let name = self.path.file_name().unwrap().to_string_lossy().into_owned();
        for _ in 0..1000 {
            self.app.tick(Duration::ZERO);
            let mut screen = draw(&mut self.app, self.size.0, self.size.1);
            if self.app.ram_view.is_some() && self.board.see(|_| ()).is_none() {
                self.board.begin(ram());
                screen = draw(&mut self.app, self.size.0, self.size.1);
            }
            // Another session has another recording.
            screen.text = screen.text.replace(&name, &"-".repeat(name.len()));
            let looks =
                ["looking for", "searching", "reading the", "scanning"].iter().any(|text| screen.contains(text));
            // The help explains all that.
            if !looks || self.app.tab == Tab::Help {
                return screen;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        panic!("it goes on looking:\n{}", draw(&mut self.app, self.size.0, self.size.1));
    }

    /// Presses `keys`: `⏎` is Enter, `⎋` Esc, `⌫` Backspace, `⇥` and `⇤` Tab and
    /// Shift+Tab, `⇟` and `⇞` PgDn and PgUp, `⇱` and `⇲` Home and End.
    pub fn press(&mut self, keys: &str) {
        press(&mut self.app, keys);
    }

    /// Presses `keys`, each as soon as the screen shows what the one before did.
    pub fn shows(&mut self, keys: &str) -> Screen {
        for key in keys.chars() {
            self.press(&key.to_string());
            if self.app.prompt.is_none() {
                self.screen();
            }
        }
        self.app.clear_status();
        self.screen()
    }
}

/// 128 MiB of RAM, with the heap in it. Half of the rest is free.
fn ram() -> Picture {
    let (ram, now) = (Ram::new(&[(0, 128 << 20)]), Instant::now());
    let mut picture = Picture::new(ram.clone());
    for i in 0..picture.blocks() {
        picture.read(i, &[if i % 2 == 0 { Use::Free } else { Use::Files }; BLOCK], now);
    }
    let mut pages = Pages::default();
    for i in 0..0x21 {
        let index = ram.index_of(0x1000 + i).unwrap();
        picture.find(index);
        pages.push(Page { addr: HEAP + 0x1000 * i, index, shared: false });
    }
    picture.end_look(Arc::new(pages), now, false);
    picture
}

pub fn events() -> Vec<Event> {
    let by = |ts: u64, tid, body| Event { ts_ns: ts, tid, src: Source::Agent, body };
    let mut events = vec![
        map(S, EXE, 0x5000, "r-xp", "/bin/shop"),
        map(S, DATA, 0x1000, "rw-p", "/bin/shop"),
        map(S, HEAP, 0x2_1000, "rw-p", "[heap]"),
        map(S, LIB, 0x20_0000, "r--p", "/usr/lib/libfoo.so"),
        map(S, STACKS, 0x4_0000, "rw-p", ""),
        map(S, ARENA, 0x1_0000, "rw-p", ""),
        map(S, ARENA + 0x1_0000, 0x3ff_0000, "---p", ""),
        by(S, 100, Body::HeapTraced { from_start: true }),
    ];
    for (tid, name, start) in [(100, "shop", STACKS), (2, "worker", STACKS + 0x1_0000)] {
        events.push(Event::new(S, Source::ProcPoll, Body::ThreadStart { tid, name: name.into() }));
        events.push(by(S, tid, Body::ThreadStack { tid, start, end: start + 0x8000, tls: 0 }));
    }
    for (id, site) in [(1, "make_session"), (2, "read_request")] {
        events.push(by(S, 100, Body::Stack { id, frames: vec![EXE + 0x10 * u64::from(id), EXE + 0x3000], cut: false }));
        events.push(by(S, 100, Body::StackNames { id, names: vec![site.into(), "main".into()] }));
    }
    for i in 0..6 {
        events.push(by((2 + i) * S, 100, Body::Alloc { addr: block(i), size: 300 - 20 * i, stack: 1 + i as u32 % 2 }));
    }
    let present = PageFlags(PageFlags::PRESENT);
    let runs = vec![PageRun { start: HEAP, end: HEAP + 0x2_1000, flags: present }];
    events.push(Event::new(8 * S, Source::PageScan, Body::PageRuns { start: HEAP, end: HEAP + 0x2_1000, runs }));
    let arena = |start, end, main| WalkedArena { heaps: vec![(start, end)], ..WalkedArena::new(start, main) };
    let arenas = vec![arena(HEAP, HEAP + 0x2_1000, true), arena(ARENA, ARENA + 0x1_0000, false)];
    let walk = HeapWalk { arenas, glibc: "2.43".into(), ..HeapWalk::default() };
    events.push(Event::new(8 * S, Source::Walker, Body::HeapWalk(Arc::new(walk))));
    // Freed without having been allocated.
    events.push(by(8 * S, 100, Body::Free { addr: block(20), size: None, stack: 2 }));
    events.push(Event::new(12 * S, Source::ProcPoll, Body::Mark { label: "now".into() }));
    events
}

pub fn draw(app: &mut App, width: u16, height: u16) -> Screen {
    let mut term = Terminal::new(TestBackend::new(width, height)).unwrap();
    term.draw(|f| ui::draw(f, app)).unwrap();
    let buf = term.backend().buffer();
    let text = (0..height).map(|y| (0..width).map(|x| buf[(x, y)].symbol()).collect::<String>() + "\n").collect();
    Screen { text, looks: buf.content.iter().map(|cell| cell.style()).collect(), width: width.into() }
}

pub fn codes(keys: &str) -> impl Iterator<Item = KeyEvent> {
    keys.chars().map(|key| {
        KeyEvent::from(match key {
            '⏎' => KeyCode::Enter,
            '⎋' => KeyCode::Esc,
            '⌫' => KeyCode::Backspace,
            '⇥' => KeyCode::Tab,
            '⇤' => KeyCode::BackTab,
            '↓' => KeyCode::Down,
            '↑' => KeyCode::Up,
            '⇟' => KeyCode::PageDown,
            '⇞' => KeyCode::PageUp,
            '⇱' => KeyCode::Home,
            '⇲' => KeyCode::End,
            key => KeyCode::Char(key),
        })
    })
}

pub fn press(app: &mut App, keys: &str) {
    codes(keys).for_each(|key| app.handle_key(key));
}

/// The last row, which names the keys.
pub fn hints(screen: &str) -> &str {
    screen.lines().last().unwrap().trim_end()
}

pub fn press_at(app: &mut App, (column, row): (u16, u16)) -> bool {
    let at = |kind| MouseEvent { kind, column, row, modifiers: KeyModifiers::NONE };
    let now = Instant::now();
    let acted = app.handle_mouse_at(at(MouseEventKind::Down(MouseButton::Left)), now);
    app.handle_mouse_at(at(MouseEventKind::Up(MouseButton::Left)), now);
    acted
}

pub fn click(app: &mut App, text: &str) {
    let screen = draw(app, 120, 40);
    let (y, row) = screen.lines().enumerate().find(|(_, row)| row.contains(text)).expect(text);
    let x = row[..row.find(text).unwrap()].chars().count();
    assert!(press_at(app, (x as u16, y as u16)));
}
