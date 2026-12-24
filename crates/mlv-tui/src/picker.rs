//! The process picker: `memlive top`, and `memlive attach` given no pid.
//!
//! It lists the processes memlive may watch (the user's own, or all of them
//! as root) with their resident memory and how much it grew over the last
//! ten seconds, read from /proc once a second without root or ptrace, and
//! gives back the one chosen. It runs before the session, on a terminal of
//! its own, which it restores before returning.
//!
//! `memlive attach NAME` lists only the processes that the name means, until the user
//! types another filter.

use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::Read as _;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::Result;
use mlv_core::units::format_size_short;
use ratatui::Frame;
use ratatui::crossterm::event::{
    Event as TermEvent, KeyCode, KeyEvent, KeyEventKind, MouseButton, MouseEvent, MouseEventKind,
};
use ratatui::layout::{Constraint, Layout, Position, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Cell, Paragraph, Row, Table, TableState};

use crate::app::mouse::Presses;
use crate::input::{Next, TermInput};
use crate::terminal::Screen;
use crate::typing::{Typed, alone, ctrl, edit};

mod by_name;

pub use by_name::{ByName, Has, Named, find, names};

/// How far back growth is measured.
const GROWTH_OVER: Duration = Duration::from_secs(10);
/// How often /proc is read again.
const REFRESH: Duration = Duration::from_secs(1);
/// How long a frame waits for a terminal that has not taken the last one,
/// before the keys pressed meanwhile are looked at.
const BUSY: Duration = Duration::from_millis(250);

/// A process as one read of /proc saw it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Proc {
    pub pid: u32,
    /// Start time in clock ticks since boot (`stat` field 22): with the pid,
    /// it tells a process from a later one given the same pid.
    pub start: u64,
    pub uid: u32,
    pub rss: u64,
    pub threads: u32,
    /// The program's name, as the kernel has it.
    pub name: String,
    /// The name of the program's file; empty if this user may not see it.
    pub file: String,
    pub command: String,
    /// The arguments in `command`, with what the program was started as first.
    pub args: Vec<String>,
}

/// The fields of `/proc/PID/status` the list needs: (real uid, RSS in
/// bytes, threads, name). None for a kernel thread, which has no RSS line
/// (and no memory map to watch).
pub fn parse_status(text: &str) -> Option<(u32, u64, u32, String)> {
    let mut uid = None;
    let mut rss = None;
    let mut threads = 1;
    let mut name = String::new();
    for line in text.lines() {
        let Some((key, value)) = line.split_once(":\t") else { continue };
        match key {
            // It can have spaces at its ends. The kernel writes a backslash in it as two, and a
            // line break as `\n`.
            "Name" => {
                let parts: Vec<String> = value.split(r"\\").map(|part| part.replace(r"\n", "\n")).collect();
                name = parts.join(r"\");
            }
            "Uid" => uid = value.split_whitespace().next().and_then(|u| u.parse().ok()),
            "VmRSS" => rss = value.strip_suffix("kB").and_then(|k| k.trim().parse::<u64>().ok()).map(|k| k * 1024),
            "Threads" => threads = value.trim().parse().unwrap_or(1),
            _ => {}
        }
    }
    Some((uid?, rss?, threads, name))
}

/// The start time (field 22) of a `/proc/PID/stat` line. The name, field
/// 2, is in parentheses and may hold spaces and parentheses itself, so the
/// fields are counted from after the last `)`.
pub fn parse_start(stat: &str) -> Option<u64> {
    let rest = &stat[stat.rfind(')')? + 1..];
    // Field 3 is the first after the name: field 22 is the twentieth.
    rest.split_whitespace().nth(19)?.parse().ok()
}

/// The arguments in `/proc/PID/cmdline`, which separates them by zero bytes.
fn arguments(raw: &[u8]) -> Vec<String> {
    raw.split(|&b| b == 0).filter(|a| !a.is_empty()).map(|a| String::from_utf8_lossy(a).into_owned()).collect()
}

/// `args` as a command line, or the name in brackets when there are none.
fn command_line(args: &[String], name: &str) -> String {
    if args.is_empty() { format!("[{name}]") } else { args.join(" ") }
}

/// The processes that `uid` may watch (every one for root), but not the one that asks. The
/// largest comes first.
pub fn processes(uid: u32) -> Vec<Proc> {
    let mut procs = read_processes(uid, std::process::id());
    procs.sort_by_key(|p| (std::cmp::Reverse(p.rss), p.pid));
    procs
}

/// The processes `uid` may watch (every one for root), except `own`.
///
/// The kernel writes the files in `/proc` as they are read, and that takes nearly all of the
/// time. So several threads read them.
fn read_processes(uid: u32, own: u32) -> Vec<Proc> {
    const THREADS: usize = 4;
    let Ok(dir) = std::fs::read_dir("/proc") else { return Vec::new() };
    let pids = dir.flatten().filter_map(|entry| entry.file_name().to_str()?.parse().ok());
    let pids: Vec<u32> = pids.filter(|&pid| pid != own).collect();
    let read = |pids: &[u32]| -> Vec<Proc> {
        let mut buffer = vec![0; 1 << 16];
        pids.iter().filter_map(|&pid| read_process(pid, uid, &mut buffer)).collect()
    };
    let (first, others) = pids.split_at(pids.len().div_ceil(THREADS));
    std::thread::scope(|scope| {
        let start = |pids| (pids, std::thread::Builder::new().spawn_scoped(scope, move || read(pids)));
        let others: Vec<_> = others.chunks(first.len().max(1)).map(start).collect();
        let mut procs = read(first);
        for (pids, reader) in others {
            procs.extend(match reader {
                Ok(reader) => reader.join().expect("the thread that reads processes"),
                // The system allows no more threads.
                Err(_) => read(pids),
            });
        }
        procs
    })
}

/// The process `pid`, if it is there and `uid` may watch it. Its files are read into `buffer`.
fn read_process(pid: u32, uid: u32, buffer: &mut Vec<u8>) -> Option<Proc> {
    let base = PathBuf::from(format!("/proc/{pid}"));
    // The kernel cuts a long name, also in the middle of a character.
    let status = String::from_utf8_lossy(read_whole(&base.join("status"), buffer));
    let (owner, rss, threads, name) = parse_status(&status)?;
    if uid != 0 && owner != uid {
        return None;
    }
    let start = parse_start(&String::from_utf8_lossy(read_whole(&base.join("stat"), buffer)))?;
    let args = arguments(read_whole(&base.join("cmdline"), buffer));
    let command = command_line(&args, &name);
    let file = std::fs::read_link(base.join("exe")).unwrap_or_default();
    let file = file.file_name().unwrap_or_default().to_string_lossy();
    // What the kernel adds once the file is gone, as after an update.
    let file = file.strip_suffix(" (deleted)").unwrap_or(&file).to_string();
    Some(Proc { pid, start, uid: owner, rss, threads, name, file, command, args })
}

/// What the file at `path` holds, or nothing if it cannot be read. It is read into `buffer`,
/// which grows as it has to.
///
/// No file in `/proc` says how long it is. So `fs::read` begins with a few bytes for each, and
/// reads it in six or seven pieces.
fn read_whole<'a>(path: &Path, buffer: &'a mut Vec<u8>) -> &'a [u8] {
    let mut len = 0;
    if let Ok(mut file) = File::open(path) {
        while let Ok(more @ 1..) = file.read(&mut buffer[len..]) {
            len += more;
            if len == buffer.len() {
                buffer.resize(2 * len, 0);
            }
        }
    }
    &buffer[..len]
}

/// RSS samples per process, to tell growth.
#[derive(Default)]
pub struct Growth {
    samples: HashMap<(u32, u64), VecDeque<(Instant, u64)>>,
}

impl Growth {
    /// Adds the processes of one read taken at `now`, and forgets those
    /// that are gone.
    pub fn add(&mut self, procs: &[Proc], now: Instant) {
        let alive: std::collections::HashSet<(u32, u64)> = procs.iter().map(|p| (p.pid, p.start)).collect();
        self.samples.retain(|k, _| alive.contains(k));
        for p in procs {
            let ring = self.samples.entry((p.pid, p.start)).or_default();
            ring.push_back((now, p.rss));
            // Keep the newest sample at least GROWTH_OVER old, as the base.
            while ring.len() > 2 && ring[1].0 + GROWTH_OVER <= now {
                ring.pop_front();
            }
        }
    }

    /// How much `p`'s RSS grew, and whether over the whole ten seconds
    /// (false: since it was first seen, more recently).
    pub fn of(&self, p: &Proc) -> (i64, bool) {
        let Some(ring) = self.samples.get(&(p.pid, p.start)) else { return (0, false) };
        let (Some(&(first, base)), Some(&(last, now))) = (ring.front(), ring.back()) else { return (0, false) };
        (now as i64 - base as i64, last.duration_since(first) >= GROWTH_OVER)
    }
}

/// Sorting of the list.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Order {
    #[default]
    Memory,
    Growth,
}

#[derive(Default)]
struct Picker {
    procs: Vec<Proc>,
    growth: Growth,
    order: Order,
    /// Only the processes with this name are shown, until the filter is typed.
    named: Option<ByName>,
    /// `memlive attach NAME` shows the list. The title says so, also once the filter is
    /// typed.
    for_attach: bool,
    filter: String,
    typing: bool,
    state: TableState,
    /// The pid selected, kept across refreshes, which reorder the rows.
    selected: Option<u32>,
    /// Where the rows were drawn.
    rows: Rect,
    presses: Presses,
}

impl Picker {
    /// The rows shown, in order.
    fn shown(&self) -> Vec<&Proc> {
        let mut rows = match &self.named {
            Some(named) => named.among(&self.procs),
            None => self.procs.iter().filter(|p| p.command.contains(self.filter.as_str())).collect(),
        };
        match self.order {
            Order::Memory => rows.sort_by_key(|p| (std::cmp::Reverse(p.rss), p.pid)),
            Order::Growth => rows.sort_by_key(|p| (std::cmp::Reverse(self.growth.of(p).0), p.pid)),
        }
        rows
    }

    fn refresh(&mut self, uid: u32) {
        self.procs = read_processes(uid, std::process::id());
        self.growth.add(&self.procs, Instant::now());
    }

    /// Puts the cursor on the selected pid, or on the first row.
    fn place(&mut self) {
        let shown = self.shown();
        let at = self.selected.and_then(|pid| shown.iter().position(|p| p.pid == pid));
        let at = at.or((!shown.is_empty()).then_some(0));
        self.selected = at.map(|i| shown[i].pid);
        self.state.select(at);
    }

    fn step(&mut self, by: isize) {
        let shown = self.shown();
        if shown.is_empty() {
            return;
        }
        let at = self.state.selected().unwrap_or(0) as isize;
        let to = (at + by).clamp(0, shown.len() as isize - 1) as usize;
        self.selected = Some(shown[to].pid);
        self.state.select(Some(to));
    }

    /// A key. Breaks with the process chosen, or with none if the user leaves.
    fn key(&mut self, key: KeyEvent) -> ControlFlow<Option<u32>> {
        if key.kind != KeyEventKind::Press {
            return ControlFlow::Continue(());
        }
        if self.typing {
            self.typing = edit(&mut self.filter, &key) == Typed::On;
            self.place();
            return ControlFlow::Continue(());
        }
        match key.code {
            _ if ctrl(&key, 'c') => return ControlFlow::Break(None),
            _ if !alone(&key) => {}
            KeyCode::Char('q') | KeyCode::Esc => return ControlFlow::Break(None),
            // With no process in the list there is none to choose.
            KeyCode::Enter if self.selected.is_some() => return ControlFlow::Break(self.selected),
            KeyCode::Down | KeyCode::Char('j') => self.step(1),
            KeyCode::Up | KeyCode::Char('k') => self.step(-1),
            KeyCode::PageDown => self.step(20),
            KeyCode::PageUp => self.step(-20),
            KeyCode::Home | KeyCode::Char('g') => self.step(isize::MIN / 2),
            KeyCode::End | KeyCode::Char('G') => self.step(isize::MAX / 2),
            KeyCode::Char('s') => {
                self.order = if self.order == Order::Memory { Order::Growth } else { Order::Memory };
                self.place();
            }
            KeyCode::Char('/') => {
                self.typing = true;
                if let Some(named) = self.named.take() {
                    self.filter = named.name;
                    self.place();
                }
            }
            _ => {}
        }
        ControlFlow::Continue(())
    }

    /// The mouse: the wheel and a click select a process, as the keys do. Returns
    /// whether a double click chose it: one whose second press found another
    /// process there, the rows having changed, chooses none.
    fn handle_mouse(&mut self, ev: MouseEvent, now: Instant) -> bool {
        match ev.kind {
            MouseEventKind::ScrollUp => self.step(-1),
            MouseEventKind::ScrollDown => self.step(1),
            MouseEventKind::Down(MouseButton::Left) if self.rows.contains(Position { x: ev.column, y: ev.row }) => {
                let again = self.presses.press(ev.column, ev.row, now);
                let row = self.state.offset() + usize::from(ev.row - self.rows.y);
                let Some(pid) = self.shown().get(row).map(|p| p.pid) else { return false };
                let same = self.selected.replace(pid) == Some(pid);
                self.state.select(Some(row));
                return again && same;
            }
            _ => {}
        }
        false
    }

    /// What stands in the list when no process is in it.
    fn why_empty(&self) -> String {
        match &self.named {
            Some(named) => format!("{}. Press / to look for others.", named.gone()),
            None if self.filter.is_empty() => {
                "None of your processes is running. With sudo, memlive lists those of all users.".to_string()
            }
            None if self.typing => format!("No process has \"{}\" in its command line.", self.filter),
            None => format!("No process has \"{}\" in its command line. Press / to change the filter.", self.filter),
        }
    }

    fn draw(&mut self, f: &mut Frame) {
        let [list, foot] = Layout::vertical([Constraint::Min(3), Constraint::Length(1)]).areas(f.area());
        let shown = self.shown();
        let bold = Style::default().add_modifier(Modifier::BOLD);
        let dim = Style::default().add_modifier(Modifier::DIM);
        let rows: Vec<Row> = shown
            .iter()
            .map(|p| {
                let (grew, whole) = self.growth.of(p);
                let text = match grew {
                    0 => "0".to_string(),
                    g if g > 0 => format!("+{}", format_size_short(g as u64)),
                    g => format!("-{}", format_size_short(g.unsigned_abs())),
                };
                Row::new(vec![
                    Cell::from(p.pid.to_string()),
                    Cell::from(format_size_short(p.rss)),
                    Cell::from(Span::styled(text, if whole { Style::default() } else { dim })),
                    Cell::from(p.threads.to_string()),
                    Cell::from(p.command.clone()),
                ])
            })
            .collect();
        let header = Row::new(vec!["pid", "RSS", "growth 10s", "thr", "command"]).style(bold);
        let order = match self.order {
            Order::Memory => "by memory",
            Order::Growth => "by growth",
        };
        let command = if self.for_attach { "attach" } else { "top" };
        let processes = match &self.named {
            Some(named) => named.count(shown.len()),
            None => counted(shown.len()),
        };
        let title = format!(" memlive {command} · {processes} · {order} ");
        let block = Block::bordered().title(title);
        let [_, below_titles] = Layout::vertical([Constraint::Length(1), Constraint::Min(0)]).areas(block.inner(list));
        let table = Table::new(
            rows,
            [
                Constraint::Length(8),
                Constraint::Length(8),
                Constraint::Length(11),
                Constraint::Length(4),
                Constraint::Min(10),
            ],
        )
        .header(header)
        .block(block)
        .row_highlight_style(Style::default().add_modifier(Modifier::REVERSED));
        let why_empty = shown.is_empty().then(|| self.why_empty());
        self.rows = below_titles;
        f.render_stateful_widget(table, list, &mut self.state);
        if let Some(why) = why_empty {
            f.render_widget(Paragraph::new(crate::ui::message(list, &why)), below_titles);
        }
        let help = if self.typing {
            Line::from(vec![Span::styled(" filter: ", bold), Span::raw(self.filter.clone()), Span::raw("▏")])
        } else {
            Line::from(Span::styled(
                " ↑↓ jk move  Enter watch  s by memory / by growth  / filter  q quit  · dim growth: less than 10 s \
                 of data",
                dim,
            ))
        };
        f.render_widget(Paragraph::new(help), foot);
        crate::ui::scrub(f.buffer_mut());
    }
}

/// "1 process", "12 processes".
fn counted(n: usize) -> String {
    format!("{n} {}", if n == 1 { "process" } else { "processes" })
}

/// Runs the picker on its own terminal: the pid chosen, or None if the
/// user left. `uid` is whose processes are listed (0: everyone's), at first only
/// those with a name if there is one.
pub fn pick(uid: u32, named: Option<ByName>) -> Result<Option<u32>> {
    let mut screen = Screen::take()?;
    screen.take_mouse();
    run(&mut screen, uid, named)
}

fn run(screen: &mut Screen, uid: u32, named: Option<ByName>) -> Result<Option<u32>> {
    let mut p = Picker { for_attach: named.is_some(), named, ..Picker::default() };
    p.refresh(uid);
    p.place();
    let mut last = Instant::now();
    // Read on a thread of its own, so that a terminal that hangs up never
    // holds this one (see `crate::input`); dropped, and its thread stopped,
    // before the session asks the terminal what it can draw.
    let mut input = TermInput::start()?;
    loop {
        // A terminal that has not taken the last frame gets the next one later.
        if screen.ready_within(BUSY)
            && let Err(e) = screen.draw(|f| p.draw(f))
        {
            // A terminal that hung up takes nothing, and no one is left to
            // choose.
            if input.hung_up() {
                return Ok(None);
            }
            return Err(e.into());
        }
        let wait = REFRESH.saturating_sub(last.elapsed());
        match input.next(wait)? {
            // No one is left to choose.
            Next::HungUp => return Ok(None),
            Next::Event(TermEvent::Key(key)) => {
                if ctrl(&key, 'l') {
                    screen.repaint();
                } else if let ControlFlow::Break(chosen) = p.key(key) {
                    return Ok(chosen);
                }
            }
            Next::Event(TermEvent::Mouse(m)) => {
                if p.handle_mouse(m, Instant::now()) {
                    return Ok(p.selected);
                }
            }
            Next::Event(_) | Next::Idle => {}
        }
        if last.elapsed() >= REFRESH {
            last = Instant::now();
            p.refresh(uid);
            p.place();
        }
    }
}

#[cfg(test)]
mod tests {
    use ratatui::crossterm::event::KeyModifiers;

    use super::*;

    /// A command line holding escape sequences and bidirectional-text
    /// controls reaches no cell with them.
    #[test]
    fn commands_are_drawn_without_what_a_terminal_acts_on() {
        use ratatui::Terminal;
        use ratatui::backend::TestBackend;
        let command = "./x \u{1b}]0;title\u{7} \u{1b}]52;c;cHduZWQ=\u{7} \u{202e}txt.exe \u{2067}y";
        let process = Proc { pid: 7, start: 1, rss: 1 << 20, threads: 1, command: command.into(), ..Proc::default() };
        let mut p = Picker { procs: vec![process], ..Picker::default() };
        p.place();
        let mut term = Terminal::new(TestBackend::new(100, 6)).unwrap();
        term.draw(|f| p.draw(f)).unwrap();
        let screen: String = term.backend().buffer().content.iter().map(|c| c.symbol()).collect();
        assert!(screen.contains("txt.exe"), "{screen}");
        assert!(!screen.chars().any(mlv_core::text::is_unsafe), "{screen:?}");
    }

    /// In the filter, Ctrl+W and Ctrl+U take back what was typed, and Ctrl+C
    /// stops typing. It leaves only from the list.
    #[test]
    fn the_filter_takes_the_keys_that_edit_a_line() {
        let mut p = Picker::default();
        let mut press = |c: char, held: KeyModifiers| {
            let left = p.key(KeyEvent::new(KeyCode::Char(c), held)).is_break();
            (left, p.typing, p.filter.clone())
        };
        for c in "/my server".chars() {
            press(c, KeyModifiers::NONE);
        }
        let ctrl = KeyModifiers::CONTROL;
        assert_eq!(press('w', ctrl), (false, true, "my ".into()));
        assert_eq!(press('u', ctrl), (false, true, String::new()));
        press('m', KeyModifiers::NONE);
        assert_eq!(press('c', ctrl), (false, false, "m".into()));
        assert_eq!(press('c', ctrl), (true, false, "m".into()));
    }

    /// Enter chooses the selected process. Where the list is empty it does nothing:
    /// memlive would end without a word.
    #[test]
    fn enter_chooses_a_process_only_where_there_is_one() {
        let mut p =
            Picker { procs: vec![Proc { pid: 7, command: "worker".into(), ..Proc::default() }], ..Picker::default() };
        let mut term = ratatui::Terminal::new(ratatui::backend::TestBackend::new(80, 8)).unwrap();
        let mut press = |filter: &str| {
            p.filter = filter.into();
            p.place();
            let done = p.key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
            term.draw(|f| p.draw(f)).unwrap();
            (done, term.backend().to_string())
        };
        assert_eq!(press("work").0, ControlFlow::Break(Some(7)));
        let (done, list) = press("no such");
        assert_eq!(done, ControlFlow::Continue(()));
        let why = "No process has \"no such\" in its command line. Press / to change the filter.";
        assert!(list.contains(why), "{list}");
    }

    /// The wheel goes from process to process, a click selects the one under the
    /// pointer, and a double click chooses it: not one that another process had
    /// come under meanwhile, and not one beside the rows.
    #[test]
    fn a_click_selects_a_process_and_a_double_click_chooses_it() {
        use ratatui::Terminal;
        use ratatui::backend::TestBackend;
        let of = |pid: u32| Proc {
            pid,
            start: 1,
            uid: 1000,
            rss: u64::from(100 - pid) << 20,
            threads: 1,
            command: format!("worker{pid}"),
            ..Proc::default()
        };
        let mut p = Picker { procs: (10..50).map(of).collect(), ..Picker::default() };
        p.place();
        let mut term = Terminal::new(TestBackend::new(80, 24)).unwrap();
        let start = Instant::now();
        let mut at = |p: &mut Picker, kind, row: u16, ms: u64| {
            term.draw(|f| p.draw(f)).unwrap();
            let buf = term.backend().buffer();
            let text: String = (0..80).map(|x| buf[(x, row)].symbol()).collect();
            let ev = MouseEvent { kind, column: 9, row, modifiers: KeyModifiers::NONE };
            (p.handle_mouse(ev, start + Duration::from_millis(ms)), text)
        };
        let down = MouseEventKind::Down(MouseButton::Left);
        let (chosen, row) = at(&mut p, down, 5, 0);
        assert!(!chosen && row.contains("worker13"), "{row}");
        assert_eq!(p.selected, Some(13));
        assert!(at(&mut p, down, 5, 200).0);
        // The rows the keys scrolled to are those under the pointer.
        p.step(30);
        let (_, row) = at(&mut p, down, 8, 5_000);
        assert!(p.selected.is_some_and(|pid| pid > 20 && row.contains(&format!("worker{pid}"))), "{row}");
        let selected = p.selected.unwrap();
        at(&mut p, MouseEventKind::ScrollDown, 8, 6_000);
        assert_eq!(p.selected, Some(selected + 1));
        at(&mut p, MouseEventKind::ScrollUp, 8, 6_000);
        assert_eq!(p.selected, Some(selected));
        // Another process came to the top between the two presses.
        at(&mut p, down, 8, 10_000);
        p.procs.push(of(1));
        p.place();
        assert!(!at(&mut p, down, 8, 10_200).0);
        assert_eq!(p.selected, Some(selected - 1), "the one there now");
        for beside in [0, 1, 22, 23] {
            let before = p.selected;
            assert!(!at(&mut p, down, beside, 20_000).0 && !at(&mut p, down, beside, 20_100).0);
            assert_eq!(p.selected, before, "{beside}");
        }
    }

    /// A list by name shows the processes with the name, not those that only have it in
    /// their command line, and says what it shows. The filter that is typed goes on from
    /// the name, and then goes by the command lines.
    #[test]
    fn a_list_by_name_is_what_it_says_until_the_filter_is_typed() {
        use ratatui::Terminal;
        use ratatui::backend::TestBackend;
        let of = |pid, name: &str, command: &str| Proc {
            pid,
            rss: 1 << 20,
            name: name.into(),
            command: command.into(),
            ..Proc::default()
        };
        let procs = vec![of(10, "server", "./server"), of(11, "vim", "vim server.c"), of(12, "server", "./server -v")];
        let mut named = ByName::default();
        named.name = "server".into();
        let mut p = Picker { procs, named: Some(named), for_attach: true, ..Picker::default() };
        p.place();
        let mut term = Terminal::new(TestBackend::new(80, 8)).unwrap();
        let mut screen = |p: &mut Picker| {
            term.draw(|f| p.draw(f)).unwrap();
            term.backend().buffer().content.iter().map(|c| c.symbol()).collect::<String>()
        };
        let shown = |p: &Picker| p.shown().iter().map(|p| p.pid).collect::<Vec<_>>();
        assert_eq!(shown(&p), [10, 12]);
        let list = screen(&mut p);
        assert!(list.contains("memlive attach · 2 processes named server · by memory"), "{list}");
        // They end while the list is open.
        let servers: Vec<Proc> = p.procs.extract_if(.., |p| p.name == "server").collect();
        let list = screen(&mut p);
        assert!(list.contains("No process has the name server any more. Press / to look for others."), "{list}");
        p.procs.extend(servers);
        p.procs.sort_by_key(|p| p.pid);
        for c in "/ -v".chars() {
            let _ = p.key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE));
            assert_eq!(shown(&p), if c == '/' { vec![10, 11, 12] } else { vec![12] }, "{c}");
        }
        let list = screen(&mut p);
        assert!(
            list.contains("memlive attach · 1 process · by memory") && list.contains("filter: server -v"),
            "{list}"
        );
    }

    #[test]
    fn status_gives_owner_memory_and_threads() {
        let text = "Name:\tbash\nUmask:\t0002\nState:\tS (sleeping)\nUid:\t1000\t1000\t1000\t1000\n\
                    VmRSS:\t    5120 kB\nThreads:\t3\n";
        assert_eq!(parse_status(text), Some((1000, 5120 * 1024, 3, "bash".to_string())));
        let kernel = "Name:\tkworker/0:1\nUid:\t0\t0\t0\t0\nThreads:\t1\n";
        assert_eq!(parse_status(kernel), None, "a kernel thread has no RSS");
        let odd = format!("Name:\t{}\nUid:\t1\nVmRSS:\t1 kB\n", r" a\\nb\nc  ");
        assert_eq!(parse_status(&odd).map(|p| p.3).as_deref(), Some(" a\\nb\nc  "));
    }

    /// Several threads read them, each its part of the list.
    #[test]
    fn every_process_that_one_may_watch_is_listed_once() {
        // SAFETY: geteuid has no preconditions.
        let uid = unsafe { libc::geteuid() };
        // One after the other. Those that are there before and after must be in the list.
        let there = || -> Vec<u32> {
            let pids = std::fs::read_dir("/proc").unwrap().flatten();
            let pids = pids.filter_map(|entry| entry.file_name().to_str()?.parse().ok());
            pids.filter(|&pid| read_process(pid, uid, &mut vec![0; 4096]).is_some()).collect()
        };
        let before = there();
        let listed: Vec<u32> = read_processes(uid, 0).iter().map(|p| p.pid).collect();
        let after = there();
        assert!(before.contains(&std::process::id()), "{before:?}");
        for pid in before.iter().filter(|pid| after.contains(pid)) {
            assert_eq!(listed.iter().filter(|p| *p == pid).count(), 1, "{pid} in {listed:?}");
        }
    }

    /// The kernel keeps 15 bytes of a name, which can end inside a letter. A command line can be
    /// very long.
    #[test]
    fn a_process_is_listed_whatever_its_name_and_its_arguments_are() {
        // The shell writes the name with the first of the two bytes of a letter at its end.
        let script = r"printf 'aaaaaaaaaaaaaa\305' > /proc/$$/comm; echo; read line";
        let mut sh = std::process::Command::new("sh");
        sh.args(["-c", script]).args(["x"; 3].map(|x| x.repeat(100_000)));
        let mut sh = sh.stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).spawn().unwrap();
        std::io::Read::read_exact(sh.stdout.as_mut().unwrap(), &mut [0]).expect("the shell has its name");
        // SAFETY: geteuid has no preconditions.
        let listed = read_processes(unsafe { libc::geteuid() }, 0).into_iter().find(|p| p.pid == sh.id());
        let _ = sh.kill();
        let _ = sh.wait();
        let listed = listed.expect("it is listed");
        assert_eq!(listed.name, "aaaaaaaaaaaaaa\u{fffd}");
        assert_eq!(listed.args.iter().filter(|arg| arg.len() == 100_000).count(), 3);
    }

    #[test]
    fn the_start_time_is_found_after_a_name_with_spaces_and_parentheses() {
        let stat = "4242 (a (b) c) S 1 4242 4242 0 -1 4194304 100 0 0 0 1 2 0 0 20 0 1 0 987654 1000000 250";
        assert_eq!(parse_start(stat), Some(987654));
    }

    #[test]
    fn command_lines_are_joined_and_kernel_names_bracketed() {
        let joined = |raw: &[u8], name: &str| command_line(&arguments(raw), name);
        assert_eq!(joined(b"python3\0-m\0http.server\0", "python3"), "python3 -m http.server");
        assert_eq!(joined(b"", "kthreadd"), "[kthreadd]");
    }

    #[test]
    fn growth_is_measured_over_ten_seconds_and_restarts_for_a_reused_pid() {
        let t0 = Instant::now();
        let p = |rss, start| Proc { pid: 7, start, rss, ..Proc::default() };
        let mut g = Growth::default();
        g.add(&[p(100, 1)], t0);
        g.add(&[p(150, 1)], t0 + Duration::from_secs(4));
        assert_eq!(g.of(&p(150, 1)), (50, false), "seen for 4 s only");
        for s in 5..=14 {
            g.add(&[p(100 + 10 * s, 1)], t0 + Duration::from_secs(s));
        }
        // Base: the newest sample at least 10 s old (at 4 s: 150).
        let (grew, whole) = g.of(&p(240, 1));
        assert!(whole);
        assert_eq!(grew, 240 - 150);
        // The same pid, started again: no history.
        g.add(&[p(10, 2)], t0 + Duration::from_secs(15));
        assert_eq!(g.of(&p(10, 2)), (0, false));
    }
}
