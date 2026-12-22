//! The process picker: `memlive top`, and `memlive attach` given no pid.
//!
//! It lists the processes memlive may watch (the user's own, or all of them
//! as root) with their resident memory and how much it grew over the last
//! ten seconds, read from /proc once a second without root or ptrace, and
//! gives back the one chosen. It runs before the session, on a terminal of
//! its own, which it restores before returning.

use std::collections::{HashMap, VecDeque};
use std::ops::ControlFlow;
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

/// How far back growth is measured.
const GROWTH_OVER: Duration = Duration::from_secs(10);
/// How often /proc is read again.
const REFRESH: Duration = Duration::from_secs(1);
/// How long a frame waits for a terminal that has not taken the last one,
/// before the keys pressed meanwhile are looked at.
const BUSY: Duration = Duration::from_millis(250);

/// A process as one read of /proc saw it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proc {
    pub pid: u32,
    /// Start time in clock ticks since boot (`stat` field 22): with the pid,
    /// it tells a process from a later one given the same pid.
    pub start: u64,
    pub uid: u32,
    pub rss: u64,
    pub threads: u32,
    pub command: String,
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
        let Some((key, value)) = line.split_once(':') else { continue };
        let value = value.trim();
        match key {
            "Name" => name = value.to_string(),
            "Uid" => uid = value.split_whitespace().next().and_then(|u| u.parse().ok()),
            "VmRSS" => rss = value.strip_suffix("kB").and_then(|k| k.trim().parse::<u64>().ok()).map(|k| k * 1024),
            "Threads" => threads = value.parse().unwrap_or(1),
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

/// A command line from `/proc/PID/cmdline` (arguments separated by zero
/// bytes), or the name in brackets when it is empty.
pub fn command_line(raw: &[u8], name: &str) -> String {
    let args: Vec<String> =
        raw.split(|&b| b == 0).filter(|a| !a.is_empty()).map(|a| String::from_utf8_lossy(a).into_owned()).collect();
    if args.is_empty() { format!("[{name}]") } else { args.join(" ") }
}

/// The processes `uid` may watch (every one for root), except `own`.
fn read_processes(uid: u32, own: u32) -> Vec<Proc> {
    let Ok(dir) = std::fs::read_dir("/proc") else { return Vec::new() };
    let mut out = Vec::new();
    for entry in dir.flatten() {
        let Some(pid) = entry.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else { continue };
        if pid == own {
            continue;
        }
        let base = entry.path();
        let Some((owner, rss, threads, name)) =
            std::fs::read_to_string(base.join("status")).ok().as_deref().and_then(parse_status)
        else {
            continue;
        };
        if uid != 0 && owner != uid {
            continue;
        }
        let Some(start) = std::fs::read_to_string(base.join("stat")).ok().as_deref().and_then(parse_start) else {
            continue;
        };
        let command = command_line(&std::fs::read(base.join("cmdline")).unwrap_or_default(), &name);
        out.push(Proc { pid, start, uid: owner, rss, threads, command });
    }
    out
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
        let mut rows: Vec<&Proc> = self.procs.iter().filter(|p| p.command.contains(self.filter.as_str())).collect();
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
            KeyCode::Enter => return ControlFlow::Break(self.selected),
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
            KeyCode::Char('/') => self.typing = true,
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
        let title = format!(" memlive top · {} processes · {order} ", shown.len());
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
        self.rows = below_titles;
        f.render_stateful_widget(table, list, &mut self.state);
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

/// Runs the picker on its own terminal: the pid chosen, or None if the
/// user left. `uid` is whose processes are listed (0: everyone's).
pub fn pick(uid: u32) -> Result<Option<u32>> {
    let mut screen = Screen::take()?;
    screen.take_mouse();
    run(&mut screen, uid)
}

fn run(screen: &mut Screen, uid: u32) -> Result<Option<u32>> {
    let mut p = Picker::default();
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
        let mut p = Picker {
            procs: vec![Proc { pid: 7, start: 1, uid: 1000, rss: 1 << 20, threads: 1, command: command.into() }],
            ..Picker::default()
        };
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

    #[test]
    fn status_gives_owner_memory_and_threads() {
        let text = "Name:\tbash\nUmask:\t0002\nState:\tS (sleeping)\nUid:\t1000\t1000\t1000\t1000\n\
                    VmRSS:\t    5120 kB\nThreads:\t3\n";
        assert_eq!(parse_status(text), Some((1000, 5120 * 1024, 3, "bash".to_string())));
        let kernel = "Name:\tkworker/0:1\nUid:\t0\t0\t0\t0\nThreads:\t1\n";
        assert_eq!(parse_status(kernel), None, "a kernel thread has no RSS");
    }

    #[test]
    fn the_start_time_is_found_after_a_name_with_spaces_and_parentheses() {
        let stat = "4242 (a (b) c) S 1 4242 4242 0 -1 4194304 100 0 0 0 1 2 0 0 20 0 1 0 987654 1000000 250";
        assert_eq!(parse_start(stat), Some(987654));
    }

    #[test]
    fn command_lines_are_joined_and_kernel_names_bracketed() {
        assert_eq!(command_line(b"python3\0-m\0http.server\0", "python3"), "python3 -m http.server");
        assert_eq!(command_line(b"", "kthreadd"), "[kthreadd]");
    }

    #[test]
    fn growth_is_measured_over_ten_seconds_and_restarts_for_a_reused_pid() {
        let t0 = Instant::now();
        let p = |rss, start| Proc { pid: 7, start, uid: 1, rss, threads: 1, command: "x".into() };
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
