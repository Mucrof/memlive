//! The list of scenarios: `memlive demo`. It runs before each session and
//! comes back after it, on a terminal of its own, as the process picker does
//! ([`crate::picker`]), and then shows what memlive printed as that session
//! ended, which the list would otherwise cover.

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use anyhow::Result;
use ratatui::Frame;
use ratatui::crossterm::event::{
    Event as TermEvent, KeyCode, KeyEvent, KeyEventKind, MouseButton, MouseEvent, MouseEventKind,
};
use ratatui::layout::{Constraint, Layout, Position, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::Line;
use ratatui::widgets::{Block, Paragraph, Row, Table, TableState, Wrap};

use crate::app::mouse::Presses;
use crate::input::{Next, TermInput};
use crate::terminal::Screen;
use crate::tour::Scenario;
use crate::typing::{alone, ctrl};
use crate::ui::dim;
use crate::ui::fit::indented;
use crate::{HUNG_UP, LEAVE};

/// How often the list looks whether a signal asked memlive to leave.
const LOOK: Duration = Duration::from_millis(250);

/// Shown until a scenario has ended.
const INTRODUCTION: &str = "Each lesson runs a small example program and shows you what to look at and which keys to \
                            press. Take your time: the program waits for you at every step. Press ; to go to the \
                            next step, : to go back one, and q to leave the lesson. You don't need root.";

/// The scenarios, and what became of those started.
pub struct List {
    scenarios: &'static [Scenario],
    selected: usize,
    /// Those led through to their last step.
    finished: Vec<bool>,
    /// The scenario that ended last, and what memlive printed then.
    report: Option<(&'static str, String)>,
    /// The first line of the report shown.
    scroll: u16,
    /// Where the scenarios were drawn, and the first one drawn.
    rows: (Rect, usize),
    presses: Presses,
}

/// What a key or the mouse asks for in the list.
enum Asked {
    Nothing,
    Leave,
    Start,
    /// To draw the whole screen again.
    Repaint,
}

impl List {
    pub fn new(scenarios: &'static [Scenario]) -> List {
        List {
            scenarios,
            selected: 0,
            finished: vec![false; scenarios.len()],
            report: None,
            scroll: 0,
            rows: Default::default(),
            presses: Presses::default(),
        }
    }

    /// The scenario `name` ended, `finished` if it was led through to its last
    /// step, and memlive printed `report`. The next one is then selected.
    pub fn ended(&mut self, name: &str, finished: bool, report: String) {
        let Some(i) = self.scenarios.iter().position(|s| s.name == name) else { return };
        self.finished[i] |= finished;
        self.selected = if finished { (i + 1).min(self.scenarios.len() - 1) } else { i };
        self.report = (!report.trim().is_empty()).then_some((self.scenarios[i].name, report));
        self.scroll = 0;
    }

    /// Shows the list until the user chooses a scenario, or leaves (`None`).
    pub fn choose(&mut self) -> Result<Option<&'static Scenario>> {
        let mut screen = Screen::take()?;
        screen.take_mouse();
        self.run(&mut screen)
    }

    fn run(&mut self, screen: &mut Screen) -> Result<Option<&'static Scenario>> {
        let mut input = TermInput::start()?;
        let mut dirty = true;
        loop {
            if LEAVE.load(Ordering::Relaxed) {
                return Ok(None);
            }
            // A terminal that has not taken the last frame gets the next one later.
            if dirty && screen.ready_within(LOOK) {
                if let Err(e) = screen.draw(|f| self.draw(f)) {
                    return if input.hung_up() { Ok(None) } else { Err(e.into()) };
                }
                dirty = false;
            }
            let next = input.next(LOOK)?;
            dirty |= match &next {
                Next::Event(TermEvent::Mouse(ev)) => ev.kind != MouseEventKind::Moved,
                Next::Event(_) => true,
                Next::Idle | Next::HungUp => false,
            };
            let asked = match next {
                Next::HungUp => {
                    HUNG_UP.store(true, Ordering::Relaxed);
                    return Ok(None);
                }
                Next::Event(TermEvent::Key(key)) => self.key(key),
                Next::Event(TermEvent::Mouse(ev)) => self.mouse(ev, Instant::now()),
                Next::Event(_) | Next::Idle => Asked::Nothing,
            };
            match asked {
                Asked::Nothing => {}
                Asked::Leave => return Ok(None),
                Asked::Start => return Ok(self.scenarios.get(self.selected)),
                Asked::Repaint => screen.repaint(),
            }
        }
    }

    /// A click selects a scenario, and a double click starts it. The wheel goes
    /// through the scenarios, or through the report under them.
    fn mouse(&mut self, ev: MouseEvent, now: Instant) -> Asked {
        let (area, first) = self.rows;
        let over_rows = area.contains(Position { x: ev.column, y: ev.row });
        match ev.kind {
            MouseEventKind::Down(MouseButton::Left) if over_rows => {
                let again = self.presses.press(ev.column, ev.row, now);
                self.selected = first + usize::from(ev.row - area.y);
                if again {
                    return Asked::Start;
                }
            }
            MouseEventKind::ScrollUp if over_rows => return self.key(KeyCode::Up.into()),
            MouseEventKind::ScrollDown if over_rows => return self.key(KeyCode::Down.into()),
            MouseEventKind::ScrollUp => self.scroll = self.scroll.saturating_sub(1),
            MouseEventKind::ScrollDown => self.scroll = self.scroll.saturating_add(1),
            _ => {}
        }
        Asked::Nothing
    }

    fn key(&mut self, key: KeyEvent) -> Asked {
        let last = self.scenarios.len().saturating_sub(1);
        match key.code {
            _ if key.kind == KeyEventKind::Release => {}
            _ if ctrl(&key, 'c') => return Asked::Leave,
            _ if ctrl(&key, 'l') => return Asked::Repaint,
            _ if !alone(&key) => {}
            KeyCode::Char('q') | KeyCode::Esc => return Asked::Leave,
            KeyCode::Enter => return Asked::Start,
            KeyCode::Down | KeyCode::Char('j') => self.selected = (self.selected + 1).min(last),
            KeyCode::Up | KeyCode::Char('k') => self.selected = self.selected.saturating_sub(1),
            KeyCode::Home => self.selected = 0,
            KeyCode::End => self.selected = last,
            KeyCode::PageDown => self.scroll = self.scroll.saturating_add(5),
            KeyCode::PageUp => self.scroll = self.scroll.saturating_sub(5),
            _ => {}
        }
        Asked::Nothing
    }

    fn draw(&mut self, f: &mut Frame) {
        let [list, text, foot] = Layout::vertical([
            Constraint::Length(self.scenarios.len() as u16 + 2),
            Constraint::Min(0),
            Constraint::Length(1),
        ])
        .areas(f.area());
        self.draw_scenarios(f, list);
        match &self.report {
            Some((name, report)) => {
                self.scroll = draw_report(f, text, name, report, self.scroll);
            }
            None => {
                let text = Rect { x: text.x + 2, width: text.width.saturating_sub(4), ..text };
                f.render_widget(Paragraph::new(format!("\n{INTRODUCTION}")).wrap(Wrap { trim: true }), text);
            }
        }
        f.render_widget(Paragraph::new(Line::styled(" ↑↓ jk move  Enter start  q quit", dim())), foot);
        crate::ui::scrub(f.buffer_mut());
    }

    fn draw_scenarios(&mut self, f: &mut Frame, area: Rect) {
        let names = self.scenarios.iter().map(|s| s.name.chars().count()).max().unwrap_or(0) as u16;
        let rows = self.scenarios.iter().zip(&self.finished).map(|(s, finished)| {
            let done = if *finished { "✓" } else { " " };
            Row::new([done, s.name, s.title])
        });
        let block = Block::bordered().title(" memlive demo · a guided tour ");
        let inner = block.inner(area);
        let table = Table::new(rows, [Constraint::Length(1), Constraint::Length(names + 1), Constraint::Min(10)])
            .block(block)
            .row_highlight_style(Style::new().add_modifier(Modifier::REVERSED));
        let mut state = TableState::default().with_selected(Some(self.selected));
        f.render_stateful_widget(table, area, &mut state);
        let drawn = (self.scenarios.len() - state.offset()).min(inner.height.into()) as u16;
        self.rows = (Rect { height: drawn, ..inner }, state.offset());
    }
}

/// What memlive printed after scenario `name`, from line `scroll` on. Returns
/// the line shown first, which leaves no room empty while there is more.
fn draw_report(f: &mut Frame, area: Rect, name: &str, report: &str, scroll: u16) -> u16 {
    let block = Block::bordered().title(format!(" {name} · the report memlive prints when you quit "));
    // Lines that wrap go on under their text, as far in as the line is.
    let lines = report.trim_end().lines().map(|line| Line::raw(line.to_string())).collect();
    let lines = indented(lines, area.width.saturating_sub(2));
    let hidden = (lines.len() as u16).saturating_sub(area.height.saturating_sub(2));
    let text = Paragraph::new(lines);
    let scroll = scroll.min(hidden);
    let block = match hidden {
        0 => block,
        _ => block.title_bottom(" PgUp PgDn scroll "),
    };
    f.render_widget(text.scroll((scroll, 0)).block(block), area);
    scroll
}

#[cfg(test)]
mod tests {
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use ratatui::crossterm::event::KeyModifiers;

    use super::*;

    static SCENARIOS: [Scenario; 2] = [
        Scenario { name: "one", title: "The first", follows_forks: false, steps: &[] },
        Scenario { name: "two", title: "The second", follows_forks: false, steps: &[] },
    ];

    fn screen(list: &mut List, w: u16, h: u16) -> String {
        let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
        term.draw(|f| list.draw(f)).unwrap();
        let buf = term.backend().buffer().clone();
        let row = |y| (0..w).map(|x| buf[(x, y)].symbol()).collect::<String>();
        (0..h).map(|y| row(y) + "\n").collect()
    }

    fn press(list: &mut List, code: KeyCode) {
        assert!(matches!(list.key(KeyEvent::from(code)), Asked::Nothing));
    }

    /// The introduction stands under the scenarios until one has ended. The
    /// report of that one then does, as far as it fits, with the rest a key
    /// away, and the next scenario is chosen if it was led through.
    #[test]
    fn a_scenario_that_ended_leaves_its_report() {
        let mut list = List::new(&SCENARIOS);
        let first = screen(&mut list, 80, 24);
        assert!(first.contains("one  The first") && first.contains("two  The second"), "{first}");
        assert!(first.contains("need root") && !first.contains('✓'), "{first}");

        list.ended("one", false, "only this\n".into());
        assert_eq!(list.selected, 0, "left before its end, it can be started again");
        let left = screen(&mut list, 80, 24);
        assert!(left.contains("only this") && !left.contains('✓') && !left.contains("PgDn"), "{left}");

        list.ended("one", true, (1..=40).map(|i| format!("line {i}\n")).collect());
        assert_eq!(list.selected, 1);
        let ended = screen(&mut list, 80, 24);
        assert!(ended.contains("✓ one") && ended.contains("one · the report memlive prints"), "{ended}");
        assert!(ended.contains("line 1 ") && !ended.contains("line 40"), "{ended}");
        (0..20).for_each(|_| press(&mut list, KeyCode::PageDown));
        assert!(screen(&mut list, 80, 24).contains("line 40"));
        press(&mut list, KeyCode::PageUp);
        assert!(!screen(&mut list, 80, 24).contains("line 40"), "it scrolled no further than its end");
    }

    /// A click selects the scenario under the pointer, and a double click starts
    /// it, also where the list has scrolled. Beside them it does nothing. The
    /// wheel scrolls what it is turned over.
    #[test]
    fn the_mouse_chooses_a_scenario() {
        let mut list = List::new(&SCENARIOS);
        let mut now = Instant::now();
        let mut at = |list: &mut List, kind, text: &str, height, later| {
            let shown = screen(list, 80, height);
            let row = shown.lines().position(|line| line.contains(text)).unwrap_or_else(|| panic!("{text}: {shown}"));
            now += Duration::from_millis(later);
            let ev = MouseEvent { kind, column: 9, row: row as u16, modifiers: KeyModifiers::NONE };
            (matches!(list.mouse(ev, now), Asked::Start), list.selected)
        };
        let down = MouseEventKind::Down(MouseButton::Left);
        assert_eq!(at(&mut list, down, "The second", 24, 1000), (false, 1));
        assert_eq!(at(&mut list, down, "The second", 24, 1000), (false, 1), "too late for a double click");
        assert_eq!(at(&mut list, down, "The second", 24, 200), (true, 1));
        for beside in ["guided tour", "Take your time", "q quit"] {
            assert_eq!(at(&mut list, down, beside, 24, 1000), (false, 1));
            assert_eq!(at(&mut list, down, beside, 24, 100), (false, 1));
        }
        // Room for one row: the list has scrolled to the second.
        assert_eq!(at(&mut list, down, "The second", 4, 1000), (false, 1));
        assert_eq!(at(&mut list, MouseEventKind::ScrollUp, "The second", 24, 1000), (false, 0));
        assert_eq!(at(&mut list, MouseEventKind::ScrollDown, "The first", 24, 1000), (false, 1));
        list.ended("one", false, (1..=40).map(|i| format!("line {i}\n")).collect());
        assert_eq!(at(&mut list, MouseEventKind::ScrollDown, "line 3", 24, 1000), (false, 0));
        assert!(!screen(&mut list, 80, 24).contains("line 1 "));
    }

    /// The keys stay within the list, and no size of the terminal is too small
    /// to draw it.
    #[test]
    fn the_list_holds_at_its_ends_and_at_every_size() {
        let mut list = List::new(&SCENARIOS);
        press(&mut list, KeyCode::Up);
        assert_eq!(list.selected, 0);
        (0..3).for_each(|_| press(&mut list, KeyCode::Down));
        assert_eq!(list.selected, 1);
        assert!(matches!(list.key(KeyEvent::from(KeyCode::Enter)), Asked::Start));
        assert!(matches!(list.key(KeyEvent::from(KeyCode::Char('q'))), Asked::Leave));
        for report in ["", "a report"] {
            list.ended("two", true, report.into());
            for (w, h) in [(1, 1), (2, 3), (10, 5), (80, 6), (500, 200)] {
                screen(&mut list, w, h);
            }
        }
    }
}
