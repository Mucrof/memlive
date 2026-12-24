//! The Help tab: which of its lines is selected, its search, and Enter, which
//! presses the key of the selected line in the view from which the help was
//! opened. The lines are data ([`crate::help`]), with their texts in `ui::help`.

use ratatui::crossterm::event::{KeyCode, KeyEvent};

use crate::app::keys::is_scroll_key;
use crate::app::{App, Prompt, PromptKind, Tab};
use crate::help::{Help, HelpLine, Nth, Pressed, Where};
use crate::typing::{Typed, edit};
use crate::ui::help::{MESSAGES, OnPage, Page, help};

/// How many rows of the help the wheel goes by.
const WHEEL_ROWS: isize = 3;

/// The Help tab's state.
#[derive(Clone, Debug)]
pub struct HelpTab {
    /// The selected line.
    selected: Nth,
    /// The row of the tab where that begins, less than 0 above the tab. What comes
    /// before it can grow while it is read: by a message, or in a window that got
    /// narrower.
    row: isize,
    /// What is searched for. Only the lines that this finds are shown.
    search: Option<String>,
    /// The latest search, which `n` and `N` go on with.
    latest: String,
    /// The line selected before the search, and its row.
    before: Option<(Nth, isize)>,
    /// How many columns and rows there are for the text, set by the renderer.
    size: (u16, u16),
}

impl Default for HelpTab {
    fn default() -> HelpTab {
        // As far down as the text allows: at its top.
        let row = isize::MAX;
        HelpTab { selected: Nth::Session(0), row, search: None, latest: String::new(), before: None, size: (78, 20) }
    }
}

impl HelpTab {
    /// The search whose lines are shown.
    pub(crate) fn search(&self) -> Option<&str> {
        self.search.as_deref()
    }

    pub(crate) fn selected(&self) -> Nth {
        self.selected
    }

    /// How many columns there are for the text.
    pub(crate) fn columns(&self) -> usize {
        self.size.0.into()
    }

    /// How many rows there are for it.
    fn room(&self) -> usize {
        usize::from(self.size.1).max(1)
    }

    /// Which line of `page` is selected, and the first row shown.
    fn stands(&self, page: &Page) -> (usize, usize) {
        let at = page.lines.iter().position(|line| line.nth == self.selected).unwrap_or(0);
        let Some(&OnPage { first, .. }) = page.lines.get(at) else { return (0, 0) };
        let next = page.lines.get(at + 1).map_or(page.rows(), |next| next.first);
        let top = first.saturating_add_signed(self.row.saturating_neg());
        // In a lower or wider window than before, it could be out of sight.
        let top = top.clamp((first + 1).saturating_sub(self.room()), next - 1);
        (at, top.min(self.last_top(page)))
    }

    /// The first row shown at the end of the text.
    fn last_top(&self, page: &Page) -> usize {
        page.rows().saturating_sub(self.room())
    }

    /// The first row shown with `line` whole and what comes before it, as far as
    /// there is room.
    fn showing(&self, line: &OnPage) -> usize {
        line.end.saturating_sub(self.room()).min(line.first)
    }

    /// Selects line `at` of `page`, whose row `top` is then the first one shown.
    fn stand(&mut self, page: &Page, at: usize, top: usize) {
        let Some(line) = page.lines.get(at) else { return };
        let top = top.min(self.last_top(page));
        (self.selected, self.row) = (line.nth, line.first as isize - top as isize);
    }

    /// The first row shown a page further down (`down`) or up from row `top`. The
    /// last text of the page before then comes first, or its first text last.
    fn a_page_on(&self, page: &Page, top: usize, down: bool) -> usize {
        let shown = top..(top + self.room()).min(page.rows());
        let mut texts = shown.filter(|&row| !page.is_empty_at(row));
        match down {
            true => texts.next_back().unwrap_or(top).max(top + 1),
            false => (texts.next().unwrap_or(top) + 1).saturating_sub(self.room()).min(top.saturating_sub(1)),
        }
    }

    /// The arrows, PgUp and the like. Of a line longer than the screen they show
    /// the rest before they leave it.
    fn go(&mut self, page: &Page, key: KeyCode) {
        let (at, top) = self.stands(page);
        let room = self.room();
        let Some(&OnPage { first, end, .. }) = page.lines.get(at) else { return };
        let (at, top) = match key {
            KeyCode::Down | KeyCode::Char('j') if end > top + room => {
                (at, self.a_page_on(page, top, true).min(end - room))
            }
            KeyCode::Down | KeyCode::Char('j') => match page.lines.get(at + 1) {
                Some(next) => (at + 1, top.max(next.end.saturating_sub(room).min(next.top))),
                None => (at, top),
            },
            KeyCode::Up | KeyCode::Char('k') if first < top => (at, self.a_page_on(page, top, false).max(first)),
            KeyCode::Up | KeyCode::Char('k') => match at.checked_sub(1).map(|at| page.lines[at]) {
                Some(line) => (at - 1, top.min(line.top.max(line.end.saturating_sub(room)))),
                None => (at, 0),
            },
            KeyCode::PageDown => return self.show_from(page, self.a_page_on(page, top, true)),
            KeyCode::PageUp => return self.show_from(page, self.a_page_on(page, top, false)),
            KeyCode::Home => (0, self.showing(&page.lines[0])),
            KeyCode::End => (page.lines.len() - 1, usize::MAX),
            _ => return,
        };
        self.stand(page, at, top);
    }

    /// Scrolls to row `to`. The selection stays on the screen, and at an end of the
    /// text it goes there.
    fn show_from(&mut self, page: &Page, to: usize) {
        let (at, top) = self.stands(page);
        let (down, to) = (to > top, to.min(self.last_top(page)));
        let end = to + self.room();
        let whole = |line: &OnPage| line.first >= to && line.end <= end;
        let lines = || page.lines.iter().enumerate();
        let at = if to == top {
            if down { page.lines.len().saturating_sub(1) } else { 0 }
        } else if page.lines.get(at).is_some_and(whole) {
            at
        } else {
            let nearest = lines().filter(|(_, line)| whole(line)).map(|(i, _)| i).min_by_key(|i| i.abs_diff(at));
            // Where a line fills the screen, none is. Between two of them, there can be
            // none at all: then it is the one above.
            let in_part = || lines().find(|(_, line)| line.end > to && line.first < end).map(|(i, _)| i);
            let above = || lines().rfind(|(_, line)| line.first <= to).map(|(i, _)| i);
            nearest.or_else(in_part).or_else(above).unwrap_or(0)
        };
        self.stand(page, at, to);
    }
}

impl App {
    /// `?`: shows the help, at the part for the view shown.
    pub(super) fn open_help(&mut self) {
        let help = help(self);
        let part = help.part_for(self.view_of(self.shows()));
        self.open_help_at(&help, part);
    }

    /// Shows the help where it says what `name` is of this session, or else its
    /// top.
    pub(super) fn open_help_on(&mut self, name: &str) {
        let help = help(self);
        let line = help.field(name);
        self.open_help_at(&help, line);
    }

    fn open_help_at(&mut self, help: &Help, line: Option<Nth>) {
        let HelpTab { size, ref latest, .. } = self.help;
        self.help = HelpTab { size, latest: latest.clone(), ..HelpTab::default() };
        let page = self.page_of(help);
        if let Some(at) = page.lines.iter().position(|shown| Some(shown.nth) == line) {
            self.help.stand(&page, at, page.lines[at].top);
        }
        (self.tab, self.time_view, self.ram_view) = (Tab::Help, None, None);
        // A message is about the view left, and the last line says how to go on here.
        self.clear_status();
    }

    /// What is on the screen, as far as it says which keys work: the tab, and whether
    /// the full-screen timeline is over it, the RAM of the computer, the whole
    /// inspector, or the hex view.
    pub(super) fn shows(&self) -> (Tab, [bool; 4]) {
        (self.tab, [self.time_view.is_some(), self.ram_view.is_some(), self.inspector.open, self.hex.is_some()])
    }

    /// The view that has the keys where the screen `shows` this.
    fn view_of(&self, shows: (Tab, [bool; 4])) -> Where {
        let (tab, [timeline, ram, inspector, hex]) = shows;
        match tab {
            _ if timeline => Where::Timeline,
            _ if ram => Where::Ram,
            Tab::Map if inspector => Where::Inspector,
            Tab::Map if hex => Where::Hex,
            Tab::Map => Where::Map,
            Tab::Mappings => Where::Mappings,
            Tab::Sites => Where::Sites,
            Tab::Threads if self.core.is_some() => Where::CoreThreads,
            Tab::Threads => Where::Threads,
            Tab::Events => match (&self.findings, &self.biography) {
                (Some(found), _) if found.kept().is_some() => Where::Keepers,
                (Some(_), _) => Where::Found,
                (None, Some(_)) => Where::History,
                (None, None) => Where::Events,
            },
            Tab::Heap => Where::Heap,
            Tab::Help => Where::Help,
        }
    }

    /// The help as the tab shows it: all lines, or those that the search finds.
    fn page_of(&self, help: &Help) -> Page {
        let width = self.help.columns();
        match &self.help.search {
            None => Page::of(help.lines.iter(), "", width),
            Some(query) => Page::of(help.finding(query).into_iter().filter_map(|nth| help.line(nth)), query, width),
        }
    }

    /// The help for a tab with room for so many columns and rows, and the first row
    /// that it shows.
    pub(crate) fn help_to_draw(&mut self, size: (u16, u16)) -> (Help, Page, usize) {
        self.help.size = size;
        let help = help(self);
        let page = self.page_of(&help);
        let (at, top) = self.help.stands(&page);
        self.help.stand(&page, at, top);
        (help, page, top)
    }

    /// The keys of the Help tab. Returns false for the others.
    pub(super) fn handle_help_key(&mut self, key: KeyEvent) -> bool {
        match key.code {
            KeyCode::Char('/') => {
                self.help.before.get_or_insert((self.help.selected, self.help.row));
                self.prompt = Some(Prompt { kind: PromptKind::Help, input: String::new() });
            }
            KeyCode::Char(c @ ('n' | 'N')) => self.next_found(c == 'n'),
            KeyCode::Enter => self.press_line(),
            _ if is_scroll_key(key) => self.move_in_help(key.code),
            _ => return false,
        }
        true
    }

    fn move_in_help(&mut self, key: KeyCode) {
        let help = help(self);
        let page = self.page_of(&help);
        // Home is said to lead to messages that were not read yet. Where they do not
        // fit on the first page, they come before the top.
        let unread = help.field(MESSAGES).filter(|_| key == KeyCode::Home && self.unread() > 0);
        match page.lines.iter().position(|line| Some(line.nth) == unread) {
            Some(at) => self.help.stand(&page, at, self.help.showing(&page.lines[at])),
            None => self.help.go(&page, key),
        }
    }

    /// The wheel over the help.
    pub(super) fn scroll_help(&mut self, up: bool, by_a_page: bool) {
        if by_a_page {
            return self.move_in_help(if up { KeyCode::PageUp } else { KeyCode::PageDown });
        }
        let page = self.page_of(&help(self));
        let (_, top) = self.help.stands(&page);
        self.help.show_from(&page, top.saturating_add_signed(if up { -WHEEL_ROWS } else { WHEEL_ROWS }));
    }

    /// A click on a line.
    pub(super) fn select_in_help(&mut self, line: Nth) {
        let page = self.page_of(&help(self));
        let (_, top) = self.help.stands(&page);
        if let Some(at) = page.lines.iter().position(|shown| shown.nth == line) {
            self.help.stand(&page, at, top);
        }
    }

    /// Whether something to look for in the help is being typed.
    pub(super) fn is_typing_in_help(&self) -> bool {
        matches!(&self.prompt, Some(Prompt { kind: PromptKind::Help, .. }))
    }

    /// A key meanwhile: what fits is shown as it is typed, and the arrows go
    /// through it.
    pub(super) fn type_in_help(&mut self, key: KeyEvent) {
        if is_scroll_key(key) && !matches!(key.code, KeyCode::Char(_)) {
            return self.move_in_help(key.code);
        }
        let Some(prompt) = self.prompt.as_mut() else { return };
        let before = prompt.input.clone();
        match edit(&mut prompt.input, &key) {
            Typed::On if prompt.input != before => {
                let typed = prompt.input.clone();
                self.show_found(typed);
            }
            Typed::On => {}
            Typed::Enter => self.end_typing_in_help(),
            Typed::Leave => {
                self.prompt = None;
                self.end_help_search();
            }
        }
    }

    /// Shows only what `query` finds, from the first of it on.
    fn show_found(&mut self, query: String) {
        if query.trim().is_empty() {
            self.help.search = None;
            (self.help.selected, self.help.row) = self.help.before.unwrap_or((Nth::Session(0), isize::MAX));
            return;
        }
        (self.help.search, self.help.latest) = (Some(query.clone()), query);
        let page = self.page_of(&help(self));
        self.help.stand(&page, 0, 0);
    }

    /// Goes on with what the search found.
    pub(super) fn end_typing_in_help(&mut self) {
        self.prompt = None;
        if self.help.search.is_none() {
            self.end_help_search();
        } else if !self.page_of(&help(self)).lines.is_empty() {
            // Esc then leads to the line selected here, rather than back.
            self.help.before = None;
        }
    }

    /// Shows the whole help again: around the line selected among those that the
    /// search found, or else where it was before the search.
    pub(super) fn end_help_search(&mut self) {
        if let Some(before) = self.help.before.take() {
            (self.help.selected, self.help.row) = before;
        }
        self.help.search = None;
    }

    /// `n` and `N`: the next or previous line that the latest search finds, in the
    /// whole help as well.
    fn next_found(&mut self, forward: bool) {
        if self.help.latest.is_empty() {
            return self.set_status("press / first to search the help");
        }
        let help = help(self);
        let page = self.page_of(&help);
        let found = help.finding(&self.help.latest);
        let (at, top) = self.help.stands(&page);
        let mut fits = (0..page.lines.len()).filter(|&i| found.contains(&page.lines[i].nth));
        // Past an end, it goes on from the other one.
        let next = match forward {
            true => fits.clone().find(|&i| i > at).or_else(|| fits.next()),
            false => fits.clone().rfind(|&i| i < at).or_else(|| fits.next_back()),
        };
        let Some(next) = next else {
            return self.set_status(format!("nothing in the help fits \"{}\"", self.help.latest.trim()));
        };
        let OnPage { top: from, first, end, .. } = page.lines[next];
        let on_screen = first >= top && end <= top + self.help.room();
        self.help.stand(&page, next, if on_screen { top } else { from });
    }

    /// The selected line. There is none where the search finds nothing.
    fn line_selected<'a>(&self, help: &'a Help) -> Option<&'a HelpLine> {
        let is_shown = |query: &String| help.finding(query).contains(&self.help.selected);
        help.line(self.help.selected).filter(|_| self.help.search.as_ref().is_none_or(is_shown))
    }

    /// Enter: does what the selected line says.
    fn press_line(&mut self) {
        let help = help(self);
        let Some(line) = self.line_selected(&help) else { return };
        let view = self.view_of(self.came_from());
        match help.press(line, view) {
            Pressed::Nothing => {}
            Pressed::Says(text) => self.set_status(text),
            Pressed::Here(key) => {
                self.handle_help_key(key);
            }
            Pressed::There(key) => {
                self.close_help();
                match key.code {
                    // See [`App::take_key`].
                    KeyCode::Char('S' | 'P' | ';' | ':') => self.not_mine = Some(key),
                    _ => self.step_from_here(|app| app.handle_key_inner(key)),
                }
            }
        }
    }

    /// The keys that the help says do something in the view shown.
    pub fn keys_in_help(&self) -> Vec<KeyEvent> {
        help(self).keys_in(self.view_of(self.shows()))
    }

    /// Whether Enter does anything on the selected line.
    pub(crate) fn can_press_line(&self) -> bool {
        self.line_selected(&help(self)).is_some_and(HelpLine::has_a_key)
    }

    /// The key that Enter in the help or a click asked for, if it is none of the
    /// session's own: it saves the screen, shows another process, starts the program
    /// again, or is the demo's.
    pub(crate) fn take_key(&mut self) -> Option<KeyEvent> {
        self.not_mine.take()
    }
}
