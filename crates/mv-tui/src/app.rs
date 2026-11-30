//! Application state and input handling, independent of drawing.

use std::time::{Duration, Instant};

use mv_core::layout::{Geometry, Layout, Line, MAX_BYTES_PER_CELL, MIN_BYTES_PER_CELL, fit_bytes_per_cell};
use mv_core::units::{format_size, parse_addr, parse_size};
use mv_core::{Event, Message, Model, Vma};
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};

use crate::palette::{ColorMode, detect_truecolor};

/// Zoom steps multiply or divide the granularity by this factor.
pub const ZOOM_FACTOR: u64 = 4;
/// Shift + arrow moves this many cells or rows at once.
pub const BIG_STEP: i64 = 8;
const STATUS_TTL: Duration = Duration::from_secs(4);

/// Who we are looking at, for the header.
#[derive(Clone, Debug, Default)]
pub struct TargetSummary {
    pub pid: u32,
    pub name: String,
    pub cmdline: String,
    /// True when mviewer started the process (`mviewer run`).
    pub launched: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tab {
    Map,
    Mappings,
    Threads,
    Events,
    Help,
}

impl Tab {
    pub const ALL: [Tab; 5] = [Tab::Map, Tab::Mappings, Tab::Threads, Tab::Events, Tab::Help];

    pub fn title(self) -> &'static str {
        match self {
            Tab::Map => "Map",
            Tab::Mappings => "Mappings",
            Tab::Threads => "Threads",
            Tab::Events => "Events",
            Tab::Help => "Help",
        }
    }

    fn index(self) -> usize {
        Tab::ALL.iter().position(|t| *t == self).unwrap_or(0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PromptKind {
    Goto,
    Granularity,
}

#[derive(Clone, Debug)]
pub struct Prompt {
    pub kind: PromptKind,
    pub input: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SortKey {
    Address,
    Size,
    Rss,
    Swap,
}

impl SortKey {
    fn next(self) -> SortKey {
        match self {
            SortKey::Address => SortKey::Size,
            SortKey::Size => SortKey::Rss,
            SortKey::Rss => SortKey::Swap,
            SortKey::Swap => SortKey::Address,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            SortKey::Address => "address",
            SortKey::Size => "size",
            SortKey::Rss => "RSS",
            SortKey::Swap => "swap",
        }
    }
}

/// State of the memory grid.
#[derive(Clone, Debug)]
pub struct GridState {
    pub bytes_per_cell: u64,
    /// When set, the granularity follows the "everything on one screen"
    /// overview, re-fitted as mappings change or the terminal is resized.
    /// Any manual zoom turns it off.
    pub fit: bool,
    /// Cell-aligned address under the cursor; `None` until data arrives.
    pub cursor: Option<u64>,
    /// First grid line shown.
    pub top_line: u64,
    /// Granularities to return to with Backspace.
    pub history: Vec<u64>,
    /// Set by the renderer from the space available.
    pub cells_per_row: u64,
    pub rows_visible: u64,
}

impl Default for GridState {
    fn default() -> Self {
        GridState {
            bytes_per_cell: 16 * 1024,
            fit: true,
            cursor: None,
            top_line: 0,
            history: Vec::new(),
            cells_per_row: 64,
            rows_visible: 20,
        }
    }
}

pub struct App {
    pub model: Model,
    pub target: TargetSummary,
    pub tab: Tab,
    pub grid: GridState,
    pub color_mode: ColorMode,
    pub truecolor: bool,
    pub paused: bool,
    /// Events received while paused, applied on resume.
    pending: Vec<Event>,
    pub prompt: Option<Prompt>,
    status: Option<(String, Instant)>,
    pub last_warning: Option<String>,
    pub mappings_selected: usize,
    pub mappings_sort: SortKey,
    pub threads_selected: usize,
    /// Lines scrolled up from the newest event; 0 follows new events.
    pub events_scroll: usize,
    pub quit: bool,
}

impl App {
    pub fn new(target: TargetSummary) -> App {
        App {
            model: Model::default(),
            target,
            tab: Tab::Map,
            grid: GridState::default(),
            color_mode: ColorMode::Kind,
            truecolor: detect_truecolor(),
            paused: false,
            pending: Vec::new(),
            prompt: None,
            status: None,
            last_warning: None,
            mappings_selected: 0,
            mappings_sort: SortKey::Address,
            threads_selected: 0,
            events_scroll: 0,
            quit: false,
        }
    }

    // ----- incoming data -------------------------------------------------

    pub fn ingest(&mut self, msg: Message) {
        match msg {
            Message::Events(events) if self.paused => self.pending.extend(events),
            Message::Events(events) => events.into_iter().for_each(|e| self.model.apply(e)),
            Message::Warning(w) => {
                self.set_status(format!("warning: {w}"));
                self.last_warning = Some(w);
            }
        }
    }

    pub fn pending_events(&self) -> usize {
        self.pending.len()
    }

    fn toggle_pause(&mut self) {
        self.paused = !self.paused;
        if !self.paused {
            for e in self.pending.drain(..) {
                self.model.apply(e);
            }
        }
    }

    // ----- status line ---------------------------------------------------

    pub fn set_status(&mut self, text: impl Into<String>) {
        self.status = Some((text.into(), Instant::now()));
    }

    pub fn status(&self) -> Option<&str> {
        self.status.as_ref().filter(|(_, t)| t.elapsed() < STATUS_TTL).map(|(s, _)| s.as_str())
    }

    // ----- grid geometry ---------------------------------------------------

    pub fn geometry(&self) -> Geometry {
        Geometry::new(self.grid.bytes_per_cell, self.grid.cells_per_row)
    }

    pub fn layout(&self) -> Layout {
        Layout::build(self.model.vmas().map(|v| (v.start, v.end)), self.geometry())
    }

    /// Called by the renderer with the space it has, before drawing the grid.
    /// Re-fits the overview if needed, places the cursor once data exists and
    /// scrolls so that the cursor stays visible. Returns the layout to draw.
    pub fn prepare_grid(&mut self, cells_per_row: u64, rows_visible: u64) -> Layout {
        self.grid.cells_per_row = cells_per_row.max(1);
        self.grid.rows_visible = rows_visible.max(1);
        if self.grid.fit {
            let ranges: Vec<(u64, u64)> = self.model.vmas().map(|v| (v.start, v.end)).collect();
            self.grid.bytes_per_cell = fit_bytes_per_cell(
                &ranges,
                self.grid.cells_per_row,
                self.grid.rows_visible,
                MIN_BYTES_PER_CELL,
                MAX_BYTES_PER_CELL,
            );
        }
        if self.grid.cursor.is_none() {
            self.grid.cursor = self.model.first_vma().map(|v| v.start);
        }
        if let Some(c) = self.grid.cursor {
            self.grid.cursor = Some(self.geometry().cell_base(c));
        }
        let layout = self.layout();
        self.scroll_to_cursor(&layout);
        layout
    }

    fn cursor_line(&self, layout: &Layout) -> Option<u64> {
        layout.nearest_row_line(self.grid.cursor?)
    }

    fn scroll_to_cursor(&mut self, layout: &Layout) {
        let rows = self.grid.rows_visible;
        let max_top = layout.total_lines().saturating_sub(rows);
        if let Some(line) = self.cursor_line(layout) {
            if line < self.grid.top_line {
                self.grid.top_line = line;
            } else if line >= self.grid.top_line + rows {
                self.grid.top_line = line + 1 - rows;
            }
        }
        self.grid.top_line = self.grid.top_line.min(max_top);
    }

    /// Next row line from `line` in direction `dir` (±1), skipping gap lines.
    fn step_row(layout: &Layout, line: u64, dir: i64) -> Option<u64> {
        let mut l = line;
        loop {
            l = if dir < 0 { l.checked_sub(1)? } else { l + 1 };
            match layout.line(l)? {
                Line::Row { .. } => return Some(l),
                Line::Gap { .. } => continue,
            }
        }
    }

    /// Moves the cursor by `dx` cells and `dy` rows. Horizontal moves wrap to
    /// the neighbouring row, and both directions jump over folded gaps.
    pub fn move_cursor(&mut self, dx: i64, dy: i64) {
        let layout = self.layout();
        let geom = layout.geometry();
        let (Some(cursor), Some(mut line)) = (self.grid.cursor, self.cursor_line(&layout)) else { return };
        let w = geom.cells_per_row as i64;
        let mut col = if layout.line_of_addr(cursor).is_some() { geom.column_of(cursor) as i64 } else { 0 };
        for _ in 0..dy.unsigned_abs() {
            match Self::step_row(&layout, line, dy.signum()) {
                Some(l) => line = l,
                None => break,
            }
        }
        col += dx;
        while col >= w {
            match Self::step_row(&layout, line, 1) {
                Some(l) => {
                    line = l;
                    col -= w;
                }
                None => col = w - 1,
            }
        }
        while col < 0 {
            match Self::step_row(&layout, line, -1) {
                Some(l) => {
                    line = l;
                    col += w;
                }
                None => col = 0,
            }
        }
        if let Some(Line::Row { base }) = layout.line(line) {
            self.grid.cursor = Some(base + col as u64 * geom.bytes_per_cell);
        }
        self.scroll_to_cursor(&layout);
    }

    fn move_to_line(&mut self, target: LineTarget) {
        let layout = self.layout();
        let line = match target {
            LineTarget::First => 0,
            LineTarget::Last => layout.total_lines().saturating_sub(1),
        };
        let line = match layout.line(line) {
            Some(Line::Row { .. }) => line,
            _ => return,
        };
        if let Some(Line::Row { base }) = layout.line(line) {
            self.grid.cursor = Some(base);
        }
        self.scroll_to_cursor(&layout);
    }

    /// Changes the granularity, keeping the cursor on the same screen row.
    fn set_bytes_per_cell(&mut self, bytes: u64, remember: bool) {
        let bytes = bytes.clamp(MIN_BYTES_PER_CELL, MAX_BYTES_PER_CELL);
        if bytes == self.grid.bytes_per_cell && !self.grid.fit {
            return;
        }
        let screen_row = self.cursor_line(&self.layout()).map(|l| l.saturating_sub(self.grid.top_line));
        if remember {
            self.grid.history.push(self.grid.bytes_per_cell);
        }
        self.grid.fit = false;
        self.grid.bytes_per_cell = bytes;
        if let Some(c) = self.grid.cursor {
            self.grid.cursor = Some(self.geometry().cell_base(c));
        }
        let layout = self.layout();
        if let (Some(row), Some(line)) = (screen_row, self.cursor_line(&layout)) {
            self.grid.top_line = line.saturating_sub(row);
        }
        self.scroll_to_cursor(&layout);
    }

    fn zoom_in(&mut self) {
        let b = self.grid.bytes_per_cell / ZOOM_FACTOR;
        if self.grid.bytes_per_cell <= MIN_BYTES_PER_CELL {
            self.set_status(format!("already at the finest granularity ({})", format_size(MIN_BYTES_PER_CELL)));
            return;
        }
        self.set_bytes_per_cell(b, true);
    }

    fn zoom_out(&mut self) {
        if self.grid.bytes_per_cell >= MAX_BYTES_PER_CELL {
            self.set_status("already at the coarsest granularity");
            return;
        }
        self.set_bytes_per_cell(self.grid.bytes_per_cell.saturating_mul(ZOOM_FACTOR), true);
    }

    fn zoom_back(&mut self) {
        match self.grid.history.pop() {
            Some(b) => self.set_bytes_per_cell(b, false),
            None => self.set_status("no earlier zoom level"),
        }
    }

    fn fit_overview(&mut self) {
        self.grid.fit = true;
        self.grid.history.clear();
        self.set_status("fit: the whole address space on one screen");
    }

    /// Zooms so that the mapping under the cursor fills the grid.
    fn fit_vma(&mut self) {
        let Some(vma) = self.grid.cursor.and_then(|c| self.model.vma_at(c)).cloned() else {
            self.set_status("no mapping under the cursor");
            return;
        };
        let b = fit_bytes_per_cell(
            &[(vma.start, vma.end)],
            self.grid.cells_per_row,
            self.grid.rows_visible,
            MIN_BYTES_PER_CELL,
            MAX_BYTES_PER_CELL,
        );
        self.grid.cursor = Some(vma.start);
        self.set_bytes_per_cell(b, true);
        let layout = self.layout();
        if let Some(line) = self.cursor_line(&layout) {
            self.grid.top_line = line;
        }
        self.scroll_to_cursor(&layout);
    }

    /// Jumps to the next (or previous) mapping that starts outside the
    /// cursor's cell, so that the jump is visible even at coarse zoom.
    fn jump_vma(&mut self, forward: bool) {
        let Some(cursor) = self.grid.cursor else { return };
        let b = self.grid.bytes_per_cell;
        let target = if forward {
            self.model.next_vma(cursor.saturating_add(b - 1)).map(|v| v.start)
        } else {
            self.model.prev_vma(cursor).map(|v| v.start)
        };
        match target {
            Some(addr) => self.jump_to(addr),
            None => self.set_status(if forward { "no further mapping" } else { "no earlier mapping" }),
        }
    }

    /// Puts the cursor on `addr` and shows the Map tab.
    pub fn jump_to(&mut self, addr: u64) {
        self.tab = Tab::Map;
        self.grid.cursor = Some(self.geometry().cell_base(addr));
        let layout = self.layout();
        self.scroll_to_cursor(&layout);
    }

    /// The `g` prompt: a hex address, or else part of a mapping's name
    /// (searched forward from the cursor, wrapping around).
    fn goto(&mut self, input: &str) {
        let input = input.trim();
        if input.is_empty() {
            return;
        }
        if let Some(addr) = parse_addr(input) {
            if self.model.vma_at(addr).is_none() {
                self.set_status(format!("{addr:#x} is not mapped; showing the nearest row"));
            }
            self.jump_to(addr);
            return;
        }
        let needle = input.to_lowercase();
        let after = self.grid.cursor.unwrap_or(0);
        let matches = |v: &&Vma| v.name.as_deref().is_some_and(|n| n.to_lowercase().contains(&needle));
        let hit = self
            .model
            .vmas()
            .filter(|v| v.start > after)
            .find(matches)
            .or_else(|| self.model.vmas().find(matches))
            .map(|v| (v.start, v.display_name().to_string()));
        match hit {
            Some((start, name)) => {
                self.jump_to(start);
                self.set_status(format!("{name} at {start:#x}"));
            }
            None => self.set_status(format!("no mapping matches {input:?}")),
        }
    }

    fn set_granularity(&mut self, input: &str) {
        match parse_size(input) {
            Some(b) if b.is_power_of_two() => {
                if !(MIN_BYTES_PER_CELL..=MAX_BYTES_PER_CELL).contains(&b) {
                    self.set_status(format!(
                        "granularity must be between {} and {}",
                        format_size(MIN_BYTES_PER_CELL),
                        format_size(MAX_BYTES_PER_CELL)
                    ));
                }
                self.set_bytes_per_cell(b, true);
            }
            Some(b) => self.set_status(format!(
                "{} is not a power of two; try {}",
                format_size(b),
                format_size(b.next_power_of_two())
            )),
            None => self.set_status(format!("cannot read {input:?} as a size (examples: 4K, 16K, 2M)")),
        }
    }

    // ----- mappings table ------------------------------------------------

    /// Mappings in the table's current sort order.
    pub fn sorted_mappings(&self) -> Vec<&Vma> {
        let mut v: Vec<&Vma> = self.model.vmas().collect();
        let usage = |x: &Vma, f: fn(&mv_core::VmaUsage) -> u64| self.model.usage(x).map(f).unwrap_or(0);
        match self.mappings_sort {
            SortKey::Address => {}
            SortKey::Size => v.sort_by_key(|x| std::cmp::Reverse(x.len())),
            SortKey::Rss => v.sort_by_key(|x| std::cmp::Reverse(usage(x, |u| u.rss))),
            SortKey::Swap => v.sort_by_key(|x| std::cmp::Reverse(usage(x, |u| u.swap))),
        }
        v
    }

    // ----- keys ------------------------------------------------------------

    pub fn handle_key(&mut self, key: KeyEvent) {
        if key.kind == KeyEventKind::Release {
            return;
        }
        if self.prompt.is_some() {
            self.handle_prompt_key(key);
            return;
        }
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            KeyCode::Char('q') => self.quit = true,
            KeyCode::Char('c') if ctrl => self.quit = true,
            KeyCode::Tab => self.tab = Tab::ALL[(self.tab.index() + 1) % Tab::ALL.len()],
            KeyCode::BackTab => self.tab = Tab::ALL[(self.tab.index() + Tab::ALL.len() - 1) % Tab::ALL.len()],
            KeyCode::Char(d @ '1'..='5') => self.tab = Tab::ALL[(d as u8 - b'1') as usize],
            KeyCode::Char('?') => self.tab = Tab::Help,
            KeyCode::Char(' ') => {
                self.toggle_pause();
                self.set_status(if self.paused { "paused: display frozen, data still collected" } else { "resumed" });
            }
            KeyCode::Char('c') => {
                self.color_mode = self.color_mode.next();
                self.set_status(format!("color by {}", self.color_mode.label()));
            }
            KeyCode::Char('g') => self.prompt = Some(Prompt { kind: PromptKind::Goto, input: String::new() }),
            KeyCode::Char('=') => self.prompt = Some(Prompt { kind: PromptKind::Granularity, input: String::new() }),
            KeyCode::Esc => self.status = None,
            _ => match self.tab {
                Tab::Map => self.handle_map_key(key),
                Tab::Mappings => self.handle_mappings_key(key),
                Tab::Threads => {
                    let n = self.model.threads().len();
                    self.threads_selected = list_nav(key, self.threads_selected, n, self.grid.rows_visible as usize);
                }
                Tab::Events => self.handle_events_key(key),
                Tab::Help => {}
            },
        }
    }

    fn handle_map_key(&mut self, key: KeyEvent) {
        let shift = key.modifiers.contains(KeyModifiers::SHIFT);
        let step = if shift { BIG_STEP } else { 1 };
        let page = self.grid.rows_visible.saturating_sub(1).max(1) as i64;
        match key.code {
            KeyCode::Left | KeyCode::Char('h') => self.move_cursor(-step, 0),
            KeyCode::Right | KeyCode::Char('l') => self.move_cursor(step, 0),
            KeyCode::Up | KeyCode::Char('k') => self.move_cursor(0, -step),
            KeyCode::Down | KeyCode::Char('j') => self.move_cursor(0, step),
            KeyCode::Char('H') => self.move_cursor(-BIG_STEP, 0),
            KeyCode::Char('L') => self.move_cursor(BIG_STEP, 0),
            KeyCode::Char('K') => self.move_cursor(0, -BIG_STEP),
            KeyCode::Char('J') => self.move_cursor(0, BIG_STEP),
            KeyCode::PageUp => self.move_cursor(0, -page),
            KeyCode::PageDown => self.move_cursor(0, page),
            KeyCode::Home => self.move_to_line(LineTarget::First),
            KeyCode::End => self.move_to_line(LineTarget::Last),
            KeyCode::Char('+') | KeyCode::Enter => self.zoom_in(),
            KeyCode::Char('-') => self.zoom_out(),
            KeyCode::Backspace => self.zoom_back(),
            KeyCode::Char('0') => self.fit_overview(),
            KeyCode::Char('Z') => self.fit_vma(),
            KeyCode::Char(']') => self.jump_vma(true),
            KeyCode::Char('[') => self.jump_vma(false),
            _ => {}
        }
    }

    fn handle_mappings_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Char('s') => {
                self.mappings_sort = self.mappings_sort.next();
                self.mappings_selected = 0;
                self.set_status(format!("sorted by {}", self.mappings_sort.label()));
            }
            KeyCode::Enter => {
                if let Some(start) = self.sorted_mappings().get(self.mappings_selected).map(|v| v.start) {
                    self.jump_to(start);
                }
            }
            _ => {
                let n = self.model.vma_count();
                self.mappings_selected = list_nav(key, self.mappings_selected, n, self.grid.rows_visible as usize);
            }
        }
    }

    fn handle_events_key(&mut self, key: KeyEvent) {
        let n = self.model.event_log().len();
        let page = self.grid.rows_visible as usize;
        self.events_scroll = match key.code {
            KeyCode::Up | KeyCode::Char('k') => self.events_scroll + 1,
            KeyCode::Down | KeyCode::Char('j') => self.events_scroll.saturating_sub(1),
            KeyCode::PageUp => self.events_scroll + page,
            KeyCode::PageDown => self.events_scroll.saturating_sub(page),
            KeyCode::Home => n,
            KeyCode::End => 0,
            _ => self.events_scroll,
        }
        .min(n.saturating_sub(1));
    }

    fn handle_prompt_key(&mut self, key: KeyEvent) {
        let Some(prompt) = self.prompt.as_mut() else { return };
        match key.code {
            KeyCode::Esc => self.prompt = None,
            KeyCode::Backspace => {
                prompt.input.pop();
            }
            KeyCode::Char(c) => prompt.input.push(c),
            KeyCode::Enter => {
                let Prompt { kind, input } = self.prompt.take().expect("prompt is set");
                match kind {
                    PromptKind::Goto => self.goto(&input),
                    PromptKind::Granularity => self.set_granularity(&input),
                }
            }
            _ => {}
        }
    }
}

enum LineTarget {
    First,
    Last,
}

/// Up/down/page/home/end navigation in a list of `len` items.
fn list_nav(key: KeyEvent, selected: usize, len: usize, page: usize) -> usize {
    if len == 0 {
        return 0;
    }
    let next = match key.code {
        KeyCode::Up | KeyCode::Char('k') => selected.saturating_sub(1),
        KeyCode::Down | KeyCode::Char('j') => selected + 1,
        KeyCode::PageUp => selected.saturating_sub(page.max(1)),
        KeyCode::PageDown => selected + page.max(1),
        KeyCode::Home => 0,
        KeyCode::End => len - 1,
        _ => selected,
    };
    next.min(len - 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mv_core::vma::classify;
    use mv_core::{Body, Perms, Source};

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn app_with(ranges: &[(u64, u64, &str)]) -> App {
        let mut app = App::new(TargetSummary::default());
        for &(start, end, name) in ranges {
            let perms = Perms::parse("rw-p").unwrap();
            let name: Option<std::sync::Arc<str>> = (!name.is_empty()).then(|| name.into());
            let vma = Vma {
                start,
                end,
                perms,
                offset: 0,
                dev: (0, 0),
                inode: 0,
                kind: classify(perms, 0, name.as_deref()),
                name,
            };
            app.model.apply(Event::new(0, Source::ProcPoll, Body::Map(vma)));
        }
        app
    }

    /// 16 cells of 4 KiB per row (64 KiB rows), 10 visible rows.
    fn fixed_grid(app: &mut App) {
        app.grid.fit = false;
        app.grid.bytes_per_cell = 4096;
        app.prepare_grid(16, 10);
    }

    #[test]
    fn cursor_starts_on_the_first_mapping_and_wraps_rows() {
        let mut app = app_with(&[(0x10000, 0x30000, "")]);
        fixed_grid(&mut app);
        assert_eq!(app.grid.cursor, Some(0x10000));
        app.handle_key(key(KeyCode::Left)); // already at the first cell
        assert_eq!(app.grid.cursor, Some(0x10000));
        for _ in 0..16 {
            app.handle_key(key(KeyCode::Right));
        }
        assert_eq!(app.grid.cursor, Some(0x20000), "wrapped to the next row");
        app.handle_key(key(KeyCode::Up));
        assert_eq!(app.grid.cursor, Some(0x10000));
    }

    #[test]
    fn vertical_moves_jump_over_folded_gaps() {
        let mut app = app_with(&[(0x10000, 0x20000, ""), (0x7f00_0000_0000, 0x7f00_0001_0000, "")]);
        fixed_grid(&mut app);
        app.handle_key(key(KeyCode::Right));
        app.handle_key(key(KeyCode::Down));
        assert_eq!(app.grid.cursor, Some(0x7f00_0000_1000), "same column, next row past the gap");
    }

    #[test]
    fn zoom_keeps_the_cursor_and_backspace_restores() {
        let mut app = app_with(&[(0x10000, 0x110000, "")]);
        app.grid.fit = false;
        app.grid.bytes_per_cell = 64 * 1024;
        app.prepare_grid(16, 10);
        app.jump_to(0x50000);
        app.handle_key(key(KeyCode::Enter));
        assert_eq!(app.grid.bytes_per_cell, 16 * 1024);
        assert_eq!(app.grid.cursor, Some(0x50000));
        assert!(!app.grid.fit);
        app.handle_key(key(KeyCode::Backspace));
        assert_eq!(app.grid.bytes_per_cell, 64 * 1024);
        // Cannot zoom below the page size.
        app.grid.bytes_per_cell = 4096;
        app.handle_key(key(KeyCode::Char('+')));
        assert_eq!(app.grid.bytes_per_cell, 4096);
    }

    #[test]
    fn bracket_keys_visit_mappings_in_order() {
        let mut app = app_with(&[(0x10000, 0x11000, ""), (0x40000, 0x41000, ""), (0x90000, 0x91000, "")]);
        fixed_grid(&mut app);
        app.handle_key(key(KeyCode::Char(']')));
        assert_eq!(app.grid.cursor, Some(0x40000));
        app.handle_key(key(KeyCode::Char(']')));
        assert_eq!(app.grid.cursor, Some(0x90000));
        app.handle_key(key(KeyCode::Char('[')));
        assert_eq!(app.grid.cursor, Some(0x40000));
    }

    #[test]
    fn goto_accepts_addresses_and_names() {
        let mut app =
            app_with(&[(0x10000, 0x11000, "/usr/bin/x"), (0x7f00_0000_0000, 0x7f00_0000_1000, "/usr/lib/libc.so.6")]);
        fixed_grid(&mut app);
        for c in "g7f0000000000".chars() {
            app.handle_key(key(KeyCode::Char(c)));
        }
        app.handle_key(key(KeyCode::Enter));
        assert_eq!(app.grid.cursor, Some(0x7f00_0000_0000));
        for c in "gx".chars() {
            app.handle_key(key(KeyCode::Char(c)));
        }
        app.handle_key(key(KeyCode::Enter));
        assert_eq!(app.grid.cursor, Some(0x10000), "name search wraps around");
    }

    #[test]
    fn granularity_prompt_requires_a_power_of_two() {
        let mut app = app_with(&[(0x10000, 0x110000, "")]);
        fixed_grid(&mut app);
        for c in "=16K".chars() {
            app.handle_key(key(KeyCode::Char(c)));
        }
        app.handle_key(key(KeyCode::Enter));
        assert_eq!(app.grid.bytes_per_cell, 16 * 1024);
        for c in "=12K".chars() {
            app.handle_key(key(KeyCode::Char(c)));
        }
        app.handle_key(key(KeyCode::Enter));
        assert_eq!(app.grid.bytes_per_cell, 16 * 1024);
        assert!(app.status().unwrap().contains("power of two"));
    }

    #[test]
    fn pause_buffers_events_until_resumed() {
        let mut app = app_with(&[]);
        app.handle_key(key(KeyCode::Char(' ')));
        let perms = Perms::parse("rw-p").unwrap();
        let vma = Vma {
            start: 0x1000,
            end: 0x2000,
            perms,
            offset: 0,
            dev: (0, 0),
            inode: 0,
            name: None,
            kind: classify(perms, 0, None),
        };
        app.ingest(Message::Events(vec![Event::new(0, Source::ProcPoll, Body::Map(vma))]));
        assert_eq!(app.model.vma_count(), 0);
        assert_eq!(app.pending_events(), 1);
        app.handle_key(key(KeyCode::Char(' ')));
        assert_eq!(app.model.vma_count(), 1);
    }
}
