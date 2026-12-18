//! The keys and the mouse: what each key does on each tab and in the
//! prompt. The hex view's keys are in `hex`, the full-screen timeline's in
//! `playback`.

use mlv_core::site::SiteRule;
use mlv_core::walk::WalkBound;
use ratatui::crossterm::event::{
    KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};

use crate::app::grid::LineTarget;
use crate::app::{App, FindingsKind, InspectorView, Prompt, PromptKind, Tab};
use crate::eventfilter::EventFilter;
use crate::heapview::{self, SitesLine, Solo};
use crate::palette::ColorMode;
use crate::timeview::TimeView;

/// Shift + arrow moves this many cells or rows at once.
pub const BIG_STEP: i64 = 8;

impl App {
    pub fn handle_key(&mut self, key: KeyEvent) {
        self.touch_contents();
        self.handle_key_inner(key);
        self.sync_focus(true);
    }

    /// The mouse: on the map, a click moves the cursor, onto a fold too, a
    /// drag selects a range as `v` does, and the wheel zooms in or out at the
    /// cell under the pointer; elsewhere the wheel scrolls the rows of a list,
    /// or a text as `k` and `j` do, and zooms in time in the full-screen
    /// timeline. Returns whether anything changed.
    ///
    /// While the pointer stays still, the wheel keeps zooming at the cell it
    /// zoomed at first, as Enter and `-` keep zooming at the cursor. A zoom
    /// moves that cell to another column, since every row starts at a
    /// multiple of its size. Without the hold, each turn would zoom at
    /// whatever cell then lay under the pointer, and the view would drift
    /// away from the place pointed at. Zooming in, the cursor lands inside
    /// the cell where `z` says, as with `+`.
    pub fn handle_mouse(&mut self, ev: MouseEvent) -> bool {
        if ev.kind == MouseEventKind::Moved {
            // A pointer moved to another cell points anew.
            if self.wheel_at.is_some_and(|(x, y, _)| (x, y) != (ev.column, ev.row)) {
                self.wheel_at = None;
            }
            return false;
        }
        if self.prompt.is_some() {
            return false;
        }
        let on_map = self.tab == Tab::Map && self.hex.is_none() && self.time_view.is_none() && !self.inspector.open;
        let cell = if on_map { self.cell_at(ev.column, ev.row) } else { None };
        let pointed = cell.or_else(|| if on_map { self.fold_at(ev.column, ev.row) } else { None });
        match ev.kind {
            MouseEventKind::Down(MouseButton::Left) => {
                let Some(addr) = pointed else { return false };
                (self.selection, self.grid.cursor, self.grid.aim) = (None, Some(addr), None);
                self.drag_from = Some(addr);
            }
            MouseEventKind::Drag(MouseButton::Left) => {
                let (Some(from), Some(addr)) = (self.drag_from, cell) else { return false };
                if addr != from && self.selection.is_none() {
                    self.selection = Some(from);
                    self.set_status("selecting: Z fits it, B tells its biography, p who points into it; Esc ends it");
                }
                self.grid.cursor = Some(addr);
            }
            MouseEventKind::Up(_) => {
                self.drag_from = None;
                return false;
            }
            MouseEventKind::ScrollUp | MouseEventKind::ScrollDown => {
                let up = ev.kind == MouseEventKind::ScrollUp;
                if on_map {
                    let held = self.grid.cursor.is_some_and(|c| self.wheel_at == Some((ev.column, ev.row, c)));
                    if !held {
                        // An address `g` went to in this cell stays the aim.
                        // Zooming out, the aim is the cell's start, so that
                        // zooming back in returns to this cell, not to where
                        // `z` would land in the larger cell that holds it.
                        // Zooming in, no other aim: the cursor lands where
                        // `z` says, as with `+`.
                        let Some(addr) = pointed else { return false };
                        let end = addr.saturating_add(self.grid.bytes_per_cell);
                        let aim = self.grid.aim.filter(|a| (addr..end).contains(a));
                        self.grid.cursor = Some(addr);
                        self.grid.aim = if up { aim } else { aim.or(Some(addr)) };
                    }
                    if up {
                        self.zoom_in()
                    } else {
                        self.zoom_out()
                    }
                    self.wheel_at = self.grid.cursor.map(|c| (ev.column, ev.row, c));
                } else if let Some(list) = self.list().filter(|_| self.time_view.is_none()) {
                    self.scroll_list(list, if up { -1 } else { 1 });
                } else {
                    let key = match (self.time_view.is_some(), up) {
                        (true, true) => '+',
                        (true, false) => '-',
                        (false, true) => 'k',
                        (false, false) => 'j',
                    };
                    self.handle_key(KeyEvent::from(KeyCode::Char(key)));
                }
            }
            _ => return false,
        }
        self.touch_contents();
        self.sync_focus(true);
        true
    }

    fn handle_key_inner(&mut self, key: KeyEvent) {
        if key.kind == KeyEventKind::Release {
            return;
        }
        if self.prompt.is_some() {
            self.handle_prompt_key(key);
            return;
        }
        // Before anything else that Esc ends: the status line says so.
        if key.code == KeyCode::Esc && self.stop_search() {
            return;
        }
        // On every tab and in every view, as quitting is.
        if key.code == KeyCode::Char('s') && key.modifiers.contains(KeyModifiers::CONTROL) {
            return self.ask_where_to_save();
        }
        if self.time_view.is_some() && self.handle_time_view_key(key) {
            return;
        }
        if self.tab == Tab::Map && self.inspector.open && self.handle_inspector_key(key) {
            return;
        }
        if self.tab == Tab::Map && self.hex.is_some() && self.handle_hex_key(key) {
            return;
        }
        if self.handle_core_key(key) {
            return;
        }
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            KeyCode::Char('q') => self.quit = true,
            KeyCode::Char('c') if ctrl => self.quit = true,
            KeyCode::Tab => self.show_tab(Tab::ALL[(self.tab.index() + 1) % Tab::ALL.len()]),
            KeyCode::BackTab => self.show_tab(Tab::ALL[(self.tab.index() + Tab::ALL.len() - 1) % Tab::ALL.len()]),
            KeyCode::Char(d @ '1'..='8') => self.show_tab(Tab::ALL[(d as u8 - b'1') as usize]),
            KeyCode::Char('?') if self.tab == Tab::Help => self.tab = self.help.from,
            KeyCode::Char('?') => self.show_tab(Tab::Help),
            KeyCode::Char(' ') => self.toggle_pause(),
            KeyCode::Char(',') => self.step(false),
            KeyCode::Char('.') => self.step(true),
            KeyCode::Char('<') => self.scrub(-1.0),
            KeyCode::Char('>') => self.scrub(1.0),
            KeyCode::Char('(') => self.change_speed(0.5),
            KeyCode::Char(')') => self.change_speed(2.0),
            KeyCode::Char('^') => self.go_start(),
            KeyCode::Char('$') => self.go_live(),
            KeyCode::Char('m') => self.set_mark(),
            KeyCode::Char('\'') => self.jump_to_next_mark(),
            KeyCode::Char('T') => {
                self.hold_timeline = !self.hold_timeline;
                self.set_status(if self.hold_timeline {
                    "while paused, the timeline holds still too (T: let it grow to the present)"
                } else {
                    "while paused, the timeline grows to the present and counts the seconds behind live (T: hold it)"
                });
            }
            KeyCode::Char('t') => {
                self.time_view = Some(TimeView::default());
                self.set_status("the timeline, full screen: h l move its cursor, + - zoom, Enter shows that moment");
            }
            KeyCode::Char('w') => self.toggle_watch(),
            KeyCode::Char('W') => self.request_walk(WalkBound::Budget),
            KeyCode::Char('A') => self.request_walk(WalkBound::Whole),
            KeyCode::Char('X') => self.capture_contents(),
            KeyCode::Char('B') if self.tab != Tab::Events => self.open_biography(),
            KeyCode::Char('p') => self.who_points_here(),
            KeyCode::Char('M') => {
                self.minimap = !self.minimap;
                self.set_status(if self.minimap { "minimap on (M)" } else { "minimap off (M)" });
            }
            KeyCode::Char('R') => self.scan_pointers(FindingsKind::Leaks),
            KeyCode::Char('E') => self.show_latest_error(),
            KeyCode::Char(k @ ('c' | 'C')) => self.step_color_mode(k == 'c'),
            KeyCode::Char('d') => self.toggle_diff(),
            KeyCode::Char('g') => self.prompt = Some(Prompt { kind: PromptKind::Goto, input: String::new() }),
            KeyCode::Char('=') => self.prompt = Some(Prompt { kind: PromptKind::Granularity, input: String::new() }),
            KeyCode::Char('/') => self.prompt = Some(Prompt { kind: PromptKind::Search, input: String::new() }),
            KeyCode::Char('n') => self.next_match(true),
            KeyCode::Char('N') => self.next_match(false),
            KeyCode::Esc if self.tab == Tab::Events && self.findings.is_some() => self.findings = None,
            KeyCode::Esc if self.tab == Tab::Events && self.biography.is_some() => self.biography = None,
            KeyCode::Esc if self.tab == Tab::Events && !self.events.filter.is_empty() => {
                self.events.filter = EventFilter::default();
                self.events.scroll = 0;
                self.set_status("events: everything kept");
            }
            KeyCode::Esc if self.tab == Tab::Help => self.tab = self.help.from,
            KeyCode::Esc if self.tab == Tab::Map && self.hex.is_none() && self.selection.is_some() => {
                self.selection = None;
                self.set_status("selection ended");
            }
            KeyCode::Esc => {
                self.status = None;
                self.unmark_contents();
            }
            _ => match self.tab {
                Tab::Map => self.handle_map_key(key),
                Tab::Mappings => self.handle_mappings_key(key),
                Tab::Sites => self.handle_sites_key(key),
                Tab::Threads => self.handle_threads_key(key),
                Tab::Events => self.handle_events_key(key),
                Tab::Help => self.handle_help_key(key),
                Tab::Stats => self.unbound(key),
                Tab::Malloc if !is_scroll_key(key) => self.unbound(key),
                Tab::Malloc => {
                    let n = self.view().heap().malloc.as_ref().map_or(0, |m| m.arenas.len());
                    self.malloc.selected = list_nav(key, self.malloc.selected, n, self.grid.rows_visible as usize);
                }
            },
        }
    }

    /// Answers a key that does nothing where it was pressed, rather than
    /// staying silent. Only a plain character: other keys, or a letter with
    /// Ctrl or Alt, may be the terminal's own.
    fn unbound(&mut self, key: KeyEvent) {
        if let KeyCode::Char(c) = key.code
            && !key.modifiers.intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
        {
            self.set_status(format!("{c} does nothing here (? lists the keys)"));
        }
    }

    /// `c` (`forward`) and `C`: the next or previous color mode, named with
    /// its place among those the keys go through ("color by page state (4 of
    /// 12)"), and what a mode that costs something does.
    fn step_color_mode(&mut self, forward: bool) {
        let traced = self.view().heap().since_ns.is_some();
        let calls = self.view().origins_in(0, u64::MAX).next().is_some();
        let cycle = match self.core {
            Some(_) => ColorMode::of_a_core(traced),
            None => ColorMode::cycle(traced, calls, self.write_heat),
        };
        self.color_mode = match self.core {
            Some(_) => self.color_mode.step_in(&cycle, forward),
            None => self.color_mode.step(traced, calls, self.write_heat, forward),
        };
        let place = cycle.iter().position(|m| *m == self.color_mode).map_or(0, |i| i + 1);
        let named = format!("color by {} ({place} of {})", self.color_mode.label(), cycle.len());
        let why = match self.color_mode {
            ColorMode::Writes if self.focus.is_some() => {
                ": memlive clears the program's soft-dirty bits every second, and its first write to each page after \
                 that costs it a page fault"
            }
            ColorMode::Sharing if self.focus.is_some() => {
                ": pages in RAM that share their frame with other mappings, scanned twice a second; after a fork, \
                 the child's copy-on-write pages"
            }
            ColorMode::Accesses if self.focus.is_some() => {
                ": every second memlive marks the pages in view idle and reads back which were used (needs root; \
                 costs memlive about 1 µs per page in RAM)"
            }
            _ => "",
        };
        self.set_status(format!("{named}{why}"));
    }

    /// Shows the tab `to`. Opening Help remembers the tab it was opened from,
    /// whatever key opened it, so that `?` and Esc on Help go back there.
    fn show_tab(&mut self, to: Tab) {
        if to == Tab::Help && self.tab != Tab::Help {
            self.help.from = self.tab;
        }
        self.tab = to;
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
            KeyCode::Char('z') => self.cycle_landing(),
            KeyCode::Char('0') => self.fit_overview(),
            KeyCode::Char('Z') if self.selection.is_some() => self.fit_selection(),
            KeyCode::Char('Z') => self.fit_vma(),
            KeyCode::Char('v') => self.toggle_selection(),
            KeyCode::Char(']') => self.jump_vma(true),
            KeyCode::Char('[') => self.jump_vma(false),
            KeyCode::Char('}') => self.jump_allocation(true),
            KeyCode::Char('{') => self.jump_allocation(false),
            KeyCode::Char('s') => self.toggle_solo(),
            KeyCode::Char('i') => self.pick_block(1),
            KeyCode::Char('I') => self.pick_block(-1),
            KeyCode::Char('x') => self.open_hex(),
            KeyCode::Char('e') => self.inspector = InspectorView { open: true, ..InspectorView::default() },
            KeyCode::Char('F') => {
                self.grid.flashes = !self.grid.flashes;
                self.flashes.clear();
                self.set_status(if self.grid.flashes {
                    "flashes on: cells changed in the last second are brighter; ▏▕ outlines freed memory where \
                     nothing lives now"
                } else {
                    "flashes off"
                });
            }
            KeyCode::Char('b') => {
                self.grid.borders = !self.grid.borders;
                self.set_status(if self.grid.borders { "contours between mappings on" } else { "contours off" });
            }
            KeyCode::Char('o') => {
                self.grid.shading = !self.grid.shading;
                self.set_status(if self.grid.shading {
                    "shades on: the less of a cell is in RAM, the darker its color"
                } else {
                    "shades off: every cell in its full color"
                });
            }
            KeyCode::Char('f') => {
                self.grid.bars = !self.grid.bars;
                self.set_status(if self.grid.bars {
                    "bars on: a cell's bar is as high as its mapped share (in heaps: its live blocks)"
                } else {
                    "bars off: every cell drawn whole"
                });
            }
            KeyCode::Char('u') => {
                self.grid.true_scale = !self.grid.true_scale;
                self.set_status(if self.grid.true_scale {
                    "true scale: unmapped and reserved memory is drawn at its size, nothing folded (u folds it again)"
                } else {
                    "long stretches unmapped or without access folded into one line each (u: true scale)"
                });
            }
            KeyCode::Char('D') => {
                self.grid.dense = !self.grid.dense;
                self.set_status(if self.grid.dense { "dense mode: two cells per character" } else { "block mode" });
            }
            KeyCode::Char('#') => {
                self.grid.hilbert = !self.grid.hilbert;
                self.set_status(if self.grid.hilbert {
                    "Hilbert layout: 8×8 tiles keep nearby addresses together"
                } else {
                    "linear layout"
                });
            }
            _ => self.unbound(key),
        }
    }

    /// Keys of the whole inspector: those that scroll it and close it.
    /// Returns false for the others, which act on the map under it: `h` and
    /// `l` go to the cell before and after, `i` to the cell's next block.
    fn handle_inspector_key(&mut self, key: KeyEvent) -> bool {
        let view = &mut self.inspector;
        let page = view.rows.saturating_sub(1).max(1);
        match key.code {
            KeyCode::Char('e') | KeyCode::Esc => view.open = false,
            // The hex view, or the map it closes to, is what `x` asks for.
            KeyCode::Char('x') => {
                view.open = false;
                return false;
            }
            _ if !is_scroll_key(key) => return false,
            _ => view.scroll = scrolled(key, view.scroll, page),
        }
        true
    }

    fn handle_mappings_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Char('s') => {
                self.mappings.sort = self.mappings.sort.next(self.core.is_some());
                self.mappings.selected = 0;
                self.set_status(format!("sorted by {}", self.mappings.sort.label()));
            }
            KeyCode::Enter => {
                if let Some(start) = self.sorted_mappings().get(self.mappings.selected).map(|v| v.start) {
                    self.jump_to(start);
                }
            }
            _ if !is_scroll_key(key) => self.unbound(key),
            _ => {
                let n = self.view().vma_count();
                self.mappings.selected = list_nav(key, self.mappings.selected, n, self.grid.rows_visible as usize);
            }
        }
    }

    fn handle_sites_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Char('L') => {
                let by_line = !SiteRule::by_line();
                SiteRule::split_by_line(by_line);
                // Names of sites told apart the other way.
                if matches!(self.solo, Some(Solo::Site(_))) {
                    self.solo = None;
                }
                (self.sites.selected, self.sites.open) = (0, None);
                self.set_status(if by_line {
                    "sites split by line: each line of a function that allocates is a site (L joins them)"
                } else {
                    "sites by function (L splits them by line)"
                });
            }
            KeyCode::Char('s') => {
                self.sites.sort = self.sites.sort.next();
                self.sites.selected = 0;
                self.set_status(format!("sites sorted by {}", self.sites.sort.label()));
            }
            KeyCode::Right | KeyCode::Char('l') => {
                let Some(line) = self.sites_lines().into_iter().nth(self.sites.selected) else { return };
                match line {
                    SitesLine::Site(row) if row.stacks == 0 => {
                        self.set_status("a pool's blocks are counted by pool: no call paths to show")
                    }
                    SitesLine::Site(row) => {
                        self.sites.open = Some(row.name.clone());
                        // The site opened before closes: stay on this one.
                        self.sites.selected = self
                            .sites_lines()
                            .iter()
                            .position(|l| matches!(l, SitesLine::Site(r) if r.name == row.name))
                            .unwrap_or(0);
                        self.set_status(format!(
                            "{}: its call paths, callers innermost first (h closes it)",
                            heapview::short_name(&row.name)
                        ));
                    }
                    SitesLine::Path { .. } => {}
                }
            }
            KeyCode::Left | KeyCode::Char('h') => {
                // Back to the site's own line, from one of its paths.
                if let Some(open) = self.sites.open.take() {
                    let at = self
                        .sites_lines_open(None)
                        .iter()
                        .position(|l| matches!(l, SitesLine::Site(r) if r.name == open));
                    self.sites.selected = at.unwrap_or(0);
                }
            }
            KeyCode::Enter => {
                let Some(line) = self.sites_lines().into_iter().nth(self.sites.selected) else { return };
                let (name, stacks) = match line {
                    SitesLine::Site(row) => (row.name, None),
                    SitesLine::Path { site, path, .. } => (site, Some(path.stacks)),
                };
                // Show the site on the map: solo it and go to its first block
                // (of the path, on a path's line).
                let heap = self.view().heap();
                let first = heap
                    .allocations()
                    .find(|(_, al)| match &stacks {
                        Some(stacks) => stacks.binary_search(&al.stack).is_ok(),
                        None => heapview::site_name(heap, al.stack) == name,
                    })
                    .map(|(a, _)| a);
                self.solo = Some(Solo::Site(name.clone()));
                if !self.color_mode.is_heap() {
                    self.color_mode = ColorMode::Site;
                }
                match first {
                    Some(a) => self.jump_to(a),
                    None => self.show_map(),
                }
                self.set_status(format!("solo: {} (s on the map ends it)", heapview::short_name(&name)));
            }
            _ if !is_scroll_key(key) => self.unbound(key),
            _ => {
                // The table has one line per site, and several call stacks
                // can share one: count the lines, not the stacks.
                let n = self.sites_lines().len();
                self.sites.selected = list_nav(key, self.sites.selected, n, self.grid.rows_visible as usize);
            }
        }
    }

    fn handle_threads_key(&mut self, key: KeyEvent) {
        if key.code != KeyCode::Enter && !is_scroll_key(key) {
            return self.unbound(key);
        }
        if key.code != KeyCode::Enter {
            let n = self.view().threads().len();
            self.threads.selected = list_nav(key, self.threads.selected, n, self.grid.rows_visible as usize);
            return;
        }
        // A core file's threads are listed with the one that crashed first.
        let t = match &self.core {
            Some(c) => c.threads.get(self.threads.selected).and_then(|t| self.view().threads().get(&t.tid)),
            None => self.view().threads().values().nth(self.threads.selected),
        };
        let Some(t) = t else { return };
        // Where the thread is in its stack right now, else its stack.
        let main_stack = || self.view().vmas().find(|v| v.name.as_deref() == Some("[stack]")).map(|v| v.end - 1);
        let stack_top =
            t.stack.map(|(_, end)| end - 1).or_else(|| (t.tid == self.target.pid).then(main_stack).flatten());
        match t.sp.or(stack_top) {
            Some(addr) if self.core.is_some() && self.view().vma_at(addr).is_none() => {
                self.set_status(format!("this thread's stack pointer, {addr:#x}, points into no mapping"))
            }
            Some(addr) => self.jump_to(addr),
            None => self.set_status("this thread's stack is not known (thread creation is traced only with eBPF)"),
        }
    }

    fn handle_events_key(&mut self, key: KeyEvent) {
        if key.code == KeyCode::Char('f') && self.findings.is_none() {
            let input = self.events.filter.text.clone();
            self.prompt = Some(Prompt { kind: PromptKind::EventFilter, input });
            return;
        }
        if let Some(view) = self.findings.as_mut() {
            let last = view.len().saturating_sub(1);
            let page = self.grid.rows_visible as usize;
            view.selected = match key.code {
                KeyCode::Up | KeyCode::Char('k') => view.selected.saturating_sub(1),
                KeyCode::Down | KeyCode::Char('j') => (view.selected + 1).min(last),
                KeyCode::PageUp => view.selected.saturating_sub(page),
                KeyCode::PageDown => (view.selected + page).min(last),
                KeyCode::Home => 0,
                KeyCode::End => last,
                _ => view.selected,
            };
            if key.code == KeyCode::Enter {
                self.show_finding();
            }
            return;
        }
        if self.biography.is_some() {
            let n = self.biography_shown().len();
            let Some(view) = self.biography.as_mut() else { return };
            view.selected = view.selected.min(n.saturating_sub(1));
            let page = self.grid.rows_visible as usize;
            let last = n.saturating_sub(1);
            view.selected = match key.code {
                KeyCode::Up | KeyCode::Char('k') => view.selected.saturating_sub(1),
                KeyCode::Down | KeyCode::Char('j') => (view.selected + 1).min(last),
                KeyCode::PageUp => view.selected.saturating_sub(page),
                KeyCode::PageDown => (view.selected + page).min(last),
                KeyCode::Home => 0,
                KeyCode::End => last,
                _ => view.selected,
            };
            match key.code {
                KeyCode::Enter => self.show_biography_moment(),
                KeyCode::Char('B') => self.biography = None,
                _ => {}
            }
            return;
        }
        if key.code == KeyCode::Char('B') {
            match self.events.filter.range_with(self.cursor_cell()) {
                Some((start, end)) => self.open_biography_of(start, end),
                None => self.set_status("B reads the history of a range: give the filter one (f), or `cell`"),
            }
            return;
        }
        if !is_scroll_key(key) {
            return self.unbound(key);
        }
        let n = self.events_shown().len();
        let page = self.grid.rows_visible as usize;
        self.events.scroll = match key.code {
            KeyCode::Up | KeyCode::Char('k') => self.events.scroll + 1,
            KeyCode::Down | KeyCode::Char('j') => self.events.scroll.saturating_sub(1),
            KeyCode::PageUp => self.events.scroll + page,
            KeyCode::PageDown => self.events.scroll.saturating_sub(page),
            KeyCode::Home => n,
            KeyCode::End => 0,
            _ => self.events.scroll,
        }
        .min(n.saturating_sub(1));
    }

    /// Scrolls the help tab; drawing keeps it within the text.
    fn handle_help_key(&mut self, key: KeyEvent) {
        if !is_scroll_key(key) {
            return self.unbound(key);
        }
        const PAGE: u16 = 10;
        self.help.scroll = scrolled(key, self.help.scroll, PAGE);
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
                    PromptKind::Search => self.start_search(&input),
                    PromptKind::Save => self.save_to(&input),
                    PromptKind::Screen(taken) => self.save_screen(&input, &taken),
                    PromptKind::EventFilter => match EventFilter::parse(&input) {
                        Ok(f) => {
                            self.events.filter = f;
                            self.events.scroll = 0;
                            if let Some(view) = self.biography.as_mut() {
                                view.selected = usize::MAX;
                            }
                        }
                        Err(e) => self.set_status(e),
                    },
                }
            }
            _ => {}
        }
    }
}

/// Whether `key` moves through a list or a text: the arrows, `j` `k`,
/// PgUp, PgDn, Home and End.
pub(super) fn is_scroll_key(key: KeyEvent) -> bool {
    matches!(
        key.code,
        KeyCode::Up
            | KeyCode::Down
            | KeyCode::Char('j' | 'k')
            | KeyCode::PageUp
            | KeyCode::PageDown
            | KeyCode::Home
            | KeyCode::End
    )
}

/// The first row shown of a text once `key` scrolled it from row `from`.
/// Drawing keeps it within the text: End asks for the last row there is.
fn scrolled(key: KeyEvent, from: u16, page: u16) -> u16 {
    match key.code {
        KeyCode::Up | KeyCode::Char('k') => from.saturating_sub(1),
        KeyCode::Down | KeyCode::Char('j') => from.saturating_add(1),
        KeyCode::PageUp => from.saturating_sub(page),
        KeyCode::PageDown => from.saturating_add(page),
        KeyCode::Home => 0,
        KeyCode::End => u16::MAX,
        _ => from,
    }
}

/// Up/down/page/home/end navigation in a list of `len` items.
pub(super) fn list_nav(key: KeyEvent, selected: usize, len: usize, page: usize) -> usize {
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
