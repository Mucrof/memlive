//! The keys: what each one does on each tab and in the prompt. The hex view's
//! are in `hex`, the full-screen timeline's in `playback`, those of the view of
//! the RAM in `ramview`.

use mlv_core::site::SiteRule;
use mlv_core::walk::WalkBound;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};

use crate::app::grid::LineTarget;
use crate::app::{App, FindingsKind, InspectorView, Order, Prompt, PromptKind, Tab};
use crate::eventfilter::EventFilter;
use crate::heapview::{self, SitesLine, Solo};
use crate::lists::{Chosen, List};
use crate::palette::ColorMode;
use crate::timeview::TimeView;
use crate::typing::{Typed, alone, ctrl, edit};

/// Shift + arrow moves this many cells or rows at once.
pub const BIG_STEP: i64 = 8;

impl App {
    pub fn handle_key(&mut self, key: KeyEvent) {
        self.catch_up();
        // What a key changes is drawn before a click can be meant for it.
        self.spots.get_mut().clear();
        self.touch_contents();
        self.handle_key_inner(key);
        self.sync_focus(true);
    }

    fn handle_key_inner(&mut self, key: KeyEvent) {
        if key.kind == KeyEventKind::Release {
            return;
        }
        if ctrl(&key, 'l') {
            self.repaint = true;
            return;
        }
        if self.prompt.is_some() {
            self.handle_prompt_key(key);
            return;
        }
        // On every tab and in every view. The other keys with Ctrl or Alt do
        // nothing: they are not the keys that a tab names.
        if !alone(&key) {
            return match key.code {
                _ if ctrl(&key, 's') => self.ask_where_to_save(),
                _ if ctrl(&key, 'c') => self.quit = true,
                _ => {}
            };
        }
        // Before anything else that Esc ends: the status line says so.
        if key.code == KeyCode::Esc && self.stop_search() {
            return;
        }
        if self.time_view.is_some() && self.handle_time_view_key(key) {
            return;
        }
        if self.ram_view.is_some() && self.handle_ram_view_key(key) {
            return;
        }
        if self.tab == Tab::Map && self.inspector.open && self.handle_inspector_key(key) {
            return;
        }
        if self.tab == Tab::Map && self.hex.is_some() && self.handle_hex_key(key) {
            return;
        }
        if self.handle_ripple_key(key) || self.handle_core_key(key) {
            return;
        }
        match key.code {
            KeyCode::Char('q') => self.quit = true,
            KeyCode::Tab => self.show_tab(Tab::ALL[(self.tab.index() + 1) % Tab::ALL.len()]),
            KeyCode::BackTab => self.show_tab(Tab::ALL[(self.tab.index() + Tab::ALL.len() - 1) % Tab::ALL.len()]),
            KeyCode::Char(d @ '1'..='7') => self.show_tab(Tab::ALL[(d as u8 - b'1') as usize]),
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
                    "while paused, the timeline now stands still too (T: let it grow)"
                } else {
                    "while paused, the timeline keeps growing (T: hold it still)"
                });
            }
            KeyCode::Char('t') => {
                self.time_view = Some(TimeView::default());
                self.set_status("full-screen timeline (h l: move, + -: zoom, Enter: go to that moment, t: close)");
            }
            KeyCode::Char('r') => self.open_ram_view(),
            KeyCode::Char('w') => self.toggle_watch(),
            KeyCode::Char('W') => self.request_walk(WalkBound::Budget),
            KeyCode::Char('A') => self.request_walk(WalkBound::Whole),
            KeyCode::Char('X') => self.capture_contents(),
            KeyCode::Char('B') if self.tab == Tab::Events && self.findings.is_none() && self.biography.is_some() => {
                self.biography = None;
            }
            KeyCode::Char('B') => self.open_biography(),
            KeyCode::Char('p') => self.who_points_here(),
            KeyCode::Char('M') => {
                self.minimap = !self.minimap;
                self.set_status(if self.minimap { "minimap on (M)" } else { "minimap off (M)" });
            }
            KeyCode::Char('R') => self.scan_pointers(FindingsKind::Keepers),
            KeyCode::Char('E') => self.show_latest_error(),
            KeyCode::Char(k @ ('c' | 'C')) => self.step_color_mode(k == 'c'),
            KeyCode::Char('d') => self.toggle_diff(),
            KeyCode::Char('g') => self.prompt = Some(Prompt { kind: PromptKind::Goto, input: String::new() }),
            KeyCode::Char('=') => self.prompt = Some(Prompt { kind: PromptKind::Granularity, input: String::new() }),
            KeyCode::Char('/') => self.prompt = Some(Prompt { kind: PromptKind::Search, input: String::new() }),
            KeyCode::Char('y') => self.offer_copies(),
            KeyCode::Char('n') => self.next_match(true),
            KeyCode::Char('N') => self.next_match(false),
            KeyCode::Esc if self.tab == Tab::Events && self.findings.is_some() => self.close_findings(),
            KeyCode::Esc if self.tab == Tab::Events && self.biography.is_some() => self.biography = None,
            KeyCode::Esc if self.tab == Tab::Events && !self.events.filter.is_empty() => {
                self.events.filter = EventFilter::default();
                self.events.scroll = 0;
                self.set_status("events: no filter");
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
                Tab::Heap => self.handle_heap_key(key),
            },
        }
    }

    /// Answers a key that does nothing where it was pressed, rather than
    /// staying silent. Only a character: another key, or one with Ctrl or Alt,
    /// may be the terminal's own.
    fn unbound(&mut self, key: KeyEvent) {
        if let KeyCode::Char(c) = key.code {
            self.set_status(does_nothing(c));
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
                ". memlive resets the soft-dirty bits every second, which costs the program a page fault for each \
                 page that it then writes to"
            }
            ColorMode::Sharing if self.focus.is_some() => {
                ": pages that are shared with other mappings, for example with a child after a fork (checked twice a \
                 second)"
            }
            ColorMode::Accesses if self.focus.is_some() => {
                ": every second, memlive checks which of the pages in view were used (needs root, takes about 1 µs \
                 per page)"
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
            // The messages that are not read yet are at its top.
            if self.unread() > 0 {
                self.help.scroll = 0;
            }
        }
        self.tab = to;
    }

    fn handle_map_key(&mut self, key: KeyEvent) {
        // The hex view hides the map: of its keys, only those do something that
        // go to another place, which the hex view then shows, or open the
        // inspector over both.
        if self.hex.is_some() && !matches!(key.code, KeyCode::Char('[' | ']' | '{' | '}' | 'e')) {
            return self.unbound(key);
        }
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
                self.set_status(match (self.grid.flashes, self.grid.squares().is_large()) {
                    (true, false) => {
                        "flashes on: cells that changed in the last second are brighter, ▏▕ marks memory that was \
                         just freed"
                    }
                    (true, true) => {
                        "flashes on: cells that changed in the last second are brighter, an empty frame marks memory \
                         that was just freed"
                    }
                    (false, _) => "flashes off",
                });
            }
            KeyCode::Char('b') => {
                self.grid.borders = !self.grid.borders;
                self.set_status(if self.grid.borders { "outlines on" } else { "outlines off" });
            }
            KeyCode::Char('o') => {
                self.grid.shading = !self.grid.shading;
                self.set_status(if self.grid.shading {
                    "shades on: the darker a cell, the less of it is in RAM"
                } else {
                    "shades off: every cell has its full color"
                });
            }
            KeyCode::Char('f') => {
                self.grid.bars = !self.grid.bars;
                self.set_status(if self.grid.bars {
                    "bars on: the height shows how much of a cell is mapped (in the heap: in live blocks)"
                } else {
                    "bars off: every cell is drawn full"
                });
            }
            KeyCode::Char('U') => {
                let shown = self.toggle_packed();
                self.set_status(shown);
            }
            KeyCode::Char('u' | '#') if self.grid.packed => {
                self.set_status("this only makes sense for the whole address space (U: go back to it)");
            }
            KeyCode::Char('u') => {
                self.grid.true_scale = !self.grid.true_scale;
                self.set_status(if self.grid.true_scale {
                    "true scale: unmapped and reserved memory is drawn at its real size (u: fold it again)"
                } else {
                    "long unmapped or reserved stretches are now folded into one line each (u: true scale)"
                });
            }
            KeyCode::Char('D') => self.toggle_dense(),
            KeyCode::Char('*') => self.resize_squares(true),
            KeyCode::Char('_') => self.resize_squares(false),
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
            KeyCode::Char('s') => self.sort_by(Order::Mappings(self.mappings.sort.next(self.core.is_some()))),
            KeyCode::Enter => match self.selected_mapping().map(|v| v.start) {
                Some(start) => self.jump_to(start),
                None => self.set_status(self.why_nothing()),
            },
            _ if !is_scroll_key(key) => self.unbound(key),
            _ => {
                let n = self.view().vma_count();
                let to = list_nav(key, self.mappings.selected, n, self.grid.rows_visible as usize);
                self.choose_row(List::Mappings, to);
            }
        }
    }

    fn handle_heap_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Enter => match self.selected_arena() {
                Some(start) => self.jump_to(start),
                None => self.set_status(self.why_nothing()),
            },
            _ if !is_scroll_key(key) => self.unbound(key),
            _ => {
                let page = self.lists.borrow().room(List::Arenas);
                let to = list_nav(key, self.heap.selected, self.arenas().rows.len(), page);
                self.choose_row(List::Arenas, to);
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
                (self.sites.selected, self.sites.chosen, self.sites.open) = (0, Chosen::default(), None);
                self.set_status(if by_line {
                    "each line that allocates is now a site of its own (L: join them again)"
                } else {
                    "each function that allocates is one site (L: split by line)"
                });
            }
            KeyCode::Char('s') => self.sort_by(Order::Sites(self.sites.sort.next())),
            KeyCode::Right | KeyCode::Char('l') => {
                let Some(line) = self.selected_site() else { return self.set_status(self.why_nothing()) };
                match line {
                    SitesLine::Site(row) if row.stacks == 0 => self.set_status(
                        "memlive counts all blocks of a pool together, so there are no call paths to \
                                         show",
                    ),
                    SitesLine::Site(row) => {
                        self.sites.open = Some(row.name.clone());
                        // The site opened before closes: stay on this one.
                        self.select_site(&row.name);
                        self.set_status(format!(
                            "call paths of {}, innermost function first (h: close)",
                            heapview::short_name(&row.name)
                        ));
                    }
                    SitesLine::Path { .. } => {}
                }
            }
            KeyCode::Left | KeyCode::Char('h') => {
                // Back to the site's own line, from one of its paths.
                if let Some(open) = self.sites.open.take() {
                    self.select_site(&open);
                }
            }
            KeyCode::Enter => {
                let Some(line) = self.selected_site() else { return self.set_status(self.why_nothing()) };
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
                self.set_status(format!("solo: {} (press s on the map to end it)", heapview::short_name(&name)));
            }
            _ if !is_scroll_key(key) => self.unbound(key),
            _ => {
                // The table has one line per site, and several call stacks
                // can share one: count the lines, not the stacks.
                let n = self.sites_lines().len();
                let to = list_nav(key, self.sites.selected, n, self.grid.rows_visible as usize);
                self.choose_row(List::Sites, to);
            }
        }
    }

    fn handle_threads_key(&mut self, key: KeyEvent) {
        if key.code != KeyCode::Enter && !is_scroll_key(key) {
            return self.unbound(key);
        }
        if key.code != KeyCode::Enter {
            let n = self.view().threads().len();
            let to = list_nav(key, self.threads.selected, n, self.grid.rows_visible as usize);
            self.choose_row(List::Threads, to);
            return;
        }
        let Some(t) = self.selected_thread() else { return self.set_status(self.why_nothing()) };
        // Where the thread is in its stack right now, else its stack.
        let main_stack = || self.view().vmas().find(|v| v.name.as_deref() == Some("[stack]")).map(|v| v.end - 1);
        let stack_top =
            t.stack.map(|(_, end)| end - 1).or_else(|| (t.tid == self.target.pid).then(main_stack).flatten());
        match t.sp.or(stack_top) {
            Some(addr) if self.core.is_some() && self.view().vma_at(addr).is_none() => {
                self.set_status(format!("the stack pointer of this thread, {addr:#x}, does not point into any mapping"))
            }
            Some(addr) => self.jump_to(addr),
            None => self.set_status("memlive does not know the stack of this thread (this needs eBPF)"),
        }
    }

    fn handle_events_key(&mut self, key: KeyEvent) {
        if key.code == KeyCode::Char('f') && self.findings.is_none() {
            let input = self.events.filter.text.clone();
            self.prompt = Some(Prompt { kind: PromptKind::EventFilter, input });
            return;
        }
        let page = self.grid.rows_visible as usize;
        if let Some(view) = self.findings.as_mut() {
            let page = self.lists.borrow().room(List::Findings).max(1);
            match key.code {
                KeyCode::Enter => self.show_finding(),
                KeyCode::Char('s') if view.kept().is_some() => self.solo_kept(),
                _ if !is_scroll_key(key) => self.unbound(key),
                _ => view.selected = list_nav(key, view.selected, view.len(), page),
            }
            return;
        }
        if self.biography.is_some() {
            let n = self.biography_shown().len();
            let Some(view) = self.biography.as_mut() else { return };
            view.selected = view.selected.min(n.saturating_sub(1));
            match key.code {
                KeyCode::Enter => self.show_biography_moment(),
                _ if !is_scroll_key(key) => self.unbound(key),
                _ => view.selected = list_nav(key, view.selected, n, page),
            }
            return;
        }
        if !is_scroll_key(key) {
            return self.unbound(key);
        }
        let n = self.events_shown().len();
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
        if let PromptKind::Copy(offers) = &mut prompt.kind {
            let taken = offers.iter().position(|offer| alone(&key) && key.code == KeyCode::Char(offer.key));
            let taken = taken.map(|i| offers.swap_remove(i));
            self.prompt = None;
            match taken {
                Some(offer) => self.copy(offer),
                None => self.set_status("nothing was copied"),
            }
            return;
        }
        match edit(&mut prompt.input, &key) {
            Typed::On => {}
            Typed::Leave => self.prompt = None,
            Typed::Enter => {
                let Prompt { kind, input } = self.prompt.take().expect("prompt is set");
                match kind {
                    PromptKind::Goto => self.goto(&input),
                    PromptKind::Granularity => self.set_granularity(&input),
                    PromptKind::Search => self.start_search(&input),
                    PromptKind::Save => self.save_to(&input),
                    PromptKind::Screen(taken) => self.save_screen(&input, &taken),
                    // Answered by a key of its own.
                    PromptKind::Copy(_) => {}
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
        }
    }
}

/// The answer to a key that does nothing where it was pressed.
pub(super) fn does_nothing(key: char) -> String {
    format!("{key} does nothing here. Press ? for help")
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
