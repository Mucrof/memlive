//! The way back: `Esc` ends what is open, the one on top first, and then goes
//! back to where the user came from.
//!
//! # What a step is
//!
//! A key or a click that goes to something makes a step: an address, a match of
//! a search, the memory of a row, a list of results, Help, another process.
//! `Esc` takes back one at a press. What the step brought along goes back with
//! it: the hex view over a finding, a solo, the moment of an event.
//!
//! Moving about makes none: the keys of the cursor, those that go one mapping or
//! block on, the zoom, which Backspace takes back, and moves in time. The keys of
//! a tab start afresh. Only Help keeps the way back, whichever key opened it.
//!
//! # In the hex view
//!
//! Backspace goes back there, so the jumps in it make no steps of their own.
//! Where `x` opened the view, though, the map is at another place once it closes:
//! all jumps until then are one step.
//!
//! # Places that changed
//!
//! A place is found again by what was there: a row by what it stands for, the map
//! by its address. If that is gone by now, or another moment is shown, the status
//! line says so.

use std::mem;

use mlv_core::arena::ArenaId;
use ratatui::crossterm::event::{KeyCode, KeyEvent};

use crate::app::{
    App, BiographyView, EventsTab, FindingsKind, FindingsView, GridState, HelpTab, HexState, InspectorView,
};
use crate::app::{SitesThing, Tab, tabs};
use crate::eventfilter::EventFilter;
use crate::heapview::Solo;
use crate::history::{Mode, Moment};
use crate::lists::Chosen;
use crate::palette::ColorMode;
use crate::ramview::RamView;
use crate::timeview::TimeView;

/// How many steps can be taken back. The oldest are forgotten.
const STEPS: usize = 16;

/// What a key goes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Jump {
    Place,
    /// A match of the latest search, through which `n` and `N` go on.
    Match,
}

/// What `Esc` does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EscDoes {
    StopSearch,
    CloseTimeline,
    /// Closes the RAM of the computer, or first its whole legend.
    CloseRam,
    CloseInspector,
    CloseHex,
    /// Leaves the call stack of a thread, in a core file's session.
    LeaveStack,
    EndSelection,
    EndRipples,
    ClearFilter,
    /// Shows what keeps the memory again, after the blocks that leaked.
    CloseLeaked,
    /// Takes the marks of a search for contents off the map.
    Unmark,
    /// Ends the search of the help, and shows all of it.
    WholeHelp,
    GoBack,
    /// Closes a list of the Events tab that no step leads back from.
    CloseList,
    /// Closes Help, likewise.
    CloseHelp,
    Nothing,
}

/// The way back.
#[derive(Default)]
pub(crate) struct Trail {
    steps: Vec<Step>,
    /// What the key being handled goes to.
    jump: Option<Jump>,
    /// What the Events tab listed until this key put another list there.
    replaced: Option<Listed>,
    /// The message of this key ends with these keys' hints, and with the way back.
    told: Option<&'static str>,
    /// This key makes no step, wherever it goes: it goes back, or starts afresh.
    no_step: bool,
    /// The step that `Esc` took back leads to another process.
    elsewhere: Option<Step>,
}

/// What the Events tab lists instead of the events: what a scan found, or a
/// history.
type Listed = (Option<FindingsView>, Option<BiographyView>);

/// A step: what was on the screen before it, and what goes back with it.
pub(crate) struct Step {
    left: Place,
    /// It went to a match of the latest search.
    search: bool,
    hex: Hex,
    brought: Option<Brought>,
    /// The process that it left for another one: its number in the list, and its
    /// process ID.
    process: Option<(usize, u32)>,
}

/// What a step has to do with the hex view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Hex {
    No,
    /// It was made in the view, as the first since that opened.
    Within,
    /// The view came with it.
    Brought,
}

/// What a step changed besides the view, as it was right after.
struct Brought {
    solo: Option<Solo>,
    color_mode: ColorMode,
    moment: Moment,
}

/// What is on the screen, as far as a step changes it.
struct Place {
    tab: Tab,
    row: Row,
    events: EventsTab,
    /// The list that the step replaced by another one.
    listed: Option<Listed>,
    grid: GridState,
    hex: Option<HexState>,
    inspector: InspectorView,
    time_view: Option<TimeView>,
    ram_view: Option<RamView>,
    selection: Option<u64>,
    picked: Option<(u64, usize)>,
    solo: Option<Solo>,
    color_mode: ColorMode,
    moment: Moment,
    /// Something was mapped at the cursor.
    mapped: bool,
    /// The search whose hits were marked.
    marked: Option<String>,
}

/// The row chosen in the list of a tab, or the line of the help.
enum Row {
    None,
    Help(HelpTab),
    Mapping(usize, Chosen<u64>),
    Site(usize, Chosen<SitesThing>, Option<String>),
    Thread(usize, Chosen<u32>, Option<usize>, bool),
    Arena(usize, Chosen<ArenaId>),
}

impl Row {
    fn number(&self) -> Option<(usize, Option<usize>)> {
        match self {
            Row::None | Row::Help(_) => None,
            Row::Mapping(row, _) | Row::Site(row, ..) | Row::Arena(row, _) => Some((*row, None)),
            Row::Thread(row, _, in_stack, _) => Some((*row, *in_stack)),
        }
    }
}

impl Place {
    fn looks_like(&self, other: &Place) -> bool {
        let seen = |p: &Place| {
            let hex = p.hex.as_ref().map(|hex| hex.cursor);
            let map = (p.grid.packed, p.grid.cursor, p.grid.bytes_per_cell, hex, p.inspector.open);
            (p.tab, p.row.number(), map, p.time_view.is_some(), p.ram_view.is_some())
        };
        seen(self) == seen(other)
    }

    /// The hex view hides the map.
    fn shows_hex(&self) -> bool {
        self.tab == Tab::Map && self.hex.is_some()
    }
}

impl Step {
    /// The process that it left, if it went to another one: its number in the list
    /// and its process ID.
    pub(crate) fn process(&self) -> Option<(usize, u32)> {
        self.process
    }
}

impl Trail {
    /// The key being handled goes to something.
    pub(super) fn went(&mut self, to: Jump) {
        self.jump = Some(to);
    }

    /// A tab's own key: from there, nothing leads back.
    pub(super) fn start_afresh(&mut self) {
        self.steps.clear();
        self.no_step = true;
    }

    /// A search begins, whose matches make a step of their own.
    pub(super) fn new_search(&mut self) {
        self.steps.iter_mut().for_each(|step| step.search = false);
    }

    /// `x` opened the hex view: it is not the last step's.
    pub(super) fn hex_opened(&mut self) {
        if let Some(step) = self.steps.last_mut() {
            step.hex = Hex::No;
        }
    }

    /// What was ended on the map does not come back on the way back over it.
    fn forget(&mut self, ended: impl Fn(&mut Place)) {
        let on_map = self.steps.iter_mut().rev().take_while(|step| step.left.tab == Tab::Map && step.process.is_none());
        on_map.for_each(|step| ended(&mut step.left));
    }

    fn push(&mut self, step: Step) {
        if self.steps.len() == STEPS {
            self.steps.remove(0);
        }
        self.steps.push(step);
    }
}

impl App {
    /// Does what a key or a click asks for. If that goes to something, `Esc` leads
    /// back to what is on the screen now.
    pub(super) fn stepping<T>(&mut self, does: impl FnOnce(&mut App) -> T) -> T {
        let left = self.here();
        (self.trail.jump, self.trail.replaced) = (None, None);
        (self.trail.no_step, self.trail.told) = (false, None);
        let done = does(self);
        let (jump, replaced) = (self.trail.jump.take(), self.trail.replaced.take());
        if !self.trail.no_step && (jump.is_some() || replaced.is_some() || self.tab != left.tab) {
            self.note_step(left, jump, replaced);
        }
        if let Some(keys) = self.trail.told.take() {
            let back = self.way_back().filter(|_| self.esc() == EscDoes::GoBack).map(|back| format!("Esc: {back}"));
            let hints: Vec<&str> =
                [keys, back.as_deref().unwrap_or("")].into_iter().filter(|k| !k.is_empty()).collect();
            if let (Some((text, _)), false) = (self.status.as_mut(), hints.is_empty()) {
                text.push_str(&format!(" ({})", hints.join(", ")));
            }
        }
        done
    }

    /// What is on the screen now.
    fn here(&self) -> Place {
        let row = match self.tab {
            Tab::Mappings => Row::Mapping(self.mappings.selected, self.mappings.chosen.clone()),
            Tab::Sites => Row::Site(self.sites.selected, self.sites.chosen.clone(), self.sites.open.clone()),
            Tab::Threads => {
                let t = &self.threads;
                Row::Thread(t.selected, t.chosen.clone(), t.in_stack, t.registers)
            }
            Tab::Heap => Row::Arena(self.heap.selected, self.heap.chosen.clone()),
            Tab::Help => Row::Help(self.help.clone()),
            Tab::Map | Tab::Events => Row::None,
        };
        Place {
            tab: self.tab,
            row,
            events: self.events.clone(),
            listed: None,
            grid: self.grid.clone(),
            hex: self.hex.clone(),
            inspector: self.inspector,
            time_view: self.time_view.clone(),
            ram_view: self.ram_view.clone(),
            selection: self.selection,
            picked: self.picked,
            solo: self.solo.clone(),
            color_mode: self.color_mode,
            moment: self.moment(),
            mapped: self.is_mapped_here(),
            marked: self.marked_text().map(str::to_string),
        }
    }

    /// Whether anything is mapped in the cursor's cell, or at the hex cursor.
    fn is_mapped_here(&self) -> bool {
        match &self.hex {
            Some(hex) => self.view().vma_at(hex.cursor).is_some(),
            None => self.cursor_cell().is_some_and(|(start, end)| self.view().overlapping(start, end).next().is_some()),
        }
    }

    /// Notes the step that a key made from `left`, unless it goes on with the last
    /// one.
    fn note_step(&mut self, mut left: Place, jump: Option<Jump>, replaced: Option<Listed>) {
        let here = self.here();
        match &replaced {
            Some(before) if left.tab == Tab::Events && self.lists_again(before) => return,
            None if left.looks_like(&here) => return,
            _ => {}
        }
        let hex = match (left.shows_hex(), here.shows_hex()) {
            (true, true) => Hex::Within,
            (false, true) => Hex::Brought,
            _ => Hex::No,
        };
        let goes_on =
            self.trail.steps.last().is_some_and(|last| {
                jump == Some(Jump::Match) && last.search || hex == Hex::Within && last.hex != Hex::No
            });
        if goes_on {
            return;
        }
        // Esc closes the view first, and then leads over the map.
        if hex == Hex::Within
            && let Some(HexState { cursor, .. }) = left.hex.take()
        {
            (left.grid.cursor, left.grid.aim) = (Some(self.geometry().cell_base(cursor)), Some(cursor));
        }
        left.listed = replaced;
        let brought = Brought { solo: here.solo, color_mode: here.color_mode, moment: here.moment };
        let search = jump == Some(Jump::Match);
        self.trail.push(Step { left, search, hex, brought: Some(brought), process: None });
    }

    /// Whether the list in the Events tab is that of `before`, made anew.
    fn lists_again(&self, before: &Listed) -> bool {
        let leak_scan = |what| matches!(what, FindingsKind::Keepers | FindingsKind::Leaks);
        match (&before.0, &self.findings) {
            (Some(before), Some(now)) => before.what == now.what || leak_scan(before.what) && leak_scan(now.what),
            _ => false,
        }
    }

    /// Shows what a key looks for in the Events tab. What that listed before comes
    /// back on the way back.
    pub(super) fn list_in_events(&mut self, findings: Option<FindingsView>, biography: Option<BiographyView>) {
        let before = (mem::replace(&mut self.findings, findings), mem::replace(&mut self.biography, biography));
        self.trail.replaced = Some(before);
        self.tab = Tab::Events;
    }

    /// Says `text`, then what `keys` do if there are any, and how to go back if
    /// `Esc` leads there.
    pub(super) fn say_with_way_back(&mut self, text: String, keys: &'static str) {
        self.set_status(text);
        self.trail.told = Some(keys);
    }

    /// What `Esc` does now.
    pub(crate) fn esc(&self) -> EscDoes {
        let (on_map, in_events) = (self.tab == Tab::Map, self.tab == Tab::Events);
        let last = self.trail.steps.last();
        // Set before the last step, a filter is part of the place.
        let filter = &self.events.filter;
        let filtered = !filter.is_empty() && last.is_none_or(|step| step.left.events.filter != *filter);
        if self.is_searching() {
            EscDoes::StopSearch
        } else if self.time_view.is_some() {
            EscDoes::CloseTimeline
        } else if self.ram_view.is_some() {
            EscDoes::CloseRam
        } else if on_map && self.inspector.open {
            EscDoes::CloseInspector
        } else if on_map && self.hex.is_some() && last.is_none_or(|step| step.hex != Hex::Brought) {
            EscDoes::CloseHex
        } else if on_map && self.hex.is_none() && self.selection.is_some() {
            EscDoes::EndSelection
        } else if self.ripple_shown().is_some() {
            EscDoes::EndRipples
        } else if self.tab == Tab::Threads && self.core.is_some() && self.threads.in_stack.is_some() {
            EscDoes::LeaveStack
        } else if in_events && self.findings.as_ref().is_some_and(|f| f.what == FindingsKind::Leaks) {
            EscDoes::CloseLeaked
        } else if in_events && self.findings.is_none() && filtered {
            EscDoes::ClearFilter
        } else if self.tab == Tab::Help && self.help.search().is_some() {
            EscDoes::WholeHelp
        } else if last.is_some() {
            EscDoes::GoBack
        } else if in_events && (self.findings.is_some() || self.biography.is_some()) {
            EscDoes::CloseList
        } else if self.tab == Tab::Help {
            EscDoes::CloseHelp
        } else if on_map && self.marked_text().is_some() {
            EscDoes::Unmark
        } else {
            EscDoes::Nothing
        }
    }

    /// `Esc`. The message on the status line goes too, whatever it does.
    pub(super) fn escape(&mut self) {
        self.trail.no_step = true;
        let does = self.esc();
        self.clear_status();
        match does {
            EscDoes::StopSearch => {
                self.stop_search();
            }
            EscDoes::CloseTimeline => self.time_view = None,
            EscDoes::CloseRam => _ = self.handle_ram_view_key(KeyEvent::from(KeyCode::Esc)),
            EscDoes::CloseInspector => self.close_inspector(),
            EscDoes::CloseHex => self.close_hex(),
            EscDoes::LeaveStack => self.threads.in_stack = None,
            EscDoes::EndSelection => self.toggle_selection(),
            EscDoes::EndRipples => self.end_ripple(),
            EscDoes::ClearFilter => {
                self.events = EventsTab { scroll: 0, filter: EventFilter::default() };
                self.set_status("events: no filter");
            }
            EscDoes::CloseLeaked | EscDoes::CloseList => self.close_list(),
            EscDoes::Unmark | EscDoes::Nothing => self.unmark_contents(),
            EscDoes::WholeHelp => self.end_help_search(),
            EscDoes::GoBack => self.go_back(),
            EscDoes::CloseHelp => self.tab = Tab::Map,
        }
    }

    /// A key that closes what it opened, `?` or `B`: it goes back, or `closes`
    /// where no step leads back.
    pub(super) fn go_back_or(&mut self, closes: impl FnOnce(&mut App)) {
        self.trail.no_step = true;
        match self.trail.steps.is_empty() {
            true => closes(self),
            false => self.go_back(),
        }
    }

    /// What was on the screen where the help was opened (see [`App::shows`]).
    pub(super) fn came_from(&self) -> (Tab, [bool; 4]) {
        match self.trail.steps.last() {
            Some(Step { left, process: None, .. }) => {
                let over = [left.time_view.is_some(), left.ram_view.is_some(), left.inspector.open, left.hex.is_some()];
                (left.tab, over)
            }
            // It closes to the map.
            _ => (Tab::Map, [false, false, self.inspector.open, self.hex.is_some()]),
        }
    }

    /// Closes the help, as if it had not been opened.
    pub(super) fn close_help(&mut self) {
        match self.trail.steps.last() {
            Some(Step { process: None, .. }) => self.go_back(),
            _ => self.tab = Tab::Map,
        }
    }

    /// Does what a key asks for that another key stands for. The way back leads
    /// from there to what is on the screen now.
    pub(super) fn step_from_here(&mut self, does: impl FnOnce(&mut App)) {
        self.stepping(does);
        (self.trail.no_step, self.trail.told) = (true, None);
    }

    /// Closes the whole inspector.
    pub(super) fn close_inspector(&mut self) {
        self.inspector.open = false;
        self.trail.forget(|left| left.inspector.open = false);
    }

    /// The selection has ended.
    pub(super) fn forget_selection(&mut self) {
        self.trail.forget(|left| left.selection = None);
    }

    /// Takes back the last step that changed anything.
    fn go_back(&mut self) {
        while let Some(step) = self.trail.steps.pop() {
            if step.process.is_some() {
                self.trail.elsewhere = Some(step);
                return;
            }
            let (before, listed) = (self.here(), step.left.listed.is_some());
            let gone = self.return_to(step);
            if gone.is_some() || listed || !before.looks_like(&self.here()) {
                gone.into_iter().for_each(|text| self.set_status(text));
                return;
            }
        }
    }

    /// Shows the place that `step` left. Returns what is no longer there as it was.
    pub(crate) fn return_to(&mut self, step: Step) -> Option<String> {
        let Step { left, brought, .. } = step;
        if self.marked_text() != left.marked.as_deref() {
            self.unmark_contents();
        }
        // What the user chose since stays.
        if let Some(brought) = brought {
            if self.solo == brought.solo {
                self.solo = left.solo;
            }
            let colors = left.color_mode != ColorMode::Diff || self.diff.is_some();
            if self.color_mode == brought.color_mode && colors {
                self.color_mode = left.color_mode;
            }
            if self.moment() == brought.moment && left.moment != brought.moment {
                self.follow_moment(left.moment);
            }
        }
        if let Some(listed) = left.listed {
            (self.findings, self.biography) = listed;
        }
        (self.tab, self.events) = (left.tab, left.events);
        (self.inspector, self.time_view) = (left.inspector, left.time_view);
        (self.selection, self.picked, self.hex) = (left.selection, left.picked, left.hex);
        self.look_again(left.grid);
        match left.row {
            Row::None => {}
            Row::Help(help) => self.help = help,
            Row::Mapping(row, chosen) => (self.mappings.selected, self.mappings.chosen) = (row, chosen),
            Row::Site(row, chosen, open) => {
                (self.sites.selected, self.sites.chosen, self.sites.open) = (row, chosen, open)
            }
            Row::Thread(row, chosen, in_stack, registers) => {
                let t = &mut self.threads;
                (t.selected, t.chosen, t.in_stack, t.registers) = (row, chosen, in_stack, registers);
            }
            Row::Arena(row, chosen) => (self.heap.selected, self.heap.chosen) = (row, chosen),
        }
        // It covers the tab, and there is none of a moment of the past.
        if let Some(view) = left.ram_view {
            let why = self.why_no_ram_view();
            self.ram_view = why.is_none().then_some(view);
            return why.map(str::to_string);
        }
        match self.tab {
            Tab::Map => self.what_changed_here(left.moment, left.mapped),
            _ => self.row_is_gone().then(|| tabs::GONE.to_string()),
        }
    }

    /// What is not as it was on the map, where the user was at moment `then`, and
    /// where something was `mapped`.
    fn what_changed_here(&mut self, then: Moment, mapped: bool) -> Option<String> {
        let at = |t: u64| format!("+{:.3}s", self.timeline.rel(t));
        let playing = matches!(self.mode, Mode::History { playing: true, .. });
        let mut changed = match (then, self.moment()) {
            _ if playing => None,
            (Moment::Live, Moment::At(now)) => Some(format!(
                "when you were here, the map was live. Now it shows the moment {}. Press $ to go back to live",
                at(now)
            )),
            (Moment::At(then), Moment::Live) => {
                Some(format!("when you were here, the map showed the moment {}. Now it is live", at(then)))
            }
            (Moment::At(then), Moment::At(now)) if then != now => Some(format!(
                "when you were here, the map showed the moment {}. Now it shows the moment {}",
                at(then),
                at(now)
            )),
            _ => None,
        };
        // At a moment of the past, the hex view has only what was kept by then.
        let past = matches!(self.mode, Mode::History { .. });
        if let Some(HexState { cursor, .. }) = self.hex
            && past
            && self.view().capture_covering(cursor).is_none()
        {
            self.hex = None;
            (self.grid.cursor, self.grid.aim) = (Some(self.geometry().cell_base(cursor)), Some(cursor));
        }
        if mapped && !self.is_mapped_here() {
            let text = format!("nothing is {} here any more", self.mapped());
            changed = Some(changed.map_or(text.clone(), |changed| format!("{changed}. {text}")));
        }
        changed
    }

    /// Leaves this process, number `at` of the list, for another one, and hands
    /// over the way back, which leads here first.
    pub(crate) fn leave_process(&mut self, at: usize) -> Trail {
        let mut trail = mem::take(&mut self.trail);
        let process = Some((at, self.target.pid));
        trail.push(Step { left: self.here(), search: false, hex: Hex::No, brought: None, process });
        trail
    }

    /// Goes on with the way back of another process, which was shown until now.
    pub(crate) fn set_trail(&mut self, trail: Trail) {
        self.trail = trail;
    }

    /// The step that `Esc` took back, if it leads to another process, and the way
    /// back from there.
    pub(crate) fn back_elsewhere(&mut self) -> Option<(Step, Trail)> {
        let step = self.trail.elsewhere.take()?;
        Some((step, mem::take(&mut self.trail)))
    }

    /// The process with ID `pid`, which `Esc` was to go back to, is no longer
    /// shown. Of `trail`, the steps made there lead nowhere.
    pub(crate) fn cannot_go_back_to(&mut self, pid: u32, mut trail: Trail) {
        let elsewhere = trail.steps.iter().rposition(|step| step.process.is_some());
        trail.steps.truncate(elsewhere.map_or(0, |i| i + 1));
        self.trail = trail;
        self.set_status(format!(
            "you cannot go back to process {pid}: it has ended, and memlive needed its place for another one"
        ));
    }

    /// Where the last step leads back to, in the words of the hint for `Esc`.
    pub(crate) fn way_back(&self) -> Option<&'static str> {
        let step = self.trail.steps.last()?;
        let left = &step.left;
        Some(match left.tab {
            _ if step.process.is_some() => "back to the process before",
            _ if left.time_view.is_some() => "back to the timeline",
            _ if left.ram_view.is_some() => "back to the RAM",
            Tab::Map if left.inspector.open => "back to the inspector",
            Tab::Map if left.hex.is_some() => "back to the hex view",
            Tab::Map if self.tab == Tab::Map => "back to where you were",
            Tab::Map => "back to the map",
            Tab::Mappings => "back to the mappings",
            Tab::Sites => "back to the sites",
            Tab::Threads => "back to the threads",
            Tab::Events => {
                let (findings, biography) = match &left.listed {
                    Some((findings, biography)) => (findings.is_some(), biography.is_some()),
                    None => (self.findings.is_some(), self.biography.is_some()),
                };
                match (findings, biography) {
                    (true, _) => "back to the results",
                    (false, true) => "back to the history",
                    (false, false) => "back to the events",
                }
            }
            Tab::Heap => "back to the Heap tab",
            Tab::Help => "back to Help",
        })
    }

    /// What `Esc` does, for the hints. Nothing where it does nothing, or where the
    /// hints name it beside the key that opened what it closes.
    pub(crate) fn esc_hint(&self) -> Option<&'static str> {
        match self.esc() {
            EscDoes::GoBack => self.way_back(),
            EscDoes::EndSelection => Some("end the selection"),
            EscDoes::ClearFilter => Some("clear the filter"),
            EscDoes::CloseLeaked => Some("back to the list"),
            EscDoes::CloseList => Some("back to the events"),
            EscDoes::Unmark => Some("remove the marks"),
            EscDoes::WholeHelp => Some("whole help"),
            _ => None,
        }
    }
}
