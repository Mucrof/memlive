//! `/` for contents of memory (`"text"`, `x:de ad`, `=42`): the search beside
//! the interface, and its hits, which `n` and `N` go through.
//!
//! # What is searched
//!
//! What the hex view shows: the program, or its core file; and at a moment of
//! the recording, what `X` had kept by then, of which the hex view shows the
//! latest copy of each address. The hits are of one of the two, so after a move
//! from the present into the past `n` searches there.
//!
//! # While it runs
//!
//! A thread asks for one step after the other (see [`mlv_core::search`]) and
//! sends each on. The hits found so far can be gone through meanwhile, and the
//! status line tells how far the search is. It ends once nothing takes its
//! steps any more: on `Esc`, at the next search, or when the session goes.
//!
//! # Hits grow old
//!
//! The program goes on while it is searched and after. The map marks where the
//! hits were, and the legend says when that was; a hit gone to is read again,
//! and the status line says if it has changed since.

use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender, TryRecvError, channel};

use mlv_core::contents::{Capture, PageCopy};
use mlv_core::pages::{PAGE_SIZE, RangeSet};
use mlv_core::search::{ContentSearcher, Hit, LeftOut, MAX_HITS, Pattern, Step};
use mlv_core::units::format_size;
use mlv_format::Player;

use crate::app::hex::read_resident;
use crate::app::trail::Jump;
use crate::app::{App, Query, Search};
use crate::history::Mode;

/// What a search goes through.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Searched {
    /// The program, or its core file.
    Present,
    /// What was kept up to a moment of the recording, at these times.
    Kept(Vec<u64>),
}

/// Of memory whose contents nobody has, what a message says.
pub(crate) const NOT_IN_THE_CORE_FILE: &str = "that the core file does not have";

/// What a search did not look at, in a sentence without its full stop; `None`
/// if it looked at everything. `unknown` says which memory is not known.
pub(crate) fn not_searched(left: LeftOut, unknown: &str) -> Option<String> {
    let left =
        [(left.swapped, "that is swapped out"), (left.unreadable, "that is not readable"), (left.unknown, unknown)];
    let left = left.iter().filter(|(bytes, _)| *bytes > 0);
    let left: Vec<String> = left.map(|(bytes, why)| format!("{} {why}", format_size(*bytes))).collect();
    (!left.is_empty()).then(|| format!("memlive did not search {}", left.join(" and ")))
}

/// Why a search ended before it was done.
enum Cut {
    /// The user asked for it.
    Stopped,
    Failed(String),
}

/// A search for contents, under way or done.
pub struct ContentSearch {
    pattern: Pattern,
    text: String,
    searched: Searched,
    asked_ns: Option<u64>,
    /// The steps still to come, while it is under way.
    steps: Option<Receiver<Result<Step, String>>>,
    /// In address order.
    hits: Vec<Hit>,
    /// Bytes looked at so far.
    read: u64,
    left_out: LeftOut,
    /// Where it went on last, or where it ended early.
    reached: Option<u64>,
    /// How far it is, for the status line.
    progress: String,
    /// The user did something since asking: the view then stays where it is
    /// when the search is done.
    touched: bool,
    /// The map and the hex view mark the hits: until `Esc`.
    marked: bool,
}

impl ContentSearch {
    pub fn pattern(&self) -> &Pattern {
        &self.pattern
    }

    /// What it looks for, as the user knows it: `"user="`.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// When it was asked for, on the events' clock, if what it searched has gone
    /// on since: not a copy of it.
    pub fn asked_at(&self) -> Option<u64> {
        self.asked_ns
    }

    /// Whether a hit lies in `[start, end)`, or a part of one.
    pub fn is_in(&self, start: u64, end: u64) -> bool {
        let i = self.hits.partition_point(|h| h.end() <= start);
        self.hits.get(i).is_some_and(|h| h.at < end)
    }

    fn take(&mut self, step: Step) {
        self.hits.extend(step.hits);
        self.read += step.read;
        self.left_out += step.left_out;
        self.reached = step.next;
    }

    /// Whether it ended before all of memory was looked at, having found as much
    /// as it keeps.
    fn is_full(&self) -> bool {
        self.hits.len() >= MAX_HITS
    }
}

impl App {
    /// `/` and `n` look for contents through `searcher`, in the present.
    pub fn with_contents(mut self, searcher: Arc<dyn ContentSearcher>) -> App {
        self.searcher = Some(searcher);
        self
    }

    /// What a search asked for now goes through.
    fn searched_now(&self) -> Searched {
        match self.mode {
            Mode::History { .. } => Searched::Kept(self.view().captures().iter().map(|(ts, _)| *ts).collect()),
            _ => Searched::Present,
        }
    }

    /// The search whose hits the map and the hex view mark: one of what is
    /// shown, until `Esc`.
    pub fn marked_contents(&self) -> Option<&ContentSearch> {
        self.contents.as_ref().filter(|c| c.marked && c.searched == self.searched_now())
    }

    /// What the search looked for whose hits are marked, if it found any.
    pub(super) fn marked_text(&self) -> Option<&str> {
        self.marked_contents().filter(|c| !c.hits.is_empty()).map(|c| c.text())
    }

    /// Looks for `pattern`, typed as `typed`, in what is shown. The search of
    /// before ends.
    pub(super) fn search_contents(&mut self, pattern: Pattern, typed: &str) {
        self.contents = None;
        let text = match &pattern {
            Pattern::Bytes(b) if typed.trim_start().starts_with('"') => format!("\"{}\"", String::from_utf8_lossy(b)),
            _ => typed.trim().to_string(),
        };
        self.trail.new_search();
        self.search = Some(Search::new(Query::Contents(pattern.clone()), &text));
        let searched = self.searched_now();
        let (tx, rx) = channel();
        let started = match &searched {
            Searched::Kept(times) if times.is_empty() => return self.set_status(self.nothing_kept()),
            Searched::Kept(_) => self.search_kept(pattern.clone(), tx),
            Searched::Present => {
                if self.refused_at_end(
                    "memlive can no longer search its memory. Go back in time to search the \
                                        contents that you saved with X",
                ) {
                    return;
                }
                self.search_present(pattern.clone(), tx)
            }
        };
        if let Err(why) = started {
            return self.set_status(why);
        }
        // For how far it is.
        self.clear_status();
        let goes_on = searched == Searched::Present && self.core.is_none();
        self.contents = Some(ContentSearch {
            pattern,
            progress: format!("searching for {text}…"),
            text,
            searched,
            asked_ns: goes_on.then(|| self.present()),
            steps: Some(rx),
            hits: Vec::new(),
            read: 0,
            left_out: LeftOut::default(),
            reached: None,
            touched: false,
            marked: true,
        });
    }

    fn search_present(&self, what: Pattern, to: Sender<Result<Step, String>>) -> Result<(), String> {
        let searcher = self.searcher.clone().ok_or(match self.memory {
            Some(_) => "memlive cannot search memory contents in this session",
            None => "memlive has no access to memory contents in this session",
        })?;
        in_a_thread(move || {
            let (mut from, mut room) = (0, MAX_HITS);
            loop {
                let step = searcher.look(&what, from, room);
                let found = step.as_ref().map_or(0, |s| s.hits.len());
                room = room.saturating_sub(found);
                let next = step.as_ref().ok().and_then(|s| s.next).filter(|_| room > 0);
                if to.send(step).is_err() {
                    return;
                }
                match next {
                    Some(next) => from = next,
                    None => return,
                }
            }
        })
    }

    fn search_kept(&self, what: Pattern, to: Sender<Result<Step, String>>) -> Result<(), String> {
        let player = self.player.as_ref().ok_or("there is no recording to read from")?;
        let reader = player.reader().reopen().map_err(|e| format!("could not read the recording: {e:#}"))?;
        let parts = parts_shown(self.view().captures());
        in_a_thread(move || {
            let mut player = Player::new(reader);
            let mut hits = Vec::new();
            for (ts, described, parts) in parts {
                let step = match player.capture(ts) {
                    Ok(kept) => look_in_kept(&described, kept.as_deref(), &parts, &what, &mut hits),
                    Err(e) => {
                        let _ = to.send(Err(format!("could not read the saved contents: {e:#}")));
                        return;
                    }
                };
                // Hits come at the end, in the order of all of them.
                if to.send(Ok(Step { next: Some(0), ..step })).is_err() {
                    return;
                }
            }
            hits.sort_unstable_by_key(|h: &Hit| h.at);
            hits.truncate(MAX_HITS);
            let _ = to.send(Ok(Step { hits, ..Step::default() }));
        })
    }

    /// Whether a search for contents is under way.
    pub(super) fn is_searching(&self) -> bool {
        self.contents.as_ref().is_some_and(|c| c.steps.is_some())
    }

    /// How far a search for contents is, while it is under way.
    pub(super) fn search_progress(&self) -> Option<&str> {
        self.contents.as_ref().filter(|c| c.steps.is_some()).map(|c| c.progress.as_str())
    }

    /// The user did something: the view stays there when the search under way
    /// is done.
    pub(super) fn touch_contents(&mut self) {
        if let Some(c) = self.contents.as_mut() {
            c.touched = true;
        }
    }

    /// Takes what the search sent; true if anything.
    pub(super) fn poll_contents(&mut self) -> bool {
        self.is_searching() && self.stepping(App::take_steps)
    }

    fn take_steps(&mut self) -> bool {
        let Some(c) = self.contents.as_mut() else { return false };
        let Some(steps) = c.steps.take() else { return false };
        let mut news = false;
        loop {
            match steps.try_recv() {
                Ok(Ok(step)) => {
                    c.take(step);
                    news = true;
                    if c.reached.is_none() || c.is_full() {
                        self.end_search(None);
                        return true;
                    }
                }
                Ok(Err(why)) => {
                    self.end_search(Some(Cut::Failed(why)));
                    return true;
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    self.end_search(Some(Cut::Failed("the search failed".into())));
                    return true;
                }
            }
        }
        if news {
            let found = count(c.hits.len());
            c.progress =
                format!("searching for {}: {} searched, {found} found (Esc: stop)", c.text, format_size(c.read));
        }
        c.steps = Some(steps);
        news
    }

    /// `Esc`: ends the search under way, whose hits so far stay. False if there
    /// is none.
    pub(super) fn stop_search(&mut self) -> bool {
        if !self.is_searching() {
            return false;
        }
        self.end_search(Some(Cut::Stopped));
        true
    }

    /// `Esc`, with nothing else to end: the hits are no longer marked.
    pub(super) fn unmark_contents(&mut self) {
        if let Some(c) = self.contents.as_mut() {
            c.marked = false;
        }
    }

    /// The search is over: says what it found, and goes to the first hit from
    /// the cursor on, if the user has not gone elsewhere since.
    fn end_search(&mut self, cut: Option<Cut>) {
        let here = self.searched_now();
        let in_prompt = self.prompt.is_some();
        let Some(c) = self.contents.as_mut() else { return };
        c.steps = None;
        let read = format_size(c.read);
        let mut notes = match &cut {
            Some(Cut::Stopped) => format!("; stopped after {read}"),
            Some(Cut::Failed(why)) => format!("; stopped after {read}: {why}"),
            None if c.is_full() => {
                let at = c.reached.or(c.hits.last().map(Hit::end)).unwrap_or(0);
                format!("; memlive stopped searching at {at:#x} because it found so many")
            }
            None => String::new(),
        };
        let (what, unknown) = match (&c.searched, self.core.is_some()) {
            (Searched::Kept(_), _) => ("of saved contents", "that the rewind buffer no longer has"),
            (_, true) => ("of the core file", NOT_IN_THE_CORE_FILE),
            _ => ("in RAM", "in an unknown state"),
        };
        if let Some(left) = not_searched(c.left_out, unknown) {
            notes.push_str(&format!("; {left}"));
        }
        if c.hits.is_empty() {
            let text = match cut {
                Some(Cut::Failed(why)) if c.read == 0 => format!("cannot search: {why}"),
                Some(_) => format!("nothing found for {}{notes}", c.text),
                None => format!("{} was not found in the {read} {what}{notes}", c.text),
            };
            return self.set_status(text);
        }
        if c.touched || in_prompt || c.searched != here {
            let found = count(c.hits.len());
            let text = format!("{found} found for {}{notes} (n, N: next, previous)", c.text);
            return self.set_status(text);
        }
        self.go_to_hit(true, true, &notes);
    }

    /// `n` and `N` after a search for contents: the next or previous hit, around
    /// the end. Where something else is shown than what was searched, the past
    /// after the present, that is searched first.
    pub(super) fn next_hit(&mut self, pattern: Pattern, text: &str, forward: bool) {
        if self.contents.as_ref().is_none_or(|c| c.searched != self.searched_now()) {
            return self.search_contents(pattern, text);
        }
        self.go_to_hit(forward, false, "");
    }

    /// Goes to a hit: the first from where the view stands on, there too if
    /// `here_too`, or the last before it. Says which it is and what holds it,
    /// then `notes`.
    fn go_to_hit(&mut self, forward: bool, here_too: bool, notes: &str) {
        let (here, exact) = self.stands_at();
        let running = self.is_searching();
        let Some(c) = self.contents.as_mut() else { return };
        c.marked = true;
        let Some(last) = c.hits.len().checked_sub(1) else {
            let text = format!("nothing found for {}", c.text);
            // While the search runs, the status line tells how far it is.
            return if running { self.clear_status() } else { self.set_status(text) };
        };
        let i = match forward {
            true => {
                let passed = |h: &Hit| h.at < here || (h.at == here && exact && !here_too);
                Some(c.hits.partition_point(passed)).filter(|&i| i <= last).unwrap_or(0)
            }
            false => c.hits.partition_point(|h| h.at < here).checked_sub(1).unwrap_or(last),
        };
        let hit = c.hits[i];
        let of = match (running, c.is_full()) {
            (true, _) => format!("{} so far", last + 1),
            (_, true) => format!("the first {}", last + 1),
            _ => format!("{}", last + 1),
        };
        let place = format!("match {} of {of} for {}: {:#x}", i + 1, c.text, hit.at);
        if self.hex.is_some() {
            self.hex_jump(hit.at, false);
        } else {
            self.jump_to(hit.at);
        }
        self.trail.went(Jump::Match);
        let what = self.hit_name(hit);
        self.set_status(format!("{place} {what}{notes} (n, N: next, previous)"));
    }

    /// Where `n` goes on from: the hex cursor; or where the map's cursor was sent,
    /// as long as it is on that cell, else the cell's start, which is no address
    /// the user went to (false).
    fn stands_at(&self) -> (u64, bool) {
        if let Some(hex) = &self.hex {
            return (hex.cursor, true);
        }
        let Some(cell) = self.grid.cursor else { return (0, false) };
        let end = cell.saturating_add(self.grid.bytes_per_cell);
        match self.grid.aim.filter(|a| (cell..end).contains(a)) {
            Some(aim) => (aim, true),
            None => (cell, false),
        }
    }

    /// What holds a hit, and what it is there: "24 B make_name +0x8"; a number
    /// also as what it was found, "24 B make_point +0x8, a double".
    fn hit_name(&self, hit: Hit) -> String {
        let mut name = match self.pointer_target(hit.at) {
            // A file by its name alone, so that the line has room for the rest:
            // the inspector has its path.
            Some((_, what)) if what.starts_with('/') => what.rsplit('/').next().unwrap_or_default().to_string(),
            Some((_, what)) => what,
            None => "no longer mapped".into(),
        };
        let Some(c) = &self.contents else { return name };
        if let Some(what) = c.pattern.found_as(hit.len) {
            name.push_str(&format!(", {what}"));
        }
        // A hit whose page is not in RAM now is not read, and nothing is said.
        let goes_on = c.asked_ns.is_some() && self.live.exited().is_none();
        if goes_on && self.read_hit(hit).is_some_and(|bytes| !c.pattern.is(&bytes)) {
            name.push_str(", changed since");
        }
        name
    }

    /// The bytes now where a hit was, if their pages are in RAM.
    fn read_hit(&self, hit: Hit) -> Option<Vec<u8>> {
        let mut bytes = Vec::with_capacity(hit.len as usize);
        let mut at = hit.at;
        while at < hit.end() {
            let end = (at - at % PAGE_SIZE).saturating_add(PAGE_SIZE).min(hit.end());
            bytes.extend(read_resident(self.view(), self.memory.as_deref(), at, (end - at) as usize).ok()?);
            at = end;
        }
        Some(bytes)
    }
}

fn count(n: usize) -> String {
    if n == 0 { "nothing".into() } else { n.to_string() }
}

/// Runs a search in a thread of its own.
fn in_a_thread(search: impl FnOnce() + Send + 'static) -> Result<(), String> {
    let spawned = std::thread::Builder::new().name("mlv-search".into()).spawn(search);
    spawned.map(|_| ()).map_err(|e| format!("cannot search: {e}"))
}

/// What to search of each capture, with its time, the latest first: the ranges
/// no later one covers, as the hex view shows the latest.
pub(crate) fn parts_shown(captures: &[(u64, Arc<Capture>)]) -> Vec<(u64, Arc<Capture>, RangeSet)> {
    let mut later = RangeSet::default();
    let shown = captures.iter().rev().map(|(ts, c)| {
        let mut parts = RangeSet::default();
        parts.insert(c.start, c.end);
        later.within(c.start, c.end).for_each(|(start, end)| parts.remove(start, end));
        later.insert(c.start, c.end);
        (*ts, c.clone(), parts)
    });
    shown.filter(|(.., parts)| !parts.is_empty()).collect()
}

/// Looks for `what` in `parts` of a capture, and adds the hits to `hits`: in the
/// bytes of `kept`, unless the recording no longer has them, where `described`
/// says. What lies across a part's border is no hit: the bytes on its two sides
/// are of two moments.
fn look_in_kept(
    described: &Capture,
    kept: Option<&Capture>,
    parts: &RangeSet,
    what: &Pattern,
    hits: &mut Vec<Hit>,
) -> Step {
    let mut step = Step::default();
    for run in described.runs.iter().filter(|r| r.start < r.end) {
        for (start, end) in parts.within(run.start, run.end) {
            match run.state {
                PageCopy::Copied => {
                    let from = (run.offset + (start - run.start)) as usize;
                    match kept.and_then(|kept| kept.bytes.get(from..from + (end - start) as usize)) {
                        Some(bytes) => {
                            hits.extend(what.find_in(start, bytes));
                            step.read += end - start;
                        }
                        None => step.left_out.unknown += end - start,
                    }
                }
                PageCopy::Swapped => step.left_out.swapped += end - start,
                PageCopy::Unreadable => step.left_out.unreadable += end - start,
                PageCopy::NotInRam => {}
            }
        }
    }
    step
}
