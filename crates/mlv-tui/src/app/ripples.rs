//! `O` on the map: the blocks that the block under the cursor points to light up,
//! then those that these point to, and so on. How it looks and how fast it goes is
//! in [`crate::ripple`]; here is where it starts, what reads the pointers, and what
//! the keys do meanwhile.
//!
//! # What is read
//!
//! What a search for contents reads: the program as it is now, or its core file, and
//! at a moment of the recording what `X` had saved by then. The pointers lead among
//! the blocks that the model knew at that moment.
//!
//! # When it ends
//!
//! On `O` and `Esc`, when solo mode takes its place, and when the map comes to show
//! something else than it did: another moment of the recording, or another program
//! that the process has executed.

use std::sync::Arc;
use std::sync::mpsc::channel;
use std::time::Duration;

use mlv_core::heap::Allocation;
use mlv_core::leaks::keepers::Keeper;
use mlv_core::ripples::{LiveBlocks, Progress, RippleReader, Ripples, spread};
use mlv_core::units::{counted, format_size};
use mlv_core::{Model, Vma};
use mlv_format::Player;
use ratatui::crossterm::event::{KeyCode, KeyEvent};

use crate::app::{App, Query, Tab};
use crate::heapview::{BLOCK_LIST_MAX_CELL, cell_blocks, is_traced};
use crate::history::{Mode, Moment};
use crate::ripple::{Origin, Reading, Ripple, Start};
use crate::saved::Saved;
use crate::ui::thread_label;

/// Follows the pointers from `[start, end)` on, among blocks.
type Follow = Box<dyn FnOnce(&LiveBlocks, u64, u64, &Progress) -> Result<Ripples, String> + Send>;

impl App {
    /// `O` follows the program's pointers through `reader`, in the present.
    pub fn with_ripples(mut self, reader: Arc<dyn RippleReader>) -> App {
        self.ripple_reader = Some(reader);
        self
    }

    /// The ripples, while the map shows them. Solo mode, whatever started it, takes
    /// their place: both say which blocks matter.
    pub fn ripple_shown(&self) -> Option<&Ripple> {
        self.ripple.as_ref().filter(|_| self.is_on_map() && self.solo.is_none())
    }

    fn is_on_map(&self) -> bool {
        self.tab == Tab::Map && self.hex.is_none() && self.time_view.is_none()
    }

    /// Whether changes in the last second are drawn brighter. Not while ripples
    /// are, as their brightness says something else.
    pub fn flashes_shown(&self) -> bool {
        self.grid.flashes && self.ripple_shown().is_none()
    }

    /// The keys of the ripples on the map. False for all others, which do what they
    /// always do.
    pub(super) fn handle_ripple_key(&mut self, key: KeyEvent) -> bool {
        if !self.is_on_map() {
            return false;
        }
        let (selecting, shown) = (self.selection.is_some(), self.ripple_shown().is_some());
        match (key.code, self.ripple.as_mut().filter(|_| shown)) {
            (KeyCode::Char('O'), None) => self.start_ripple(),
            (KeyCode::Char('O'), Some(_)) => self.end_ripple(),
            (KeyCode::Esc, Some(_)) if !selecting => self.end_ripple(),
            (KeyCode::Char('Z'), Some(_)) if !selecting => self.fit_ripple(),
            // Shades and flashes are brightness as well.
            (KeyCode::Char('o' | 'F'), Some(_)) => {
                self.set_status("the brightness shows the steps of the ripples now (O: end)");
            }
            (KeyCode::Char(' ' | '.' | ','), Some(ripple)) if ripple.has_steps() => {
                match (key.code, ripple.spread_mut()) {
                    (KeyCode::Char(' '), Some(spread)) => spread.hold(),
                    (code, Some(spread)) => spread.go(code == KeyCode::Char('.')),
                    // There is nothing to hold yet.
                    (_, None) => {}
                }
                self.clear_status();
            }
            _ => return false,
        }
        true
    }

    fn end_ripple(&mut self) {
        self.ripple = None;
        self.set_status("the ripples have ended");
    }

    /// `O`: starts them where the cursor stands, or says why there are none.
    fn start_ripple(&mut self) {
        let started = self.ripple_start().and_then(|start| {
            let reading = self.follow_pointers(&start)?;
            Ok(Ripple::new(start, self.moment(), self.view().execs().len(), self.every_block_known(), reading))
        });
        let ripple = match started {
            Ok(ripple) => ripple,
            Err(why) => return self.set_status(why),
        };
        self.ripple = Some(ripple);
        if let Mode::History { playing, .. } = &mut self.mode {
            // They belong to this moment.
            *playing = false;
        }
        // A selection has been made use of.
        (self.solo, self.selection) = (None, None);
        // On a narrow terminal it covers the map.
        self.inspector.open = false;
        let left_out = self.model_read().heap().omitted();
        let why = left_out.map_or(String::new(), |left_out| format!(" ({left_out})"));
        match self.find_unknown_blocks(self.every_block_known()) {
            Some(keys) => self.set_status(format!(
                "memlive does not know every block of the heap{why}, so the ripples can miss some{keys}"
            )),
            None => self.clear_status(),
        }
    }

    /// Whether the model read has every block of the heap. Without tracing, it only
    /// has those that the latest walk found.
    fn every_block_known(&self) -> bool {
        let model = self.model_read();
        let traced = self.core.is_some() || is_traced(model) && model.heap().is_traced();
        traced && model.heap().every_block_known()
    }

    /// If blocks were not known, the key that finds them, or that follows them once a
    /// walk has found them, to go after a sentence, or nothing if there is none.
    pub(crate) fn find_unknown_blocks(&self, all_known: bool) -> Option<&'static str> {
        let can_walk = self.walker.is_some() && !matches!(self.mode, Mode::History { .. });
        let heap = self.model_read().heap();
        let keys = match heap.last_walk {
            _ if self.core.is_some() => " (see Help)",
            _ if self.every_block_known() => " (O twice: follow them too)",
            _ if !can_walk => "",
            // A walk adds none of those that are left out.
            _ if heap.omitted().is_some() && heap.knows_older_blocks() => "",
            Some(walk) if walk.skipped > 0 && self.walk_whole => " (A: walk the whole heap)",
            _ => " (W: walk the heap)",
        };
        (!all_known).then_some(keys)
    }

    /// What they start from: the selected range or the cursor's cell. Of a cell small
    /// enough to list its blocks, the one that the inspector shows, else all blocks
    /// there; and where there is none, a variable that the cursor was sent to, the
    /// stack in use, or the memory itself.
    fn ripple_start(&self) -> Result<Start, String> {
        if !self.knows_blocks() || self.view().heap().is_empty() {
            let none = "the program has no live blocks now, so no pointer leads to one";
            return Err(self.unknown_blocks().unwrap_or(none.into()).into_owned());
        }
        let view = self.view();
        let heap = view.heap();
        let (start, end) =
            self.selected_range().or_else(|| self.cursor_cell()).ok_or_else(|| "nothing is mapped yet".to_string())?;
        if self.selection.is_none() && end - start <= BLOCK_LIST_MAX_CELL {
            let blocks = cell_blocks(heap, start, end);
            if let Some(b) = blocks.get(self.picked_block(start, &blocks)) {
                let name = format!("{} {}", format_size(b.size), self.block_site(b.stack));
                let end = b.addr.saturating_add(b.size.max(1));
                return Ok(Start { start: b.addr, end, origin: Origin::Block, name });
            }
        }
        let mut blocks = heap.overlapping(start, end);
        if let Some((first, al)) = blocks.next() {
            let past = |at: u64, al: &Allocation| at.saturating_add(al.size.max(1));
            let (others, last) = blocks.fold((0, past(first, al)), |(n, _), (at, al)| (n + 1, past(at, al)));
            if others == 0 {
                let name = format!("{} {}", format_size(al.size), self.block_site(al.stack));
                return Ok(Start { start: first, end: last, origin: Origin::Block, name });
            }
            // A large cell can have much else before them and after them.
            let (start, end) = (first.max(start), last.min(end));
            return Ok(Start { start, end, origin: Origin::Blocks, name: counted(others + 1, "block") });
        }
        if let Some(variable) = self.variable_in(start, end) {
            return Ok(variable);
        }
        // Of several mappings, the one that the inspector describes.
        let v = view.vma_at(start).or_else(|| view.overlapping(start, end).next());
        let v = v.ok_or_else(|| format!("nothing is {} in this cell, so nothing starts here", self.mapped()))?;
        if let Some(stack) = self.stack_in_use(v) {
            return Ok(stack);
        }
        if view.arenas().of(v).is_some() {
            return Err("there is no live block in this cell. Put the cursor on a block, a variable or a stack".into());
        }
        let (start, end) = (start.max(v.start), end.min(v.end));
        let name = format!("{} of {}", format_size(end - start), v.file_name().unwrap_or(v.display_name()));
        Ok(Start { start, end, origin: Origin::Memory, name })
    }

    /// The variable in `[start, end)` that the cursor was sent to, by `g` or from the
    /// list of what keeps the memory.
    fn variable_in(&self, start: u64, end: u64) -> Option<Start> {
        let aim = self.grid.aim.filter(|aim| (start..end).contains(aim))?;
        let named = |start: u64, end: u64, name: String| {
            (start..end).contains(&aim).then_some(Start { start, end, origin: Origin::Variable, name })
        };
        let found = match self.search.as_ref().map(|search| &search.query) {
            Some(Query::Places(places)) => &places[..],
            _ => &[],
        };
        // "variable customers (shopd, 8 B)", and functions.
        let mut variables = found.iter().filter(|(.., what)| what.starts_with("variable "));
        let found = variables.find_map(|(at, size, what)| {
            let name = what.rsplit_once(" (").map_or(&what[..], |(name, _)| name);
            named(*at, at.saturating_add(*size), name.to_string())
        });
        found.or_else(|| {
            let mut keepers = self.kept.as_ref()?.keepers.kept.iter().map(|kept| &kept.keeper);
            keepers.find_map(|keeper| match keeper {
                Keeper::Variable { name, start, end, .. } => named(*start, *end, format!("variable {name}")),
                _ => None,
            })
        })
    }

    /// The part of the stack in `v` that is in use, if that is one: from the stack
    /// pointer on, or all of it where memlive does not know that.
    fn stack_in_use(&self, v: &Vma) -> Option<Start> {
        let view = self.view();
        let in_it = |(_, sp): &(u32, u64)| v.contains(*sp);
        let mut sampled = view.threads().values().filter_map(|t| Some((t.tid, t.sp?)));
        let mut of_core = self.core.iter().flat_map(|core| &core.threads).map(|t| (t.tid, t.sp));
        let running = sampled.find(in_it).or_else(|| of_core.find(in_it));
        let made = view.stack_in_mapping_of(v.start);
        let main = (v.name.as_deref() == Some("[stack]")).then_some(self.target.pid);
        let tid = running.map(|(tid, _)| tid).or(main).or_else(|| made?.owner)?;
        // glibc keeps more of the thread's after its stack.
        let end = made.filter(|made| made.exact).map_or(v.end, |made| made.end);
        let start = running.map_or(v.start, |(_, sp)| sp & !7).min(end);
        let name = format!("the stack of thread {}", thread_label(self, tid));
        Some(Start { start, end, origin: Origin::Stack, name })
    }

    /// Follows the pointers from `start` on, in a thread of its own.
    fn follow_pointers(&self, start: &Start) -> Result<Reading, String> {
        let follow = match self.mode {
            Mode::History { .. } => self.follow_in_saved()?,
            _ => self.follow_in_program()?,
        };
        let model = self.model_read();
        let blocks = LiveBlocks::of(model.heap(), model.last_ts_ns());
        let (to, result) = channel();
        let (progress, (start, end)) = (Arc::new(Progress::default()), (start.start, start.end));
        let reading = Reading { result, progress: progress.clone() };
        let read = move || {
            // Nobody waits for it once the ripples have ended.
            let _ = to.send(follow(&blocks, start, end, &progress));
            crate::bell::wake();
        };
        let spawned = std::thread::Builder::new().name("mlv-ripples".into()).spawn(read);
        spawned.map_err(|e| format!("memlive could not start a thread to follow the pointers: {e}"))?;
        Ok(reading)
    }

    /// The model that goes with what is read: the present, as the program goes on
    /// while a view without a recording is paused, or the moment shown.
    fn model_read(&self) -> &Model {
        match self.mode {
            Mode::History { .. } => self.view(),
            _ => self.live(),
        }
    }

    fn follow_in_program(&self) -> Result<Follow, String> {
        if self.live().exited().is_some() {
            return Err("the program has ended, so memlive can no longer read its pointers".into());
        }
        let reader = self.ripple_reader.clone();
        let reader = reader.ok_or("memlive has no access to memory contents in this session")?;
        Ok(Box::new(move |blocks, start, end, progress| reader.ripples(blocks, start, end, progress)))
    }

    fn follow_in_saved(&self) -> Result<Follow, String> {
        let captures = self.view().captures();
        // In a program that still runs, they need nothing saved.
        let nothing = || match self.is_live() && self.live().exited().is_none() {
            true => "no memory contents were saved before this moment, so memlive does not know where the blocks \
                     pointed then. Press $ to go back to live"
                .into(),
            false => self.nothing_kept(),
        };
        let player = self.player.as_ref().filter(|_| !captures.is_empty()).ok_or_else(nothing)?;
        let reader = player.reader().reopen().map_err(|e| format!("could not read the recording: {e:#}"))?;
        let mut saved = Saved::new(Player::new(reader), captures);
        Ok(Box::new(move |blocks, start, end, progress| spread(&mut saved, blocks, start, end, progress)))
    }

    /// Takes what was read, and lets the ripples spread. True if that shows.
    pub(super) fn tick_ripple(&mut self, elapsed: Duration) -> bool {
        let Some(mut ripple) = self.ripple.take() else { return false };
        // Another moment of the recording has other blocks. A pause has the same.
        let past = |moment: Moment| matches!(moment, Moment::At(_));
        let other_moment = self.moment() != ripple.moment && (past(self.moment()) || past(ripple.moment));
        if other_moment || self.view().execs().len() != ripple.execs || self.solo.is_some() {
            return true;
        }
        let read = match ripple.take(self.model_read().heap()) {
            Ok(read) => read,
            Err(why) => {
                self.set_status(format!("memlive could not follow the pointers: {why}"));
                return true;
            }
        };
        let moved = self.is_on_map() && ripple.tick(elapsed);
        let to_fit = read && std::mem::take(&mut ripple.to_fit);
        self.ripple = Some(ripple);
        if to_fit && self.ripple_shown().is_some() {
            self.fit_ripple();
        }
        read || moved
    }

    /// Whether they change with time, so that the loop has to come back for them.
    pub(super) fn ripple_moves(&self) -> bool {
        self.ripple.as_ref().is_some_and(|r| r.reading().is_some() || self.is_on_map() && r.moves())
    }

    /// `Z`: the start and all blocks that were found fill the screen, as soon as they
    /// have been.
    fn fit_ripple(&mut self) {
        let Some(ripple) = &mut self.ripple else { return };
        if ripple.reading().is_some() {
            ripple.to_fit = true;
            return self.set_status("memlive fits everything on the screen once it has followed the pointers");
        }
        let (mut start, mut end) = (ripple.start.start, ripple.start.end);
        if let Some((first, last)) = ripple.spread().and_then(|spread| spread.range()) {
            (start, end) = (start.min(first), end.max(last));
        }
        let from = ripple.start.start;
        // A smaller cell there can be unmapped.
        let stays = |cursor: &u64| (start..end).contains(cursor) && self.view().vma_at(*cursor).is_some();
        let cursor = self.grid.cursor.filter(stays).unwrap_or(from);
        if self.fit_range(start, end, cursor) {
            let all = self.shown_of("everything that the ripples reach");
            self.set_status(format!("{all} now fits on the screen"));
        }
    }
}
