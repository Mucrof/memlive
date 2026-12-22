//! Time: what is shown of it (the present, a pause or a moment of the
//! recording), the playhead, seeking and speed, marks, the watched cell,
//! and the keys of the full-screen timeline.

use std::sync::Arc;
use std::time::Duration;

use mlv_core::units::format_size;
use mlv_core::{Body, Event, Message, Model};
use mlv_format::Player;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use crate::app::{App, BIG_STEP, Tab};
use crate::heap_end::HeapEnd;
use crate::history::{Mark, Mode, Moment, Sample, Watch, describe};
use crate::timeview::Columns;

impl App {
    /// Replays a recorded file, and the view starts at the end, showing the
    /// final state. The timeline is the summary the recorder kept, or else
    /// built from all of the recording's events.
    pub fn replaying(mut self, mut player: Player) -> App {
        let at_end = player.go_to_named_end();
        let rule = player.model().site_rule();
        let summary = player
            .reader()
            .reopen()
            .ok()
            .and_then(|mut r| Some((r.summary()?, r.budget())))
            .and_then(|(raw, budget)| crate::history::timeline_from_summary(&raw, budget, rule));
        let summarized = summary.is_some();
        let mut timeline = summary.unwrap_or_default();
        if !summarized && let Err(e) = player.for_each_event(|e| timeline.observe(e)) {
            self.reading_failed(&e);
        }
        if summarized {
            // The heap curve and the threads' rates are in it too.
        } else if player.snapshots_only() {
            // Snapshots only: the time and the memory curve come from the
            // snapshots themselves.
            if let Some((first, last)) = player.time_range() {
                (timeline.start, timeline.end) = (Some(first), last);
            }
            let mut taken = Vec::new();
            if let Err(e) = player.for_each_keyframe(512, |t, m| {
                let heap = m.heap().since_ns.map(|_| m.heap().total().live_bytes);
                taken.push((t, m.counters().rss, heap, Sample::of(m, t)))
            }) {
                self.reading_failed(&e);
            }
            for (t, rss, heap, sample) in taken {
                timeline.rss_at(t, rss);
                if let Some(bytes) = heap {
                    timeline.heap_at(t, bytes);
                }
                timeline.add(sample);
            }
            self.set_status("this recording consists of snapshots: , and . go from one to the next");
        } else if let Ok(reader) = player.reader().reopen() {
            // The heap curve and the threads' rates need the model over
            // time: another player reads them meanwhile.
            let (tx, rx) = std::sync::mpsc::channel();
            let player = Player::new(reader);
            let start = timeline.start.unwrap_or(0);
            let spawned = std::thread::Builder::new()
                .name("mlv-samples".into())
                .spawn(move || crate::history::sample_recording(player, start, tx));
            if spawned.is_ok() {
                self.samples = Some(rx);
            }
        }
        // Memory contents are never recorded unless asked for: a recording that
        // holds some says so.
        let (held, bytes) = player.contents_held();
        if held > 0 {
            self.set_status(format!(
                "this recording has saved memory contents, at {held} mark{} ({}). Press ' to go to the next mark, \
                 and x to see them",
                if held == 1 { "" } else { "s" },
                format_size(bytes)
            ));
        }
        if let Err(e) = at_end {
            self.reading_failed(&e);
        }
        self.end_ledger = Some(player.model().ledger().clone());
        let scan = player.model().exit_scan().map(Arc::as_ref);
        let kept = player.reader().header().filter.as_deref();
        self.exit_heap = HeapEnd::once_ended(player.model(), scan, timeline.start.unwrap_or(0), kept);
        self.timeline = timeline;
        self.player = Some(player);
        self.replay = true;
        self.mode = Mode::History { playing: false, speed: 1.0 };
        self
    }

    /// Says in the status line that the recording could not be read, and
    /// keeps the first reason (see [`App::read_whole`]).
    fn reading_failed(&mut self, e: &anyhow::Error) {
        let why = format!("could not read the recording: {e:#}");
        self.unreadable.get_or_insert_with(|| why.clone());
        self.set_status(why);
    }

    /// An error if any of what was shown of the recording could not be read.
    /// On the screen the status line says so; a file made of what was shown
    /// would pass for the whole.
    pub(crate) fn read_whole(&self) -> anyhow::Result<()> {
        self.unreadable.as_ref().map_or(Ok(()), |why| Err(anyhow::anyhow!("{why}")))
    }

    /// The present moment, where the timeline ends. It follows the clock
    /// while the target runs, even when no events arrive, and stops at the
    /// last event once the target has exited (or in a replay).
    pub fn present(&self) -> u64 {
        match &self.clock {
            Some(now) if self.live.exited().is_none() && self.timeline.start.is_some() => now().max(self.timeline.end),
            _ => self.timeline.end,
        }
    }

    /// Whether the present moves on its own, with the clock: in a live
    /// session while the process runs, as [`App::present`] follows it.
    pub fn present_moves(&self) -> bool {
        self.clock.is_some() && self.live.exited().is_none() && self.timeline.start.is_some()
    }

    /// Whether what this session shows of the present moves with time: its
    /// own present, or that of another process sharing its clock (see
    /// [`App::shared_moves`]).
    pub fn time_moves(&self) -> bool {
        self.present_moves() || self.shared_moves
    }

    /// The present of every process sharing this one's clock: the latest
    /// of their presents (see [`App::shared_end`]), this one's alone
    /// otherwise.
    pub fn shared_present(&self) -> u64 {
        self.present().max(self.shared_end)
    }

    /// Where the timeline ends: the present, or while paused with the
    /// timeline held (`T`), the moment of pausing.
    pub fn timeline_end(&self) -> u64 {
        match self.held_at {
            Some(t) if self.timeline_held() => t,
            _ => self.shared_present(),
        }
    }

    /// The moment shown, for the processes that share this one's clock to
    /// follow (see [`App::follow_moment`]).
    pub fn moment(&self) -> Moment {
        match &self.mode {
            Mode::Live => Moment::Live,
            Mode::Frozen(_) => Moment::Paused,
            Mode::History { .. } => Moment::At(self.playhead()),
        }
    }

    /// Plays as `other` plays, when both show a moment of the past: `P`
    /// during playback goes on playing the next process.
    pub fn adopt_playback(&mut self, other: &App) {
        if let (Mode::History { playing, speed }, Mode::History { playing: p, speed: s }) =
            (&mut self.mode, &other.mode)
        {
            (*playing, *speed) = (*p, *s);
        }
    }

    /// Shows `moment`, which the process shown chose: the present, a pause, or
    /// a moment of the past, which this session's recording shows as it was
    /// then. Nothing is said in the status line: it is the other session's.
    pub fn follow_moment(&mut self, moment: Moment) {
        match moment {
            Moment::Live if !self.replay && !self.following() => {
                self.mode = Mode::Live;
                self.held_at = None;
            }
            Moment::Paused if self.following() => {
                self.held_at = Some(self.shared_present());
                self.mode = Mode::Frozen(Box::new(self.live.clone()));
            }
            // A session without a recording has no past to show.
            Moment::At(t) if self.player.is_some() && self.enter_history() => {
                if let Mode::History { playing, .. } = &mut self.mode {
                    *playing = false;
                }
                // Before it started, this program shows nothing, and it has to
                // stay there: the moment is the other one's.
                if self.playhead() != t {
                    self.move_player(|p| p.seek_time(t));
                }
            }
            _ => {}
        }
    }

    /// Whether the timeline holds still: paused, with `T` on.
    pub fn timeline_held(&self) -> bool {
        self.hold_timeline && !self.following() && self.held_at.is_some()
    }

    /// The model being shown.
    pub fn view(&self) -> &Model {
        match &self.mode {
            Mode::Live => &self.live,
            Mode::Frozen(m) => m,
            Mode::History { .. } => self.player.as_ref().map_or(&self.live, |p| p.model()),
        }
    }

    pub fn following(&self) -> bool {
        matches!(self.mode, Mode::Live)
    }

    /// Time the view stands at. Following the present, that is the present
    /// of every process sharing the clock, also for one that has exited.
    pub fn playhead(&self) -> u64 {
        match &self.mode {
            Mode::History { .. } => self.player.as_ref().map_or(0, |p| p.playhead()),
            Mode::Live => self.shared_present(),
            Mode::Frozen(m) => m.last_ts_ns(),
        }
    }

    /// Whether what happened up to `t` is all there to be shown: the call
    /// stacks are named, and the recording, written a moment behind, has come
    /// to `t`.
    pub(crate) fn knows_up_to(&mut self, t: u64) -> bool {
        let recorded = self.player.as_mut().is_none_or(|p| {
            p.refresh();
            p.time_range().is_some_and(|(_, last)| last >= t)
        });
        recorded && self.live.heap().stacks().all(|(_, s)| s.frames.is_empty() || s.is_named())
    }

    /// Leaves the present for the latest recorded moment, paused.
    pub(super) fn enter_history(&mut self) -> bool {
        // A frozen present has no past without a recording either.
        if matches!(self.mode, Mode::History { .. }) {
            return true;
        }
        let Some(player) = self.player.as_mut() else {
            self.set_status("this session has no recording. To move through time, start memlive without --no-dvr");
            return false;
        };
        player.refresh();
        let end = player.total_events();
        // Every recorded event, then the moment of pausing itself: a quiet
        // target may have sent nothing for seconds, and the view is then
        // still exactly the present, not seconds behind it.
        let now = match &self.clock {
            Some(now) if self.live.exited().is_none() => now(),
            _ => 0,
        };
        if let Err(e) = player.seek_index(end).and_then(|_| player.seek_time(now.max(player.playhead()))) {
            self.reading_failed(&e);
            return false;
        }
        // The hex view read the live process, which no longer matches: it
        // stays open only on contents kept at a mark.
        if self.hex.as_ref().is_some_and(|h| player.model().capture_covering(h.cursor).is_none()) {
            self.hex = None;
        }
        self.held_at = Some(self.shared_present());
        self.mode = Mode::History { playing: false, speed: 1.0 };
        self.name_shown();
        true
    }

    /// Names the call stacks that lack names in the moment shown, as the
    /// present names them: the symbolizer may have looked them up since. A
    /// replay has the last names already (see [`Player::go_to_named_end`]).
    pub(super) fn name_shown(&mut self) {
        let known = self.live.heap().stack_table();
        match (&mut self.mode, &mut self.player) {
            (Mode::Frozen(shown), _) if shown.heap().unnamed_stacks() > 0 => shown.name_stacks_from(known),
            (Mode::History { .. }, Some(p)) if !self.replay && p.model().heap().unnamed_stacks() > 0 => {
                p.name_stacks_from(known)
            }
            _ => return,
        }
        self.changes += 1;
    }

    pub(super) fn go_live(&mut self) {
        if self.replay {
            // The end of every recording sharing the clock: this one's
            // final state once it ended.
            let end = self.shared_end;
            self.seek(|p| {
                let last = p.total_events();
                p.seek_index(last)?;
                if end > p.playhead() { p.seek_time(end) } else { Ok(()) }
            });
            self.set_status(if end > 0 { "end of the recordings" } else { "end of the recording" });
        } else {
            self.mode = Mode::Live;
            self.held_at = None;
            self.set_status("back to live");
        }
    }

    /// `^`: the first moment that shows the program (see
    /// [`Player::first_shown`]).
    pub(super) fn go_start(&mut self) {
        if self.enter_history() {
            self.seek(|p| p.seek_index(0));
            self.say_if_forgotten(0);
        }
    }

    /// After a seek towards `t`: if the rewind buffer no longer goes back
    /// that far, says so (it keeps its latest part once it reached its
    /// size limit).
    fn say_if_forgotten(&mut self, t: u64) {
        let Some(from) = self.player.as_ref().filter(|p| p.earliest_index() > 0).and_then(|p| p.time_range()) else {
            return;
        };
        if t < from.0 {
            let text = format!(
                "this is the oldest moment in the rewind buffer, +{:.1}s. Everything before it was dropped",
                self.timeline.rel(from.0)
            );
            self.set_status(text);
        }
    }

    /// Goes to a moment of this program, as [`App::move_player`] does. Where that
    /// is before the first one that shows the program, that one is shown.
    fn seek(&mut self, f: impl FnOnce(&mut Player) -> anyhow::Result<()>) -> bool {
        self.move_player(|p| f(p).and_then(|()| p.skip_blank_start()))
    }

    /// Runs a player operation, on the recording as it is now, and reports
    /// errors. Returns whether the moment shown was no longer in the recording
    /// (the rewind buffer keeps its latest part once it reached its size limit),
    /// so that the operation went on from the earliest moment it holds.
    fn move_player(&mut self, f: impl FnOnce(&mut Player) -> anyhow::Result<()>) -> bool {
        let Some(p) = self.player.as_mut() else { return false };
        // The moment shown jumps: what changed before it is not known.
        self.flashes.clear();
        p.refresh();
        let forgotten = p.position() < p.earliest_index();
        let moved = f(p);
        if !self.replay {
            p.name_stacks_from(self.live.heap().stack_table());
        }
        if let Err(e) = moved {
            self.reading_failed(&e);
        }
        forgotten
    }

    pub(super) fn toggle_pause(&mut self) {
        match &mut self.mode {
            Mode::Live if self.player.is_some() => {
                self.enter_history();
                self.set_status(
                    "paused, but memlive keeps recording (space: play, $: back to live, T: hold the timeline still)",
                );
            }
            Mode::Live => {
                self.held_at = Some(self.shared_present());
                self.mode = Mode::Frozen(Box::new(self.live.clone()));
                self.set_status(
                    "paused, but memlive keeps collecting data. There is no recording, so you can't go back in time \
                     (T: hold the timeline still)",
                );
            }
            Mode::Frozen(_) => {
                self.mode = Mode::Live;
                self.held_at = None;
            }
            Mode::History { playing, speed } => {
                *playing = !*playing;
                let text = if *playing { format!("playing at ×{speed}") } else { "paused".to_string() };
                self.set_status(text);
            }
        }
    }

    pub(super) fn step(&mut self, forward: bool) {
        if !self.enter_history() {
            return;
        }
        if let Mode::History { playing, .. } = &mut self.mode {
            *playing = false;
        }
        let jumped = self.seek(|p| if forward { p.step_forward().map(|_| ()) } else { p.step_back().map(|_| ()) });
        let pos = self.player.as_ref().map_or(0, |p| p.position());
        let last = self.view().event_log().back().map(describe).unwrap_or_default();
        let note = if jumped {
            " (the rewind buffer dropped the moment you were at, so this is the oldest one it has)"
        } else {
            ""
        };
        self.set_status(format!("event {pos}: {last}{note}"));
    }

    pub(super) fn scrub(&mut self, seconds: f64) {
        if !self.enter_history() {
            return;
        }
        let t = self.playhead().saturating_add_signed((seconds * 1e9) as i64);
        self.seek(|p| p.seek_time(t));
        self.say_if_forgotten(t);
    }

    pub(super) fn change_speed(&mut self, factor: f64) {
        if let Mode::History { speed, .. } = &mut self.mode {
            *speed = (*speed * factor).clamp(0.125, 64.0);
            let text = format!("playback speed ×{speed}");
            self.set_status(text);
        } else {
            self.set_status("pause first (space): the speed only applies when you play the past");
        }
    }

    pub(super) fn set_mark(&mut self) {
        // Numbered among the user's own marks: the program's (MLV_MARK) can
        // be many.
        let n = self.timeline.own_marks() + self.marks_pending + 1;
        let label: Arc<str> = format!("mark {n}").into();
        if self.following()
            && let Some(tx) = &self.marks_tx
        {
            // The mark travels through the event stream, so it is recorded.
            let ev =
                Event::new(self.live.last_ts_ns(), mlv_core::Source::Launcher, Body::Mark { label: label.clone() });
            // Never wait here: the interface is the last stage of the
            // pipeline this sends into, so waiting for room could wait for
            // itself.
            match tx.try_send(Message::Events(vec![ev])) {
                Ok(()) => {
                    self.marks_pending += 1;
                    self.set_status(format!("{label} set"))
                }
                Err(_) => self.set_status(
                    "memlive is still catching up with the program. Set the mark again in a \
                                           moment",
                ),
            }
        } else {
            let t = self.playhead();
            self.timeline.marks.push(Mark { t, label: label.clone(), own: true, session: true });
            self.set_status(format!("{label} set at +{:.1}s (for this session only)", self.timeline.rel(t)));
        }
    }

    pub(super) fn jump_to_next_mark(&mut self) {
        let Some((t, what)) = self.timeline.next_mark(self.playhead()) else {
            self.set_status("there are no marks yet (m: set one)");
            return;
        };
        if self.enter_history() {
            self.seek(|p| p.seek_time(t));
            self.say_mark(t, &what);
        }
    }

    /// Says that the moment shown is that of the mark `what`, at `t`.
    fn say_mark(&mut self, t: u64, what: &str) {
        let kept = self
            .view()
            .captures()
            .iter()
            .find(|(at, _)| *at == t)
            .map(|(_, c)| format!(", with the contents of {:#x}-{:#x} (x: show them)", c.start, c.end));
        self.set_status(format!("{what} at +{:.1}s{}", self.timeline.rel(t), kept.unwrap_or_default()));
    }

    /// A click on column `x` of a timeline, or a drag there, shows the moment
    /// it stands for, paused, and the last column the present. In the
    /// full-screen timeline, it takes the cursor there. Returns false where
    /// that is so already.
    pub(super) fn point_at_time(&mut self, columns: Columns, x: u16) -> bool {
        let t = columns.time_of(x);
        let playhead = self.playhead();
        let (start, present) = (self.timeline.first().unwrap_or(t), self.timeline_end());
        if let Some(view) = self.time_view.as_mut() {
            let cursor = view.cursor_at(playhead, start, present);
            if columns.shows(cursor) && columns.x_of(cursor) == x {
                return false;
            }
            view.set_cursor(t, start, present);
            return true;
        }
        match x == columns.last() {
            true if self.following() => return false,
            true => self.go_live(),
            // A playhead held where it is stays at its very event.
            false if columns.x_of(playhead) == x => return false,
            false => self.go_to_time(t),
        }
        true
    }

    /// A click on the mark at `t` shows its moment, paused, or takes the
    /// full-screen timeline's cursor there.
    pub(super) fn point_at_mark(&mut self, t: u64) {
        let Some((t, what)) = self.timeline.next_mark(t.saturating_sub(1)) else { return };
        if self.time_view.is_some() {
            self.show_mark_in_time_view(t, &what);
        } else if self.enter_history() {
            self.go_to_time(t);
            self.say_mark(t, &what);
        }
    }

    fn show_mark_in_time_view(&mut self, t: u64, what: &str) {
        let (start, present) = (self.timeline.first().unwrap_or(t), self.timeline_end());
        if let Some(view) = self.time_view.as_mut() {
            view.set_cursor(t, start, present);
        }
        self.set_status(format!("{what} at +{:.3}s (Enter: go to that moment)", self.timeline.rel(t)));
    }

    /// Keys of the full-screen timeline (`t`). Returns false for those it
    /// leaves to the rest: quitting, switching tabs (which closes it) and
    /// playback, which moves the playhead the cursor follows.
    pub(super) fn handle_time_view_key(&mut self, key: KeyEvent) -> bool {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            KeyCode::Char('t') | KeyCode::Esc => {
                self.time_view = None;
                self.status = None;
                return true;
            }
            // Help is under the timeline: closing the timeline shows it, where
            // `?` on Help would go back to the tab Help was opened from.
            KeyCode::Char('?') if self.tab == Tab::Help => {
                self.time_view = None;
                return true;
            }
            KeyCode::Tab | KeyCode::BackTab | KeyCode::Char('1'..='8' | '?') => {
                self.time_view = None;
                return false;
            }
            KeyCode::Char('q' | ' ' | ',' | '.' | '<' | '>' | '(' | ')' | '^' | '$' | 'm' | 'w' | 'T') => {
                // Playback moves the playhead: the cursor goes back to it.
                if let Some(v) = self.time_view.as_mut() {
                    v.cursor = None;
                }
                return false;
            }
            KeyCode::Char('c') if ctrl => return false,
            _ => {}
        }
        let Some(start) = self.timeline.first() else {
            self.set_status("nothing recorded yet");
            return true;
        };
        let (present, playhead) = (self.timeline_end(), self.playhead());
        let Some(view) = self.time_view.as_mut() else { return false };
        let cursor = view.cursor_at(playhead, start, present);
        match key.code {
            KeyCode::Left | KeyCode::Char('h') => view.move_cursor(-1, playhead, start, present),
            KeyCode::Right | KeyCode::Char('l') => view.move_cursor(1, playhead, start, present),
            KeyCode::Char('H') => view.move_cursor(-BIG_STEP, playhead, start, present),
            KeyCode::Char('L') => view.move_cursor(BIG_STEP, playhead, start, present),
            KeyCode::Home => view.set_cursor(start, start, present),
            KeyCode::End => view.set_cursor(present, start, present),
            KeyCode::Char('+' | '=') => view.zoom(true, playhead, start, present),
            KeyCode::Char('-') => view.zoom(false, playhead, start, present),
            KeyCode::Char('0') => view.fit(),
            KeyCode::Char('a') => {
                view.fitted = !view.fitted;
                let text = if view.fitted {
                    "each curve now starts at its lowest value in view (a: start at zero)"
                } else {
                    "each curve now starts at zero"
                };
                self.set_status(text);
            }
            KeyCode::Char('\'' | '"') => {
                let found = if key.code == KeyCode::Char('"') {
                    self.timeline.previous_mark(cursor)
                } else {
                    self.timeline.next_mark(cursor)
                };
                match found {
                    Some((t, what)) => self.show_mark_in_time_view(t, &what),
                    None => self.set_status("there are no marks yet (m: set one)"),
                }
            }
            KeyCode::Enter if view.cursor.is_none() => {
                self.set_status("you are already looking at this moment. Move the cursor with h l, then press Enter")
            }
            KeyCode::Enter => self.go_to_time(cursor),
            _ => self.set_status("timeline (h l: move, + -: zoom, Enter: go to the cursor's moment, t or Esc: close)"),
        }
        true
    }

    /// Shows the moment `t`, paused: Enter in the full-screen timeline.
    pub(crate) fn go_to_time(&mut self, t: u64) {
        if !self.enter_history() {
            return;
        }
        if let Mode::History { playing, .. } = &mut self.mode {
            *playing = false;
        }
        self.seek(|p| p.seek_time(t));
        if let Some(v) = self.time_view.as_mut() {
            v.cursor = None;
        }
        self.set_status(format!("at +{:.3}s, paused (space: play, $: back to live)", self.timeline.rel(t)));
        self.say_if_forgotten(t);
    }

    pub(super) fn toggle_watch(&mut self) {
        if self.watch.take().is_some() {
            self.set_status("stopped watching");
            return;
        }
        let Some(cursor) = self.grid.cursor else { return };
        let len = self.grid.bytes_per_cell;
        self.watch = Some(Watch::new(self.view(), cursor, len));
        self.set_status(format!("watching {cursor:#x} ({}). Playback stops when it changes", format_size(len)));
    }

    pub(super) fn tick_playback(&mut self, elapsed: Duration) -> bool {
        let Mode::History { playing: true, speed } = self.mode else { return false };
        let Some(player) = self.player.as_mut() else { return false };
        player.refresh();
        let target = player.playhead().saturating_add((elapsed.as_secs_f64() * speed * 1e9) as u64);
        let mut watch = self.watch.take();
        let mut hit = None;
        let mut flashes = self.grid.flashes.then_some(&mut self.flashes);
        let before = |model: &Model, e: &Event| {
            if let Some(f) = flashes.as_mut() {
                f.observe(model, e);
            }
        };
        let result = player.advance_to_with(target, before, |model, e| {
            if let Some(w) = watch.as_mut()
                && w.check(model, e)
            {
                hit = Some(describe(e));
                return true;
            }
            false
        });
        self.watch = watch;
        let at_end = player.position() >= player.total_events();
        // Past the end of this recording, the others sharing its clock go
        // on: the playhead goes on with them, over this one's final state.
        if at_end && self.replay && hit.is_none() && player.playhead() < self.shared_end {
            let t = target.min(self.shared_end);
            if let Err(e) = player.seek_time(t) {
                self.reading_failed(&e);
            }
            return true;
        }
        match result {
            Err(e) => self.reading_failed(&e),
            Ok(_) if hit.is_some() => {
                self.mode = Mode::History { playing: false, speed };
                let t = self.timeline.rel(self.playhead());
                self.set_status(format!("the watched cell changed at +{t:.3}s: {}", hit.unwrap_or_default()));
            }
            Ok(_) if at_end && !self.replay => {
                // Caught up with the present.
                self.mode = Mode::Live;
                self.set_status("caught up, back to live");
            }
            Ok(_) if at_end => {
                self.mode = Mode::History { playing: false, speed };
                self.set_status("end of the recording");
            }
            Ok(_) => {}
        }
        self.name_shown();
        true
    }
}
