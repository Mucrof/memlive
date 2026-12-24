//! Time: what is shown of it (the present, a pause or a moment of the
//! recording), the playhead, seeking and speed, marks, the watched cell,
//! and the keys of the full-screen timeline.

use std::cell::RefCell;
use std::sync::Arc;
use std::time::Duration;

use mlv_core::units::format_size;
use mlv_core::{Body, Event, ExitInfo, Message, Model};
use mlv_format::Player;
use ratatui::crossterm::event::{KeyCode, KeyEvent};

use crate::app::{App, BIG_STEP, Tab};
use crate::describe::{code_behind, describe, is_programs, repeats};
use crate::heap_end::HeapEnd;
use crate::history::{Mark, Mode, Moment, Sample, Watch};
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
        if let Some((t, info)) = player.model().end() {
            timeline.end_at(t, info);
        }
        let scan = player.model().exit_scan().map(Arc::as_ref);
        self.exit_heap = HeapEnd::once_ended(player.model(), scan, &timeline);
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
    /// while the target runs, even when no events arrive, and stops where the
    /// target ends, or where nothing more is heard of it. In a replay it is the
    /// recording's end.
    pub fn present(&self) -> u64 {
        match &self.clock {
            Some(now) if self.present_moves() => now().max(self.timeline.end),
            _ => self.timeline.end,
        }
    }

    /// Whether the present moves on its own, with the clock: in a live
    /// session while the process runs, as [`App::present`] follows it.
    pub fn present_moves(&self) -> bool {
        self.clock.is_some() && self.timeline.start.is_some() && self.live.exited().is_none() && !self.stream_ended
    }

    /// Whether there is a present to go back to that still changes: of this
    /// process, or of another that shares its clock. A replay has none, and
    /// neither has a session whose programs have all ended.
    pub fn is_live(&self) -> bool {
        !self.replay && (self.shared_moves || self.live.exited().is_none() && !self.stream_ended)
    }

    /// What the status line says at the last moment there is to see, in a session
    /// that is no longer live.
    fn last_moment(&self) -> String {
        let what = match self.live.exited() {
            Some(_) => "this is the end of the program. Nothing happens after it",
            None => "memlive gets no more data, so this is the last moment it knows",
        };
        // Without a recording there is no other moment to go to.
        let keys = if self.player.is_some() { " (<: go back 1 s, ^: go to the start)" } else { "" };
        format!("{what}{keys}")
    }

    /// When the program ended, and how, once it has by the moment shown.
    pub fn end_shown(&self) -> Option<(u64, ExitInfo)> {
        self.timeline.ended.filter(|_| self.view().exited().is_some())
    }

    /// How the program ended, in a few words for the screen. The signal alone would leave
    /// open who sent it.
    pub(crate) fn describe_end(&self, exit: &ExitInfo) -> String {
        if self.ended_by_memlive { "ended by memlive".into() } else { exit.describe() }
    }

    /// The time of the latest event in the model shown, which the ages of what
    /// it holds count to: no later than the target's end.
    pub fn latest_shown(&self) -> u64 {
        self.timeline.within(self.view().last_ts_ns())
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
                    self.move_player(|p, _| p.seek_time(t));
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
            Mode::History { .. } => {
                let shown = self.player.as_ref().map_or(0, |p| p.playhead());
                // The recording goes on after the target's end, with what memlive
                // told of its own.
                if self.timeline.ended.is_some() { shown.min(self.shared_present()) } else { shown }
            }
            Mode::Live => self.shared_present(),
            Mode::Frozen(_) => self.latest_shown(),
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
        // The timeline has no present before the first event.
        let present = match self.timeline.start {
            Some(_) => self.shared_present(),
            None => self.now_ns().unwrap_or(0),
        };
        let Some(player) = self.player.as_mut() else {
            self.set_status("this session has no recording. To move through time, start memlive without --no-dvr");
            return false;
        };
        player.refresh();
        let end = player.total_events();
        // Every recorded event, then the moment of pausing itself: a quiet
        // target may have sent nothing for seconds, or have ended before the
        // others that share its clock, and the view is then still exactly the
        // present, not seconds behind it.
        if let Err(e) = player.seek_index(end).and_then(|_| player.seek_time(present.max(player.playhead()))) {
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
            self.seek(|p, _| {
                let last = p.total_events();
                p.seek_index(last)?;
                if end > p.playhead() { p.seek_time(end) } else { Ok(()) }
            });
            self.set_status(if end > 0 { "end of the recordings" } else { "end of the recording" });
        } else {
            self.mode = Mode::Live;
            self.held_at = None;
            self.set_status(if self.is_live() { "back to live".into() } else { self.last_moment() });
        }
    }

    /// `^`: the first moment that shows the program (see
    /// [`Player::first_shown`]).
    pub(super) fn go_start(&mut self) {
        if self.enter_history() {
            self.seek(|p, _| p.seek_index(0));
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
    fn seek(&mut self, f: impl FnOnce(&mut Player, &Model) -> anyhow::Result<()>) -> bool {
        // The status line speaks of the moment shown until now.
        self.clear_status();
        self.move_player(|p, live| f(p, live).and_then(|()| p.skip_blank_start()))
    }

    /// Runs a player operation, on the recording as it is now, and reports
    /// errors. It is given the present too, which has the names of most call
    /// stacks. Returns whether the moment shown was no longer in the recording
    /// (the rewind buffer keeps its latest part once it reached its size limit),
    /// so that the operation went on from the earliest moment it holds.
    fn move_player(&mut self, f: impl FnOnce(&mut Player, &Model) -> anyhow::Result<()>) -> bool {
        let Some(p) = self.player.as_mut() else { return false };
        // The moment shown jumps: what changed before it is not known.
        self.flashes.clear();
        p.refresh();
        let forgotten = p.position() < p.earliest_index();
        let moved = f(p, &self.live);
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
                let live = self.is_live();
                self.enter_history();
                self.set_status(if live {
                    "paused, but memlive keeps recording (space: play, $: back to live, T: hold the timeline still)"
                        .into()
                } else {
                    self.last_moment()
                });
            }
            Mode::Live => {
                let live = self.is_live();
                self.held_at = Some(self.shared_present());
                self.mode = Mode::Frozen(Box::new(self.live.clone()));
                self.set_status(if live {
                    "paused, but memlive keeps collecting data. There is no recording, so you can't go back in time \
                     (T: hold the timeline still)"
                } else {
                    "nothing more will come. There is no recording, so you can't go back in time"
                });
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

    /// `,` and `.`: the moment before the last event of the program, or after the
    /// next one, and what that event was.
    pub(super) fn step(&mut self, forward: bool) {
        if !self.enter_history() {
            return;
        }
        if let Mode::History { playing, .. } = &mut self.mode {
            *playing = false;
        }
        let mut said = String::new();
        let after_last = match (self.is_live(), self.replay) {
            (true, _) => "nothing has happened since ($: back to live)".into(),
            (false, true) => "this is the end of the recording. Nothing happened after it".into(),
            (false, false) => self.last_moment(),
        };
        let jumped = self.seek(|p, live| {
            said = step(p, live, forward, &after_last)?;
            Ok(())
        });
        if said.is_empty() {
            // It could not be read, and that is said.
            return;
        }
        if jumped {
            said.push_str(" (the rewind buffer dropped the moment you were at, so this is the oldest one it has)");
        }
        self.set_status(said);
    }

    pub(super) fn scrub(&mut self, seconds: f64) {
        if !self.enter_history() {
            return;
        }
        let t = self.playhead().saturating_add_signed((seconds * 1e9) as i64);
        self.seek(|p, _| p.seek_time(t));
        self.say_if_forgotten(t);
    }

    pub(super) fn change_speed(&mut self, factor: f64) {
        if let Mode::History { speed, .. } = &mut self.mode {
            *speed = (*speed * factor).clamp(0.125, 64.0);
            let text = format!("playback speed ×{speed}");
            self.set_status(text);
        } else if self.is_live() || self.player.is_none() {
            self.set_status("pause first (space): the speed only applies when you play the past");
        } else {
            // Space would say that nothing comes after the end.
            self.set_status("go back first (<: 1 s, ^: to the start): the speed only applies when you play the past");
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
            self.seek(|p, _| p.seek_time(t));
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
    pub(crate) fn point_at_mark(&mut self, t: u64) {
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
        match key.code {
            KeyCode::Char('t') => {
                self.time_view = None;
                self.status = None;
                return true;
            }
            // Help takes the timeline's place, and says what the keys do here.
            KeyCode::Char('?') => return false,
            KeyCode::Tab | KeyCode::BackTab | KeyCode::Char('1'..='7') => {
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
        self.seek(|p, _| p.seek_time(t));
        if let Some(v) = self.time_view.as_mut() {
            v.cursor = None;
        }
        let back = if self.is_live() { "back to live" } else { "go to the end" };
        self.set_status(format!("at +{:.3}s, paused (space: play, $: {back})", self.timeline.rel(t)));
        self.say_if_forgotten(t);
    }

    pub(super) fn toggle_watch(&mut self) {
        if self.watch.take().is_some() {
            self.set_status("stopped watching");
            return;
        }
        // On the map the cell under the cursor, also at the end of a selection.
        let cell = self.cursor_cell().filter(|_| self.tab == Tab::Map && self.hex.is_none());
        let Some((start, end)) = cell.or_else(|| self.place_for('w')) else { return };
        self.watch = Some(Watch::new(self.view(), start, end - start));
        self.set_status(format!("watching {start:#x} ({}). Playback stops when it changes", format_size(end - start)));
    }

    pub(super) fn tick_playback(&mut self, elapsed: Duration) -> bool {
        let Mode::History { playing: true, speed } = self.mode else { return false };
        let Some(player) = self.player.as_mut() else { return false };
        player.refresh();
        let target = player.playhead().saturating_add((elapsed.as_secs_f64() * speed * 1e9) as u64);
        let mut watch = self.watch.take();
        let mut hit = None;
        let mut flashes = self.grid.flashes.then_some(&mut self.flashes);
        // What an event does to the watched cell is told from the model that it
        // is about to be applied to: that one still has the block it frees.
        let (watched, told) = (watch.clone(), RefCell::new(String::new()));
        let before = |model: &Model, e: &Event| {
            if let Some(f) = flashes.as_mut() {
                f.observe(model, e);
            }
            if watched.as_ref().is_some_and(|w| w.touches(e)) {
                *told.borrow_mut() = describe(e, model, &|stack| code_behind(e, stack, &[&self.live, model]));
            }
        };
        let result = player.advance_to_with(target, before, |model, e| {
            if let Some(w) = watch.as_mut()
                && w.check(model, e)
            {
                hit = Some(told.take());
                return true;
            }
            false
        });
        self.watch = watch;
        // Once every target has ended, what the recording has after that takes no
        // time to play: it is memlive's own.
        let over = self.timeline.ended.is_some_and(|(end, _)| target >= end.max(self.shared_end));
        let result = match result {
            Ok(_) if over && hit.is_none() => player.step_to(player.total_events()),
            other => other.map(|_| ()),
        };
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
                self.set_status(if self.is_live() { "caught up, back to live".into() } else { self.last_moment() });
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

/// Moves `player` to before the last event of the program, or to after the next
/// one (`forward`), and says what that event was, or `after_last` where there is
/// no next one. Those that only say what memlive measured are passed on the way
/// (see [`is_programs`]).
fn step(player: &mut Player, live: &Model, forward: bool, after_last: &str) -> anyhow::Result<String> {
    let first = player.first_shown()?;
    let at_end = if forward {
        after_last
    } else if first > 0 && player.earliest_index() == first {
        "this is the oldest moment in the rewind buffer. Everything before it was dropped"
    } else {
        "this is the start of the recording. Nothing is known from before it"
    };
    if player.snapshots_only() {
        let moved = if forward { player.step_forward()? } else { player.step_back()? };
        let (at, of) = player.snapshot().unwrap_or_default();
        return Ok(if moved { format!("snapshot {at} of {of}") } else { format!("snapshot {at} of {of}: {at_end}") });
    }
    let mut from = player.position();
    loop {
        let found = match forward {
            true => player.next_where(from, is_programs)?,
            false => player.last_where(first, from, is_programs)?,
        };
        let Some((at, e)) = found else {
            let end = if forward { player.total_events() } else { first };
            player.step_to(end)?;
            return Ok(at_end.to_string());
        };
        player.step_to(at)?;
        if repeats(&e, player.model()) {
            from = if forward { at + 1 } else { at };
            continue;
        }
        let what = tell(player, live, at, &e)?;
        if forward {
            player.step_to(at + 1)?;
        }
        return Ok(format!("{} event {}: {what}", if forward { "after" } else { "before" }, at + 1));
    }
}

/// What `e`, the event at index `at`, did. `player` is moved to the moment before
/// it, whose model knows the most about it (see [`describe`]).
pub(super) fn tell(player: &mut Player, live: &Model, at: u64, e: &Event) -> anyhow::Result<String> {
    player.step_to(at)?;
    let models = [live, player.model()];
    Ok(describe(e, player.model(), &|stack| code_behind(e, stack, &models)))
}
