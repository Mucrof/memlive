//! Replaying a recording: the model as it was at any point in time.
//!
//! A position in a recording is a number of events: position `n` means the
//! first `n` events have been applied. Moving forward applies the next
//! events. Moving backward, or far forward, loads the nearest keyframe at or
//! before the target (a complete model written every few seconds) and
//! applies the events from there. That makes every seek cost at most a few
//! seconds' worth of events, and the result is exactly the model the live
//! session had, because it is built by the same code from the same events.
//!
//! A live recording with a size limit gives back its oldest part (see
//! `Writer::forget_oldest`): it then starts with a keyframe, and the player
//! goes no further back than that. So does the recording of a forked child,
//! which starts from its parent's model (`Writer::start_from`).
//!
//! Where a recording was damaged, events are missing, and one of their own
//! says so (see `crate::damage`). What they did is unknown to the model the
//! next events are applied to, until the next keyframe: it was made with them.
//! So the player takes it as its model when it comes to it.
//!
//! The names of a call stack are recorded some milliseconds after its first
//! block, because the symbolizer looks them up beside the program. A live
//! session shows them late; a replay need not ([`Player::go_to_named_end`]).

use std::sync::Arc;

use anyhow::{Result, bail};
use mlv_core::contents::Capture;
use mlv_core::stacks::StackTable;
use mlv_core::{Body, Event, Model};

use crate::file::{ChunkKind, ChunkMeta, Reader};

pub struct Player {
    reader: Reader,
    chunks: Vec<ChunkMeta>,
    /// Where the chunks of events are in `chunks`. They are in the order of
    /// their events, but the other chunks need not be: a keyframe made
    /// outside the writer can follow chunks of later events, and the summary
    /// and the touches written at the end hold none, so a search by position
    /// looks at these alone.
    events: Vec<usize>,
    /// Where the keyframes are, in the order of their positions.
    keyframes: Vec<usize>,
    model: Model,
    /// Decoded events of the chunk read last: (its offset, the index of
    /// its first event, events).
    cached: Option<(u64, u64, Vec<Event>)>,
    /// Copies of the model kept while stepping back, dropped by any other
    /// move (see [`Player::step_back`]).
    stepping: Option<Stepping>,
    /// Time the view stands at: the last applied event, or a seek target
    /// between two events.
    playhead: u64,
    /// The keyframe the model was loaded from, by its offset in the file;
    /// `None` for the empty model a recording without one starts from.
    base: Option<u64>,
    /// The capture of memory contents read last, by the offset of its
    /// chunk: the hex view reads the same one frame after frame.
    capture: Option<(u64, Arc<Capture>)>,
    /// The call stacks as the end of the recording names them, by which those
    /// of every model are named (see [`Player::go_to_named_end`]).
    names: Option<Arc<StackTable>>,
    /// What [`Player::first_shown`] found.
    first_shown: Option<u64>,
}

/// How far before the event stepped back to the model is copied, so that
/// the next steps back replay at most this many events.
const ANCHOR_SPAN: u64 = 4096;

/// The mappings are read within this time from where a recording begins. One
/// without any by then has none to wait for.
const FIRST_LOOK_NS: u64 = 10_000_000_000;

/// What stepping back keeps between steps.
#[derive(Default)]
struct Stepping {
    /// The keyframe stepped back from, by its offset, and its model:
    /// copying a model is several times cheaper than reading and decoding
    /// it.
    keyframe: Option<(u64, Model)>,
    /// A copy of the model a little before the event stepped back to, with
    /// the playhead and keyframe there.
    anchor: Option<(Model, u64, Option<u64>)>,
}

/// Why `advance` stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    /// Reached the requested time or index.
    Target,
    /// No more events (yet, for a live recording).
    End,
    /// The callback asked to stop after the event it was shown.
    Callback,
}

impl Player {
    pub fn new(reader: Reader) -> Player {
        let chunks = reader.chunks();
        let playhead = chunks.first().map_or(0, |c| c.t_first);
        let (events, keyframes) = (places(&chunks, ChunkKind::Events), places(&chunks, ChunkKind::Keyframe));
        let model = kept_in(&reader, Model::default());
        Player {
            reader,
            chunks,
            events,
            keyframes,
            model,
            cached: None,
            stepping: None,
            playhead,
            base: None,
            capture: None,
            names: None,
            first_shown: None,
        }
    }

    /// Moves to the end of the recording, and from now on gives the call stacks
    /// of every moment the names that they have there. For a recording that is
    /// complete: its last names are the best it has for a stack, and a stack
    /// without one then gets none.
    pub fn go_to_named_end(&mut self) -> Result<()> {
        self.seek_index(self.total_events())?;
        let names = self.model.heap().stack_table().final_names();
        self.model.name_stacks_from(&names);
        self.names = Some(Arc::new(names));
        Ok(())
    }

    /// The call stacks as the end of the recording names them, if they were
    /// asked for (see [`Player::go_to_named_end`]).
    pub(crate) fn names(&self) -> Option<&StackTable> {
        self.names.as_deref()
    }

    /// Names the model's call stacks as `later` does, those of the live session
    /// that writes this recording: it may know names by now that the moment
    /// shown lacks.
    pub fn name_stacks_from(&mut self, later: &StackTable) {
        self.model.name_stacks_from(later);
    }

    /// `model`, one that a replay starts from, with the names of the end, and with what
    /// the recording's header says of its blocks.
    fn completed(&self, mut model: Model) -> Model {
        if let Some(names) = &self.names {
            model.name_stacks_from(names);
        }
        kept_in(&self.reader, model)
    }

    /// The model of keyframe `k`.
    fn read_keyframe(&mut self, k: &ChunkMeta) -> Result<Model> {
        let model = self.reader.read_keyframe(k)?;
        Ok(self.completed(model))
    }

    pub fn reader(&self) -> &Reader {
        &self.reader
    }

    /// Picks up chunks a live writer has added since the last call.
    pub fn refresh(&mut self) {
        self.chunks = self.reader.chunks();
        self.events = places(&self.chunks, ChunkKind::Events);
        self.keyframes = places(&self.chunks, ChunkKind::Keyframe);
    }

    pub fn model(&self) -> &Model {
        &self.model
    }

    pub fn position(&self) -> u64 {
        self.model.events_applied()
    }

    pub fn playhead(&self) -> u64 {
        self.playhead
    }

    fn event_chunks(&self) -> impl DoubleEndedIterator<Item = &ChunkMeta> {
        self.events.iter().map(|&i| &self.chunks[i])
    }

    /// A recording of snapshots only: keyframes and no events, moved through
    /// from one keyframe to the next.
    pub fn snapshots_only(&self) -> bool {
        self.event_chunks().next().is_none() && self.chunks.iter().any(|c| c.kind == ChunkKind::Keyframe)
    }

    fn keyframes(&self) -> impl DoubleEndedIterator<Item = &ChunkMeta> {
        self.keyframes.iter().map(|&i| &self.chunks[i])
    }

    /// Total number of events available (for snapshots, seen by the last
    /// one).
    pub fn total_events(&self) -> u64 {
        match self.event_chunks().next_back() {
            Some(c) => c.first_index + c.count as u64,
            None => self.keyframes().map(|k| k.first_index).max().unwrap_or(0),
        }
    }

    /// The keyframe a recording starts with once it gave back its oldest
    /// part (a recording starts with events otherwise).
    fn earliest(&self) -> Option<ChunkMeta> {
        self.chunks.first().filter(|c| c.kind == ChunkKind::Keyframe).copied()
    }

    /// The first position the recording can still show.
    pub fn earliest_index(&self) -> u64 {
        self.earliest().map_or(0, |k| k.first_index)
    }

    /// Time of the first and of the last moment the recording holds.
    pub fn time_range(&self) -> Option<(u64, u64)> {
        let first = match self.earliest() {
            Some(k) => k.t_last,
            None => self.event_chunks().next().map(|c| c.t_first)?,
        };
        let last = self.chunks.iter().filter(|c| c.kind != ChunkKind::Index).map(|c| c.t_last).max()?;
        Some((first, last))
    }

    /// How many captures of memory contents the recording holds, and the
    /// bytes of their chunks before compression: a recording that holds
    /// contents says so when it is opened.
    pub fn contents_held(&self) -> (usize, u64) {
        let chunks = self.chunks.iter().filter(|c| c.kind == ChunkKind::Contents);
        chunks.fold((0, 0), |(n, bytes), c| (n + 1, bytes + c.raw_len as u64))
    }

    /// The capture of memory contents taken at `ts`, with its bytes, read
    /// from its chunk; `None` if the recording no longer holds it (a
    /// rewind buffer gives back its oldest part). The model's captures say
    /// which exist and when.
    pub fn capture(&mut self, ts: u64) -> Result<Option<Arc<Capture>>> {
        let found =
            |chunks: &[ChunkMeta]| chunks.iter().find(|c| c.kind == ChunkKind::Contents && c.t_first == ts).copied();
        let meta = match found(&self.chunks) {
            Some(meta) => meta,
            None => {
                self.refresh();
                match found(&self.chunks) {
                    Some(meta) => meta,
                    None => return Ok(None),
                }
            }
        };
        if let Some((at, capture)) = &self.capture
            && *at == meta.offset
        {
            return Ok(Some(capture.clone()));
        }
        let capture = match self.reader.read_contents(&meta) {
            Ok(c) => Arc::new(c),
            // Given back by a live recording since the list was taken.
            Err(_) if !self.reader.chunks().iter().any(|c| c.offset == meta.offset) => return Ok(None),
            Err(e) => return Err(e),
        };
        self.capture = Some((meta.offset, capture.clone()));
        Ok(Some(capture))
    }

    /// The event at recording index `index`, if it exists.
    fn event_at(&mut self, index: u64) -> Result<Option<Event>> {
        Ok(self.event_ref(index)?.cloned())
    }

    /// As [`Player::event_at`], without a copy of the event.
    fn event_ref(&mut self, index: u64) -> Result<Option<&Event>> {
        self.load(index)?;
        let Some((_, first, events)) = &self.cached else { return Ok(None) };
        Ok(index.checked_sub(*first).and_then(|i| events.get(i as usize)))
    }

    /// Reads the chunk with the event at recording index `index`, unless it is
    /// the one read last. Without such a chunk, nothing changes.
    fn load(&mut self, index: u64) -> Result<()> {
        // Events are read in order: most come from the chunk read last.
        if let Some((_, first, events)) = &self.cached
            && index >= *first
            && index < first + events.len() as u64
        {
            return Ok(());
        }
        // The chunks of events are in the order of their events: the last
        // that starts at or before `index` is the only one that can hold it.
        let i = self.events.partition_point(|&k| self.chunks[k].first_index <= index);
        let found = i.checked_sub(1).map(|i| self.chunks[self.events[i]]);
        let Some(meta) = found.filter(|c| index < c.first_index + c.count as u64) else { return Ok(()) };
        let events = match self.reader.read_events(&meta) {
            Ok(events) => events,
            // A live recording may have given the chunk back since the
            // list was taken: it is gone, not damaged.
            Err(e) => {
                self.refresh();
                if self.chunks.iter().any(|c| c.offset == meta.offset) {
                    return Err(e);
                }
                return Ok(());
            }
        };
        if events.len() != meta.count as usize {
            bail!("chunk at {} holds {} events instead of {}", meta.offset, events.len(), meta.count);
        }
        self.cached = Some((meta.offset, meta.first_index, events));
        Ok(())
    }

    /// The best keyframe to start from for reaching a position or time:
    /// the last one at or before the target, if it is ahead of where we are
    /// (or if we must go backward anyway).
    fn restart_from(&mut self, keyframe: Option<ChunkMeta>, going_back: bool) -> Result<()> {
        match keyframe {
            Some(k) if going_back || k.first_index > self.position() || self.starts_at(&k) => {
                self.model = self.read_keyframe(&k)?;
                self.playhead = k.t_last;
                self.base = Some(k.offset);
            }
            None if going_back => match self.earliest() {
                Some(k) => {
                    self.model = self.read_keyframe(&k)?;
                    self.playhead = k.t_last;
                    self.base = Some(k.offset);
                }
                None => {
                    self.model = self.completed(Model::default());
                    self.playhead = self.time_range().map_or(0, |(t, _)| t);
                    self.base = None;
                }
            },
            _ => {}
        }
        Ok(())
    }

    /// Whether the recording starts with keyframe `k`, at the position the
    /// model stands at, and the model was loaded neither from it nor from a
    /// later one at that position: the empty model a player starts with is not
    /// where such a recording starts.
    fn starts_at(&self, k: &ChunkMeta) -> bool {
        self.earliest().is_some_and(|e| e.offset == k.offset)
            && k.first_index == self.position()
            && self.base.is_none_or(|from| from < k.offset)
    }

    /// Where events are missing before the position the model stands at, takes
    /// the keyframe made there, if there is one, as the model: it was made
    /// with them, and no later than `until`. Returns whether it did. One that
    /// cannot be read changes nothing: the next will do.
    fn set_right(&mut self, until: u64) -> bool {
        let at = self.position();
        let i = self.keyframes.partition_point(|&k| self.chunks[k].first_index <= at);
        let Some(k) = i.checked_sub(1).map(|i| self.chunks[self.keyframes[i]]) else { return false };
        if k.first_index != at || k.t_last > until || self.base == Some(k.offset) {
            return false;
        }
        let Ok(model) = self.read_keyframe(&k) else { return false };
        self.model = model;
        self.playhead = self.playhead.max(k.t_last);
        self.base = Some(k.offset);
        true
    }

    /// Applies events until `limit` says to stop, and none after `until`.
    /// `on_event` sees the model after each event and can stop the replay
    /// (watch-a-cell uses this).
    fn run(
        &mut self,
        until: u64,
        limit: impl Fn(&Event, u64) -> bool,
        mut before: impl FnMut(&Model, &Event),
        mut on_event: impl FnMut(&Model, &Event) -> bool,
    ) -> Result<Stop> {
        loop {
            // What the model shows was given back meanwhile, or the
            // recording starts with a keyframe the model is not from yet: go
            // on from the earliest moment the recording holds.
            if self.position() < self.earliest_index() || self.earliest().is_some_and(|k| self.starts_at(&k)) {
                self.restart_from(self.earliest(), true)?;
            }
            if self.model.ledger().in_gap().is_some() && self.set_right(until) {
                continue;
            }
            let pos = self.position();
            let Some(ev) = self.event_at(pos)? else {
                if self.position() < self.earliest_index() {
                    continue;
                }
                return Ok(Stop::End);
            };
            if ev.ts_ns > until || limit(&ev, pos) {
                return Ok(Stop::Target);
            }
            self.playhead = self.playhead.max(ev.ts_ns);
            before(&self.model, &ev);
            self.model.apply_ref(&ev);
            if let (Some(names), Body::Stack { id, .. } | Body::StackNames { id, .. }) = (&self.names, &ev.body) {
                self.model.name_stack_from(*id, names);
            }
            if on_event(&self.model, &ev) {
                return Ok(Stop::Callback);
            }
        }
    }

    /// Moves to position `index` (the first `index` events applied).
    pub fn seek_index(&mut self, index: u64) -> Result<()> {
        self.stepping = None;
        let index = index.min(self.total_events()).max(self.earliest_index());
        let keyframe =
            self.chunks.iter().rev().find(|c| c.kind == ChunkKind::Keyframe && c.first_index <= index).copied();
        self.restart_from(keyframe, index < self.position())?;
        self.run(u64::MAX, |_, pos| pos >= index, |_, _| {}, |_, _| false)?;
        Ok(())
    }

    /// Moves to time `t`: every event at or before `t` applied, none after.
    pub fn seek_time(&mut self, t: u64) -> Result<()> {
        self.stepping = None;
        let t = t.max(self.earliest().map_or(0, |k| k.t_last));
        let keyframe = self.chunks.iter().rev().find(|c| c.kind == ChunkKind::Keyframe && c.t_last <= t).copied();
        let going_back = t < self.playhead;
        self.restart_from(keyframe, going_back)?;
        self.run(t, |_, _| false, |_, _| {}, |_, _| false)?;
        self.playhead = t;
        Ok(())
    }

    /// Moves to the start of the window `(t, …]`, as [`Player::seek_time`] does. A
    /// window that starts before the recording also holds the events of its first
    /// moment: in the recording of a child, some can have the same time as the
    /// snapshot that it begins with.
    pub fn seek_window(&mut self, t: u64) -> Result<()> {
        match self.time_range() {
            Some((first, _)) if t < first => self.seek_index(0),
            _ => self.seek_time(t),
        }
    }

    /// Plays forward up to time `t`, calling `on_event` after each event;
    /// stops early if it returns true.
    pub fn advance_to(&mut self, t: u64, on_event: impl FnMut(&Model, &Event) -> bool) -> Result<Stop> {
        self.advance_to_with(t, |_, _| {}, on_event)
    }

    /// [`Player::advance_to`], with `before` shown each event and the model
    /// it is about to be applied to (the map's flashes need the size of a
    /// block that is freed).
    pub fn advance_to_with(
        &mut self,
        t: u64,
        before: impl FnMut(&Model, &Event),
        on_event: impl FnMut(&Model, &Event) -> bool,
    ) -> Result<Stop> {
        self.stepping = None;
        let stop = self.run(t, |_, _| false, before, on_event)?;
        if stop == Stop::Target {
            self.playhead = self.playhead.max(t);
        }
        Ok(stop)
    }

    /// Where to look at the model next, after `t`, for who looks at it every
    /// `step_ns` up to `last`: the first such moment by which another event has
    /// happened, or `last`. The model does not change before, and a recording
    /// can be quiet for days; the times in a file made by hand can lie
    /// centuries apart.
    pub fn next_step(&mut self, t: u64, step_ns: u64, last: u64) -> Result<u64> {
        let Some(next) = self.event_at(self.position().max(self.earliest_index()))? else { return Ok(last) };
        let steps = next.ts_ns.saturating_sub(t).div_ceil(step_ns).max(1);
        Ok(t.saturating_add(steps.saturating_mul(step_ns)).min(last))
    }

    /// Applies exactly one more event (for snapshots, moves to the next
    /// one). Returns false at the end.
    pub fn step_forward(&mut self) -> Result<bool> {
        self.stepping = None;
        if self.snapshots_only() {
            let Some(k) = self.keyframes().find(|k| k.first_index > self.position()).copied() else {
                return Ok(false);
            };
            self.restart_from(Some(k), true)?;
            return Ok(true);
        }
        let target = self.position() + 1;
        if target > self.total_events() {
            return Ok(false);
        }
        self.run(u64::MAX, |_, pos| pos >= target, |_, _| {}, |_, _| false)?;
        Ok(true)
    }

    /// Undoes the last applied event, by replaying up to the one before
    /// (for snapshots, moves to the one before). The first step back
    /// replays from the keyframe before, and keeps a copy of the model
    /// [`ANCHOR_SPAN`] / 2 events before the new position, and of the
    /// keyframe's; the next steps back replay from that copy, at most
    /// [`ANCHOR_SPAN`] events, instead of from the keyframe, which can be
    /// 50 000 events back. Any other move drops the copies.
    pub fn step_back(&mut self) -> Result<bool> {
        if self.snapshots_only() {
            self.stepping = None;
            let Some(k) = self.keyframes().rev().find(|k| k.first_index < self.position()).copied() else {
                return Ok(false);
            };
            self.restart_from(Some(k), true)?;
            return Ok(true);
        }
        if self.position() <= self.earliest_index() {
            return Ok(false);
        }
        self.step_back_to(self.position() - 1)?;
        Ok(true)
    }

    /// Moves back to position `target`, keeping copies of the model for the
    /// next steps back (see [`Player::step_back`]).
    fn step_back_to(&mut self, target: u64) -> Result<()> {
        let mut stepping = self.stepping.take().unwrap_or_default();
        let anchor = stepping.anchor.as_ref().filter(|(m, _, _)| {
            let at = m.events_applied();
            at <= target && target - at <= ANCHOR_SPAN && at >= self.earliest_index()
        });
        if let Some((model, playhead, base)) = anchor {
            self.model = model.clone();
            (self.playhead, self.base) = (*playhead, *base);
        } else {
            let keyframe = self
                .chunks
                .iter()
                .rev()
                .find(|c| c.kind == ChunkKind::Keyframe && c.first_index <= target)
                .copied()
                .filter(|k| k.first_index >= self.earliest_index());
            match keyframe {
                Some(k) => {
                    self.model = match &stepping.keyframe {
                        Some((at, model)) if *at == k.offset => model.clone(),
                        _ => {
                            let model = self.read_keyframe(&k)?;
                            stepping.keyframe = Some((k.offset, model.clone()));
                            model
                        }
                    };
                    (self.playhead, self.base) = (k.t_last, Some(k.offset));
                }
                None => self.restart_from(None, true)?,
            }
            let at = target.saturating_sub(ANCHOR_SPAN / 2);
            if at > self.position() {
                self.run(u64::MAX, |_, pos| pos >= at, |_, _| {}, |_, _| false)?;
            }
            stepping.anchor = Some((self.model.clone(), self.playhead, self.base));
        }
        self.run(u64::MAX, |_, pos| pos >= target, |_, _| {}, |_, _| false)?;
        self.playhead = match target.checked_sub(1) {
            Some(i) => self.event_at(i)?.map_or(self.playhead, |e| e.ts_ns),
            None => self.time_range().map_or(0, |(t, _)| t),
        };
        self.stepping = Some(stepping);
        Ok(())
    }

    /// The index of the first event from index `from` on that is `wanted`, and
    /// the event. The model stays where it is.
    pub fn next_where(&mut self, from: u64, wanted: impl Fn(&Event) -> bool) -> Result<Option<(u64, Event)>> {
        let mut at = from.max(self.earliest_index());
        while let Some(e) = self.event_ref(at)? {
            if wanted(e) {
                return Ok(Some((at, e.clone())));
            }
            at += 1;
        }
        Ok(None)
    }

    /// The index of the last event before index `until`, but not before `from`,
    /// that is `wanted`, and the event. The model stays where it is.
    pub fn last_where(
        &mut self,
        from: u64,
        until: u64,
        wanted: impl Fn(&Event) -> bool,
    ) -> Result<Option<(u64, Event)>> {
        let from = from.max(self.earliest_index());
        for at in (from..until).rev() {
            match self.event_ref(at)? {
                Some(e) if wanted(e) => return Ok(Some((at, e.clone()))),
                Some(_) => {}
                None => return Ok(None),
            }
        }
        Ok(None)
    }

    /// Moves to position `target` in a step, which the next step may go on from:
    /// back as [`Player::step_back`] does, or forward.
    pub fn step_to(&mut self, target: u64) -> Result<()> {
        if target == self.position() {
            return Ok(());
        }
        if target < self.position() {
            return self.step_back_to(target.max(self.earliest_index()));
        }
        self.stepping = None;
        self.run(u64::MAX, |_, pos| pos >= target, |_, _| {}, |_, _| false)?;
        Ok(())
    }

    /// Which snapshot is shown and how many there are, in a recording of
    /// snapshots only.
    pub fn snapshot(&self) -> Option<(usize, usize)> {
        let at = self.keyframes().position(|k| Some(k.offset) == self.base).filter(|_| self.snapshots_only())?;
        Some((at + 1, self.keyframes.len()))
    }

    /// The first position that shows the program's memory. A recording begins a
    /// little before, with the start of the program or of memlive, while memlive
    /// still reads which mappings there are. What one look at them found has one
    /// time, and is shown whole.
    pub fn first_shown(&mut self) -> Result<u64> {
        let earliest = self.earliest_index();
        if let Some(at) = self.first_shown.filter(|at| *at >= earliest) {
            return Ok(at);
        }
        let mut at = earliest;
        // A keyframe holds the mappings.
        if self.earliest().is_none() {
            let Some(begun) = self.event_ref(at)?.map(|e| e.ts_ns) else { return Ok(at) };
            let mut found = None;
            while let Some(e) = self.event_ref(at)? {
                match found {
                    None if e.ts_ns.saturating_sub(begun) > FIRST_LOOK_NS => break,
                    None if matches!(e.body, Body::Map { .. }) => found = Some(e.ts_ns),
                    Some(ts) if e.ts_ns > ts => break,
                    _ => {}
                }
                at += 1;
            }
            if found.is_none() {
                at = earliest;
            }
            // More of them may still come.
            if self.event_ref(at + 1)?.is_none() {
                return Ok(at);
            }
        }
        self.first_shown = Some(at);
        Ok(at)
    }

    /// From a position before [`Player::first_shown`], goes on to that one.
    pub fn skip_blank_start(&mut self) -> Result<()> {
        let first = self.first_shown()?;
        if self.position() < first { self.seek_index(first) } else { Ok(()) }
    }

    /// Decodes keyframes, at most `limit` of them evenly spread, and hands
    /// each model with its time to `f`. Builds the timeline of a recording
    /// of snapshots, which has no events to build it from.
    pub fn for_each_keyframe(&mut self, limit: usize, mut f: impl FnMut(u64, &Model)) -> Result<()> {
        let keyframes: Vec<ChunkMeta> = self.keyframes().copied().collect();
        let step = keyframes.len().div_ceil(limit.max(1)).max(1);
        for k in keyframes.iter().step_by(step) {
            f(k.t_last, &self.read_keyframe(k)?);
        }
        Ok(())
    }

    /// Calls `on_event` with each event after the position, in order, up to
    /// time `t`, without applying it: the model stays where it is. For
    /// exports, which need a window's events but not the model after each.
    /// Stops early if `on_event` returns true.
    pub fn read_ahead(&mut self, t: u64, mut on_event: impl FnMut(&Event) -> bool) -> Result<Stop> {
        let mut index = self.position();
        loop {
            let i = self.events.partition_point(|&k| self.chunks[k].first_index <= index);
            let found = i.checked_sub(1).map(|i| self.chunks[self.events[i]]);
            let Some(meta) = found.filter(|c| index < c.first_index + c.count as u64) else { return Ok(Stop::End) };
            let events = self.reader.read_events(&meta)?;
            if events.len() != meta.count as usize {
                bail!("chunk at {} holds {} events instead of {}", meta.offset, events.len(), meta.count);
            }
            for e in &events[(index - meta.first_index) as usize..] {
                if e.ts_ns > t {
                    return Ok(Stop::Target);
                }
                if on_event(e) {
                    return Ok(Stop::Callback);
                }
            }
            index = meta.first_index + meta.count as u64;
        }
    }

    /// Decodes every event chunk once and hands each event to `f`. Used to
    /// build the timeline of a whole recording.
    pub fn for_each_event(&mut self, mut f: impl FnMut(&Event)) -> Result<()> {
        let metas: Vec<ChunkMeta> = self.event_chunks().copied().collect();
        for meta in metas {
            match self.reader.read_events(&meta) {
                Ok(events) => events.iter().for_each(&mut f),
                // Given back by a live recording since the list was taken.
                Err(_) if !self.reader.chunks().iter().any(|c| c.offset == meta.offset) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

/// `model`, told which blocks the recording keeps, unless it keeps all: only the
/// header says it.
fn kept_in(reader: &Reader, mut model: Model) -> Model {
    if let Some(kept) = &reader.header().filter {
        model.keep_only(kept.as_str().into());
    }
    model
}

/// Where the chunks of `kind` are among `chunks`.
fn places(chunks: &[ChunkMeta], kind: ChunkKind) -> Vec<usize> {
    chunks.iter().enumerate().filter(|(_, c)| c.kind == kind).map(|(i, _)| i).collect()
}
