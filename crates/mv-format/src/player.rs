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

use std::sync::Arc;

use anyhow::{Result, bail};
use mv_core::contents::Capture;
use mv_core::{Event, Model};

use crate::file::{ChunkKind, ChunkMeta, Reader};

pub struct Player {
    reader: Reader,
    chunks: Vec<ChunkMeta>,
    model: Model,
    /// Decoded events of the chunk read last: (its offset, events).
    cached: Option<(u64, Vec<Event>)>,
    /// Time the view stands at: the last applied event, or a seek target
    /// between two events.
    playhead: u64,
    /// The keyframe the model was loaded from, by its offset in the file;
    /// `None` for the empty model a recording without one starts from.
    base: Option<u64>,
    /// The capture of memory contents read last, by the offset of its
    /// chunk: the hex view reads the same one frame after frame.
    capture: Option<(u64, Arc<Capture>)>,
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
        Player { reader, chunks, model: Model::default(), cached: None, playhead, base: None, capture: None }
    }

    pub fn reader(&self) -> &Reader {
        &self.reader
    }

    /// Picks up chunks a live writer has added since the last call.
    pub fn refresh(&mut self) {
        self.chunks = self.reader.chunks();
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

    fn event_chunks(&self) -> impl Iterator<Item = (usize, &ChunkMeta)> {
        self.chunks.iter().enumerate().filter(|(_, c)| c.kind == ChunkKind::Events)
    }

    /// A recording of snapshots only: keyframes and no events, moved through
    /// from one keyframe to the next.
    pub fn snapshots_only(&self) -> bool {
        self.event_chunks().next().is_none() && self.chunks.iter().any(|c| c.kind == ChunkKind::Keyframe)
    }

    fn keyframes(&self) -> impl DoubleEndedIterator<Item = &ChunkMeta> {
        self.chunks.iter().filter(|c| c.kind == ChunkKind::Keyframe)
    }

    /// Total number of events available (for snapshots, seen by the last
    /// one).
    pub fn total_events(&self) -> u64 {
        match self.event_chunks().last() {
            Some((_, c)) => c.first_index + c.count as u64,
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
            None => self.event_chunks().next().map(|(_, c)| c.t_first)?,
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
        let found = self.event_chunks().find(|(_, c)| index >= c.first_index && index < c.first_index + c.count as u64);
        let Some(meta) = found.map(|(_, c)| *c) else { return Ok(None) };
        if self.cached.as_ref().is_none_or(|(at, _)| *at != meta.offset) {
            let events = match self.reader.read_events(&meta) {
                Ok(events) => events,
                // A live recording may have given the chunk back since the
                // list was taken: it is gone, not damaged.
                Err(e) => {
                    self.refresh();
                    if self.chunks.iter().any(|c| c.offset == meta.offset) {
                        return Err(e);
                    }
                    return Ok(None);
                }
            };
            if events.len() != meta.count as usize {
                bail!("chunk at {} holds {} events instead of {}", meta.offset, events.len(), meta.count);
            }
            self.cached = Some((meta.offset, events));
        }
        let (_, events) = self.cached.as_ref().expect("just cached");
        Ok(events.get((index - meta.first_index) as usize).cloned())
    }

    /// The best keyframe to start from for reaching a position or time:
    /// the last one at or before the target, if it is ahead of where we are
    /// (or if we must go backward anyway).
    fn restart_from(&mut self, keyframe: Option<ChunkMeta>, going_back: bool) -> Result<()> {
        match keyframe {
            Some(k) if going_back || k.first_index > self.position() || self.starts_at(&k) => {
                self.model = self.reader.read_keyframe(&k)?;
                self.playhead = k.t_last;
                self.base = Some(k.offset);
            }
            None if going_back => match self.earliest() {
                Some(k) => {
                    self.model = self.reader.read_keyframe(&k)?;
                    self.playhead = k.t_last;
                    self.base = Some(k.offset);
                }
                None => {
                    self.model = Model::default();
                    self.playhead = self.time_range().map_or(0, |(t, _)| t);
                    self.base = None;
                }
            },
            _ => {}
        }
        Ok(())
    }

    /// Whether the recording starts with keyframe `k`, at the position the
    /// model stands at, and the model was not loaded from it: the empty
    /// model a player starts with is not where such a recording starts.
    fn starts_at(&self, k: &ChunkMeta) -> bool {
        self.earliest().is_some_and(|e| e.offset == k.offset)
            && k.first_index == self.position()
            && self.base != Some(k.offset)
    }

    /// Applies events until `limit` says to stop. `on_event` sees the model
    /// after each event and can stop the replay (watch-a-cell uses this).
    fn run(
        &mut self,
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
            let pos = self.position();
            let Some(ev) = self.event_at(pos)? else {
                if self.position() < self.earliest_index() {
                    continue;
                }
                return Ok(Stop::End);
            };
            if limit(&ev, pos) {
                return Ok(Stop::Target);
            }
            self.playhead = self.playhead.max(ev.ts_ns);
            before(&self.model, &ev);
            self.model.apply(ev.clone());
            if on_event(&self.model, &ev) {
                return Ok(Stop::Callback);
            }
        }
    }

    /// Moves to position `index` (the first `index` events applied).
    pub fn seek_index(&mut self, index: u64) -> Result<()> {
        let index = index.min(self.total_events()).max(self.earliest_index());
        let keyframe =
            self.chunks.iter().rev().find(|c| c.kind == ChunkKind::Keyframe && c.first_index <= index).copied();
        self.restart_from(keyframe, index < self.position())?;
        self.run(|_, pos| pos >= index, |_, _| {}, |_, _| false)?;
        Ok(())
    }

    /// Moves to time `t`: every event at or before `t` applied, none after.
    pub fn seek_time(&mut self, t: u64) -> Result<()> {
        let t = t.max(self.earliest().map_or(0, |k| k.t_last));
        let keyframe = self.chunks.iter().rev().find(|c| c.kind == ChunkKind::Keyframe && c.t_last <= t).copied();
        let going_back = t < self.playhead;
        self.restart_from(keyframe, going_back)?;
        self.run(|ev, _| ev.ts_ns > t, |_, _| {}, |_, _| false)?;
        self.playhead = t;
        Ok(())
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
        let stop = self.run(|ev, _| ev.ts_ns > t, before, on_event)?;
        if stop == Stop::Target {
            self.playhead = self.playhead.max(t);
        }
        Ok(stop)
    }

    /// Applies exactly one more event (for snapshots, moves to the next
    /// one). Returns false at the end.
    pub fn step_forward(&mut self) -> Result<bool> {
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
        self.run(|_, pos| pos >= target, |_, _| {}, |_, _| false)?;
        Ok(true)
    }

    /// Undoes the last applied event (by replaying up to the one before;
    /// for snapshots, moves to the one before).
    pub fn step_back(&mut self) -> Result<bool> {
        if self.snapshots_only() {
            let Some(k) = self.keyframes().rev().find(|k| k.first_index < self.position()).copied() else {
                return Ok(false);
            };
            self.restart_from(Some(k), true)?;
            return Ok(true);
        }
        if self.position() <= self.earliest_index() {
            return Ok(false);
        }
        let Some(target) = self.position().checked_sub(1) else { return Ok(false) };
        self.seek_index(target)?;
        self.playhead = match target.checked_sub(1) {
            Some(i) => self.event_at(i)?.map_or(self.playhead, |e| e.ts_ns),
            None => self.time_range().map_or(0, |(t, _)| t),
        };
        Ok(true)
    }

    /// Decodes keyframes, at most `limit` of them evenly spread, and hands
    /// each model with its time to `f`. Builds the timeline of a recording
    /// of snapshots, which has no events to build it from.
    pub fn for_each_keyframe(&mut self, limit: usize, mut f: impl FnMut(u64, &Model)) -> Result<()> {
        let keyframes: Vec<ChunkMeta> = self.keyframes().copied().collect();
        let step = keyframes.len().div_ceil(limit.max(1)).max(1);
        for k in keyframes.iter().step_by(step) {
            f(k.t_last, &self.reader.read_keyframe(k)?);
        }
        Ok(())
    }

    /// Decodes every event chunk once and hands each event to `f`. Used to
    /// build the timeline of a whole recording.
    pub fn for_each_event(&mut self, mut f: impl FnMut(&Event)) -> Result<()> {
        let metas: Vec<ChunkMeta> = self.event_chunks().map(|(_, c)| *c).collect();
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
