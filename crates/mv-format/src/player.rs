//! Replaying a recording: the model as it was at any point in time.
//!
//! A position in a recording is a number of events: position `n` means the
//! first `n` events have been applied. Moving forward applies the next
//! events. Moving backward, or far forward, loads the nearest keyframe at or
//! before the target (a complete model written every few seconds) and
//! applies the events from there. That makes every seek cost at most a few
//! seconds' worth of events, and the result is exactly the model the live
//! session had, because it is built by the same code from the same events.

use anyhow::{Result, bail};
use mv_core::{Event, Model};

use crate::file::{ChunkKind, ChunkMeta, Reader};

pub struct Player {
    reader: Reader,
    chunks: Vec<ChunkMeta>,
    model: Model,
    /// Decoded events of the chunk read last: (chunk index in `chunks`, events).
    cached: Option<(usize, Vec<Event>)>,
    /// Time the view stands at: the last applied event, or a seek target
    /// between two events.
    playhead: u64,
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
        Player { reader, chunks, model: Model::default(), cached: None, playhead }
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

    /// Total number of events available.
    pub fn total_events(&self) -> u64 {
        self.event_chunks().last().map_or(0, |(_, c)| c.first_index + c.count as u64)
    }

    /// Time of the first and of the last recorded event.
    pub fn time_range(&self) -> Option<(u64, u64)> {
        let first = self.event_chunks().next().map(|(_, c)| c.t_first)?;
        let last = self.event_chunks().map(|(_, c)| c.t_last).max()?;
        Some((first, last))
    }

    /// The event at recording index `index`, if it exists.
    fn event_at(&mut self, index: u64) -> Result<Option<Event>> {
        let found = self.event_chunks().find(|(_, c)| index >= c.first_index && index < c.first_index + c.count as u64);
        let Some((ci, meta)) = found.map(|(i, c)| (i, *c)) else { return Ok(None) };
        if self.cached.as_ref().is_none_or(|(i, _)| *i != ci) {
            let events = self.reader.read_events(&meta)?;
            if events.len() != meta.count as usize {
                bail!("chunk at {} holds {} events instead of {}", meta.offset, events.len(), meta.count);
            }
            self.cached = Some((ci, events));
        }
        let (_, events) = self.cached.as_ref().expect("just cached");
        Ok(events.get((index - meta.first_index) as usize).cloned())
    }

    /// The best keyframe to start from for reaching a position or time:
    /// the last one at or before the target, if it is ahead of where we are
    /// (or if we must go backward anyway).
    fn restart_from(&mut self, keyframe: Option<ChunkMeta>, going_back: bool) -> Result<()> {
        match keyframe {
            Some(k) if going_back || k.first_index > self.position() => {
                self.model = self.reader.read_keyframe(&k)?;
                self.playhead = k.t_last;
            }
            None if going_back => {
                self.model = Model::default();
                self.playhead = self.time_range().map_or(0, |(t, _)| t);
            }
            _ => {}
        }
        Ok(())
    }

    /// Applies events until `limit` says to stop. `on_event` sees the model
    /// after each event and can stop the replay (watch-a-cell uses this).
    fn run(
        &mut self,
        limit: impl Fn(&Event, u64) -> bool,
        mut on_event: impl FnMut(&Model, &Event) -> bool,
    ) -> Result<Stop> {
        loop {
            let pos = self.position();
            let Some(ev) = self.event_at(pos)? else { return Ok(Stop::End) };
            if limit(&ev, pos) {
                return Ok(Stop::Target);
            }
            self.playhead = self.playhead.max(ev.ts_ns);
            self.model.apply(ev.clone());
            if on_event(&self.model, &ev) {
                return Ok(Stop::Callback);
            }
        }
    }

    /// Moves to position `index` (the first `index` events applied).
    pub fn seek_index(&mut self, index: u64) -> Result<()> {
        let index = index.min(self.total_events());
        let keyframe =
            self.chunks.iter().rev().find(|c| c.kind == ChunkKind::Keyframe && c.first_index <= index).copied();
        self.restart_from(keyframe, index < self.position())?;
        self.run(|_, pos| pos >= index, |_, _| false)?;
        Ok(())
    }

    /// Moves to time `t`: every event at or before `t` applied, none after.
    pub fn seek_time(&mut self, t: u64) -> Result<()> {
        let keyframe = self.chunks.iter().rev().find(|c| c.kind == ChunkKind::Keyframe && c.t_last <= t).copied();
        let going_back = t < self.playhead;
        self.restart_from(keyframe, going_back)?;
        self.run(|ev, _| ev.ts_ns > t, |_, _| false)?;
        self.playhead = t;
        Ok(())
    }

    /// Plays forward up to time `t`, calling `on_event` after each event;
    /// stops early if it returns true.
    pub fn advance_to(&mut self, t: u64, on_event: impl FnMut(&Model, &Event) -> bool) -> Result<Stop> {
        let stop = self.run(|ev, _| ev.ts_ns > t, on_event)?;
        if stop == Stop::Target {
            self.playhead = self.playhead.max(t);
        }
        Ok(stop)
    }

    /// Applies exactly one more event. Returns false at the end.
    pub fn step_forward(&mut self) -> Result<bool> {
        let target = self.position() + 1;
        if target > self.total_events() {
            return Ok(false);
        }
        self.run(|_, pos| pos >= target, |_, _| false)?;
        Ok(true)
    }

    /// Undoes the last applied event (by replaying up to the one before).
    pub fn step_back(&mut self) -> Result<bool> {
        let Some(target) = self.position().checked_sub(1) else { return Ok(false) };
        self.seek_index(target)?;
        self.playhead = match target.checked_sub(1) {
            Some(i) => self.event_at(i)?.map_or(self.playhead, |e| e.ts_ns),
            None => self.time_range().map_or(0, |(t, _)| t),
        };
        Ok(true)
    }

    /// Decodes every event chunk once and hands each event to `f`. Used to
    /// build the timeline of a whole recording.
    pub fn for_each_event(&mut self, mut f: impl FnMut(&Event)) -> Result<()> {
        let metas: Vec<ChunkMeta> = self.event_chunks().map(|(_, c)| *c).collect();
        for meta in metas {
            for e in self.reader.read_events(&meta)? {
                f(&e);
            }
        }
        Ok(())
    }
}
