//! The contents that `X` saved, as the memory of a moment of the recording: of
//! each address the latest copy by then, as the hex view shows it.

use std::sync::Arc;

use mlv_core::contents::{Capture, PageCopy};
use mlv_core::pages::PAGE_SIZE;
use mlv_core::search::{LeftOut, Memory, Refused};
use mlv_format::Player;

use crate::app::parts_shown;

/// So many copies are held at once. Each has 64 MiB at most.
const COPIES: usize = 4;

/// A part of a copy that no later one covers.
struct Part {
    start: u64,
    end: u64,
    /// When the copy was made, and what it has, without its bytes.
    ts: u64,
    described: Arc<Capture>,
}

pub(crate) struct Saved {
    player: Player,
    /// In address order.
    parts: Vec<Part>,
    /// The copies used last, the latest at the end, without those whose bytes the
    /// recording has given back.
    copies: Vec<(u64, Option<Arc<Capture>>)>,
    /// The copy that the part looked at last lies in: what it has, and its bytes.
    here: Option<(Arc<Capture>, Option<Arc<Capture>>)>,
}

impl Saved {
    /// What `captures` tell of, which come in the order of their times, read by
    /// `player`.
    pub(crate) fn new(player: Player, captures: &[(u64, Arc<Capture>)]) -> Saved {
        let mut parts = Vec::new();
        for (ts, described, shown) in parts_shown(captures) {
            let part = |(start, end)| Part { start, end, ts, described: described.clone() };
            parts.extend(shown.within(described.start, described.end).map(part));
        }
        parts.sort_unstable_by_key(|part| part.start);
        Saved { player, parts, copies: Vec::new(), here: None }
    }

    /// The copy made at `ts`, unless the recording no longer has it.
    fn copy(&mut self, ts: u64) -> Result<Option<Arc<Capture>>, String> {
        let copy = match self.copies.iter().position(|(at, _)| *at == ts) {
            Some(i) => self.copies.remove(i).1,
            None => self.player.capture(ts).map_err(|e| format!("could not read the saved contents: {e:#}"))?,
        };
        if self.copies.len() == COPIES {
            self.copies.remove(0);
        }
        self.copies.push((ts, copy.clone()));
        Ok(copy)
    }
}

impl Memory for Saved {
    fn next_part(&mut self, pos: u64, end: u64, parts: &mut Vec<(u64, u64)>) -> Result<u64, String> {
        self.here = None;
        let i = self.parts.partition_point(|part| part.end <= pos);
        let Some(part) = self.parts.get(i).filter(|part| part.start < end) else { return Ok(end) };
        if part.start > pos {
            return Ok(part.start);
        }
        let (stop, ts, described) = (part.end.min(end), part.ts, part.described.clone());
        let copy = self.copy(ts)?;
        let copied = described.runs.iter().filter(|run| run.state == PageCopy::Copied && copy.is_some());
        // Whole pages, also in a damaged recording.
        let whole = copied.map(|run| {
            let start = run.start.max(pos).next_multiple_of(PAGE_SIZE);
            (start, run.end.min(stop) / PAGE_SIZE * PAGE_SIZE)
        });
        parts.extend(whole.filter(|(start, end)| start < end));
        self.here = Some((described, copy));
        Ok(stop)
    }

    fn left_out(&self, start: u64, end: u64) -> LeftOut {
        let mut left = LeftOut::default();
        let Some((described, copy)) = &self.here else {
            left.unknown = end - start;
            return left;
        };
        for run in &described.runs {
            let bytes = run.end.min(end).saturating_sub(run.start.max(start));
            match run.state {
                PageCopy::Copied if copy.is_none() => left.unknown += bytes,
                PageCopy::Swapped => left.swapped += bytes,
                PageCopy::Unreadable => left.unreadable += bytes,
                PageCopy::Copied | PageCopy::NotInRam => {}
            }
        }
        left
    }

    fn read(&self, at: u64, buf: &mut [u8]) -> Result<usize, Refused> {
        let Some((_, Some(copy))) = &self.here else { return Err(Refused::Page) };
        let run = copy.run_at(at).filter(|run| run.state == PageCopy::Copied).ok_or(Refused::Page)?;
        let from = (run.offset + (at - run.start)) as usize;
        let len = buf.len().min((run.end - at) as usize);
        let bytes = copy.bytes.get(from..from + len).ok_or(Refused::Page)?;
        buf[..len].copy_from_slice(bytes);
        Ok(len)
    }
}
