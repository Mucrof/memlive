//! Memory contents kept in a recording.
//!
//! Contents are never recorded unless the user asks: `X` copies a range of the
//! program's memory, at a mark, while the program's threads are stopped, so
//! that the copy is one moment of the program. Only pages in RAM are copied,
//! since reading any other page would bring it in; the others are kept as what
//! they were. A [`Capture`] describes the range page by page and holds the
//! bytes of the pages it copied.
//!
//! A recording keeps the bytes in a chunk of their own and puts only the
//! capture's description (the same struct without its bytes) in the stream
//! of events, so that replaying events never decodes them. The model keeps
//! the descriptions (see `Model::captures`); the player reads the bytes
//! back when the hex view shows them.

use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::pages::PAGE_SIZE;

/// The most bytes one capture copies: a capture travels as one event, one
/// message between the collector and a viewer in another process (whose
/// frames stop at 256 MiB), and one chunk of a recording.
pub const MAX_CAPTURE_BYTES: u64 = 64 << 20;

/// How a warning that a capture failed starts, so that the interface
/// knows the mark it asked for will not come.
pub const NOT_KEPT: &str = "contents not saved";

/// What to copy, as the interface asks the collectors for it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureRequest {
    pub start: u64,
    pub end: u64,
    /// The mark the copy is taken at.
    pub label: Arc<str>,
}

impl CaptureRequest {
    /// The warning that this copy failed, `why`: what the copier says, and
    /// what serve knows it by, to tell the viewer that asked for it alone.
    pub fn not_kept(&self, why: impl std::fmt::Display) -> String {
        format!("{NOT_KEPT} at {} ({:#x}-{:#x}): {why}", self.label, self.start, self.end)
    }
}

/// What a capture found at a page of its range that was mapped.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PageCopy {
    /// In RAM, and copied.
    Copied,
    /// Mapped, but not in RAM: never touched, or given back. Not read,
    /// since reading it would bring it in.
    NotInRam,
    /// Written out to swap. Not read, since reading it would swap it in.
    Swapped,
    /// The kernel would not read it: a guard page, or memory the program
    /// itself has no access to.
    Unreadable,
}

impl PageCopy {
    /// What the page was, for the hex view: "not in RAM at mark 3".
    pub fn describe(self) -> &'static str {
        match self {
            PageCopy::Copied => "copied",
            PageCopy::NotInRam => "not in RAM",
            PageCopy::Swapped => "swapped out",
            PageCopy::Unreadable => "unreadable (a guard page, or no access)",
        }
    }
}

/// Consecutive pages `[start, end)` a capture found in the same state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureRun {
    pub start: u64,
    pub end: u64,
    pub state: PageCopy,
    /// For copied pages: where their bytes start in [`Capture::bytes`].
    pub offset: u64,
}

/// The contents of `[start, end)` at one moment: the event's time, when the
/// program's threads were stopped.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capture {
    /// The range asked for, page-aligned.
    pub start: u64,
    pub end: u64,
    /// The mark it was taken at.
    pub label: Arc<str>,
    /// The mapped pages of the range, in runs sorted by address. Parts of
    /// the range that were not mapped are in no run.
    pub runs: Vec<CaptureRun>,
    /// The bytes of the copied pages, run after run. Empty in a
    /// description (see [`Capture::description`]).
    #[serde(with = "as_bytes")]
    pub bytes: Vec<u8>,
    /// How long the program's threads were stopped for the copy.
    pub stopped_ns: u64,
}

/// Why a capture has no bytes for an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Missing {
    /// Outside the range it copied.
    Outside,
    /// Inside the range, but not mapped when it was taken.
    Unmapped,
    /// Mapped, and not copied, for this reason.
    Page(PageCopy),
    /// A description: the bytes are kept elsewhere (in a recording, in a
    /// chunk of their own).
    NotHeld,
}

impl Capture {
    /// A capture of `[start, end)` labelled `label`, to which runs are
    /// added in address order.
    pub fn new(start: u64, end: u64, label: Arc<str>) -> Capture {
        Capture { start, end, label, ..Capture::default() }
    }

    /// Adds the copied pages at `start`, `bytes` long (a whole number of
    /// pages).
    pub fn push_copied(&mut self, start: u64, bytes: &[u8]) {
        let offset = self.bytes.len() as u64;
        self.bytes.extend_from_slice(bytes);
        self.push_run(CaptureRun { start, end: start + bytes.len() as u64, state: PageCopy::Copied, offset });
    }

    /// Adds pages `[start, end)` that were not copied, for `state`.
    pub fn push_missing(&mut self, start: u64, end: u64, state: PageCopy) {
        debug_assert_ne!(state, PageCopy::Copied);
        self.push_run(CaptureRun { start, end, state, offset: 0 });
    }

    fn push_run(&mut self, run: CaptureRun) {
        debug_assert!(self.runs.last().is_none_or(|l| l.end <= run.start), "runs come in address order");
        if run.start >= run.end {
            return;
        }
        match self.runs.last_mut() {
            Some(last)
                if last.end == run.start
                    && last.state == run.state
                    && (run.state != PageCopy::Copied || last.offset + (last.end - last.start) == run.offset) =>
            {
                last.end = run.end
            }
            _ => self.runs.push(run),
        }
    }

    /// The same capture without its bytes, as the stream of a recording
    /// and the model keep it.
    pub fn description(&self) -> Capture {
        Capture {
            start: self.start,
            end: self.end,
            label: self.label.clone(),
            runs: self.runs.clone(),
            bytes: Vec::new(),
            stopped_ns: self.stopped_ns,
        }
    }

    /// Whether a capture read from outside (a recording) holds what
    /// [`Capture::push_copied`] and [`Capture::push_missing`] make: runs in
    /// address order within the range, none empty and none overlapping
    /// another; the bytes of the copied ones one after the other, in their
    /// order; and, unless it is a description, as many bytes as they
    /// copied. The hex view reads the bytes at those places.
    pub fn check(&self) -> Result<(), String> {
        if self.start > self.end {
            return Err(format!("a capture of {:#x}-{:#x}, which ends before it starts", self.start, self.end));
        }
        let (mut pos, mut offset) = (self.start, 0u64);
        for r in &self.runs {
            if r.start < pos || r.start >= r.end || r.end > self.end {
                return Err(format!(
                    "the capture of {:#x}-{:#x} holds a run {:#x}-{:#x} out of place",
                    self.start, self.end, r.start, r.end
                ));
            }
            if r.state == PageCopy::Copied {
                if r.offset != offset {
                    return Err(format!(
                        "the capture of {:#x}-{:#x} keeps the bytes of {:#x} out of place",
                        self.start, self.end, r.start
                    ));
                }
                offset += r.end - r.start;
            }
            pos = r.end;
        }
        if !self.bytes.is_empty() && self.bytes.len() as u64 != offset {
            return Err(format!(
                "the capture of {:#x}-{:#x} holds {} bytes for {offset} copied",
                self.start,
                self.end,
                self.bytes.len()
            ));
        }
        Ok(())
    }

    /// Whether it holds its bytes (a description does not).
    pub fn holds_bytes(&self) -> bool {
        !self.bytes.is_empty() || self.copied() == 0
    }

    /// Whether `addr` lies in the range it was asked to copy.
    pub fn covers(&self, addr: u64) -> bool {
        (self.start..self.end).contains(&addr)
    }

    /// Bytes of the range found in each state (copied, not in RAM, swapped
    /// out, unreadable), and those not mapped.
    pub fn bytes_by_state(&self) -> ([u64; 4], u64) {
        let mut by = [0u64; 4];
        for r in &self.runs {
            by[r.state as usize] += r.end - r.start;
        }
        let mapped: u64 = by.iter().sum();
        (by, (self.end - self.start).saturating_sub(mapped))
    }

    /// Bytes it copied.
    pub fn copied(&self) -> u64 {
        self.bytes_by_state().0[PageCopy::Copied as usize]
    }

    /// The run holding `addr`, if it was mapped.
    pub fn run_at(&self, addr: u64) -> Option<&CaptureRun> {
        let i = self.runs.partition_point(|r| r.end <= addr);
        self.runs.get(i).filter(|r| r.start <= addr)
    }

    /// The `len` bytes at `addr`, which must lie in one page.
    pub fn read(&self, addr: u64, len: u64) -> Result<&[u8], Missing> {
        if !self.covers(addr) {
            return Err(Missing::Outside);
        }
        debug_assert!(addr % PAGE_SIZE + len <= PAGE_SIZE, "one page at a time");
        let run = self.run_at(addr).ok_or(Missing::Unmapped)?;
        if run.state != PageCopy::Copied {
            return Err(Missing::Page(run.state));
        }
        if self.bytes.is_empty() {
            return Err(Missing::NotHeld);
        }
        let from = run.offset + (addr - run.start);
        let to = from + len.min(run.end - addr);
        // A damaged recording must not make the viewer panic.
        self.bytes.get(from as usize..to as usize).ok_or(Missing::Page(PageCopy::Unreadable))
    }
}

/// Bytes as one block in serde formats that have one (postcard writes
/// them with a single copy), rather than as a list of numbers.
mod as_bytes {
    use serde::de::{SeqAccess, Visitor};
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(v)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        struct Bytes;
        impl<'de> Visitor<'de> for Bytes {
            type Value = Vec<u8>;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("bytes")
            }

            fn visit_bytes<E>(self, v: &[u8]) -> Result<Vec<u8>, E> {
                Ok(v.to_vec())
            }

            fn visit_byte_buf<E>(self, v: Vec<u8>) -> Result<Vec<u8>, E> {
                Ok(v)
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<u8>, A::Error> {
                let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(1 << 20));
                while let Some(b) = seq.next_element()? {
                    out.push(b);
                }
                Ok(out)
            }
        }
        d.deserialize_byte_buf(Bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const P: u64 = PAGE_SIZE;

    fn sample() -> Capture {
        // Pages 0x10..0x16 asked for: two copied, one not in RAM, a hole
        // (unmapped), one copied, one swapped.
        let mut c = Capture::new(0x10 * P, 0x16 * P, "mark 1".into());
        let page = |b: u8| vec![b; P as usize];
        c.push_copied(0x10 * P, &[page(1), page(2)].concat());
        c.push_missing(0x12 * P, 0x13 * P, PageCopy::NotInRam);
        c.push_copied(0x14 * P, &page(4));
        c.push_missing(0x15 * P, 0x16 * P, PageCopy::Swapped);
        c
    }

    #[test]
    fn reads_copied_pages_and_says_why_others_are_missing() {
        let c = sample();
        assert_eq!(c.read(0x10 * P + 8, 4), Ok(&[1u8; 4][..]));
        assert_eq!(c.read(0x11 * P, 16), Ok(&[2u8; 16][..]));
        assert_eq!(c.read(0x12 * P, 16), Err(Missing::Page(PageCopy::NotInRam)));
        assert_eq!(c.read(0x13 * P, 16), Err(Missing::Unmapped));
        assert_eq!(c.read(0x14 * P + P - 8, 8), Ok(&[4u8; 8][..]));
        assert_eq!(c.read(0x15 * P, 8), Err(Missing::Page(PageCopy::Swapped)));
        assert_eq!(c.read(0x16 * P, 8), Err(Missing::Outside));
        assert_eq!(c.read(0x0f * P, 8), Err(Missing::Outside));
        let (by, unmapped) = c.bytes_by_state();
        assert_eq!(by, [3 * P, P, P, 0]);
        assert_eq!((unmapped, c.copied()), (P, 3 * P));
    }

    #[test]
    fn neighbouring_runs_of_one_state_merge() {
        let mut c = Capture::new(0, 4 * P, "m".into());
        c.push_copied(0, &vec![0; P as usize]);
        c.push_copied(P, &vec![0; P as usize]);
        c.push_missing(2 * P, 3 * P, PageCopy::NotInRam);
        c.push_missing(3 * P, 4 * P, PageCopy::NotInRam);
        assert_eq!(c.runs.len(), 2);
        assert_eq!((c.runs[0].end, c.runs[1].start, c.runs[1].end), (2 * P, 2 * P, 4 * P));
    }

    #[test]
    fn a_description_keeps_everything_but_the_bytes() {
        let c = sample();
        let d = c.description();
        assert!(c.holds_bytes() && !d.holds_bytes());
        assert_eq!(
            (d.start, d.end, &d.label, &d.runs, d.stopped_ns),
            (c.start, c.end, &c.label, &c.runs, c.stopped_ns)
        );
        assert_eq!(d.read(0x10 * P, 8), Err(Missing::NotHeld));
        assert_eq!(d.read(0x12 * P, 8), Err(Missing::Page(PageCopy::NotInRam)), "it still knows why");
        assert_eq!(d.copied(), c.copied());
        // A capture that copied nothing holds all of its bytes.
        let mut none = Capture::new(0, P, "m".into());
        none.push_missing(0, P, PageCopy::Swapped);
        assert!(none.description().holds_bytes());
    }

    #[test]
    fn damaged_offsets_give_no_bytes_rather_than_a_panic() {
        let mut c = sample();
        c.bytes.truncate(100);
        assert_eq!(c.read(0x11 * P, 8), Err(Missing::Page(PageCopy::Unreadable)));
    }

    /// A capture read from outside must hold together: its runs in order
    /// within its range, their bytes where the runs say, as many as they
    /// copied. What was copied does, and so does its description.
    #[test]
    fn a_capture_read_from_outside_must_hold_together() {
        let c = sample();
        c.check().unwrap();
        c.description().check().unwrap();
        let broken = |change: &dyn Fn(&mut Capture)| {
            let mut b = c.clone();
            change(&mut b);
            b.check().unwrap_err()
        };
        assert!(broken(&|b| b.runs.swap(0, 1)).contains("holds a run"));
        assert!(broken(&|b| b.runs[0].end = 0x17 * P).contains("holds a run"));
        assert!(broken(&|b| b.runs[2].offset += 1).contains("keeps the bytes of"));
        let short = |b: &mut Capture| {
            b.bytes.pop();
        };
        assert!(broken(&short).contains("bytes for 12288 copied"));
        assert!(broken(&|b| b.end = b.start - 1).contains("ends before it starts"));
    }
}
