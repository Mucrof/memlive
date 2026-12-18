//! The program's memory as a core file gives it, for the readers that work on
//! a live program: the hex view, the heap walker and the pointer scans.
//!
//! A byte comes from one of two places: from the core file, or from a file
//! the program mapped, where that is provably the very file (see
//! `files.rs`). Anywhere else a read fails, as reading an unmapped page of a
//! live program does: a byte that is not known is never made up, and never
//! read as zero.

use std::sync::Arc;

use mlv_core::memory::MemoryReader;

use super::elf::Source;
use crate::mapped::MappedFile;

/// A page.
const PAGE: u64 = 4096;

/// What a read that finds nothing says.
const NOT_HELD: &str = "not in the core file";

/// Where the bytes of a part of the program's memory are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Place {
    /// In the core file, from this offset on.
    Core(u64),
    /// In a file the program mapped, by its number, from this offset on.
    Mapped(u32, u64),
}

impl Place {
    /// The place `bytes` further on.
    pub(super) fn after(self, bytes: u64) -> Place {
        match self {
            Place::Core(at) => Place::Core(at + bytes),
            Place::Mapped(file, at) => Place::Mapped(file, at + bytes),
        }
    }
}

/// A part of the program's memory, `[start, end)`, whose bytes are known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Part {
    pub(super) start: u64,
    pub(super) end: u64,
    pub(super) place: Place,
}

/// The memory of a program as its core file holds it. Copies share the open
/// files.
#[derive(Clone)]
pub struct CoreMemory {
    src: Arc<Source>,
    /// The files the program mapped that were found to be the very ones, by
    /// their number.
    files: Arc<Vec<Option<MappedFile>>>,
    /// In address order, apart from each other.
    parts: Arc<Vec<Part>>,
}

impl CoreMemory {
    pub(super) fn new(src: Arc<Source>, files: Arc<Vec<Option<MappedFile>>>, parts: Vec<Part>) -> CoreMemory {
        debug_assert!(parts.windows(2).all(|w| w[0].end <= w[1].start));
        CoreMemory { src, files, parts: Arc::new(parts) }
    }

    /// The memory whose bytes are known, `[start, end)`, in address order.
    pub(super) fn known(&self) -> Vec<(u64, u64)> {
        let mut out: Vec<(u64, u64)> = Vec::new();
        for p in self.parts.iter() {
            match out.last_mut() {
                Some(last) if last.1 == p.start => last.1 = p.end,
                _ => out.push((p.start, p.end)),
            }
        }
        out
    }

    /// How many bytes of `[start, end)` are known.
    pub(crate) fn known_in(&self, start: u64, end: u64) -> u64 {
        self.parts_in(start, end).iter().map(|p| p.end.min(end) - p.start.max(start)).sum()
    }

    /// The file of number `i`, if it is the very one the program mapped.
    pub(super) fn file(&self, i: usize) -> Option<&MappedFile> {
        self.files.get(i)?.as_ref()
    }

    /// The parts that lie in `[start, end)`, or partly.
    fn parts_in(&self, start: u64, end: u64) -> &[Part] {
        let first = self.parts.partition_point(|p| p.end <= start);
        let len = self.parts[first..].partition_point(|p| p.start < end);
        &self.parts[first..first + len]
    }

    /// Reads the bytes of `part` from `addr` on, as many as it has.
    fn read_part(&self, part: &Part, addr: u64, buf: &mut [u8]) -> Result<usize, String> {
        let want = buf.len().min((part.end - addr) as usize);
        let into = addr - part.start;
        let n = match part.place {
            Place::Core(offset) => self.src.read(offset + into, &mut buf[..want]).map_err(|e| e.to_string())?,
            Place::Mapped(file, offset) => {
                let file = self.files.get(file as usize).and_then(Option::as_ref).ok_or(NOT_HELD)?;
                let n = file.read_at(offset + into, &mut buf[..want]).map_err(|e| e.to_string())?;
                // The kernel fills the last page of a mapped file with zeros
                // past the file's end, and gives no page after that.
                let page_end = (file.size().next_multiple_of(PAGE)).saturating_sub(offset + into);
                let end = want.min(usize::try_from(page_end).unwrap_or(usize::MAX));
                match end > n && offset + into + n as u64 >= file.size() {
                    true => {
                        buf[n..end].fill(0);
                        end
                    }
                    false => n,
                }
            }
        };
        Ok(n)
    }
}

impl MemoryReader for CoreMemory {
    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<usize, String> {
        let mut done = 0;
        while done < buf.len() {
            let Some(at) = addr.checked_add(done as u64) else { break };
            let i = self.parts.partition_point(|p| p.end <= at);
            let Some(part) = self.parts.get(i).filter(|p| p.start <= at) else { break };
            let n = match self.read_part(part, at, &mut buf[done..]) {
                Ok(n) => n,
                Err(e) if done == 0 => return Err(e),
                Err(_) => 0,
            };
            if n == 0 {
                break;
            }
            done += n;
        }
        if done == 0 && !buf.is_empty() {
            return Err(NOT_HELD.into());
        }
        Ok(done)
    }

    /// The parts that have data in their file: a hole in a core file holds
    /// zeros, for memory the program never touched or that held nothing else.
    fn written(&self, start: u64, end: u64) -> Option<Vec<(u64, u64)>> {
        let mut out: Vec<(u64, u64)> = Vec::new();
        let mut add = |s: u64, e: u64| match out.last_mut() {
            Some(last) if last.1 >= s => last.1 = last.1.max(e),
            _ => out.push((s, e)),
        };
        for p in self.parts_in(start, end) {
            let (s, e) = (p.start.max(start), p.end.min(end));
            match p.place {
                Place::Core(offset) => {
                    let at = |o: u64| o - offset + p.start;
                    let (from, to) = (offset + (s - p.start), offset + (e - p.start));
                    self.src.for_each_extent(from, to, &mut |d, h| {
                        add(at(d) & !(PAGE - 1), at(h).next_multiple_of(PAGE).min(e.next_multiple_of(PAGE)));
                        true
                    });
                }
                Place::Mapped(..) => add(s, e),
            }
        }
        Some(out)
    }

    /// What the file has data for: a damaged file can claim more memory than
    /// could ever be read, in holes or with nothing in the file at all.
    fn worth_reading(&self, start: u64, end: u64) -> Vec<(u64, u64)> {
        let parts = self.written(start, end).unwrap_or_default();
        parts.into_iter().map(|(s, e)| (s.max(start), e.min(end))).filter(|(s, e)| s < e).collect()
    }

    fn first_touched(&self, start: u64, end: u64) -> Option<Option<(u64, bool)>> {
        for p in self.parts_in(start, end) {
            let (s, e) = (p.start.max(start), p.end.min(end));
            let mut first = None;
            match p.place {
                Place::Core(offset) => {
                    let (from, to) = (offset + (s - p.start), offset + (e - p.start));
                    self.src.for_each_extent(from, to, &mut |d, _| {
                        first = Some((d - offset + p.start) & !(PAGE - 1));
                        false
                    });
                }
                Place::Mapped(..) => first = Some(s),
            }
            if let Some(at) = first {
                return Some(Some((at, true)));
            }
        }
        Some(None)
    }
}
