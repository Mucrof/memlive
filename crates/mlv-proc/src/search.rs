//! Looking for contents in a running program's memory and in a core file's
//! (see [`mlv_core::search`]): which of it to read, and how.
//!
//! # A running program keeps its pages
//!
//! Only what the program has in RAM is read. For a page it never touched the
//! kernel would map one for the read, of zeros or of the file mapped there, and
//! a page that is swapped out would come back: the search would change what
//! memlive measures. So the page map is asked about each few MiB right before
//! they are read. Memory swapped out is counted, so that the user is told.
//!
//! # Pages on the move
//!
//! Now and then the kernel moves pages to another place in RAM, to make room for
//! huge ones. Meanwhile, for microseconds as a rule and for some milliseconds at
//! times, the page map says of them what it says of pages that are swapped out.
//! So it is asked again about what seems to be swapped out, but not for long, as
//! that may be so.
//!
//! # A running program goes on
//!
//! It is not stopped: some GiB take a second to go through, too long to hold a
//! program for. So a search is no picture of one moment. What the program writes
//! while it runs is found where the search has yet to come, and what it moves
//! can be found twice or not at all. A copy of the memory (a capture, a core
//! file) holds still.
//!
//! # Not memlive itself
//!
//! What is looked for is in memlive's own memory, in the pattern, in each piece
//! read and on the screen: there it would find its own copies. So it does not
//! search itself.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use mlv_core::memory::MemoryReader;
use mlv_core::pages::{PAGE_SIZE, PageFlags, PageRun};
use mlv_core::search::{ContentSearcher, LeftOut, Memory, Pattern, Refused, Step, step};
use mlv_core::vma::Vma;

use crate::corefile::CoreMemory;
use crate::memory::{self, ProcessMemory};
use crate::pagemap::{Method, PageScanner};
use crate::target::{self, MapsRead, Pin};

/// Why memlive's own memory is not searched.
pub const ITSELF: &str = "memlive cannot search its own memory, because it would find the search text itself";

/// How long a step takes, about: as long as a user waits without noticing, for
/// the progress shown or for a search to end that was given up.
const STEP: Duration = Duration::from_millis(100);

/// Held while a step reads a program's memory: one search at a time keeps a
/// processor busy, however many viewers of `memlive serve` ask.
static SEARCHING: Mutex<()> = Mutex::new(());

/// How many pages in RAM the page map is asked about at a time. They are read
/// right after, so that the program has little time to give one back: the kernel
/// would map it again for the read.
const PAGES: u64 = 1024;

/// How much memory is looked at at a time where the page map has an entry to
/// read for each page, whether the program touched it or not (kernels before
/// 6.7).
const SPAN: u64 = 16 << 20;

/// How long to wait before the page map is asked again about pages that may be on
/// the move: at first, and at most. Each time it is twice as long.
const FIRST_NAP: Duration = Duration::from_micros(20);
const LAST_NAP: Duration = Duration::from_millis(30);

/// The mappings searched: those the program can read, but for the kernel's own
/// pages (`[vvar]`, `[vdso]`) and for what memlive's agent mapped.
fn searched(maps: &[Vma]) -> impl Iterator<Item = (u64, u64)> {
    maps.iter()
        .filter(|v| v.perms.read && !v.is_the_agents() && !v.name.as_deref().is_some_and(|name| name.starts_with("[v")))
        .map(|v| (v.start, v.end))
}

/// A running program's memory, searched while it runs.
pub struct ProcessContents {
    pid: u32,
    pin: Option<Arc<Pin>>,
}

impl ProcessContents {
    pub fn new(pid: u32) -> ProcessContents {
        ProcessContents { pid, pin: None }
    }

    /// The program is pinned by `pin`: once it has ended, nothing is read by its
    /// pid, which may name another process by then.
    pub fn with_pin(mut self, pin: Option<Arc<Pin>>) -> ProcessContents {
        self.pin = pin;
        self
    }

    pub(crate) fn pid(&self) -> u32 {
        self.pid
    }

    /// An error once the program has ended.
    pub(crate) fn ended(&self) -> Result<(), String> {
        match self.pin.as_deref().is_some_and(Pin::ended) {
            true => Err("the program has ended".into()),
            false => Ok(()),
        }
    }
}

impl ContentSearcher for ProcessContents {
    fn look(&self, what: &Pattern, from: u64, limit: usize) -> Result<Step, String> {
        if self.pid == std::process::id() {
            return Err(ITSELF.into());
        }
        let _one = SEARCHING.lock().unwrap_or_else(|e| e.into_inner());
        let until = Instant::now() + STEP;
        self.ended()?;
        let maps = match target::read_maps(self.pid) {
            Ok(MapsRead::Live(maps)) => maps,
            Ok(MapsRead::Gone) => return Err("the process has exited".into()),
            Err(e) => return Err(format!("{e:#}")),
        };
        let mut live = Live::of(self.pid, STEP / 10)?;
        let found = step(&mut live, searched(&maps), what, from, limit, || Instant::now() >= until);
        // What was read by the pid is the program's if it has not ended.
        self.ended()?;
        found
    }
}

/// A running program's memory: only what it has in RAM is there to read.
pub(crate) struct Live {
    memory: ProcessMemory,
    pages: PageScanner,
    /// The pages of the part looked at last.
    runs: Vec<PageRun>,
    /// How long it may still wait for pages on the move, in all.
    patience: Duration,
}

impl Live {
    /// `patience` is how long it may wait for pages on the move, in all.
    pub(crate) fn of(pid: u32, patience: Duration) -> Result<Live, String> {
        let pages = PageScanner::open(pid).map_err(|e| format!("{e:#}"))?;
        Ok(Live { memory: ProcessMemory::new(pid), pages, runs: Vec::new(), patience })
    }
}

/// What `look` returns, which also tells whether some of it seems to be swapped
/// out. If so, it looks again a few times, for as long as there is `patience`.
fn settled<T>(patience: &mut Duration, mut look: impl FnMut() -> (T, bool)) -> T {
    let mut nap = FIRST_NAP;
    loop {
        let (found, swapped) = look();
        if !swapped || nap > LAST_NAP || nap > *patience {
            return found;
        }
        std::thread::sleep(nap);
        *patience -= nap;
        nap *= 2;
    }
}

impl Memory for Live {
    fn next_part(&mut self, pos: u64, end: u64, parts: &mut Vec<(u64, u64)>) -> Result<u64, String> {
        let end = match self.pages.method() {
            Method::Scan => end,
            Method::Read => end.min(pos.saturating_add(SPAN)),
        };
        let (pages, runs) = (&mut self.pages, &mut self.runs);
        let stop = settled(&mut self.patience, || {
            runs.clear();
            let stop = match pages.scan(pos, end, PAGES, runs) {
                Ok(stop) if stop > pos => Ok(stop),
                Err(e) if e.raw_os_error() == Some(libc::ESRCH) => Err(memory::explain(&e)),
                // The mapping has gone since the list of them was read.
                _ => Ok(end),
            };
            (stop, runs.iter().any(|r| r.flags.has(PageFlags::SWAPPED)))
        })?;
        if !self.pages.in_use() {
            return Err(memory::explain(&std::io::Error::from_raw_os_error(libc::ESRCH)));
        }
        let held = self.runs.iter().filter(|r| {
            r.flags.has(PageFlags::PRESENT) && !r.flags.has(PageFlags::ZERO) && !r.flags.has(PageFlags::GUARD)
        });
        parts.extend(held.map(|r| (r.start.max(pos), r.end.min(stop))));
        Ok(stop)
    }

    fn left_out(&self, start: u64, end: u64) -> LeftOut {
        let swapped = self.runs.iter().filter(|r| r.flags.has(PageFlags::SWAPPED));
        let swapped = swapped.map(|r| r.end.min(end).saturating_sub(r.start.max(start))).sum();
        LeftOut { swapped, ..LeftOut::default() }
    }

    fn read(&self, at: u64, buf: &mut [u8]) -> Result<usize, Refused> {
        self.memory.read_bytes(at, buf).map_err(|e| match e.raw_os_error() {
            Some(libc::EFAULT) => Refused::Page,
            _ => Refused::All(memory::explain(&e)),
        })
    }
}

/// The memory a core file holds, searched.
pub struct CoreContents {
    memory: CoreMemory,
    /// The mappings searched.
    maps: Vec<(u64, u64)>,
}

impl CoreContents {
    pub(crate) fn new(memory: CoreMemory, maps: &[Vma]) -> CoreContents {
        CoreContents { memory, maps: searched(maps).collect() }
    }

    pub(crate) fn memory(&self) -> &CoreMemory {
        &self.memory
    }
}

impl ContentSearcher for CoreContents {
    fn look(&self, what: &Pattern, from: u64, limit: usize) -> Result<Step, String> {
        let until = Instant::now() + STEP;
        let maps = &self.maps[self.maps.partition_point(|&(_, end)| end <= from)..];
        let mut held = Held(&self.memory);
        step(&mut held, maps.iter().copied(), what, from, limit, || Instant::now() >= until)
    }
}

/// What a core file holds of a program's memory.
pub(crate) struct Held<'a>(pub(crate) &'a CoreMemory);

impl Memory for Held<'_> {
    /// From the next data in the file on: a damaged file can claim far more
    /// memory than it holds.
    fn next_part(&mut self, pos: u64, end: u64, parts: &mut Vec<(u64, u64)>) -> Result<u64, String> {
        let Some(Some((first, _))) = self.0.first_touched(pos, end) else { return Ok(end) };
        let first = first.max(pos);
        let stop = first.saturating_add(PAGES * PAGE_SIZE).min(end);
        parts.extend(self.0.worth_reading(first, stop));
        Ok(stop)
    }

    fn left_out(&self, start: u64, end: u64) -> LeftOut {
        LeftOut { unknown: end - start - self.0.known_in(start, end), ..LeftOut::default() }
    }

    fn read(&self, at: u64, buf: &mut [u8]) -> Result<usize, Refused> {
        self.0.read(at, buf).map_err(|_| Refused::Page)
    }
}

#[cfg(test)]
mod tests;
