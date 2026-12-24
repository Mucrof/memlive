//! Walking the heap in a copy of the program's memory, once the program goes on.
//!
//! A leak scan copies the memory that can hold blocks while the program's threads
//! stand still. glibc's records are in that copy too. So a walk of them costs the
//! program no time, takes as long as it takes, and finds the blocks of the very
//! moment that the scan judges.
//!
//! A walk that is asked for by itself goes through the program's own memory first. It
//! follows the chunks one by one, and classifies them after that, which takes about as
//! long again. A copy of a heap of many small blocks is made far sooner. So the walk
//! follows the chunks for as long as a copy of their memory [`takes`]. If it has not
//! come to the end by then, that copy is made in the same stop, and walked. The program
//! stands still for two copies at most then, and the walk would have taken longer.
//! A heap of few large blocks is walked before its copy could be made.

use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use mlv_core::leaks::image::MemoryImage;
use mlv_core::memory::MemoryReader;
use mlv_core::vma::Vma;
use mlv_core::walk::HeapWalk;

use crate::exit_copy::MAX_COPY_BYTES;
use crate::heapwalk::arenas::storage;
use crate::heapwalk::located::{Located, locate};
use crate::heapwalk::mapped::Mapped;
use crate::heapwalk::memory::Window;
use crate::heapwalk::trim::measure_trim;
use crate::heapwalk::{Budget, CHUNK_HDR, Glibc, Locked, PAGE, UNBOUNDED, joined, steps, walk_within};
use crate::stop::StoppedThread;
use crate::written::{Also, ByThread, PART, Progress, enough_memory_for, fill, size, what_it_wrote};

/// What a copy takes besides the copying: finding the memory to copy and the pages that
/// the program wrote there, and starting the threads that copy.
const FINDING: Duration = Duration::from_millis(1);

/// How many bytes are copied in a nanosecond, about: [`share`](crate::written::share)'s
/// threads together copied so many into memory that memlive touched for the first time.
const BYTES_A_NS: u64 = 4;

/// What is copied besides the heap, at most: malloc's records outside of it, which lie
/// between all the data of a program linked statically, and the storage of the threads.
const MOST_BESIDES: u64 = 16 << 20;

/// What a walk reads of a block mapped on its own: its header, and the words behind that
/// by which a list of free blocks goes on.
const HEAD: u64 = 4 * CHUNK_HDR;

/// How long the program stands still for a copy of so many `bytes`, about.
pub(super) fn takes(bytes: u64) -> Duration {
    FINDING + Duration::from_nanos(bytes / BYTES_A_NS)
}

/// Whether so many `bytes` can be copied by `deadline`, after as long again.
pub(super) fn fits(bytes: u64, deadline: Instant) -> bool {
    bytes <= MAX_COPY_BYTES
        && takes(bytes) * 2 <= deadline.saturating_duration_since(Instant::now())
        && enough_memory_for(bytes).is_ok()
}

/// A copy of what a walk reads of a program's memory.
pub(super) struct HeapCopy {
    image: MemoryImage,
    /// See [`Copied`].
    whole: Vec<(u64, u64)>,
}

impl HeapCopy {
    /// Makes it of process `pid`, which has the mappings `maps`, by `deadline`. Its
    /// `threads` stand still, and its arenas have so many `bytes`. `None` where a walk
    /// could not go by it: some of the heap's memory is not found, cannot be read in
    /// time, or is swapped out.
    pub(super) fn of(
        pid: u32,
        maps: &[Vma],
        threads: &[StoppedThread],
        glibc: &Glibc,
        bytes: u64,
        deadline: Instant,
    ) -> Option<HeapCopy> {
        let mem = crate::ProcessMemory::new(pid);
        let mut w = Window::new(&mem, Budget::new(deadline, steps(maps)));
        let Located { heaps, mapped, records } = locate(&mut w, maps, glibc)?;
        let pages = |(start, end): (u64, u64)| (start & !(PAGE - 1), end.next_multiple_of(PAGE));
        let of_threads = threads.iter().filter_map(|t| storage(maps, t.tp)).map(pages);
        let parts =
            parts_of(maps, &joined(heaps.into_iter().chain(records.iter().copied()).chain(of_threads).collect()));
        // Until malloc changes its records, they are in the pages of its file.
        let also = Also { files: &records, ..Also::default() };
        let written = what_it_wrote(pid, &parts, also, deadline).ok().filter(|w| w.swapped.is_empty())?;
        let heads = |b: &Mapped| {
            let (at, (start, end)) = (b.chunk.addr, b.region);
            [(start, start + CHUNK_HDR), (at, end.min(at + HEAD))]
        };
        let ranges = joined(written.ranges.into_iter().chain(mapped.iter().flat_map(heads)).collect());
        let all = size(&ranges);
        if all > bytes + MOST_BESIDES || enough_memory_for(all).is_err() {
            return None;
        }
        let progress = Progress::new(all, Some(deadline));
        let mut image = MemoryImage::with_room(ranges);
        let memory = ByThread(threads.first().map_or(pid, |t| t.tid));
        let unread = fill(&mut image, &memory, PART, &progress);
        let whole = written.areas.iter().map(|a| (a.start, a.end)).chain(mapped.iter().map(|block| block.region));
        (unread == 0 && progress.all_read()).then(|| HeapCopy { image, whole: joined(whole.collect()) })
    }

    /// See [`walk_copied`].
    pub(super) fn walk(&self, maps: &[Vma], threads: &[StoppedThread], glibc: &Glibc) -> Result<HeapWalk> {
        walk_copied(&self.image, &self.whole, maps, threads, glibc)
    }
}

/// The parts of the mappings `maps` that lie in `ranges`, `[start, end)`, in address
/// order and apart.
fn parts_of(maps: &[Vma], ranges: &[(u64, u64)]) -> Vec<Vma> {
    let of_range = |&(start, end): &(u64, u64)| {
        let first = maps.partition_point(|v| v.end <= start);
        let inside = maps[first..].iter().take_while(move |v| v.start < end);
        inside.map(move |v| Vma { start: v.start.max(start), end: v.end.min(end), ..v.clone() })
    };
    ranges.iter().flat_map(of_range).collect()
}

/// The program's memory as far as a copy has it.
pub(super) struct Copied<'a> {
    image: &'a MemoryImage,
    /// The mappings that were copied, `[start, end)`, in address order: all that the
    /// program wrote there is in `image`, and the rest of them holds zeros.
    whole: &'a [(u64, u64)],
}

impl<'a> Copied<'a> {
    pub(super) fn new(image: &'a MemoryImage, whole: &'a [(u64, u64)]) -> Copied<'a> {
        Copied { image, whole }
    }

    /// Up to where the mapping goes that holds `at`, if it was copied.
    fn end_of_mapping(&self, at: u64) -> Option<u64> {
        let mapping = self.whole.get(self.whole.partition_point(|m| m.1 <= at));
        mapping.filter(|m| m.0 <= at).map(|m| m.1)
    }
}

impl MemoryReader for Copied<'_> {
    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<usize, String> {
        let mut done = 0;
        while done < buf.len() {
            let (Some(at), rest) = (addr.checked_add(done as u64), &mut buf[done..]) else { break };
            done += match self.image.bytes_from(at) {
                Ok(bytes) => {
                    let n = bytes.len().min(rest.len());
                    rest[..n].copy_from_slice(&bytes[..n]);
                    n
                }
                Err(next) => {
                    let Some(end) = self.end_of_mapping(at) else { break };
                    let n = (next.unwrap_or(end).min(end) - at).min(rest.len() as u64) as usize;
                    rest[..n].fill(0);
                    n
                }
            };
        }
        if done == 0 && !buf.is_empty() { Err("not in the copy".into()) } else { Ok(done) }
    }

    fn written(&self, start: u64, end: u64) -> Option<Vec<(u64, u64)>> {
        Some(self.image.ranges_in(start, end).collect())
    }

    /// A page that the program only read holds zeros, and is not in the copy.
    fn first_touched(&self, start: u64, end: u64) -> Option<Option<(u64, bool)>> {
        Some(self.image.ranges_in(start, end).next().map(|(at, _)| (at, true)))
    }
}

/// [`walk`](super::walk) in `image`, a copy of the mappings `whole` (`[start, end)`, in
/// address order) that was made while the program's threads stood still, with its
/// mappings and threads as they were then. An arena whose lock a thread held is left
/// out.
pub(crate) fn walk_copied(
    image: &MemoryImage,
    whole: &[(u64, u64)],
    maps: &[Vma],
    threads: &[StoppedThread],
    glibc: &Glibc,
) -> Result<HeapWalk> {
    let memory = Copied::new(image, whole);
    let until = Instant::now() + UNBOUNDED;
    let budget = Budget::new(until, steps(maps));
    match walk_within(&memory, maps, threads, glibc, &Locked::Wait(&|| false), budget)? {
        Ok(mut unfinished) => {
            measure_trim(&mut unfinished, until, |start, end| {
                Some(image.ranges_in(start, end).map(|(s, e)| e - s).sum())
            });
            Ok(unfinished.finish())
        }
        Err(busy) => bail!("{busy}"),
    }
}
