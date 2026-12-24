//! Walking the heap in a copy of the program's memory, once the program goes on.
//!
//! A leak scan copies the memory that can hold blocks while the program's threads
//! stand still. glibc's records are in that copy too. So a walk of them costs the
//! program no time, takes as long as it takes, and finds the blocks of the very
//! moment that the scan judges.

use std::time::Instant;

use anyhow::{Result, bail};
use mlv_core::leaks::image::MemoryImage;
use mlv_core::memory::MemoryReader;
use mlv_core::vma::Vma;
use mlv_core::walk::HeapWalk;

use crate::heapwalk::trim::measure_trim;
use crate::heapwalk::{Budget, Busy, Glibc, Locked, UNBOUNDED, steps, walk_within};
use crate::stop::StoppedThread;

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
        Err(Busy::Arena(at)) => bail!("the arena at {at:#x} is locked"),
    }
}
