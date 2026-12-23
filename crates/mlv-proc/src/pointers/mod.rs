//! Scanning a live program's memory for pointers, with its threads stopped (see
//! `stop`) so that nothing moves meanwhile: who points into an address range,
//! which live blocks nothing reachable points at, and what keeps the others
//! alive (see `mlv_core::pointers`).
//!
//! This module stops the program, finds out what it wrote and lets it go, all
//! within [`SCAN_BUDGET`]. What is read of its memory, and what is made of it,
//! is in `scan`.

use std::sync::Arc;

use mlv_core::leaks::KnownHeap;
use mlv_core::leaks::moment::{HeapAnswer, HeapAsker};
use mlv_core::pointers::{PointerScanner, Pointers, Reachability, SCAN_BUDGET};
use mlv_core::symbols::VariableFinder;
use mlv_core::units::format_size;

use crate::clock::monotonic_ns;
use crate::stop::{Stopped, TooLong};
use crate::target::{MapsRead, Pin, read_maps};
use crate::written::{Also, ByThread, Unknown, what_it_wrote};

pub(crate) mod scan;

use scan::{NotMade, Scan};

/// Why a scan that takes too long is not made, after what takes so long.
fn too_long(what: String) -> String {
    format!("{what} takes longer than {} s, the longest that memlive may stop the program for", SCAN_BUDGET.as_secs())
}

pub struct ProcessPointers {
    pid: u32,
    pin: Option<Arc<Pin>>,
    names: Option<Arc<dyn VariableFinder>>,
}

impl ProcessPointers {
    pub fn new(pid: u32) -> ProcessPointers {
        ProcessPointers { pid, pin: None, names: None }
    }

    /// The program is pinned by `pin`: once it has ended, a scan neither
    /// stops nor reads anything by its pid, which may name another process
    /// by then, and a scan it ended during is no scan.
    pub fn with_pin(mut self, pin: Option<Arc<Pin>>) -> ProcessPointers {
        self.pin = pin;
        self
    }

    /// What keeps memory alive is named by `names` where it is a variable. Without
    /// it, only the file is told.
    pub fn with_names(mut self, names: Arc<dyn VariableFinder>) -> ProcessPointers {
        self.names = Some(names);
        self
    }

    /// Whether the pinned program has ended; checked before a scan stops
    /// it, and after the scan's reads, which are the program's only if it
    /// had not ended then.
    fn ended(&self) -> Result<(), String> {
        match self.pin.as_deref().is_some_and(Pin::ended) {
            true => Err("the program has ended".into()),
            false => Ok(()),
        }
    }

    /// Stops the program, and has `scan` look at what it wrote; `also` says
    /// what is read besides. Returns what `scan` did, and for how long the
    /// program stood still.
    fn stopped<T>(&self, also: Also, scan: impl FnOnce(&Scan) -> Result<T, NotMade>) -> Result<(T, u64), String> {
        self.ended()?;
        let stopped = Stopped::all(self.pid, SCAN_BUDGET).map_err(|e| match e.downcast_ref::<TooLong>() {
            Some(t) => format!("{t}, the longest that memlive may stop it for"),
            None => format!("{e:#}"),
        })?;
        let deadline = stopped.since() + SCAN_BUDGET.saturating_sub(stopped.let_go_time());
        let maps = match read_maps(self.pid) {
            Ok(MapsRead::Live(maps)) => maps,
            Ok(MapsRead::Gone) => return Err("the process has exited".into()),
            Err(e) => return Err(format!("{e:#}")),
        };
        let written = what_it_wrote(self.pid, &maps, also, deadline).map_err(|e| match e {
            Unknown::TooLarge(size) => {
                too_long(format!("searching {} of mappings for the pages in RAM", format_size(size)))
            }
            Unknown::Failed(why) => why,
        })?;
        let memory = ByThread(stopped.threads().first().map_or(self.pid, |t| t.tid));
        let threads = stopped.threads();
        let found = scan(&Scan { maps: &maps, written: &written, memory: &memory, threads, deadline: Some(deadline) });
        let stopped_ns = stopped.resume().as_nanos() as u64;
        // What was read by the pid is the program's only if it had not ended.
        self.ended()?;
        match found {
            Ok(found) => Ok((found, stopped_ns)),
            Err(NotMade::TooSlow(size)) => Err(too_long(format!("searching {} of memory", format_size(size)))),
            Err(NotMade::Failed(why)) => Err(why),
        }
    }
}

impl PointerScanner for ProcessPointers {
    fn who_points(&self, start: u64, end: u64, limit: usize) -> Result<Pointers, String> {
        // A program can hold a pointer in a page it has not written: one that
        // the linker put into the file.
        let also = Also { files: true, ..Also::default() };
        let (found, stopped_ns) = self.stopped(also, |scan| Ok(scan.who_points(start, end, limit)))?;
        Ok(Pointers { stopped_ns, ..found })
    }

    fn reachability(&self, heap: &KnownHeap, asker: Option<&HeapAsker>) -> Result<Reachability, String> {
        let ((read, at_ns, answer), stopped_ns) = self.stopped(Also::default(), |scan| {
            let at_ns = monotonic_ns();
            let answer = asker.map(|asker| asker.ask(at_ns));
            Ok((scan.leaks(&heap.blocks)?, at_ns, answer))
        })?;
        let then = answer.and_then(HeapAnswer::wait);
        let found = read.reachability(then.as_ref().unwrap_or(heap), self.names.as_deref());
        Ok(Reachability { at_ns, stopped_ns, ..found })
    }
}
