//! Scanning a live program's memory for pointers, with its threads stopped (see
//! `stop`) so that nothing moves meanwhile: who points into an address range,
//! and which live blocks nothing reachable points at (see
//! `mlv_core::pointers`).
//!
//! This module stops the program, reads its mappings and lets it go. What is
//! read of its memory, and what is made of it, is in `scan`.

use std::sync::Arc;
use std::time::Duration;

use mlv_core::pointers::{PointerHit, PointerScanner, Reachability};
use mlv_core::vma::Vma;

use crate::ProcessMemory;
use crate::stop::Stopped;
use crate::target::Pin;

pub mod scan;

pub struct ProcessPointers {
    pid: u32,
    pin: Option<Arc<Pin>>,
}

impl ProcessPointers {
    pub fn new(pid: u32) -> ProcessPointers {
        ProcessPointers { pid, pin: None }
    }

    /// The program is pinned by `pin`: once it has ended, a scan neither
    /// stops nor reads anything by its pid, which may name another process
    /// by then, and a scan it ended during is no scan.
    pub fn with_pin(mut self, pin: Option<Arc<Pin>>) -> ProcessPointers {
        self.pin = pin;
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

    fn stop_and_map(&self) -> Result<(Stopped, Vec<Vma>), String> {
        self.ended()?;
        let stopped = Stopped::all(self.pid, Duration::from_secs(2)).map_err(|e| format!("{e:#}"))?;
        match crate::target::read_maps(self.pid) {
            Ok(crate::target::MapsRead::Live(maps)) => self.ended().map(|()| (stopped, maps)),
            Ok(_) => Err("the process has exited".into()),
            Err(e) => Err(format!("{e:#}")),
        }
    }
}

impl PointerScanner for ProcessPointers {
    fn who_points(&self, start: u64, end: u64, limit: usize) -> Result<Vec<PointerHit>, String> {
        let (stopped, maps) = self.stop_and_map()?;
        let mem = ProcessMemory::new(self.pid);
        let hits = scan::who_points(&mem, &maps, stopped.threads(), start, end, limit);
        drop(stopped);
        self.ended().map(|()| hits)
    }

    fn reachability(&self, blocks: &[(u64, u64)]) -> Result<Reachability, String> {
        let (stopped, maps) = self.stop_and_map()?;
        let mem = ProcessMemory::new(self.pid);
        let read = scan::LeakScan::read(&mem, &maps, stopped.threads(), blocks)?;
        let stopped_ns = stopped.elapsed().as_nanos() as u64;
        drop(stopped);
        self.ended()?;
        Ok(Reachability { stopped_ns, ..read.reachability(blocks) })
    }
}
