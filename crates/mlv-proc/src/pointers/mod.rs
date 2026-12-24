//! Scanning a live program's memory for pointers, with its threads stopped (see
//! `stop`) so that nothing moves meanwhile: who points into an address range,
//! which live blocks nothing reachable points at, and what keeps the others
//! alive (see `mlv_core::pointers`).
//!
//! This module stops the program, finds out what it wrote and lets it go, all
//! within [`SCAN_BUDGET`]. What is read of its memory, and what is made of it,
//! is in `scan`.
//!
//! # Whose blocks
//!
//! A leak scan judges the memory by the blocks of the very moment it is of. Where
//! memlive sees the program's calls of malloc, a model has those. Elsewhere it has
//! the ones that some earlier walk of the heap found, or that eBPF had listed up to a
//! second ago (`--alloc state`). By those, a block freed since would be a leak, and so
//! would one that only newer blocks lead to. So the scan walks the heap itself then:
//!
//! - in the copy that it makes of the memory anyway, once the program goes on. The
//!   program stands still no longer for it.
//! - in the program's own memory before that is copied, where the copy cannot have all
//!   of the heap: there is no room for it, or a part is swapped out. The walk gets half
//!   of the time that the program may stand still.
//!
//! Either way the walk goes to the program's model as well, so that everything
//! memlive shows of the heap is of the same moment. The scan is not done before the
//! model has it. A model that gets eBPF's lists does without the walk: those say who
//! allocated each block.

use std::sync::mpsc::SyncSender;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use mlv_core::Message;
use mlv_core::leaks::KnownHeap;
use mlv_core::leaks::moment::{HeapAnswer, HeapAsker};
use mlv_core::pointers::{PointerScanner, Pointers, Reachability, SCAN_BUDGET};
use mlv_core::symbols::VariableFinder;
use mlv_core::units::format_size;
use mlv_core::vma::Vma;
use mlv_core::walk::HeapWalk;

use crate::clock::monotonic_ns;
use crate::heapwalk::{self, Glibc, Tries, Unfinished, check_glibc};
use crate::stop::{Stopped, TooLong};
use crate::target::{MapsRead, Pin, is_ending, read_maps};
use crate::written::{Also, ByThread, EVERYWHERE, Unknown, what_it_wrote};

pub(crate) mod scan;

use scan::{Heap, LeakScan, NotMade, Scan};

/// Why a scan that takes too long is not made, after what takes so long.
fn too_long(what: String) -> String {
    format!("{what} takes longer than {} s, the longest that memlive may stop the program for", SCAN_BUDGET.as_secs())
}

/// Why a scan that has to find the program's blocks itself is not made.
fn no_walk(e: anyhow::Error) -> String {
    format!("memlive could not walk the heap to find the program's blocks: {e:#}")
}

/// How long a scan looks for the memory that the heap is in, to copy no other. That is
/// done in far less, but for a program with very many blocks that malloc mapped on
/// their own, or with a lot of its own memory between them.
const LOCATED_WITHIN: Duration = Duration::from_millis(50);

pub struct ProcessPointers {
    pid: u32,
    pin: Option<Arc<Pin>>,
    names: Option<Arc<dyn VariableFinder>>,
    /// Takes the heap walks that the scans make to the program's model.
    walks: Mutex<Option<SyncSender<Message>>>,
    /// Names the program's allocators that are not glibc's malloc.
    others: fn(u32) -> Vec<String>,
    /// Whether the model learns of the blocks a while after the program has them.
    late: bool,
}

impl ProcessPointers {
    pub fn new(pid: u32) -> ProcessPointers {
        ProcessPointers { pid, pin: None, names: None, walks: Mutex::new(None), others: |_| Vec::new(), late: false }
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

    /// The heap walks that the scans make go into `out`, as those of a
    /// [`HeapWalker`](heapwalk::HeapWalker) do, and name what they leave out as those
    /// do, by `others`.
    pub fn with_walks(self, out: SyncSender<Message>, others: fn(u32) -> Vec<String>) -> ProcessPointers {
        ProcessPointers { walks: Mutex::new(Some(out)), others, ..self }
    }

    /// Says whether the model learns of the program's blocks only a while after the
    /// program has them, as it does where eBPF lists the live ones now and then.
    pub fn with_late_blocks(self, late: bool) -> ProcessPointers {
        ProcessPointers { late, ..self }
    }

    /// Tells of no more walks: whoever reads them waits until nobody can.
    pub fn end_walks(&self) {
        self.walks().take();
    }

    fn walks(&self) -> std::sync::MutexGuard<'_, Option<SyncSender<Message>>> {
        self.walks.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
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

    /// Stops the program so that it stands still for `limit` at most. Returns until
    /// when it may be looked at, too.
    fn stop(&self, limit: Duration) -> Result<(Stopped, Instant), String> {
        self.ended()?;
        let stopped = Stopped::all(self.pid, limit).map_err(|e| match e.downcast_ref::<TooLong>() {
            Some(t) => format!("{t}, the longest that memlive may stop it for"),
            None => format!("{e:#}"),
        })?;
        let deadline = stopped.since() + limit.saturating_sub(stopped.let_go_time());
        Ok((stopped, deadline))
    }

    fn mappings(&self) -> Result<Vec<Vma>, String> {
        match read_maps(self.pid) {
            Ok(MapsRead::Live(maps)) => Ok(maps),
            Ok(MapsRead::Gone) => Err("the process has exited".into()),
            Err(e) => Err(format!("{e:#}")),
        }
    }

    /// Has `scan` look at what the program wrote in its mappings `maps`, until
    /// `deadline`, while it is `stopped`. `also` says what is read besides.
    fn look<T>(
        &self,
        stopped: &Stopped,
        maps: &[Vma],
        also: Also,
        deadline: Instant,
        scan: impl FnOnce(&Scan) -> Result<T, NotMade>,
    ) -> Result<T, String> {
        let written = what_it_wrote(self.pid, maps, also, deadline).map_err(|e| match e {
            Unknown::TooLarge(size) => {
                too_long(format!("searching {} of mappings for the pages in RAM", format_size(size)))
            }
            Unknown::Failed(why) => why,
        })?;
        let memory = ByThread(stopped.threads().first().map_or(self.pid, |t| t.tid));
        let threads = stopped.threads();
        scan(&Scan { maps, written: &written, memory: &memory, threads, deadline: Some(deadline) }).map_err(|e| match e
        {
            NotMade::TooSlow(size) => too_long(format!("searching {} of memory", format_size(size))),
            NotMade::Failed(why) => why,
        })
    }

    /// Stops the program and has `scan` [`look`](ProcessPointers::look) at it. Returns
    /// what `scan` did, and for how long the program stood still.
    fn stopped<T>(&self, also: Also, scan: impl FnOnce(&Scan) -> Result<T, NotMade>) -> Result<(T, u64), String> {
        let (stopped, deadline) = self.stop(SCAN_BUDGET)?;
        let maps = self.mappings()?;
        let found = self.look(&stopped, &maps, also, deadline, scan);
        let stopped_ns = stopped.resume().as_nanos() as u64;
        // What was read by the pid is the program's only if it had not ended.
        self.ended()?;
        Ok((found?, stopped_ns))
    }

    /// The program's malloc, for a scan that walks the heap itself. `None` for one that
    /// goes by the blocks of the model, which has seen the calls that made them if the
    /// heap is `traced`.
    fn malloc_to_walk(&self, traced: bool) -> Result<Option<Glibc>, String> {
        if traced && !self.late {
            return Ok(None);
        }
        self.ended()?;
        let by_others = traced && !(self.others)(self.pid).is_empty();
        match check_glibc(self.pid, &self.mappings()?) {
            Ok(glibc) if !by_others => Ok(Some(glibc)),
            Err(e) if !traced => Err(no_walk(e)),
            // A walk finds no blocks of other allocators. The model has them, if late.
            _ => Ok(None),
        }
    }

    /// Reads what a leak scan needs, and walks the heap of `glibc` as it was at that
    /// moment, which is the walk's and is returned too (CLOCK_MONOTONIC).
    fn read_and_walk(&self, glibc: &Glibc) -> Result<(LeakScan, HeapWalk, u64), String> {
        let mut tries = Tries::within(SCAN_BUDGET);
        loop {
            let (stopped, deadline) = self.stop(tries.left().unwrap_or(SCAN_BUDGET))?;
            let at_ns = monotonic_ns();
            let maps = self.mappings()?;
            let halfway = heapwalk::is_halfway(stopped.threads(), glibc);
            let again = match halfway {
                true => tries.allow_a_cleaner(&stopped),
                false => heapwalk::is_locked(self.pid, &maps, glibc, deadline) && tries.allow_another(&stopped),
            };
            if again {
                tries.let_go(stopped);
                tries.wait();
                continue;
            }
            // Until malloc changes its records, they are in the pages of its file.
            let records = heapwalk::records(&maps, glibc);
            let also = Also { files: &records, ..Also::default() };
            let scan = |scan: &Scan| self.leaks(scan, glibc, &records, deadline);
            let read = self.look(&stopped, &maps, also, deadline, scan);
            let threads = stopped.threads().to_vec();
            tries.let_go(stopped);
            self.ended()?;
            let (read, walk) = read?;
            let mut walk = match walk {
                Some(walk) => walk.finish(),
                None => read.walk(&maps, &threads, glibc).map_err(no_walk)?,
            };
            // What could not be read of a program that was killed meanwhile is no part of
            // its heap left out.
            if !walk.complete() && is_ending(self.pid) {
                return Err("the program has ended".into());
            }
            if halfway && tries.allow_a_repeat(&walk) {
                tries.wait();
                continue;
            }
            tries.note_in(&mut walk);
            heapwalk::leave_out_others(&mut walk, &(self.others)(self.pid));
            return Ok((read, walk, at_ns));
        }
    }

    /// Reads what a leak scan needs. Walks the heap as well if that cannot be done in
    /// what was read.
    fn leaks(
        &self,
        scan: &Scan,
        glibc: &Glibc,
        records: &[(u64, u64)],
        deadline: Instant,
    ) -> Result<(LeakScan, Option<Unfinished>), NotMade> {
        let within = deadline.min(Instant::now() + LOCATED_WITHIN);
        let located = match scan.may_spare_a_copy() {
            true => heapwalk::heap_lies_in(self.pid, scan.maps, glibc, within),
            false => None,
        };
        let heap = located.as_deref().map_or(Heap::Unknown(records), Heap::In);
        // A walk makes no heap smaller that there is no room for. The scan says that then.
        if !scan.is_swapped(heap) && (located.is_some() || scan.has_room_for(heap)) {
            return Ok((scan.leaks(heap)?, None));
        }
        let now = Instant::now();
        let half = now + deadline.saturating_duration_since(now) / 2;
        let walk = heapwalk::walk_stopped(self.pid, scan.maps, scan.threads, glibc, half, SCAN_BUDGET)
            .map_err(|e| NotMade::Failed(format!("{e:#}")))?;
        Ok((scan.leaks(Heap::In(walk.regions()))?, Some(walk)))
    }

    /// Tells the program's model of `walk`, made at `at_ns`. Returns whether anyone
    /// takes it there.
    fn tell(&self, at_ns: u64, walk: HeapWalk) -> bool {
        let out = self.walks().clone();
        out.is_some_and(|out| out.send(heapwalk::told(at_ns, walk)).is_ok())
    }
}

impl PointerScanner for ProcessPointers {
    fn who_points(&self, start: u64, end: u64, limit: usize) -> Result<Pointers, String> {
        // A program can hold a pointer in a page it has not written: one that
        // the linker put into the file.
        let also = Also { files: EVERYWHERE, ..Also::default() };
        let (found, stopped_ns) = self.stopped(also, |scan| Ok(scan.who_points(start, end, limit)))?;
        Ok(Pointers { stopped_ns, ..found })
    }

    fn reachability(&self, heap: &KnownHeap, asker: Option<&HeapAsker>) -> Result<Reachability, String> {
        if let Some(glibc) = self.malloc_to_walk(heap.traced)? {
            let (read, walk, at_ns) = self.read_and_walk(&glibc)?;
            let (known, stopped_ns) = (KnownHeap::walked(&walk), walk.stopped_ns);
            let told = !heap.traced && self.tell(at_ns, walk);
            let found = read.reachability(&known, self.names.as_deref());
            if let Some(asker) = asker.filter(|_| told) {
                asker.wait_for_walk(at_ns);
            }
            return Ok(Reachability { at_ns, stopped_ns, ..found });
        }
        let ((read, at_ns, answer), stopped_ns) = self.stopped(Also::default(), |scan| {
            let at_ns = monotonic_ns();
            let answer = asker.map(|asker| asker.ask(at_ns));
            Ok((scan.leaks(Heap::In(&heap.blocks))?, at_ns, answer))
        })?;
        let then = answer.and_then(HeapAnswer::wait);
        let found = read.reachability(then.as_ref().unwrap_or(heap), self.names.as_deref());
        Ok(Reachability { at_ns, stopped_ns, ..found })
    }
}
