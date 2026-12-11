//! The residency collector: a thread that scans page tables and sends
//! `PageRuns` events.
//!
//! Scanning everything at 20 Hz would be wasteful for large processes, so the
//! thread splits its work ("foveated sampling"):
//!
//! - the range the user is looking at (the [`Focus`]) is scanned completely
//!   on every tick;
//! - the rest of the address space is scanned round-robin, a bounded slice
//!   per tick, so that every mapping is refreshed every few seconds.
//!
//! Results that did not change since the previous scan of the same range
//! are not sent at all, which keeps the event stream small for processes
//! whose memory is stable. Like the poller, the thread limits its own duty
//! cycle so that huge targets slow it down instead of eating a whole core.

use std::collections::HashMap;
use std::collections::hash_map::DefaultHasher;
use std::fs::{File, OpenOptions};
use std::hash::{Hash, Hasher};
use std::io::{self, Write};
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use anyhow::Result;
use mlv_core::focus::Focus;
use mlv_core::pages::PageRun;
use mlv_core::{Body, Event, Message, Source, Vma};

use crate::clock::monotonic_ns;
use crate::pagemap::{Method, PageScanner};
use crate::pause::Pause;
use crate::target::Pin;

/// The scannable mappings, published by the poller after each snapshot.
#[derive(Debug, Default)]
pub struct SharedMaps {
    published: Mutex<Published>,
}

#[derive(Clone, Debug, Default)]
struct Published {
    /// Each mapping a scan may cover, by address.
    mappings: Arc<Vec<(u64, u64)>>,
    /// What one `PAGEMAP_SCAN` call covers: up to [`MAPPINGS_A_CALL`]
    /// consecutive mappings of `mappings`, and the holes between them, with
    /// no mapping left out in between.
    calls: Arc<Vec<(u64, u64)>>,
}

/// Mappings one `PAGEMAP_SCAN` call covers at most. The kernel walks the
/// holes between them at no cost, and a call costs about 1.3 µs besides its
/// walk: in calls of a mapping each, a pass takes 160 µs on a program with 53
/// mappings and 32 ms on one with 20 053, against 94 µs and 5.4 ms in one
/// call. The bound keeps a call over many small mappings from holding the
/// target's memory-map lock much longer than a call over one.
const MAPPINGS_A_CALL: usize = 64;

impl SharedMaps {
    /// Publishes a new mapping list. Mappings the kernel cannot report on
    /// are left out: `[vvar]` and friends are special kernel pages, and
    /// `[vsyscall]` lies above the top of user space, where PAGEMAP_SCAN
    /// fails with EFAULT.
    pub fn publish(&self, vmas: &[Vma]) {
        let (mut mappings, mut calls) = (Vec::new(), Vec::<(u64, u64)>::new());
        // Mappings in the last call, 0 once one is left out after it.
        let mut in_call = 0;
        for v in vmas {
            if matches!(v.name.as_deref(), Some("[vvar]" | "[vvar_vclock]" | "[vsyscall]")) || v.start >= 1 << 63 {
                in_call = 0;
                continue;
            }
            mappings.push((v.start, v.end));
            // A mapping listed again, grown since (see `parse_maps`), stays
            // in the call that holds it.
            match calls.last_mut() {
                Some(last) if (in_call > 0 && in_call < MAPPINGS_A_CALL) || v.start < last.1 => {
                    last.1 = last.1.max(v.end);
                    in_call += 1;
                }
                _ => {
                    calls.push((v.start, v.end));
                    in_call = 1;
                }
            }
        }
        if let Ok(mut p) = self.published.lock() {
            *p = Published { mappings: Arc::new(mappings), calls: Arc::new(calls) };
        }
    }

    pub(crate) fn snapshot(&self) -> Arc<Vec<(u64, u64)>> {
        self.published.lock().map(|p| p.mappings.clone()).unwrap_or_default()
    }

    /// The ranges a scan by `method` reads in a call each: several mappings
    /// in one for `PAGEMAP_SCAN`, which skips the holes between them, but a
    /// mapping at a time for reading pagemap, which costs 8 bytes for every
    /// page of a hole too.
    fn pieces(&self, method: Method) -> Arc<Vec<(u64, u64)>> {
        let p = self.published.lock().map(|p| p.clone()).unwrap_or_default();
        match method {
            Method::Scan => p.calls,
            Method::Read => p.mappings,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ResidencyConfig {
    /// Time between two scans of the focus range.
    pub period: Duration,
    /// Time per tick spent on the rest of the address space.
    pub background_budget: Duration,
    /// Largest fraction of one CPU core the scanner may keep busy.
    pub max_duty: f64,
}

impl Default for ResidencyConfig {
    fn default() -> Self {
        ResidencyConfig {
            period: Duration::from_millis(50),
            background_budget: Duration::from_millis(5),
            max_duty: 0.2,
        }
    }
}

/// Pages reported per ioctl call at most. This bounds how long a single call
/// holds the target's memory-map lock (about a millisecond).
const MAX_PAGES_A_CALL: u64 = 1 << 16;

/// While write heat is collected, the target's soft-dirty bits are cleared
/// this often, which makes it the resolution of the heat: a page is seen
/// written by the scans until the next clear.
const HEAT_PERIOD: Duration = Duration::from_secs(1);

pub struct ResidencyWatcher {
    stop: Arc<Pause>,
    thread: Option<JoinHandle<()>>,
    method: Method,
}

impl ResidencyWatcher {
    /// Opens the target's pagemap (so that permission problems surface
    /// immediately) and starts the scanning thread. With `pin`, the thread
    /// stops as the program ends: its pid may name another process by then,
    /// whose pages are not the program's, and whose soft-dirty bits are not
    /// memlive's to clear.
    pub fn spawn(
        pid: u32,
        pin: Option<Arc<Pin>>,
        cfg: ResidencyConfig,
        maps: Arc<SharedMaps>,
        focus: Arc<Focus>,
        tx: SyncSender<Message>,
    ) -> Result<ResidencyWatcher> {
        let scanner = PageScanner::open(pid)?;
        let method = scanner.method();
        let stop = Arc::new(Pause::new());
        let stop_flag = stop.clone();
        let thread = thread::Builder::new()
            .name("mlv-residency".into())
            .spawn(move || {
                // Its fault stops residency.
                let stops = mlv_core::Layers::of(&[mlv_core::Layer::Pages]);
                mlv_core::fault::guard_sending(mlv_core::Collector::Pages, stops, monotonic_ns, &tx, || {
                    run(pid, pin.as_deref(), scanner, cfg, &maps, &focus, &tx, &stop_flag)
                });
            })
            .expect("spawning the residency thread");
        Ok(ResidencyWatcher { stop, thread: Some(thread), method })
    }

    pub fn method(&self) -> Method {
        self.method
    }
}

impl Drop for ResidencyWatcher {
    fn drop(&mut self) {
        self.stop.stop();
        if let Some(t) = self.thread.take() {
            mlv_core::fault::join(t);
        }
    }
}

fn hash_runs(runs: &[PageRun]) -> u64 {
    let mut h = DefaultHasher::new();
    for r in runs {
        (r.start, r.end, r.flags.0).hash(&mut h);
    }
    h.finish()
}

struct State {
    last_focus: Option<((u64, u64), u64)>,
    background_pos: u64,
    /// Hash of the last runs sent for each background slice, by slice range.
    background_sent: HashMap<(u64, u64), u64>,
}

enum Outcome {
    Continue,
    /// The process is gone or the viewer quit.
    Stop,
}

/// Write heat: clearing the target's soft-dirty bits, after which the kernel
/// marks each page again when it is first written. The write that marks it
/// makes the target take a minor page fault, once per page and clear, which is
/// the cost of the overlay.
struct Heat {
    path: String,
    /// The program's `clear_refs`, opened when heat is first on, while the
    /// program runs, and written through from then on: a descriptor of a
    /// file of `/proc/PID` names the process it was opened for, where a
    /// write by the path reaches whichever process has the pid then.
    file: Option<File>,
    last_clear: Option<Instant>,
    failed: bool,
}

impl Heat {
    /// Clears the bits if heat is on and it is time; turned on, it clears at
    /// once, since until then every page the program ever wrote is dirty.
    /// Stops once the program has ended.
    fn tick(&mut self, on: bool, tx: &SyncSender<Message>, pin: Option<&Pin>) -> Outcome {
        if !on {
            self.last_clear = None;
            return Outcome::Continue;
        }
        if self.failed || self.last_clear.is_some_and(|t| t.elapsed() < HEAT_PERIOD) {
            return Outcome::Continue;
        }
        if self.file.is_none() {
            match OpenOptions::new().write(true).open(&self.path) {
                // Opened before the program had ended, the file is its own:
                // no other process could have its pid until then.
                Ok(_) if pin.is_some_and(Pin::ended) => return Outcome::Stop,
                Ok(file) => self.file = Some(file),
                Err(e) => {
                    self.fail(&e, tx);
                    return Outcome::Continue;
                }
            }
        }
        // "4" clears the soft-dirty bits of every page of the process.
        match self.file.as_ref().map(|mut file| file.write_all(b"4")) {
            Some(Ok(())) => self.last_clear = Some(Instant::now()),
            // The process has ended, and its parent has reaped it.
            Some(Err(e)) if e.raw_os_error() == Some(libc::ESRCH) => return Outcome::Stop,
            Some(Err(e)) => self.fail(&e, tx),
            None => {}
        }
        Outcome::Continue
    }

    fn fail(&mut self, e: &io::Error, tx: &SyncSender<Message>) {
        self.failed = true;
        let text = format!("write heat is not available: {}: {e}", self.path);
        let _ = tx.send(Message::warning(monotonic_ns(), mlv_core::Collector::Pages, text));
    }
}

#[allow(clippy::too_many_arguments, reason = "the thread's whole state, passed once")]
fn run(
    pid: u32,
    pin: Option<&Pin>,
    mut scanner: PageScanner,
    cfg: ResidencyConfig,
    maps: &SharedMaps,
    focus: &Focus,
    tx: &SyncSender<Message>,
    stop: &Pause,
) {
    let mut st = State { last_focus: None, background_pos: 0, background_sent: HashMap::new() };
    let mut heat = Heat { path: format!("/proc/{pid}/clear_refs"), file: None, last_clear: None, failed: false };
    while !stop.stopped() {
        // Once the program has ended, its pid may name another process: the
        // watcher stops.
        if pin.is_some_and(Pin::ended) {
            return;
        }
        let started = Instant::now();
        let on = focus.heat();
        if let Outcome::Stop = heat.tick(on, tx, pin) {
            return;
        }
        scanner.set_soft_dirty(on && !heat.failed);
        let targets = maps.pieces(scanner.method());
        if !targets.is_empty() {
            let view = focus.get();
            if let Outcome::Stop = scan_focus(&mut scanner, &targets, view, tx, &mut st, pin) {
                return;
            }
            let budget = cfg.background_budget;
            if let Outcome::Stop = scan_background(&mut scanner, &targets, view, budget, tx, &mut st, pin) {
                return;
            }
        }
        let busy = started.elapsed();
        let pause = cfg.period.saturating_sub(busy).max(busy.mul_f64(1.0 / cfg.max_duty - 1.0));
        // Woken early by the program's end, which the loop then sees.
        stop.sleep(pause, pin.and_then(Pin::fd));
    }
}

/// Scans `[start, end)` piece by piece (see [`SharedMaps::pieces`]), in
/// calls of [`MAX_PAGES_A_CALL`] pages at most.
fn scan_pieces(
    scanner: &mut PageScanner,
    targets: &[(u64, u64)],
    start: u64,
    end: u64,
    out: &mut Vec<PageRun>,
) -> Outcome {
    let first = targets.partition_point(|&(_, e)| e <= start);
    for &(s, e) in &targets[first..] {
        if s >= end {
            break;
        }
        let (mut pos, end) = (s.max(start), e.min(end));
        while pos < end {
            match scanner.scan(pos, end, MAX_PAGES_A_CALL, out) {
                Ok(walked) if walked > pos => pos = walked,
                Ok(_) => break,
                Err(e) if e.raw_os_error() == Some(libc::ESRCH) => return Outcome::Stop,
                // The mapping may have disappeared since the poller saw it.
                Err(_) => break,
            }
        }
    }
    Outcome::Continue
}

/// Sends a scan, if the program had not ended when it was over: its page
/// map, opened while it ran, reads as empty after its end, which no page of
/// the program's is.
fn send(tx: &SyncSender<Message>, pin: Option<&Pin>, ts: u64, start: u64, end: u64, runs: Vec<PageRun>) -> Outcome {
    if pin.is_some_and(Pin::ended) {
        return Outcome::Stop;
    }
    let ev = Event::new(ts, Source::PageScan, Body::PageRuns { start, end, runs });
    if tx.send(Message::Events(vec![ev])).is_err() { Outcome::Stop } else { Outcome::Continue }
}

/// Scans the range in view, `view`, whole.
fn scan_focus(
    scanner: &mut PageScanner,
    targets: &[(u64, u64)],
    view: Option<(u64, u64)>,
    tx: &SyncSender<Message>,
    st: &mut State,
    pin: Option<&Pin>,
) -> Outcome {
    let Some((start, end)) = view else { return Outcome::Continue };
    let ts = monotonic_ns();
    let mut runs = Vec::new();
    if let Outcome::Stop = scan_pieces(scanner, targets, start, end, &mut runs) {
        return Outcome::Stop;
    }
    let key = ((start, end), hash_runs(&runs));
    if st.last_focus == Some(key) {
        return Outcome::Continue;
    }
    st.last_focus = Some(key);
    // The model holds this scan of the range now: what the background sent
    // of it before tells nothing of the model any more, and a page back as
    // it was then must be sent again once the view has moved on.
    st.background_sent.retain(|&(s, e), _| e <= start || s >= end);
    send(tx, pin, ts, start, end, runs)
}

/// Scans the rest of the address space, from where the last round stopped,
/// for `budget`. Not the range in view, `view`: [`scan_focus`] has just
/// scanned it whole, and does so at every round.
#[allow(clippy::too_many_arguments, reason = "a round's state, passed once")]
fn scan_background(
    scanner: &mut PageScanner,
    targets: &[(u64, u64)],
    view: Option<(u64, u64)>,
    budget: Duration,
    tx: &SyncSender<Message>,
    st: &mut State,
    pin: Option<&Pin>,
) -> Outcome {
    let deadline = Instant::now() + budget;
    let mut wrapped = false;
    while Instant::now() < deadline {
        // The piece containing the current position, or the next one.
        let idx = targets.partition_point(|&(_, e)| e <= st.background_pos);
        let Some(&(s, mut e)) = targets.get(idx) else {
            if wrapped {
                break; // went all the way round within one budget
            }
            wrapped = true;
            st.background_pos = 0;
            continue;
        };
        let from = st.background_pos.max(s);
        if let Some((view_start, view_end)) = view {
            if (view_start..view_end).contains(&from) {
                st.background_pos = view_end;
                continue;
            }
            if from < view_start {
                e = e.min(view_start);
            }
        }
        let ts = monotonic_ns();
        let mut runs = Vec::new();
        let walk_end = match scanner.scan(from, e, MAX_PAGES_A_CALL, &mut runs) {
            Ok(w) => w.max(from + mlv_core::pages::PAGE_SIZE).min(e),
            Err(err) if err.raw_os_error() == Some(libc::ESRCH) => return Outcome::Stop,
            Err(_) => e, // mapping vanished: skip it
        };
        st.background_pos = walk_end;
        // Slice boundaries move when the memory changes; forget old ones
        // instead of letting the map grow without bound.
        if st.background_sent.len() > 65536 {
            st.background_sent.clear();
        }
        let hash = hash_runs(&runs);
        if st.background_sent.insert((from, walk_end), hash) == Some(hash) {
            continue;
        }
        // The model holds this scan of the range now, not what the view sent
        // last of it, which a view back on it then sends again: without a
        // view the background scans the range the view left.
        if st.last_focus.is_some_and(|((start, end), _)| start < walk_end && from < end) {
            st.last_focus = None;
        }
        if let Outcome::Stop = send(tx, pin, ts, from, walk_end, runs) {
            return Outcome::Stop;
        }
    }
    Outcome::Continue
}

#[cfg(test)]
mod tests {
    use super::*;
    use mlv_core::VmaKind;

    fn vma(start: u64, name: Option<&str>) -> Vma {
        let (perms, offset, dev, inode, kind) = (Default::default(), 0, (0, 0), 0, VmaKind::Anon);
        Vma { start, end: start + 0x1000, perms, offset, dev, inode, name: name.map(Into::into), kind }
    }

    /// A call covers up to `MAPPINGS_A_CALL` mappings in a row, never one
    /// left out (`[vvar]`), nor the mappings on both sides of it.
    #[test]
    fn calls_cover_mappings_in_a_row_and_stop_at_those_left_out() {
        let mut vmas: Vec<Vma> = (0..100).map(|i| vma(0x10000 + i * 0x2000, None)).collect();
        vmas.push(vma(0x400000, Some("[vvar]")));
        vmas.push(vma(0x500000, None));
        vmas.push(vma(0x500000, None));
        vmas.last_mut().unwrap().end = 0x502000;
        vmas.push(vma(0xffffffffff600000, Some("[vsyscall]")));
        let maps = SharedMaps::default();
        maps.publish(&vmas);
        assert_eq!(maps.snapshot().len(), 102, "every mapping but those left out");
        let calls = maps.pieces(Method::Scan);
        let last = 0x10000 + 99 * 0x2000 + 0x1000;
        let middle = 0x10000 + 63 * 0x2000 + 0x1000;
        assert_eq!(*calls, vec![(0x10000, middle), (middle + 0x1000, last), (0x500000, 0x502000)]);
        assert_eq!(maps.pieces(Method::Read).len(), 102, "reading pagemap goes a mapping at a time");
    }
}
