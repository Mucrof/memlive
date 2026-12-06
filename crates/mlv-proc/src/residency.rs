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
use std::sync::atomic::{AtomicBool, Ordering};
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
use crate::target::Pin;

/// The scannable mappings, published by the poller after each snapshot.
#[derive(Debug, Default)]
pub struct SharedMaps {
    ranges: Mutex<Arc<Vec<(u64, u64)>>>,
}

impl SharedMaps {
    /// Publishes a new mapping list. Mappings the kernel cannot report on
    /// are left out: `[vvar]` and friends are special kernel pages, and
    /// `[vsyscall]` lies above the top of user space, where PAGEMAP_SCAN
    /// fails with EFAULT.
    pub fn publish(&self, vmas: &[Vma]) {
        let ranges: Vec<(u64, u64)> = vmas
            .iter()
            .filter(|v| !matches!(v.name.as_deref(), Some("[vvar]" | "[vvar_vclock]" | "[vsyscall]")))
            .filter(|v| v.start < 1 << 63)
            .map(|v| (v.start, v.end))
            .collect();
        if let Ok(mut r) = self.ranges.lock() {
            *r = Arc::new(ranges);
        }
    }

    pub(crate) fn snapshot(&self) -> Arc<Vec<(u64, u64)>> {
        self.ranges.lock().map(|r| r.clone()).unwrap_or_default()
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

/// Pages reported per background ioctl call. This bounds how long a single
/// call holds the target's memory-map lock (about a millisecond).
const BACKGROUND_MAX_PAGES: u64 = 1 << 16;

/// While write heat is collected, the target's soft-dirty bits are cleared
/// this often, which makes it the resolution of the heat: a page is seen
/// written by the scans until the next clear.
const HEAT_PERIOD: Duration = Duration::from_secs(1);

pub struct ResidencyWatcher {
    stop: Arc<AtomicBool>,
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
        let stop = Arc::new(AtomicBool::new(false));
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
        self.stop.store(true, Ordering::Relaxed);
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
    stop: &AtomicBool,
) {
    let mut st = State { last_focus: None, background_pos: 0, background_sent: HashMap::new() };
    let mut heat = Heat { path: format!("/proc/{pid}/clear_refs"), file: None, last_clear: None, failed: false };
    while !stop.load(Ordering::Relaxed) {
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
        let targets = maps.snapshot();
        if !targets.is_empty() {
            if let Outcome::Stop = scan_focus(&mut scanner, &targets, focus, tx, &mut st, pin) {
                return;
            }
            if let Outcome::Stop = scan_background(&mut scanner, &targets, cfg.background_budget, tx, &mut st, pin) {
                return;
            }
        }
        let busy = started.elapsed();
        let pause = cfg.period.saturating_sub(busy).max(busy.mul_f64(1.0 / cfg.max_duty - 1.0));
        let deadline = Instant::now() + pause;
        while !stop.load(Ordering::Relaxed) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5).min(deadline.saturating_duration_since(Instant::now())));
        }
    }
}

/// Scans `[start, end)` piece by piece, one mapping at a time.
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
        match scanner.scan(s.max(start), e.min(end), 0, out) {
            Ok(_) => {}
            Err(e) if e.raw_os_error() == Some(libc::ESRCH) => return Outcome::Stop,
            // The mapping may have disappeared since the poller saw it.
            Err(_) => {}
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

fn scan_focus(
    scanner: &mut PageScanner,
    targets: &[(u64, u64)],
    focus: &Focus,
    tx: &SyncSender<Message>,
    st: &mut State,
    pin: Option<&Pin>,
) -> Outcome {
    let Some((start, end)) = focus.get() else { return Outcome::Continue };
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
    send(tx, pin, ts, start, end, runs)
}

fn scan_background(
    scanner: &mut PageScanner,
    targets: &[(u64, u64)],
    budget: Duration,
    tx: &SyncSender<Message>,
    st: &mut State,
    pin: Option<&Pin>,
) -> Outcome {
    let deadline = Instant::now() + budget;
    let mut wrapped = false;
    while Instant::now() < deadline {
        // The mapping containing the current position, or the next one.
        let idx = targets.partition_point(|&(_, e)| e <= st.background_pos);
        let Some(&(s, e)) = targets.get(idx) else {
            if wrapped {
                break; // went all the way round within one budget
            }
            wrapped = true;
            st.background_pos = 0;
            continue;
        };
        let from = st.background_pos.max(s);
        let ts = monotonic_ns();
        let mut runs = Vec::new();
        let walk_end = match scanner.scan(from, e, BACKGROUND_MAX_PAGES, &mut runs) {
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
        if st.background_sent.insert((from, walk_end), hash) != Some(hash)
            && let Outcome::Stop = send(tx, pin, ts, from, walk_end, runs)
        {
            return Outcome::Stop;
        }
    }
    Outcome::Continue
}
