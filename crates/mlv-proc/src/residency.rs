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
//! whose memory is stable; but for ranges whose pages the model lost
//! meanwhile, which the sequencer names (see [`SharedMaps::rescan`]). Like
//! the poller, the thread limits its own duty cycle so that huge targets
//! slow it down instead of eating a whole core.

use std::collections::HashMap;
use std::collections::hash_map::DefaultHasher;
use std::fs::{File, OpenOptions};
use std::hash::{Hash, Hasher};
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use anyhow::Result;
use mlv_core::focus::Focus;
use mlv_core::pages::{PageRun, RangeSet};
use mlv_core::{Body, Event, Message, Source, Vma};

use crate::clock::monotonic_ns;
use crate::pagemap::{Method, PageScanner};
use crate::pause::Pause;
use crate::rest::Signs;
use crate::target::Pin;

/// What the collectors that read the program's memory tell one another: the
/// scannable mappings, published by the poller after each snapshot, and from
/// the sequencer, where it saw the model lose the pages scanned, whether
/// events changed the mappings since a snapshot was compared with them, and
/// when the model waits for the next snapshot.
#[derive(Debug, Default)]
pub struct SharedMaps {
    published: Mutex<Published>,
    rescan: Mutex<Rescan>,
    uncompared: AtomicBool,
    /// What the poller sleeps on between two rounds.
    poller: OnceLock<Arc<Pause>>,
}

/// See [`SharedMaps::rescan`].
#[derive(Debug, Default)]
struct Rescan {
    /// Until the residency scanner takes them.
    ranges: RangeSet,
    /// How many times ranges came.
    times: u64,
}

/// Ranges to scan again that are kept apart at most. With no scanner to take
/// them, a program that maps memory all the time would add to them for ever.
const MAX_RESCAN: usize = 1024;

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

    /// Has the pages of `ranges` sent again, also where a scan finds them as
    /// the last one sent did: the model no longer holds them (see
    /// `Reconciler::take_rescan`). Without it they would stay lost, for as
    /// long as they do not change. A scan covers the holes between the
    /// mappings published, so it may find a new mapping's pages before the
    /// poller reads of the mapping, which the model takes no page of until
    /// then. And a program may map a range again, or give its pages back,
    /// and have written them all by the next scan.
    pub fn rescan(&self, ranges: &RangeSet) {
        if ranges.is_empty() {
            return;
        }
        let Ok(mut rescan) = self.rescan.lock() else { return };
        rescan.times += 1;
        ranges.iter().for_each(|(s, e)| rescan.ranges.insert(s, e));
        if rescan.ranges.len() > MAX_RESCAN {
            // One range over them all.
            let ends = (rescan.ranges.iter().next(), rescan.ranges.iter().last());
            if let (Some((start, _)), Some((_, end))) = ends {
                rescan.ranges.insert(start, end);
            }
        }
    }

    /// What [`SharedMaps::rescan`] was given since the last call.
    pub(crate) fn take_rescan(&self) -> RangeSet {
        self.rescan.lock().map(|mut r| std::mem::take(&mut r.ranges)).unwrap_or_default()
    }

    /// How many times [`SharedMaps::rescan`] was given ranges.
    pub(crate) fn rescans(&self) -> u64 {
        self.rescan.lock().map_or(0, |r| r.times)
    }

    /// Whether the poller is to send its next snapshot also if it is like
    /// the last (see `Reconciler::uncompared`).
    pub(crate) fn uncompared(&self) -> bool {
        self.uncompared.load(Ordering::Relaxed)
    }

    pub(crate) fn set_uncompared(&self, uncompared: bool) {
        self.uncompared.store(uncompared, Ordering::Relaxed);
    }

    /// Lets [`SharedMaps::look_again`] end `pause`, the poller's between two rounds.
    pub(crate) fn polled_after(&self, pause: Arc<Pause>) {
        let _ = self.poller.set(pause);
    }

    /// Has the poller read the program's mappings now, and not at its next round, which
    /// can be two seconds away (see `Reconciler::take_look`).
    pub(crate) fn look_again(&self) {
        if let Some(pause) = self.poller.get() {
            pause.wake();
        }
    }

    pub(crate) fn snapshot(&self) -> Arc<Vec<(u64, u64)>> {
        self.published.lock().map(|p| p.mappings.clone()).unwrap_or_default()
    }

    /// The ranges a scan by `method` reads in a call each: several mappings
    /// in one for `PAGEMAP_SCAN`, which skips the holes between them, but a
    /// mapping at a time for reading pagemap, which costs 8 bytes for every
    /// page of a hole too.
    pub(crate) fn pieces(&self, method: Method) -> Arc<Vec<(u64, u64)>> {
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
    /// While the program is at rest (see `rest`), rounds rest too, but for
    /// a whole pass of the address space begun this often; `None`, they
    /// never rest.
    pub whole_at_rest: Option<Duration>,
}

impl Default for ResidencyConfig {
    fn default() -> Self {
        ResidencyConfig {
            period: Duration::from_millis(50),
            background_budget: Duration::from_millis(5),
            max_duty: 0.2,
            whole_at_rest: Some(crate::rest::WHOLE_EVERY),
        }
    }
}

/// Pages reported per ioctl call of the view's scan at most. This bounds how
/// long a single call holds the target's memory-map lock: 2 to 6 ms on the
/// development machine.
const MAX_PAGES_A_CALL: u64 = 1 << 16;

/// What a call of the background covers at most: a block of address space
/// of this size, aligned to it. On the development machine such a call took
/// 0.4 ms at most, 0.2 ms on average where every page is present and 30 µs
/// where one in 512 is; a call bounded by the pages it reports takes longer
/// the sparser the memory, 19 ms over 8 GiB with a page every 2 MiB. The
/// blocks lie where they lie whatever the program's pages, so a slice of the
/// address space ends where it ended in the last pass and, unchanged, is not
/// sent again; the budget is kept by the calls a round begins (see
/// [`scan_background`]).
const BACKGROUND_BLOCK: u64 = 16 << 20;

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

#[derive(Default)]
struct State {
    last_focus: Option<((u64, u64), u64)>,
    background_pos: u64,
    /// Hash of the last runs sent for each background slice, by slice range.
    background_sent: HashMap<(u64, u64), u64>,
    /// Where the model lost pages of `last_focus` since (see
    /// [`SharedMaps::rescan`]).
    focus_lost: RangeSet,
    /// How long a call of the background is expected to take: the longest
    /// of late, forgotten an eighth at a time.
    call_time: Duration,
    rest: Rest,
}

/// What the rounds know of the program at rest (see `rest`). Once a whole
/// pass of the background has seen the address space with nothing moved
/// since it began, rounds rest until something moves, or until the pass
/// began [`ResidencyConfig::whole_at_rest`] ago: then another pass.
#[derive(Default)]
struct Rest {
    /// As the last round began: the signs, whether scans report the
    /// soft-dirty bits, and the clears of write heat that may have changed
    /// what they report.
    last: Option<(Signs, bool, u64)>,
    /// The mappings published as the last round began. The poller
    /// publishes those it reads, which may come after a pass begun once the
    /// program stopped: a new list goes for a sign.
    mappings: Option<Arc<Vec<(u64, u64)>>>,
    clears: u64,
    /// The program's processor time before the last clear, if one was made.
    cleared_at: Option<Option<u64>>,
    /// The pass under way since the round that last saw nothing move: when
    /// it began, where, and whether it went past the end since.
    pass: Option<(Instant, u64, bool)>,
    /// When the last pass with nothing moved meanwhile began.
    settled: Option<Instant>,
}

impl Rest {
    /// Write heat was cleared, the program's processor time being `cpu`
    /// just before. A clear changes what scans see only of pages written
    /// since the last one: by the program only if it ran since.
    fn cleared(&mut self, cpu: Option<u64>) {
        if cpu.is_none() || self.cleared_at != Some(cpu) {
            self.clears += 1;
        }
        self.cleared_at = Some(cpu);
    }

    /// Whether this round rests, the program being `pid`, the mappings
    /// published `mappings`, scans reporting the soft-dirty bits if
    /// `soft_dirty`, the model having lost pages since the last round if
    /// `lost`, and a whole pass being due `every`.
    fn rests(
        &mut self,
        pid: u32,
        mappings: &Arc<Vec<(u64, u64)>>,
        soft_dirty: bool,
        lost: bool,
        every: Duration,
    ) -> bool {
        let signs = Signs::read(pid, self.last.as_ref().map(|(signs, _, _)| signs));
        let now = (signs, soft_dirty, self.clears);
        let same_maps = self.mappings.as_ref().is_some_and(|m| Arc::ptr_eq(m, mappings) || m == mappings);
        let still = !lost
            && same_maps
            && self.last.as_ref().is_some_and(|(signs, d, c)| now.0.still_since(signs) && (now.1, now.2) == (*d, *c));
        (self.last, self.mappings) = (Some(now), Some(mappings.clone()));
        if !still {
            (self.pass, self.settled) = (None, None);
            return false;
        }
        let rests = self.settled.is_some_and(|began| began.elapsed() < every);
        if rests {
            // The next pass begins once rounds go on.
            self.pass = None;
        }
        rests
    }
}

impl State {
    /// The model lost the pages of `ranges`: the next scans there are sent,
    /// whatever was sent last.
    fn lost(&mut self, ranges: &RangeSet) {
        if ranges.is_empty() {
            return;
        }
        self.background_sent.retain(|&(s, e), _| ranges.within(s, e).next().is_none());
        if let Some(((start, end), _)) = self.last_focus {
            ranges.within(start, end).for_each(|(s, e)| self.focus_lost.insert(s, e));
        }
    }

    /// The background goes on from `pos`. A pass back where it began has
    /// ended.
    fn move_to(&mut self, pos: u64) {
        self.background_pos = pos;
        if let Some((began, from, true)) = self.rest.pass
            && pos >= from
        {
            (self.rest.settled, self.rest.pass) = (Some(began), None);
        }
    }

    /// The background went past the end, on to the start. A pass that had
    /// already has ended: the mappings it began in are gone.
    fn wrap(&mut self) {
        match self.rest.pass {
            Some((began, _, true)) => (self.rest.settled, self.rest.pass) = (Some(began), None),
            Some((began, from, false)) => self.rest.pass = Some((began, from, true)),
            None => {}
        }
        self.move_to(0);
    }
}

enum Outcome {
    Continue,
    /// The process is gone or the viewer quit.
    Stop,
    /// Nothing uses the memory scanned any more: the program executed
    /// another, which has its own, or is about to end.
    Released,
}

/// Write heat: clearing the target's soft-dirty bits, after which the kernel
/// marks each page again when it is first written. The write that marks it
/// makes the target take a minor page fault, once per page and clear, which is
/// the cost of the overlay.
struct Heat {
    pid: u32,
    /// The program's `clear_refs`, opened when heat is first on, while the
    /// program runs, and written through from then on: a descriptor of a
    /// file of `/proc/PID` names the process it was opened for, where a
    /// write by the path reaches whichever process has the pid then. With
    /// the thread it was opened through (see [`Heat::clear`]).
    file: Option<(File, u32)>,
    last_clear: Option<Instant>,
    failed: bool,
    /// Clears made so far.
    clears: u64,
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
        match self.clear(pin) {
            Ok(true) => {
                self.last_clear = Some(Instant::now());
                self.clears += 1;
            }
            Ok(false) => {}
            // The process has ended, and its parent has reaped it.
            Err(e) if e.raw_os_error() == Some(libc::ESRCH) => return Outcome::Stop,
            Err(e) => self.fail(&e, tx),
        }
        Outcome::Continue
    }

    /// Clears the bits; `Ok(false)` if it did not, the program having ended
    /// or the threads written through exiting in turn. The kernel clears
    /// those of the memory of the thread `clear_refs` was opened through,
    /// on each write, and nothing once that thread has let go of the memory
    /// in its exit, without a word: a main thread that called
    /// `pthread_exit` while others run on has. So the file is opened through
    /// a thread that holds the memory (see
    /// [`crate::target::memory_thread`]). A thread that has begun to exit
    /// by the end of a write may have cleared nothing: the file is opened
    /// again through another, which writes again, twice at most.
    fn clear(&mut self, pin: Option<&Pin>) -> io::Result<bool> {
        let pid = self.pid;
        // A thread other than the main one is gone once it exits.
        let gone = |tid, e: &io::Error| tid != pid && matches!(e.raw_os_error(), Some(libc::ESRCH | libc::ENOENT));
        for _ in 0..3 {
            let (file, tid) = match &mut self.file {
                Some(open) => open,
                None => {
                    let tid = crate::target::memory_thread(pid);
                    // Every thread has begun to exit: the program is ending.
                    if tid == pid && crate::target::thread_exiting(pid, pid) {
                        return Ok(false);
                    }
                    let file =
                        match OpenOptions::new().write(true).open(crate::target::thread_path(pid, tid, "clear_refs")) {
                            Ok(file) => file,
                            Err(e) if gone(tid, &e) => continue,
                            Err(e) => return Err(e),
                        };
                    // Opened before the program had ended, the file is its
                    // own: no other process could have its pid until then.
                    if pin.is_some_and(Pin::ended) {
                        return Ok(false);
                    }
                    self.file.insert((file, tid))
                }
            };
            let tid = *tid;
            // "4" clears the soft-dirty bits of every page of the process.
            match file.write_all(b"4") {
                Ok(()) if !crate::target::thread_exiting(pid, tid) => return Ok(true),
                Err(e) if !gone(tid, &e) => return Err(e),
                _ => {}
            }
            self.file = None;
        }
        Ok(false)
    }

    fn fail(&mut self, e: &io::Error, tx: &SyncSender<Message>) {
        self.failed = true;
        let text = format!("memlive cannot show recent writes: /proc/{}/clear_refs: {e}", self.pid);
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
    let mut st = State::default();
    let mut heat = Heat { pid, file: None, last_clear: None, failed: false, clears: 0 };
    while !stop.stopped() {
        // Once the program has ended, its pid may name another process: the
        // watcher stops.
        if pin.is_some_and(Pin::ended) {
            return;
        }
        let started = Instant::now();
        let on = focus.heat();
        let before_clear = (on && cfg.whole_at_rest.is_some()).then(|| crate::target::cpu_time(pid));
        let clears = heat.clears;
        if let Outcome::Stop = heat.tick(on, tx, pin) {
            return;
        }
        if heat.clears != clears {
            st.rest.cleared(before_clear.flatten());
        }
        let soft_dirty = on && !heat.failed;
        scanner.set_soft_dirty(soft_dirty);
        let (targets, mappings) = (maps.pieces(scanner.method()), maps.snapshot());
        let lost = maps.take_rescan();
        st.lost(&lost);
        let rests =
            cfg.whole_at_rest.is_some_and(|every| st.rest.rests(pid, &mappings, soft_dirty, !lost.is_empty(), every));
        if !rests && !targets.is_empty() {
            let view = focus.get();
            let budget = cfg.background_budget;
            let scanned = match scan_focus(&mut scanner, &targets, view, tx, &mut st, pin) {
                Outcome::Continue => scan_background(&mut scanner, &targets, &mappings, view, budget, tx, &mut st, pin),
                other => other,
            };
            match scanned {
                Outcome::Continue => {}
                Outcome::Stop => return,
                Outcome::Released => match open_again(pid) {
                    Some(Ok(new)) => (scanner, st) = (new, State::default()),
                    Some(Err(e)) => {
                        let text = format!(
                            "the program executed another one, and memlive cannot see which of its \
                                            pages are in RAM: {e:#}"
                        );
                        let _ = tx.send(Message::warning(monotonic_ns(), mlv_core::Collector::Pages, text));
                        return;
                    }
                    // It ends, which its pin tells soon.
                    None if pin.is_some() => {}
                    None => return,
                },
            }
        }
        let busy = started.elapsed();
        let pause = cfg.period.saturating_sub(busy).max(busy.mul_f64(1.0 / cfg.max_duty - 1.0));
        // Woken early by the program's end, which the loop then sees.
        stop.sleep(pause, pin.and_then(Pin::fd));
    }
}

/// The page map of process `pid` as it is now, after the memory of the one
/// before was let go, or why it cannot be opened. `None` if the program is
/// ending. The process may be another by now, if the program has ended and its
/// pid is in use again: nothing found there is sent (see [`send`]).
fn open_again(pid: u32) -> Option<Result<PageScanner>> {
    if !crate::target::has_memory(pid) {
        return None;
    }
    let opened = PageScanner::open(pid);
    // An error means nothing if the program has begun to end since.
    (opened.is_ok() || crate::target::has_memory(pid)).then_some(opened)
}

/// Scans `[start, end)` piece by piece (see [`SharedMaps::pieces`]), in
/// calls of [`MAX_PAGES_A_CALL`] pages at most.
pub(crate) fn scan_pieces(
    scanner: &mut PageScanner,
    targets: &[(u64, u64)],
    start: u64,
    end: u64,
    out: &mut Vec<PageRun>,
) -> io::Result<()> {
    let first = targets.partition_point(|&(_, e)| e <= start);
    for &(s, e) in &targets[first..] {
        if s >= end {
            break;
        }
        let (mut pos, end) = (s.max(start), e.min(end));
        while pos < end {
            match scanner.scan(pos, end, MAX_PAGES_A_CALL, out)? {
                walked if walked > pos => pos = walked,
                _ => break,
            }
        }
    }
    Ok(())
}

/// What a scan begun at `ts` found of `[start, end)`.
fn found(ts: u64, start: u64, end: u64, runs: Vec<PageRun>) -> Event {
    Event::new(ts, Source::PageScan, Body::PageRuns { start, end, runs })
}

/// Sends what `scanner` found, if it is still true of the program: not if it
/// had ended when the scan was over, nor if it had let go of the memory, which
/// comes first (see `pagemap`). A program of a GiB is not told to have ended
/// until its pages have been given back.
fn send(tx: &SyncSender<Message>, pin: Option<&Pin>, scanner: &PageScanner, found: Vec<Event>) -> Outcome {
    if pin.is_some_and(Pin::ended) {
        return Outcome::Stop;
    }
    if !scanner.in_use() {
        return Outcome::Released;
    }
    match tx.send(Message::Events(found)) {
        Ok(()) => Outcome::Continue,
        Err(_) => Outcome::Stop,
    }
}

/// What of `runs`, sorted and disjoint, lies in `[start, end)`.
fn clipped(runs: &[PageRun], start: u64, end: u64) -> Vec<PageRun> {
    let first = runs.partition_point(|r| r.end <= start);
    let inside = runs[first..].iter().take_while(|r| r.start < end);
    inside.map(|r| PageRun { start: r.start.max(start), end: r.end.min(end), flags: r.flags }).collect()
}

/// Scans the range in view, `view`, whole, and sends what it finds if that
/// is not what it last sent; else only where the model lost the pages since.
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
    match scan_pieces(scanner, targets, start, end, &mut runs) {
        Ok(()) => {}
        Err(e) if e.raw_os_error() == Some(libc::ESRCH) => return Outcome::Released,
        // A scan that failed tells nothing of the pages.
        Err(_) => return Outcome::Continue,
    }
    let key = ((start, end), hash_runs(&runs));
    let lost = std::mem::take(&mut st.focus_lost);
    if st.last_focus == Some(key) {
        let again: Vec<Event> = lost.iter().map(|(s, e)| found(ts, s, e, clipped(&runs, s, e))).collect();
        return if again.is_empty() { Outcome::Continue } else { send(tx, pin, scanner, again) };
    }
    st.last_focus = Some(key);
    // The model holds this scan of the range now: what the background sent
    // of it before tells nothing of the model any more, and a page back as
    // it was then must be sent again once the view has moved on.
    st.background_sent.retain(|&(s, e), _| e <= start || s >= end);
    send(tx, pin, scanner, vec![found(ts, start, end, runs)])
}

/// Scans the rest of the address space, from where the last round stopped,
/// for `budget`. Not the range in view, `view`: [`scan_focus`] has just
/// scanned it whole, and does so at every round. A call begins only while
/// one as long as the longest of late fits in what is left of the budget (the
/// first of a round always does), and each covers a block at most (see
/// [`BACKGROUND_BLOCK`]): a round ends within one call of its budget, at
/// most about 0.4 ms past it on the development machine. A hole between two
/// of `mappings` is passed over, which a call over a whole block of it would
/// only find empty.
#[allow(clippy::too_many_arguments, reason = "a round's state, passed once")]
fn scan_background(
    scanner: &mut PageScanner,
    targets: &[(u64, u64)],
    mappings: &[(u64, u64)],
    view: Option<(u64, u64)>,
    budget: Duration,
    tx: &SyncSender<Message>,
    st: &mut State,
    pin: Option<&Pin>,
) -> Outcome {
    let deadline = Instant::now() + budget;
    let mut wrapped = false;
    let mut called = false;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() || (called && left < st.call_time) {
            break;
        }
        // The piece containing the current position, or the next one. Past
        // the last piece the background goes on from the first, once a
        // round, without looking at the time again: a wrap takes none, so
        // the check above still holds. Looking again could end the round
        // right after the wrap, at position 0, short of the first piece.
        let piece = loop {
            if st.rest.pass.is_none() {
                st.rest.pass = Some((Instant::now(), st.background_pos, false));
            }
            let idx = targets.partition_point(|&(_, e)| e <= st.background_pos);
            match targets.get(idx) {
                Some(&piece) => break Some(piece),
                None if wrapped => break None, // went all the way round within one budget
                None => {
                    wrapped = true;
                    st.wrap();
                }
            }
        };
        let Some((s, mut e)) = piece else { break };
        let mut from = st.background_pos.max(s);
        let next = mappings.partition_point(|&(_, end)| end <= from);
        if let Some(&(start, _)) = mappings.get(next)
            && start > from
        {
            from = start;
        }
        if from >= e {
            st.move_to(e);
            continue;
        }
        if let Some((view_start, view_end)) = view {
            if (view_start..view_end).contains(&from) {
                st.move_to(view_end);
                continue;
            }
            if from < view_start {
                e = e.min(view_start);
            }
        }
        let ts = monotonic_ns();
        let mut runs = Vec::new();
        let till = e.min((from / BACKGROUND_BLOCK + 1) * BACKGROUND_BLOCK);
        let began = Instant::now();
        let walk_end = match scanner.scan(from, till, 0, &mut runs) {
            Ok(w) => w.max(from + mlv_core::pages::PAGE_SIZE).min(till),
            Err(err) if err.raw_os_error() == Some(libc::ESRCH) => return Outcome::Released,
            // A scan that failed tells nothing of the pages: on to the next
            // piece.
            Err(_) => {
                st.move_to(e);
                continue;
            }
        };
        called = true;
        st.call_time = began.elapsed().max(st.call_time * 7 / 8);
        st.move_to(walk_end);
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
        match send(tx, pin, scanner, vec![found(ts, from, walk_end, runs)]) {
            Outcome::Continue => {}
            other => return other,
        }
    }
    Outcome::Continue
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::thread_time;
    use mlv_core::VmaKind;

    fn vma(start: u64, name: Option<&str>) -> Vma {
        let (perms, offset, dev, inode, kind) = (Default::default(), 0, (0, 0), 0, VmaKind::Anon);
        Vma { start, end: start + 0x1000, perms, offset, dev, inode, name: name.map(Into::into), kind }
    }

    /// Ranges to scan again that nothing takes stay few, and still hold
    /// every one given.
    #[test]
    fn ranges_to_scan_again_stay_few_and_cover_all_given() {
        let maps = SharedMaps::default();
        for i in 1..=3 * MAX_RESCAN as u64 {
            let mut one = RangeSet::default();
            one.insert(i * 0x10000, i * 0x10000 + 0x1000);
            maps.rescan(&one);
        }
        let ranges = maps.take_rescan();
        assert!(ranges.len() <= MAX_RESCAN, "{} ranges", ranges.len());
        assert!((1..=3 * MAX_RESCAN as u64).all(|i| ranges.covered(i * 0x10000, i * 0x10000 + 0x1000) == 0x1000));
        assert!(maps.take_rescan().is_empty());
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

    /// Fresh anonymous memory, unmapped when dropped. A page read maps the
    /// zero page there, which a scan reports present though it takes no
    /// memory.
    struct Anon(u64, u64);

    impl Anon {
        /// `len` bytes, each page read but those of `untouched`.
        fn new(len: u64, untouched: &[u64]) -> Anon {
            // SAFETY: a fresh private anonymous mapping, read only through
            // `Anon::read`.
            let p = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    len as usize,
                    libc::PROT_READ,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
                    -1,
                    0,
                )
            };
            assert_ne!(p, libc::MAP_FAILED);
            let anon = Anon(p as u64, p as u64 + len);
            for page in (0..len / mlv_core::pages::PAGE_SIZE).filter(|p| !untouched.contains(p)) {
                anon.read(page);
            }
            anon
        }

        fn read(&self, page: u64) {
            let at = self.0 + page * mlv_core::pages::PAGE_SIZE;
            assert!(at < self.1);
            // SAFETY: inside the mapping, which is readable.
            unsafe { std::ptr::read_volatile(at as *const u8) };
        }
    }

    impl Drop for Anon {
        fn drop(&mut self) {
            // SAFETY: unmapping exactly what `Anon::new` mapped.
            unsafe { libc::munmap(self.0 as *mut libc::c_void, (self.1 - self.0) as usize) };
        }
    }

    /// A round of the background ends within a call of its budget, on memory
    /// a single call of `MAX_PAGES_A_CALL` pages would take sixteen calls'
    /// time to scan, and ends where its last call stopped, past the region's
    /// start. Times are this thread's processor time, which a scan of its
    /// own process's pages is.
    ///
    /// A kernel built without steal time accounting
    /// (`CONFIG_PARAVIRT_TIME_ACCOUNTING`, as the development machine's is)
    /// charges the time its host takes the processor away to the thread that
    /// was running. A round can then seem to take milliseconds. Ten rounds of
    /// which one ran over are tried again, three times at most: a round that
    /// keeps running over fails every try.
    #[test]
    fn a_background_round_keeps_its_budget() {
        let region = Anon::new(512 << 20, &[]);
        let mut scanner = PageScanner::open(std::process::id()).unwrap();
        let block = region.0.next_multiple_of(BACKGROUND_BLOCK);
        let mut one = Duration::ZERO;
        for _ in 0..5 {
            let before = thread_time();
            scanner.scan(block, block + BACKGROUND_BLOCK, 0, &mut Vec::new()).unwrap();
            one = one.max(thread_time() - before);
        }
        let (tx, _rx) = std::sync::mpsc::sync_channel(1 << 16);
        let budget = one * 4;
        let all = [(region.0, region.1)];
        let mut tries = Vec::new();
        for _ in 0..3 {
            let mut st = State::default();
            let mut over = Vec::new();
            for round in 0..10 {
                let before = thread_time();
                scan_background(&mut scanner, &all, &all, None, budget, &tx, &mut st, None);
                let took = thread_time() - before;
                if took >= budget + one * 2 {
                    over.push(format!("round {round} took {took:?}"));
                }
                let pos = st.background_pos;
                assert!(pos > region.0, "round {round} ended at {pos:#x}, before the region at {:#x}", region.0);
            }
            if over.is_empty() {
                return;
            }
            tries.push(over.join(", "));
        }
        panic!("every try ran over, the budget {budget:?} and a call {one:?}: {tries:?}");
    }

    /// A slice of the background ends where it ended in the last pass: a
    /// pass over memory that has not changed sends nothing, and a page that
    /// turned present is sent again in its block's slice alone.
    #[test]
    fn a_change_is_sent_again_in_its_slice_alone() {
        let region = Anon::new(64 << 20, &[1]);
        let mut scanner = PageScanner::open(std::process::id()).unwrap();
        let (tx, rx) = std::sync::mpsc::sync_channel(1 << 16);
        let mut st = State::default();
        let (all, whole) = ([(region.0, region.1)], Duration::from_secs(5));
        scan_background(&mut scanner, &all, &all, None, whole, &tx, &mut st, None);
        assert!(rx.try_iter().count() >= 4, "a slice a block");
        scan_background(&mut scanner, &all, &all, None, whole, &tx, &mut st, None);
        assert_eq!(rx.try_iter().count(), 0, "the same slices, unchanged");
        region.read(1);
        scan_background(&mut scanner, &all, &all, None, whole, &tx, &mut st, None);
        let page = region.0 + mlv_core::pages::PAGE_SIZE;
        let block = page / BACKGROUND_BLOCK * BACKGROUND_BLOCK;
        let slice = (block.max(region.0), (block + BACKGROUND_BLOCK).min(region.1));
        let ranges: Vec<_> = rx
            .try_iter()
            .flat_map(|m| match m {
                Message::Events(events) => events,
                _ => Vec::new(),
            })
            .filter_map(|e| match e.body {
                Body::PageRuns { start, end, .. } => Some((start, end)),
                _ => None,
            })
            .collect();
        assert_eq!(ranges, vec![slice], "only the slice of the page");
    }

    /// The kernel refuses a scan that begins inside a page. A scan that failed,
    /// whatever the reason, tells nothing of the pages: above all not that none
    /// of them is in RAM.
    #[test]
    fn a_scan_that_failed_tells_nothing_of_the_pages() {
        let region = Anon::new(1 << 20, &[]);
        let mut scanner = PageScanner::open(std::process::id()).unwrap();
        let (tx, rx) = std::sync::mpsc::sync_channel(16);
        let mut st = State::default();
        let (inside, whole) = ([(region.0 + 8, region.1)], Duration::from_secs(5));
        scan_focus(&mut scanner, &inside, Some(inside[0]), &tx, &mut st, None);
        scan_background(&mut scanner, &inside, &inside, None, whole, &tx, &mut st, None);
        assert_eq!(rx.try_iter().count(), 0);
    }

    /// Soft-dirty pages of process `pid`: written since its bits were last
    /// cleared.
    fn soft_dirty(pid: u32) -> u64 {
        let crate::target::MapsRead::Live(maps) = crate::target::read_maps(pid).unwrap() else { panic!("no maps") };
        let mut scanner = PageScanner::open(pid).unwrap();
        scanner.set_soft_dirty(true);
        let mut runs = Vec::new();
        for v in maps.iter().filter(|v| v.name.as_deref() != Some("[vsyscall]")) {
            scanner.scan(v.start, v.end, 0, &mut runs).unwrap();
        }
        let dirty = runs.iter().filter(|r| r.flags.has(mlv_core::pages::PageFlags::SOFT_DIRTY));
        dirty.map(|r| (r.end - r.start) / mlv_core::pages::PAGE_SIZE).sum()
    }

    /// Write heat clears the soft-dirty bits of a program whose main thread
    /// ended while another runs on. The main thread's `clear_refs`, opened
    /// while it ran as the heat opens it when turned on, then takes writes
    /// that clear nothing: the heat writes through the other thread's.
    #[test]
    fn write_heat_clears_a_program_whose_main_thread_ended() {
        if !crate::pagemap::soft_dirty_supported() {
            return mlv_testkit::skip(mlv_testkit::Need::Kernel, "this kernel keeps no soft-dirty bits");
        }
        let Some(mut child) = crate::target::tests::LeaderExits::start() else { return };
        let pid = child.0.id();
        let mut main = OpenOptions::new().write(true).open(format!("/proc/{pid}/clear_refs")).unwrap();
        child.end_main_thread();
        main.write_all(b"4").expect("a write through the main thread's file");
        let dirty = soft_dirty(pid);
        assert!(dirty > 0, "nothing is cleared through the main thread's file");
        let mut heat = Heat { pid, file: Some((main, pid)), last_clear: None, failed: false, clears: 0 };
        assert!(heat.clear(None).unwrap(), "the heat cleared");
        assert_eq!(soft_dirty(pid), 0, "{dirty} pages were soft-dirty before");
    }
}
