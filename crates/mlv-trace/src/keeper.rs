//! The keeper: the thread of memlive's that reads each program the agent runs
//! in as the program exits. It copies the program's memory, for the leak scan
//! at its exit (see `mlv_core::leaks`), and reads its mappings and counters:
//! of a program that runs for milliseconds, the poller may have read /proc
//! once, before the heap was there.
//!
//! # A thread of its own
//!
//! The program waits at its exit until the copy is made (the agent's module
//! `exit`), so nothing may come before it: neither the records still in the
//! rings, which the reader turns into events as fast as the pipeline takes
//! them, nor another program's. The keeper sleeps until a program asks, at
//! the place it was given in the agent's header ([`ExitPlace`]), copies, and
//! lets it go on. The reader then sends what was read and the copy among the
//! program's other events, after every record older than them.
//!
//! # When memlive ends
//!
//! A program that waits for memlive must not wait for one that is gone,
//! killed say. The word it waits on is a robust futex of the keeper's: the
//! kernel keeps, for each thread, the address of a list of futexes it holds,
//! and as the thread ends, however it does, marks each with
//! `FUTEX_OWNER_DIED` and wakes whoever waits on it. The C library registers
//! such a list for each thread, for the robust mutexes of pthreads that the
//! thread locks. The keeper puts a list of its own in its place and gives the
//! C library's back as it ends: nothing it runs locks a robust mutex, which
//! Rust's standard library does not use. The list lies in memlive's own
//! memory. A robust mutex of pthreads in the shared memory would have the
//! kernel follow pointers the program can write.
//!
//! # What it trusts
//!
//! The program can write all of the header. Which process a place is for, and
//! whether it was copied already, are kept here: a program that asks twice, or
//! at a place not its own, gets no copy.

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::Instant;

use anyhow::{Context, Result, bail};
use mlv_core::leaks::ExitScan;
use mlv_core::{Body, Collector, Event, Layers, Source, VmaSnapshot};
use mlv_ebpf_common::agent::{
    EXIT_ASKED, EXIT_DONE, EXIT_LEFT, EXIT_PLACES, EXIT_READY, EXIT_TAKEN, EXIT_WAIT_NS, ExitPlace, Header,
};
use mlv_proc::exit_copy::{self, AtExit, EXIT_BUDGET, ExitingThread, State as Read};
use mlv_proc::target::Pin;

use crate::agent::{Share, Shared};

/// A process with a place, where it can ask for a copy.
struct Followed {
    pid: u32,
    pin: Option<Arc<Pin>>,
    /// The program memlive started or attached to, rather than one of its
    /// children.
    target: bool,
    stage: Stage,
}

/// How far a process is: it exits once.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    Running,
    /// It asked, and the keeper is at it.
    Asked,
    Done,
}

/// What the keeper and the reader share.
#[derive(Default)]
struct State {
    /// Who has each place.
    places: Mutex<[Option<Followed>; EXIT_PLACES]>,
    /// What was read, what the copies came to, and of which process, until the
    /// reader takes them.
    made: Mutex<Vec<(u32, Event)>>,
    stop: AtomicBool,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The keeper's thread. Dropping it waits for a copy under way; programs that
/// exit from then on go on at once.
pub(crate) struct Keeper {
    places: Places,
    thread: Option<JoinHandle<()>>,
}

/// The reader's side of the keeper: which processes may ask, and what the
/// copies came to.
#[derive(Clone)]
pub(crate) struct Places {
    shared: Arc<Shared>,
    state: Arc<State>,
}

impl Keeper {
    /// Starts the keeper, and waits until programs can wait for it. `wake`
    /// wakes the reader, which then takes what was made.
    pub(crate) fn spawn(shared: Arc<Shared>, clock: fn() -> u64, wake: fn(&Shared)) -> Result<Keeper> {
        let state = Arc::new(State::default());
        let (ready, is_ready) = std::sync::mpsc::sync_channel(1);
        let (on, of) = (shared.clone(), state.clone());
        let thread = thread::Builder::new()
            .name("mlv-exit".into())
            .spawn(move || {
                // A copy that fails so leaves the program without a leak scan,
                // and the fault says why; nothing collected is wrong for it.
                let report = |fault: Event| {
                    let pids: Vec<u32> = lock(&of.places).iter().flatten().map(|f| f.pid).collect();
                    lock(&of.made).extend(pids.into_iter().map(|pid| (pid, fault.clone())));
                    wake(&on);
                    true
                };
                mlv_core::fault::guard(Collector::Agent, Layers::NONE, clock, report, || {
                    run(&on, &of, clock, wake, ready)
                });
            })
            .context("cannot start the thread that copies programs at their exit")?;
        let keeper = Keeper { places: Places { shared, state }, thread: Some(thread) };
        match is_ready.recv() {
            Ok(Ok(())) => Ok(keeper),
            Ok(Err(e)) => Err(e),
            Err(_) => bail!("the thread that copies programs at their exit ended"),
        }
    }

    pub(crate) fn places(&self) -> &Places {
        &self.places
    }
}

impl Drop for Keeper {
    fn drop(&mut self) {
        self.places.state.stop.store(true, Ordering::Relaxed);
        let word = &self.places.shared.header().exit_wake;
        word.fetch_add(1, Ordering::SeqCst);
        wake_all(word);
        if let Some(t) = self.thread.take() {
            mlv_core::fault::join(t);
        }
    }
}

impl Places {
    /// Process `pid`, pinned by `pin`, may ask at its exit from now on. False
    /// if no place is free.
    pub(crate) fn follow(&self, pid: u32, pin: Option<Arc<Pin>>, target: bool) -> bool {
        let mut places = lock(&self.state.places);
        // A place whose process was copied, or has ended without asking, is
        // free, though the reader has not said so yet.
        let free = |f: &Followed| match f.stage {
            Stage::Running => f.pin.as_deref().is_some_and(Pin::ended),
            Stage::Asked => false,
            Stage::Done => true,
        };
        let Some(i) = places.iter().position(|p| p.as_ref().is_none_or(free)) else { return false };
        places[i] = Some(Followed { pid, pin, target, stage: Stage::Running });
        let place = &self.shared.header().exits[i];
        place.sp.store(0, Ordering::Relaxed);
        place.state.store(EXIT_READY, Ordering::Relaxed);
        place.pid.store(pid, Ordering::Release);
        true
    }

    /// Process `pid` is followed no more.
    pub(crate) fn leave(&self, pid: u32) {
        let mut places = lock(&self.state.places);
        for (i, p) in places.iter_mut().enumerate().filter(|(_, p)| p.as_ref().is_some_and(|f| f.pid == pid)) {
            *p = None;
            // Not the place of a process that waits: it would, until its
            // time is over. The keeper, which finds nobody there, lets it go.
            let _ = self.shared.header().exits[i].pid.compare_exchange(pid, 0, Ordering::Relaxed, Ordering::Relaxed);
        }
    }

    /// What was made since the last call, with the process each is of.
    pub(crate) fn take(&self) -> Vec<(u32, Event)> {
        std::mem::take(&mut *lock(&self.state.made))
    }
}

/// The keeper's loop.
fn run(
    shared: &Shared,
    state: &State,
    clock: fn() -> u64,
    wake: fn(&Shared),
    ready: std::sync::mpsc::SyncSender<Result<()>>,
) {
    let h = shared.header();
    let held = match Held::take(&h.keeper) {
        Ok(held) => held,
        Err(e) => {
            let _ = ready.send(Err(e));
            return;
        }
    };
    let _ = ready.send(Ok(()));
    // The copies of children take a tenth of the keeper's time at most: a
    // program can start thousands of short ones, each stopped and copied.
    let mut share = Share::new(Instant::now());
    while !state.stop.load(Ordering::Relaxed) {
        let seen = h.exit_wake.load(Ordering::SeqCst);
        let mut served = false;
        for (i, place) in h.exits.iter().enumerate() {
            if !matches!(place.state.load(Ordering::SeqCst), EXIT_ASKED | EXIT_LEFT) {
                continue;
            }
            served = true;
            let who = lock(&state.places)[i].as_mut().filter(|f| f.stage == Stage::Running).map(|f| {
                f.stage = Stage::Asked;
                (f.pid, f.pin.clone(), f.target)
            });
            if let Some((pid, pin, target)) = who {
                let events = serve(place, pid, pin.as_deref(), target, &mut share, clock);
                // Before the program goes on: once it has ended, the reader
                // finds these there.
                lock(&state.made).extend(events.into_iter().map(|e| (pid, e)));
                wake(shared);
            }
            place.state.store(EXIT_DONE, Ordering::SeqCst);
            held.let_waiters_look();
            if let Some(f) = &mut lock(&state.places)[i]
                && f.stage == Stage::Asked
            {
                f.stage = Stage::Done;
            }
        }
        if !served {
            // SAFETY: a futex wait on a valid, aligned word of the shared
            // mapping; it returns at once if the word no longer holds
            // `seen`, and whoever changes it wakes this thread.
            unsafe {
                libc::syscall(libc::SYS_futex, h.exit_wake.as_ptr(), libc::FUTEX_WAIT, seen, std::ptr::null::<u8>())
            };
        }
    }
}

/// Reads process `pid`, whose exiting thread waits at `place`, and copies its
/// memory, unless it went on already or too many children asked before it:
/// the events that tell what came of it.
fn serve(
    place: &ExitPlace,
    pid: u32,
    pin: Option<&Pin>,
    target: bool,
    share: &mut Share,
    clock: fn() -> u64,
) -> Vec<Event> {
    let scan = |ts, scan| Event::new(ts, Source::Agent, Body::ExitScan(Arc::new(scan)));
    let late = || {
        ExitScan::nothing(format!(
            "memlive did not get to it within the {} ms that a program waits at its exit",
            EXIT_WAIT_NS / 1_000_000
        ))
    };
    let started = Instant::now();
    if !target && !share.allows(started) {
        let why = "other child processes ended just before it, and copying them took all the time";
        return vec![scan(clock(), ExitScan::nothing(why))];
    }
    if place.state.compare_exchange(EXIT_ASKED, EXIT_TAKEN, Ordering::SeqCst, Ordering::SeqCst).is_err() {
        return vec![scan(clock(), late())];
    }
    let exiting = ExitingThread {
        tid: place.tid.load(Ordering::Relaxed),
        sp: place.sp.load(Ordering::Relaxed),
        registers: place.regs.iter().map(|r| r.load(Ordering::Relaxed)).collect(),
    };
    let waits = || place.state.load(Ordering::SeqCst) == EXIT_TAKEN;
    let AtExit { state, copy } = exit_copy::read(pid, pin, &exiting, EXIT_BUDGET, clock, waits);
    share.spend(started.elapsed());
    let mut events = state.map(told).unwrap_or_default();
    events.push(match copy {
        Ok(c) => scan(c.ts_ns, ExitScan::copied(c.image, c.stopped_ns)),
        Err(why) => scan(clock(), ExitScan::nothing(why)),
    });
    events
}

/// The mappings and counters `read` at a program's exit, as the poller tells
/// those it reads.
fn told(read: Read) -> Vec<Event> {
    let Read { started_ns, read_ns, vmas, counters } = read;
    let mut bodies = vec![Body::VmaSync(Box::new(VmaSnapshot { vmas, started_ns, calls: Vec::new() }))];
    bodies.extend(counters.map(|c| Body::Counters(Box::new(c))));
    bodies.into_iter().map(|body| Event::new(read_ns, Source::ProcPoll, body)).collect()
}

/// Wakes every thread that waits on the futex `word`, in any process.
fn wake_all(word: &AtomicU32) {
    // SAFETY: a futex wake on a valid, aligned word; waking no one is
    // harmless.
    unsafe { libc::syscall(libc::SYS_futex, word.as_ptr(), libc::FUTEX_WAKE, i32::MAX) };
}

// ----- the robust futex ----------------------------------------------------------

/// The kernel's `struct robust_list`: an entry, which points at the next, the
/// last one at the head.
#[repr(C)]
struct Entry {
    next: *mut Entry,
}

/// The kernel's `struct robust_list_head`: the first entry, how far each
/// futex lies from its entry, and an entry being added or taken out.
#[repr(C)]
struct ListHead {
    list: Entry,
    futex_offset: libc::c_long,
    pending: *mut Entry,
}

/// The word `Header::keeper`, held by the calling thread: it carries the
/// thread's id, and the kernel marks it as the thread ends (see the module).
struct Held<'a> {
    word: &'a AtomicU32,
    /// The list registered, of one entry. The kernel reads both as the
    /// thread ends: they stay where they are.
    _list: Box<(ListHead, Entry)>,
    /// What the C library had registered, and its size.
    before: (*mut ListHead, usize),
}

impl<'a> Held<'a> {
    /// Takes `word` for the calling thread.
    fn take(word: &'a AtomicU32) -> Result<Held<'a>> {
        let mut before: (*mut ListHead, usize) = (std::ptr::null_mut(), 0);
        // SAFETY: asks the kernel for this thread's list, into `before`.
        let got = unsafe { libc::syscall(libc::SYS_get_robust_list, 0, &mut before.0, &mut before.1) };
        if got != 0 {
            return Err(std::io::Error::last_os_error()).context("cannot get the thread's list of robust futexes");
        }
        let null = std::ptr::null_mut();
        let mut list =
            Box::new((ListHead { list: Entry { next: null }, futex_offset: 0, pending: null }, Entry { next: null }));
        let (head, entry) = (&raw mut list.0, &raw mut list.1);
        list.1.next = head.cast();
        list.0.list.next = entry;
        list.0.futex_offset = word.as_ptr() as libc::c_long - entry as libc::c_long;
        // SAFETY: the list is whole, and stays in place until the thread has
        // ended or the drop below has put the C library's back.
        let set = unsafe { libc::syscall(libc::SYS_set_robust_list, head, size_of::<ListHead>()) };
        if set != 0 {
            return Err(std::io::Error::last_os_error()).context("cannot register a robust futex");
        }
        // SAFETY: gettid has no preconditions.
        word.store(unsafe { libc::gettid() } as u32, Ordering::SeqCst);
        Ok(Held { word, _list: list, before })
    }

    /// Wakes the programs that wait, so that each looks at its place: the
    /// bit that says they wait is cleared first, and one about to wait finds
    /// the word changed.
    fn let_waiters_look(&self) {
        self.word.fetch_and(!libc::FUTEX_WAITERS, Ordering::SeqCst);
        wake_all(self.word);
    }
}

impl Drop for Held<'_> {
    /// Leaves the word as the kernel would, and gives the C library's list
    /// back, before this one goes.
    fn drop(&mut self) {
        self.word.store(libc::FUTEX_OWNER_DIED, Ordering::SeqCst);
        wake_all(self.word);
        // SAFETY: the list that was registered before, which the C library
        // keeps for the thread's life.
        unsafe { libc::syscall(libc::SYS_set_robust_list, self.before.0, self.before.1) };
    }
}

const _: () = assert!(std::mem::offset_of!(Header, keeper) % 4 == 0);

#[cfg(test)]
mod tests {
    use super::*;

    /// What the kernel has registered for this thread.
    fn registered() -> *mut ListHead {
        let (mut list, mut size) = (std::ptr::null_mut(), 0usize);
        // SAFETY: asks the kernel for this thread's list, into the two.
        assert_eq!(unsafe { libc::syscall(libc::SYS_get_robust_list, 0, &mut list, &mut size) }, 0);
        list
    }

    /// Waits on `word` while it holds `seen`, as a program does at its exit,
    /// for ten seconds at most.
    fn wait(word: &AtomicU32, seen: u32) {
        let most = libc::timespec { tv_sec: 10, tv_nsec: 0 };
        // SAFETY: a futex wait on a valid, aligned word.
        unsafe { libc::syscall(libc::SYS_futex, word.as_ptr(), libc::FUTEX_WAIT, seen, &most) };
    }

    /// A thread that ends while it holds the word, as each does when memlive
    /// is killed, leaves the kernel's mark there, and whoever waits wakes.
    #[test]
    fn a_thread_that_ends_holding_the_word_wakes_who_waits() {
        let word = Arc::new(AtomicU32::new(0));
        let (go, gone) = std::sync::mpsc::channel::<()>();
        let held = word.clone();
        let holder = thread::spawn(move || {
            std::mem::forget(Held::take(&held).unwrap());
            let _ = gone.recv();
        });
        while word.load(Ordering::SeqCst) == 0 {
            thread::yield_now();
        }
        let tid = word.load(Ordering::SeqCst);
        // As the agent asks: the bit that says someone waits, then the wait.
        word.fetch_or(libc::FUTEX_WAITERS, Ordering::SeqCst);
        let started = Instant::now();
        let waiter = thread::spawn({
            let word = word.clone();
            move || wait(&word, tid | libc::FUTEX_WAITERS)
        });
        drop(go);
        holder.join().unwrap();
        waiter.join().unwrap();
        assert!(started.elapsed().as_secs() < 5, "woken, rather than out of time");
        assert_eq!(word.load(Ordering::SeqCst) & libc::FUTEX_OWNER_DIED, libc::FUTEX_OWNER_DIED);
    }

    /// Given up, the word says so, and the C library's own list is back.
    #[test]
    fn the_c_library_gets_its_list_back() {
        let word = AtomicU32::new(0);
        let before = registered();
        let held = Held::take(&word).unwrap();
        // SAFETY: gettid has no preconditions.
        assert_eq!(word.load(Ordering::SeqCst), unsafe { libc::gettid() } as u32);
        assert_ne!(registered(), before);
        drop(held);
        assert_eq!((word.load(Ordering::SeqCst), registered()), (libc::FUTEX_OWNER_DIED, before));
    }
}
