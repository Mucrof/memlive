//! Under a multi-threaded mmap/munmap storm, the model built from eBPF events
//! matches /proc/<pid>/maps with zero drift; and where the kernel skipped the
//! programs' runs, which leaves the model to drift, the tracer says so.
//!
//! Needs root (eBPF). Without it the test says it skips and passes; run it
//! with `cargo test -p mlv-testbed --no-run` and then the printed test
//! binary under sudo. The tests run one at a time (see [`alone`]).

use std::io::{BufRead, BufReader, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};
use std::time::{Duration, Instant};

mod common;

use common::{Pipeline, snapshot, snapshot_beside};
use mlv_core::{Body, Collector, Event, Layer, Loss, Message, Model, PendingCall, PendingChange};
use mlv_proc::poller::PendingCalls;
use mlv_proc::target::{MapsRead, read_maps};
use mlv_proc::{PollConfig, Poller};
use mlv_testkit::{Need, skip};
use mlv_trace::{AllocMode, TraceConfig, Tracer};

/// Which permissions each mapped page has, as sorted (start, end, perms)
/// runs with adjacent equal runs merged: the substance of an address space,
/// independent of how it is split into mappings.
fn coverage<'a>(vmas: impl Iterator<Item = &'a mlv_core::Vma>) -> Vec<(u64, u64, String)> {
    let mut out: Vec<(u64, u64, String)> = Vec::new();
    for v in vmas {
        // The main stack grows without a system call; vsyscall is outside
        // the user address space and never changes.
        if matches!(v.name.as_deref(), Some("[stack]" | "[vsyscall]")) {
            continue;
        }
        let perms = v.perms.to_string();
        match out.last_mut() {
            Some(last) if last.1 == v.start && last.2 == perms => last.1 = v.end,
            _ => out.push((v.start, v.end, perms)),
        }
    }
    out
}

/// What the model has nothing at in the ranges it has never known (see
/// `Reconciler::unknown`), sorted.
fn never_known(model: &Model, unknown: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    for &(s, e) in unknown {
        let mut pos = s;
        for v in model.overlapping(s, e) {
            if v.start > pos {
                out.push((pos, v.start));
            }
            pos = pos.max(v.end);
        }
        if pos < e {
            out.push((pos, e));
        }
    }
    out
}

/// `cov` without what lies in `gaps` (sorted, disjoint).
fn without(cov: &[(u64, u64, String)], gaps: &[(u64, u64)]) -> Vec<(u64, u64, String)> {
    let mut out = Vec::new();
    for (s, e, perms) in cov {
        let mut pos = *s;
        for &(gs, ge) in gaps.iter().filter(|&&(gs, ge)| gs < *e && ge > *s) {
            if gs > pos {
                out.push((pos, gs, perms.clone()));
            }
            pos = pos.max(ge);
        }
        if pos < *e {
            out.push((pos, *e, perms.clone()));
        }
    }
    out
}

/// One test at a time: `runs_the_kernel_skipped_are_warned_of` makes the
/// kernel skip the runs of every tracepoint program on a processor, those of
/// the other tests' tracers too, which would then warn.
fn alone() -> MutexGuard<'static, ()> {
    static ALONE: Mutex<()> = Mutex::new(());
    ALONE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Events the storm goes on until the test has seen, past its time.
const ENOUGH_EVENTS: usize = 12_000;

#[test]
fn a_traced_model_does_not_drift_under_an_mmap_storm() {
    if !common::is_root() {
        return skip(Need::Root, "eBPF needs root (run the test binary with sudo)");
    }
    let _alone = alone();
    let seconds = common::storm_seconds(3);
    let storm = Duration::from_secs(seconds.parse().unwrap());
    let mut child = Command::new(env!("CARGO_BIN_EXE_mlv-testbed"))
        .args(["mmap-storm", &std::env::var("MLV_DRIFT_THREADS").unwrap_or("8".into()), &seconds, "until-told"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("starting the testbed");
    let started = Instant::now();
    let mut storming = child.stdin.take();
    let pid = child.id();
    let (tx, rx) = mpsc::sync_channel(1 << 16);
    // Only the address space is checked here, not allocation tracing.
    let cfg = TraceConfig { alloc: AllocMode::Off, ..TraceConfig::default() };
    let tracer = Tracer::start(pid, cfg, tx, None).expect("starting eBPF tracing");
    assert!(tracer.missing.is_empty(), "{:?}", tracer.missing);

    // The same pipeline as memlive: sequencer, then reconciler, then model.
    let mut p = Pipeline::new();
    // The starting point: one snapshot, then only events.
    let calls = tracer.pending_calls();
    p.feed(vec![snapshot_beside(pid, Some(&*calls))], false);

    let (quiet_tx, quiet_rx) = mpsc::channel();
    let stdout = child.stdout.take().unwrap();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if line == "quiet" {
                let _ = quiet_tx.send(());
            }
        }
    });
    let deadline = Instant::now() + Duration::from_secs(120) + 3 * storm;
    let mut quiet = false;
    loop {
        assert!(Instant::now() < deadline, "the testbed never went quiet");
        // Past its time, the storm goes on until enough of it has been
        // seen, for up to three times as long: a loaded machine (the
        // emulated one, beside builds) runs it a few times slower. Its
        // input's end stops it.
        let past = started.elapsed();
        if past >= storm && (p.events > ENOUGH_EVENTS || past >= 3 * storm) {
            drop(storming.take());
        }
        quiet = quiet || quiet_rx.try_recv().is_ok();
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(Message::Events(batch)) => {
                if let Some(w) = common::said(&batch) {
                    panic!("tracer warning: {w}");
                }
                p.feed(batch, false)
            }
            Ok(Message::Warning(w)) => panic!("tracer warning: {w}"),
            Ok(Message::KeyframeWanted(_)) => {}
            // Quiet, and nothing more for a while: every record has been
            // read from the ring and processed. (Processing can lag far
            // behind the storm in a debug build.)
            Err(_) if quiet => break,
            Err(_) => p.feed(Vec::new(), false),
        }
    }
    let stats = tracer.stats();
    let lost = stats.lost.load(std::sync::atomic::Ordering::Relaxed);
    // Release what the sequencer still holds, then look at the model.
    p.feed(Vec::new(), true);
    let before = coverage(p.model.vmas());
    // Where a mapping made before tracing started changed during the first
    // comparison's read, the model has never known what is there: the next
    // comparison tells it, without counting drift.
    let gaps = never_known(&p.model, p.unknown());
    // Now compare with reality.
    p.feed(vec![snapshot_beside(pid, Some(&*calls))], true);
    let (model, history, events) = (&p.model, &p.history, p.events);
    let MapsRead::Live(truth) = read_maps(pid).unwrap() else { panic!() };
    let _ = child.kill();
    let _ = child.wait();
    drop(tracer);

    // Calls in flight when tracing started on the running storm are counted
    // as such: the snapshot taken after the attach holds what they did. Nothing
    // else may be lost.
    let ledger = model.ledger();
    let in_flight: u64 = [Layer::Mappings, Layer::Threads].map(|l| ledger.count(Loss::EbpfInFlight(l))).iter().sum();
    eprintln!(
        "{events} events, {lost} lost ({}), drift {} bytes, {} syncs, {} bytes never known",
        ledger.summary(),
        model.drift_bytes(),
        model.syncs(),
        gaps.iter().map(|(s, e)| e - s).sum::<u64>()
    );
    assert!(events > 10_000, "the storm produced only {events} events");
    assert_eq!(lost - in_flight, 0, "events were lost, so drift would be expected: {}", ledger.summary());
    let truth = coverage(truth.iter());
    assert_eq!(coverage(model.vmas()), truth, "the comparison after the storm corrects the model");
    let truth = without(&truth, &gaps);
    if before != truth {
        let only_model: Vec<_> = before.iter().filter(|r| !truth.contains(r)).take(10).collect();
        let only_proc: Vec<_> = truth.iter().filter(|r| !before.contains(r)).take(10).collect();
        // What happened to the first wrong range, for diagnosis.
        let pick: usize = std::env::var("MLV_DRIFT_PICK").ok().and_then(|v| v.parse().ok()).unwrap_or(0);
        let all: Vec<_> = only_model.iter().chain(only_proc.iter()).collect();
        let (s, e, _) = (*all[pick.min(all.len() - 1)]).clone();
        eprintln!("history of {s:x}-{e:x}:");
        // Replay and find the event after which `s` stopped being mapped
        // although /proc says it is.
        let mut replay = Model::default();
        let _: &Model = model;
        let mut prev: Option<String> = None;
        for (i, ev) in history.iter().enumerate() {
            replay.apply(ev.clone());
            let now = replay.vma_at(s).map(|v| format!("{:x}-{:x} {}", v.start, v.end, v.perms));
            if prev.is_some() && now.is_none() {
                eprintln!("  #{i} removed it ({prev:?}): {} {:?} {:x?}", ev.ts_ns, ev.src, ev.body);
            }
            prev = now;
        }
        // The changes of that range (a move's two ranges apart), and the
        // comparisons, which say when their snapshot was read.
        let touches = |ev: &&mlv_core::Event| {
            matches!(ev.body, mlv_core::Body::Synced { .. }) || ev.body.ranges().iter().any(|&(a, b)| a < e && b > s)
        };
        for ev in history.iter().filter(touches) {
            eprintln!("{} {:?} {:x?}", ev.ts_ns, ev.src, ev.body);
        }
        panic!("drift: model only {only_model:x?}\n/proc only {only_proc:x?}");
    }
    assert_eq!(model.drift_bytes(), 0);
}

/// The tracer's calls in progress, counted by what they change.
#[derive(Debug)]
struct Counted {
    calls: Arc<dyn PendingCalls>,
    /// Told to change a range, to map memory somewhere, to move the break,
    /// to attach a System V segment and to detach one.
    told: [AtomicUsize; 5],
}

impl PendingCalls for Counted {
    fn pending(&self, pid: u32) -> Vec<PendingCall> {
        let calls = self.calls.pending(pid);
        for call in &calls {
            let kind = match call.change {
                PendingChange::Within(..) => 0,
                PendingChange::Somewhere(_) => 1,
                PendingChange::Break(_) => 2,
                PendingChange::Attach(_) => 3,
                PendingChange::Detach(_) => 4,
            };
            self.told[kind].fetch_add(1, Ordering::Relaxed);
        }
        calls
    }
}

/// /proc shows what a system call does to the address space before the call
/// returns, which may take long, and only then does an event tell it. A
/// comparison made meanwhile finds no drift, also not where a call waits for
/// another thread's.
#[test]
fn calls_in_progress_are_no_drift() {
    if !common::is_root() {
        return skip(Need::Root, "eBPF needs root (run the test binary with sudo)");
    }
    let _alone = alone();
    let child = Command::new(env!("CARGO_BIN_EXE_mlv-testbed"))
        .args(["long-calls", "96", &common::storm_seconds(4)])
        .stdout(Stdio::piped())
        .spawn()
        .expect("starting the testbed");
    let pid = child.id();
    let mut child = Reaped(child);
    let mut lines = BufReader::new(child.0.stdout.take().unwrap()).lines();
    let (quiet_tx, quiet_rx) = mpsc::channel();
    std::thread::spawn(move || {
        if lines.any(|l| l.is_ok_and(|l| l == "quiet")) {
            let _ = quiet_tx.send(());
        }
    });
    let (tx, rx) = mpsc::sync_channel(1 << 16);
    let cfg = TraceConfig { alloc: AllocMode::Off, ..TraceConfig::default() };
    let tracer = Tracer::start(pid, cfg, tx.clone(), None).expect("starting eBPF tracing");
    let counted = Arc::new(Counted { calls: tracer.pending_calls(), told: Default::default() });
    let cfg = PollConfig {
        interval: Duration::from_millis(4),
        smaps_interval: None,
        always_sync: true,
        pending: Some(counted.clone()),
        ..PollConfig::default()
    };
    let poller = Poller::spawn(pid, cfg, None, tx);
    let mut p = Pipeline::new();
    let mut drifted = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut quiet_at = None;
    // A while longer than the events wait to be put in order.
    while quiet_at.is_none_or(|t: Instant| t.elapsed() < Duration::from_secs(1)) {
        assert!(Instant::now() < deadline, "the testbed never went quiet");
        if quiet_at.is_none() && quiet_rx.try_recv().is_ok() {
            quiet_at = Some(Instant::now());
        }
        let before = (p.model.drift_bytes(), p.history.len());
        match rx.recv_timeout(Duration::from_millis(20)) {
            Ok(Message::Events(mut batch)) => {
                // The poller says when it cannot keep the pace asked for.
                batch.retain(|e| !matches!(e.body, Body::Warning { from: Collector::Poller, .. }));
                if let Some(w) = common::said(&batch) {
                    panic!("warning: {w}");
                }
                p.feed(batch, false);
            }
            Ok(Message::Warning(w)) => panic!("warning: {w}"),
            Ok(Message::KeyframeWanted(_)) => {}
            Err(_) => p.feed(Vec::new(), false),
        }
        if p.model.drift_bytes() != before.0 {
            drifted.extend(p.history[before.1..].iter().filter(|e| e.src == mlv_core::Source::Reconcile).cloned());
        }
    }
    drop(poller);
    let told = counted.told.each_ref().map(|n| n.load(Ordering::Relaxed));
    eprintln!("{} comparisons, {} bytes of drift, calls told {told:?}", p.model.syncs(), p.model.drift_bytes());
    assert!(told[..3].iter().all(|&n| n > 0), "no comparison met a call that changes a range, maps or moves the break");
    assert_eq!(p.model.drift_bytes(), 0, "{:#?}", &drifted[..drifted.len().min(6)]);
    let MapsRead::Live(truth) = read_maps(pid).unwrap() else { panic!("the testbed ended") };
    assert_eq!(coverage(p.model.vmas()), coverage(truth.iter()));
}

/// A program that attaches and detaches System V shared memory, among other
/// changes of those mappings, and had one segment attached already as tracing
/// started: every attach is told by eBPF, at the size it was mapped with and
/// with the stack of the call that made it, and comparisons with /proc find
/// no drift, also while an attach or a detach is in progress. Its memory is
/// locked, so that the kernel fills a segment as it attaches it, and some
/// calls take tens of milliseconds.
#[test]
fn system_v_segments_are_traced_without_drift() {
    if !common::is_root() {
        return skip(Need::Root, "eBPF needs root (run the test binary with sudo)");
    }
    let _alone = alone();
    let child = Command::new(env!("CARGO_BIN_EXE_mlv-testbed"))
        .args(["shm", "20", "locked"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("starting the testbed");
    let pid = child.id();
    let mut child = Reaped(child);
    let mut lines = BufReader::new(child.0.stdout.take().unwrap()).lines();
    assert_eq!(lines.next().and_then(Result::ok).as_deref(), Some("ready"));
    let (said, heard) = mpsc::channel();
    std::thread::spawn(move || lines.map_while(Result::ok).try_for_each(|l| said.send(l)));
    let (tx, rx) = mpsc::sync_channel(1 << 16);
    let cfg = TraceConfig { alloc: AllocMode::Off, ..TraceConfig::default() };
    let tracer = Tracer::start(pid, cfg, tx.clone(), None).expect("starting eBPF tracing");
    assert!(tracer.missing.is_empty(), "{:?}", tracer.missing);
    let counted = Arc::new(Counted { calls: tracer.pending_calls(), told: Default::default() });
    let cfg = PollConfig {
        interval: Duration::from_millis(4),
        smaps_interval: None,
        always_sync: true,
        pending: Some(counted.clone()),
        ..PollConfig::default()
    };
    let poller = Poller::spawn(pid, cfg, None, tx);
    let mut p = Pipeline::new();
    let deadline = Instant::now() + Duration::from_secs(120);
    // The poller's first snapshot, before the program goes on: the model
    // then has the segment attached before tracing started, which the
    // program detaches first.
    while p.model.syncs() == 0 {
        assert!(Instant::now() < deadline, "no snapshot of the testbed");
        match rx.recv_timeout(Duration::from_millis(20)) {
            Ok(Message::Events(batch)) => p.feed(batch, false),
            _ => p.feed(Vec::new(), false),
        }
    }
    child.0.stdin.take().unwrap().write_all(b"go\n").unwrap();
    let mut drifted = Vec::new();
    let mut counts = None;
    let mut quiet_at = None;
    // A while longer than the events wait to be put in order.
    while quiet_at.is_none_or(|t: Instant| t.elapsed() < Duration::from_secs(1)) {
        assert!(Instant::now() < deadline, "the testbed never went quiet");
        for line in heard.try_iter() {
            if let Some((a, d)) = line.strip_prefix("attached ").and_then(|l| l.split_once(" detached ")) {
                counts = Some((a.parse::<usize>().unwrap(), d.parse::<usize>().unwrap()));
            }
            if line == "quiet" {
                quiet_at = Some(Instant::now());
            }
        }
        let before = (p.model.drift_bytes(), p.history.len());
        match rx.recv_timeout(Duration::from_millis(20)) {
            Ok(Message::Events(mut batch)) => {
                // The poller says when it cannot keep the pace asked for.
                batch.retain(|e| !matches!(e.body, Body::Warning { from: Collector::Poller, .. }));
                if let Some(w) = common::said(&batch) {
                    panic!("warning: {w}");
                }
                p.feed(batch, false);
            }
            Ok(Message::Warning(w)) => panic!("warning: {w}"),
            Ok(Message::KeyframeWanted(_)) => {}
            Err(_) => p.feed(Vec::new(), false),
        }
        if p.model.drift_bytes() != before.0 {
            drifted.extend(p.history[before.1..].iter().filter(|e| e.src == mlv_core::Source::Reconcile).cloned());
        }
    }
    drop(poller);
    p.feed(Vec::new(), true);
    let lost = tracer.stats().lost.load(Ordering::Relaxed);
    let told = counted.told.each_ref().map(|n| n.load(Ordering::Relaxed));
    let (attached, detached) = counts.expect("the testbed's counts");
    // The attaches eBPF told: the size each was mapped with, and its stack.
    let sizes: Vec<(u64, mlv_core::heap::StackId)> = p
        .history
        .iter()
        .filter(|e| e.src == mlv_core::Source::Ebpf)
        .filter_map(|e| match &e.body {
            Body::Map { vma, stack } if vma.attached_at().is_some() => Some((vma.len(), *stack)),
            _ => None,
        })
        .collect();
    eprintln!(
        "{attached} attaches, {detached} detaches, {} told; {} comparisons, {} bytes of drift, calls told {told:?}",
        sizes.len(),
        p.model.syncs(),
        p.model.drift_bytes()
    );
    assert_eq!(lost, 0, "{}", p.model.ledger().summary());
    assert_eq!(sizes.len(), attached, "every attach is told");
    let page = 4096;
    let made = [5 * page, 16 * page, 256 * page, 32 << 20, 8 * page];
    assert!(sizes.iter().all(|(len, _)| made.contains(len)), "{sizes:?}");
    assert!(sizes.iter().all(|&(_, stack)| stack != mlv_core::heap::NO_STACK), "{sizes:?}");
    assert!(told[3] > 0 && told[4] > 0, "no comparison met an attach or a detach in progress: {told:?}");
    assert_eq!(p.model.drift_bytes(), 0, "{:#?}", &drifted[..drifted.len().min(6)]);
    let MapsRead::Live(truth) = read_maps(pid).unwrap() else { panic!("the testbed ended") };
    assert_eq!(coverage(p.model.vmas()), coverage(truth.iter()));
    let kept: Vec<_> = p.model.vmas().filter(|v| v.attached_at().is_some()).collect();
    assert!(matches!(kept[..], [v] if v.len() == 8 * page), "the segment kept: {kept:#?}");
}

/// `held_calls.c`, whose calls stay in progress until it is told to let them
/// return: as it starts, those of its first step.
struct Held {
    program: Reaped,
    input: ChildStdin,
    lines: mpsc::Receiver<String>,
}

impl Held {
    fn start() -> Option<Held> {
        let mut program = Command::new(mlv_testkit::programs::held_calls()?)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("starting the program that holds its calls");
        let (input, output) = (program.stdin.take().unwrap(), program.stdout.take().unwrap());
        let (said, lines) = mpsc::channel();
        std::thread::spawn(move || BufReader::new(output).lines().map_while(Result::ok).try_for_each(|l| said.send(l)));
        let held = Held { program: Reaped(program), input, lines };
        held.says("held");
        Some(held)
    }

    fn pid(&self) -> u32 {
        self.program.0.id()
    }

    fn says(&self, what: &str) {
        assert_eq!(self.lines.recv_timeout(Duration::from_secs(60)).as_deref(), Ok(what));
    }

    /// Lets the calls held return, and waits until those of the next step
    /// are held, or it is `done`.
    fn go_on(&mut self, next: &str) {
        self.input.write_all(b"\n").unwrap();
        self.says("returned");
        self.says(next);
    }

    /// `len` pages from page `from` on of the region that call `i` is about.
    fn pages(i: u64, from: u64, len: u64) -> (u64, u64) {
        (0x10_0000_0000 + (i << 24) + 4096 * from, 4096 * len)
    }
}

/// Tracing starts in the middle of two calls, whose entry it does not see.
/// They are told all the same as they return, and none counts as lost: the
/// kernel keeps the arguments they were entered with until then. A call that
/// memlive does not tell, as one that only lets the kernel reclaim pages
/// later, is not told for having no state either.
#[test]
fn calls_in_progress_as_tracing_starts_are_told() {
    if !common::is_root() {
        return skip(Need::Root, "eBPF needs root (run the test binary with sudo)");
    }
    let Some(mut held) = Held::start() else { return };
    let _alone = alone();
    let (tx, rx) = mpsc::sync_channel(1 << 16);
    let cfg = TraceConfig { alloc: AllocMode::Off, ..TraceConfig::default() };
    let _tracer = Tracer::start(held.pid(), cfg, tx, None).expect("starting eBPF tracing");
    held.go_on("held");
    held.go_on("held");
    // Until the second step's call is told, and with it all that came before.
    let unmaps = |b: &Body, range| matches!(*b, Body::Unmap { start, len, .. } if (start, len) == range);
    let discards = |b: &Body, range| matches!(*b, Body::Discard { start, len, .. } if (start, len) == range);
    let mut told: Vec<Body> = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !told.iter().any(|b| unmaps(b, Held::pages(2, 24, 16))) {
        assert!(Instant::now() < deadline, "not told: {told:#x?}");
        if let Ok(Message::Events(batch)) = rx.recv_timeout(Duration::from_millis(100)) {
            told.extend(batch.into_iter().map(|e| e.body));
        }
    }
    let times = |is: &dyn Fn(&Body) -> bool| told.iter().filter(|b| is(b)).count();
    assert_eq!(times(&|b| unmaps(b, Held::pages(0, 0, 64))), 1, "the munmap in progress: {told:#x?}");
    assert_eq!(times(&|b| discards(b, Held::pages(1, 0, 64))), 1, "the madvise in progress: {told:#x?}");
    assert_eq!(times(&|b| matches!(b, Body::Lost { .. })), 0, "{told:#x?}");
}

/// Calls that last, each in progress until the test lets it return. The change
/// a call makes is in /proc from its start, and no drift: the comparisons made
/// until it returns leave it alone, and then the event tells it.
#[test]
fn calls_held_in_progress_are_no_drift() {
    if !common::is_root() {
        return skip(Need::Root, "eBPF needs root (run the test binary with sudo)");
    }
    let Some(mut held) = Held::start() else { return };
    let _alone = alone();
    let pid = held.pid();
    let (tx, rx) = mpsc::sync_channel(1 << 16);
    let cfg = TraceConfig { alloc: AllocMode::Off, ..TraceConfig::default() };
    let tracer = Tracer::start(pid, cfg, tx.clone(), None).expect("starting eBPF tracing");
    let cfg = PollConfig {
        interval: Duration::from_millis(25),
        smaps_interval: None,
        always_sync: true,
        pending: Some(tracer.pending_calls()),
        ..PollConfig::default()
    };
    let _poller = Poller::spawn(pid, cfg, None, tx);
    let mut p = Pipeline::new();
    // Takes what comes until a dozen comparisons more: more than the
    // sequencer waits for events that come late, so that the model then has
    // what the program did before.
    let compare = |p: &mut Pipeline| {
        let (until, deadline) = (p.model.syncs() + 12, Instant::now() + Duration::from_secs(60));
        while p.model.syncs() < until {
            assert!(Instant::now() < deadline, "no comparisons");
            match rx.recv_timeout(Duration::from_millis(20)) {
                Ok(Message::Events(mut batch)) => {
                    // The poller says when it cannot keep the pace asked for.
                    batch.retain(|e| !matches!(e.body, Body::Warning { from: Collector::Poller, .. }));
                    if let Some(w) = common::said(&batch) {
                        panic!("warning: {w}");
                    }
                    p.feed(batch, false);
                }
                Ok(_) => {}
                Err(_) => p.feed(Vec::new(), false),
            }
        }
    };
    compare(&mut p);
    let ((hole, _), (moved, _)) = (Held::pages(2, 24, 16), Held::pages(3, 0, 64));
    for at in [hole, moved] {
        held.go_on("held");
        compare(&mut p);
        assert!(p.model.vma_at(at).is_some(), "{at:#x} is still mapped, until the call that unmaps it has returned");
    }
    held.go_on("done");
    compare(&mut p);
    assert_eq!([hole, moved].map(|at| p.model.vma_at(at).is_some()), [false, false]);
    assert_eq!(p.model.drift_bytes(), 0, "{:#x?}", p.history);
    let MapsRead::Live(truth) = read_maps(pid).unwrap() else { panic!("the program ended") };
    assert_eq!(coverage(p.model.vmas()), coverage(truth.iter()));
}

/// What memlive's map lacks counts as drift from the start of a session: here
/// what the kernel mapped by none of the calls that eBPF traces, for a program
/// that had made no such call since memlive attached to it.
#[test]
fn drift_counts_before_a_first_change_is_traced() {
    if !common::is_root() {
        return skip(Need::Root, "eBPF needs root (run the test binary with sudo)");
    }
    let _alone = alone();
    let mut child = Command::new(env!("CARGO_BIN_EXE_mlv-testbed"))
        .arg("kernel-mapping")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("starting the testbed");
    let mut input = child.stdin.take().unwrap();
    let mut said = BufReader::new(child.stdout.take().unwrap()).lines();
    assert_eq!(said.next().unwrap().unwrap(), "ready");
    let recording = std::env::temp_dir().join(format!("memlive-drift-{}.mlvr", child.id()));
    let mut memlive = Command::new(common::memlive())
        .args(["record", "-p", &child.id().to_string(), "-o"])
        .arg(&recording)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("starting memlive record");
    // It says so once it has attached. A first comparison follows at once, the
    // next ones every two seconds.
    let mut printed = String::new();
    let mut errors = BufReader::new(memlive.stderr.take().unwrap());
    while !printed.contains("recording pid") {
        assert!(errors.read_line(&mut printed).unwrap() > 0, "{printed}");
    }
    std::thread::sleep(Duration::from_secs(1));
    writeln!(input).unwrap();
    let mapped = said.next().unwrap().unwrap();
    std::thread::sleep(Duration::from_secs(4));
    drop(input);
    let _ = child.wait();
    assert!(memlive.wait().unwrap().success());
    let model = mlv_format::Reader::open(&recording).map(|reader| {
        let mut player = mlv_format::Player::new(reader);
        player.seek_index(player.total_events()).expect("replaying to the end");
        player.model().clone()
    });
    let _ = std::fs::remove_file(&recording);
    let model = model.expect("opening the recording");
    let ring: u64 = mapped.strip_prefix("mapped ").unwrap().parse().unwrap();
    if ring == 0 {
        return skip(Need::Kernel, "it has no io_setup, whose ring the kernel maps");
    }
    assert!(model.syncs() >= 3, "{} comparisons", model.syncs());
    assert_eq!(model.drift_bytes(), ring);
}

/// As root, every change of the address space comes with the call stack of the
/// code that made it, and the call site found in it is the program's own
/// function, not the C library's wrapper of the system call (nor the frame
/// pointer chain's skip over a wrapper without frame). The storm's workers also
/// unmap the signal stacks Rust's runtime gave them, as they exit: that is the
/// runtime's code, and named so.
#[test]
fn every_traced_mapping_carries_the_stack_that_made_it() {
    if !common::is_root() {
        return skip(Need::Root, "eBPF needs root (run the test binary with sudo)");
    }
    let _alone = alone();
    let seconds = common::storm_seconds(1);
    let storm = Duration::from_secs(seconds.parse().unwrap());
    let started = Instant::now();
    let mut child = Command::new(env!("CARGO_BIN_EXE_mlv-testbed"))
        .args(["mmap-storm", "2", &seconds, "until-told"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("starting the testbed");
    let mut storming = child.stdin.take();
    let pid = child.id();
    let (tx, rx) = mpsc::sync_channel(1 << 16);
    let cfg = TraceConfig { alloc: AllocMode::Off, ..TraceConfig::default() };
    let tracer = Tracer::start(pid, cfg, tx, None).expect("starting eBPF tracing");
    let traced = Instant::now();
    let mut p = Pipeline::new();
    p.feed(vec![snapshot(pid)], false);
    let mut quiet = BufReader::new(child.stdout.take().unwrap()).lines();
    let (quiet_tx, quiet_rx) = mpsc::channel();
    std::thread::spawn(move || {
        if quiet.any(|l| l.is_ok_and(|l| l == "quiet")) {
            let _ = quiet_tx.send(());
        }
    });
    // The storm's workers start before tracing does. The other threads
    // are the main one and the short-lived ones it starts and names.
    let mut brief = std::collections::HashSet::new();
    let deadline = traced + Duration::from_secs(120) + 3 * storm;
    let (mut went_quiet, mut last_batch) = (false, Instant::now());
    // Tracing starts while the storm runs. The emulated arm64 machine takes
    // seconds to start it, and longer than the whole storm when its host
    // is busy: so the storm goes on for its time after tracing started.
    // Its input's end stops it. Then the test reads until nothing has come
    // for 2 s: a slow machine's reader falls seconds behind the storm, and
    // the names of the last stacks follow within a second of them.
    while !went_quiet || last_batch.elapsed() < Duration::from_secs(2) {
        let late = if went_quiet { "the events never stopped coming" } else { "the testbed never went quiet" };
        assert!(Instant::now() < deadline, "{late}");
        if traced.elapsed() >= storm {
            drop(storming.take());
        }
        went_quiet = went_quiet || quiet_rx.try_recv().is_ok();
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(Message::Events(batch)) => {
                last_batch = Instant::now();
                for e in &batch {
                    if let mlv_core::Body::ThreadRename { tid, name } | mlv_core::Body::ThreadStart { tid, name } =
                        &e.body
                        && name.starts_with("brief-")
                    {
                        brief.insert(*tid);
                    }
                }
                if let Some(w) = common::said(&batch) {
                    panic!("tracer warning: {w}");
                }
                p.feed(batch, false);
            }
            Ok(Message::Warning(w)) => panic!("tracer warning: {w}"),
            Ok(Message::KeyframeWanted(_)) => {}
            Err(_) => p.feed(Vec::new(), false),
        }
    }
    p.feed(Vec::new(), true);
    let _ = child.kill();
    let _ = child.wait();
    drop(tracer);
    assert!(!brief.is_empty(), "the short-lived threads were not seen");
    let mut changes = 0;
    let mut sites = std::collections::BTreeMap::<String, usize>::new();
    let mut map_sites = std::collections::BTreeMap::<String, usize>::new();
    for e in p.history.iter().filter(|e| e.src == mlv_core::Source::Ebpf) {
        let changes_mappings = matches!(
            e.body,
            mlv_core::Body::Map { .. }
                | mlv_core::Body::Unmap { .. }
                | mlv_core::Body::Protect { .. }
                | mlv_core::Body::Remap { .. }
                | mlv_core::Body::Discard { .. }
        );
        // A new program's memory goes all at once, with no call.
        if !changes_mappings || matches!(e.body, mlv_core::Body::Unmap { start: 0, len: u64::MAX, .. }) {
            continue;
        }
        changes += 1;
        let stack = e.body.call_stack().unwrap_or_else(|| panic!("no stack: {e:x?}"));
        if e.tid == pid || brief.contains(&e.tid) {
            continue;
        }
        assert!(p.model.heap().stack(stack).is_some(), "a stack announced before its use");
        let site = p.model.call_site(stack).map_or("(none)".into(), |l| l.function.to_string());
        if matches!(e.body, mlv_core::Body::Map { .. }) {
            *map_sites.entry(site.clone()).or_default() += 1;
        }
        *sites.entry(site).or_default() += 1;
    }
    eprintln!(
        "{changes} changes of the address space, traced from {:.1?} into the storm; the storm's call sites: {sites:?}",
        traced - started
    );
    assert!(changes > 1000, "only {changes} changes");
    assert!(
        !map_sites.is_empty() && map_sites.keys().all(|s| s.starts_with("mlv_testbed::")),
        "the storm's mappings are made by the testbed's own code: {map_sites:?}"
    );
}

/// The processors the calling thread may run on.
fn affinity() -> libc::cpu_set_t {
    // SAFETY: a mask of bits, which may be all zero.
    let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    // SAFETY: the mask is writable, of the size given.
    let r = unsafe { libc::sched_getaffinity(0, size_of::<libc::cpu_set_t>(), &mut set) };
    assert_eq!(r, 0, "sched_getaffinity: {}", std::io::Error::last_os_error());
    set
}

/// Keeps the calling thread to the processors of `set`.
fn set_affinity(set: &libc::cpu_set_t) {
    // SAFETY: the mask is readable, of the size given.
    let r = unsafe { libc::sched_setaffinity(0, size_of::<libc::cpu_set_t>(), set) };
    assert_eq!(r, 0, "sched_setaffinity: {}", std::io::Error::last_os_error());
}

/// The mask of processor `cpu` alone.
fn only(cpu: usize) -> libc::cpu_set_t {
    // SAFETY: a mask of bits, which may be all zero; CPU_SET checks that
    // `cpu` is within it.
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_SET(cpu, &mut set);
        set
    }
}

/// `bpf()`'s commands and the type of map the test makes (`linux/bpf.h`).
const BPF_MAP_CREATE: libc::c_long = 0;
const BPF_MAP_LOOKUP_ELEM: libc::c_long = 1;
const BPF_MAP_TYPE_ARRAY: u32 = 2;

/// The size of the value the test looks up: its copy takes about a
/// millisecond, in which the scheduler may preempt the thread.
const HELD_BYTES: u32 = 8 << 20;

/// An eBPF array of one value of `bytes`.
fn array(bytes: u32) -> OwnedFd {
    // The first fields of `union bpf_attr` for the command: the map's
    // type, its key's size, its value's, its entries and its flags. The
    // kernel takes the fields left out as zero.
    let attr: [u32; 5] = [BPF_MAP_TYPE_ARRAY, 4, bytes, 1, 0];
    // SAFETY: the attributes are readable for the size given; the call
    // returns a new descriptor or -1.
    let fd = unsafe { libc::syscall(libc::SYS_bpf, BPF_MAP_CREATE, attr.as_ptr(), size_of_val(&attr)) };
    assert!(fd >= 0, "making an eBPF array: {}", std::io::Error::last_os_error());
    // SAFETY: a descriptor just made, which nothing else owns.
    unsafe { OwnedFd::from_raw_fd(fd as RawFd) }
}

/// Copies the value of `map`, an array of one, into `value`.
fn look_up(map: &OwnedFd, value: &mut [u8]) {
    /// `union bpf_attr` for the command.
    #[repr(C)]
    struct Lookup {
        map_fd: u32,
        pad: u32,
        key: u64,
        value: u64,
        flags: u64,
    }
    let key = 0u32;
    let attr = Lookup {
        map_fd: map.as_raw_fd() as u32,
        pad: 0,
        key: &key as *const u32 as u64,
        value: value.as_mut_ptr() as u64,
        flags: 0,
    };
    // SAFETY: the attributes are readable for their size; the key and the
    // value outlive the call, and `value` holds the map's value.
    let r = unsafe { libc::syscall(libc::SYS_bpf, BPF_MAP_LOOKUP_ELEM, &attr as *const Lookup, size_of::<Lookup>()) };
    assert_eq!(r, 0, "looking up the eBPF array: {}", std::io::Error::last_os_error());
}

/// Kills and reaps the program as the test ends, also when it fails.
struct Reaped(Child);

impl Drop for Reaped {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// How many warnings of skipped runs `batch` holds.
fn skip_warnings(batch: &[Event]) -> usize {
    let skipped = |text: &str| text == mlv_trace::skips::SKIPPED;
    batch.iter().filter(|e| matches!(&e.body, Body::Warning { text, .. } if skipped(text))).count()
}

/// Where a system call holds a processor with an eBPF map, the kernel skips
/// the programs' runs there, and the tracer warns of it. A thread of the test
/// looks up a large value on the processor the storm runs on alone: the
/// scheduler preempts it in the copy, the processor still held, and runs the
/// storm there until the lookup goes on.
#[test]
fn runs_the_kernel_skipped_are_warned_of() {
    if !common::is_root() {
        return skip(Need::Root, "eBPF needs root (run the test binary with sudo)");
    }
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    if mlv_proc::doctor::kernel_version(&release).is_some_and(|v| v < (6, 7)) {
        return skip(Need::Kernel, "tracepoint programs count their skipped runs from Linux 6.7");
    }
    // The kernel's mode, as `none voluntary (full) lazy` names it, where
    // debugfs is mounted.
    let preempt = std::fs::read_to_string("/sys/kernel/debug/sched/preempt").unwrap_or_default();
    if preempt.contains("(none)") || preempt.contains("(voluntary)") {
        return skip(Need::Kernel, "this kernel lets a system call run until it gives up the processor itself");
    }
    let _alone = alone();
    // The last processor the test may use, for the storm and the lookups.
    let all = affinity();
    // SAFETY: CPU_ISSET checks that the processor is within the mask.
    let cpu = (0..libc::CPU_SETSIZE as usize).rev().find(|&c| unsafe { libc::CPU_ISSET(c, &all) }).unwrap();
    // The storm's threads inherit the mask of the thread that starts it.
    set_affinity(&only(cpu));
    let child = Command::new(env!("CARGO_BIN_EXE_mlv-testbed"))
        .args(["mmap-storm", "1", &common::storm_seconds(1), "until-told"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn();
    set_affinity(&all);
    let child = Reaped(child.expect("starting the testbed"));
    let (tx, rx) = mpsc::sync_channel(1 << 16);
    let cfg = TraceConfig { alloc: AllocMode::Off, ..TraceConfig::default() };
    let tracer = Tracer::start(child.0.id(), cfg, tx, None).expect("starting eBPF tracing");
    let stats = tracer.stats();

    let stop = Arc::new(AtomicBool::new(false));
    let holder = {
        let stop = stop.clone();
        std::thread::spawn(move || {
            set_affinity(&only(cpu));
            let map = array(HELD_BYTES);
            let mut value = vec![0u8; HELD_BYTES as usize];
            let mut lookups = 0u64;
            while !stop.load(Ordering::Relaxed) {
                look_up(&map, &mut value);
                lookups += 1;
            }
            lookups
        })
    };
    let hold = Duration::from_secs(common::storm_seconds(1).parse().unwrap());
    let started = Instant::now();
    let mut warned = 0;
    while started.elapsed() < hold {
        if let Ok(Message::Events(batch)) = rx.recv_timeout(Duration::from_millis(100)) {
            warned += skip_warnings(&batch);
        }
    }
    stop.store(true, Ordering::Relaxed);
    let lookups = holder.join().unwrap();
    // The tracer reads the counts once more as it stops.
    drop(tracer);
    drop(child);
    warned += rx.try_iter().map(|m| if let Message::Events(b) = m { skip_warnings(&b) } else { 0 }).sum::<usize>();
    let skipped = stats.skipped_runs.load(Ordering::Relaxed);
    eprintln!("{lookups} lookups of {HELD_BYTES} bytes on processor {cpu}: {skipped} runs skipped, {warned} warnings");
    assert!(lookups > 0);
    assert!(skipped > 0, "the kernel skipped no run of the programs");
    assert!(warned > 0, "the tracer did not warn of the runs skipped");
}
