//! Under a multi-threaded mmap/munmap storm, the model built from eBPF events
//! matches /proc/<pid>/maps with zero drift.
//!
//! Needs root (eBPF). Without it the test says it skips and passes; run it
//! with `cargo test -p mlv-testbed --no-run` and then the printed test
//! binary under sudo.

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

mod common;

use common::{Pipeline, snapshot};
use mlv_core::{Layer, Loss, Message, Model};
use mlv_proc::target::{MapsRead, read_maps};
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

/// Events the storm goes on until the test has seen, past its time.
const ENOUGH_EVENTS: usize = 12_000;

#[test]
fn a_traced_model_does_not_drift_under_an_mmap_storm() {
    if !common::is_root() {
        return skip(Need::Root, "eBPF needs root (run the test binary with sudo)");
    }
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
    p.feed(vec![snapshot(pid)], false);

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
    p.feed(vec![snapshot(pid)], true);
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
    let mut child = Command::new(env!("CARGO_BIN_EXE_mlv-testbed"))
        .args(["mmap-storm", "2", &common::storm_seconds(1)])
        .stdout(Stdio::piped())
        .spawn()
        .expect("starting the testbed");
    let pid = child.id();
    let (tx, rx) = mpsc::sync_channel(1 << 16);
    let cfg = TraceConfig { alloc: AllocMode::Off, ..TraceConfig::default() };
    let tracer = Tracer::start(pid, cfg, tx, None).expect("starting eBPF tracing");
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
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut quiet_since = None;
    // The names of the last stacks follow within a second of the end.
    while quiet_since.is_none_or(|t: Instant| t.elapsed() < Duration::from_secs(2)) {
        assert!(Instant::now() < deadline, "the testbed never went quiet");
        if quiet_since.is_none() && quiet_rx.try_recv().is_ok() {
            quiet_since = Some(Instant::now());
        }
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(Message::Events(batch)) => {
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
        let st = p.model.heap().stack(stack).expect("a stack announced before its use");
        let site = p.model.call_site(stack).and_then(|i| st.name(i)).map_or("(none)".into(), |n| n.to_string());
        if matches!(e.body, mlv_core::Body::Map { .. }) {
            *map_sites.entry(site.clone()).or_default() += 1;
        }
        *sites.entry(site).or_default() += 1;
    }
    eprintln!("{changes} changes of the address space; the storm's call sites: {sites:?}");
    assert!(changes > 1000, "only {changes} changes");
    assert!(
        !map_sites.is_empty() && map_sites.keys().all(|s| s.starts_with("mlv_testbed::")),
        "the storm's mappings are made by the testbed's own code: {map_sites:?}"
    );
}
