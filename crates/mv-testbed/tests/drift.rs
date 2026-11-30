//! Under a multi-threaded mmap/munmap storm, the model built from eBPF events
//! matches /proc/<pid>/maps with zero drift.
//!
//! Needs root (eBPF). Without it the test says so and passes; run it with
//! `cargo test -p mv-testbed --no-run` and then the printed test binary
//! under sudo.

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use mv_core::reconcile::Reconciler;
use mv_core::sequencer::Sequencer;
use mv_core::{Body, Event, Message, Model, Source};
use mv_proc::clock::monotonic_ns;
use mv_proc::target::{MapsRead, read_maps};
use mv_trace::{TraceConfig, Tracer};

fn snapshot(pid: u32) -> Event {
    let started = monotonic_ns();
    let MapsRead::Live(vmas) = read_maps(pid).expect("reading maps") else { panic!("target gone") };
    Event::new(monotonic_ns(), Source::ProcPoll, Body::VmaSync { vmas, started_ns: started })
}

/// Which permissions each mapped page has, as sorted (start, end, perms)
/// runs with adjacent equal runs merged: the substance of an address space,
/// independent of how it is split into mappings.
fn coverage<'a>(vmas: impl Iterator<Item = &'a mv_core::Vma>) -> Vec<(u64, u64, String)> {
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

#[test]
fn a_traced_model_does_not_drift_under_an_mmap_storm() {
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("skipped: needs root for eBPF (run the test binary with sudo)");
        return;
    }
    let mut child = Command::new(env!("CARGO_BIN_EXE_mv-testbed"))
        .args(["mmap-storm", &std::env::var("MV_DRIFT_THREADS").unwrap_or("8".into()), "3"])
        .stdout(Stdio::piped())
        .spawn()
        .expect("starting the testbed");
    let pid = child.id();
    let (tx, rx) = mpsc::channel();
    let tracer = Tracer::start(pid, TraceConfig::default(), tx).expect("starting eBPF tracing");
    assert!(tracer.missing.is_empty(), "{:?}", tracer.missing);

    // The same pipeline as mviewer: sequencer, then reconciler, then model.
    let mut seq = Sequencer::new(mv_core::sequencer::DEFAULT_WINDOW_NS);
    let mut rec = Reconciler::default();
    let mut model = Model::default();
    let mut history: Vec<Event> = Vec::new();
    let mut feed = |events: Vec<Event>, flush: bool, model: &mut Model| {
        let mut released: Vec<Event> = events.into_iter().filter_map(|e| seq.push(e)).collect();
        if flush {
            seq.flush(&mut released);
        } else {
            seq.release(monotonic_ns(), &mut released);
        }
        let mut out = Vec::new();
        released.into_iter().for_each(|e| rec.pass(e, &mut out));
        history.extend(out.iter().filter(|e| e.body.changes_vmas() || matches!(e.body, Body::Synced { .. })).cloned());
        out.into_iter().for_each(|e| model.apply(e));
    };
    // The starting point: one snapshot, then only events.
    feed(vec![snapshot(pid)], false, &mut model);

    let (quiet_tx, quiet_rx) = mpsc::channel();
    let stdout = child.stdout.take().unwrap();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if line == "quiet" {
                let _ = quiet_tx.send(());
            }
        }
    });
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut events = 0usize;
    let mut quiet = false;
    loop {
        assert!(Instant::now() < deadline, "the testbed never went quiet");
        quiet = quiet || quiet_rx.try_recv().is_ok();
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(Message::Events(batch)) => {
                events += batch.len();
                feed(batch, false, &mut model);
            }
            Ok(Message::Warning(w)) => panic!("tracer warning: {w}"),
            // Quiet, and nothing more for a while: every record has been
            // read from the ring and processed. (Processing can lag far
            // behind the storm in a debug build.)
            Err(_) if quiet => break,
            Err(_) => feed(Vec::new(), false, &mut model),
        }
    }
    let stats = tracer.stats();
    let lost = stats.lost.load(std::sync::atomic::Ordering::Relaxed);
    // Release what the sequencer still holds, then look at the model.
    feed(Vec::new(), true, &mut model);
    let before = coverage(model.vmas());
    // Now compare with reality.
    feed(vec![snapshot(pid)], true, &mut model);
    let MapsRead::Live(truth) = read_maps(pid).unwrap() else { panic!() };
    let _ = child.kill();
    let _ = child.wait();
    drop(tracer);

    eprintln!("{events} events, {lost} lost, drift {} bytes, {} syncs", model.drift_bytes(), model.syncs());
    assert!(events > 10_000, "the storm produced only {events} events");
    assert_eq!(lost, 0, "events were lost, so drift would be expected");
    let truth = coverage(truth.iter());
    if before != truth {
        let only_model: Vec<_> = before.iter().filter(|r| !truth.contains(r)).take(10).collect();
        let only_proc: Vec<_> = truth.iter().filter(|r| !before.contains(r)).take(10).collect();
        // What happened to the first wrong range, for diagnosis.
        let pick: usize = std::env::var("MV_DRIFT_PICK").ok().and_then(|v| v.parse().ok()).unwrap_or(0);
        let all: Vec<_> = only_model.iter().chain(only_proc.iter()).collect();
        let (s, e, _) = (*all[pick.min(all.len() - 1)]).clone();
        eprintln!("history of {s:x}-{e:x}:");
        // Replay and find the event after which `s` stopped being mapped
        // although /proc says it is.
        let mut replay = Model::default();
        let mut prev: Option<String> = None;
        for (i, ev) in history.iter().enumerate() {
            replay.apply(ev.clone());
            let now = replay.vma_at(s).map(|v| format!("{:x}-{:x} {}", v.start, v.end, v.perms));
            if prev.is_some() && now.is_none() {
                eprintln!("  #{i} removed it ({prev:?}): {} {:?} {:x?}", ev.ts_ns, ev.src, ev.body);
            }
            prev = now;
        }
        for ev in history.iter().filter(|ev| ev.body.range().is_some_and(|(a, b)| a < e && b > s)) {
            eprintln!("{} {:?} {:x?}", ev.ts_ns, ev.src, ev.body);
        }
        panic!("drift: model only {only_model:x?}\n/proc only {only_proc:x?}");
    }
    assert_eq!(model.drift_bytes(), 0);
}
