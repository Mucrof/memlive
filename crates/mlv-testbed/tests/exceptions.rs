//! As root, memlive probes the return of the C++ operators new of malloc
//! libraries (jemalloc, mimalloc, tcmalloc). The kernel probes a return by
//! putting its own trampoline in place of the return address, which C++'s
//! unwinder cannot step through: a std::bad_alloc thrown by such an operator
//! ended the program in std::terminate. The program that catches it must go on,
//! and its allocations after the throws must still be traced.
//!
//! Needs root, and each allocator's development files (see allocators.rs);
//! without them the test, or that allocator's part of it, says it skips.

mod common;

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use common::Pipeline;
use mlv_core::Message;
use mlv_testkit::{Need, built_part, skip, skip_part};
use mlv_trace::{TraceConfig, Tracer};

/// The throwing program built against each malloc library found; each one
/// the build could not make is a part of the test that says it skips.
fn programs() -> Vec<(&'static str, &'static str)> {
    [
        ("jemalloc", built_part!("MLV_THROWING_JEMALLOC")),
        ("mimalloc", built_part!("MLV_THROWING_MIMALLOC")),
        ("tcmalloc", built_part!("MLV_THROWING_TCMALLOC")),
    ]
    .into_iter()
    .filter_map(|(name, program)| Some((name, program?)))
    .collect()
}

/// Whether `program`, untraced, catches its three std::bad_alloc.
fn catches_on_its_own(program: &str) -> bool {
    let mut child =
        Command::new(program).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap();
    child.stdin.take().unwrap().write_all(b"go\ngo\n").unwrap();
    let out = child.wait_with_output().unwrap();
    out.status.success() && String::from_utf8_lossy(&out.stdout).contains("caught 3")
}

fn settle(p: &mut Pipeline, rx: &Receiver<Message>, time: Duration) {
    p.settle(rx, time);
}

#[test]
fn a_bad_alloc_thrown_through_a_probed_operator_is_caught() {
    if !common::is_root() {
        return skip(Need::Root, "eBPF needs root (run the test binary with sudo)");
    }
    if mlv_trace::signs_return_addresses() {
        // The tracer says so instead.
        return skip(Need::Platform, "this processor signs return addresses, which the repair cannot write");
    }
    for (name, program) in programs() {
        // Without memlive first: some allocators abort rather than throw
        // (mimalloc's operator new calls abort when memory runs out).
        if !catches_on_its_own(program) {
            skip_part(Need::Platform, format!("{name}: its operator new aborts instead of throwing std::bad_alloc"));
            continue;
        }
        let mut child = Command::new(program)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("starting throwing");
        let mut stdin = child.stdin.take().unwrap();
        let mut out = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        out.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "ready");
        let (tx, rx) = mpsc::sync_channel(1 << 16);
        let tracer = Tracer::start(child.id(), TraceConfig::default(), tx, None).expect("starting eBPF tracing");
        let probed = tracer.allocator.clone().unwrap_or_else(|e| panic!("{name}: {e}"));
        eprintln!("{name}: probed {probed}");
        let mut p = Pipeline::new();
        // The trampoline page exists once a probe was hit, and is read
        // within 10 ms; the program throws at once otherwise.
        settle(&mut p, &rx, Duration::from_millis(200));
        writeln!(stdin, "go").unwrap();
        line.clear();
        let deadline = Instant::now() + Duration::from_secs(20);
        while line.is_empty() || line.starts_with("got ") {
            assert!(Instant::now() < deadline, "{name}: no answer");
            line.clear();
            if out.read_line(&mut line).unwrap() == 0 {
                let mut err = String::new();
                let _ = std::io::Read::read_to_string(child.stderr.as_mut().unwrap(), &mut err);
                panic!("{name}: the program ended: {:?} {err}", child.wait().unwrap());
            }
        }
        assert_eq!(line.trim(), "caught 3", "{name}");
        settle(&mut p, &rx, Duration::from_millis(1500));
        // The 100 blocks made after the throws are traced.
        let heap = p.model.heap();
        let kept = heap
            .allocations()
            .filter(|(_, al)| {
                al.size == 64 && heap.stack(al.stack).and_then(|s| s.site()).is_some_and(|s| s.starts_with("keep_one"))
            })
            .count();
        assert_eq!(kept, 100, "{name}: blocks of keep_one traced after the throws");
        writeln!(stdin, "go").unwrap();
        line.clear();
        out.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "done", "{name}");
        assert!(child.wait().unwrap().success(), "{name}");
        drop(tracer);
    }
}
