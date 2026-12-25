//! As root, memlive probes the return of the C++ operators new of malloc
//! libraries (jemalloc, mimalloc, tcmalloc). The kernel probes a return by
//! putting its own trampoline in place of the return address, which C++'s
//! unwinder cannot step through: a std::bad_alloc thrown by such an operator
//! ended the program in std::terminate. The program that catches it must go on,
//! and its allocations after the throws must still be traced. Where memlive cannot
//! save the program, it leaves these operators alone and says so.
//!
//! Needs root, and each allocator's development files (see allocators.rs);
//! without them the test, or that allocator's part of it, says it skips.

mod common;

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use common::Pipeline;
use mlv_core::heap::Omitted;
use mlv_core::ledger::WITHOUT_NEW;
use mlv_core::{Collector, Message};
use mlv_testkit::{Need, built_part, skip, skip_part};
use mlv_trace::operators::{self, ProbeNew};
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

/// Whether `program`, untraced, catches its three std::bad_alloc, run with
/// `arg` (see `throws_and_catches`).
fn catches_on_its_own(program: &str, arg: &str) -> bool {
    let mut child = Command::new(program)
        .arg(arg)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(b"go\ngo\n").unwrap();
    let out = child.wait_with_output().unwrap();
    out.status.success() && String::from_utf8_lossy(&out.stdout).contains("caught 3")
}

fn settle(p: &mut Pipeline, rx: &Receiver<Message>, time: Duration) {
    p.settle(rx, time);
}

#[test]
fn a_bad_alloc_thrown_through_a_probed_operator_is_caught() {
    throws_and_catches("0", TraceConfig::default());
}

/// A new handler that throws and catches an exception of its own, inside a
/// probed operator new, which then tries again and returns a block: the
/// block is traced, and the throws after go through as above.
#[test]
fn a_block_returned_after_an_exception_caught_inside_the_operator_is_traced() {
    throws_and_catches("room", TraceConfig::default());
}

/// As above, with no room for the throwing operator's state in the table of
/// calls in progress: eight threads wait inside operator new while it
/// throws, and the table has room for four. The kernel probes its return
/// all the same, and its entry keeps where the return address is apart.
#[test]
fn a_bad_alloc_thrown_with_the_table_of_calls_full_is_caught() {
    throws_and_catches("8", TraceConfig { alloc_state_entries: Some(4), ..TraceConfig::default() });
}

/// Without probes on the operators, as where the kernel refuses the program that puts a
/// return address back, a std::bad_alloc passes them as if there was no memlive.
#[test]
fn a_bad_alloc_passes_operators_that_are_left_alone() {
    throws_and_catches("0", TraceConfig { probe_new: ProbeNew::Never, ..TraceConfig::default() });
}

/// Runs the throwing program built against each malloc library, traced with
/// `config`, with `arg`: the number of threads waiting inside operator new
/// while it throws, or `room` (see cpp/throwing.cpp). Where the operators are left
/// alone, memlive says once that their blocks are not traced.
fn throws_and_catches(arg: &str, config: TraceConfig) {
    if !common::is_root() {
        return skip(Need::Root, "eBPF needs root (run the test binary with sudo)");
    }
    let left_alone = match config.probe_new {
        ProbeNew::Always => false,
        ProbeNew::Never => true,
        ProbeNew::IfHarmless => mlv_trace::signs_return_addresses() || operators::is_locked_down(),
    };
    for (name, program) in programs() {
        // Without memlive first: some allocators abort rather than throw
        // (mimalloc's operator new calls abort when memory runs out).
        if !catches_on_its_own(program, arg) {
            skip_part(Need::Platform, format!("{name}: its operator new aborts instead of throwing std::bad_alloc"));
            continue;
        }
        let mut child = Command::new(program)
            .arg(arg)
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
        let tracer = Tracer::start(child.id(), config.clone(), tx, None).expect("starting eBPF tracing");
        let probed = tracer.allocator.clone().unwrap_or_else(|e| panic!("{name}: {e}"));
        eprintln!("{name}: probed {probed}");
        let mut p = Pipeline::new();
        p.expected = left_alone.then_some(WITHOUT_NEW);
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
        if left_alone {
            let said = p.model.ledger().warned(Collector::Ebpf, WITHOUT_NEW).map(|note| note.count);
            assert_eq!((said, heap.omitted(), kept), (Some(1), Some(Omitted::FromNew), 0), "{name}");
        } else {
            assert_eq!(kept, 100, "{name}: blocks of keep_one traced after the throws");
        }
        if arg == "room" && !left_alone {
            let roomy = heap
                .allocations()
                .filter(|(_, al)| {
                    al.size == 64 << 20
                        && heap.stack(al.stack).and_then(|s| s.site()).is_some_and(|s| s.starts_with("roomy"))
                })
                .count();
            assert_eq!(roomy, 1, "{name}: the block of roomy, returned after the catch inside its operator new");
        }
        writeln!(stdin, "go").unwrap();
        line.clear();
        out.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "done", "{name}");
        assert!(child.wait().unwrap().success(), "{name}");
        drop(tracer);
    }
}
