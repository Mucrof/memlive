//! Tests against a real child process.

use std::ffi::OsString;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use mv_core::{Body, Message, Model};
use mv_proc::target::{self, MapsRead};
use mv_proc::{PollConfig, Poller, launch};

fn sleeper() -> std::process::Child {
    launch::launch(&OsString::from("sleep"), &[OsString::from("30")], None).expect("starting sleep")
}

#[test]
fn reads_a_live_child() {
    let mut child = sleeper();
    let pid = child.id();
    // Right after the launch /proc/<pid>/cmdline can briefly lag behind the
    // exec under load, so wait for it to settle.
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut info = target::inspect(pid).unwrap();
    while !info.cmdline.contains("30") && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
        info = target::inspect(pid).unwrap();
    }
    assert!(info.cmdline.contains("30"), "cmdline is {:?}", info.cmdline);
    let MapsRead::Live(vmas) = target::read_maps(pid).unwrap() else { panic!("child is gone") };
    assert!(vmas.iter().any(|v| v.name.as_deref() == Some("[stack]")));
    // Our own child: memory contents are readable even with ptrace_scope=1.
    target::can_read_memory(pid).unwrap();
    assert!(!target::read_threads(pid).unwrap().is_empty());
    launch::terminate(&mut child);
}

#[test]
fn poller_builds_the_model_and_reports_exit() {
    let child = sleeper();
    let pid = child.id();
    let (tx, rx) = mpsc::sync_channel(1 << 16);
    let cfg = PollConfig {
        interval: Duration::from_millis(20),
        smaps_interval: Some(Duration::from_millis(20)),
        ..Default::default()
    };
    let poller = Poller::spawn(pid, cfg, Some(child), tx);
    let mut model = Model::default();
    let deadline = Instant::now() + Duration::from_secs(5);
    // The first snapshot can catch the child while the dynamic loader is
    // still mapping libraries, so wait until the model has converged on what
    // /proc shows now (and an smaps sample has arrived).
    let ranges = |m: &Model| m.vmas().map(|v| (v.start, v.end)).collect::<Vec<_>>();
    let truth = || match target::read_maps(pid).unwrap() {
        MapsRead::Live(v) => v.iter().map(|v| (v.start, v.end)).collect::<Vec<_>>(),
        MapsRead::Gone => panic!("child is gone"),
    };
    while (ranges(&model) != truth() || !model.has_usage()) && Instant::now() < deadline {
        if let Ok(Message::Events(evs)) = rx.recv_timeout(Duration::from_millis(100)) {
            evs.into_iter().for_each(|e| model.apply(e));
        }
    }
    assert_eq!(ranges(&model), truth());
    assert!(model.has_usage());
    assert!(model.counters().rss > 0);

    // Kill the child behind the poller's back; it must notice and report it.
    unsafe { libc::kill(pid as i32, libc::SIGKILL) };
    let mut exit = None;
    while exit.is_none() && Instant::now() < deadline + Duration::from_secs(5) {
        if let Ok(Message::Events(evs)) = rx.recv_timeout(Duration::from_millis(100)) {
            exit = evs.into_iter().find_map(|e| match e.body {
                Body::Exit(info) => Some(info),
                _ => None,
            });
        }
    }
    assert_eq!(exit.and_then(|e| e.signal), Some(libc::SIGKILL));
    drop(poller);
}

/// A shell that executes another program: the poller reports the exec
/// once, with the new program's name.
#[test]
fn poller_reports_the_program_a_process_executes() {
    let args = ["-c", "sleep 0.4; exec sleep 3"].map(OsString::from);
    let child = launch::launch(&OsString::from("sh"), &args, None).expect("starting sh");
    let (tx, rx) = mpsc::sync_channel(1 << 16);
    let cfg = PollConfig { interval: Duration::from_millis(20), ..Default::default() };
    let poller = Poller::spawn(child.id(), cfg, Some(child), tx);
    let mut execs = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if let Ok(Message::Events(evs)) = rx.recv_timeout(Duration::from_millis(100)) {
            execs.extend(evs.into_iter().filter_map(|e| match e.body {
                Body::Exec { name } => Some(name.to_string()),
                _ => None,
            }));
        }
    }
    drop(poller);
    assert_eq!(execs, vec!["sleep".to_string()]);
}

#[test]
fn rejects_missing_and_kernel_processes() {
    assert!(target::inspect(u32::MAX - 1).is_err());
    // pid 2 is kthreadd on Linux: no user address space.
    if let Err(e) = target::inspect(2) {
        let msg = format!("{e:#}");
        assert!(msg.contains("kernel thread") || msg.contains("permission"), "{msg}");
    }
}
