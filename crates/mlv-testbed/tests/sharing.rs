//! The copy-on-write view on a program that forks: right after the fork, every
//! page of its region is shared with the child; once it writes some pages,
//! those, and only those, are its own.
//!
//! The program is this test binary itself, run again with an environment
//! variable that makes it the target. Needs no root (pagemap's "exclusively
//! mapped" bit); with root, the scan also counts the mappings of each frame
//! (two: the program and its child).

mod common;

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{Pipeline, is_root, snapshot};
use mlv_core::focus::Focus;
use mlv_core::pages::{PAGE_SIZE, Sharers};
use mlv_core::{Body, Message};
use mlv_proc::residency::SharedMaps;
use mlv_proc::sharing::{SharingScanner, SharingWatcher};
use mlv_proc::target::{MapsRead, read_maps};

const CHILD: &str = "MLV_SHARING_TARGET";
const PAGES: u64 = 1024;
const WRITTEN: u64 = 100;

struct Reap(std::process::Child);

impl Drop for Reap {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The target, when run as one: fills a region, forks a child that only
/// waits (and dies with it), prints the region's address, and writes the
/// first `WRITTEN` pages when told to.
#[test]
fn sharing_target() {
    if std::env::var_os(CHILD).is_none() {
        return;
    }
    let len = (PAGES * PAGE_SIZE) as usize;
    // SAFETY: a private anonymous mapping, used only here.
    let p = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    } as *mut u8;
    assert_ne!(p as *mut libc::c_void, libc::MAP_FAILED);
    // SAFETY: `p` points to `len` writable bytes.
    unsafe { std::ptr::write_bytes(p, 1, len) };
    // SAFETY: the child makes system calls only, which is all a child of a
    // multi-threaded process may do.
    if unsafe { libc::fork() } == 0 {
        unsafe {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
            loop {
                libc::pause();
            }
        }
    }
    println!("{:#x}", p as u64);
    let mut line = String::new();
    std::io::stdin().read_line(&mut line).unwrap();
    for page in 0..WRITTEN as usize {
        // SAFETY: inside the region.
        unsafe { p.add(page * PAGE_SIZE as usize).write_volatile(2) };
    }
    println!("written");
    std::io::stdin().read_line(&mut line).unwrap();
}

/// How this test binary runs as the target.
const AS_TARGET: [&str; 4] = ["--exact", "sharing_target", "--nocapture", "--test-threads=1"];

fn pages_with(runs: &[(u64, u64, u8)], code: impl Fn(u8) -> bool) -> u64 {
    runs.iter().filter(|r| code(r.2)).map(|r| (r.1 - r.0) / PAGE_SIZE).sum()
}

#[test]
fn pages_copied_after_a_fork_become_private() {
    let mut child = Reap(
        Command::new(std::env::current_exe().unwrap())
            .args(AS_TARGET)
            .env(CHILD, "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("starting the target"),
    );
    let pid = child.0.id();
    let mut out = BufReader::new(child.0.stdout.take().unwrap());
    let mut next = |want: &str| loop {
        let mut line = String::new();
        assert!(out.read_line(&mut line).unwrap() > 0, "the target said nothing");
        if let Some(w) = line.split_whitespace().find(|w| w.starts_with(want)) {
            break w.to_string();
        }
    };
    let base = u64::from_str_radix(next("0x").trim_start_matches("0x"), 16).unwrap();
    let (end, written_end) = (base + PAGES * PAGE_SIZE, base + WRITTEN * PAGE_SIZE);
    // With root, the mappings are counted: the program and its child.
    let shared = |c: u8| if is_root() { c == 2 } else { c == Sharers::SHARED };

    let mut scanner = SharingScanner::open(pid).unwrap();
    let (runs, capped) = scanner.scan(&[(base, end)], 1 << 20).unwrap();
    assert!(!capped);
    assert_eq!(pages_with(&runs, shared), PAGES, "all shared with the child: {runs:x?}");

    writeln!(child.0.stdin.as_mut().unwrap()).unwrap();
    next("written");
    let (runs, _) = scanner.scan(&[(base, end)], 1 << 20).unwrap();
    assert_eq!(runs.first().map(|r| (r.0, r.1, r.2)), Some((base, written_end, Sharers::PRIVATE)), "{runs:x?}");
    assert_eq!(pages_with(&runs, shared), PAGES - WRITTEN);

    // Through the collector thread and into the model, as memlive does.
    let (tx, rx) = mlv_core::pipeline();
    let mut p = Pipeline::new();
    p.feed(vec![snapshot(pid)], true);
    let maps = Arc::new(SharedMaps::default());
    let mlv_proc::target::MapsRead::Live(vmas) = mlv_proc::target::read_maps(pid).unwrap() else { panic!("gone") };
    maps.publish(&vmas);
    let focus = Arc::new(Focus::default());
    focus.set(base, end);
    focus.set_sharing(true);
    let watcher = SharingWatcher::spawn(pid, None, maps, focus, tx);
    // Without root the watcher says once that counts need it, which the
    // tests' pipeline would take for a failure: keep only the events.
    let deadline = std::time::Instant::now() + Duration::from_millis(1200);
    while let Some(left) = deadline.checked_duration_since(std::time::Instant::now()) {
        match rx.recv_timeout(left) {
            Ok(mlv_core::Message::Events(batch)) => {
                if let Some(w) = common::said(&batch) {
                    assert!(w.contains("without root, memlive only sees whether a page is shared"), "{w}");
                }
                p.feed(batch, false)
            }
            Ok(mlv_core::Message::Warning(w)) => panic!("warning: {w}"),
            Ok(mlv_core::Message::KeyframeWanted(_)) => {}
            Err(_) => break,
        }
    }
    p.feed(Vec::new(), true);
    drop(watcher);
    let c = p.model.residency().sharing(base, end);
    let c_written = p.model.residency().sharing(base, written_end);
    assert_eq!((c.total(), c_written.private), (PAGES, WRITTEN), "{c:?}");
    assert_eq!(if is_root() { c.with_one } else { c.shared }, PAGES - WRITTEN, "{c:?}");
    writeln!(child.0.stdin.as_mut().unwrap()).unwrap();
}

/// The view goes on when the program watched executes another, whose memory is
/// not the one the watcher opened the page map of.
#[test]
fn the_program_executed_is_watched_too() {
    let exe = std::env::current_exe().unwrap();
    let shell = common::shell_to_execute(&exe, &AS_TARGET).env(CHILD, "1").spawn();
    let mut child = Reap(shell.expect("starting the shell"));
    let pid = child.0.id();
    let (tx, rx) = mlv_core::pipeline();
    let (maps, focus) = (Arc::new(SharedMaps::default()), Arc::new(Focus::default()));
    let mappings = || {
        let MapsRead::Live(vmas) = read_maps(pid).unwrap() else { panic!("gone") };
        maps.publish(&vmas);
        vmas
    };
    // What the watcher tells of `[start, end)` once it finds pages there.
    let told = |start: u64, end: u64| {
        focus.set(start, end);
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let Ok(message) = rx.recv_timeout(left) else { panic!("no page of {start:#x} to {end:#x} was told") };
            let Message::Events(batch) = message else { continue };
            let found = batch.into_iter().find_map(|e| match e.body {
                Body::Sharing { start: s, end: e, runs } if (s, e) == (start, end) => Some(runs),
                _ => None,
            });
            if let Some(runs) = found.filter(|runs| !runs.is_empty()) {
                return runs;
            }
        }
    };
    focus.set_sharing(true);
    let stack = mappings().into_iter().find(|v| v.name.as_deref() == Some("[stack]")).expect("the shell's stack");
    let _watcher = SharingWatcher::spawn(pid, None, maps.clone(), focus.clone(), tx);
    told(stack.start, stack.end);

    writeln!(child.0.stdin.as_mut().unwrap()).unwrap();
    let mut out = BufReader::new(child.0.stdout.take().unwrap());
    let base = loop {
        let mut line = String::new();
        assert!(out.read_line(&mut line).unwrap() > 0, "the target said nothing");
        if let Some(hex) = line.split_whitespace().find_map(|w| w.strip_prefix("0x")) {
            break u64::from_str_radix(hex, 16).unwrap();
        }
    };
    mappings();
    let runs = told(base, base + PAGES * PAGE_SIZE);
    assert_eq!(pages_with(&runs, |code| code != Sharers::PRIVATE), PAGES, "all shared with its child: {runs:x?}");
}
