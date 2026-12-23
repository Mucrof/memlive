//! Access heat on a program whose use of memory is known: it fills a region,
//! then reads its first pages in a tight loop and never touches the rest. Every
//! round must find the pages it reads used, never one it leaves alone, and must
//! be able to tell about nearly all of the region.
//!
//! The program is this test binary itself, run again with an environment
//! variable that makes it the target. Needs root (idle page tracking);
//! without it the test says it skips and passes.

mod common;

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{Pipeline, is_root, snapshot};
use mlv_core::focus::Focus;
use mlv_core::pages::PAGE_SIZE;
use mlv_core::{Body, Message};
use mlv_proc::idle::{AccessWatcher, IdlePages};
use mlv_proc::residency::SharedMaps;
use mlv_proc::target::{MapsRead, read_maps};
use mlv_testkit::{Need, skip};

const CHILD: &str = "MLV_ACCESS_TARGET";
const PAGES: u64 = 1024;
const HOT: u64 = 8;

struct Reap(std::process::Child);

impl Drop for Reap {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The target, when run as one: prints the region's address, then reads
/// its first `HOT` pages for ever.
#[test]
fn access_target() {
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
    let region = unsafe { std::slice::from_raw_parts_mut(p, len) };
    region.fill(1);
    println!("{:#x}", p as u64);
    let mut sum = 0u64;
    loop {
        for page in 0..HOT as usize {
            // SAFETY: inside the region; volatile, so that the reads happen.
            sum = sum.wrapping_add(unsafe { std::ptr::read_volatile(p.add(page * PAGE_SIZE as usize)) } as u64);
        }
        std::hint::black_box(sum);
    }
}

/// How this test binary runs as the target.
const AS_TARGET: [&str; 4] = ["--exact", "access_target", "--nocapture", "--test-threads=1"];

fn start_target() -> (Reap, u64) {
    let exe = std::env::current_exe().unwrap();
    let target = Command::new(exe).args(AS_TARGET).env(CHILD, "1").stdout(Stdio::piped()).spawn();
    let mut child = Reap(target.expect("starting the target"));
    let base = region_of(&mut child);
    (child, base)
}

/// The address of the region that the target says it has.
fn region_of(child: &mut Reap) -> u64 {
    let mut out = BufReader::new(child.0.stdout.take().unwrap());
    // The test harness writes "test access_target ... " before the
    // address, on the same line.
    loop {
        let mut line = String::new();
        assert!(out.read_line(&mut line).unwrap() > 0, "the target said nothing");
        if let Some(hex) = line.split_whitespace().find_map(|w| w.strip_prefix("0x")) {
            return u64::from_str_radix(hex, 16).unwrap();
        }
    }
}

fn pages(runs: &[(u64, u64)]) -> u64 {
    runs.iter().map(|r| (r.1 - r.0) / PAGE_SIZE).sum()
}

#[test]
fn pages_in_use_and_pages_left_alone_are_told_apart() {
    if !is_root() {
        return skip(Need::Root, "idle page tracking needs root (run the test binary with sudo)");
    }
    let (child, base) = start_target();
    let pid = child.0.id();
    let (end, hot_end) = (base + PAGES * PAGE_SIZE, base + HOT * PAGE_SIZE);

    // The rounds themselves.
    let mut idle = IdlePages::open(pid).expect("idle page tracking");
    idle.round(&[(base, end)], 1 << 20).unwrap();
    for n in 1..=4 {
        std::thread::sleep(Duration::from_secs(1));
        let r = idle.round(&[(base, end)], 1 << 20).unwrap();
        eprintln!("round {n}: told about {} pages, {:x?} used", pages(&r.tracked), r.accessed);
        assert_eq!(r.accessed, vec![(base, hot_end)], "round {n}: the pages read, and only those");
        assert!(pages(&r.tracked) >= PAGES - 64, "round {n}: told about {} pages only", pages(&r.tracked));
    }
    drop(idle);

    // Through the collector thread and into the model, as memlive does.
    let (tx, rx) = mlv_core::pipeline();
    let mut p = Pipeline::new();
    p.feed(vec![snapshot(pid)], true);
    let maps = Arc::new(SharedMaps::default());
    let mlv_proc::target::MapsRead::Live(vmas) = mlv_proc::target::read_maps(pid).unwrap() else { panic!("gone") };
    maps.publish(&vmas);
    let focus = Arc::new(Focus::default());
    focus.set(base, end);
    focus.set_access_heat(true);
    let watcher = AccessWatcher::spawn(pid, None, maps, focus, tx);
    p.settle(&rx, Duration::from_millis(3500));
    drop(watcher);
    let r = p.model.residency();
    let now = mlv_proc::clock::monotonic_ns();
    let hot = r.last_accessed(base, hot_end).expect("the pages read were found used");
    assert!(now - hot < 2_000_000_000, "found used {} ms ago", (now - hot) / 1_000_000);
    assert_eq!(r.last_accessed(hot_end, end), None, "no page left alone was found used");
    assert!(r.access_tracked(base, end) >= (PAGES - 64) * PAGE_SIZE);
}

/// Access heat goes on when the program watched executes another, whose memory
/// is not the one the watcher opened the page map of.
#[test]
fn the_program_executed_is_watched_too() {
    if !is_root() {
        return skip(Need::Root, "idle page tracking needs root (run the test binary with sudo)");
    }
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
    // Waits until the watcher tells about `least` pages of `[start, end)`.
    let told = |start: u64, end: u64, least: u64| {
        focus.set(start, end);
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut most = None;
        while most.is_none_or(|most| most < least) {
            let left = deadline.saturating_duration_since(Instant::now());
            let Ok(message) = rx.recv_timeout(left) else {
                panic!("{least} pages of {start:#x} to {end:#x} were never told about, but {most:?} at most")
            };
            let Message::Events(batch) = message else { continue };
            if let Some(why) = common::said(&batch) {
                panic!("{why}");
            }
            for e in &batch {
                if let Body::Accesses(r) = &e.body
                    && (r.start, r.end) == (start, end)
                {
                    most = most.max(Some(pages(&r.tracked)));
                }
            }
        }
    };
    focus.set_access_heat(true);
    let stack = mappings().into_iter().find(|v| v.name.as_deref() == Some("[stack]")).expect("the shell's stack");
    let _watcher = AccessWatcher::spawn(pid, None, maps.clone(), focus.clone(), tx);
    told(stack.start, stack.end, 0);

    writeln!(child.0.stdin.as_mut().unwrap()).unwrap();
    let base = region_of(&mut child);
    mappings();
    told(base, base + PAGES * PAGE_SIZE, PAGES - 64);
}
