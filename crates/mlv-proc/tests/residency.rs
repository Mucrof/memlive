//! Residency scanning against memory of the test process itself, where we
//! know exactly which pages were touched.

use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use mlv_core::focus::Focus;
use mlv_core::pages::{PAGE_SIZE, PageFlags, PageRun};
use mlv_core::{Body, Message};
use mlv_proc::idle::AccessWatcher;
use mlv_proc::pagemap::{Method, PageScanner};
use mlv_proc::sharing::SharingWatcher;
use mlv_proc::target::{self, MapsRead, Pin};
use mlv_proc::{ResidencyConfig, ResidencyWatcher, SharedMaps};

/// 64 private anonymous pages: pages 0-3 written, page 10 only read.
struct Region {
    addr: u64,
    len: u64,
}

impl Region {
    fn new() -> Region {
        let len = 64 * PAGE_SIZE;
        // SAFETY: a fresh anonymous mapping, used only through raw pointers below.
        let p = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len as usize,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(p, libc::MAP_FAILED);
        let addr = p as u64;
        for i in 0..4 {
            // SAFETY: inside the mapping.
            unsafe { std::ptr::write_volatile((addr + i * PAGE_SIZE) as *mut u8, 1) };
        }
        // SAFETY: inside the mapping; a read fault maps the shared zero page.
        unsafe { std::ptr::read_volatile((addr + 10 * PAGE_SIZE) as *const u8) };
        Region { addr, len }
    }

    fn page(&self, i: u64) -> u64 {
        self.addr + i * PAGE_SIZE
    }
}

impl Drop for Region {
    fn drop(&mut self) {
        // SAFETY: unmapping exactly what `new` mapped.
        unsafe { libc::munmap(self.addr as *mut libc::c_void, self.len as usize) };
    }
}

fn present_pages(runs: &[PageRun]) -> u64 {
    runs.iter().filter(|r| r.flags.has(PageFlags::PRESENT)).map(|r| (r.end - r.start) / PAGE_SIZE).sum()
}

#[test]
fn pagemap_scan_reports_written_and_zero_pages() {
    let region = Region::new();
    let mut scanner = PageScanner::open(std::process::id()).unwrap();
    assert_eq!(scanner.method(), Method::Scan, "this kernel should have PAGEMAP_SCAN");
    let mut runs = Vec::new();
    let end = scanner.scan(region.addr, region.addr + region.len, 0, &mut runs).unwrap();
    assert_eq!(end, region.addr + region.len);
    assert_eq!(runs.len(), 2, "{runs:?}");
    assert_eq!((runs[0].start, runs[0].end), (region.page(0), region.page(4)));
    assert!(runs[0].flags.has(PageFlags::PRESENT) && !runs[0].flags.has(PageFlags::ZERO));
    assert_eq!(runs[1].start, region.page(10));
    assert!(runs[1].flags.has(PageFlags::ZERO), "a read-only fault maps the zero page");
}

#[test]
fn max_pages_bounds_one_call() {
    let region = Region::new();
    let mut scanner = PageScanner::open(std::process::id()).unwrap();
    let mut runs = Vec::new();
    let stop = scanner.scan(region.addr, region.addr + region.len, 2, &mut runs).unwrap();
    assert_eq!(present_pages(&runs), 2);
    assert!(stop < region.addr + region.len);
    // Continuing from where it stopped yields the rest.
    scanner.scan(stop, region.addr + region.len, 0, &mut runs).unwrap();
    assert_eq!(present_pages(&runs), 5);
}

#[test]
fn raw_read_fallback_agrees_except_for_the_zero_page() {
    let region = Region::new();
    let mut scanner = PageScanner::open(std::process::id()).unwrap();
    scanner.set_method(Method::Read);
    let mut runs = Vec::new();
    scanner.scan(region.addr, region.addr + region.len, 0, &mut runs).unwrap();
    assert_eq!(present_pages(&runs), 5);
    assert!(runs.iter().all(|r| !r.flags.has(PageFlags::ZERO)), "the fallback cannot see the zero page");
}

#[test]
fn watcher_scans_the_focus_range() {
    let region = Region::new();
    let pid = std::process::id();
    let maps = Arc::new(SharedMaps::default());
    let MapsRead::Live(vmas) = target::read_maps(pid).unwrap() else { panic!() };
    maps.publish(&vmas);
    let focus = Arc::new(Focus::default());
    focus.set(region.addr, region.addr + region.len);
    let (tx, rx) = mpsc::sync_channel(1 << 16);
    let _watcher = ResidencyWatcher::spawn(pid, None, ResidencyConfig::default(), maps, focus, tx).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Ok(Message::Events(evs)) = rx.recv_timeout(Duration::from_millis(200)) {
            for e in evs {
                if let Body::PageRuns { start, end, runs } = e.body
                    && (start, end) == (region.addr, region.addr + region.len)
                {
                    assert_eq!(present_pages(&runs), 5);
                    return;
                }
            }
        }
    }
    panic!("no scan of the focus range arrived");
}

/// Once the pinned program has ended, its pid may name another process: the
/// watcher stops, and sends nothing it scanned after the end. Its page map,
/// opened while the program ran, reads as empty after the end; a watcher that
/// went on would send what it read, and clear the soft-dirty bits of whichever
/// process had the pid while write heat was on, until the session stopped.
#[test]
fn watcher_stops_once_the_program_has_ended() {
    let mut child = std::process::Command::new("sleep").arg("30").spawn().unwrap();
    let pid = child.id();
    let pin = Arc::new(Pin::new(pid).unwrap());
    // Its mappings, once sleep runs: its executable and its C library.
    let deadline = Instant::now() + Duration::from_secs(5);
    let vmas = loop {
        if let Ok(MapsRead::Live(v)) = target::read_maps(pid)
            && v.iter().any(|v| v.name.as_deref().is_some_and(|n| n.contains("libc")))
        {
            break v;
        }
        assert!(Instant::now() < deadline, "sleep did not start");
        std::thread::sleep(Duration::from_millis(10));
    };
    let maps = Arc::new(SharedMaps::default());
    maps.publish(&vmas);
    let focus = Arc::new(Focus::default());
    focus.set(vmas[0].start, vmas[0].end);
    focus.set_heat(true);
    let (tx, rx) = mpsc::sync_channel(1 << 16);
    let _watcher = ResidencyWatcher::spawn(pid, Some(pin), ResidencyConfig::default(), maps, focus, tx).unwrap();
    let scan = |e: &mlv_core::Event| matches!(e.body, Body::PageRuns { .. });
    loop {
        assert!(Instant::now() < deadline, "no scan of the program arrived");
        if let Ok(Message::Events(evs)) = rx.recv_timeout(Duration::from_millis(200))
            && evs.iter().any(scan)
        {
            break;
        }
    }
    child.kill().unwrap();
    child.wait().unwrap();
    let end = mlv_proc::clock::monotonic_ns();
    let mut after = 0;
    let until = Instant::now() + Duration::from_secs(1);
    while let Some(left) = until.checked_duration_since(Instant::now()) {
        match rx.recv_timeout(left) {
            Ok(Message::Events(evs)) => after += evs.iter().filter(|e| e.ts_ns > end && scan(e)).count(),
            Ok(_) => {}
            Err(_) => break,
        }
    }
    assert_eq!(after, 0, "scans made after the program's end were sent");
}

/// Access and sharing heat open the program's page map by its pid when first
/// shown. Once the pinned program has ended, that pid may name another process:
/// they open nothing, and say nothing. They opened the page map of whichever
/// process had the pid; here none has it, and they said that it could not be
/// opened.
#[test]
fn access_and_sharing_heat_open_nothing_once_the_program_has_ended() {
    let mut child = std::process::Command::new("sleep").arg("30").spawn().unwrap();
    let pid = child.id();
    let pin = Arc::new(Pin::new(pid).unwrap());
    child.kill().unwrap();
    child.wait().unwrap();
    let maps = Arc::new(SharedMaps::default());
    let focus = Arc::new(Focus::default());
    focus.set(0x10000, 0x20000);
    focus.set_access_heat(true);
    focus.set_sharing(true);
    let (tx, rx) = mpsc::sync_channel(1 << 16);
    let access = AccessWatcher::spawn(pid, Some(pin.clone()), maps.clone(), focus.clone(), tx.clone());
    let sharing = SharingWatcher::spawn(pid, Some(pin), maps, focus, tx);
    std::thread::sleep(Duration::from_millis(500));
    drop((access, sharing));
    let said: Vec<String> = rx.try_iter().map(|m| format!("{m:?}")).collect();
    assert!(said.is_empty(), "{said:#?}");
}
