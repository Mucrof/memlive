//! Residency scanning against memory of the test process itself, where we
//! know exactly which pages were touched.

use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use mlv_core::focus::Focus;
use mlv_core::pages::{PAGE_SIZE, PageFlags, PageRun};
use mlv_core::{Body, Message, Vma, VmaKind};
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

/// The mapping list the watcher scans: these regions alone. The rest of the
/// test process changes as other tests run, which a scan covering it would
/// send, whatever the test checks.
fn alone(regions: &[&Region]) -> Arc<SharedMaps> {
    let vmas: Vec<Vma> = regions
        .iter()
        .map(|r| Vma {
            start: r.addr,
            end: r.addr + r.len,
            perms: Default::default(),
            offset: 0,
            dev: (0, 0),
            inode: 0,
            name: None,
            kind: VmaKind::Anon,
        })
        .collect();
    let maps = Arc::new(SharedMaps::default());
    maps.publish(&vmas);
    maps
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

/// One `PAGEMAP_SCAN` call covers several mappings: what it reports is what
/// a call per mapping reports. Here three mappings of one region, the middle
/// one without access. (Holes between mappings are left out of this test: in
/// a process whose other tests map memory meanwhile, one of theirs could
/// come to lie in the hole.)
#[test]
fn a_scan_across_mappings_reports_what_one_per_mapping_does() {
    let region = Region::new();
    // SAFETY: pages 16 to 31 of the region, which nothing uses.
    let none =
        unsafe { libc::mprotect(region.page(16) as *mut libc::c_void, 16 * PAGE_SIZE as usize, libc::PROT_NONE) };
    assert_eq!(none, 0);
    for i in 32..36 {
        // SAFETY: inside the region's last mapping, still writable.
        unsafe { std::ptr::write_volatile(region.page(i) as *mut u8, 1) };
    }
    let (start, end) = (region.addr, region.addr + region.len);
    let mut scanner = PageScanner::open(std::process::id()).unwrap();
    let mut across = Vec::new();
    assert_eq!(scanner.scan(start, end, 0, &mut across).unwrap(), end);
    let mut each = Vec::new();
    for (s, e) in [(0, 16), (16, 32), (32, 64)] {
        scanner.scan(region.page(s), region.page(e), 0, &mut each).unwrap();
    }
    assert_eq!(present_pages(&across), 9, "{across:x?}");
    assert_eq!(across, each);
}

/// The range in view is scanned whole at every round; the rest of the
/// address space in turn, but never the view again: each scan that reaches
/// the model covers the view exactly or none of it. A page written outside
/// the view is told all the same.
#[test]
fn the_rest_is_scanned_in_turn_and_the_view_once_a_round() {
    let (shown, other) = (Region::new(), Region::new());
    let pid = std::process::id();
    let maps = Arc::new(SharedMaps::default());
    let MapsRead::Live(vmas) = target::read_maps(pid).unwrap() else { panic!() };
    maps.publish(&vmas);
    let focus = Arc::new(Focus::default());
    let view = (shown.addr, shown.addr + shown.len);
    focus.set(view.0, view.1);
    let (tx, rx) = mpsc::sync_channel(1 << 16);
    let _watcher = ResidencyWatcher::spawn(pid, None, ResidencyConfig::default(), maps, focus, tx).unwrap();
    let page = other.page(40);
    let mut written = false;
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut overlapping = Vec::new();
    let mut told = false;
    while Instant::now() < deadline && !told {
        let Ok(Message::Events(evs)) = rx.recv_timeout(Duration::from_millis(200)) else { continue };
        for e in evs {
            let Body::PageRuns { start, end, runs } = e.body else { continue };
            if start < view.1 && view.0 < end && (start, end) != view {
                overlapping.push((start, end));
            }
            // Once the view's first scan is in: a page written outside it.
            if (start, end) == view && !written {
                // SAFETY: inside the region.
                unsafe { std::ptr::write_volatile(page as *mut u8, 1) };
                written = true;
            }
            let has = runs.iter().any(|r| r.start <= page && page < r.end && r.flags.has(PageFlags::PRESENT));
            told |= written && start <= page && page < end && has;
        }
    }
    assert!(written, "no scan of the view arrived");
    assert!(told, "the page written outside the view was not told");
    assert_eq!(overlapping, vec![], "scans covering part of the view");
}

/// A page that changed while in view, and changed back once the view moved
/// on, is told again by the background: the model holds what the view's scan
/// sent, not what the background sent before.
#[test]
fn a_page_changed_back_after_the_view_moved_on_is_told_again() {
    let region = Region::new();
    let pid = std::process::id();
    let maps = alone(&[&region]);
    let focus = Arc::new(Focus::default());
    let (tx, rx) = mpsc::sync_channel(1 << 16);
    let _watcher = ResidencyWatcher::spawn(pid, None, ResidencyConfig::default(), maps, focus.clone(), tx).unwrap();
    let page = region.page(1);
    // Whether the next scan covering the page within 5 s finds it in RAM.
    let next = |present: bool| {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            let Ok(Message::Events(evs)) = rx.recv_timeout(Duration::from_millis(200)) else { continue };
            for e in evs {
                let Body::PageRuns { start, end, runs } = e.body else { continue };
                let has = runs.iter().any(|r| r.start <= page && page < r.end && r.flags.has(PageFlags::PRESENT));
                if start <= page && page < end && has == present {
                    return true;
                }
            }
        }
        false
    };
    assert!(next(true), "the background did not tell the page in RAM");
    focus.set(region.addr, region.addr + region.len);
    // SAFETY: the page lies inside the region, which nothing else uses.
    unsafe { libc::madvise(page as *mut libc::c_void, PAGE_SIZE as usize, libc::MADV_DONTNEED) };
    assert!(next(false), "the view's scan did not tell the page gone");
    // The view moves to where nothing is mapped; the page comes back.
    focus.set(0x1000, 0x2000);
    // SAFETY: inside the region.
    unsafe { std::ptr::write_volatile(page as *mut u8, 1) };
    assert!(next(true), "the page back in RAM was not told");
}

/// A view back on a range that the background scanned while the view was
/// away is sent again, though the range is as the view last sent it: the
/// model holds what the background sent meanwhile.
#[test]
fn a_view_back_on_a_range_scanned_meanwhile_is_sent_again() {
    let region = Region::new();
    let pid = std::process::id();
    let maps = alone(&[&region]);
    let focus = Arc::new(Focus::default());
    let view = (region.addr, region.addr + region.len);
    focus.set(view.0, view.1);
    let (tx, rx) = mpsc::sync_channel(1 << 16);
    let _watcher = ResidencyWatcher::spawn(pid, None, ResidencyConfig::default(), maps, focus.clone(), tx).unwrap();
    let page = region.page(1);
    // Whether a scan covering the page within 5 s finds it in RAM or not,
    // as `present` says.
    let next = |present: bool| {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            let Ok(Message::Events(evs)) = rx.recv_timeout(Duration::from_millis(200)) else { continue };
            for e in evs {
                let Body::PageRuns { start, end, runs } = e.body else { continue };
                let has = runs.iter().any(|r| r.start <= page && page < r.end && r.flags.has(PageFlags::PRESENT));
                if start <= page && page < end && has == present {
                    return true;
                }
            }
        }
        false
    };
    assert!(next(true), "the view's scan did not tell the page in RAM");
    // No view: the background scans the region, and tells the page gone.
    focus.set(0, 0);
    // SAFETY: the page lies inside the region, which nothing else uses.
    unsafe { libc::madvise(page as *mut libc::c_void, PAGE_SIZE as usize, libc::MADV_DONTNEED) };
    assert!(next(false), "the background did not tell the page gone");
    // The page back, and the view on the region at once: the region is as
    // the view last sent it.
    // SAFETY: inside the region.
    unsafe { std::ptr::write_volatile(page as *mut u8, 1) };
    focus.set(view.0, view.1);
    assert!(next(true), "the view back on the region did not tell the page in RAM");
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
