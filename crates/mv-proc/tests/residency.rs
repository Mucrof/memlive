//! Residency scanning against memory of the test process itself, where we
//! know exactly which pages were touched.

use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use mv_core::focus::Focus;
use mv_core::pages::{PAGE_SIZE, PageFlags, PageRun};
use mv_core::{Body, Message};
use mv_proc::pagemap::{Method, PageScanner};
use mv_proc::target::{self, MapsRead};
use mv_proc::{ResidencyConfig, ResidencyWatcher, SharedMaps};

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
    let _watcher = ResidencyWatcher::spawn(pid, ResidencyConfig::default(), maps, focus, tx).unwrap();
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
