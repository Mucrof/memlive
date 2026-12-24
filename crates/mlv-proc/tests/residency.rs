//! Residency scanning against memory of the test process itself, where we
//! know exactly which pages were touched.

use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use mlv_core::focus::Focus;
use mlv_core::pages::{PAGE_SIZE, PageFlags, PageRun, RangeSet, Residency};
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

/// The mapping list the watcher scans: these regions alone, by address. The
/// rest of the test process changes as other tests run, which a scan covering
/// it would send, whatever the test checks.
fn alone(regions: &[&Region]) -> Arc<SharedMaps> {
    let mut vmas: Vec<Vma> = regions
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
    vmas.sort_by_key(|v| v.start);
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

/// On a kernel without PAGEMAP_SCAN, the raw page map tells the same, the zero page
/// included.
#[test]
fn raw_read_fallback_agrees() {
    let region = Region::new();
    let mut scanner = PageScanner::open(std::process::id()).unwrap();
    let mut found = || {
        let mut runs = Vec::new();
        scanner.scan(region.addr, region.addr + region.len, 0, &mut runs).unwrap();
        scanner.set_method(Method::Read);
        runs
    };
    let (scanned, read) = (found(), found());
    assert_eq!(present_pages(&read), 5);
    assert_eq!(read, scanned);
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

/// Zoomed in until a row of the map is shorter than a page, the view begins
/// and ends inside pages. The kernel refuses a scan that begins inside one. If
/// such a scan were asked for, the pages in view, and all that the background
/// scans from the end of the view on, would be shown as not in RAM.
#[test]
fn a_view_that_begins_and_ends_inside_pages_loses_none_in_ram() {
    let region = Region::new();
    let focus = Arc::new(Focus::default());
    focus.set(region.addr + 0x600, region.page(1) + 0x200);
    let (tx, rx) = mpsc::sync_channel(1 << 16);
    let cfg = ResidencyConfig::default();
    let _watcher = ResidencyWatcher::spawn(std::process::id(), None, cfg, alone(&[&region]), focus, tx).unwrap();
    let mut pages = Residency::default();
    let (start, end) = (region.addr, region.addr + region.len);
    let deadline = Instant::now() + Duration::from_secs(10);
    while pages.counts(start, end).known < 64 && Instant::now() < deadline {
        let Ok(Message::Events(evs)) = rx.recv_timeout(Duration::from_millis(200)) else { continue };
        for e in evs {
            if let Body::PageRuns { start, end, runs } = e.body {
                pages.apply_scan(start, end, &runs);
            }
        }
    }
    assert_eq!(pages.counts(start, end).known, 64, "not every page was scanned");
    assert_eq!(pages.counts(start, end).present, 5, "pages 0 to 3 and 10");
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

/// The ranges `[start, end)` given, as the sequencer names those whose pages
/// the model lost.
fn lost(ranges: &[(u64, u64)]) -> RangeSet {
    let mut set = RangeSet::default();
    ranges.iter().for_each(|&(s, e)| set.insert(s, e));
    set
}

/// Pages the model lost are sent again although they are as the last scans
/// found them, once: of the view, the ranges lost alone; of the rest, what
/// the background scans in one call.
#[test]
fn pages_the_model_lost_are_sent_again_as_they_are() {
    let (shown, other) = (Region::new(), Region::new());
    let maps = alone(&[&shown, &other]);
    let focus = Arc::new(Focus::default());
    focus.set(shown.addr, shown.addr + shown.len);
    let (tx, rx) = mpsc::sync_channel(1 << 16);
    let _watcher =
        ResidencyWatcher::spawn(std::process::id(), None, ResidencyConfig::default(), maps.clone(), focus, tx).unwrap();
    // What is sent until nothing more comes.
    let sent = || {
        let mut scans = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(10);
        while let Ok(message) = rx.recv_timeout(Duration::from_millis(400)) {
            assert!(Instant::now() < deadline, "scans of unchanged pages keep coming: {scans:x?}");
            let Message::Events(evs) = message else { continue };
            for e in evs {
                if let Body::PageRuns { start, end, runs } = e.body {
                    let pages: Vec<(u64, u64)> = runs.iter().map(|r| (r.start, r.end)).collect();
                    scans.push((start, end, pages));
                }
            }
        }
        scans
    };
    assert!(sent().len() >= 2, "the view and the rest");
    maps.rescan(&lost(&[(shown.page(2), shown.page(11)), (shown.page(20), shown.page(30))]));
    let pages = vec![(shown.page(2), shown.page(4)), (shown.page(10), shown.page(11))];
    let want = [(shown.page(2), shown.page(11), pages), (shown.page(20), shown.page(30), vec![])];
    assert_eq!(sent(), want, "what the model lost of the view");
    maps.rescan(&lost(&[(other.page(1), other.page(2))]));
    let scans = sent();
    let [(start, end, pages)] = &scans[..] else { panic!("one slice of the rest: {scans:x?}") };
    assert!(*start <= other.page(1) && other.page(2) <= *end, "{scans:x?}");
    assert!(*end <= shown.addr || shown.addr + shown.len <= *start, "not the view: {scans:x?}");
    assert!(pages.contains(&(other.page(0), other.page(4))), "{scans:x?}");
}

/// The copy-on-write view, which sends nothing while what it finds stays the
/// same, sends it again once the model lost pages.
#[test]
fn sharing_is_sent_again_once_the_model_lost_pages() {
    let region = Region::new();
    let maps = alone(&[&region]);
    let focus = Arc::new(Focus::default());
    focus.set(region.addr, region.addr + region.len);
    focus.set_sharing(true);
    let (tx, rx) = mpsc::sync_channel(1 << 10);
    let _watcher = SharingWatcher::spawn(std::process::id(), None, maps.clone(), focus, tx);
    let sent = |within: Duration| {
        let deadline = Instant::now() + within;
        while let Some(left) = deadline.checked_duration_since(Instant::now()) {
            let Ok(Message::Events(evs)) = rx.recv_timeout(left) else { continue };
            if evs.iter().any(|e| matches!(e.body, Body::Sharing { .. })) {
                return true;
            }
        }
        false
    };
    assert!(sent(Duration::from_secs(5)), "the first scan");
    assert!(!sent(Duration::from_millis(1500)), "the same again");
    maps.rescan(&lost(&[(region.page(0), region.page(1))]));
    assert!(sent(Duration::from_secs(5)), "the model lost a page");
    assert!(!sent(Duration::from_millis(1500)), "more than once");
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

/// The program of `mlv_testkit::programs::at_rest`, running.
struct AtRest {
    child: std::process::Child,
    out: std::io::BufReader<std::process::ChildStdout>,
    dir: std::path::PathBuf,
    anon: u64,
    file: u64,
    huge: u64,
}

impl AtRest {
    /// Starts the program, `huge` with its 2 MiB, and waits until it sleeps;
    /// `None` when the build could not make it, and the test skips.
    fn start(name: &str, huge: bool) -> Option<AtRest> {
        use std::io::BufRead;
        let exe = mlv_testkit::programs::at_rest()?;
        let dir = std::env::temp_dir().join(format!("mlv-at-rest-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("pages");
        std::fs::write(&file, vec![7u8; 16 * PAGE_SIZE as usize]).unwrap();
        let mut child = std::process::Command::new(exe)
            .arg(&file)
            .args(huge.then_some("huge"))
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut out = std::io::BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        out.read_line(&mut line).unwrap();
        let at: Vec<u64> = line.split_whitespace().skip(1).map(|a| u64::from_str_radix(a, 16).unwrap()).collect();
        let mut program = AtRest { child, out, dir, anon: at[0], file: at[1], huge: at[2] };
        // Once through a read of a page it read already: the first pass
        // through that path may touch memory the program had not (its stack,
        // the links to its library's functions), which its status counts.
        program.read(0);
        program.asleep();
        Some(program)
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Waits until the program's processor time stands still for 300 ms.
    fn asleep(&self) {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut cpu = target::cpu_time(self.pid());
        loop {
            std::thread::sleep(Duration::from_millis(300));
            let now = target::cpu_time(self.pid());
            if now == cpu {
                return;
            }
            assert!(Instant::now() < deadline, "the program never slept");
            cpu = now;
        }
    }

    /// Has the program read page `n` of its anonymous memory.
    fn read(&mut self, n: u64) {
        use std::io::{BufRead, Write};
        writeln!(self.child.stdin.as_mut().unwrap(), "read {n}").unwrap();
        let mut line = String::new();
        self.out.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), format!("read {n}"));
    }

    /// A residency watcher of the program, rounds every 20 ms, a whole pass
    /// at rest every `whole`; once its first passes are in, and it sends
    /// nothing more.
    fn watch(&self, whole: Duration) -> (ResidencyWatcher, Arc<SharedMaps>, mpsc::Receiver<Message>) {
        let maps = Arc::new(SharedMaps::default());
        let MapsRead::Live(vmas) = target::read_maps(self.pid()).unwrap() else { panic!("the program is gone") };
        maps.publish(&vmas);
        let cfg =
            ResidencyConfig { period: Duration::from_millis(20), whole_at_rest: Some(whole), ..Default::default() };
        let (tx, rx) = mpsc::sync_channel(1 << 16);
        let focus = Arc::new(Focus::default());
        let watcher = ResidencyWatcher::spawn(self.pid(), None, cfg, maps.clone(), focus, tx).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while rx.recv_timeout(Duration::from_millis(300)).is_ok() {
            assert!(Instant::now() < deadline, "the watcher never fell quiet");
        }
        (watcher, maps, rx)
    }
}

impl Drop for AtRest {
    fn drop(&mut self) {
        self.child.kill().ok();
        self.child.wait().ok();
        std::fs::remove_dir_all(&self.dir).ok();
    }
}

/// Whether a scan of `rx` within `within` finds page `page` with flags that
/// `want` takes (none, where the page is not present).
fn scanned(
    rx: &mpsc::Receiver<Message>,
    within: Duration,
    page: u64,
    want: impl Fn(Option<PageFlags>) -> bool,
) -> bool {
    let deadline = Instant::now() + within;
    while let Some(left) = deadline.checked_duration_since(Instant::now()) {
        let Ok(Message::Events(evs)) = rx.recv_timeout(left) else { continue };
        for e in evs {
            let Body::PageRuns { start, end, runs } = e.body else { continue };
            let flags = runs.iter().find(|r| r.start <= page && page < r.end).map(|r| r.flags);
            if start <= page && page < end && want(flags) {
                return true;
            }
        }
    }
    false
}

/// Rounds rest while the program does not run, and go on within a round
/// once it runs: it reads a page it never touched, which maps the zero page
/// there and changes no count but its processor time.
#[test]
fn a_program_at_rest_is_scanned_again_once_it_runs() {
    let Some(mut program) = AtRest::start("runs", false) else { return };
    let (_watcher, _, rx) = program.watch(Duration::from_secs(60));
    let page = program.anon + 40 * PAGE_SIZE;
    program.read(40);
    assert!(scanned(&rx, Duration::from_secs(1), page, |f| f.is_some_and(|f| f.has(PageFlags::PRESENT))));
}

/// A program at rest is scanned again where the model lost its pages, which
/// no sign of the program's shows.
#[test]
fn a_program_at_rest_is_scanned_again_where_the_model_lost_its_pages() {
    let Some(program) = AtRest::start("lost", false) else { return };
    let (_watcher, maps, rx) = program.watch(Duration::from_secs(60));
    maps.rescan(&lost(&[(program.anon, program.anon + PAGE_SIZE)]));
    assert!(scanned(&rx, Duration::from_secs(1), program.anon, |f| f.is_some_and(|f| f.has(PageFlags::PRESENT))));
}

/// Another process shrinks a file the program maps, which takes its pages
/// beyond the end out of the program: its resident memory changes, though it
/// does not run.
#[test]
fn a_program_at_rest_is_scanned_again_as_its_resident_memory_changes() {
    let Some(program) = AtRest::start("resident", false) else { return };
    let (_watcher, _, rx) = program.watch(Duration::from_secs(60));
    let page = program.file + 12 * PAGE_SIZE;
    let file = std::fs::OpenOptions::new().write(true).open(program.dir.join("pages")).unwrap();
    file.set_len(8 * PAGE_SIZE).unwrap();
    assert!(scanned(&rx, Duration::from_secs(1), page, |f| f.is_none()));
}

/// memlive reads memory of the program it never touched, which maps the
/// zero page there.
#[test]
fn a_program_at_rest_is_scanned_again_as_memlive_reads_its_memory() {
    use mlv_core::memory::MemoryReader;
    let Some(program) = AtRest::start("read", false) else { return };
    let (_watcher, _, rx) = program.watch(Duration::from_secs(60));
    let page = program.anon + 41 * PAGE_SIZE;
    let mut byte = [0u8];
    assert_eq!(mlv_proc::ProcessMemory::new(program.pid()).read(page, &mut byte), Ok(1));
    assert!(scanned(&rx, Duration::from_secs(1), page, |f| f.is_some_and(|f| f.has(PageFlags::PRESENT))));
}

/// The kernel collapses 2 MiB of the program's small pages into a huge page,
/// as khugepaged does, here asked by another process (`MADV_COLLAPSE`, as
/// root): no count of the program changes.
#[test]
fn a_program_at_rest_is_scanned_again_as_its_huge_pages_change() {
    if !mlv_testkit::is_root() {
        return mlv_testkit::skip(mlv_testkit::Need::Root, "another process's MADV_COLLAPSE needs CAP_SYS_NICE");
    }
    let Some(program) = AtRest::start("huge", true) else { return };
    let (_watcher, _, rx) = program.watch(Duration::from_secs(60));
    // SAFETY: plain system calls on the program's pid and on a pidfd this
    // test owns; the iovec names memory of the program, which only the
    // kernel interprets.
    let collapsed = unsafe {
        let pidfd = libc::syscall(libc::SYS_pidfd_open, program.pid(), 0) as libc::c_int;
        assert!(pidfd >= 0, "pidfd_open: {}", std::io::Error::last_os_error());
        let range = libc::iovec { iov_base: program.huge as *mut libc::c_void, iov_len: 2 << 20 };
        let done =
            libc::syscall(libc::SYS_process_madvise, pidfd, &range as *const libc::iovec, 1, libc::MADV_COLLAPSE, 0);
        let err = std::io::Error::last_os_error();
        libc::close(pidfd);
        (done == 2 << 20).then_some(()).ok_or(err)
    };
    if let Err(e) = collapsed {
        return mlv_testkit::skip(mlv_testkit::Need::Kernel, format!("MADV_COLLAPSE: {e}"));
    }
    let page = program.huge + 3 * PAGE_SIZE;
    assert!(scanned(&rx, Duration::from_secs(1), page, |f| f.is_some_and(|f| f.has(PageFlags::HUGE))));
}

/// What no sign shows waits for the next whole pass: another process reads
/// memory of the program it never touched, which maps the zero page there.
/// The test's whole passes are a second apart.
#[test]
fn a_program_at_rest_is_scanned_whole_every_so_often() {
    let Some(program) = AtRest::start("whole", false) else { return };
    let (_watcher, _, rx) = program.watch(Duration::from_secs(1));
    let page = program.anon + 42 * PAGE_SIZE;
    let mut byte = [0u8];
    let local = libc::iovec { iov_base: byte.as_mut_ptr().cast(), iov_len: 1 };
    let remote = libc::iovec { iov_base: page as *mut libc::c_void, iov_len: 1 };
    // SAFETY: `local` describes `byte`; `remote` is only interpreted by the
    // kernel in the program's address space.
    let n = unsafe { libc::process_vm_readv(program.pid() as libc::pid_t, &local, 1, &remote, 1, 0) };
    assert_eq!(n, 1, "{}", std::io::Error::last_os_error());
    assert!(scanned(&rx, Duration::from_secs(3), page, |f| f.is_some_and(|f| f.has(PageFlags::PRESENT))));
}
