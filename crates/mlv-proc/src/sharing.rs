//! The copy-on-write view: which pages in view share their frame of physical
//! memory with other mappings.
//!
//! Pagemap says of every page in RAM whether this process alone maps its
//! frame (its "exclusively mapped" bit), to any user who may read it. After
//! a fork, every private page of the parent is mapped by the child too,
//! until one of the two writes it and gets a copy of its own: the view
//! shows that copying as it happens. With root, `/proc/kpagecount` tells
//! how many mappings a frame has, which tells a page shared with a forked
//! child (2) from a page of a library that every process maps.

use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::SyncSender;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use mlv_core::focus::Focus;
use mlv_core::pages::{PAGE_SIZE, Sharers, page_ceil};
use mlv_core::{Body, Event, Message, Source};

use crate::clock::monotonic_ns;
use crate::pagemap::read_entries;
use crate::residency::SharedMaps;
use crate::target::Pin;

// Bits of a pagemap entry (Documentation/admin-guide/mm/pagemap.rst).
const PM_PRESENT: u64 = 1 << 63;
const PM_EXCLUSIVE: u64 = 1 << 56;
const PM_PFN: u64 = (1 << 55) - 1;
/// Pagemap entries read at a time (512 KiB).
const ENTRIES_PER_READ: usize = 65536;
/// Frames whose numbers are this close are read from kpagecount at once.
const FRAME_GAP: u64 = 64;
/// Time between two scans, at least: a scan that takes longer than a fifth
/// of it waits five times its own length, so that the thread keeps at most
/// a fifth of a core busy. (A scan of 1 GiB in RAM takes about 22 ms
/// without root, 110 ms as root, which counts the mappings of each frame.)
const PERIOD: Duration = Duration::from_millis(500);
/// Pages in RAM looked at per scan at most (1 GiB).
pub const MAX_PAGES: u64 = 1 << 18;

/// Runs of pages in RAM, with the [`Sharers`] code of their frames.
pub type Runs = Vec<(u64, u64, u8)>;

/// What a scan reads: pagemap, and kpagecount where it may be read.
pub struct SharingScanner {
    pagemap: File,
    kpagecount: Option<File>,
    entries: Vec<u8>,
}

impl SharingScanner {
    /// Opens the pagemap of process `pid`, through a thread that shows its
    /// memory (see [`crate::target::memory_thread`]), and kpagecount.
    pub fn open(pid: u32) -> io::Result<SharingScanner> {
        let pagemap = File::open(crate::target::memory_file(pid, "pagemap"))?;
        // Only root may read it, and only root sees frame numbers.
        let kpagecount = File::open("/proc/kpagecount").ok();
        Ok(SharingScanner { pagemap, kpagecount, entries: Vec::new() })
    }

    /// Whether scans count the mappings of shared frames (root).
    pub fn counts(&self) -> bool {
        self.kpagecount.is_some()
    }

    /// Scans `ranges` (sorted, disjoint, each inside one mapping): runs of
    /// pages in RAM with a [`Sharers`] code each. Looks at `max_pages`
    /// pages in RAM at most; returns whether it stopped there.
    pub fn scan(&mut self, ranges: &[(u64, u64)], max_pages: u64) -> io::Result<(Runs, bool)> {
        // Pages in RAM: (address, frame if shared and visible, code).
        let mut pages: Vec<(u64, u64, u8)> = Vec::new();
        let mut capped = false;
        'ranges: for &(start, end) in ranges {
            let (start, end) = (start - start % PAGE_SIZE, page_ceil(end));
            let mut pos = start;
            while pos < end {
                let n = (((end - pos) / PAGE_SIZE) as usize).min(ENTRIES_PER_READ);
                self.entries.resize(n * 8, 0);
                let got = match read_entries(&self.pagemap, pos / PAGE_SIZE, &mut self.entries) {
                    Ok(got) => got / 8,
                    Err(e) if e.raw_os_error() == Some(libc::ESRCH) => return Err(e),
                    // The mapping may be gone since the list was taken.
                    Err(_) => 0,
                };
                if got == 0 {
                    continue 'ranges;
                }
                for (i, raw) in self.entries[..got * 8].as_chunks::<8>().0.iter().enumerate() {
                    let e = u64::from_le_bytes(*raw);
                    if e & PM_PRESENT == 0 {
                        continue;
                    }
                    if pages.len() as u64 >= max_pages {
                        capped = true;
                        break 'ranges;
                    }
                    let addr = pos + i as u64 * PAGE_SIZE;
                    if e & PM_EXCLUSIVE != 0 {
                        pages.push((addr, 0, Sharers::PRIVATE));
                    } else {
                        pages.push((addr, e & PM_PFN, Sharers::SHARED));
                    }
                }
                pos += got as u64 * PAGE_SIZE;
            }
        }
        if let Some(kpc) = &self.kpagecount {
            let mut frames: Vec<u64> = pages.iter().map(|p| p.1).filter(|&f| f != 0).collect();
            frames.sort_unstable();
            frames.dedup();
            let counts = frame_counts(kpc, &frames)?;
            for p in pages.iter_mut().filter(|p| p.1 != 0) {
                let count = counts[frames.binary_search(&p.1).expect("listed")];
                // The zero page and other special frames have no count.
                p.2 = if count == 0 { Sharers::SHARED } else { Sharers::of(count) };
            }
        }
        let mut runs: Runs = Vec::new();
        for (addr, _, code) in pages {
            match runs.last_mut() {
                Some(last) if last.1 == addr && last.2 == code => last.1 += PAGE_SIZE,
                _ => runs.push((addr, addr + PAGE_SIZE, code)),
            }
        }
        Ok((runs, capped))
    }
}

/// The number of mappings of each of `frames` (sorted, without repeats),
/// read from kpagecount, with one read for frames close together.
fn frame_counts(file: &File, frames: &[u64]) -> io::Result<Vec<u64>> {
    let mut out = Vec::with_capacity(frames.len());
    let mut buf = Vec::new();
    let mut i = 0;
    while i < frames.len() {
        let mut j = i + 1;
        while j < frames.len() && frames[j] - frames[j - 1] <= FRAME_GAP {
            j += 1;
        }
        let first = frames[i];
        buf.resize((frames[j - 1] - first + 1) as usize * 8, 0);
        let mut got = 0;
        while got < buf.len() {
            match file.read_at(&mut buf[got..], first * 8 + got as u64) {
                Ok(0) => break,
                Ok(n) => got += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        for &f in &frames[i..j] {
            let at = (f - first) as usize * 8;
            out.push(
                buf.get(at..at + 8).filter(|_| at + 8 <= got).map_or(0, |b| u64::from_le_bytes(b.try_into().unwrap())),
            );
        }
        i = j;
    }
    Ok(out)
}

/// The thread scanning the view for sharing while the copy-on-write view
/// is shown.
pub struct SharingWatcher {
    stop: Arc<AtomicBool>,
    /// Woken as the watcher stops, which it may wait on (see `watch_sharing`).
    focus: Arc<Focus>,
    thread: Option<JoinHandle<()>>,
}

impl SharingWatcher {
    /// Starts the thread, which opens the program's page map only once the
    /// view is shown. With `pin`, the thread stops as the program ends: its
    /// pid may name another process by then.
    pub fn spawn(
        pid: u32,
        pin: Option<Arc<Pin>>,
        maps: Arc<SharedMaps>,
        focus: Arc<Focus>,
        tx: SyncSender<Message>,
    ) -> SharingWatcher {
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let shown = focus.clone();
        let thread = thread::Builder::new()
            .name("mlv-sharing".into())
            .spawn(move || {
                // Its fault stops the sharing view.
                let stops = mlv_core::Layers::of(&[mlv_core::Layer::Sharing]);
                mlv_core::fault::guard_sending(mlv_core::Collector::Sharing, stops, monotonic_ns, &tx, || {
                    watch_sharing(pid, pin.as_deref(), &maps, &shown, &tx, &flag)
                });
            })
            .expect("spawning the sharing thread");
        SharingWatcher { stop, focus, thread: Some(thread) }
    }
}

impl Drop for SharingWatcher {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.focus.wake();
        if let Some(t) = self.thread.take() {
            mlv_core::fault::join(t);
        }
    }
}

fn watch_sharing(
    pid: u32,
    pin: Option<&Pin>,
    maps: &SharedMaps,
    focus: &Focus,
    tx: &SyncSender<Message>,
    stop: &AtomicBool,
) {
    let mut scanner: Option<SharingScanner> = None;
    let mut failed = false;
    let mut last: Option<Instant> = None;
    let mut wait = PERIOD;
    let mut said = false;
    // What was sent last, to send nothing when nothing changed, and how many
    // times the model had lost pages when it was scanned: it has to be sent
    // again once the model may have lost it (see `SharedMaps::rescan`).
    let mut sent: Option<((u64, u64), Runs, u64)> = None;
    let warn = |text: String| tx.send(Message::warning(monotonic_ns(), mlv_core::Collector::Sharing, text)).is_ok();
    let ended = || pin.is_some_and(Pin::ended);
    while !stop.load(Ordering::Relaxed) {
        // Once the program has ended, its pid may name another process: the
        // watcher stops.
        if ended() {
            return;
        }
        let stopped = || stop.load(Ordering::Relaxed);
        if !focus.sharing() {
            (last, said, sent) = (None, false, None);
            focus.wait_until(None, || focus.sharing() || stopped());
            continue;
        }
        // Until the next scan, or until the view is turned off; after a
        // failure, the latter only.
        if failed || last.is_some_and(|t| t.elapsed() < wait) {
            let left = last.filter(|_| !failed).map(|t| wait.saturating_sub(t.elapsed()));
            focus.wait_until(left, || !focus.sharing() || stopped());
            continue;
        }
        if scanner.is_none() {
            // Nothing to scan in a program that is ending.
            if !crate::target::has_memory(pid) {
                last = Some(Instant::now());
                continue;
            }
            match SharingScanner::open(pid) {
                // Its page map is the program's if it had not ended once
                // opened: no other process could have its pid until then.
                Ok(_) if ended() => return,
                Ok(s) => scanner = Some(s),
                Err(e) => {
                    failed = true;
                    if !warn(format!("the copy-on-write view is not available: /proc/{pid}/pagemap: {e}")) {
                        return;
                    }
                    continue;
                }
            }
        }
        let (Some(sc), Some((start, end))) = (scanner.as_mut(), focus.get()) else {
            thread::sleep(Duration::from_millis(20));
            continue;
        };
        let (start, end) = (start - start % PAGE_SIZE, page_ceil(end));
        let targets = maps.snapshot();
        let first = targets.partition_point(|&(_, e)| e <= start);
        let ranges: Vec<(u64, u64)> =
            targets[first..].iter().take_while(|&&(s, _)| s < end).map(|&(s, e)| (s.max(start), e.min(end))).collect();
        let started = Instant::now();
        last = Some(started);
        let lost = maps.rescans();
        let ts = monotonic_ns();
        let scanned = sc.scan(&ranges, MAX_PAGES);
        wait = PERIOD.max(started.elapsed() * 5);
        match scanned {
            Ok(_) if ended() => return,
            Ok((runs, capped)) => {
                if !said {
                    said = true;
                    let text = match (sc.counts(), capped) {
                        (false, _) => "sharing: how many mappings share a frame needs root; without it, shared pages \
                                       are only told from private ones"
                            .to_string(),
                        (true, true) => format!(
                            "sharing: the view holds more than {} MiB in RAM; only its first part is scanned",
                            (MAX_PAGES * PAGE_SIZE) >> 20
                        ),
                        (true, false) => String::new(),
                    };
                    if !text.is_empty() && !warn(text) {
                        return;
                    }
                }
                if sent.as_ref().is_some_and(|(r, s, l)| *r == (start, end) && *s == runs && *l == lost) {
                    continue;
                }
                let body = Body::Sharing { start, end, runs: runs.clone() };
                if tx.send(Message::Events(vec![Event::new(ts, Source::PageScan, body)])).is_err() {
                    return;
                }
                sent = Some(((start, end), runs, lost));
            }
            // The program let go of that memory: it ends, or it executed
            // another, whose memory the next scan looks at.
            Err(e) if e.raw_os_error() == Some(libc::ESRCH) => (scanner, sent) = (None, None),
            Err(e) => {
                failed = true;
                if !warn(format!("the copy-on-write view stopped: {e}")) {
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_close_together_are_read_at_once() {
        // kpagecount of a made-up machine: frame n has n % 5 mappings.
        let path = std::env::temp_dir().join(format!("memlive-kpagecount-{}", std::process::id()));
        let words: Vec<u8> = (0..1000u64).flat_map(|n| (n % 5).to_le_bytes()).collect();
        std::fs::write(&path, words).unwrap();
        let file = File::open(&path).unwrap();
        let frames = [3, 10, 70, 500, 501, 999, 1500];
        let counts = frame_counts(&file, &frames).unwrap();
        assert_eq!(counts, vec![3, 0, 0, 0, 1, 4, 0], "past the end: no count");
        std::fs::remove_file(&path).unwrap();
    }
}
