//! Access heat through the kernel's idle page tracking
//! (Documentation/admin-guide/mm/idle_page_tracking.rst).
//!
//! The kernel keeps an "idle" flag for each frame of physical memory, which
//! `/sys/kernel/mm/page_idle/bitmap` shows as one bit per physical frame
//! number (PFN). Writing a 1 marks a frame idle and clears the accessed bits
//! of the page table entries that map it; reading the bit folds those
//! accessed bits in first, and the processor sets them on any read or write
//! through the mapping. So marking the frames behind the pages in view, and
//! reading them back a second later, tells which pages the program used in
//! that second.
//!
//! Some pages cannot be told about, and are left out rather than guessed:
//!
//! - Frames the kernel does not track: only frames on its LRU lists (the
//!   lists reclaim works from) can be marked, so not a page faulted in a
//!   moment ago that still waits in a per-CPU batch for those lists, nor the
//!   kernel's zero page, nor the tail frames of a huge page. Each frame is
//!   read back right after it is marked; one that is not idle then was used
//!   at once if it is on the LRU lists (`/proc/kpageflags` says so), and is
//!   not watched this round otherwise. The tail frames of a huge page share
//!   the idle flag of its head frame, which kpageflags points out, and are
//!   watched through it.
//! - Pages that another process maps too (shared libraries, shared memory,
//!   memory shared with a child since fork): its accesses would count as
//!   well, and every mark would walk all its mappings.
//! - A frame that reads as not idle while the kernel has it off its LRU
//!   lists: it was being migrated at that moment, or freed after a
//!   migration, and reads as not idle without having been used. Such a
//!   frame is read once more; if it still reads as not idle and is still
//!   off the lists, its page is left out of the round.
//! - The last frames of a memory that does not end at a multiple of 64
//!   frames, as in many virtual machines. The kernel hands out the bitmap in
//!   whole words of 64 frames, and nothing of a word that the memory ends in.
//!
//! A page whose frame changed between two rounds is told about through its
//! new frame. Either the kernel moved it (migration, compaction), which
//! carries the idle flag over to the new frame and keeps the page's
//! accessed bit, or it was released and faulted in again, or swapped out
//! and in, which is a use and gives a frame that is not idle. A page that
//! came into RAM since the round before was used too: that is how pages
//! come in.
//!
//! Everything needs root: the bitmap is root's, and pagemap shows frame
//! numbers only to CAP_SYS_ADMIN.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::FileExt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::SyncSender;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use mlv_core::focus::Focus;
use mlv_core::pages::{PAGE_SIZE, page_ceil};
use mlv_core::{Body, Event, Message, Source};

use crate::clock::monotonic_ns;
use crate::residency::SharedMaps;
use crate::target::Pin;

const BITMAP: &str = "/sys/kernel/mm/page_idle/bitmap";
const KPAGEFLAGS: &str = "/proc/kpageflags";

// Bits of a pagemap entry (Documentation/admin-guide/mm/pagemap.rst).
const PM_PRESENT: u64 = 1 << 63;
const PM_EXCLUSIVE: u64 = 1 << 56;
const PM_PFN: u64 = (1 << 55) - 1;
// Bits of /proc/kpageflags (include/uapi/linux/kernel-page-flags.h).
const KPF_LRU: u64 = 1 << 5;
const KPF_COMPOUND_HEAD: u64 = 1 << 15;
const KPF_COMPOUND_TAIL: u64 = 1 << 16;
/// The largest folio whose head is looked for: 2 MiB, a huge page of the
/// page tables' middle level.
const MAX_FOLIO_ORDER: u32 = 9;
/// Pagemap entries read at a time (512 KiB).
const ENTRIES_PER_READ: usize = 65536;

/// A page that was in RAM at the last round.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Page {
    addr: u64,
    pfn: u64,
    /// The frame whose idle bit tells about the page (the head frame of a
    /// huge page), if the page is watched.
    track: Option<u64>,
}

/// The pages of some ranges that are in RAM, and the ranges covered.
struct InRam {
    pages: Vec<Page>,
    covered: Vec<(u64, u64)>,
}

/// What a round found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Round {
    /// Runs of pages the round could tell about: watched since the round
    /// before, or come into RAM since.
    pub tracked: Vec<(u64, u64)>,
    /// Runs of those pages that were read or written meanwhile.
    pub accessed: Vec<(u64, u64)>,
    /// Pages in RAM that the round looked at.
    pub present: u64,
    /// Pages watched from now on, until the next round.
    pub watched: u64,
    /// Whether the round reached its limit of pages before the end of the
    /// ranges, and where it stopped then.
    pub capped: bool,
    pub stopped_at: u64,
}

/// The source of frame numbers and the kernel's idle bits: the real files,
/// or a simulation in the tests.
trait Frames {
    /// Reads pagemap entries, one `u64` per page from `first_page`. Fails with
    /// ESRCH once the program has let go of the memory.
    fn entries(&mut self, first_page: u64, out: &mut [u64]) -> io::Result<usize>;
    /// Reads `out.len()` words of the idle bitmap from word `word`, and
    /// returns how many the kernel gave: none of the word that the memory
    /// ends in, nor of any after it.
    fn read_bits(&mut self, word: u64, out: &mut [u64]) -> io::Result<usize>;
    /// Marks the frames of the bits set idle, from word `word`. Returns how
    /// many words the kernel says that it took, which may be fewer.
    fn write_bits(&mut self, word: u64, bits: &[u64]) -> io::Result<usize>;
    /// Reads `out.len()` words of /proc/kpageflags from frame `pfn`.
    fn page_flags(&mut self, pfn: u64, out: &mut [u64]) -> io::Result<usize>;
}

struct Files {
    pagemap: File,
    bitmap: File,
    kpageflags: File,
    buf: Vec<u8>,
}

impl Files {
    fn read_words(file: &File, buf: &mut Vec<u8>, offset: u64, out: &mut [u64]) -> io::Result<usize> {
        buf.resize(out.len() * 8, 0);
        let mut got = 0;
        while got < buf.len() {
            match file.read_at(&mut buf[got..], offset + got as u64) {
                Ok(0) => break,
                Ok(n) => got += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        let words = got / 8;
        for (o, raw) in out.iter_mut().zip(buf[..words * 8].as_chunks::<8>().0) {
            *o = u64::from_le_bytes(*raw);
        }
        Ok(words)
    }
}

impl Frames for Files {
    fn entries(&mut self, first_page: u64, out: &mut [u64]) -> io::Result<usize> {
        match Files::read_words(&self.pagemap, &mut self.buf, first_page * 8, out)? {
            // Nothing uses the memory any more (see `pagemap`).
            0 if !out.is_empty() => Err(io::Error::from_raw_os_error(libc::ESRCH)),
            words => Ok(words),
        }
    }

    fn read_bits(&mut self, word: u64, out: &mut [u64]) -> io::Result<usize> {
        Files::read_words(&self.bitmap, &mut self.buf, word * 8, out)
    }

    fn write_bits(&mut self, word: u64, bits: &[u64]) -> io::Result<usize> {
        self.buf.clear();
        for b in bits {
            self.buf.extend_from_slice(&b.to_le_bytes());
        }
        loop {
            match self.bitmap.write_at(&self.buf, word * 8) {
                Ok(n) => return Ok(n / 8),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
    }

    fn page_flags(&mut self, pfn: u64, out: &mut [u64]) -> io::Result<usize> {
        Files::read_words(&self.kpageflags, &mut self.buf, pfn * 8, out)
    }
}

/// Idle page tracking of one process.
pub struct IdlePages {
    frames: Box<dyn Frames + Send>,
    /// The pages in RAM at the last round, by address.
    pages: Vec<Page>,
    /// The ranges the last round covered.
    covered: Vec<(u64, u64)>,
    entries: Vec<u64>,
}

impl IdlePages {
    /// Opens what idle page tracking of `pid` needs, its pagemap through a
    /// thread that shows its memory (see
    /// [`crate::target::memory_thread`]). Fails without root, or on a kernel
    /// built without idle page tracking.
    pub fn open(pid: u32) -> io::Result<IdlePages> {
        let with = |path: &str, e: io::Error| io::Error::new(e.kind(), format!("{path}: {e}"));
        let bitmap = OpenOptions::new().read(true).write(true).open(BITMAP).map_err(|e| with(BITMAP, e))?;
        let kpageflags = File::open(KPAGEFLAGS).map_err(|e| with(KPAGEFLAGS, e))?;
        let path = crate::target::memory_file(pid, "pagemap");
        let pagemap = File::open(&path).map_err(|e| with(&path.to_string_lossy(), e))?;
        Ok(IdlePages::with(Box::new(Files { pagemap, bitmap, kpageflags, buf: Vec::new() })))
    }

    fn with(frames: Box<dyn Frames + Send>) -> IdlePages {
        IdlePages { frames, pages: Vec::new(), covered: Vec::new(), entries: Vec::new() }
    }

    /// Forgets what is watched, so that the next round starts afresh.
    pub fn reset(&mut self) {
        self.pages.clear();
        self.covered.clear();
    }

    /// One round over `ranges` (page-aligned, sorted, disjoint, each inside
    /// one mapping): tells which pages watched since the last round were
    /// used meanwhile, then watches the pages in RAM now until the next
    /// round. Looks at `max_pages` pages in RAM at most.
    pub fn round(&mut self, ranges: &[(u64, u64)], max_pages: u64) -> io::Result<Round> {
        let mut round = Round::default();
        let InRam { pages: mut now, covered } = self.present_pages(ranges, max_pages, &mut round)?;
        round.present = now.len() as u64;
        self.judge(&now, &mut round)?;
        self.watch(&mut now)?;
        round.watched = now.iter().filter(|p| p.track.is_some()).count() as u64;
        self.pages = now;
        self.covered = covered;
        Ok(round)
    }

    /// The pages of `ranges` in RAM, with their frames; a frame is only
    /// worth watching if no other process maps it. Returns the ranges
    /// covered too, which end early if `max_pages` is reached.
    fn present_pages(&mut self, ranges: &[(u64, u64)], max_pages: u64, round: &mut Round) -> io::Result<InRam> {
        let mut out = Vec::new();
        let mut covered = Vec::new();
        round.stopped_at = ranges.last().map_or(0, |r| r.1);
        'ranges: for &(start, end) in ranges {
            let (start, end) = (start - start % PAGE_SIZE, page_ceil(end));
            let mut pos = start;
            while pos < end {
                let n = (((end - pos) / PAGE_SIZE) as usize).min(ENTRIES_PER_READ);
                self.entries.resize(n, 0);
                let got = match self.frames.entries(pos / PAGE_SIZE, &mut self.entries) {
                    Ok(got) => got,
                    // The mapping may be gone since the list was taken.
                    Err(e) if e.raw_os_error() != Some(libc::ESRCH) => 0,
                    Err(e) => return Err(e),
                };
                if got == 0 {
                    // Not covered: pages found here next time must not be
                    // taken for pages that came into RAM.
                    continue 'ranges;
                }
                for (i, &e) in self.entries[..got].iter().enumerate() {
                    if e & PM_PRESENT == 0 {
                        continue;
                    }
                    let addr = pos + i as u64 * PAGE_SIZE;
                    if out.len() as u64 >= max_pages {
                        covered.push((start, addr));
                        (round.capped, round.stopped_at) = (true, addr);
                        break 'ranges;
                    }
                    let pfn = e & PM_PFN;
                    let worth = e & PM_EXCLUSIVE != 0 && pfn != 0;
                    out.push(Page { addr, pfn: if worth { pfn } else { 0 }, track: None });
                }
                pos += got as u64 * PAGE_SIZE;
            }
            covered.push((start, end));
        }
        Ok(InRam { pages: out, covered })
    }

    /// Tells, for the pages in RAM now, which of them were used since the
    /// last round.
    fn judge(&mut self, now: &[Page], round: &mut Round) -> io::Result<()> {
        // Each page now, with what the last round knew of it.
        let mut asks = Vec::new(); // (index in now, frame to read)
        let mut moved = Vec::new(); // index in now of a watched page whose frame changed
        let mut verdicts: Vec<(u64, bool)> = Vec::new(); // (page, used)
        let mut before = self.pages.iter().peekable();
        for (i, p) in now.iter().enumerate() {
            while before.next_if(|b| b.addr < p.addr).is_some() {}
            match before.peek() {
                Some(b) if b.addr == p.addr => {
                    if let Some(t) = b.track
                        && p.pfn != 0
                    {
                        if b.pfn == p.pfn { asks.push((i, t)) } else { moved.push(i) }
                    }
                }
                // In RAM now, not at the last round, which looked here.
                _ if p.pfn != 0 && covers(&self.covered, p.addr) => verdicts.push((p.addr, true)),
                _ => {}
            }
        }
        // A watched page that moved is told about by its new frame (see the
        // module's notes), unless that is the tail of a huge page, which
        // the bitmap cannot tell about.
        for i in moved {
            let mut flags = [0u64];
            if self.frames.page_flags(now[i].pfn, &mut flags)? == 1 && flags[0] & KPF_COMPOUND_TAIL == 0 {
                asks.push((i, now[i].pfn));
            }
        }
        let mut frames: Vec<u64> = asks.iter().map(|a| a.1).collect();
        frames.sort_unstable();
        frames.dedup();
        let idle = self.read_idle(&frames)?;
        let used = self.confirm(&frames, &idle)?;
        for (i, t) in asks {
            if let Some(used) = used[frames.binary_search(&t).expect("asked for")] {
                verdicts.push((now[i].addr, used));
            }
        }
        verdicts.sort_unstable();
        for (addr, used) in verdicts {
            push_page(&mut round.tracked, addr);
            if used {
                push_page(&mut round.accessed, addr);
            }
        }
        Ok(())
    }

    /// Whether each of `frames` (sorted, without repeats), read as `idle`,
    /// was used since it was marked, or `None` if that cannot be told: the
    /// kernel does not tell about the frame, or did not have it on its LRU
    /// lists. A frame reads as not idle when its page was used, but also when
    /// the kernel has it off its LRU lists at that moment: being migrated, or
    /// freed after a migration. So a frame that is not idle is read once
    /// more, which tells the truth if it is back on the lists (a use the
    /// first read found stays found: that read cleared the idle flag). If
    /// it is still not idle, `/proc/kpageflags` says whether it is on the
    /// lists, where not idle means used; off them, it cannot be told.
    fn confirm(&mut self, frames: &[u64], idle: &[Option<bool>]) -> io::Result<Vec<Option<bool>>> {
        let mut used: Vec<Option<bool>> = idle.iter().map(|&i| (i == Some(true)).then_some(false)).collect();
        let doubtful: Vec<usize> = (0..frames.len()).filter(|&k| idle[k] == Some(false)).collect();
        let again = self.read_idle(&doubtful.iter().map(|&k| frames[k]).collect::<Vec<_>>())?;
        let mut still: Vec<usize> = Vec::new();
        for (&k, idle_now) in doubtful.iter().zip(again) {
            match idle_now {
                Some(true) => used[k] = Some(false),
                Some(false) => still.push(k),
                None => {}
            }
        }
        // Their flags, read for runs of consecutive frames at once: a page
        // read in a tight loop is not idle at every round.
        let mut i = 0;
        while i < still.len() {
            let mut j = i + 1;
            while j < still.len() && frames[still[j]] == frames[still[j - 1]] + 1 {
                j += 1;
            }
            let mut flags = vec![0u64; j - i];
            let got = self.frames.page_flags(frames[still[i]], &mut flags)?;
            for (n, &k) in still[i..j].iter().enumerate() {
                used[k] = (n < got && flags[n] & KPF_LRU != 0).then_some(true);
            }
            i = j;
        }
        Ok(used)
    }

    /// Marks the frames of the pages in RAM now idle, and keeps those that
    /// the kernel tracks (idle when read back at once) for the next round.
    fn watch(&mut self, now: &mut [Page]) -> io::Result<()> {
        let mut frames: Vec<u64> = now.iter().map(|p| p.pfn).filter(|&f| f != 0).collect();
        frames.sort_unstable();
        frames.dedup();
        self.mark_idle(&frames)?;
        let idle = self.read_idle(&frames)?;
        for p in now.iter_mut().filter(|p| p.pfn != 0) {
            match idle[frames.binary_search(&p.pfn).expect("marked above")] {
                Some(true) => p.track = Some(p.pfn),
                Some(false) => {}
                // The kernel never tells about this frame. To `watch_rest`
                // it would look like one that is used all the time.
                None => p.pfn = 0,
            }
        }
        self.watch_rest(now)
    }

    /// The pages whose frame was not idle right after it was marked: used
    /// at once if the kernel tracks the frame (it is on the LRU lists), tail
    /// frames of huge pages, watched through their head, or not tracked.
    /// A page used at once is watched: the next round finds it used, which
    /// it was.
    fn watch_rest(&mut self, now: &mut [Page]) -> io::Result<()> {
        // Frames on the LRU lists that were not idle after the mark, which
        // are marked once more: the kernel may have taken one off the lists
        // for a moment (to migrate it, or in reclaim) just when it was
        // marked, so that the mark did nothing, and it would pass for used
        // at the next round.
        let mut again = Vec::new();
        let mut i = 0;
        while i < now.len() {
            if now[i].pfn == 0 || now[i].track.is_some() {
                i += 1;
                continue;
            }
            // A run of such pages with consecutive frames, read at once.
            let mut j = i + 1;
            while j < now.len()
                && now[j].track.is_none()
                && now[j].pfn == now[j - 1].pfn + 1
                && now[j].addr == now[j - 1].addr + PAGE_SIZE
            {
                j += 1;
            }
            let mut flags = vec![0u64; j - i];
            let got = self.frames.page_flags(now[i].pfn, &mut flags)?;
            for k in i..i + got {
                let f = flags[k - i];
                now[k].track = if f & KPF_COMPOUND_TAIL != 0 {
                    // The frame before a tail frame belongs to the same
                    // huge page, as its head or another tail: if the page
                    // before has it, the page is watched as that one is
                    // (or not, if the kernel does not track the huge page).
                    let follows =
                        k > 0 && now[k - 1].pfn + 1 == now[k].pfn && now[k - 1].addr + PAGE_SIZE == now[k].addr;
                    if follows { now[k - 1].track } else { self.head_of(now[k].pfn)? }
                } else if f & KPF_LRU != 0 {
                    again.push(now[k].pfn);
                    Some(now[k].pfn)
                } else {
                    None
                };
            }
            i = j;
        }
        again.sort_unstable();
        again.dedup();
        self.mark_idle(&again)
    }

    /// The head frame of the huge page holding tail frame `pfn`, if the
    /// kernel tracks it. Huge pages are aligned to their size, so the head
    /// is `pfn` with its lowest bits cleared, for some number of bits.
    fn head_of(&mut self, pfn: u64) -> io::Result<Option<u64>> {
        for order in 1..=MAX_FOLIO_ORDER {
            let head = pfn & !((1 << order) - 1);
            let mut flags = [0u64];
            if self.frames.page_flags(head, &mut flags)? == 0 {
                return Ok(None);
            }
            if flags[0] & KPF_COMPOUND_HEAD != 0 {
                self.mark_idle(&[head])?;
                match self.read_idle(&[head])?[0] {
                    Some(true) => return Ok(Some(head)),
                    Some(false) => {}
                    None => return Ok(None),
                }
                // Used at once, or off the LRU lists for a moment: marked
                // once more, as in `watch_rest`.
                if flags[0] & KPF_LRU == 0 {
                    return Ok(None);
                }
                self.mark_idle(&[head])?;
                return Ok(Some(head));
            }
        }
        Ok(None)
    }

    /// The idle bits of `frames` (sorted, without repeats), `None` for a
    /// frame that the kernel does not tell about: one in the word of the
    /// bitmap that the memory ends in.
    fn read_idle(&mut self, frames: &[u64]) -> io::Result<Vec<Option<bool>>> {
        let mut out = Vec::with_capacity(frames.len());
        let mut words = Vec::new();
        for (first, run) in word_runs(frames) {
            words.resize((run.last().expect("a run is not empty") / 64 - first + 1) as usize, 0);
            let got = self.frames.read_bits(first, &mut words)?;
            for &f in run {
                let word = words[..got].get((f / 64 - first) as usize);
                out.push(word.map(|w| w >> (f % 64) & 1 == 1));
            }
        }
        Ok(out)
    }

    fn mark_idle(&mut self, frames: &[u64]) -> io::Result<()> {
        let mut words = Vec::new();
        for (first, run) in word_runs(frames) {
            words.clear();
            words.resize((run.last().expect("a run is not empty") / 64 - first + 1) as usize, 0);
            for &f in run {
                words[(f / 64 - first) as usize] |= 1 << (f % 64);
            }
            let mut done = 0;
            while done < words.len() {
                match self.frames.write_bits(first + done as u64, &words[done..])? {
                    // The memory ends in this word. The kernel marks its
                    // frames, but does not count it as written.
                    0 => break,
                    n => done += n,
                }
            }
        }
        Ok(())
    }
}

/// Time between two rounds, which makes the resolution of the heat.
const PERIOD: Duration = Duration::from_secs(1);
/// Pages in RAM looked at per round at most (256 MiB). A round costs about
/// a microsecond per page, in the kernel.
pub const MAX_PAGES: u64 = 1 << 16;

/// The thread collecting access heat while it is shown: a round over the
/// mappings in view every second, sent as an `Accesses` event.
pub struct AccessWatcher {
    stop: Arc<AtomicBool>,
    /// Woken as the watcher stops, which it may wait on (see `watch_accesses`).
    focus: Arc<Focus>,
    thread: Option<JoinHandle<()>>,
}

impl AccessWatcher {
    /// Starts the thread, which opens what it needs only once access heat
    /// is shown, and says once if that fails. With `pin`, the thread stops
    /// as the program ends: its pid may name another process by then, whose
    /// pages are not to be marked idle.
    pub fn spawn(
        pid: u32,
        pin: Option<Arc<Pin>>,
        maps: Arc<SharedMaps>,
        focus: Arc<Focus>,
        tx: SyncSender<Message>,
    ) -> AccessWatcher {
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let shown = focus.clone();
        let thread = thread::Builder::new()
            .name("mlv-access".into())
            .spawn(move || {
                // Its fault stops access heat.
                let stops = mlv_core::Layers::of(&[mlv_core::Layer::Access]);
                mlv_core::fault::guard_sending(mlv_core::Collector::Access, stops, monotonic_ns, &tx, || {
                    watch_accesses(pid, pin.as_deref(), &maps, &shown, &tx, &flag)
                });
            })
            .expect("spawning the access heat thread");
        AccessWatcher { stop, focus, thread: Some(thread) }
    }
}

impl Drop for AccessWatcher {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.focus.wake();
        if let Some(t) = self.thread.take() {
            mlv_core::fault::join(t);
        }
    }
}

fn watch_accesses(
    pid: u32,
    pin: Option<&Pin>,
    maps: &SharedMaps,
    focus: &Focus,
    tx: &SyncSender<Message>,
    stop: &AtomicBool,
) {
    let mut idle: Option<IdlePages> = None;
    let mut failed = false;
    let mut last: Option<Instant> = None;
    let mut said_capped = false;
    let warn = |text: String| tx.send(Message::warning(monotonic_ns(), mlv_core::Collector::Access, text)).is_ok();
    let ended = || pin.is_some_and(Pin::ended);
    while !stop.load(Ordering::Relaxed) {
        // Once the program has ended, its pid may name another process: the
        // watcher stops.
        if ended() {
            return;
        }
        let stopped = || stop.load(Ordering::Relaxed);
        if !focus.access_heat() {
            if let Some(i) = idle.as_mut() {
                i.reset();
            }
            (last, said_capped) = (None, false);
            focus.wait_until(None, || focus.access_heat() || stopped());
            continue;
        }
        // Until the next round, or until access heat is turned off; after a
        // failure, the latter only.
        if failed || last.is_some_and(|t| t.elapsed() < PERIOD) {
            let left = last.filter(|_| !failed).map(|t| PERIOD.saturating_sub(t.elapsed()));
            focus.wait_until(left, || !focus.access_heat() || stopped());
            continue;
        }
        if idle.is_none() {
            // Nothing to watch in a program that is ending.
            if !crate::target::has_memory(pid) {
                last = Some(Instant::now());
                continue;
            }
            match IdlePages::open(pid) {
                // Its page map is the program's if it had not ended once
                // opened: no other process could have its pid until then.
                Ok(_) if ended() => return,
                Ok(i) => idle = Some(i),
                Err(e) => {
                    failed = true;
                    if !warn(format!("memlive cannot show recent accesses (this needs root): {e}")) {
                        return;
                    }
                    continue;
                }
            }
        }
        let (Some(i), Some((start, end))) = (idle.as_mut(), focus.get()) else {
            thread::sleep(Duration::from_millis(20));
            continue;
        };
        let (start, end) = (start - start % PAGE_SIZE, page_ceil(end));
        let targets = maps.snapshot();
        let first = targets.partition_point(|&(_, e)| e <= start);
        let ranges: Vec<(u64, u64)> =
            targets[first..].iter().take_while(|&&(s, _)| s < end).map(|&(s, e)| (s.max(start), e.min(end))).collect();
        last = Some(Instant::now());
        let ts = monotonic_ns();
        match i.round(&ranges, MAX_PAGES) {
            Ok(_) if ended() => return,
            Ok(r) => {
                if r.capped && !said_capped {
                    said_capped = true;
                    let text = format!(
                        "recent accesses: memlive only checks the first {} MiB of RAM in view. To see the rest, zoom \
                         in",
                        (MAX_PAGES * PAGE_SIZE) >> 20
                    );
                    if !warn(text) {
                        return;
                    }
                }
                let round = mlv_core::AccessRound { start, end, tracked: r.tracked, accessed: r.accessed };
                let body = Body::Accesses(Box::new(round));
                if tx.send(Message::Events(vec![Event::new(ts, Source::PageScan, body)])).is_err() {
                    return;
                }
            }
            // The program let go of that memory: it ends, or it executed
            // another, whose memory the next round looks at.
            Err(e) if e.raw_os_error() == Some(libc::ESRCH) => idle = None,
            Err(e) => {
                failed = true;
                if !warn(format!("memlive can no longer show recent accesses: {e}")) {
                    return;
                }
            }
        }
    }
}

/// Splits sorted frames into runs whose bitmap words follow one another,
/// each read or written with one call; returns each run's first word.
fn word_runs(frames: &[u64]) -> impl Iterator<Item = (u64, &[u64])> {
    let mut rest = frames;
    std::iter::from_fn(move || {
        let first = *rest.first()?;
        let mut n = 1;
        while n < rest.len() && rest[n] / 64 <= rest[n - 1] / 64 + 1 {
            n += 1;
        }
        let (run, tail) = rest.split_at(n);
        rest = tail;
        Some((first / 64, run))
    })
}

fn covers(ranges: &[(u64, u64)], addr: u64) -> bool {
    let i = ranges.partition_point(|r| r.1 <= addr);
    ranges.get(i).is_some_and(|r| r.0 <= addr)
}

/// Adds the page at `addr` to sorted runs, extending the last one if it
/// ends there.
fn push_page(runs: &mut Vec<(u64, u64)>, addr: u64) {
    match runs.last_mut() {
        Some(last) if last.1 == addr => last.1 += PAGE_SIZE,
        _ => runs.push((addr, addr + PAGE_SIZE)),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, HashSet};
    use std::sync::{Arc, Mutex};

    use super::*;

    /// A simulated machine: page tables of one process, and the kernel's
    /// idle flags with the accessed bits they fold in.
    #[derive(Default)]
    struct Machine {
        /// Page number to (frame, mapped by this process alone).
        tables: HashMap<u64, (u64, bool)>,
        idle: HashSet<u64>,
        /// Frames the kernel does not track (not on its LRU lists).
        untracked: HashSet<u64>,
        /// Huge pages: tail frame to head frame.
        heads: HashMap<u64, u64>,
        accessed: HashSet<u64>,
        /// Frames used all the time, even between a mark and the read
        /// right after it.
        hot: HashSet<u64>,
        /// Frames off the LRU lists for the next read only (being
        /// migrated, say): they read as not idle, once.
        isolated_once: HashSet<u64>,
        /// The number of frames, if the memory has an end.
        end: Option<u64>,
    }

    impl Machine {
        fn folio(&self, pfn: u64) -> u64 {
            self.heads.get(&pfn).copied().unwrap_or(pfn)
        }

        /// How many of `len` words of the bitmap, from word `word`, the
        /// kernel counts as read or written: those before the memory's end.
        fn whole(&self, word: u64, len: usize) -> usize {
            self.end.map_or(len, |end| (end / 64).saturating_sub(word).min(len as u64) as usize)
        }

        fn touch(&mut self, addr: u64) {
            let f = self.folio(self.tables[&(addr / PAGE_SIZE)].0);
            self.accessed.insert(f);
        }

        /// The kernel moves the page at `addr` to frame `to`: the idle
        /// flag goes with it, and so does the page's accessed bit.
        fn migrate(&mut self, addr: u64, to: u64) {
            let page = addr / PAGE_SIZE;
            let (from, alone) = self.tables[&page];
            self.tables.insert(page, (to, alone));
            if self.idle.remove(&from) {
                self.idle.insert(to);
            }
            if self.accessed.remove(&from) {
                self.accessed.insert(to);
            }
        }
    }

    struct Sim(Arc<Mutex<Machine>>);

    impl Frames for Sim {
        fn entries(&mut self, first_page: u64, out: &mut [u64]) -> io::Result<usize> {
            let m = self.0.lock().unwrap();
            for (i, o) in out.iter_mut().enumerate() {
                *o = match m.tables.get(&(first_page + i as u64)) {
                    Some(&(pfn, alone)) => PM_PRESENT | pfn | if alone { PM_EXCLUSIVE } else { 0 },
                    None => 0,
                };
            }
            Ok(out.len())
        }

        fn read_bits(&mut self, word: u64, out: &mut [u64]) -> io::Result<usize> {
            let mut m = self.0.lock().unwrap();
            let whole = m.whole(word, out.len());
            for (i, o) in out[..whole].iter_mut().enumerate() {
                *o = 0;
                for bit in 0..64 {
                    let pfn = (word + i as u64) * 64 + bit;
                    // Tail frames read as not idle, as in the kernel, and
                    // so do frames off the LRU lists.
                    if m.heads.contains_key(&pfn) || m.untracked.contains(&pfn) || m.isolated_once.remove(&pfn) {
                        continue;
                    }
                    if m.accessed.remove(&pfn) || m.hot.contains(&pfn) {
                        m.idle.remove(&pfn);
                    }
                    if m.idle.contains(&pfn) {
                        *o |= 1 << bit;
                    }
                }
            }
            Ok(whole)
        }

        fn write_bits(&mut self, word: u64, bits: &[u64]) -> io::Result<usize> {
            let mut m = self.0.lock().unwrap();
            for (i, b) in bits.iter().enumerate() {
                for bit in 0..64 {
                    let pfn = (word + i as u64) * 64 + bit;
                    if b >> bit & 1 == 1 && !m.heads.contains_key(&pfn) && !m.untracked.contains(&pfn) {
                        m.accessed.remove(&pfn);
                        m.idle.insert(pfn);
                    }
                }
            }
            Ok(m.whole(word, bits.len()))
        }

        fn page_flags(&mut self, pfn: u64, out: &mut [u64]) -> io::Result<usize> {
            let m = self.0.lock().unwrap();
            let heads: HashSet<u64> = m.heads.values().copied().collect();
            for (i, o) in out.iter_mut().enumerate() {
                let f = pfn + i as u64;
                let lru = if m.untracked.contains(&f) { 0 } else { KPF_LRU };
                *o = lru
                    | if m.heads.contains_key(&f) {
                        KPF_COMPOUND_TAIL
                    } else if heads.contains(&f) {
                        KPF_COMPOUND_HEAD
                    } else {
                        0
                    };
            }
            Ok(out.len())
        }
    }

    const BASE: u64 = 0x10_0000; // page 256

    fn page(i: u64) -> u64 {
        BASE + i * PAGE_SIZE
    }

    fn setup(m: &mut Machine) {
        // Pages 0..8 with scattered frames, page 8 shared with another
        // process, pages 16..20 one huge page (a head and three tails).
        for i in 0..8 {
            m.tables.insert(page(i) / PAGE_SIZE, (1000 + 7 * i, true));
        }
        m.tables.insert(page(8) / PAGE_SIZE, (5000, false));
        for i in 0..4 {
            m.tables.insert(page(16 + i) / PAGE_SIZE, (2048 + i, true));
            if i > 0 {
                m.heads.insert(2048 + i, 2048);
            }
        }
    }

    #[test]
    fn pages_used_between_two_rounds_are_found() {
        let machine = Arc::new(Mutex::new(Machine::default()));
        setup(&mut machine.lock().unwrap());
        let mut idle = IdlePages::with(Box::new(Sim(machine.clone())));
        let range = [(BASE, page(32))];
        let first = idle.round(&range, 1 << 20).unwrap();
        assert_eq!(first.tracked, vec![], "nothing was watched before");
        assert_eq!((first.present, first.watched), (13, 12), "all but the shared page");

        {
            let mut m = machine.lock().unwrap();
            m.touch(page(2));
            m.touch(page(18)); // a tail: the whole huge page was used
            // Page 5 is released and faulted in again elsewhere, which is a
            // use; page 9 comes into RAM.
            m.tables.insert(page(5) / PAGE_SIZE, (9000, true));
            m.tables.insert(page(9) / PAGE_SIZE, (9100, true));
        }
        let second = idle.round(&range, 1 << 20).unwrap();
        let p = |i: u64, n: u64| (page(i), page(i + n));
        assert_eq!(second.tracked, vec![p(0, 8), p(9, 1), p(16, 4)]);
        assert_eq!(second.accessed, vec![p(2, 1), p(5, 1), p(9, 1), p(16, 4)]);

        // Nothing used: everything watched is still idle.
        let third = idle.round(&range, 1 << 20).unwrap();
        assert_eq!(third.tracked, vec![p(0, 8), p(9, 1), p(16, 4)]);
        assert_eq!(third.accessed, vec![]);
    }

    #[test]
    fn frames_the_kernel_does_not_track_are_not_watched() {
        let machine = Arc::new(Mutex::new(Machine::default()));
        setup(&mut machine.lock().unwrap());
        machine.lock().unwrap().untracked.insert(1000 + 7 * 3);
        let mut idle = IdlePages::with(Box::new(Sim(machine.clone())));
        let range = [(BASE, page(32))];
        idle.round(&range, 1 << 20).unwrap();
        let second = idle.round(&range, 1 << 20).unwrap();
        assert_eq!(second.accessed, vec![], "not taken for used");
        assert_eq!(second.tracked, vec![(page(0), page(3)), (page(4), page(8)), (page(16), page(20))]);
    }

    #[test]
    fn a_page_used_right_after_its_mark_is_watched() {
        let machine = Arc::new(Mutex::new(Machine::default()));
        setup(&mut machine.lock().unwrap());
        machine.lock().unwrap().hot.insert(1000 + 7 * 4);
        let mut idle = IdlePages::with(Box::new(Sim(machine.clone())));
        let range = [(BASE, page(32))];
        assert_eq!(idle.round(&range, 1 << 20).unwrap().watched, 12);
        for _ in 0..2 {
            let r = idle.round(&range, 1 << 20).unwrap();
            assert_eq!(r.accessed, vec![(page(4), page(5))], "the hot page, every round");
            assert_eq!(r.tracked, vec![(page(0), page(8)), (page(16), page(20))]);
        }
    }

    /// Compaction moves pages to other frames all the time. A page that
    /// moved is still told about, through its new frame, which the kernel
    /// gives the old one's idle flag and accessed bit.
    #[test]
    fn a_page_the_kernel_moved_is_told_about_by_its_new_frame() {
        let machine = Arc::new(Mutex::new(Machine::default()));
        setup(&mut machine.lock().unwrap());
        let mut idle = IdlePages::with(Box::new(Sim(machine.clone())));
        let range = [(BASE, page(32))];
        idle.round(&range, 1 << 20).unwrap();
        {
            let mut m = machine.lock().unwrap();
            m.migrate(page(3), 7000);
            m.touch(page(6));
            m.migrate(page(6), 7001);
        }
        let r = idle.round(&range, 1 << 20).unwrap();
        assert_eq!(r.tracked, vec![(page(0), page(8)), (page(16), page(20))], "nothing left out");
        assert_eq!(r.accessed, vec![(page(6), page(7))], "only the page that was used before it moved");
    }

    /// A frame the kernel has off its LRU lists when it is read (being
    /// migrated) reads as not idle without having been used: read again
    /// once it is back on the lists, it says it was not used; still off
    /// them, its page is left out of the round.
    #[test]
    fn a_frame_off_the_lists_when_read_is_not_taken_for_used() {
        let machine = Arc::new(Mutex::new(Machine::default()));
        setup(&mut machine.lock().unwrap());
        let mut idle = IdlePages::with(Box::new(Sim(machine.clone())));
        let range = [(BASE, page(32))];
        idle.round(&range, 1 << 20).unwrap();
        machine.lock().unwrap().isolated_once.insert(1000 + 7 * 4);
        let r = idle.round(&range, 1 << 20).unwrap();
        assert_eq!(r.accessed, vec![], "off the lists for a moment");
        assert_eq!(r.tracked, vec![(page(0), page(8)), (page(16), page(20))]);
        machine.lock().unwrap().untracked.insert(1000 + 7 * 4);
        let r = idle.round(&range, 1 << 20).unwrap();
        assert_eq!(r.accessed, vec![], "off the lists for good");
        assert_eq!(r.tracked, vec![(page(0), page(4)), (page(5), page(8)), (page(16), page(20))]);
    }

    /// Where the memory ends inside a word of the bitmap, the kernel does not
    /// tell about the last frames, and reports that it wrote nothing of their
    /// marks. That is no failure, which would end access heat for good, and
    /// their pages must not pass for used at every round.
    #[test]
    fn the_last_frames_of_a_memory_that_ends_inside_a_word_are_left_out() {
        let machine = Arc::new(Mutex::new(Machine::default()));
        setup(&mut machine.lock().unwrap());
        {
            // The last whole word ends with frame 4991.
            let mut m = machine.lock().unwrap();
            m.end = Some(5010);
            for (i, frame) in [(9, 4990), (10, 5005), (11, 5006), (12, 5007)] {
                m.tables.insert(page(i) / PAGE_SIZE, (frame, true));
            }
            m.heads.insert(5007, 5006);
        }
        let mut idle = IdlePages::with(Box::new(Sim(machine.clone())));
        let range = [(BASE, page(32))];
        let first = idle.round(&range, 1 << 20).unwrap();
        assert_eq!((first.present, first.watched), (17, 13), "all but the shared page and the last frames");
        {
            let mut m = machine.lock().unwrap();
            for i in [9, 10, 12] {
                m.touch(page(i));
            }
            m.migrate(page(3), 5008);
        }
        let r = idle.round(&range, 1 << 20).unwrap();
        assert_eq!(r.accessed, vec![(page(9), page(10))], "only what the kernel told");
        assert_eq!(r.tracked, vec![(page(0), page(3)), (page(4), page(8)), (page(9), page(10)), (page(16), page(20))]);
    }

    #[test]
    fn a_round_stops_at_its_limit() {
        let machine = Arc::new(Mutex::new(Machine::default()));
        setup(&mut machine.lock().unwrap());
        let mut idle = IdlePages::with(Box::new(Sim(machine.clone())));
        let r = idle.round(&[(BASE, page(32))], 4).unwrap();
        assert_eq!((r.present, r.capped, r.stopped_at), (4, true, page(4)));
        assert!(!idle.round(&[(BASE, page(32))], 100).unwrap().capped);
    }

    #[test]
    fn frames_are_read_by_runs_of_words() {
        let runs: Vec<(u64, Vec<u64>)> = word_runs(&[3, 70, 129, 1000, 1001]).map(|(w, r)| (w, r.to_vec())).collect();
        assert_eq!(runs, vec![(0, vec![3, 70, 129]), (15, vec![1000, 1001])]);
    }
}
