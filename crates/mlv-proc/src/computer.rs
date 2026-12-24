//! Reads the RAM of the whole computer for the picture that the interface shows
//! of it (see [`mlv_core::computer`]).
//!
//! # Where it is written
//!
//! `/proc/iomem` names the addresses that are RAM. `/proc/kpageflags` has a word
//! of flags for each page frame, which tell what the kernel uses it for.
//! `/proc/<pid>/pagemap` has the frame of each page of a program. The kernel
//! shows all three only to root, whose programs can have CAP_SYS_ADMIN: others
//! read zeros where the addresses and the frame numbers stand.
//!
//! # What it costs
//!
//! The flags of a frame take the kernel about 80 ns to put together on the
//! development machine, 0.25 s for 12 GB. To find a page of a program and the frame
//! that it lies in takes about 0.2 µs. The thread does both in pieces of a few
//! milliseconds ([`PIECE`]) and rests in between, so that it keeps to its share of a
//! processor ([`Pace`]). While the interface shows no RAM, it sleeps.
//!
//! # All programs
//!
//! Without a watched program, a look goes through the pages of all processes, one
//! after the other. Those with the most memory come first, so that the largest
//! programs are soon in the picture. Processes come and go meanwhile: one that has
//! ended is passed over, and one that has begun has its turn in the next look.
//!
//! The program goes on meanwhile. The kernel locks its page tables for the time
//! that it takes to read a few MiB of them, as for every reader of pagemap.

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use mlv_core::computer::{BLOCK, Board, Memory, Page, Pages, Picture, Program, Ram, Use, Wanted};
use mlv_core::fault;
use mlv_core::pages::{PAGE_SIZE, PageFlags, PageRun, USER_END};

use crate::clock::thread_time;
use crate::idle::{KPAGEFLAGS, KPF_COMPOUND_TAIL, KPF_LRU};
use crate::pagemap::{PM_EXCLUSIVE, PM_PFN, PM_PRESENT, PageScanner, end_of_scans, read_words};
use crate::programs::{Numbers, processes};
use crate::target::{MapsRead, Pin, has_memory, in_a_container, read_maps};

/// How much of one processor the thread takes.
#[derive(Clone, Copy)]
struct Pace {
    /// This share of it at most.
    share: f64,
    /// What it may take at once after it had less than that, as when the view is
    /// opened.
    credit: Duration,
    /// How much of its time goes into the look at the programs' pages, compared with
    /// each of the other things that it does.
    look: f64,
}

/// With a watched program. The credit is enough to read 12 GB, which would else take
/// 8 s.
const WATCHED: Pace = Pace { share: 0.03, credit: Duration::from_millis(300), look: 2.0 };
/// With all programs. To find their pages takes about as long as to read what the RAM is
/// used for, so everything takes twice as long.
const ALL_PROGRAMS: Pace = Pace { share: 0.05, credit: Duration::from_millis(600), look: 1.0 };
/// How long it works at a time.
const PIECE: Duration = Duration::from_micros(2500);
/// The time from one look at the program's pages to the next, and from one
/// reading to the next of the frames on the screen and of all frames, if there
/// is time for them all.
const LOOK_EVERY: Duration = Duration::from_secs(1);
const SHOWN_EVERY: Duration = Duration::from_millis(250);
const ALL_EVERY: Duration = Duration::from_secs(1);
/// Pages of the program that are looked for at a time.
const PAGES: u64 = 4096;
/// Entries of pagemap that are read at a time. A read takes the kernel about as long as
/// it needs for some hundred entries of pages that are not there.
const ENTRIES: usize = 512;

// Bits of /proc/kpageflags (include/uapi/linux/kernel-page-flags.h, and for the
// last one include/linux/kernel-page-flags.h).
const KPF_SLAB: u64 = 1 << 7;
const KPF_BUDDY: u64 = 1 << 10;
const KPF_MMAP: u64 = 1 << 11;
const KPF_ANON: u64 = 1 << 12;
const KPF_SWAPBACKED: u64 = 1 << 14;
const KPF_HUGE: u64 = 1 << 17;
const KPF_HWPOISON: u64 = 1 << 19;
const KPF_OFFLINE: u64 = 1 << 23;
const KPF_ZERO_PAGE: u64 = 1 << 24;
const KPF_PGTABLE: u64 = 1 << 26;
const KPF_RESERVED: u64 = 1 << 32;

/// What a frame with these flags is used for.
///
/// The kernel's allocator has the free ones (BUDDY). Pages on the lists that
/// reclaim works from (LRU) are the programs' own (ANON) or belong to a file.
/// Shared memory without a file on a disk is a file to the kernel, whose pages
/// would go to swap (SWAPBACKED): it is the programs' as long as one of them has
/// it mapped (MMAP), and a file in a file system in RAM otherwise.
fn use_of(flags: u64) -> Use {
    let has = |bits: u64| flags & bits != 0;
    if has(KPF_HWPOISON) {
        Use::Broken
    } else if has(KPF_BUDDY) {
        Use::Free
    } else if has(KPF_OFFLINE) {
        Use::Offline
    } else if has(KPF_ZERO_PAGE) {
        // Reserved too, on kernels that have it in their image.
        Use::Zeros
    } else if has(KPF_SLAB | KPF_PGTABLE | KPF_RESERVED) {
        Use::Kernel
    } else if has(KPF_HUGE) {
        if has(KPF_MMAP) { Use::Programs } else { Use::HugePool }
    } else if has(KPF_ANON) || (has(KPF_LRU) && has(KPF_SWAPBACKED) && has(KPF_MMAP)) {
        Use::Programs
    } else if has(KPF_LRU) {
        Use::Files
    } else {
        Use::Other
    }
}

/// What frames with these flags are used for, which follow each other.
///
/// Some kernels tell only of the first frame of a group (a "compound page")
/// that it is on an LRU list. The others of the group follow it, and are used
/// for the same.
fn uses_of(flags: &[u64], uses: &mut [Use]) {
    uses.fill(Use::Other);
    let mut head = Use::Other;
    for (what, &flags) in uses.iter_mut().zip(flags) {
        *what = use_of(flags);
        if flags & KPF_COMPOUND_TAIL == 0 {
            head = *what;
        } else if *what == Use::Other {
            *what = head;
        }
    }
}

/// The ranges of physical addresses that are RAM, from the text of /proc/iomem.
/// RAM that a driver added has its name in parentheses, and stands inside the
/// range of the device: "System RAM (virtio_mem)".
fn ram_of(iomem: &str) -> Vec<(u64, u64)> {
    let number = |hex: &str| u64::from_str_radix(hex, 16).ok();
    let ranges = iomem.lines().filter_map(|line| {
        let (range, name) = line.trim_start().split_once(" : ")?;
        let (start, end) = range.split_once('-').filter(|_| name.starts_with("System RAM"))?;
        Some((number(start)?, number(end)?.checked_add(1)?))
    });
    ranges.collect()
}

/// Where the RAM of this computer is, or a sentence that says why it is not
/// known.
fn find_ram() -> Result<Ram, String> {
    let text = std::fs::read_to_string("/proc/iomem").map_err(|e| cannot_read("/proc/iomem", &e))?;
    let ram = Ram::new(&ram_of(&text));
    match ram.frames() {
        0 => Err("The kernel hides from memlive which addresses are RAM. It shows them only to a program that root \
                  runs with all of root's rights, which a container for example takes away (CAP_SYS_ADMIN)."
            .into()),
        frames if frames > u32::MAX as u64 => Err("This computer has more than 16 TiB of RAM, and memlive cannot \
                                                   show that much."
            .into()),
        _ => Ok(ram),
    }
}

/// Whether this computer is a virtual machine, as far as its first processor
/// says. One of arm64 does not say.
fn is_virtual() -> bool {
    let Ok(file) = File::open("/proc/cpuinfo") else { return false };
    let mut lines = BufReader::new(file).lines().map_while(Result::ok);
    let flags = lines.find(|line| line.starts_with("flags"));
    flags.is_some_and(|flags| flags.split_whitespace().any(|flag| flag == "hypervisor"))
}

fn cannot_read(path: &str, e: &io::Error) -> String {
    format!("memlive cannot read {path}: {}", mlv_core::text::without_error_numbers(&e.to_string()))
}

/// Why the reader goes no further.
#[derive(Debug, PartialEq, Eq)]
enum Stop {
    /// The interface shows the RAM no longer.
    Closed,
    /// It cannot, as this sentence says.
    Refused(String),
}

impl From<String> for Stop {
    fn from(why: String) -> Stop {
        Stop::Refused(why)
    }
}

/// Where the reader reads: the kernel's files, or a computer made up by a test.
trait Source {
    /// Reads the flags of the frames from `first` on. Returns how many frames
    /// there were.
    fn flags(&mut self, first: u64, out: &mut [u64]) -> Result<usize, String>;
    /// Begins a look. Gives the programs whose pages it finds, by their numbers, if
    /// they are all of the computer's.
    fn begin(&mut self) -> Vec<Program>;
    /// Whether it finds all programs of the computer.
    fn sees_all(&self) -> bool;
    /// Turns to the memory that the next process has now, `watched` if it is the
    /// watched program, and gives the parts of it to look through. `None` if there
    /// is no other process.
    fn next(&mut self, watched: &Arc<[Memory]>) -> Result<Option<Arc<[Memory]>>, String>;
    /// Finds pages in RAM from `start` on and before `end`, with their entries of
    /// pagemap. Returns the address up to which it looked, or `None` if the
    /// program has let go of that memory since.
    fn pages(&mut self, start: u64, end: u64, out: &mut Vec<(u64, u64)>) -> Result<Option<u64>, String>;
    /// Whether the watched program has ended.
    fn ended(&self) -> bool;
}

/// Whose pages the picture tells apart.
pub enum Whose {
    /// Those of a process, by the kinds of its memory. With a pin, the reader knows
    /// when it has ended: its pid may name another process by then.
    Watched(u32, Option<Arc<Pin>>),
    /// Those of all programs of the computer.
    All,
}

/// The kernel's files.
struct Files<'a> {
    whose: &'a Whose,
    kpageflags: File,
    /// The process that the look has turned to, and its pages.
    pid: u32,
    scanner: Option<PageScanner>,
    runs: Vec<PageRun>,
    buf: Vec<u8>,
    ended: bool,
    numbers: Numbers,
    /// The processes that the look goes on with, from the last to the first, each
    /// with the number of its program.
    next: Vec<(u32, u8)>,
}

impl<'a> Files<'a> {
    fn open(whose: &'a Whose) -> Result<Files<'a>, String> {
        let kpageflags = match File::open(KPAGEFLAGS) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err("This kernel does not tell what it uses the RAM for: it was built without \
                            /proc/kpageflags (CONFIG_PROC_PAGE_MONITOR)."
                    .into());
            }
            Err(e) => return Err(cannot_read(KPAGEFLAGS, &e)),
        };
        Ok(Files::new(whose, kpageflags))
    }

    fn new(whose: &'a Whose, kpageflags: File) -> Files<'a> {
        Files {
            whose,
            kpageflags,
            pid: 0,
            scanner: None,
            runs: Vec::new(),
            buf: Vec::new(),
            ended: false,
            numbers: Numbers::default(),
            next: Vec::new(),
        }
    }

    /// What `read` gave, or `None` if the program has let go of the memory.
    fn unless_gone<T>(&self, read: io::Result<T>) -> Result<Option<T>, String> {
        match read {
            Ok(given) => Ok(Some(given)),
            Err(e) if e.raw_os_error() == Some(libc::ESRCH) => Ok(None),
            Err(e) => Err(cannot_read(&format!("/proc/{}/pagemap", self.pid), &e)),
        }
    }
}

/// The parts of the memory of process `pid` that can have pages in RAM, all of which are
/// of the program with the number `owner`.
fn parts_of(pid: u32, owner: u8) -> Vec<Memory> {
    // One scan goes over all of it. Where the kernel has none, the file would have to be
    // read for each page that a program could have.
    if let Some(end) = end_of_scans() {
        return vec![Memory { start: 0, end, owner }];
    }
    match read_maps(pid) {
        Ok(MapsRead::Live(maps)) => maps.iter().map(|v| Memory { start: v.start, end: v.end, owner }).collect(),
        _ => Vec::new(),
    }
}

impl Source for Files<'_> {
    fn flags(&mut self, first: u64, out: &mut [u64]) -> Result<usize, String> {
        read_words(&self.kpageflags, &mut self.buf, first * 8, out).map_err(|e| cannot_read(KPAGEFLAGS, &e))
    }

    fn begin(&mut self) -> Vec<Program> {
        let Whose::Watched(pid, _) = self.whose else {
            let programs = self.numbers.of(processes());
            let all = programs.iter().flat_map(|program| program.processes.iter().map(|&pid| (pid, program.owner)));
            self.next = all.rev().collect();
            return programs;
        };
        self.next = vec![(*pid, 0)];
        Vec::new()
    }

    fn sees_all(&self) -> bool {
        !in_a_container()
    }

    fn next(&mut self, watched: &Arc<[Memory]>) -> Result<Option<Arc<[Memory]>>, String> {
        self.scanner = None;
        while let Some((pid, owner)) = self.next.pop() {
            self.pid = pid;
            let opened = PageScanner::open(pid);
            if let Whose::Watched(_, pin) = self.whose {
                // What was opened is the program's if it had not ended yet: no other
                // process could have its pid until then.
                self.ended = pin.as_ref().is_some_and(|pin| pin.ended()) || !has_memory(pid);
                if self.ended {
                    return Ok(None);
                }
                self.scanner = Some(opened.map_err(|e| format!("memlive cannot find the program's pages: {e:#}"))?);
                return Ok(Some(watched.clone()));
            }
            // It may have ended since the list was made.
            if let Ok(scanner) = opened {
                self.scanner = Some(scanner);
                return Ok(Some(parts_of(pid, owner).into()));
            }
        }
        Ok(None)
    }

    fn ended(&self) -> bool {
        self.ended
    }

    fn pages(&mut self, start: u64, end: u64, out: &mut Vec<(u64, u64)>) -> Result<Option<u64>, String> {
        let Some(mut scanner) = self.scanner.take() else { return Ok(None) };
        self.runs.clear();
        let scanned = scanner.scan(start, end, PAGES, &mut self.runs);
        let Some(stopped) = self.unless_gone(scanned)? else { return Ok(None) };
        // The entries of the pages from `first` on, as far as they were read.
        let (mut entries, mut first, mut got) = ([0; ENTRIES], 0, 0);
        for (i, run) in self.runs.iter().enumerate() {
            // The page of zeros is none of the program's own.
            if !run.flags.has(PageFlags::PRESENT) || run.flags.has(PageFlags::ZERO) {
                continue;
            }
            for addr in (run.start..run.end).step_by(PAGE_SIZE as usize) {
                if addr >= first + got as u64 * PAGE_SIZE {
                    // With the runs that follow soon, and the gaps between them.
                    let end = addr + ENTRIES as u64 * PAGE_SIZE;
                    let soon = self.runs[i..].iter().take_while(|run| run.start < end).last();
                    let pages = (soon.map_or(run.end, |run| run.end).min(end) - addr) / PAGE_SIZE;
                    let read = scanner.entries(addr, &mut self.buf, &mut entries[..pages as usize]);
                    let Some(read) = self.unless_gone(read)? else { return Ok(None) };
                    (first, got) = (addr, read);
                }
                let entry = entries[((addr - first) / PAGE_SIZE) as usize];
                if entry & PM_PRESENT != 0 {
                    out.push((addr, entry));
                }
            }
        }
        self.scanner = Some(scanner);
        Ok(Some(stopped))
    }
}

/// What the thread may still use of a processor.
struct Budget {
    pace: Pace,
    /// Seconds. Below zero, it has to rest.
    left: f64,
    at: Instant,
}

impl Budget {
    fn new(pace: Pace, now: Instant) -> Budget {
        Budget { pace, left: pace.credit.as_secs_f64(), at: now }
    }

    /// How long the thread has to rest from `now` on before it may work again.
    fn rest(&mut self, now: Instant) -> Duration {
        let passed = now.saturating_duration_since(self.at).as_secs_f64();
        let Pace { share, credit, .. } = self.pace;
        (self.left, self.at) = ((self.left + passed * share).min(credit.as_secs_f64()), now);
        Duration::from_secs_f64((-self.left / share).max(0.0))
    }

    fn spend(&mut self, busy: Duration) {
        self.left -= busy.as_secs_f64();
    }
}

/// One of the things that the thread does over and over, a piece at a time.
struct Tour {
    /// The time from the beginning of one to that of the next, at least.
    every: Duration,
    /// How much of the thread's time it gets, compared with the others that
    /// want some.
    weight: f64,
    /// The time that it had so far, divided by its weight.
    had: f64,
    began: Option<Instant>,
    under_way: bool,
    /// How many blocks it is through with.
    done: usize,
}

impl Tour {
    fn new(every: Duration, weight: f64) -> Tour {
        Tour { every, weight, had: 0.0, began: None, under_way: false, done: 0 }
    }

    /// When it goes on, or begins again.
    fn due(&self, now: Instant) -> Instant {
        self.began.filter(|_| !self.under_way).map_or(now, |began| began + self.every)
    }

    /// Makes it begin again as soon as it can.
    fn restart(&mut self) {
        (self.began, self.under_way) = (None, false);
    }
}

/// The places of the tours in [`Reader::tours`]: the look at the programs'
/// pages, and the reading of the frames on the screen and of all frames.
const LOOK: usize = 0;
const SHOWN: usize = 1;
const ALL: usize = 2;

/// A look at all pages of the watched program, or of all programs.
#[derive(Default)]
struct Look {
    /// The memory of the process that it has turned to.
    memory: Arc<[Memory]>,
    /// The part of the memory to go on with, and the address if it lies there.
    part: usize,
    addr: u64,
    /// The pages that the watched program has.
    pages: Pages,
    /// Of the frames that several programs had at the last look: those of which this one
    /// has found one program so far, with its number.
    once: HashMap<usize, u8>,
    /// It has been through all processes.
    through: bool,
}

/// A look at all programs finds the frame at `index` in the memory of the one with the
/// number `owner`. It is that program's, or if the look found it in another's before, that
/// of several.
///
/// One that was so at the last look is drawn so on, until the look is over: each would
/// otherwise show the pages of the libraries for a while as the first program's alone.
fn found_by(owner: u8, index: usize, once: &mut HashMap<usize, u8>, picture: &mut Picture) {
    match picture.find(index) {
        None if picture.use_at(index) == Use::Several => _ = once.insert(index, owner),
        Some(Use::Several) => {
            if once.get(&index).is_some_and(|&first| first != owner) {
                once.remove(&index);
            }
        }
        Some(Use::Owned(first)) if first != owner => picture.own(index, Use::Several),
        // Nobody had it, or the kernel has said since that it was given back.
        _ => picture.own(index, Use::Owned(owner)),
    }
}

/// Draws the picture, one piece at a time.
struct Reader<S> {
    source: S,
    /// The owners are programs, and not the kinds of one program's memory.
    tells_programs: bool,
    ram: Ram,
    /// How many blocks the picture has.
    blocks: usize,
    budget: Budget,
    tours: [Tour; 3],
    look: Look,
    /// The frames that the program gave back, as the look found out, which are read
    /// next.
    given_back: Vec<usize>,
    /// The frames on the screen, and their blocks.
    shown: (u64, u64),
    shown_blocks: Vec<usize>,
    words: Vec<u64>,
    found: Vec<(u64, u64)>,
}

impl<S: Source> Reader<S> {
    fn new(source: S, tells_programs: bool, picture: &Picture) -> Reader<S> {
        let pace = if tells_programs { ALL_PROGRAMS } else { WATCHED };
        Reader {
            source,
            tells_programs,
            ram: picture.ram().clone(),
            blocks: picture.blocks(),
            budget: Budget::new(pace, Instant::now()),
            tours: [Tour::new(LOOK_EVERY, pace.look), Tour::new(SHOWN_EVERY, 1.0), Tour::new(ALL_EVERY, 1.0)],
            look: Look::default(),
            given_back: Vec::new(),
            shown: (0, 0),
            shown_blocks: Vec::new(),
            words: vec![0; BLOCK],
            found: Vec::new(),
        }
    }

    /// Does a piece of work if it is time for one. Returns how long to rest
    /// before the next.
    fn step(&mut self, wanted: &Wanted, board: &Board) -> Result<Duration, Stop> {
        let now = Instant::now();
        let rest = self.budget.rest(now);
        if !rest.is_zero() {
            return Ok(rest);
        }
        if self.shown != wanted.shown {
            self.show(wanted.shown, board)?;
        }
        let ready = |tour: &&mut Tour| tour.due(now) <= now;
        let next = self.tours.iter_mut().enumerate().filter(|(_, tour)| ready(tour));
        let Some((which, tour)) = next.min_by(|(_, a), (_, b)| a.had.total_cmp(&b.had)) else {
            let next = self.tours.iter().map(|tour| tour.due(now)).min();
            return Ok(next.map_or(Duration::ZERO, |due| due.saturating_duration_since(now)));
        };
        let before = thread_time();
        let begins = !tour.under_way;
        if begins {
            (tour.began, tour.under_way, tour.done) = (Some(now), true, 0);
        }
        let had = tour.had;
        match which {
            LOOK => self.look_on(begins, wanted, board, now + PIECE)?,
            _ => self.read_on(which, board, now + PIECE)?,
        }
        let busy = thread_time() - before;
        self.budget.spend(busy);
        for (i, tour) in self.tours.iter_mut().enumerate() {
            // One that had nothing to do meanwhile does not catch up later.
            tour.had = tour.had.max(had);
            if i == which {
                tour.had += busy.as_secs_f64() / tour.weight;
            }
        }
        Ok(Duration::ZERO)
    }

    /// The frames `shown` are on the screen now, and are read next.
    fn show(&mut self, shown: (u64, u64), board: &Board) -> Result<(), Stop> {
        let blocks = |picture: &mut Picture| picture.blocks_of(shown.0, shown.1).flatten().collect::<Vec<_>>();
        self.shown_blocks = board.draw(blocks).ok_or(Stop::Closed)?;
        // If they are half of all, all have their turn soon enough.
        if self.shown_blocks.len() * 2 > self.blocks {
            self.shown_blocks.clear();
        }
        self.shown = shown;
        self.tours[SHOWN].restart();
        Ok(())
    }

    /// Reads what the kernel uses the frames of block `block` for.
    fn read(&mut self, block: usize, board: &Board) -> Result<(), Stop> {
        let now = Instant::now();
        let got = self.source.flags(self.ram.frame_at(block * BLOCK), &mut self.words)?;
        let uses = self.uses(got);
        board.draw(|picture| picture.read(block, &uses, now)).ok_or(Stop::Closed)
    }

    /// What the first `count` of the flags in `words` say.
    fn uses(&self, count: usize) -> [Use; BLOCK] {
        let mut uses = [Use::Other; BLOCK];
        uses_of(&self.words[..count], &mut uses[..count]);
        if self.tells_programs {
            // Only a look at the programs' pages can say whose they are.
            let unknown = if self.source.sees_all() { Use::Unattributed } else { Use::Unseen };
            uses.iter_mut().filter(|what| **what == Use::Programs).for_each(|what| *what = unknown);
        }
        uses
    }

    /// Reads what the kernel uses the last of the frames for that were given back, with
    /// those right before it in its block. A program gives back a page here and there,
    /// and their whole blocks would take much longer. False if there are none.
    fn read_given_back(&mut self, board: &Board) -> Result<bool, Stop> {
        let Some(&last) = self.given_back.last() else { return Ok(false) };
        let block = last / BLOCK;
        let is_next = |&(&index, i): &(&usize, usize)| index + i == last && index / BLOCK == block;
        let count = self.given_back.iter().rev().zip(0..).take_while(is_next).count();
        self.given_back.truncate(self.given_back.len() - count);
        let first = last + 1 - count;
        let got = self.source.flags(self.ram.frame_at(first), &mut self.words[..count])?;
        if self.words[0] & KPF_COMPOUND_TAIL != 0 {
            // What a group is used for may only be told of its first frame.
            return self.read(block, board).map(|()| true);
        }
        let uses = self.uses(got);
        board.draw(|picture| picture.read_frames(first, &uses[..count])).ok_or(Stop::Closed)?;
        Ok(true)
    }

    /// Reads on where the tour `which` stopped, until about `until`.
    fn read_on(&mut self, which: usize, board: &Board, until: Instant) -> Result<(), Stop> {
        while Instant::now() < until {
            let done = self.tours[which].done;
            let next = if which == ALL { Some(done) } else { self.shown_blocks.get(done).copied() };
            let Some(block) = next.filter(|&block| block < self.blocks) else {
                self.tours[which].under_way = false;
                return Ok(());
            };
            self.read(block, board)?;
            self.tours[which].done += 1;
        }
        Ok(())
    }

    /// Goes on with the look at the programs' pages, until about `until`.
    fn look_on(&mut self, begins: bool, wanted: &Wanted, board: &Board, until: Instant) -> Result<(), Stop> {
        if begins {
            self.look = Look::default();
            let programs = self.source.begin().into();
            board.draw(|picture| picture.programs = programs).ok_or(Stop::Closed)?;
        }
        while Instant::now() < until {
            let look = &mut self.look;
            if look.through {
                return self.end_look(board, until);
            }
            let Some(part) = look.memory.get(look.part) else {
                match self.source.next(&wanted.memory)? {
                    Some(memory) => (look.memory, look.part, look.addr) = (memory, 0, 0),
                    None => look.through = true,
                }
                continue;
            };
            let start = look.addr.max(part.start);
            let mut stopped = Some(part.end);
            self.found.clear();
            // The kernel has a page of its own above the programs' addresses.
            if start < part.end && part.end <= USER_END {
                stopped = self.source.pages(start, part.end, &mut self.found)?;
            }
            let draw = |picture: &mut Picture| {
                for &(addr, entry) in &self.found {
                    // A device can have memory of its own mapped, which is no RAM.
                    let Some(index) = self.ram.index_of(entry & PM_PFN) else { continue };
                    if self.tells_programs {
                        found_by(part.owner, index, &mut look.once, picture);
                        continue;
                    }
                    look.pages.push(Page { addr, index, shared: entry & PM_EXCLUSIVE == 0 });
                    // What the program has mapped twice counts where it is first.
                    if picture.find(index).is_none() {
                        picture.own(index, Use::Owned(part.owner));
                    }
                }
            };
            board.draw(draw).ok_or(Stop::Closed)?;
            match stopped {
                Some(stopped) if start < stopped && stopped < part.end => look.addr = stopped,
                Some(_) => look.part += 1,
                // The process ended, or it runs another program now, with memory of
                // its own: the next look finds out.
                None => look.part = look.memory.len(),
            }
        }
        Ok(())
    }

    /// The look has been through all of the programs' memory. What it did not find
    /// any more was given back.
    fn end_look(&mut self, board: &Board, until: Instant) -> Result<(), Stop> {
        let tour = &mut self.tours[LOOK];
        if tour.done < self.blocks {
            let draw = |picture: &mut Picture| {
                // Several programs had these, and only one has them still.
                for (index, owner) in std::mem::take(&mut self.look.once) {
                    if picture.use_at(index) == Use::Several {
                        picture.own(index, Use::Owned(owner));
                    }
                }
                while tour.done < self.blocks {
                    picture.end_look_at(tour.done, &mut self.given_back);
                    tour.done += 1;
                    if tour.done.is_multiple_of(64) && Instant::now() >= until {
                        return;
                    }
                }
                let pages = Arc::new(std::mem::take(&mut self.look.pages));
                picture.end_look(pages, tour.began.unwrap_or(until), self.source.ended());
            };
            board.draw(draw).ok_or(Stop::Closed)?;
        }
        while self.tours[LOOK].done == self.blocks && Instant::now() < until {
            if !self.read_given_back(board)? {
                self.tours[LOOK].under_way = false;
                break;
            }
        }
        Ok(())
    }
}

/// Draws the RAM of this computer on `board` while the interface shows it.
fn draw(whose: &Whose, board: &Board) -> Result<(), Stop> {
    let mut picture = Picture::new(find_ram()?);
    picture.is_virtual = is_virtual();
    let mut reader = Reader::new(Files::open(whose)?, matches!(whose, Whose::All), &picture);
    board.begin(picture);
    while let Some(wanted) = board.wanted() {
        let rest = reader.step(&wanted, board)?;
        if !rest.is_zero() {
            board.rest(Some(rest), Some(&wanted));
        }
    }
    Ok(())
}

/// The thread that reads the RAM of the computer while the interface shows it.
pub struct ComputerReader {
    board: Arc<Board>,
    thread: Option<JoinHandle<()>>,
}

impl ComputerReader {
    /// Starts the thread, which sleeps until the interface wants to see something
    /// on `board`. It looks for the pages of `whose`.
    pub fn spawn(whose: Whose, board: Arc<Board>) -> ComputerReader {
        let shared = board.clone();
        let read = move || {
            while shared.wait_until_shown() {
                let why = match fault::contained(|| draw(&whose, &shared)) {
                    Ok(Ok(()) | Err(Stop::Closed)) => continue,
                    Ok(Err(Stop::Refused(why))) => why,
                    Err(panic) => format!("memlive failed as it read the RAM, by a mistake of its own: it {panic}"),
                };
                shared.refuse(why);
                while let Some(wanted) = shared.wanted() {
                    shared.rest(None, Some(&wanted));
                }
            }
        };
        let thread = thread::Builder::new().name("mlv-computer".into()).spawn(read);
        ComputerReader { board, thread: Some(thread.expect("spawning the thread that reads the RAM")) }
    }
}

/// Which of `processes` has the most pages in the frames from `first` to before `end`,
/// if one has any. After about `limit` it gives the best that it has found until then.
pub fn most_of(processes: &[u32], first: u64, end: u64, limit: Duration) -> Option<u32> {
    let until = Instant::now() + limit;
    let mut files = Files::open(&Whose::All).ok()?;
    files.next = processes.iter().rev().map(|&pid| (pid, 0)).collect();
    let (mut best, mut found) = ((0, None), Vec::new());
    while let Ok(Some(parts)) = files.next(&Arc::default()) {
        let mut pages = 0;
        for part in parts.iter() {
            let mut at = part.start;
            while at < part.end && Instant::now() < until {
                found.clear();
                let Ok(Some(stopped)) = files.pages(at, part.end, &mut found) else { break };
                pages += found.iter().filter(|(_, entry)| (first..end).contains(&(entry & PM_PFN))).count();
                if stopped <= at {
                    break;
                }
                at = stopped;
            }
        }
        if pages > best.0 {
            best = (pages, Some(files.pid));
        }
    }
    best.1
}

impl Drop for ComputerReader {
    fn drop(&mut self) {
        self.board.stop();
        if let Some(thread) = self.thread.take() {
            fault::join(thread);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    const MIB: u64 = 1 << 20;

    #[test]
    fn a_frame_is_used_for_what_its_flags_say() {
        let mapped_file = KPF_LRU | KPF_MMAP;
        for (flags, what) in [
            (0, Use::Other),
            (KPF_MMAP, Use::Other),
            (KPF_BUDDY, Use::Free),
            (KPF_SLAB, Use::Kernel),
            (KPF_PGTABLE, Use::Kernel),
            (KPF_RESERVED, Use::Kernel),
            (KPF_RESERVED | KPF_ZERO_PAGE, Use::Zeros),
            (KPF_LRU, Use::Files),
            (mapped_file, Use::Files),
            (KPF_LRU | KPF_SWAPBACKED, Use::Files),
            (mapped_file | KPF_SWAPBACKED, Use::Programs),
            (mapped_file | KPF_SWAPBACKED | KPF_ANON, Use::Programs),
            // Just faulted in, and not on a list yet.
            (KPF_MMAP | KPF_ANON, Use::Programs),
            (KPF_HUGE, Use::HugePool),
            (KPF_HUGE | KPF_MMAP | KPF_ANON, Use::Programs),
            (KPF_OFFLINE, Use::Offline),
            (KPF_HWPOISON, Use::Broken),
            (KPF_HWPOISON | mapped_file | KPF_ANON, Use::Broken),
        ] {
            assert_eq!(use_of(flags), what, "{flags:#x}");
        }
    }

    /// Linux 6.8, for one, says of the first frame of a group of pages of a file
    /// that it is on a list, and of the others only that they belong to the group.
    #[test]
    fn a_group_of_frames_is_used_for_one_thing() {
        let head = 1 << 15;
        let flags = [KPF_COMPOUND_TAIL, KPF_LRU | head, KPF_COMPOUND_TAIL, KPF_COMPOUND_TAIL | KPF_HWPOISON, 0, 0];
        let mut uses = [Use::Free; BLOCK];
        uses_of(&flags, &mut uses);
        assert_eq!(uses[..5], [Use::Other, Use::Files, Use::Files, Use::Broken, Use::Other]);
        assert_eq!(uses[BLOCK - 1], Use::Other, "the kernel told of no such frame");
    }

    #[test]
    fn ram_is_found_where_the_kernel_lists_it() {
        let text = "\
00000000-00000fff : Reserved
00001000-0009fbff : System RAM
000a0000-000fffff : Reserved
  000f0000-000fffff : System ROM
00100000-bffdafff : System RAM
  01000000-01e02a16 : Kernel code
fee00000-fee00fff : Local APIC
100000000-23fffffff : System RAM
640000000-83fffffff : virtio3
  640000000-667ffffff : System RAM (virtio_mem)
";
        let ranges =
            [(0x1000, 0x9fc00), (0x100000, 0xbffdb000), (0x1_0000_0000, 0x2_4000_0000), (0x6_4000_0000, 0x6_6800_0000)];
        assert_eq!(ram_of(text), ranges);
        let hidden = "00000000-00000000 : Reserved\n00000000-00000000 : System RAM\n";
        assert_eq!(Ram::new(&ram_of(hidden)).frames(), 0, "for a user without rights");
    }

    /// Two stretches of 32 MiB, with a program in it.
    struct Computer {
        flags: BTreeMap<u64, u64>,
        /// The frame of each page of the watched program, until it ends.
        pages: Option<BTreeMap<u64, u64>>,
        /// All programs with the frames of their pages, if none is watched, and how many
        /// the look has turned to.
        programs: Vec<(Program, BTreeMap<u64, u64>)>,
        turned: usize,
        /// There are programs that the look does not find.
        in_a_container: bool,
        /// The first frame of each stretch that was read, and how many it has.
        read: Vec<(u64, usize)>,
    }

    #[derive(Clone)]
    struct Shared(Arc<Mutex<Computer>>);

    impl Source for Shared {
        fn flags(&mut self, first: u64, out: &mut [u64]) -> Result<usize, String> {
            let mut computer = self.0.lock().unwrap();
            computer.read.push((first, out.len()));
            for (i, flags) in out.iter_mut().enumerate() {
                *flags = computer.flags.get(&(first + i as u64)).copied().unwrap_or(KPF_BUDDY);
            }
            Ok(out.len())
        }

        fn begin(&mut self) -> Vec<Program> {
            let mut computer = self.0.lock().unwrap();
            computer.turned = 0;
            computer.programs.iter().map(|(program, _)| program.clone()).collect()
        }

        fn next(&mut self, watched: &Arc<[Memory]>) -> Result<Option<Arc<[Memory]>>, String> {
            let mut computer = self.0.lock().unwrap();
            computer.turned += 1;
            if computer.programs.is_empty() {
                return Ok((computer.turned == 1 && computer.pages.is_some()).then(|| watched.clone()));
            }
            let next = computer.programs.get(computer.turned - 1);
            Ok(next.map(|(program, _)| Arc::from([Memory { start: 0, end: USER_END, owner: program.owner }])))
        }

        fn sees_all(&self) -> bool {
            !self.0.lock().unwrap().in_a_container
        }

        fn ended(&self) -> bool {
            self.0.lock().unwrap().pages.is_none()
        }

        fn pages(&mut self, start: u64, end: u64, out: &mut Vec<(u64, u64)>) -> Result<Option<u64>, String> {
            let computer = self.0.lock().unwrap();
            let of_all = computer.programs.get(computer.turned - 1).map(|(_, pages)| pages);
            let Some(pages) = of_all.or(computer.pages.as_ref()) else { return Ok(None) };
            // A few at a time, as the kernel gives them.
            out.extend(pages.range(start..end).take(100).map(|(&addr, &frame)| (addr, PM_PRESENT | frame)));
            Ok(Some(out.last().filter(|_| out.len() == 100).map_or(end, |(addr, _)| addr + PAGE_SIZE)))
        }
    }

    const HEAP: u64 = 0x5000_0000;
    const CODE: u64 = 0x1000_0000;

    fn computer() -> (Shared, Board, Wanted) {
        // 1000 pages of a heap, one of which the kernel has given to a device, and
        // ten of code, which a file has and the program has mapped twice.
        let mut pages: BTreeMap<u64, u64> =
            (0..1000).map(|i| (HEAP + i * PAGE_SIZE, if i == 5 { 12 << 20 } else { 3000 + i * 3 })).collect();
        let mut flags: BTreeMap<u64, u64> = pages.values().map(|&frame| (frame, KPF_ANON | KPF_LRU)).collect();
        for i in 0..10 {
            pages.insert(CODE + i * PAGE_SIZE, 20_000 + i);
            pages.insert(HEAP + (5000 + i) * PAGE_SIZE, 20_000 + i);
        }
        flags.extend((20_000..20_500).map(|frame| (frame, KPF_LRU)));
        let memory = Arc::from([
            Memory { start: CODE, end: CODE + MIB, owner: 0 },
            Memory { start: HEAP, end: HEAP + 32 * MIB, owner: 3 },
        ]);
        let board = Board::default();
        let wanted = Wanted { shown: (0, 32_768), memory };
        board.show(wanted.clone());
        board.begin(Picture::new(Ram::new(&[(0, 32 * MIB), (64 * MIB, 96 * MIB)])));
        let (programs, turned, in_a_container, read) = (Vec::new(), 0, false, Vec::new());
        let computer = Computer { flags, pages: Some(pages), programs, turned, in_a_container, read };
        (Shared(Arc::new(Mutex::new(computer))), board, wanted)
    }

    /// Goes once through everything, and returns how many frames each use has.
    fn go_round(reader: &mut Reader<Shared>, wanted: &Wanted, board: &Board) -> Vec<(Use, u64)> {
        reader.budget = Budget::new(WATCHED, Instant::now());
        reader.tours.iter_mut().for_each(Tour::restart);
        while reader.tours.iter().any(|tour| tour.began.is_none() || tour.under_way) {
            reader.step(wanted, board).unwrap();
        }
        board.see(|picture| picture.total().iter().collect()).unwrap()
    }

    #[test]
    fn the_picture_follows_the_program() {
        let (computer, board, wanted) = computer();
        let mut reader = board.see(|picture| Reader::new(computer.clone(), false, picture)).unwrap();
        let all = 16_384;
        let rest = 490;
        let drawn = go_round(&mut reader, &wanted, &board);
        assert_eq!(
            drawn,
            [(Use::Free, all - 999 - 500), (Use::Files, rest), (Use::Owned(0), 10), (Use::Owned(3), 999)]
        );
        let page =
            |picture: &Picture, frame: u64| picture.pages_on(frame, frame + 1).map(|p| p.addr).collect::<Vec<_>>();
        assert_eq!(board.see(|p| page(p, 3000 + 3 * 7)).unwrap(), [HEAP + 7 * PAGE_SIZE]);
        assert_eq!(board.see(|p| page(p, 20_001)).unwrap(), [CODE + PAGE_SIZE, HEAP + 5001 * PAGE_SIZE], "both");
        assert_eq!(board.see(|p| p.pages().len()).unwrap(), 1000 - 1 + 20);

        // It moves a page and gives 100 back, which the kernel uses for itself.
        {
            let mut computer = computer.0.lock().unwrap();
            let pages = computer.pages.as_mut().unwrap();
            pages.insert(HEAP + 7 * PAGE_SIZE, 24_000);
            let given_back: Vec<u64> = (100..200).filter_map(|i| pages.remove(&(HEAP + i * PAGE_SIZE))).collect();
            computer.flags.extend(given_back.iter().map(|&frame| (frame, KPF_SLAB)));
            computer.flags.extend([(3000 + 3 * 7, KPF_BUDDY), (24_000, KPF_ANON | KPF_LRU)]);
        }
        let drawn = go_round(&mut reader, &wanted, &board);
        let free = all - 999 - 500;
        assert_eq!(
            drawn,
            [(Use::Free, free), (Use::Files, rest), (Use::Kernel, 100), (Use::Owned(0), 10), (Use::Owned(3), 899)]
        );

        // It ends, and the kernel has all of it back.
        {
            let mut computer = computer.0.lock().unwrap();
            computer.pages = None;
            computer.flags.retain(|_, flags| *flags == KPF_LRU);
        }
        let drawn = go_round(&mut reader, &wanted, &board);
        assert_eq!(drawn, [(Use::Free, all - 500), (Use::Files, 500)]);
        assert_eq!(board.see(|p| (p.ended(), p.pages().len())).unwrap(), (true, 0));
        // Nobody looks any more.
        board.close();
        reader.budget = Budget::new(WATCHED, Instant::now());
        reader.tours[ALL].restart();
        assert_eq!(reader.step(&wanted, &board), Err(Stop::Closed));
    }

    /// Without a watched program, the picture tells apart whose the pages are, and calls
    /// those of a library nobody's own.
    #[test]
    fn the_picture_tells_programs_apart() {
        let (computer, board, _) = computer();
        let program = |owner, name: &str| Program { owner, name: name.into(), processes: vec![owner as u32] };
        let pages = |frames: &[(u64, u64)]| -> BTreeMap<u64, u64> {
            let all = frames.iter().flat_map(|&(first, end)| first..end).enumerate();
            all.map(|(i, frame)| (CODE + i as u64 * PAGE_SIZE, frame)).collect()
        };
        {
            let mut computer = computer.0.lock().unwrap();
            computer.flags = (600..1200).map(|frame| (frame, KPF_ANON | KPF_LRU)).collect();
            computer.programs = vec![
                (program(0, "a"), pages(&[(600, 900), (1100, 1200)])),
                // It has the library's pages twice, as its two processes have them.
                (program(1, "b"), pages(&[(900, 1000), (1100, 1200), (1100, 1200)])),
            ];
        }
        let wanted = Wanted { shown: (0, 32_768), memory: Arc::default() };
        let mut reader = board.see(|picture| Reader::new(computer.clone(), true, picture)).unwrap();
        let free = 16_384 - 600;
        let rest = (Use::Unattributed, 100);
        let drawn = go_round(&mut reader, &wanted, &board);
        let parts = [(Use::Free, free), rest, (Use::Several, 100), (Use::Owned(0), 300), (Use::Owned(1), 100)];
        assert_eq!(drawn, parts);
        let names = |picture: &Picture| picture.programs.iter().map(|p| p.name.clone()).collect::<Vec<_>>();
        assert_eq!(board.see(names).unwrap(), ["a", "b"]);

        // The second ends: the library is the first one's alone.
        {
            let mut computer = computer.0.lock().unwrap();
            computer.programs.pop();
            computer.flags.retain(|frame, _| !(900..1000).contains(frame));
        }
        let drawn = go_round(&mut reader, &wanted, &board);
        assert_eq!(drawn, [(Use::Free, free + 100), rest, (Use::Owned(0), 400)]);

        // In a container, the rest can be of programs that no look finds.
        computer.0.lock().unwrap().in_a_container = true;
        let drawn = go_round(&mut reader, &wanted, &board);
        assert_eq!(drawn, [(Use::Free, free + 100), (Use::Unseen, 100), (Use::Owned(0), 400)]);
    }

    /// A look goes through the programs one after the other, and does not show a library
    /// as the memory of the first until it has found the second.
    #[test]
    fn what_several_programs_have_stays_so_while_a_look_goes_on() {
        let mut picture = Picture::new(Ram::new(&[(0, 2 * MIB)]));
        let mut once = HashMap::new();
        let mut look = |owners: &[u8], picture: &mut Picture| -> Vec<Use> {
            let seen = owners.iter().map(|&owner| {
                found_by(owner, 7, &mut once, picture);
                picture.use_at(7)
            });
            let seen = seen.collect();
            picture.end_look_at(0, &mut Vec::new());
            seen
        };
        assert_eq!(look(&[1, 1, 2], &mut picture), [Use::Owned(1), Use::Owned(1), Use::Several]);
        assert_eq!(look(&[1, 1, 2, 1], &mut picture), [Use::Several; 4]);
        assert_eq!(look(&[2, 2], &mut picture), [Use::Several; 2]);
        assert_eq!(once, HashMap::from([(7, 2)]), "and at its end the second program has it alone");
    }

    /// Each page that a process wrote to is found once, whether it lies alone, among
    /// others, or beside pages that it has only read.
    #[test]
    fn the_pages_of_a_process_are_found() {
        const ALL: u64 = 3000;
        let (size, access) = ((ALL * PAGE_SIZE) as usize, libc::PROT_READ | libc::PROT_WRITE);
        let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS;
        // SAFETY: a new mapping of this test's own, which is unmapped at its end.
        let mapping = unsafe { libc::mmap(std::ptr::null_mut(), size, access, flags, -1, 0) };
        assert_ne!(mapping, libc::MAP_FAILED);
        // SAFETY: that mapping. A huge page would bring pages that nothing wrote to.
        unsafe { libc::madvise(mapping, size, libc::MADV_NOHUGEPAGE) };
        let start = mapping as u64;
        let written = |page: u64| page.is_multiple_of(7) || (1000..1700).contains(&page) || page == ALL - 1;
        for page in 0..ALL {
            // SAFETY: inside that mapping.
            unsafe {
                let at = mapping.cast::<u8>().add((page * PAGE_SIZE) as usize);
                match written(page) {
                    true => at.write_volatile(1),
                    false if page % 7 == 3 => assert_eq!(at.read_volatile(), 0),
                    false => {}
                }
            }
        }
        let whose = Whose::Watched(std::process::id(), None);
        let mut files = Files::new(&whose, File::open("/dev/null").unwrap());
        files.begin();
        files.next(&Arc::default()).unwrap().expect("this process runs");
        let (end, mut at, mut found) = (start + size as u64, start, Vec::new());
        while at < end {
            at = files.pages(at, end, &mut found).unwrap().expect("this process runs");
        }
        let found: Vec<u64> = found.iter().map(|(addr, _)| (addr - start) / PAGE_SIZE).collect();
        // Without a scan, a page of zeros looks like any other.
        let zeros = |page: u64| end_of_scans().is_none() && page % 7 == 3;
        assert_eq!(found, (0..ALL).filter(|&page| written(page) || zeros(page)).collect::<Vec<u64>>());
        // SAFETY: the mapping made above, which nothing uses any more.
        unsafe { libc::munmap(mapping, size) };
    }

    /// The program's pages come first, and then what is on the screen.
    #[test]
    fn the_frames_on_the_screen_are_read_first() {
        let (computer, board, mut wanted) = computer();
        let mut reader = board.see(|picture| Reader::new(computer.clone(), false, picture)).unwrap();
        wanted.shown = (17_000, 18_500);
        reader.step(&wanted, &board).unwrap();
        assert!(board.see(|p| p.total().sum(|what| matches!(what, Use::Owned(_)))).unwrap() > 0);
        while computer.0.lock().unwrap().read.is_empty() {
            reader.step(&wanted, &board).unwrap();
        }
        assert_eq!(computer.0.lock().unwrap().read[0], (17_000 / 512 * 512, 512));
        // It turns to something else at once.
        wanted.shown = (700, 800);
        reader.budget = Budget::new(WATCHED, Instant::now());
        let before = computer.0.lock().unwrap().read.len();
        while !computer.0.lock().unwrap().read[before..].contains(&(512, 512)) {
            reader.step(&wanted, &board).unwrap();
        }
        assert!(computer.0.lock().unwrap().read[before..].len() < 64, "before all others");
    }

    /// Of what a program gave back, only its frames are read again, those in a row
    /// together, and not their blocks. But the block says what a frame is used for that
    /// follows the first of its group.
    #[test]
    fn the_frames_that_were_given_back_are_read_again() {
        let (computer, board, _) = computer();
        let mut reader = board.see(|picture| Reader::new(computer.clone(), false, picture)).unwrap();
        computer.0.lock().unwrap().flags =
            BTreeMap::from([(4, KPF_SLAB), (699, KPF_LRU), (700, KPF_COMPOUND_TAIL), (1024, KPF_SLAB)]);
        reader.given_back = vec![3, 4, 700, 701, 1022, 1023, 1024];
        while reader.read_given_back(&board).unwrap() {}
        let read = computer.0.lock().unwrap().read.clone();
        assert_eq!(read, [(1024, 1), (1022, 2), (700, 2), (512, 512), (3, 2)]);
        let drawn: Vec<(Use, u64)> = board.see(|picture| picture.tally(0, 2048).iter().collect()).unwrap();
        assert_eq!(drawn, [(Use::NotRead, 2048 - 515), (Use::Free, 511), (Use::Files, 2), (Use::Kernel, 2)]);
    }

    #[test]
    fn the_thread_keeps_to_its_share() {
        let start = Instant::now();
        let mut budget = Budget::new(WATCHED, start);
        let (mut now, mut busy) = (start, Duration::ZERO);
        while now < start + Duration::from_secs(60) {
            let rest = budget.rest(now);
            now += rest;
            if rest.is_zero() {
                budget.spend(PIECE);
                now += PIECE;
                busy += PIECE;
            }
        }
        let share = (busy - WATCHED.credit).as_secs_f64() / 60.0;
        assert!((WATCHED.share - 0.001..WATCHED.share + 0.001).contains(&share), "{share}");
    }

    /// Of three that all want some time, each gets its part of it.
    #[test]
    fn no_tour_waits_for_the_others_to_be_through() {
        let (computer, board, mut wanted) = computer();
        wanted.shown = (0, 1024);
        let mut reader = board.see(|picture| Reader::new(computer, false, picture)).unwrap();
        for tour in &mut reader.tours {
            tour.had = 100.0;
        }
        // One of them had nothing to do for long, and does not catch up on it.
        reader.tours[SHOWN].had = 1.0;
        reader.step(&wanted, &board).unwrap();
        assert!(reader.tours[SHOWN].began.is_some() && reader.tours[LOOK].began.is_none());
        assert!(reader.tours[SHOWN].had < 2.0, "{}", reader.tours[SHOWN].had);
        reader.step(&wanted, &board).unwrap();
        assert!(reader.tours[LOOK].began.is_some(), "the next with the least");
        assert!(reader.tours[SHOWN].had >= 100.0);
    }
}
