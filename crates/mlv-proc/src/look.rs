//! One look at a process, for `memlive show`: its mappings, which of their
//! pages are in RAM, and the kernel's figures, each read once.
//!
//! The process runs on meanwhile: nothing is loaded into it and none of its
//! threads is stopped. A thread that wants to change the mappings waits while
//! the kernel walks them, for a few milliseconds at most, as it does while a
//! session's collectors read them.
//!
//! # What belongs together
//!
//! The mappings, the pages and the figures are read one after the other. In
//! between, the process can end, and its ID can go to another one, or it can
//! execute another program, which gets memory of its own. So what was read
//! counts only if the process still runs once all is read, and still uses the
//! memory that the page map was opened on, which is the first thing done.

use std::io;
use std::time::{Duration, Instant};

use anyhow::anyhow;
use mlv_core::pages::{PAGE_SIZE, PageRun};
use mlv_core::{Body, Event, Source, Vma, VmaSnapshot};

use crate::clock::monotonic_ns;
use crate::pagemap::{Method, PageScanner};
use crate::parse::{Status, parse_maps, parse_status};
use crate::residency::{SharedMaps, scan_pieces};
use crate::target::{self, Pin, TargetInfo};

/// How long the pages may take where the kernel has no quick way to tell them.
/// Reading the page map takes 8 bytes for each page of a mapping, also where the
/// program only reserved addresses, and programs reserve terabytes. The pages
/// not read by then are not known.
const SLOW_READING: Duration = Duration::from_secs(1);

/// How much of a mapping is read at a time then: what one read of the page map
/// covers.
const SLOW_PART: u64 = 256 << 20;

/// How many times a process is looked at while it executes one program after
/// another.
const LOOKS: usize = 5;

/// What was found.
#[derive(Debug)]
pub struct Look {
    pub info: TargetInfo,
    /// How long ago the process started, if the kernel tells.
    pub runs_for: Option<Duration>,
    /// Bytes in the huge pages that the program asked for by themselves
    /// (hugetlbfs). The kernel leaves them out of its figure for the memory in RAM.
    pub hugetlb: u64,
    pub pages: Pages,
    /// The mappings, the pages and the figures, for a model to apply.
    pub events: Vec<Event>,
}

/// What is known of the pages.
#[derive(Debug)]
pub enum Pages {
    /// All of them. Those in RAM add up to what the process has there.
    Known,
    /// All of them, as the page map tells when it is read, on an older kernel. It does
    /// not tell apart a page in RAM and one that the program only ever read, which
    /// takes none.
    Roughly,
    /// Only those of some mappings, or none at all, for this reason.
    Part(anyhow::Error),
}

/// Why a process cannot be shown. The caller knows best what can be done about it.
#[derive(Debug)]
pub enum Refused {
    /// No process has the ID.
    Nobody,
    /// The ID is a thread's, of this process.
    ThreadOf(u32),
    /// It runs in the kernel and has no memory of its own. Its name.
    KernelThread(String),
    /// The kernel does not let this user look at its memory.
    NotAllowed {
        name: String,
        /// It runs as another user. If not, it keeps its memory from its own user
        /// too, as a program that holds secrets can.
        of_another: bool,
    },
    /// It ended, before memlive looked or meanwhile. Its name.
    Ended(String),
    Failed(anyhow::Error),
}

impl From<anyhow::Error> for Refused {
    fn from(e: anyhow::Error) -> Refused {
        Refused::Failed(e)
    }
}

/// Looks at process `pid` once.
pub fn look(pid: u32) -> Result<Look, Refused> {
    target::check_page_size()?;
    let pin = match Pin::new(pid) {
        Ok(pin) => pin,
        // It is the ID of a thread, or of nobody.
        Err(_) => {
            return Err(match status_of(pid) {
                Ok(status) if status.tgid != pid && status.tgid != 0 => Refused::ThreadOf(status.tgid),
                _ => Refused::Nobody,
            });
        }
    };
    let mut name = target::read_name(pid).to_string();
    for _ in 0..LOOKS {
        // Whoever may not see the process may not read this either.
        let status = match status_of(pid) {
            Ok(status) => status,
            Err(_) if pin.ended() => return Err(Refused::Ended(name)),
            Err(_) => return Err(not_allowed(pid, name)),
        };
        // A pin by the time of the start holds a thread too.
        if status.tgid != pid && status.tgid != 0 {
            return Err(Refused::ThreadOf(status.tgid));
        }
        name = status.name;
        if target::is_kernel_thread(pid) {
            return Err(Refused::KernelThread(name));
        }
        let found = look_at(pid, &name);
        // Its files are root's once it has let go of its memory, so this comes
        // before a refusal.
        if pin.ended() || !target::has_memory(pid) {
            return Err(Refused::Ended(name));
        }
        if let Some(look) = found? {
            return Ok(look);
        }
    }
    Err(anyhow!("process {pid} ({name}) executes one program after another, faster than memlive can look at it").into())
}

fn status_of(pid: u32) -> io::Result<Status> {
    target::read_text(format!("/proc/{pid}/status")).map(|text| parse_status(&text))
}

fn not_allowed(pid: u32, name: String) -> Refused {
    use std::os::unix::fs::MetadataExt;
    // The directory is the user's that the process runs as, whatever that user may
    // read in it.
    let owner = std::fs::metadata(format!("/proc/{pid}")).map(|dir| dir.uid());
    // SAFETY: a plain system call, which cannot fail.
    let own = unsafe { libc::geteuid() };
    Refused::NotAllowed { name, of_another: owner.map_or(true, |owner| owner != own) }
}

/// What process `pid`, called `name`, has in memory now. `None` if it let go of
/// this memory before all was read.
fn look_at(pid: u32, name: &str) -> Result<Option<Look>, Refused> {
    let denied = |e: &io::Error| e.kind() == io::ErrorKind::PermissionDenied;
    let let_go = |e: &io::Error| e.raw_os_error() == Some(libc::ESRCH);
    // First of all: it stays with the memory that it was opened on, and tells at
    // the end whether the program still uses that.
    let mut scanner = match PageScanner::open(pid) {
        Err(e) if e.downcast_ref().is_some_and(denied) => return Err(not_allowed(pid, name.into())),
        Err(e) if e.downcast_ref().is_some_and(let_go) => return Ok(None),
        opened => opened,
    };
    wait_until_loaded(pid);
    let started_ns = monotonic_ns();
    let text = match target::read_maps_text(pid) {
        Ok(text) => text,
        Err(e) if denied(&e) => return Err(not_allowed(pid, name.into())),
        Err(e) if let_go(&e) || e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(anyhow!(e).context(format!("cannot read /proc/{pid}/maps")).into()),
    };
    if text.trim().is_empty() {
        return Ok(None);
    }
    let vmas = parse_maps(&text)?;
    let ts = monotonic_ns();
    let (found, pages) = match &mut scanner {
        Ok(scanner) => pages_of(scanner, &vmas, SLOW_READING),
        Err(e) => (Vec::new(), Pages::Part(anyhow!("{e:#}"))),
    };
    // Without a line for its memory, the process has none any more.
    let Ok(status) = target::read_memory_status(pid) else { return Ok(None) };
    let info = TargetInfo { pid, name: name.into(), cmdline: target::read_cmdline(pid), exe: target::read_exe(pid) };
    let runs_for = target::runs_for(pid);
    if scanner.is_ok_and(|scanner| !scanner.in_use()) {
        return Ok(None);
    }
    let snapshot = VmaSnapshot { vmas, started_ns, calls: Vec::new() };
    let mut events = vec![Event::new(ts, Source::ProcPoll, Body::VmaSync(Box::new(snapshot)))];
    let event = |(start, end, runs)| Event::new(ts, Source::PageScan, Body::PageRuns { start, end, runs });
    events.extend(found.into_iter().map(event));
    events.push(Event::new(ts, Source::ProcPoll, Body::Counters(Box::new(status.counters))));
    Ok(Some(Look { info, runs_for, hugetlb: status.hugetlb, pages, events }))
}

/// Waits while the kernel loads the program that process `pid` executes just now, but
/// not for ever: the process has only some of the program's mappings until then.
fn wait_until_loaded(pid: u32) {
    let until = Instant::now() + Duration::from_secs(2);
    while target::at_start(pid).loading && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// A range that was looked at, and its pages.
type Found = (u64, u64, Vec<PageRun>);

/// The pages of `vmas`, and how much is known by them. Where the page map has to be
/// read, that takes no longer than `limit`, and the ranges it did not get to are
/// left out.
fn pages_of(scanner: &mut PageScanner, vmas: &[Vma], limit: Duration) -> (Vec<Found>, Pages) {
    let maps = SharedMaps::default();
    maps.publish(vmas);
    let pieces = maps.pieces(scanner.method());
    let (pieces, until, mut pages) = match scanner.method() {
        Method::Scan => (pieces.to_vec(), None, Pages::Known),
        Method::Read => (small_first(&pieces), Some(Instant::now() + limit), Pages::Roughly),
    };
    let mut found = Vec::with_capacity(pieces.len());
    for (start, end) in pieces {
        if until.is_some_and(|until| Instant::now() >= until) {
            pages = Pages::Part(anyhow!("this kernel tells it only page by page, which takes too long here"));
            break;
        }
        let mut runs = Vec::new();
        match scan_pieces(scanner, &[(start, end)], start, end, &mut runs) {
            Ok(()) => found.push((start, end, runs)),
            // What it found until then may lack pages.
            Err(e) => pages = Pages::Part(anyhow!(e).context("cannot read the page map")),
        }
    }
    (found, pages)
}

/// The mappings `mappings`, the smallest first, in parts that one read of the
/// page map covers. What is reserved and hardly used is large, so it comes last.
fn small_first(mappings: &[(u64, u64)]) -> Vec<(u64, u64)> {
    const { assert!(SLOW_PART.is_multiple_of(PAGE_SIZE)) };
    let mut mappings = mappings.to_vec();
    mappings.sort_by_key(|(start, end)| end - start);
    let parts = |(start, end): (u64, u64)| {
        let starts = std::iter::successors(Some(start), |at| at.checked_add(SLOW_PART));
        starts.take_while(move |at| *at < end).map(move |at| (at, end.min(at.saturating_add(SLOW_PART))))
    };
    mappings.into_iter().flat_map(parts).collect()
}

#[cfg(test)]
mod tests {
    use std::process::{Child, Command, Stdio};

    use mlv_core::Model;

    use super::*;

    /// A program that ends with the test.
    struct Running(Child);

    impl Running {
        fn start(command: &str, args: &[&str]) -> Running {
            let mut command = Command::new(command);
            Running(command.args(args).stdin(Stdio::null()).stdout(Stdio::null()).spawn().unwrap())
        }

        fn pid(&self) -> u32 {
            self.0.id()
        }
    }

    impl Drop for Running {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn wait_until(what: &str, mut is: impl FnMut() -> bool) {
        let until = Instant::now() + Duration::from_secs(10);
        while !is() {
            assert!(Instant::now() < until, "not within 10 s: {what}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// `sleep`, once it sleeps: from then on its memory stays as it is.
    fn asleep() -> Running {
        let sleep = Running::start("sleep", &["1000"]);
        let state = |pid| target::read_status(pid).map(|status| (status.name, status.state));
        wait_until("sleep sleeps", || state(sleep.pid()).is_ok_and(|(name, state)| name == "sleep" && state == 'S'));
        sleep
    }

    fn model(look: Look) -> Model {
        let mut model = Model::default();
        look.events.into_iter().for_each(|event| model.apply(event));
        model
    }

    fn in_ram(model: &Model) -> u64 {
        model.residency().resident_bytes(0, u64::MAX)
    }

    /// The mappings are those of /proc, and the pages in RAM add up to what the
    /// kernel counts, to the byte.
    #[test]
    fn a_look_tells_what_the_kernel_does() {
        let sleep = asleep();
        let looked = look(sleep.pid()).unwrap();
        assert_eq!((looked.info.name.as_str(), looked.info.cmdline.as_str()), ("sleep", "sleep 1000"));
        assert!(matches!(looked.pages, Pages::Known | Pages::Roughly), "{:?}", looked.pages);
        let runs_for = looked.runs_for.expect("the kernel tells when a process started");
        assert!(runs_for < Duration::from_secs(60), "{runs_for:?}");
        let model = model(looked);
        let maps = std::fs::read_to_string(format!("/proc/{}/maps", sleep.pid())).unwrap();
        assert_eq!(model.vma_count(), maps.lines().count());
        let rollup = std::fs::read_to_string(format!("/proc/{}/smaps_rollup", sleep.pid())).unwrap();
        let rss = rollup.lines().find_map(|line| line.strip_prefix("Rss:")?.trim().strip_suffix(" kB")).unwrap();
        assert_eq!(in_ram(&model), rss.parse::<u64>().unwrap() * 1024);
        assert_eq!(model.counters().threads, 1);
    }

    #[test]
    fn a_process_without_memory_to_show_is_refused() {
        assert!(matches!(look(u32::MAX / 2), Err(Refused::Nobody)));
        let (told, id) = std::sync::mpsc::channel();
        let (stop, stopped) = std::sync::mpsc::channel::<()>();
        let thread = std::thread::spawn(move || {
            // SAFETY: a plain system call.
            told.send(unsafe { libc::gettid() } as u32).unwrap();
            let _ = stopped.recv();
        });
        assert!(matches!(look(id.recv().unwrap()), Err(Refused::ThreadOf(pid)) if pid == std::process::id()));
        drop(stop);
        thread.join().unwrap();
        // Not waited for, it stays as a zombie.
        let ended = Running::start("true", &[]);
        wait_until("true has ended", || !target::is_alive(ended.pid()));
        assert!(matches!(look(ended.pid()), Err(Refused::Ended(name)) if name == "true"));
        let all = std::fs::read_dir("/proc").unwrap().flatten();
        let mut all = all.filter_map(|entry| entry.file_name().to_str()?.parse().ok());
        match all.find(|&pid| target::is_kernel_thread(pid)) {
            Some(thread) => assert!(matches!(look(thread), Err(Refused::KernelThread(_)))),
            None => mlv_testkit::skip_part(mlv_testkit::Need::System, "no kernel thread is seen here"),
        }
    }

    /// Each look at a program that executes itself over and over is one at the
    /// memory of one run: with pages in RAM, which the memory before has none of any
    /// more, and the memory after none that the mappings of the one before cover. And
    /// with all mappings of the program: the kernel makes the vdso's last.
    #[test]
    fn a_look_is_at_the_memory_of_one_program() {
        let dir = std::env::temp_dir().join(format!("mlv-look-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let script = dir.join("again");
        std::fs::write(&script, "exec sh \"$0\"\n").unwrap();
        let again = Running::start("sh", &[script.to_str().unwrap()]);
        let mut seen = 0;
        for _ in 0..300 {
            match look(again.pid()) {
                Ok(looked) => {
                    let model = model(looked);
                    let named = |name| model.vmas().find(|vma| vma.name.as_deref() == Some(name)).expect(name);
                    let (stack, _) = (named("[stack]"), named("[vdso]"));
                    assert!(model.residency().resident_bytes(stack.start, stack.end) > 0, "no page of the stack");
                    seen += 1;
                }
                Err(Refused::Failed(_)) => {}
                Err(refused) => panic!("{refused:?}"),
            }
        }
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(seen > 0, "not one look");
    }

    /// Where the page map has to be read, it says the same, or as much as there is
    /// time for.
    #[test]
    fn reading_the_page_map_ends_in_time() {
        let sleep = asleep();
        let vmas = parse_maps(&target::read_maps_text(sleep.pid()).unwrap()).unwrap();
        let mut scanner = PageScanner::open(sleep.pid()).unwrap();
        let mut pages = |method, limit| {
            scanner.set_method(method);
            let present = |run: &PageRun| run.flags.has(mlv_core::pages::PageFlags::PRESENT);
            let (found, pages) = pages_of(&mut scanner, &vmas, limit);
            let runs = found.iter().flat_map(|(_, _, runs)| runs).filter(|run| present(run));
            (runs.map(|run| run.end - run.start).sum::<u64>(), matches!(pages, Pages::Part(_)))
        };
        let (quick, part) = pages(scanner_method(), Duration::from_secs(10));
        assert!(quick > 0 && !part);
        assert_eq!(pages(Method::Read, Duration::from_secs(10)), (quick, false));
        assert_eq!(pages(Method::Read, Duration::ZERO), (0, true));
    }

    fn scanner_method() -> Method {
        PageScanner::open(std::process::id()).unwrap().method()
    }

    #[test]
    fn small_mappings_are_read_first() {
        let (large, small) = ((1 << 40, (1 << 40) + 2 * SLOW_PART + PAGE_SIZE), (1 << 45, (1 << 45) + PAGE_SIZE));
        let parts = [
            small,
            (large.0, large.0 + SLOW_PART),
            (large.0 + SLOW_PART, large.0 + 2 * SLOW_PART),
            (large.0 + 2 * SLOW_PART, large.1),
        ];
        assert_eq!(small_first(&[large, small]), parts);
    }
}
