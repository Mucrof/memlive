//! The RAM of the computer with a program in it whose pages are known: the squares
//! of the view add up to them, follow the program as it gives pages back, and end
//! with it. The amounts of everything else agree with /proc/meminfo. Without a
//! watched program, the pages are told apart by whose they are.
//!
//! The program is this test binary itself, run again with an environment
//! variable that makes it the target. Needs root, as the kernel tells nobody else
//! which page frame a page lies in; without it the test says that it skips and
//! passes.

mod common;

use std::collections::HashSet;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::FileExt;
use std::process::{ChildStdout, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{Pipeline, is_root, snapshot};
use mlv_core::computer::{Board, Memory, Picture, Use, Wanted, memory_of};
use mlv_core::pages::PAGE_SIZE;
use mlv_proc::computer::{ComputerReader, Whose, most_of};
use mlv_testkit::{Need, skip};

const CHILD: &str = "MLV_COMPUTER_TARGET";
/// Pages that the target writes to, that it only reads, and of the memory that it
/// has mapped twice.
const WRITTEN: u64 = 1000;
const READ: u64 = 50;
const TWICE: u64 = 64;
/// How many of the first it gives back.
const GIVEN_BACK: u64 = 400;

struct Reap(std::process::Child);

impl Drop for Reap {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// `pages` pages of new memory, or of the file `fd`.
fn map(pages: u64, flags: i32, fd: i32) -> *mut u8 {
    let access = libc::PROT_READ | libc::PROT_WRITE;
    // SAFETY: a new mapping, where the kernel finds room.
    let p = unsafe { libc::mmap(std::ptr::null_mut(), (pages * PAGE_SIZE) as usize, access, flags, fd, 0) };
    assert_ne!(p, libc::MAP_FAILED);
    p.cast()
}

/// The target, when run as one: prints where its memory is, gives a part back when
/// told to, and waits.
#[test]
fn computer_target() {
    if std::env::var_os(CHILD).is_none() {
        return;
    }
    let own = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS;
    let (written, read) = (map(WRITTEN, own, -1), map(READ, own, -1));
    // SAFETY: the name is a C string, and the call makes a new file.
    let fd = unsafe { libc::memfd_create(c"twice".as_ptr(), 0) };
    // SAFETY: `fd` is that file, which nothing else uses.
    assert_eq!(unsafe { libc::ftruncate(fd, (TWICE * PAGE_SIZE) as i64) }, 0);
    let twice = [map(TWICE, libc::MAP_SHARED, fd), map(TWICE, libc::MAP_SHARED, fd)];
    let touch = |p: *mut u8, pages: u64, write: bool| {
        for page in 0..pages {
            // SAFETY: inside the mapping that begins at `p`.
            unsafe {
                let at = p.add((page * PAGE_SIZE) as usize);
                if write { at.write_volatile(1) } else { assert_eq!(at.read_volatile(), 0) }
            }
        }
    };
    touch(written, WRITTEN, true);
    touch(read, READ, false);
    for p in twice {
        touch(p, TWICE, true);
    }
    println!("at {:#x} {:#x} {:#x} {:#x}", written as u64, read as u64, twice[0] as u64, twice[1] as u64);
    let mut line = String::new();
    std::io::stdin().read_line(&mut line).unwrap();
    // SAFETY: the first pages of the mapping, which nothing reads any more.
    let done = unsafe { libc::madvise(written.cast(), (GIVEN_BACK * PAGE_SIZE) as usize, libc::MADV_DONTNEED) };
    assert_eq!(done, 0);
    println!("done");
    std::io::stdin().read_line(&mut line).unwrap();
}

/// How this test binary runs as the target.
const AS_TARGET: [&str; 4] = ["--exact", "computer_target", "--nocapture", "--test-threads=1"];

/// Waits until a look that began now is over and all of the RAM was read, and
/// gives what `see` sees then.
fn look<R>(board: &Board, see: impl Fn(&Picture) -> R) -> R {
    let from = Instant::now();
    loop {
        assert_eq!(board.refused(), None);
        assert!(from.elapsed() < Duration::from_secs(60), "the picture is not done");
        std::thread::sleep(Duration::from_millis(20));
        let done = |p: &Picture| p.looked().is_some_and(|at| at > from) && p.share_read() == 1.0;
        if let Some(Some(seen)) = board.see(|picture| done(picture).then(|| see(picture))) {
            return seen;
        }
    }
}

/// The memory that `Rss:` counts in the mappings of `pid`, without those that no
/// scan reads, in pages.
fn rss(pid: u32) -> u64 {
    let smaps = std::fs::read_to_string(format!("/proc/{pid}/smaps")).unwrap();
    let mut counts = false;
    let mut kib = 0;
    for line in smaps.lines() {
        match line.strip_prefix("Rss:") {
            Some(rss) if counts => kib += rss.trim().trim_end_matches(" kB").parse::<u64>().unwrap(),
            Some(_) => {}
            // The line of a mapping begins with its addresses.
            None if line.split(' ').next().is_some_and(|word| word.contains('-')) => {
                counts = !["[vvar]", "[vvar_vclock]", "[vsyscall]"].iter().any(|name| line.ends_with(name));
            }
            None => {}
        }
    }
    kib * 1024 / PAGE_SIZE
}

fn meminfo(what: &str) -> u64 {
    let text = std::fs::read_to_string("/proc/meminfo").unwrap();
    let line = text.lines().find(|line| line.starts_with(&format!("{what}:"))).unwrap();
    line.split_whitespace().nth(1).unwrap().parse::<u64>().unwrap() * 1024
}

fn owned(picture: &Picture) -> u64 {
    picture.total().sum(|what| matches!(what, Use::Owned(_)))
}

/// What the target says after `want`.
fn says(out: &mut BufReader<ChildStdout>, want: &str) -> String {
    loop {
        let mut line = String::new();
        assert!(out.read_line(&mut line).unwrap() > 0, "the target said nothing");
        if let Some((_, rest)) = line.split_once(want) {
            return rest.trim().to_string();
        }
    }
}

/// Starts the target. Returns it with what it prints and where its memory is.
fn target() -> (Reap, BufReader<ChildStdout>, [u64; 4]) {
    let mut child = Command::new(std::env::current_exe().unwrap());
    child.args(AS_TARGET).env(CHILD, "1").stdin(Stdio::piped()).stdout(Stdio::piped());
    let mut child = Reap(child.spawn().expect("starting the target"));
    let mut out = BufReader::new(child.0.stdout.take().unwrap());
    let said = says(&mut out, "at 0x");
    let places = said.split(' ').map(|hex| u64::from_str_radix(hex.trim_start_matches("0x"), 16).unwrap());
    let places: Vec<u64> = places.collect();
    (child, out, places[..].try_into().unwrap())
}

/// The page frame that process `pid` has at `addr`.
fn frame(pid: u32, addr: u64) -> u64 {
    let mut word = [0; 8];
    let pagemap = std::fs::File::open(format!("/proc/{pid}/pagemap")).unwrap();
    pagemap.read_exact_at(&mut word, addr / PAGE_SIZE * 8).unwrap();
    let word = u64::from_ne_bytes(word);
    assert!(word >> 63 == 1, "{addr:#x} is not in RAM");
    word & ((1 << 55) - 1)
}

/// What /proc says that `pids` have of `what` together, in pages.
fn rollup(pids: &[u32], what: &[&str]) -> u64 {
    let texts = pids.iter().map(|pid| std::fs::read_to_string(format!("/proc/{pid}/smaps_rollup")).unwrap());
    let texts: Vec<String> = texts.collect();
    let lines = texts.iter().flat_map(|text| text.lines()).filter_map(|line| line.split_once(':'));
    let kib = lines.filter(|(name, _)| what.contains(name));
    kib.map(|(_, kib)| kib.trim().trim_end_matches(" kB").parse::<u64>().unwrap()).sum::<u64>() * 1024 / PAGE_SIZE
}

/// Two processes of one program have one color, and what they have that no other
/// program has is theirs. A library is nobody's own.
#[test]
fn the_programs_of_the_computer_are_told_apart() {
    if !is_root() {
        return skip(Need::Root, "the kernel tells only root which page frame a page lies in");
    }
    let targets = [target(), target()];
    // This test runs the same program.
    let pids = [targets[0].0.0.id(), targets[1].0.0.id(), std::process::id()];
    let board = Arc::new(Board::default());
    let began = Instant::now();
    let reader = ComputerReader::spawn(Whose::All, board.clone());
    board.show(Wanted { shown: (0, u64::MAX), memory: Arc::default() });

    let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
    let library = maps.lines().find(|line| line.contains("/libc.so") && line.contains("r-xp")).expect("no libc");
    let library = u64::from_str_radix(library.split('-').next().unwrap(), 16).unwrap();
    // SAFETY: the first byte of the library's code, which is readable.
    unsafe { std::ptr::read_volatile(library as *const u8) };
    // The library is shown as that of several from the second look on, too.
    for _ in 0..2 {
        look(&board, |picture| {
            let program = picture.programs.iter().find(|program| program.processes.contains(&pids[0])).unwrap();
            assert!(program.name.starts_with("computer-"), "{program:?}");
            assert!(pids.iter().all(|pid| program.processes.contains(pid)), "{program:?}");
            let at = |frame| picture.tally(frame, frame + 1).iter().map(|(what, _)| what).collect::<Vec<Use>>();
            for (child, _, [written, _, twice, _]) in &targets {
                for page in 0..TWICE {
                    for start in [written, twice] {
                        let frame = frame(child.0.id(), start + page * PAGE_SIZE);
                        assert_eq!(at(frame), [Use::Owned(program.owner)], "page {page} at {start:#x}");
                    }
                }
            }
            assert_eq!(at(frame(pids[2], library)), [Use::Several], "the code of the C library");
            // Those of its pages count that no other program has: more than those that one
            // process has alone, and no more than the kernel divides among them.
            let here = picture.total().sum(|what| what == Use::Owned(program.owner));
            let (alone, divided) = (rollup(&pids, &["Private_Clean", "Private_Dirty"]), rollup(&pids, &["Pss"]));
            println!("{here} pages; {alone} private and {divided} PSS in smaps_rollup");
            // This process goes on meanwhile, and so does its picture's memory.
            assert!(here + 500 > alone && here < divided + 500, "{here} {alone} {divided}");
        });
    }
    let limit = Duration::from_secs(5);
    for (child, _, [written, ..]) in &targets {
        let frame = frame(child.0.id(), *written);
        assert_eq!(most_of(&pids, frame, frame + 1, limit), Some(child.0.id()));
    }
    assert_eq!(most_of(&pids, 0, 1, limit), None, "no program has the first page of the RAM");

    // One of them ends, and gives its memory back.
    let pages = |picture: &Picture| {
        let program = picture.programs.iter().find(|program| program.processes.contains(&pids[2])).unwrap();
        (program.processes.len(), picture.total().sum(|what| what == Use::Owned(program.owner)))
    };
    let before = look(&board, pages);
    let [first, _second] = targets;
    drop(first);
    let after = look(&board, pages);
    assert_eq!((before.0, after.0), (3, 2));
    assert!(after.1 + WRITTEN < before.1, "{before:?} {after:?}");
    // It may take a little more than with a watched program, and at first twice as much.
    let (elapsed, busy) = (began.elapsed().as_secs_f64(), busy("mlv-computer").as_secs_f64());
    println!("{busy:.3} s of processor time in {elapsed:.1} s");
    assert!(busy < 0.65 + 0.06 * elapsed, "{busy} s in {elapsed} s");
    board.close();
    drop(reader);
}

#[test]
fn the_squares_add_up_to_the_pages_of_the_program() {
    if !is_root() {
        return skip(Need::Root, "the kernel tells only root which page frame a page lies in");
    }
    let (mut child, mut out, [written, read, first, second]) = target();
    let pid = child.0.id();

    let mut p = Pipeline::new();
    p.feed(vec![snapshot(pid)], true);
    let memory: Arc<[Memory]> = memory_of(&p.model);
    let board = Arc::new(Board::default());
    let began = Instant::now();
    let reader = ComputerReader::spawn(Whose::Watched(pid, None), board.clone());
    board.show(Wanted { shown: (0, u64::MAX), memory });

    let pages = |picture: &Picture, start: u64, pages: u64| {
        let found = picture.pages().within(start, start + pages * PAGE_SIZE);
        found.map(|page| picture.ram().frame_at(page.index)).collect::<Vec<u64>>()
    };
    look(&board, |picture| {
        assert_eq!(pages(picture, written, WRITTEN).len() as u64, WRITTEN);
        assert_eq!(pages(picture, read, READ).len(), 0, "the page of zeros stands for them");
        let twice = pages(picture, first, TWICE);
        assert_eq!(twice.len() as u64, TWICE);
        assert_eq!(twice, pages(picture, second, TWICE), "the same page frames");
        assert_eq!(picture.pages().len() as u64, rss(pid), "all that the program has in RAM");
        // Each page frame counts once, and so it does square by square.
        let frames: HashSet<usize> = picture.pages().iter().map(|page| page.index).collect();
        assert_eq!(owned(picture), frames.len() as u64);
        let end = picture.ram().spans().last().unwrap().end;
        let squares = (0..end).step_by(3000).map(|first| picture.tally(first, first + 3000));
        assert_eq!(squares.map(|t| t.sum(|what| matches!(what, Use::Owned(_)))).sum::<u64>(), frames.len() as u64);
        for page in picture.pages().iter().filter(|page| page.addr >= written && page.addr < written + PAGE_SIZE) {
            let frame = picture.ram().frame_at(page.index);
            assert_eq!(picture.pages_on(frame, frame + 1).collect::<Vec<_>>(), [page]);
        }
    });

    // Other programs go on meanwhile, so the amounts are only about the same.
    let total = meminfo("MemTotal");
    let (free, files, anonymous) =
        (meminfo("MemFree"), meminfo("Cached") + meminfo("Buffers") - meminfo("Shmem"), meminfo("AnonPages"));
    look(&board, |picture| {
        assert!(picture.ram().frames() * PAGE_SIZE >= total, "all of the RAM");
        let bytes = |what: &dyn Fn(Use) -> bool| picture.total().sum(what) * PAGE_SIZE;
        for (name, here, there) in [
            ("free", bytes(&|what| what == Use::Free), free),
            ("files", bytes(&|what| what == Use::Files), files),
            ("programs", bytes(&|what| matches!(what, Use::Programs | Use::Owned(_))), anonymous),
        ] {
            println!("{name}: {} MiB, and {} MiB in /proc/meminfo", here >> 20, there >> 20);
            assert!(here.abs_diff(there) < total / 10, "{name}: {here} here, {there} in /proc/meminfo");
        }
    });

    let before = look(&board, owned);
    writeln!(child.0.stdin.as_mut().unwrap()).unwrap();
    says(&mut out, "done");
    look(&board, |picture| {
        assert_eq!(pages(picture, written, WRITTEN).len() as u64, WRITTEN - GIVEN_BACK);
        // It may have taken a few for its own output.
        assert!((before - owned(picture)).abs_diff(GIVEN_BACK) < 20, "{before} {}", owned(picture));
    });

    drop(child);
    look(&board, |picture| assert_eq!((picture.ended(), owned(picture)), (true, 0)));

    // It kept to its share of a processor, but for what it may take at first.
    let (elapsed, busy) = (began.elapsed().as_secs_f64(), busy("mlv-computer").as_secs_f64());
    println!("{busy:.3} s of processor time in {elapsed:.1} s");
    assert!(busy < 0.35 + 0.04 * elapsed, "{busy} s in {elapsed} s");
    board.close();
    drop(reader);
}

/// The time that the thread of this process with this name ran so far.
fn busy(name: &str) -> Duration {
    let mut threads = std::fs::read_dir("/proc/self/task").unwrap().map(|task| task.unwrap().path());
    let thread = threads.find(|task| std::fs::read_to_string(task.join("comm")).is_ok_and(|n| n.trim() == name));
    let schedstat = std::fs::read_to_string(thread.expect("no such thread").join("schedstat")).unwrap();
    Duration::from_nanos(schedstat.split(' ').next().unwrap().parse().unwrap())
}
