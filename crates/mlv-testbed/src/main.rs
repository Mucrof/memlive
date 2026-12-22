//! Target programs whose behaviour is known in advance, for testing memlive
//! against reality.
//!
//! `mlv-testbed mmap-storm THREADS SECONDS` runs THREADS threads that, for
//! SECONDS seconds, map, unmap, split, re-protect, resize, move and discard
//! anonymous memory as fast as they can, while short-lived threads come and
//! go (which makes glibc reuse cached thread stacks). The kernel hands out
//! the addresses one thread released to the next thread that asks, so the
//! races between threads happen constantly. Then everything stops, the program
//! prints how many of each call succeeded (`calls mmap N munmap N mprotect N
//! mremap N madvise N`), then `quiet`, on stdout, and sleeps until it is
//! killed, leaving its mappings in place for comparison with `/proc/<pid>/maps`.
//! With a third argument `until-told`, the storm goes on after SECONDS until
//! a line comes on its input or the input ends: the test that reads it stops
//! it once it has seen enough of it, which takes longer on a loaded machine.
//!
//! `mlv-testbed alloc-threads THREADS ROUNDS [realloc]` runs THREADS threads
//! that each allocate a 64-byte block with malloc and free it at once, ROUNDS
//! times, all at the same time, to test how memlive counts the allocation calls
//! it loses. With `realloc` they allocate with realloc of a null pointer, which
//! glibc's realloc passes on to malloc. Each block is freed by the thread that allocated it, before its next
//! one. The threads are started one at a time, and start allocating together.
//! Then the program prints `allocs N` (the calls made) and `done`, waits for a
//! line on its input, and ends without its threads ending first, so that glibc
//! does not free their caches' blocks on the way out.
//!
//! `mlv-testbed pauses` makes calls after pauses, to test how soon memlive's
//! readers wake for the first record after a while without any. It prints
//! `ready` and waits for a line on its input. A call allocates a block of
//! `PAUSES_BLOCK` bytes and frees it, then maps `PAUSES_PAGES` pages and
//! unmaps them. After a second, it makes one call (`lone T`); after another,
//! it writes to a page it mapped at its start and never touched, which
//! changes its resident memory and nothing else (`touched T`); then it makes
//! bursts of 1 to 64 calls, with pauses of 0 to 200 ms between them (`burst
//! T`), each line printed after what it says, T the monotonic clock in
//! nanoseconds just before. Then it prints `done` and waits for its input to
//! end.
//!
//! `mlv-testbed long-calls MIB SECONDS` makes system calls that take long, to
//! test comparisons with `/proc/<pid>/maps` made while they run. For SECONDS
//! seconds its main thread maps MIB MiB that the kernel fills at once
//! (`MAP_POPULATE`), makes them read-only, enlarges them, unmaps a quarter in
//! their middle and then the rest, and grows the heap by half of MIB MiB,
//! writes them and shrinks it again. In every other round, another thread
//! maps and unmaps 4 pages over and over: its calls wait for the first
//! thread's, and who reads `/proc/<pid>/maps` then waits for both. Then it
//! prints `quiet` and sleeps until it is killed.
//!
//! `mlv-testbed shm ROUNDS [locked]` attaches and detaches System V shared
//! memory, to test how memlive traces it. It attaches a segment of 4 pages and
//! 100 bytes, prints `ready` and waits for a line on its input; then it
//! detaches that segment. In each round it makes a segment (of 4 pages and
//! 100 bytes, 16 or 256 pages, in turn), attaches it twice, the second time
//! read-only, and writes the first. It makes the first page of the first
//! attach read-only, unmaps its second page and maps anonymous memory there,
//! and detaches it, which leaves that memory mapped; it unmaps that too. Then
//! it attaches the segment over the read-only attach (`SHM_REMAP`), detaches
//! that, and removes the segment. Rounds are 5 ms apart. Then it attaches a
//! segment of 8 pages, which it keeps, prints `attached N detached M` (the
//! attaches and detaches it made) and `quiet`, and sleeps until it is killed.
//! With `locked`, it first locks its memory, now and to come (`mlockall`,
//! which needs root or a high enough `RLIMIT_MEMLOCK`), so that the kernel
//! fills each segment as it attaches it; and each round ends with a segment
//! of 32 MiB attached and detached, calls that take tens of milliseconds.
//!
//! `mlv-testbed kernel-mapping` has the kernel map memory for it on its own
//! account, by none of the calls that map memory: the ring of an asynchronous
//! I/O context (`io_setup`). It prints `ready`, waits for a line on its input,
//! makes the context and prints `mapped N`, the bytes mapped, 0 where the kernel
//! has no such call. Then it waits for its input to end.

use std::io::{BufRead, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

const PAGE: usize = 4096;

/// A small xorshift generator; no dependencies needed.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

struct Region {
    addr: usize,
    len: usize,
}

/// Calls that succeeded, by kind: mmap, munmap, mprotect, mremap, madvise.
#[derive(Default)]
struct Calls([AtomicU64; 5]);

impl Calls {
    fn count(&self, kind: usize, ok: bool) {
        if ok {
            self.0[kind].fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn mmap(len: usize, prot: i32) -> Option<Region> {
    // SAFETY: an anonymous private mapping; no existing memory is touched.
    let p = unsafe { libc::mmap(std::ptr::null_mut(), len, prot, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0) };
    (p != libc::MAP_FAILED).then_some(Region { addr: p as usize, len })
}

/// One thread's work: keeps up to 32 regions of its own and changes them.
fn storm(seed: u64, stop: &AtomicBool, ops: &AtomicU64, calls: &Calls, allowed: &[u64]) {
    let mut rng = Rng(seed | 1);
    let mut regions: Vec<Region> = Vec::new();
    while !stop.load(Ordering::Relaxed) {
        let op = rng.below(10);
        if !allowed.contains(&op) {
            continue;
        }
        // SAFETY (all calls below): every address range belongs to a region
        // this thread mapped and still owns, and is page aligned.
        match op {
            0..=2 if regions.len() < 32 => {
                let len = (1 + rng.below(64) as usize) * PAGE;
                let prot = match rng.below(4) {
                    0 => libc::PROT_NONE,
                    1 => libc::PROT_READ,
                    _ => libc::PROT_READ | libc::PROT_WRITE,
                };
                let region = mmap(len, prot);
                calls.count(0, region.is_some());
                if let Some(r) = region {
                    if prot & libc::PROT_WRITE != 0 {
                        unsafe { std::ptr::write_volatile(r.addr as *mut u8, 1) };
                    }
                    regions.push(r);
                }
            }
            3 if !regions.is_empty() => {
                let r = regions.swap_remove(rng.below(regions.len() as u64) as usize);
                calls.count(1, unsafe { libc::munmap(r.addr as *mut _, r.len) } == 0);
            }
            4 if !regions.is_empty() => {
                // Unmap a page in the middle: the mapping splits in two.
                let i = rng.below(regions.len() as u64) as usize;
                let pages = regions[i].len / PAGE;
                if pages >= 3 {
                    let r = regions.swap_remove(i);
                    let cut = 1 + rng.below(pages as u64 - 2) as usize;
                    calls.count(1, unsafe { libc::munmap((r.addr + cut * PAGE) as *mut _, PAGE) } == 0);
                    regions.push(Region { addr: r.addr, len: cut * PAGE });
                    regions.push(Region { addr: r.addr + (cut + 1) * PAGE, len: r.len - (cut + 1) * PAGE });
                }
            }
            5 if !regions.is_empty() => {
                let r = &regions[rng.below(regions.len() as u64) as usize];
                let pages = r.len / PAGE;
                let first = rng.below(pages as u64) as usize;
                let n = 1 + rng.below((pages - first) as u64) as usize;
                let prot =
                    [libc::PROT_NONE, libc::PROT_READ, libc::PROT_READ | libc::PROT_WRITE][rng.below(3) as usize];
                calls.count(2, unsafe { libc::mprotect((r.addr + first * PAGE) as *mut _, n * PAGE, prot) } == 0);
            }
            6 if !regions.is_empty() => {
                // Resize, allowing the kernel to move the mapping.
                let i = rng.below(regions.len() as u64) as usize;
                let new_len = (1 + rng.below(96) as usize) * PAGE;
                let r = &mut regions[i];
                let p = unsafe { libc::mremap(r.addr as *mut _, r.len, new_len, libc::MREMAP_MAYMOVE) };
                calls.count(3, p != libc::MAP_FAILED);
                if p != libc::MAP_FAILED {
                    r.addr = p as usize;
                    r.len = new_len;
                }
            }
            7 if !regions.is_empty() => {
                let r = &regions[rng.below(regions.len() as u64) as usize];
                calls.count(4, unsafe { libc::madvise(r.addr as *mut _, r.len, libc::MADV_DONTNEED) } == 0);
            }
            _ => {}
        }
        ops.fetch_add(1, Ordering::Relaxed);
    }
    // The regions stay mapped: the comparison with /proc needs them.
    std::mem::forget(regions);
}

fn mmap_storm(threads: usize, seconds: f64, until_told: bool) {
    // MLV_STORM_OPS restricts the operations, by number (for example "0123"
    // for map and unmap only), to narrow down a problem.
    let allowed: Arc<Vec<u64>> = Arc::new(match std::env::var("MLV_STORM_OPS") {
        Ok(s) => s.chars().filter_map(|c| c.to_digit(10)).map(u64::from).collect(),
        Err(_) => (0..10).collect(),
    });
    let stop = Arc::new(AtomicBool::new(false));
    let ops = Arc::new(AtomicU64::new(0));
    let calls = Arc::new(Calls::default());
    let workers: Vec<_> = (0..threads)
        .map(|i| {
            let (stop, ops, calls, allowed) = (stop.clone(), ops.clone(), calls.clone(), allowed.clone());
            thread::Builder::new()
                .name(format!("storm-{i}"))
                .spawn(move || storm(0x9e37_79b9 * (i as u64 + 1), &stop, &ops, &calls, &allowed))
                .expect("spawning a worker")
        })
        .collect();
    // Thread churn: glibc caches the stacks of exited threads and gives
    // them to new ones.
    let deadline = Instant::now() + Duration::from_secs_f64(seconds);
    let told = Arc::new(AtomicBool::new(!until_told));
    if until_told {
        let told = told.clone();
        thread::spawn(move || {
            let _ = std::io::stdin().read_line(&mut String::new());
            told.store(true, Ordering::Relaxed);
        });
    }
    let mut churned = 0;
    while Instant::now() < deadline || !told.load(Ordering::Relaxed) {
        let t =
            thread::Builder::new().name(format!("brief-{churned}")).spawn(|| thread::sleep(Duration::from_millis(5)));
        if let Ok(t) = t {
            let _ = t.join();
            churned += 1;
        }
        thread::sleep(Duration::from_millis(20));
    }
    stop.store(true, Ordering::Relaxed);
    for w in workers {
        let _ = w.join();
    }
    eprintln!("{} operations, {churned} short-lived threads", ops.load(Ordering::Relaxed));
    let n = |i: usize| calls.0[i].load(Ordering::Relaxed);
    println!("calls mmap {} munmap {} mprotect {} mremap {} madvise {}", n(0), n(1), n(2), n(3), n(4));
    println!("quiet");
    let _ = std::io::stdout().flush();
    loop {
        thread::sleep(Duration::from_secs(3600));
    }
}

/// See the crate's documentation.
fn alloc_threads(threads: usize, rounds: u64, realloc: bool) {
    let finished = Arc::new(AtomicU64::new(0));
    let ready = Arc::new(AtomicU64::new(0));
    let start = Arc::new(std::sync::Barrier::new(threads));
    for started in 1..=threads as u64 {
        let (finished, up, start) = (finished.clone(), ready.clone(), start.clone());
        thread::spawn(move || {
            up.fetch_add(1, Ordering::AcqRel);
            start.wait();
            for _ in 0..rounds {
                // SAFETY: a block of 64 bytes, freed once, by this thread.
                unsafe {
                    let p = if realloc {
                        // The null pointer through `black_box`: the compiler
                        // would make a realloc of a known null pointer a malloc.
                        libc::realloc(std::hint::black_box(std::ptr::null_mut()), 64)
                    } else {
                        libc::malloc(64)
                    };
                    libc::free(std::hint::black_box(p));
                }
            }
            finished.fetch_add(1, Ordering::AcqRel);
            // Stays: a thread that ends has glibc free its cache's blocks.
            loop {
                thread::park();
            }
        });
        // One thread at a time: what starting a thread allocates, and
        // never frees while the thread lives (its handle, its result's
        // place, the C library's thread data), is allocated while no other
        // thread allocates, so that none of it loses its state when the
        // eBPF programs' table of calls in progress is small: a block never
        // freed whose allocation was lost would never show as the free of a
        // block never seen, which the test compares with the calls lost.
        while ready.load(Ordering::Acquire) < started {
            thread::sleep(Duration::from_millis(1));
        }
    }
    while finished.load(Ordering::Acquire) < threads as u64 {
        thread::sleep(Duration::from_millis(10));
    }
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "allocs {}", threads as u64 * rounds);
    let _ = writeln!(out, "done");
    let _ = out.flush();
    drop(out);
    let mut line = String::new();
    let _ = std::io::stdin().lock().read_line(&mut line);
    std::process::exit(0);
}

/// The size of the blocks `pauses` allocates, and how many pages it maps at
/// a time: sizes nothing else in the program asks for.
const PAUSES_BLOCK: usize = 777;
const PAUSES_PAGES: usize = 3;

/// The monotonic clock, in nanoseconds, which memlive's events are stamped
/// with.
fn monotonic_ns() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: `ts` is a valid, writable timespec.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

fn pauses() {
    // Pages to touch later, one by one: each changes the resident memory.
    // SAFETY: a fresh private anonymous mapping, never unmapped.
    let fresh = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            64 * PAGE,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    assert_ne!(fresh, libc::MAP_FAILED, "mapping the pages to touch");
    let say = |what: &str, t: u64| {
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "{what} {t}");
        let _ = out.flush();
    };
    let calls = |n: usize| {
        for _ in 0..n {
            // SAFETY: a block freed once, and a fresh mapping unmapped once.
            unsafe {
                libc::free(std::hint::black_box(libc::malloc(PAUSES_BLOCK)));
                let len = PAUSES_PAGES * PAGE;
                let m = libc::mmap(
                    std::ptr::null_mut(),
                    len,
                    libc::PROT_READ,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                );
                if m != libc::MAP_FAILED {
                    libc::munmap(m, len);
                }
            }
        }
    };
    say("ready", monotonic_ns());
    let mut line = String::new();
    let _ = std::io::stdin().lock().read_line(&mut line);
    thread::sleep(Duration::from_secs(1));
    let t = monotonic_ns();
    calls(1);
    say("lone", t);
    thread::sleep(Duration::from_secs(1));
    let t = monotonic_ns();
    // SAFETY: the first page of the mapping above, written once.
    unsafe { std::ptr::write_volatile(fresh.cast::<u8>(), 1) };
    say("touched", t);
    // Pauses around the time a reader takes to go to sleep, and longer ones.
    let pauses_ms = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 14, 16, 18, 20, 25, 30, 40, 50, 75, 100, 150, 200];
    for (i, ms) in pauses_ms.into_iter().enumerate() {
        thread::sleep(Duration::from_millis(ms));
        let t = monotonic_ns();
        calls([1, 2, 7, 64][i % 4]);
        say("burst", t);
    }
    say("done", monotonic_ns());
    let _ = std::io::stdin().lock().read_line(&mut line);
    std::process::exit(0);
}

/// See the crate's documentation.
fn long_calls(len: usize, seconds: f64) {
    let (stop, joins) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
    let (stopped, joining) = (stop.clone(), joins.clone());
    let filled = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_POPULATE;
    let map = move |len: usize| {
        // SAFETY: new memory where the kernel chooses.
        let p = unsafe { libc::mmap(std::ptr::null_mut(), len, libc::PROT_READ | libc::PROT_WRITE, filled, -1, 0) };
        assert_ne!(p, libc::MAP_FAILED, "mmap: {}", std::io::Error::last_os_error());
        p.cast::<u8>()
    };
    let small = thread::spawn(move || {
        while !stopped.load(Ordering::Relaxed) {
            if joining.load(Ordering::Relaxed) {
                let p = map(4 * PAGE);
                // SAFETY: the memory just mapped, which nothing else knows.
                unsafe { libc::munmap(p.cast(), 4 * PAGE) };
            }
            thread::sleep(Duration::from_micros(300));
        }
    });
    let (quarter, half, grown) = (len / 4, len / 2, len + 16 * PAGE);
    let deadline = Instant::now() + Duration::from_secs_f64(seconds);
    while Instant::now() < deadline {
        joins.fetch_xor(true, Ordering::Relaxed);
        let p = map(len);
        // SAFETY: the memory just mapped, moved and unmapped, which nothing
        // else knows; the break goes back to where it was, and no other code
        // moves it meanwhile: the program's threads allocate nothing.
        unsafe {
            assert_eq!(libc::mprotect(p.cast(), len, libc::PROT_READ), 0);
            let p = libc::mremap(p.cast(), len, grown, libc::MREMAP_MAYMOVE).cast::<u8>();
            assert_ne!(p.cast(), libc::MAP_FAILED, "mremap: {}", std::io::Error::last_os_error());
            assert_eq!(libc::munmap(p.add(quarter).cast(), quarter), 0);
            assert_eq!(libc::munmap(p.cast(), grown), 0);
            let heap = libc::sbrk(half as libc::intptr_t);
            assert_ne!(heap as isize, -1, "sbrk: {}", std::io::Error::last_os_error());
            heap.cast::<u8>().write_bytes(1, half);
            libc::sbrk(-(half as libc::intptr_t));
        }
    }
    stop.store(true, Ordering::Relaxed);
    let _ = small.join();
    println!("quiet");
    let _ = std::io::stdout().flush();
    loop {
        thread::sleep(Duration::from_secs(3600));
    }
}

/// See the crate's documentation.
fn shm(rounds: usize, locked: bool) {
    let segment = |len: usize| {
        // SAFETY: makes a new private segment, which nothing else knows.
        let id = unsafe { libc::shmget(libc::IPC_PRIVATE, len, libc::IPC_CREAT | 0o600) };
        assert!(id >= 0, "shmget: {}", std::io::Error::last_os_error());
        id
    };
    let attach = |id: i32, at: *mut u8, flags: i32| -> *mut u8 {
        // SAFETY: where the kernel chooses, or over an attach of this
        // program's own that nothing uses any more.
        let p = unsafe { libc::shmat(id, at.cast(), flags) };
        assert_ne!(p as isize, -1, "shmat: {}", std::io::Error::last_os_error());
        p.cast()
    };
    // Removed, a segment goes with its last detach, also if the program is
    // killed.
    // SAFETY: a segment of this program's own.
    let remove = |id: i32| unsafe { libc::shmctl(id, libc::IPC_RMID, std::ptr::null_mut()) };
    // SAFETY: a call without memory arguments.
    if locked && unsafe { libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE) } != 0 {
        panic!("mlockall: {}", std::io::Error::last_os_error());
    }
    let early_id = segment(4 * PAGE + 100);
    let early = attach(early_id, std::ptr::null_mut(), 0);
    remove(early_id);
    println!("ready");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    let _ = std::io::stdin().lock().read_line(&mut line);
    let (mut attached, mut detached) = (0, 0);
    // SAFETY: the segment attached above, which nothing uses.
    assert_eq!(unsafe { libc::shmdt(early.cast()) }, 0);
    detached += 1;
    for round in 0..rounds {
        let len = [4 * PAGE + 100, 16 * PAGE, 256 * PAGE][round % 3];
        let id = segment(len);
        let p = attach(id, std::ptr::null_mut(), 0);
        let q = attach(id, std::ptr::null_mut(), libc::SHM_RDONLY);
        attached += 2;
        // SAFETY: the segment's pages, and the page mapped in its place, which
        // nothing else uses.
        unsafe {
            p.write_bytes(1, len);
            assert_eq!(libc::mprotect(p.cast(), PAGE, libc::PROT_READ), 0);
            let second = p.add(PAGE).cast();
            assert_eq!(libc::munmap(second, PAGE), 0);
            let fixed = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED;
            let anon = libc::mmap(second, PAGE, libc::PROT_READ | libc::PROT_WRITE, fixed, -1, 0);
            assert_eq!(anon, second, "mmap: {}", std::io::Error::last_os_error());
            assert_eq!(libc::shmdt(p.cast()), 0);
            assert_eq!(libc::munmap(anon, PAGE), 0);
        }
        let r = attach(id, q, libc::SHM_REMAP);
        assert_eq!(r, q);
        // SAFETY: the attach just made, which nothing uses.
        assert_eq!(unsafe { libc::shmdt(r.cast()) }, 0);
        attached += 1;
        detached += 2;
        remove(id);
        if locked {
            let large = segment(32 << 20);
            let p = attach(large, std::ptr::null_mut(), 0);
            remove(large);
            // SAFETY: the attach just made, which nothing uses.
            assert_eq!(unsafe { libc::shmdt(p.cast()) }, 0);
            attached += 1;
            detached += 1;
        }
        thread::sleep(Duration::from_millis(5));
    }
    let last = segment(8 * PAGE);
    attach(last, std::ptr::null_mut(), 0);
    attached += 1;
    remove(last);
    println!("attached {attached} detached {detached}");
    println!("quiet");
    let _ = std::io::stdout().flush();
    loop {
        thread::sleep(Duration::from_secs(3600));
    }
}

/// See the crate's documentation.
fn kernel_mapping() {
    let mut input = std::io::stdin().lock().lines();
    println!("ready");
    let _ = std::io::stdout().flush();
    input.next();
    let mut context = 0usize;
    // SAFETY: the kernel writes the new context's id to the variable, which
    // lives until the end of this function.
    let made = unsafe { libc::syscall(libc::SYS_io_setup, 4096, &raw mut context) } == 0;
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap_or_default();
    let len = |line: &str| {
        let (start, end) = line.split_once(' ')?.0.split_once('-')?;
        Some(u64::from_str_radix(end, 16).ok()? - u64::from_str_radix(start, 16).ok()?)
    };
    let ring: u64 = maps.lines().filter(|l| made && l.contains("[aio]")).filter_map(len).sum();
    println!("mapped {ring}");
    let _ = std::io::stdout().flush();
    input.for_each(drop);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("mmap-storm") => {
            let threads = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(8);
            let seconds = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(3.0);
            mmap_storm(threads, seconds, args.get(3).is_some_and(|a| a == "until-told"));
        }
        Some("alloc-threads") => {
            let threads = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(16);
            let rounds = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(10_000);
            alloc_threads(threads, rounds, args.get(3).is_some_and(|a| a == "realloc"));
        }
        Some("pauses") => pauses(),
        Some("long-calls") => {
            let mib = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(64);
            let seconds = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(3.0);
            long_calls(mib << 20, seconds);
        }
        Some("shm") => {
            let rounds = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(30);
            shm(rounds, args.get(2).is_some_and(|a| a == "locked"));
        }
        Some("kernel-mapping") => kernel_mapping(),
        _ => {
            eprintln!(
                "usage: mlv-testbed mmap-storm [THREADS] [SECONDS] [until-told] | alloc-threads [THREADS] [ROUNDS] \
                 [realloc] | pauses | long-calls [MIB] [SECONDS] | shm [ROUNDS] [locked] | kernel-mapping"
            );
            std::process::exit(2);
        }
    }
}
