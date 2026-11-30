//! Target programs whose behaviour is known in advance, for testing mviewer
//! against reality.
//!
//! `mv-testbed mmap-storm THREADS SECONDS` runs THREADS threads that, for
//! SECONDS seconds, map, unmap, split, re-protect, resize, move and discard
//! anonymous memory as fast as they can, while short-lived threads come and
//! go (which makes glibc reuse cached thread stacks). The kernel hands out
//! the addresses one thread released to the next thread that asks, so the
//! races between threads happen constantly. Then everything stops, the program
//! prints how many of each call succeeded (`calls mmap N munmap N mprotect N
//! mremap N madvise N`), then `quiet`, on stdout, and sleeps until it is
//! killed, leaving its mappings in place for comparison with /proc/<pid>/maps.

use std::io::Write;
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

fn mmap_storm(threads: usize, seconds: f64) {
    // MV_STORM_OPS restricts the operations, by number (for example "0123"
    // for map and unmap only), to narrow down a problem.
    let allowed: Arc<Vec<u64>> = Arc::new(match std::env::var("MV_STORM_OPS") {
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
    let mut churned = 0;
    while Instant::now() < deadline {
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

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("mmap-storm") => {
            let threads = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(8);
            let seconds = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(3.0);
            mmap_storm(threads, seconds);
        }
        _ => {
            eprintln!("usage: mv-testbed mmap-storm [THREADS] [SECONDS]");
            std::process::exit(2);
        }
    }
}
