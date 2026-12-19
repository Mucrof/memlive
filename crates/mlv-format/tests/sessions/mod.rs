//! Synthetic sessions for the tests of recordings.

use mlv_core::pages::{PAGE_SIZE, PageFlags, PageRun};
use mlv_core::vma::classify;
use mlv_core::{Body, Counters, Event, Perms, Source, Vma};
use mlv_format::{Header, Origin};

/// A small deterministic pseudo-random generator (no dependencies needed).
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        self.0 >> 33
    }

    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

pub const BASE: u64 = 0x7f00_0000_0000;

pub fn vma(start: u64, end: u64, perms: &str) -> Vma {
    let perms = Perms::parse(perms).unwrap();
    Vma { start, end, perms, offset: 0, dev: (0, 0), inode: 0, name: None, kind: classify(perms, 0, None) }
}

/// A session of `n` events over simulated time: mappings come and go, pages
/// are scanned, threads start and stop, counters change, marks are set.
pub fn session(n: usize, seed: u64) -> Vec<Event> {
    let mut rng = Rng(seed);
    let mut ts = 1_000_000_000u64;
    let mut events = Vec::with_capacity(n);
    for i in 0..n {
        ts += rng.below(5_000_000); // up to 5 ms between events
        let slot = rng.below(64);
        let start = BASE + slot * 0x40_0000;
        let len = (1 + rng.below(256)) * PAGE_SIZE;
        let body = match rng.below(10) {
            0..=2 => Body::map(vma(start, start + len, if rng.below(2) == 0 { "rw-p" } else { "r--p" })),
            3 => Body::unmap(start, len),
            4..=6 => {
                let mut runs = Vec::new();
                let mut p = start;
                while p < start + len {
                    let run = (1 + rng.below(8)) * PAGE_SIZE;
                    if rng.below(2) == 0 {
                        let flags = PageFlags(if rng.below(5) == 0 { PageFlags::SWAPPED } else { PageFlags::PRESENT });
                        runs.push(PageRun { start: p, end: (p + run).min(start + len), flags });
                    }
                    p += run + PAGE_SIZE;
                }
                Body::PageRuns { start, end: start + len, runs }
            }
            7 => Body::ThreadStart { tid: 100 + rng.below(8) as u32, name: format!("t{}", rng.below(5)).into() },
            8 => Body::ThreadExit { tid: 100 + rng.below(8) as u32 },
            _ if i % 97 == 0 => Body::Mark { label: format!("mark {i}").into() },
            _ => Body::Counters(Box::new(Counters {
                rss: rng.below(1 << 30),
                threads: rng.below(8) as u32,
                ..Default::default()
            })),
        };
        events.push(Event::new(ts, Source::ProcPoll, body));
    }
    events
}

pub fn header() -> Header {
    let origin = Origin { tool: "test".into(), ..Default::default() };
    Header { version: mlv_format::file::VERSION, origin, target_pid: 42, ..Default::default() }
}
