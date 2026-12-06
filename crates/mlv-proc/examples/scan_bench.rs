//! Measures how long a full residency scan of a live process takes, with the
//! PAGEMAP_SCAN ioctl and with the raw pagemap fallback.
//!
//! Usage: `cargo run --release -p mlv-proc --example scan_bench -- <pid>`

use std::time::Instant;

use mlv_proc::pagemap::{Method, PageScanner};
use mlv_proc::target::{self, MapsRead};

fn main() {
    let pid: u32 = std::env::args().nth(1).and_then(|a| a.parse().ok()).expect("usage: scan_bench <pid>");
    let MapsRead::Live(vmas) = target::read_maps(pid).expect("reading maps") else { panic!("process is gone") };
    let ranges: Vec<(u64, u64)> = vmas
        .iter()
        .filter(|v| v.start < 1 << 63 && !matches!(v.name.as_deref(), Some("[vvar]" | "[vvar_vclock]")))
        .map(|v| (v.start, v.end))
        .collect();
    let mapped: u64 = ranges.iter().map(|(s, e)| e - s).sum();
    for method in [Method::Scan, Method::Read] {
        let mut scanner = PageScanner::open(pid).expect("opening pagemap");
        scanner.set_method(method);
        let start = Instant::now();
        let mut runs = Vec::new();
        for &(s, e) in &ranges {
            scanner.scan(s, e, 0, &mut runs).expect("scanning");
        }
        println!(
            "{:<30} {:>9.2?} for {} MiB mapped, {} runs",
            method.label(),
            start.elapsed(),
            mapped >> 20,
            runs.len()
        );
    }
}
