//! Scans a process's memory, or one range of it, for pages that share
//! their frame with other mappings (the copy-on-write view), and prints
//! what it found and what the scan cost: `examples/sharing PID [START END]`.
//! As root it counts the mappings of shared frames.

use std::time::Instant;

use mlv_core::pages::Sharers;
use mlv_proc::sharing::SharingScanner;

fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    let pid: u32 = args.next().expect("usage: sharing PID [START END]").parse()?;
    let hex = |s: String| u64::from_str_radix(s.trim_start_matches("0x"), 16);
    let ranges: Vec<(u64, u64)> = match (args.next(), args.next()) {
        (Some(s), Some(e)) => vec![(hex(s)?, hex(e)?)],
        _ => match mlv_proc::target::read_maps(pid)? {
            mlv_proc::target::MapsRead::Live(maps) => maps
                .iter()
                .filter(|v| v.start < 1 << 47 && !matches!(v.name.as_deref(), Some("[vvar]" | "[vvar_vclock]")))
                .map(|v| (v.start, v.end))
                .collect(),
            _ => anyhow::bail!("process gone"),
        },
    };
    let mut scanner = SharingScanner::open(pid)?;
    for n in 0..3 {
        let t = Instant::now();
        let (runs, capped) = scanner.scan(&ranges, 1 << 20)?;
        let took = t.elapsed();
        let pages =
            |f: &dyn Fn(u8) -> bool| -> u64 { runs.iter().filter(|r| f(r.2)).map(|r| (r.1 - r.0) / 4096).sum() };
        let total = pages(&|_| true);
        println!(
            "scan {n}: {total} pages in RAM: {} private, {} shared with one other, {} with more, {} shared (unknown); \
             {} runs; {:.2} ms ({:.3} us per page){}; counts {}",
            pages(&|c| c == Sharers::PRIVATE),
            pages(&|c| c == 2),
            pages(&|c| c > 2 && c != Sharers::SHARED),
            pages(&|c| c == Sharers::SHARED),
            runs.len(),
            took.as_secs_f64() * 1e3,
            took.as_secs_f64() * 1e6 / total.max(1) as f64,
            if capped { ", capped" } else { "" },
            if scanner.counts() { "on" } else { "off (needs root)" },
        );
    }
    Ok(())
}
