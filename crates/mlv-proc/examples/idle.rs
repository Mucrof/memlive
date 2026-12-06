//! Runs rounds of idle page tracking (access heat) over a process's
//! writable private mappings, or over one range, and prints what each found
//! and what it cost: `sudo target/release/examples/idle PID [START END]`.
//!
//! Needs root (the idle bitmap, and frame numbers in pagemap).

use std::time::{Duration, Instant};

use mlv_proc::idle::IdlePages;

fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    let pid: u32 = args.next().expect("usage: idle PID [START END]").parse()?;
    let hex = |s: String| u64::from_str_radix(s.trim_start_matches("0x"), 16);
    let one = match (args.next(), args.next()) {
        (Some(s), Some(e)) => Some((hex(s)?, hex(e)?)),
        _ => None,
    };
    let mut idle = IdlePages::open(pid)?;
    let rounds: u32 = std::env::var("ROUNDS").map_or(6, |v| v.parse().unwrap());
    for n in 0..rounds {
        let ranges: Vec<(u64, u64)> = match one {
            Some(r) => vec![r],
            None => match mlv_proc::target::read_maps(pid)? {
                mlv_proc::target::MapsRead::Live(maps) => maps
                    .iter()
                    .filter(|v| v.start < 1 << 47 && !matches!(v.name.as_deref(), Some("[vvar]" | "[vvar_vclock]")))
                    .map(|v| (v.start, v.end))
                    .collect(),
                _ => anyhow::bail!("process gone"),
            },
        };
        let t = Instant::now();
        let r = idle.round(&ranges, 1 << 20)?;
        let took = t.elapsed();
        let pages = |runs: &[(u64, u64)]| runs.iter().map(|r| (r.1 - r.0) / 4096).sum::<u64>();
        println!(
            "round {n}: {} pages in RAM, {} watched; told about {}, {} used ({} runs); {:.2} ms ({:.2} us per page)",
            r.present,
            r.watched,
            pages(&r.tracked),
            pages(&r.accessed),
            r.accessed.len(),
            took.as_secs_f64() * 1e3,
            took.as_secs_f64() * 1e6 / r.present.max(1) as f64,
        );
        if std::env::var("SHOW").is_ok() {
            let base = ranges.first().map_or(0, |r| r.0);
            let show: Vec<String> =
                r.accessed.iter().map(|&(s, e)| format!("{}..{}", (s - base) / 4096, (e - base) / 4096)).collect();
            println!("    used pages: {}", show.join(" "));
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    Ok(())
}
