//! Walks the heap of a running process once and prints what was found:
//! `sudo target/release/examples/heapwalk PID [WALKS]`.
//!
//! Needs root, or a child of the current process (ptrace and reading the
//! process's memory).

use std::collections::BTreeMap;
use std::time::Instant;

use mv_core::walk::ChunkState;
use mv_proc::heapwalk;

fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    let pid: u32 = args.next().expect("usage: heapwalk PID [WALKS]").parse()?;
    let walks: u32 = args.next().map_or(Ok(1), |s| s.parse())?;
    let crate_maps = match mv_proc::target::read_maps(pid)? {
        mv_proc::target::MapsRead::Live(m) => m,
        _ => anyhow::bail!("process gone"),
    };
    heapwalk::check_glibc(pid, &crate_maps)?;
    for _ in 0..walks {
        let t0 = Instant::now();
        let (_, walk) = heapwalk::walk_process(pid, 50, mv_proc::clock::monotonic_ns)?;
        let took = t0.elapsed();
        let mut by: BTreeMap<String, (u64, u64)> = BTreeMap::new();
        for c in &walk.chunks {
            let kind = match c.state {
                ChunkState::Tcache { tid } if tid != 0 => "tcache (owner known)".to_string(),
                ChunkState::Tcache { .. } => "tcache (owner unknown)".to_string(),
                ChunkState::TcacheStruct { tid } => format!("tcache struct of {tid}"),
                s => format!("{s:?}"),
            };
            let e = by.entry(kind).or_default();
            e.0 += 1;
            e.1 += c.size;
        }
        println!(
            "{} chunks in {} arenas, {} regions; walk {:.2} ms, threads stopped {:.2} ms, {} retries",
            walk.chunks.len(),
            walk.arenas.len(),
            walk.regions.len(),
            took.as_secs_f64() * 1e3,
            walk.stopped_ns as f64 / 1e6,
            walk.retries
        );
        for (k, (n, bytes)) in by {
            println!("  {k:<28} {n:>8} chunks {bytes:>12} bytes");
        }
        for a in &walk.arenas {
            println!(
                "  arena {:#x}{}: heaps {:x?}, threads {:?}",
                a.state,
                if a.main { " (main)" } else { "" },
                a.heaps,
                a.threads
            );
        }
        for s in &walk.skipped {
            println!("  skipped: {s}");
        }
    }
    Ok(())
}
