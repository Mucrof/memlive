//! Walks the heap of a running process once and prints what was found:
//! `sudo target/release/examples/heapwalk PID [WALKS] [--blocks FILE]`.
//!
//! With `--blocks FILE`, also checks the walk against the blocks the
//! program says it holds: the lines `block <address> <usable size>` the C++
//! testbed prints with MLV_HEAP_BLOCKS=1 (the glibc matrix,
//! `crates/mlv-testbed/glibc-matrix.sh`, runs it in containers of other
//! distributions); each must be a chunk in use whose usable size is the
//! one malloc_usable_size gave. Exits with a failure if one is not.
//!
//! Needs root, or a child of the current process (ptrace and reading the
//! process's memory).

use std::collections::BTreeMap;
use std::time::Instant;

use mlv_core::walk::ChunkState;
use mlv_proc::heapwalk;

fn main() -> anyhow::Result<()> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let blocks = match args.iter().position(|a| a == "--blocks") {
        Some(i) => {
            let file = args.remove(i + 1);
            args.remove(i);
            Some(std::fs::read_to_string(&file)?)
        }
        None => None,
    };
    let mut args = args.into_iter();
    let pid: u32 = args.next().expect("usage: heapwalk PID [WALKS] [--blocks FILE]").parse()?;
    let walks: u32 = args.next().map_or(Ok(1), |s| s.parse())?;
    let crate_maps = match mlv_proc::target::read_maps(pid)? {
        mlv_proc::target::MapsRead::Live(m) => m,
        _ => anyhow::bail!("process gone"),
    };
    let layout = heapwalk::check_glibc(pid, &crate_maps)?;
    println!("layout: {layout:?}");
    let mut last = None;
    for _ in 0..walks {
        let t0 = Instant::now();
        let (_, walk) = heapwalk::walk_process(pid, mlv_core::walk::WalkBound::Budget, mlv_proc::clock::monotonic_ns)?;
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
        println!("  glibc {}", walk.glibc);
        if let Some(p) = &walk.params {
            println!(
                "  mmap threshold {}{}, trim threshold {}, top pad {}, {} blocks mapped ({} bytes), cache {} sizes of {} chunks",
                p.mmap_threshold,
                if p.dynamic_threshold { " (moves)" } else { "" },
                p.trim_threshold,
                p.top_pad,
                p.mapped,
                p.mapped_bytes,
                p.tcache_bins,
                p.tcache_count
            );
        }
        for a in &walk.arenas {
            let (n, bytes) = a.binned();
            println!(
                "  arena {:#x}{}: heaps {:x?}, threads {:?}; top {} bytes, system {} (most {}), {n} chunks in bins \
                 ({bytes} bytes), malloc_trim(0) would give back {} bytes in RAM",
                a.state,
                if a.main { " (main)" } else { "" },
                a.heaps,
                a.threads,
                a.top_size,
                a.system_mem,
                a.max_system_mem,
                a.trim_resident()
            );
        }
        for c in &walk.caches {
            let (n, bytes) = c.bins.iter().fold((0, 0), |(n, b), t| (n + t.count, b + t.bytes));
            println!("  cache of thread {}: {n} chunks, {bytes} bytes in {} sizes", c.tid, c.bins.len());
        }
        for s in &walk.skipped {
            println!("  skipped: {s}");
        }
        last = Some(walk);
    }
    let (Some(text), Some(walk)) = (blocks, last) else { return Ok(()) };
    // The chunk of each block: in use, its usable size the program's.
    let chunks: BTreeMap<u64, (u64, ChunkState)> =
        walk.chunks.iter().map(|c| (c.addr + 16, (c.size, c.state))).collect();
    let (mut good, mut bad) = (0, 0);
    for l in text.lines() {
        let f: Vec<&str> = l.split_whitespace().collect();
        let ["block", addr, usable] = f.as_slice() else { continue };
        let addr = u64::from_str_radix(addr.trim_start_matches("0x"), 16)?;
        let usable: u64 = usable.parse()?;
        let ok = match chunks.get(&addr) {
            Some(&(size, ChunkState::InUse)) => size - 8 == usable,
            Some(&(size, ChunkState::Mapped)) => size - 16 == usable,
            _ => false,
        };
        if ok {
            good += 1;
        } else {
            bad += 1;
            if bad <= 10 {
                println!("  block {addr:#x} of {usable} bytes: the walk has {:?}", chunks.get(&addr));
            }
        }
    }
    println!("blocks the program holds: {good} found in use with their sizes, {bad} not");
    anyhow::ensure!(bad == 0 && good > 0, "the walk does not match the program's blocks");
    Ok(())
}
