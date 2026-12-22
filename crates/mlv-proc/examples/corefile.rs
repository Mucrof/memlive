//! Prints what a core file says, as the interface has it: mappings, threads,
//! the signal, what is missing, a walk of the heap, and a leak scan over it.
//!
//! Usage: corefile FILE

use std::time::Instant;

use anyhow::{Context, Result};
use mlv_core::pointers::PointerScanner;
use mlv_core::units::format_size;
use mlv_proc::corefile::CoreFile;
use mlv_proc::heapwalk;

fn main() -> Result<()> {
    let path = std::env::args_os().nth(1).context("usage: corefile FILE")?;
    let t0 = Instant::now();
    let core = CoreFile::open(path.as_ref())?;
    println!("opened in {:.1} ms", t0.elapsed().as_secs_f64() * 1e3);
    println!("written by {:?}: {} ({}), {:?}", core.writer, core.name, core.pid, core.arguments);
    println!("signal: {:?}", core.signal);
    for m in &core.missing {
        println!("missing: {m}");
    }
    for m in &core.mappings {
        println!(
            "{:x}-{:x} {}{} {:>10} held, {:>10} from the file, {:?} {:?} {}",
            m.vma.start,
            m.vma.end,
            m.access,
            if m.access.as_loaded { "*" } else { " " },
            format_size(m.held),
            format_size(m.from_file),
            m.missing,
            m.vma.kind,
            m.vma.name.as_deref().unwrap_or_default()
        );
    }
    for f in &core.files {
        println!("file {}: {:?}", f.name, f.on_disk);
    }
    for t in &core.threads {
        println!("thread {}: ip {:#x}, sp {:#x}, tp {:#x}", t.tid, t.ip, t.sp(), t.tp);
    }
    println!("glibc: {:?}", core.glibc.as_ref().map(|g| (&g.file, &g.version)));
    let Ok(glibc) = &core.glibc else { return Ok(()) };
    let t0 = Instant::now();
    let walk = heapwalk::walk_for_good(&core.memory(), &core.vmas(), &core.threads, glibc, u64::MAX)?;
    println!(
        "walked in {:.1} ms: {} chunks, glibc {}",
        t0.elapsed().as_secs_f64() * 1e3,
        walk.chunks.len(),
        walk.glibc
    );
    for s in &walk.skipped {
        println!("skipped: {s}");
    }
    let in_use = walk.chunks.iter().filter(|c| !c.state.is_free());
    let blocks: Vec<(u64, u64)> = in_use.map(|c| (c.block(), c.block() + c.usable())).collect();
    let t0 = Instant::now();
    match core.pointers().reachability(&blocks.into(), None) {
        Ok(r) => println!(
            "scanned in {:.1} ms: {} of {} blocks unreachable, {} of roots and {} of blocks read",
            t0.elapsed().as_secs_f64() * 1e3,
            r.unreachable.len(),
            r.blocks,
            format_size(r.root_bytes),
            format_size(r.block_bytes)
        ),
        Err(e) => println!("not scanned: {e}"),
    }
    Ok(())
}
