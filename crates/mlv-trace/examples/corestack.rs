//! Prints the call stack of every thread of a core file, with the place and the
//! function of each frame, and where a stack ends, why; first what glibc said
//! before it ended the program, if it did.
//!
//! Usage: corestack FILE [DIR...]
//! The program and its libraries are looked for in each DIR too.

use std::io::{BufWriter, Write};
use std::path::PathBuf;
use std::time::Instant;

use anyhow::{Context, Result};
use mlv_proc::corefile::CoreFile;
use mlv_trace::corestack::{CoreNames, CoreUnwinder};
use mlv_trace::lastwords::last_words;

fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1).map(PathBuf::from);
    let path = args.next().context("usage: corestack FILE [DIR...]")?;
    let core = CoreFile::open_with(&path, &args.collect::<Vec<_>>())?;
    let mut out = BufWriter::new(std::io::stdout().lock());
    if let Some(words) = last_words(&core) {
        writeln!(out, "glibc said {words}")?;
    }
    let t0 = Instant::now();
    let mut unwinder = CoreUnwinder::new(&core);
    let stacks: Vec<_> = core.threads.iter().map(|t| unwinder.walk(t)).collect();
    eprintln!("followed in {:.2} ms", t0.elapsed().as_secs_f64() * 1e3);
    let mut names = CoreNames::new(&core);
    for (t, stack) in core.threads.iter().zip(&stacks) {
        writeln!(out, "thread {}", t.tid)?;
        for (i, f) in stack.frames.iter().enumerate() {
            let place = core.mapping(f.ip).map(|m| format!("{}+{:#x}", m.file_name(), f.ip.wrapping_sub(m.bias)));
            let (size, place) = (f.end.saturating_sub(f.sp), place.as_deref().unwrap_or("nowhere"));
            let function = names.name(f);
            writeln!(out, "frame {i} {:#x} {:#x} {:?} {size} {place} {}", f.ip, f.sp, f.kind, function.function())?;
        }
        writeln!(out, "end {}", stack.cut.as_deref().unwrap_or("outermost"))?;
    }
    eprintln!("and named in {:.2} ms", t0.elapsed().as_secs_f64() * 1e3);
    Ok(())
}
