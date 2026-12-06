//! Prints the events traced for a process, for checking the eBPF side by
//! hand: `sudo target/debug/examples/trace <pid> [seconds]`.

use std::sync::mpsc;
use std::time::{Duration, Instant};

use mlv_core::Message;
use mlv_trace::{TraceConfig, Tracer};

fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    let pid: u32 = args.next().expect("usage: trace <pid> [seconds]").parse()?;
    let secs: u64 = args.next().map(|s| s.parse()).transpose()?.unwrap_or(5);
    let (tx, rx) = mpsc::sync_channel(1 << 16);
    let tracer = Tracer::start(pid, TraceConfig::default(), tx, None)?;
    for m in &tracer.missing {
        eprintln!("not attached: {m}");
    }
    let end = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < end {
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(Message::Events(evs)) => evs.iter().for_each(|e| println!("{} {:>6} {:?}", e.ts_ns, e.tid, e.body)),
            Ok(Message::Warning(w)) => eprintln!("warning: {w}"),
            Ok(Message::KeyframeWanted(_)) => {}
            Err(_) => {}
        }
    }
    let s = tracer.stats();
    eprintln!(
        "records: {}, lost: {}",
        s.records.load(std::sync::atomic::Ordering::Relaxed),
        s.lost.load(std::sync::atomic::Ordering::Relaxed)
    );
    Ok(())
}
