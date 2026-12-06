//! Launches a program with the preload agent and prints a summary of what
//! it reported: `cargo run -p mlv-trace --example agent -- <program> [args]`.

use std::collections::HashMap;
use std::sync::mpsc;
use std::time::Duration;

use mlv_core::{Body, Message};
use mlv_trace::agent::{Agent, AgentConfig};

fn clock() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

fn main() -> anyhow::Result<()> {
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    let (program, rest) = args.split_first().expect("usage: agent <program> [args]");
    let agent = Agent::create(&AgentConfig::default())?;
    let mut cmd = mlv_proc::launch::command(program, rest, None)?;
    cmd.stdout(std::process::Stdio::inherit()).stderr(std::process::Stdio::inherit());
    for (k, v) in agent.env() {
        cmd.env(k, v);
    }
    let held = mlv_proc::launch::spawn_held(cmd, agent.fds())?;
    let pid = held.pid();
    agent.set_target(pid);
    let (tx, bounded) = mlv_core::pipeline();
    // Consume as memlive does: the pipeline is bounded.
    let (all_tx, rx) = mpsc::channel();
    let consumer = std::thread::spawn(move || {
        for m in bounded {
            let _ = all_tx.send(m);
        }
    });
    let reader = agent.start(pid, tx, clock, None)?;
    let mut child = held.release()?;
    let status = child.wait()?;
    std::thread::sleep(Duration::from_millis(600));
    drop(reader);
    let _ = consumer.join();
    let mut counts: HashMap<&'static str, u64> = HashMap::new();
    let mut live: HashMap<u64, u64> = HashMap::new();
    let mut names = 0;
    for m in rx.try_iter() {
        match m {
            Message::KeyframeWanted(_) => {}
            Message::Events(evs) => {
                for e in evs {
                    let k = match &e.body {
                        Body::Alloc { addr, size, .. } => {
                            live.insert(*addr, *size);
                            "alloc"
                        }
                        Body::Free { addr, .. } => {
                            live.remove(addr);
                            "free"
                        }
                        Body::Realloc { old, new, size, .. } => {
                            live.remove(old);
                            live.insert(*new, *size);
                            "realloc"
                        }
                        Body::Stack { .. } => "stack",
                        Body::StackNames { names: n, .. } => {
                            if names < 5 {
                                eprintln!("names: {:?}", &n[..n.len().min(4)]);
                            }
                            names += 1;
                            "names"
                        }
                        Body::TracerCost { calls, sampled, sampled_ns, blocked_ns } => {
                            eprintln!(
                                "cost: {calls} calls, {sampled} sampled, {:.0} ns/call, blocked {blocked_ns} ns",
                                *sampled_ns as f64 / (*sampled).max(1) as f64
                            );
                            "cost"
                        }
                        Body::HeapTraced { .. } => "heap-traced",
                        Body::Lost { .. } => "lost",
                        _ => "other",
                    };
                    *counts.entry(k).or_default() += 1;
                }
            }
            Message::Warning(w) => eprintln!("warning: {w}"),
        }
    }
    live.remove(&0);
    eprintln!("exit {status}; {counts:?}; live at exit: {} blocks, {} bytes", live.len(), live.values().sum::<u64>());
    Ok(())
}
