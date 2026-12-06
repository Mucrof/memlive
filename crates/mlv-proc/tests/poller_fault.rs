//! A poller that fails stops the layers it alone fed, as it fails: none while
//! eBPF traces the address space, whose snapshots it only backs up, but the
//! mappings and the threads once the eBPF reader failed and it took over;
//! which layers those are is decided when it fails, not when it starts. A
//! binary of its own:
//! `MEMLIVE_PANIC`, which makes the poller fail as it starts, is read once a
//! process.

use std::ffi::OsString;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, mpsc};
use std::time::Duration;

use mlv_core::{Body, Collector, Layer, Layers, Message};
use mlv_proc::poller::Fallback;
use mlv_proc::{PollConfig, Poller, launch};

#[test]
fn a_poller_that_fails_stops_what_it_alone_fed() {
    // SAFETY: the only test of this binary, before any thread of it reads
    // the environment.
    unsafe { std::env::set_var("MEMLIVE_PANIC", "poller") };
    let polled = Layers::of(&[Layer::Mappings, Layer::Threads]);
    for (ebpf_failed, stops) in [(false, Layers::NONE), (true, polled)] {
        let child = launch::launch(&OsString::from("sleep"), &[OsString::from("30")], None).expect("starting sleep");
        let (tx, rx) = mpsc::sync_channel(64);
        let failed = Arc::new(AtomicBool::new(ebpf_failed));
        let fallback = Fallback { failed, interval: Duration::from_millis(100), method: "polling /proc".into() };
        // As while eBPF traces the address space.
        let cfg = PollConfig { always_sync: true, fallback: Some(fallback), ..Default::default() };
        let poller = Poller::spawn(child.id(), cfg, Some(child), tx);
        let fault = loop {
            let msg = rx.recv_timeout(Duration::from_secs(10)).expect("the poller's fault");
            if let Message::Events(events) = msg
                && let Some(fault) = events.into_iter().find_map(|e| match e.body {
                    Body::Fault { from, stops, .. } => Some((from, stops)),
                    _ => None,
                })
            {
                break fault;
            }
        };
        assert_eq!(fault, (Collector::Poller, stops), "eBPF failed: {ebpf_failed}");
        drop(poller);
    }
}
