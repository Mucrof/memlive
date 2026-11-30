//! Function names for captured stacks, resolved in the background.
//!
//! Stacks are interned by the translator; each new one is sent here, and the
//! names come back later as a `StackNames` event. Resolving goes through
//! blazesym, which reads the target's mappings and the ELF symbols (and
//! debug information, when present) of each binary, and demangles C++ and
//! Rust names. The names are recorded like any other event, so a recording
//! can be replayed with names on a machine that does not have the binaries.

use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, Sender, SyncSender};
use std::thread::{self, JoinHandle};

use blazesym::Pid;
use blazesym::symbolize::source::{Process, Source};
use blazesym::symbolize::{Input, Symbolized, Symbolizer};
use mv_core::heap::StackId;
use mv_core::{Body, Event, Message, Source as EventSource};

pub struct Symbols {
    tx: Option<Sender<(StackId, Vec<u64>)>>,
    thread: Option<JoinHandle<()>>,
}

impl Symbols {
    pub fn spawn(pid: u32, out: SyncSender<Message>, clock: fn() -> u64) -> Symbols {
        let (tx, rx) = mpsc::channel();
        let thread = thread::Builder::new()
            .name("mv-symbols".into())
            .spawn(move || run(pid, rx, out, clock))
            .expect("spawning the symbolizer thread");
        Symbols { tx: Some(tx), thread: Some(thread) }
    }

    pub fn sender(&self) -> Sender<(StackId, Vec<u64>)> {
        self.tx.clone().expect("present until dropped")
    }
}

impl Drop for Symbols {
    fn drop(&mut self) {
        self.tx = None;
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Names for `frames`, which are return addresses: the call instruction is
/// just before each one, so the byte before is what gets looked up (the
/// return address itself can already belong to the next function).
pub fn names(symbolizer: &Symbolizer, src: &Source, frames: &[u64]) -> Vec<Arc<str>> {
    let addrs: Vec<u64> = frames.iter().map(|a| a.saturating_sub(1)).collect();
    match symbolizer.symbolize(src, Input::AbsAddr(&addrs)) {
        Ok(syms) => syms
            .iter()
            .zip(frames)
            .map(|(s, a)| match s {
                Symbolized::Sym(sym) => Arc::from(&*sym.name),
                Symbolized::Unknown(_) => format!("{a:#x}").into(),
            })
            .collect(),
        Err(_) => frames.iter().map(|a| Arc::from(format!("{a:#x}"))).collect(),
    }
}

fn run(pid: u32, rx: Receiver<(StackId, Vec<u64>)>, out: SyncSender<Message>, clock: fn() -> u64) {
    let symbolizer = Symbolizer::new();
    let src = Source::Process(Process::new(Pid::from(pid)));
    while let Ok(first) = rx.recv() {
        // Resolve everything that is waiting in one go.
        let batch: Vec<_> = std::iter::once(first).chain(rx.try_iter()).collect();
        let now = clock();
        let events: Vec<Event> = batch
            .into_iter()
            .map(|(id, frames)| {
                Event::new(now, EventSource::Ebpf, Body::StackNames { id, names: names(&symbolizer, &src, &frames) })
            })
            .collect();
        if out.send(Message::Events(events)).is_err() {
            return;
        }
    }
}
