//! The heap as of the moment a leak scan stopped the program.
//!
//! The scan reads the program's memory as of that moment, and has to judge it
//! by the blocks of the same moment. A model is behind the program by what is
//! on its way. By the blocks it knows as the scan is asked for, a list whose
//! first node was allocated since would look leaked, all of it: what points at
//! the second one is a block that nobody knows. So the scan asks for the heap
//! as of the moment, while the program stands still ([`HeapAsker`]), and
//! whoever applies the program's events to a model answers once the model has
//! come to it, before the model goes on ([`HeapAsks`]).

use std::sync::Arc;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, SyncSender, channel, sync_channel};
use std::time::{Duration, Instant};

use crate::heap::Heap;
use crate::leaks::KnownHeap;
use crate::sequencer::window_ns;

/// What asks for the heap as of a moment.
#[derive(Clone)]
pub struct HeapAsker {
    asks: Sender<Ask>,
    /// Has [`HeapAsks::settle`] called.
    settle: Arc<dyn Fn() + Send + Sync>,
}

impl HeapAsker {
    /// Asks for the heap as of `ts_ns` (CLOCK_MONOTONIC), while the program
    /// stands still.
    pub fn ask(&self, ts_ns: u64) -> HeapAnswer {
        let (answer, answered) = sync_channel(1);
        // With nobody left to answer, waiting for the answer says so.
        let _ = self.asks.send(Ask { ts_ns, answer, quiet_since: Instant::now() });
        HeapAnswer { answered, settle: self.settle.clone() }
    }
}

/// The heap asked for, once the model has come to its moment.
pub struct HeapAnswer {
    answered: Receiver<KnownHeap>,
    settle: Arc<dyn Fn() + Send + Sync>,
}

impl HeapAnswer {
    /// Waits for it. Nothing if the model is gone.
    pub fn wait(self) -> Option<KnownHeap> {
        loop {
            match self.answered.recv_timeout(settled_after()) {
                Ok(heap) => return Some(heap),
                Err(RecvTimeoutError::Timeout) => (self.settle)(),
                Err(RecvTimeoutError::Disconnected) => return None,
            }
        }
    }
}

struct Ask {
    ts_ns: u64,
    answer: SyncSender<KnownHeap>,
    /// When it was asked, or when an event from before its moment came last.
    quiet_since: Instant,
}

impl Ask {
    fn tell(&self, heap: &Heap) {
        // Whoever asked may have gone.
        let _ = self.answer.try_send(KnownHeap::of(heap));
    }
}

/// The questions to whoever applies a program's events to a model.
pub struct HeapAsks {
    asks: Sender<Ask>,
    asked: Receiver<Ask>,
    waiting: Vec<Ask>,
}

impl Default for HeapAsks {
    fn default() -> HeapAsks {
        let (asks, asked) = channel();
        HeapAsks { asks, asked, waiting: Vec::new() }
    }
}

impl HeapAsks {
    /// What asks these questions. `settle` has [`HeapAsks::settle`] called, now
    /// or soon: it is called now and then while an answer is waited for.
    pub fn asker(&self, settle: impl Fn() + Send + Sync + 'static) -> HeapAsker {
        HeapAsker { asks: self.asks.clone(), settle: Arc::new(settle) }
    }

    /// Whether any wait for an answer: to be looked at for each batch of
    /// events. What a program did after it was asked about comes in a later
    /// batch, since every event is held for a while to be put in order.
    pub fn any(&mut self) -> bool {
        self.waiting.extend(self.asked.try_iter());
        !self.waiting.is_empty()
    }

    /// The model of `heap` goes on to an event of `ts_ns`: answers what was
    /// asked about the moments before it.
    pub fn before(&mut self, ts_ns: u64, heap: &Heap) {
        self.waiting.retain_mut(|ask| {
            let later = ts_ns > ask.ts_ns;
            match later {
                true => ask.tell(heap),
                false => ask.quiet_since = Instant::now(),
            }
            !later
        });
    }

    /// Answers those for which nothing has come for so long that nothing is on
    /// its way any more: no event tells that the moment has passed while the
    /// program rests.
    pub fn settle(&mut self, heap: &Heap) {
        if self.any() {
            self.waiting.retain(|ask| {
                let settled = ask.quiet_since.elapsed() >= settled_after();
                if settled {
                    ask.tell(heap);
                }
                !settled
            });
        }
    }
}

/// How long nothing comes before nothing is taken to be on its way: longer than
/// an event is held to be put in order.
fn settled_after() -> Duration {
    Duration::from_nanos(window_ns().saturating_mul(4))
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::event::{Body, Event, Source};
    use crate::model::Model;

    fn alloc(ts: u64, addr: u64) -> Event {
        Event::new(ts, Source::Agent, Body::Alloc { addr, size: 16, stack: 0 })
    }

    /// The answer has the blocks of the moment asked about: those of events
    /// that came after the question, and none of what the program did later.
    #[test]
    fn the_answer_is_of_the_moment_asked_about() {
        let (mut asks, mut model) = (HeapAsks::default(), Model::default());
        let mut apply = |asks: &mut HeapAsks, e: Event| {
            if asks.any() {
                asks.before(e.ts_ns, model.heap());
            }
            model.apply(e);
        };
        apply(&mut asks, alloc(10, 0x1000));
        let answer = asks.asker(|| ()).ask(20);
        apply(&mut asks, alloc(15, 0x2000));
        apply(&mut asks, alloc(20, 0x3000));
        assert!(answer.answered.try_recv().is_err(), "more may have happened by then");
        apply(&mut asks, alloc(21, 0x4000));
        assert!(!asks.any());
        assert_eq!(answer.wait().unwrap().blocks, [0x1000, 0x2000, 0x3000].map(|at| (at, at + 16)));
    }

    /// Of a program that rests nothing more comes: the answer does not wait for
    /// it. An asker whose model is gone hears that no answer will come.
    #[test]
    fn a_program_at_rest_is_answered_for() {
        let mut model = Model::default();
        model.apply(alloc(10, 0x1000));
        let model = Arc::new(Mutex::new((HeapAsks::default(), model)));
        let settle = {
            let model = model.clone();
            move || {
                let (asks, model) = &mut *model.lock().unwrap();
                asks.settle(model.heap());
            }
        };
        let asker = model.lock().unwrap().0.asker(settle);
        let asked = Instant::now();
        assert_eq!(asker.ask(20).wait().unwrap().blocks, [(0x1000, 0x1010)]);
        assert!(asked.elapsed() >= settled_after());
        let unanswered = asker.ask(30);
        model.lock().unwrap().0 = HeapAsks::default();
        assert!(unanswered.wait().is_none());
        assert!(asker.ask(40).wait().is_none());
    }
}
