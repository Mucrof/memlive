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
//!
//! A scan that walks the heap itself knows the blocks of the moment. It is the
//! model that gets them later, as the walk's event. What the scan found is shown
//! together with the model, so the scan waits for that at its end
//! ([`HeapAsker::wait_for_walk`]).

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
        self.send(ts_ns, Asked::Blocks(answer));
        HeapAnswer { answered, settle: self.settle.clone() }
    }

    /// Waits until the model has the heap walk that was made at `ts_ns` and is on its
    /// way to it. Not for long: a walk can get lost, as when the program ends.
    pub fn wait_for_walk(&self, ts_ns: u64) {
        let (answer, answered) = sync_channel(1);
        self.send(ts_ns, Asked::Walk(answer));
        let asked = Instant::now();
        while asked.elapsed() < WALK_COMES_WITHIN {
            match answered.recv_timeout(WALK_LOOKED_FOR) {
                Err(RecvTimeoutError::Timeout) => (self.settle)(),
                Ok(()) | Err(RecvTimeoutError::Disconnected) => return,
            }
        }
    }

    fn send(&self, ts_ns: u64, what: Asked) {
        // With nobody left to answer, waiting for the answer says so.
        let _ = self.asks.send(Ask { ts_ns, what, quiet_since: Instant::now() });
    }
}

/// How long a scan waits for the model to get its walk. An event is held for a small
/// part of this to be put in order.
const WALK_COMES_WITHIN: Duration = Duration::from_secs(3);

/// How often it has the model looked at meanwhile.
const WALK_LOOKED_FOR: Duration = Duration::from_millis(20);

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
    what: Asked,
    /// When it was asked, or when an event from before its moment came last.
    quiet_since: Instant,
}

/// What is asked about a moment.
enum Asked {
    /// Which blocks the heap had.
    Blocks(SyncSender<KnownHeap>),
    /// Whether the model has the heap walk made then, or a later one.
    Walk(SyncSender<()>),
}

impl Ask {
    /// Answers if it can be told from `heap`, the model's by now: about its blocks if
    /// the model has `come` to the moment. Returns whether it did.
    fn answer(&self, heap: &Heap, come: bool) -> bool {
        // Whoever asked may have gone.
        match &self.what {
            Asked::Blocks(answer) if come => _ = answer.try_send(KnownHeap::of(heap)),
            Asked::Walk(answer) if heap.last_walk.is_some_and(|walk| walk.ts_ns >= self.ts_ns) => {
                _ = answer.try_send(())
            }
            _ => return false,
        }
        true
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
            if !later {
                ask.quiet_since = Instant::now();
            }
            !ask.answer(heap, later)
        });
    }

    /// Answers those for which nothing has come for so long that nothing is on
    /// its way any more: no event tells that the moment has passed while the
    /// program rests.
    pub fn settle(&mut self, heap: &Heap) {
        if self.any() {
            self.waiting.retain(|ask| !ask.answer(heap, ask.quiet_since.elapsed() >= settled_after()));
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
        asker.wait_for_walk(50);
    }

    /// Whoever waits for a heap walk hears of it once the model has it, or a later
    /// one, and not by an event that comes before.
    #[test]
    fn a_walk_is_waited_for() {
        let (mut asks, mut model) = (HeapAsks::default(), Model::default());
        let walk = |ts| Event::new(ts, Source::Walker, Body::HeapWalk(Arc::default()));
        let (here, waiter) = channel();
        let asker = asks.asker(move || _ = here.send(()));
        for (after, comes) in [(20, 20), (30, 35)] {
            // Those of the one before, which has ended.
            waiter.try_iter().for_each(drop);
            let asker = asker.clone();
            let waits = std::thread::spawn(move || asker.wait_for_walk(after));
            waiter.recv().expect("it has the model looked at");
            assert!(asks.any());
            for e in [alloc(after - 5, 0x1000), alloc(after + 1, 0x2000), walk(comes)] {
                asks.before(e.ts_ns, model.heap());
                assert!(asks.any());
                model.apply(e);
            }
            asks.settle(model.heap());
            assert!(!asks.any());
            waits.join().unwrap();
        }
    }
}
