//! Collector threads that fail say so.
//!
//! A collector runs its loop through [`guard`]. A panic there becomes a
//! [`Body::Fault`] event with the panic's message and place, sent before
//! the thread ends, which names the layers only that collector feeds: the
//! model's ledger marks them stopped. The panic hook notes each panic's
//! message and place for its thread ([`noted_by_guard`]), and tells only
//! those no guard reports. While the interface owns the terminal, it keeps
//! the panics of its other threads for after exit ([`keep`], [`kept`])
//! instead of printing them over the screen; so does a guard whose report
//! could not be sent, and a join that finds a thread ended by a panic
//! ([`join`]).
//!
//! `MEMLIVE_PANIC=<collector>` (one of the names of [`Collector::name`])
//! makes that collector panic as it starts, for the tests and the visual
//! checks.

use std::cell::{Cell, RefCell};
use std::panic::{self, AssertUnwindSafe, PanicHookInfo};
use std::sync::mpsc::SyncSender;
use std::sync::{Mutex, OnceLock};
use std::thread::JoinHandle;

use crate::event::{Body, Event, Message};
use crate::ledger::{Collector, Layers};

thread_local! {
    /// The message and place of this thread's latest panic.
    static LAST: RefCell<Option<String>> = const { RefCell::new(None) };
    /// Whether this thread runs a collector's loop through [`guard`], which
    /// reports its panic.
    static GUARDED: Cell<bool> = const { Cell::new(false) };
}

/// Panics kept for after exit.
static KEPT: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// The message a panic's payload carries.
fn payload_text(payload: &(dyn std::any::Any + Send)) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|s| s.to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "a panic without a message".into())
}

/// What a panic says, and where it happened: "panicked at FILE:LINE:COLUMN:
/// MESSAGE".
fn describe(info: &PanicHookInfo<'_>) -> String {
    let msg = payload_text(info.payload());
    match info.location() {
        Some(l) => format!("panicked at {}:{}:{}: {msg}", l.file(), l.line(), l.column()),
        None => format!("panicked: {msg}"),
    }
}

/// For a panic hook: keeps the panic's message and place for its thread,
/// and says whether [`guard`] reports it, in which case the hook need not
/// tell it.
pub fn noted_by_guard(info: &PanicHookInfo<'_>) -> bool {
    let text = describe(info);
    LAST.with(|l| *l.borrow_mut() = Some(text));
    GUARDED.with(Cell::get)
}

/// Keeps `text`, which happened on the thread named `thread`, for [`kept`].
fn keep_text(thread: Option<&str>, text: &str) {
    let line = format!("thread '{}' {text}", thread.unwrap_or("unnamed"));
    if let Ok(mut kept) = KEPT.lock() {
        kept.push(line);
    }
}

/// For a panic hook, instead of printing: keeps the panic, with its
/// thread's name, for [`kept`].
pub fn keep(info: &PanicHookInfo<'_>) {
    keep_text(std::thread::current().name(), &describe(info));
}

/// The panics kept so far, taken, each with its thread's name.
pub fn kept() -> Vec<String> {
    KEPT.lock().map(|mut k| std::mem::take(&mut *k)).unwrap_or_default()
}

/// Waits for `thread` to end. One that a panic ended, which its guard did
/// not report, is kept (see [`kept`]) rather than ignored.
pub fn join<T>(thread: JoinHandle<T>) -> Option<T> {
    let name = thread.thread().name().map(str::to_owned);
    match thread.join() {
        Ok(v) => Some(v),
        Err(payload) => {
            keep_text(name.as_deref(), &format!("ended with a panic: {}", payload_text(&*payload)));
            None
        }
    }
}

/// Installs a panic hook that notes each panic (see [`noted_by_guard`])
/// and lets the hook installed before tell those no guard reports (Rust's
/// prints them).
pub fn install_hook() {
    let previous = panic::take_hook();
    panic::set_hook(Box::new(move |info| {
        if !noted_by_guard(info) {
            previous(info);
        }
    }));
}

/// Whether `MEMLIVE_PANIC` names `from`.
fn asked_to_fail(from: Collector) -> bool {
    static ASKED: OnceLock<Option<Collector>> = OnceLock::new();
    *ASKED.get_or_init(|| std::env::var("MEMLIVE_PANIC").ok().and_then(|v| Collector::named(&v))) == Some(from)
}

/// Runs `body`, the loop of the collector `from`, on this thread. A panic
/// in it is reported by `report` as a `Fault` event at `clock()` that names
/// the layers in `stops`, and `None` is returned; `report` says whether it
/// could send it, and a panic it could not is kept (see [`kept`]).
/// `MEMLIVE_PANIC` naming the collector makes it panic first.
pub fn guard<T>(
    from: Collector,
    stops: Layers,
    clock: fn() -> u64,
    report: impl FnOnce(Event) -> bool,
    body: impl FnOnce() -> T,
) -> Option<T> {
    let run = move || {
        if asked_to_fail(from) {
            panic!("MEMLIVE_PANIC={} asked {} to fail", from.name(), from.describe());
        }
        body()
    };
    let outer = GUARDED.with(|g| g.replace(true));
    let outcome = panic::catch_unwind(AssertUnwindSafe(run));
    GUARDED.with(|g| g.set(outer));
    match outcome {
        Ok(v) => Some(v),
        Err(payload) => {
            let text = LAST.with(|l| l.borrow_mut().take()).unwrap_or_else(|| payload_text(&*payload));
            let fault = Event::new(clock(), from.source(), Body::Fault { from, stops, text: text.clone().into() });
            if !report(fault) {
                keep_text(std::thread::current().name(), &text);
            }
            None
        }
    }
}

/// Runs `f`, and gives what its panic said if one ends it: for code that reads
/// what nobody vouches for, whose failure is to cost that reading alone. The
/// panic is neither printed nor kept.
pub fn contained<T>(f: impl FnOnce() -> T) -> Result<T, String> {
    let outer = GUARDED.with(|g| g.replace(true));
    let outcome = panic::catch_unwind(AssertUnwindSafe(f));
    GUARDED.with(|g| g.set(outer));
    outcome.map_err(|payload| LAST.with(|l| l.borrow_mut().take()).unwrap_or_else(|| payload_text(&*payload)))
}

/// [`guard`], reporting on a collector's channel.
pub fn guard_sending<T>(
    from: Collector,
    stops: Layers,
    clock: fn() -> u64,
    out: &SyncSender<Message>,
    body: impl FnOnce() -> T,
) -> Option<T> {
    guard(from, stops, clock, |e| out.send(Message::Events(vec![e])).is_ok(), body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::Layer;

    #[test]
    fn a_panic_becomes_a_fault_with_its_message_and_place() {
        install_hook();
        let mut reported = Vec::new();
        let got = guard(
            Collector::Pages,
            Layers::of(&[Layer::Pages]),
            || 42,
            |e| {
                reported.push(e);
                true
            },
            || -> u32 { panic!("a malformed table") },
        );
        assert_eq!(got, None);
        let [e] = reported.as_slice() else { panic!("{reported:?}") };
        let Body::Fault { from, stops, text } = &e.body else { panic!("{e:?}") };
        assert_eq!((e.ts_ns, *from, *stops), (42, Collector::Pages, Layers::of(&[Layer::Pages])));
        assert!(text.starts_with("panicked at ") && text.contains("fault.rs:"), "{text}");
        assert!(text.ends_with(": a malformed table"), "{text}");
        // Without a panic, the loop's result.
        assert_eq!(guard(Collector::Pages, Layers::NONE, || 0, |_| unreachable!(), || 7), Some(7));
        // A report that could not be sent keeps the panic, with its thread.
        let thread = std::thread::Builder::new().name("mlv-test-fault".into());
        let unsent = thread
            .spawn(|| guard(Collector::Access, Layers::NONE, || 0, |_| false, || -> u32 { panic!("unsent") }))
            .unwrap();
        assert_eq!(join(unsent), Some(None));
        let unsent_kept = kept();
        assert!(
            unsent_kept
                .iter()
                .any(|k| k.starts_with("thread 'mlv-test-fault' panicked at ") && k.ends_with(": unsent"))
        );
        // A thread a panic ended, not guarded, is kept by the join.
        let unguarded = std::thread::Builder::new().name("mlv-test-join".into()).spawn(|| panic!("unguarded")).unwrap();
        assert_eq!(join(unguarded), None);
        assert_eq!(kept(), ["thread 'mlv-test-join' ended with a panic: unguarded"]);
    }
}
