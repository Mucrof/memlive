//! The system calls in progress that change the address space.
//!
//! The record of such a call comes as it returns. /proc shows what the call
//! does before that: the kernel takes a mapping out of the address space
//! first and frees its pages then, and it makes a mapping before it fills it
//! (`MAP_POPULATE`, `mlockall`). On the development machine a GiB takes some
//! 80 ms to free and 370 ms to fill, and a call may wait as long for one of
//! another thread. A comparison with /proc meanwhile would find a change that
//! nothing told, and count drift.
//!
//! So the kernel side keeps each call in a slot of an array map from its entry
//! to its return, and the poller reads the slots before and after it reads
//! the mappings (`mlv_proc::poller::PendingCalls`).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering, fence};

use mlv_core::PendingCall;
use mlv_ebpf_common::{CallSlot, calls, kind, role};
use mlv_proc::clock::monotonic_ns;
use mlv_proc::poller::PendingCalls;

use crate::mapped_array::MappedArray;
use crate::translate::pending_changes;

/// How long a call may take whatever it changes, and how many bytes a second
/// it gets through at the least, as when it reads what it maps from a slow
/// disk. One that takes longer has returned, unseen: the kernel skipped the
/// program at its return (see [`crate::skips`]). Its change is for the next
/// comparison to find, so it must not be left alone for good.
const PATIENCE_NS: u64 = 5_000_000_000;
const SLOWEST: u64 = 64 << 20;

/// The words of a slot.
const WORDS: u32 = (size_of::<CallSlot>() / 8) as u32;

/// The calls in progress of the processes one tracer traces.
pub(crate) struct Calls {
    slots: MappedArray<CallSlot>,
    /// Set when the reader failed: no event tells what a call did any more.
    failed: Arc<AtomicBool>,
}

impl std::fmt::Debug for Calls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Calls").finish_non_exhaustive()
    }
}

impl Calls {
    pub(crate) fn new(slots: MappedArray<CallSlot>, failed: Arc<AtomicBool>) -> Calls {
        Calls { slots, failed }
    }

    /// The call in slot `i`. Its thread may return from it and enter
    /// another while it is read: it is then read again.
    fn call(&self, i: u32) -> Option<CallSlot> {
        let word = |w: u32| self.slots.get(i * WORDS + w);
        loop {
            let thread = word(0);
            if thread == 0 {
                return None;
            }
            fence(Ordering::Acquire);
            let (what, entry_ns) = (word(1), word(2));
            let args = std::array::from_fn(|a| word(3 + a as u32));
            fence(Ordering::Acquire);
            if (word(0), word(2)) == (thread, entry_ns) {
                return Some(CallSlot { thread, kind: what as u32, role: (what >> 32) as u32, entry_ns, args });
            }
        }
    }
}

impl PendingCalls for Calls {
    fn pending(&self, pid: u32) -> Vec<PendingCall> {
        if self.failed.load(Ordering::Acquire) {
            return Vec::new();
        }
        let now = monotonic_ns();
        let calls = (0..calls::SLOTS).filter_map(|i| self.call(i));
        calls
            .filter(|c| changes_memory_of(c, pid) && !overdue(c, now))
            .flat_map(|c| {
                let call = move |change| PendingCall { tid: c.thread as u32, entry_ns: c.entry_ns, change };
                pending_changes(c.kind, &c.args).into_iter().map(call)
            })
            .collect()
    }
}

/// Whether `c` may change the address space of process `pid`: it is a call of
/// its own, or of a process that shares the memory of another. Which one's
/// is not known here, and taking it for `pid`'s only leaves a few addresses
/// for the next comparison.
fn changes_memory_of(c: &CallSlot, pid: u32) -> bool {
    (c.thread >> 32) as u32 == pid || matches!(c.role, role::SHARES_MEMORY | role::SHARES_FORKED)
}

/// Whether `c` should have returned by `now` (see [`PATIENCE_NS`]).
fn overdue(c: &CallSlot, now: u64) -> bool {
    let bytes = match c.kind {
        kind::MREMAP => c.args[1].max(c.args[2]),
        // Where the break was is not among its arguments, nor a segment's
        // size.
        kind::BRK | kind::SHMAT | kind::SHMDT => 0,
        _ => c.args[1],
    };
    let allowed = PATIENCE_NS.saturating_add((bytes / SLOWEST).saturating_mul(1_000_000_000));
    c.entry_ns != 0 && now.saturating_sub(c.entry_ns) > allowed
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The slot's fields are where `Calls::call` reads them.
    #[test]
    fn a_slot_is_read_by_words() {
        use std::mem::offset_of;
        assert_eq!(WORDS, 8);
        let at = [offset_of!(CallSlot, thread), offset_of!(CallSlot, kind), offset_of!(CallSlot, role)];
        assert_eq!(at, [0, 8, 12]);
        assert_eq!([offset_of!(CallSlot, entry_ns), offset_of!(CallSlot, args)], [16, 24]);
    }

    #[test]
    fn a_call_is_waited_for_by_its_size_and_not_for_good() {
        let call =
            |kind, len| CallSlot { kind, entry_ns: 1_000_000_000, args: [0x1000, len, 0, 0, 0], ..Default::default() };
        let after = |secs: u64| (1 + secs) * 1_000_000_000;
        let small = call(kind::MUNMAP, 4096);
        assert!(!overdue(&small, after(4)));
        assert!(overdue(&small, after(6)));
        let large = call(kind::MMAP, 4 << 30);
        assert!(!overdue(&large, after(60)), "4 GiB at 64 MiB a second");
        assert!(overdue(&large, after(70)));
        assert!(overdue(&call(kind::BRK, u64::MAX), after(6)), "brk has one argument");
        // Not timed yet: entered this instant.
        assert!(!overdue(&CallSlot { entry_ns: 0, ..small }, after(60)));
        assert!(!overdue(&call(kind::MMAP, u64::MAX), u64::MAX), "no overflow");
    }

    /// A call of a process that shares some other's memory is told to all.
    #[test]
    fn calls_are_told_to_the_processes_whose_memory_they_may_change() {
        let call = |pid: u64, role| CallSlot { thread: pid << 32 | 77, role, ..Default::default() };
        assert!(changes_memory_of(&call(5, role::TARGET), 5));
        assert!(!changes_memory_of(&call(6, role::FORKED), 5));
        assert!(changes_memory_of(&call(6, role::SHARES_MEMORY), 5));
        assert!(changes_memory_of(&call(6, role::SHARES_FORKED), 5));
    }
}
