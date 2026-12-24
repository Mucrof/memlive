//! How far up a walk may read the stack that it starts on.
//!
//! Every page between the stack pointer and the top of a thread's own stack is
//! mapped, so a walk on that stack may read all of it.
//!
//! # Stacks that the program makes
//!
//! A program can also run code on memory of its own: coroutines, fibers, the
//! alternate stack of a signal handler. Such a stack ends with a guard page
//! above it, or with nothing mapped there. A walk should stop at its first
//! frame, but hand-written code that starts a stack often leaves nothing that
//! says so. The walk then goes on past the end, and ends the program there.
//!
//! On such a stack, a walk reads the pages of the agent's own frames, which are
//! in use, and each page above them only once the kernel has said that it can be
//! read ([`readable`]). That is one system call for each of those pages, in each
//! walk: a program does not say when it gives a stack back, so no answer holds
//! for longer.
//!
//! # Telling the two apart
//!
//! The top of a thread's own stack is known ([`crate::stack_top`]), but not how
//! far down it reaches. The first walk asks the kernel about every page from the
//! stack pointer to the top. If all of them can be read, the walk is on the
//! thread's own stack. That stack stays for as long as the thread does, so only
//! a call from further down asks again, about the pages in between.
//!
//! On a stack of the program's own the answer is no, after a system call for
//! each page up to its end. The question is put again only after 64 more calls,
//! and then after twice as many each time.

use core::cell::Cell;
use core::ffi::c_int;

/// The smallest size of a page: a larger one is asked about in parts.
const PAGE: usize = 4096;

/// The most that a thread's own stack is taken to hold.
const LARGEST: usize = 1 << 30;

/// The most that a walk reads of a stack the program made. A frame pointer
/// that holds anything at all could otherwise have every page of a large
/// mapping asked about.
const FARTHEST: usize = 1 << 20;

/// A thread's own stack, as far as it is known.
pub(crate) struct OwnStack {
    /// Past the highest address that a frame can be at, or 0 while unknown.
    top: Cell<usize>,
    /// Every page from here to the top can be read.
    low: Cell<usize>,
    /// The calls to come before the pages below `low` are asked about again,
    /// and how many it was the last time.
    wait: Cell<u32>,
    waited: Cell<u32>,
}

impl OwnStack {
    pub(crate) const fn unknown() -> OwnStack {
        OwnStack { top: Cell::new(0), low: Cell::new(0), wait: Cell::new(0), waited: Cell::new(0) }
    }

    /// The thread's stack ends at `top`.
    pub(crate) fn ends_at(&self, top: usize) {
        self.top.set(top);
        self.low.set(top);
        self.wait.set(0);
        self.waited.set(0);
    }

    /// What a walk may read that starts at the stack pointer `sp`, and that goes
    /// on from a word at `used`, further up in a frame that is in use.
    #[inline(always)]
    pub(crate) fn from(&self, sp: usize, used: usize) -> Reach {
        let top = self.top.get();
        if sp < top && (sp >= self.low.get() || self.holds(sp)) {
            return Reach { low: sp, known: Cell::new(top), end: Cell::new(top) };
        }
        Reach { low: sp, known: Cell::new((used | (PAGE - 1)) + 1), end: Cell::new(sp.saturating_add(FARTHEST)) }
    }

    /// Whether `sp`, below what is known of the stack, is on it: whether every
    /// page in between can be read.
    #[cold]
    fn holds(&self, sp: usize) -> bool {
        let known = self.low.get();
        if known - sp > LARGEST {
            return false;
        }
        if self.wait.get() > 0 {
            self.wait.set(self.wait.get() - 1);
            return false;
        }
        let page = sp & !(PAGE - 1);
        if !(page + PAGE..known).step_by(PAGE).all(readable) {
            let calls = (self.waited.get() * 2).clamp(64, 1 << 20);
            self.waited.set(calls);
            self.wait.set(calls);
            return false;
        }
        self.low.set(page);
        true
    }
}

/// What one walk may read: the words from the stack pointer it started at up to
/// an end that is known or found out on the way.
pub(crate) struct Reach {
    low: usize,
    /// Every page from `low` to here can be read.
    known: Cell<usize>,
    /// Nothing from here on is read.
    end: Cell<usize>,
}

impl Reach {
    /// Whether the `len` bytes at `at` are known to be where the walk may read, without
    /// asking.
    #[inline(always)]
    pub(crate) fn has(&self, at: usize, len: usize) -> bool {
        at & 7 == 0 && at >= self.low && at < self.known.get() && self.known.get() - at >= len
    }

    /// The word at `at`, if the walk may read it.
    #[inline(always)]
    pub(crate) fn word(&self, at: u64) -> Option<u64> {
        let at = at as usize;
        if at & 7 != 0 || at < self.low || (at >= self.known.get() && !self.extends_to(at)) {
            return None;
        }
        // SAFETY: a whole word, on a page of the calling thread's stack that
        // can be read (see the module's documentation).
        Some(unsafe { *(at as *const u64) })
    }

    #[cold]
    fn extends_to(&self, at: usize) -> bool {
        while at >= self.known.get() {
            let next = self.known.get();
            if at >= self.end.get() || !readable(next) {
                self.end.set(next.min(self.end.get()));
                return false;
            }
            self.known.set(next + PAGE);
        }
        true
    }
}

/// Whether the page that starts at `page` can be read. The kernel tells: asked
/// to change the signal mask, it first copies the new mask from there, and then
/// looks at what to do with it. Here that is a value it does not know, so the
/// mask stays as it is. The call fails with EFAULT where nothing can be read, and
/// with EINVAL otherwise. It succeeds for address 0, which stands for no new mask: no
/// program has anything there.
pub(crate) fn readable(page: usize) -> bool {
    const UNKNOWN: c_int = -1;
    let _errno = crate::KeepErrno::new();
    // SAFETY: the kernel checks the address; the call has no effect.
    unsafe {
        let answer = libc::syscall(libc::SYS_rt_sigprocmask, UNKNOWN, page, core::ptr::null::<u8>(), 8usize);
        answer == -1 && *libc::__errno_location() == libc::EINVAL
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `pages` pages, of which those that `closed` names cannot be read. They
    /// are left mapped, for the test's process ends soon.
    fn mapped(pages: usize, closed: &[usize]) -> usize {
        let (len, prot) = (pages * PAGE, libc::PROT_READ | libc::PROT_WRITE);
        // SAFETY: a new mapping, and changes to its own pages.
        unsafe {
            let at = libc::mmap(core::ptr::null_mut(), len, prot, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0);
            assert_ne!(at, libc::MAP_FAILED);
            for &i in closed {
                assert_eq!(libc::mprotect(at.add(i * PAGE), PAGE, libc::PROT_NONE), 0);
            }
            at as usize
        }
    }

    #[test]
    fn the_kernel_says_what_can_be_read() {
        let at = mapped(3, &[1]);
        // SAFETY: a page of the mapping made above.
        unsafe { assert_eq!(libc::munmap((at + 2 * PAGE) as *mut libc::c_void, PAGE), 0) };
        // SAFETY: this thread's own errno.
        unsafe { *libc::__errno_location() = libc::ENOENT };
        assert_eq!([0, 1, 2].map(|i| readable(at + i * PAGE)), [true, false, false], "read-write, guard, unmapped");
        assert!(!readable(0));
        assert_eq!(std::io::Error::last_os_error().raw_os_error(), Some(libc::ENOENT));
    }

    /// A stack of the program's own, two pages below a guard page: a walk reads
    /// to its end and no further, wherever it is led.
    #[test]
    fn a_walk_ends_where_a_stack_of_the_programs_own_does() {
        let at = mapped(4, &[2]);
        let own = OwnStack::unknown();
        // The thread's own stack is above all this.
        own.ends_at(at + 4 * PAGE);
        let reach = own.from(at + 8, at + 8);
        let word = |off: usize| reach.word((at + off) as u64);
        assert_eq!(word(0), None, "below the stack pointer");
        assert_eq!(word(12), None, "half a word");
        assert_eq!([word(8), word(PAGE), word(2 * PAGE - 8)], [Some(0); 3]);
        assert_eq!([word(2 * PAGE), word(3 * PAGE), word(FARTHEST + PAGE)], [None; 3]);
        assert_eq!(word(16), Some(0), "what could be read still can");
        assert_eq!(own.from(at + 8, at + PAGE).known.get(), at + 2 * PAGE, "a page in use is not asked about");
    }

    /// The pages of a thread's own stack are asked about once, as far down as it
    /// was seen to reach; a stack of the program's own never passes for it.
    #[test]
    fn a_threads_own_stack_is_known_from_its_top_down() {
        let at = mapped(8, &[1]);
        let own = OwnStack::unknown();
        own.ends_at(at + 8 * PAGE);
        let known = |sp: usize| own.from(sp, sp).known.get();
        assert_eq!(known(at + 5 * PAGE + 64), at + 8 * PAGE);
        assert_eq!(own.low.get(), at + 5 * PAGE);
        assert_eq!(known(at + 2 * PAGE + 64), at + 8 * PAGE);
        assert_eq!(own.low.get(), at + 2 * PAGE);
        // Below the guard page.
        assert_eq!(known(at + 64), at + PAGE);
        assert_eq!((own.low.get(), own.wait.get()), (at + 2 * PAGE, 64));
        for _ in 0..65 {
            known(at + 64);
        }
        assert_eq!((own.low.get(), own.wait.get()), (at + 2 * PAGE, 128));
    }
}
