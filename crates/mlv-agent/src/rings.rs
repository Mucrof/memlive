//! The memory file with the rings, in the program's memory.
//!
//! The file has rings for thousands of threads, by default 380 MiB of them. A
//! program that mapped it whole would miss those addresses if it has a limit on
//! them (`ulimit -v`), and that much memory if it locks its own (`mlockall`). So
//! the program maps the header and the rings' headers as the agent starts, and
//! the rings' data in chunks ([`Layout::chunk_bytes`]), each as a thread gets the
//! first ring there.
//!
//! # Mapping without a descriptor
//!
//! The program may have closed its descriptor of the file by then, and may not
//! open another. But the kernel makes a second mapping of a shared file from the
//! first: `mremap` does, if it is told that the mapping to move is 0 bytes long.
//! The new mapping begins at the same page of the file, and can be longer than the
//! first. So it goes on to the chunk, and what lies before the chunk is unmapped
//! again.
//!
//! # Without a lock
//!
//! Any thread can need a chunk at any time: in a signal handler that interrupted
//! the mapping of the same chunk, or in a forked child, where the thread that was
//! at it does not exist. So none waits for another. Each maps the chunk for
//! itself, and one system call or one atomic exchange puts it in its place. Two
//! threads that do so at once put the same pages there.
//!
//! # Nothing is unmapped
//!
//! The agent stops while threads are inside it, about to write into a ring. What
//! it mapped therefore stays mapped, without its pages ([`Rings::release`]). When
//! memlive attaches again, its new file goes to the same addresses. So a program
//! gives up the addresses of its largest session, however many it has.
//!
//! # Locked memory
//!
//! A program that locks its memory into RAM (`mlockall`) locks the agent's too.
//! The kernel makes every page of the rings then, and those of each chunk that is
//! mapped from a locked one. So the agent unlocks what it has mapped as soon as
//! the program has locked it ([`Rings::unlock`]), and as it begins in a running
//! program, which may have locked all that it maps later.
//!
//! It leaves `munlock` alone otherwise. A program can give up the system calls that
//! it does not need (seccomp), and the kernel ends it if one is made all the same.
//! The calls that are made here at any time are those that malloc makes, too.

use core::ffi::{c_int, c_void};
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

use mlv_ebpf_common::agent::{Header, Layout, MOST_CHUNKS, RingHeader};

use crate::sys;

/// Most chunks mapped at once on the way to a chunk far off.
const STEP: usize = 4;

/// The memory file of the session, as the program has it mapped.
pub(crate) struct Rings {
    /// The session, counted from 1: each start of the agent from a memory file
    /// begins one. A program that memlive left can be attached to again, and its
    /// threads then still name the rings that they had before.
    session: AtomicU32,
    /// The sizes in the file's [`Layout`].
    slots: AtomicU32,
    large_rings: AtomicU32,
    ring_bytes: AtomicU32,
    small_ring_bytes: AtomicU32,
    fallback_bytes: AtomicU32,
    /// Where the file begins, and how many bytes are mapped there: up to the
    /// rings' data.
    base: AtomicUsize,
    head: AtomicUsize,
    /// Bytes of a chunk.
    chunk: AtomicUsize,
    chunks: [Chunk; MOST_CHUNKS],
}

/// A chunk of the rings' data.
struct Chunk {
    /// Its [`Place`], 0 until it has one.
    place: AtomicUsize,
    /// The session whose file is mapped there.
    session: AtomicU32,
}

/// The address of a chunk, and in the bits below a page's how much room there is:
/// the power of two. The chunks of another session can be of another size, since
/// memlive chooses the rings' sizes by the memory that the program can still have.
#[derive(Clone, Copy)]
struct Place(usize);

impl Chunk {
    fn at(&self) -> usize {
        Place(self.place.load(Ordering::Relaxed)).at()
    }
}

impl Place {
    const ROOM: usize = 0xfff;

    fn new(at: usize, len: usize) -> Place {
        Place(at | len.ilog2() as usize)
    }

    fn at(self) -> usize {
        self.0 & !Place::ROOM
    }

    /// How much room there is, 0 for none.
    fn room(self) -> usize {
        if self.0 == 0 { 0 } else { 1 << (self.0 & Place::ROOM) }
    }
}

/// A mapping of the file, from its byte `offset` on.
struct Mapped {
    at: usize,
    offset: usize,
    len: usize,
    /// Whether it is there only to make another from it.
    passing: bool,
}

impl Mapped {
    fn end(&self) -> usize {
        self.offset + self.len
    }

    /// Maps `len` bytes of the file, from this mapping's last page on, and
    /// unmaps this one if it is in passing.
    unsafe fn next(self, len: usize) -> Option<Mapped> {
        let last = self.len - page();
        let at = self.at + last;
        let new = sys(libc::SYS_mremap, [at as u64, 0, len as u64, libc::MREMAP_MAYMOVE as u64, 0, 0]);
        let offset = self.offset + last;
        self.done();
        (new != -1).then_some(Mapped { at: new as usize, offset, len, passing: true })
    }

    unsafe fn done(self) {
        if self.passing {
            unmap(self.at, self.len);
        }
    }
}

unsafe fn unmap(at: usize, len: usize) {
    if len != 0 {
        sys(libc::SYS_munmap, [at as u64, len as u64, 0, 0, 0, 0]);
    }
}

unsafe fn unlock(at: usize, len: usize) {
    if len != 0 {
        sys(libc::SYS_munlock, [at as u64, len as u64, 0, 0, 0, 0]);
    }
}

fn page() -> usize {
    // SAFETY: a plain call.
    unsafe { libc::sysconf(libc::_SC_PAGESIZE) as usize }
}

impl Rings {
    pub(crate) const fn none() -> Rings {
        Rings {
            session: AtomicU32::new(0),
            slots: AtomicU32::new(0),
            large_rings: AtomicU32::new(0),
            ring_bytes: AtomicU32::new(0),
            small_ring_bytes: AtomicU32::new(0),
            fallback_bytes: AtomicU32::new(0),
            base: AtomicUsize::new(0),
            head: AtomicUsize::new(0),
            chunk: AtomicUsize::new(0),
            chunks: [const { Chunk { place: AtomicUsize::new(0), session: AtomicU32::new(0) } }; MOST_CHUNKS],
        }
    }

    /// Begins a session with the file `fd`, laid out as `layout` says: maps the
    /// header and the rings' headers. `running` says that the program was not
    /// started with the agent just now. Returns whether it could.
    pub(crate) unsafe fn begin(&self, fd: c_int, layout: Layout, running: bool) -> bool {
        let (head, chunk) = (layout.data_start(), layout.chunk_bytes());
        // From here on, a thread that has a ring takes a new one.
        self.session.fetch_add(1, Ordering::AcqRel);
        // Over the headers of the session before: a thread can be reading them.
        let earlier = self.base.load(Ordering::Relaxed);
        let again = earlier != 0 && self.head.load(Ordering::Relaxed) == head;
        let (at, fixed) = if again { (earlier, libc::MAP_FIXED) } else { (0, 0) };
        let prot = libc::PROT_READ | libc::PROT_WRITE;
        let base = crate::sys_mmap(at as *mut c_void, head, prot, libc::MAP_SHARED | fixed, fd, 0);
        if base == libc::MAP_FAILED {
            return false;
        }
        if running {
            // Locked, if the program locks all that it maps (`MCL_FUTURE`).
            unlock(base as usize, head);
        }
        // Left out of the program's core dumps, as the chunks are then too: a dump
        // reads every page of a shared mapping, and so makes those that are not
        // there. They count as the program's memory, which can run out on the way.
        sys(libc::SYS_madvise, [base as u64, head as u64, libc::MADV_DONTDUMP as u64, 0, 0, 0]);
        self.chunk.store(chunk, Ordering::Relaxed);
        self.slots.store(layout.slots, Ordering::Relaxed);
        self.large_rings.store(layout.large_rings, Ordering::Relaxed);
        self.ring_bytes.store(layout.ring_bytes, Ordering::Relaxed);
        self.small_ring_bytes.store(layout.small_ring_bytes, Ordering::Relaxed);
        self.fallback_bytes.store(layout.fallback_bytes, Ordering::Relaxed);
        self.head.store(head, Ordering::Relaxed);
        self.base.store(base as usize, Ordering::Release);
        true
    }

    /// Whether a session has begun. The functions below need one.
    pub(crate) fn mapped(&self) -> bool {
        self.base.load(Ordering::Relaxed) != 0
    }

    #[inline(always)]
    pub(crate) fn session(&self) -> u32 {
        self.session.load(Ordering::Relaxed)
    }

    /// How many threads can have a ring. The fallback ring has this index.
    #[inline(always)]
    pub(crate) fn slots(&self) -> u32 {
        self.slots.load(Ordering::Relaxed)
    }

    /// Bytes of data in ring `i`.
    pub(crate) fn size(&self, i: u32) -> u32 {
        self.layout().size(i)
    }

    fn layout(&self) -> Layout {
        Layout {
            slots: self.slots(),
            large_rings: self.large_rings.load(Ordering::Relaxed),
            ring_bytes: self.ring_bytes.load(Ordering::Relaxed),
            small_ring_bytes: self.small_ring_bytes.load(Ordering::Relaxed),
            fallback_bytes: self.fallback_bytes.load(Ordering::Relaxed),
        }
    }

    #[inline(always)]
    pub(crate) fn header(&self) -> &'static Header {
        // SAFETY: the file begins with its header, and stays mapped.
        unsafe { &*(self.base.load(Ordering::Relaxed) as *const Header) }
    }

    #[inline(always)]
    pub(crate) unsafe fn ring(&self, i: u32) -> &'static RingHeader {
        &*((self.base.load(Ordering::Relaxed) + Layout::header(i)) as *const RingHeader)
    }

    /// Where the data of ring `i` is, None if the program cannot map it.
    pub(crate) unsafe fn data(&self, i: u32) -> Option<*mut u8> {
        let offset = self.layout().data(i) - self.head.load(Ordering::Relaxed);
        let len = self.chunk.load(Ordering::Relaxed);
        let (i, within) = (offset / len, offset % len);
        let c = &self.chunks[i];
        let at = if c.session.load(Ordering::Acquire) == self.session() { c.at() } else { self.map_chunk(i)? };
        Some((at + within) as *mut u8)
    }

    /// Maps chunk `i`, at its place if it has one already; its address.
    #[cold]
    unsafe fn map_chunk(&self, i: usize) -> Option<usize> {
        let _errno = crate::KeepErrno::new();
        let session = self.session();
        let len = self.chunk.load(Ordering::Relaxed);
        let new = self.map(self.head.load(Ordering::Relaxed) + i * len, len)?;
        let c = &self.chunks[i];
        let taken = c.place.try_update(Ordering::AcqRel, Ordering::Acquire, |place| {
            (Place(place).room() < len).then_some(Place::new(new, len).0)
        });
        let at = match taken {
            Ok(_) => new,
            // It has a place of an earlier session, or another thread was faster.
            Err(place) => {
                let at = Place(place).at();
                let how = (libc::MREMAP_MAYMOVE | libc::MREMAP_FIXED) as u64;
                if sys(libc::SYS_mremap, [new as u64, len as u64, len as u64, how, at as u64, 0]) == -1 {
                    unmap(new, len);
                    return None;
                }
                at
            }
        };
        c.session.store(session, Ordering::Release);
        Some(at)
    }

    /// Maps `len` bytes of the file from its byte `offset` on; their address.
    unsafe fn map(&self, offset: usize, len: usize) -> Option<usize> {
        let step = STEP * self.chunk.load(Ordering::Relaxed);
        let mut from = self.nearest_below(offset);
        loop {
            let before = offset - (from.end() - page());
            if before <= step {
                let new = from.next(before + len)?;
                unmap(new.at, before);
                return Some(new.at + before);
            }
            // In steps: the way takes addresses too, for a moment, and the
            // program may be short of them.
            from = from.next(step)?;
        }
    }

    /// What the program has mapped of the file closest before its byte `offset`.
    fn nearest_below(&self, offset: usize) -> Mapped {
        let (head, len) = (self.head.load(Ordering::Relaxed), self.chunk.load(Ordering::Relaxed));
        let there = |i: &usize| self.chunks[*i].session.load(Ordering::Acquire) == self.session();
        match (0..(offset - head) / len).rev().find(there) {
            Some(i) => Mapped { at: self.chunks[i].at(), offset: head + i * len, len, passing: false },
            None => self.headers(),
        }
    }

    /// The header and the rings' headers.
    fn headers(&self) -> Mapped {
        let (at, len) = (self.base.load(Ordering::Relaxed), self.head.load(Ordering::Relaxed));
        Mapped { at, offset: 0, len, passing: false }
    }

    /// Unlocks all that is mapped of the file: the program has locked its memory.
    #[cold]
    pub(crate) unsafe fn unlock(&self) {
        unlock(self.base.load(Ordering::Relaxed), self.head.load(Ordering::Relaxed));
        for c in &self.chunks {
            let place = Place(c.place.load(Ordering::Acquire));
            unlock(place.at(), place.room());
        }
    }

    /// Gives the pages of the rings of session `session` back to the system, for
    /// every process that maps the file. Its first page stays: the header there
    /// says that the agent has stopped, and what was lost.
    #[cold]
    pub(crate) unsafe fn release(&self, session: u32) {
        let headers = self.headers();
        self.punch(session, headers.at + page(), headers.len - page());
        // The data up to that of the last ring that a thread had: the pages after
        // it were never made.
        let end = match self.header().slots_used.load(Ordering::Acquire).min(self.slots()) {
            0 => headers.len + self.size(self.slots()) as usize,
            used => self.layout().data(used - 1) + self.size(used - 1) as usize,
        };
        if !self.release_data(session, end) {
            // The program has no addresses left for that: what it has mapped goes.
            for c in self.chunks.iter().filter(|c| c.session.load(Ordering::Acquire) == session) {
                self.punch(session, c.at(), self.chunk.load(Ordering::Relaxed));
            }
        }
        sys(libc::SYS_madvise, [headers.at as u64, page() as u64, libc::MADV_DONTNEED as u64, 0, 0, 0]);
    }

    /// Gives back the pages of the rings' data up to byte `end` of the file, also
    /// where other processes have it mapped and this one does not: it maps the
    /// file step by step. Returns whether it could.
    unsafe fn release_data(&self, session: u32, end: usize) -> bool {
        let step = STEP * self.chunk.load(Ordering::Relaxed);
        let mut piece = self.headers();
        while piece.end() < end {
            let left = end - piece.end() + page();
            match piece.next(left.min(step)) {
                Some(next) => piece = next,
                None => return false,
            }
            self.punch(session, piece.at, piece.len);
        }
        piece.done();
        true
    }

    /// Takes the pages of `len` bytes at `at` out of the file, for every process
    /// that maps it. Not once a later session has begun: its file is at the same
    /// addresses.
    unsafe fn punch(&self, session: u32, at: usize, len: usize) {
        if self.session.load(Ordering::Acquire) != session {
            return;
        }
        let remove = || sys(libc::SYS_madvise, [at as u64, len as u64, libc::MADV_REMOVE as u64, 0, 0, 0]) == 0;
        // Refused for memory that is locked.
        if !remove() && *libc::__errno_location() == libc::EINVAL {
            unlock(at, len);
            remove();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Rings of 4 KiB and more in chunks of 64 KiB, more than one step from the
    /// first to the last.
    const LAYOUT: Layout = Layout {
        slots: 300,
        large_rings: 20,
        ring_bytes: 32 << 10,
        small_ring_bytes: 4 << 10,
        fallback_bytes: 8 << 10,
    };

    /// A memory file laid out as `layout`. In the first word of each ring's data is
    /// `mark` and the ring's number.
    fn file(layout: Layout, mark: u64) -> c_int {
        // SAFETY: plain calls, whose results are checked.
        unsafe {
            let fd = libc::memfd_create(c"rings".as_ptr(), 0);
            assert!(fd >= 0 && libc::ftruncate(fd, layout.total_bytes() as libc::off_t) == 0);
            for i in 0..=layout.slots {
                let word = mark + u64::from(i);
                let at = layout.data(i) as libc::off_t;
                assert_eq!(libc::pwrite(fd, (&raw const word).cast(), 8, at), 8);
            }
            fd
        }
    }

    /// A session of `rings` with a file of its own, whose descriptor is closed
    /// again.
    fn begin_with(rings: &Rings, layout: Layout, mark: u64) {
        let fd = file(layout, mark);
        // SAFETY: the file is laid out as said.
        unsafe {
            assert!(rings.begin(fd, layout, false));
            libc::close(fd);
        }
    }

    fn begin(rings: &Rings, mark: u64) {
        begin_with(rings, LAYOUT, mark);
    }

    /// The address of each ring's data, which has the marks of the session.
    fn places(rings: &Rings, mark: u64, order: impl Iterator<Item = u32>) -> Vec<(u32, usize)> {
        let of = |i| {
            // SAFETY: a session has begun, and no thread writes into the rings.
            let (data, word) = unsafe {
                let data = rings.data(i).expect("addresses are free");
                (data as usize, data.cast::<u64>().read())
            };
            assert_eq!(word, mark + u64::from(i), "ring {i}");
            (i, data)
        };
        let mut all: Vec<_> = order.map(of).collect();
        all.sort_unstable();
        all
    }

    /// No two rings share memory, and each lies in one chunk.
    #[test]
    fn rings_lie_apart() {
        let layouts = [
            LAYOUT,
            Layout {
                slots: 4096,
                large_rings: 128,
                ring_bytes: 1 << 20,
                small_ring_bytes: 64 << 10,
                fallback_bytes: 4 << 20,
            },
            Layout { slots: 2, large_rings: 128, ring_bytes: 4096, small_ring_bytes: 64 << 10, fallback_bytes: 4096 },
            Layout { slots: 9, large_rings: 3, ring_bytes: 1024, small_ring_bytes: 128 << 10, fallback_bytes: 2048 },
            Layout {
                slots: 1 << 16,
                large_rings: 0,
                ring_bytes: 1024,
                small_ring_bytes: 64 << 10,
                fallback_bytes: 1024,
            },
        ];
        for l in layouts {
            let (start, chunk) = (l.data_start(), l.chunk_bytes());
            assert!(Layout::header(l.slots + 1) <= start && start.is_multiple_of(64 << 10));
            assert!(l.total_bytes() - start <= chunk * MOST_CHUNKS, "{l:?}");
            let mut end = start;
            for i in core::iter::once(l.slots).chain(0..l.slots) {
                let (from, to) = (l.data(i), l.data(i) + l.size(i) as usize);
                assert!(from >= end, "ring {i} of {l:?} begins in the one before");
                assert_eq!((from - start) / chunk, (to - 1 - start) / chunk, "ring {i} of {l:?} is in two chunks");
                end = to;
            }
            assert!(end <= l.total_bytes());
        }
    }

    /// Chunks are mapped in any order and without a descriptor, and the files of
    /// later sessions go to the same addresses.
    #[test]
    fn sessions_use_the_same_addresses() {
        let rings = Rings::none();
        begin(&rings, 1000);
        // The last first: it is the farthest from what is mapped.
        let first = places(&rings, 1000, (0..=LAYOUT.slots).rev());
        assert_eq!(places(&rings, 1000, 0..=LAYOUT.slots), first, "mapped once");
        begin(&rings, 5000);
        assert_eq!(
            places(&rings, 5000, (0..=LAYOUT.slots).step_by(7)),
            first.iter().copied().step_by(7).collect::<Vec<_>>()
        );
        begin(&rings, 9000);
        assert_eq!(places(&rings, 9000, 0..=LAYOUT.slots), first);
    }

    /// The chunks of a session with smaller rings go where larger ones were, and
    /// larger ones do not: what lies after the place is the program's.
    #[test]
    fn chunks_go_where_there_is_room() {
        let larger = Layout { fallback_bytes: 256 << 10, ..LAYOUT };
        assert!(larger.chunk_bytes() > LAYOUT.chunk_bytes());
        let rings = Rings::none();
        let chunks = |layout: Layout, mark| -> Vec<usize> {
            begin_with(&rings, layout, mark);
            places(&rings, mark, 0..=layout.slots);
            let n = (layout.total_bytes() - layout.data_start()) / layout.chunk_bytes();
            rings.chunks[..n].iter().map(Chunk::at).collect()
        };
        let small = chunks(LAYOUT, 1000);
        let large = chunks(larger, 5000);
        assert!(small.len() > large.len() && large.iter().all(|at| !small.contains(at)), "{small:x?} {large:x?}");
        assert_eq!(chunks(LAYOUT, 9000), [&large[..], &small[large.len()..]].concat());
        assert_eq!(chunks(larger, 3000), large);
    }

    /// Threads that need the same chunk at once get it at one address, and lose
    /// nothing that another writes there meanwhile.
    #[test]
    fn threads_map_the_same_chunks_at_once() {
        let rings = Rings::none();
        for session in 0..50 {
            let mark = 1000 * (session + 1);
            begin(&rings, mark);
            let all = std::thread::scope(|s| {
                let threads: Vec<_> = (0..4)
                    .map(|t| {
                        let rings = &rings;
                        s.spawn(move || {
                            let all = places(rings, mark, 0..=LAYOUT.slots);
                            for &(_, at) in &all {
                                // SAFETY: a word of the ring's data that is this
                                // thread's alone.
                                unsafe { ((at + 8 * (t + 1)) as *mut u64).write(mark) };
                            }
                            all
                        })
                    })
                    .collect();
                threads.into_iter().map(|t| t.join().unwrap()).collect::<Vec<_>>()
            });
            assert!(all.iter().all(|a| *a == all[0]));
            for &(i, at) in &all[0] {
                // SAFETY: the threads that wrote have ended.
                let words = unsafe { core::slice::from_raw_parts((at + 8) as *const u64, 4) };
                assert_eq!(words, [mark; 4], "ring {i}");
            }
        }
    }

    /// What a session gives back is the whole file but for its first page, also
    /// where another process has it mapped; and nothing of a later session's.
    #[test]
    fn a_session_gives_its_pages_back() {
        let rings = Rings::none();
        let fd = file(LAYOUT, 1000);
        let held = |fd| {
            // SAFETY: a plain call with a valid out-pointer.
            unsafe {
                let mut st: libc::stat = core::mem::zeroed();
                assert_eq!(libc::fstat(fd, &mut st), 0);
                st.st_blocks as usize * 512
            }
        };
        // SAFETY: the file is laid out as said, and no thread writes into it.
        unsafe {
            assert!(rings.begin(fd, LAYOUT, false));
            rings.header().slots_used.store(LAYOUT.slots, Ordering::Relaxed);
            // Of all the chunks, the program has one mapped.
            assert!(rings.data(40).is_some());
            assert!(held(fd) > 20 * page());
            rings.release(rings.session() - 1);
            assert!(held(fd) > 20 * page(), "a session that is over gives nothing back");
            rings.release(rings.session());
            assert!(held(fd) <= page(), "{} bytes are left", held(fd));
            assert_eq!(rings.header().slots_used.load(Ordering::Relaxed), LAYOUT.slots, "the header stays");
            libc::close(fd);
        }
    }
}
