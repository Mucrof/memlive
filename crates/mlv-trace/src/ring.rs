//! The eBPF programs' ring buffer (`EVENTS`), read by memlive's own code.
//!
//! aya's reader gives each record's room back as it reads it. This one keeps
//! the last record it read unreturned until its next round, while records
//! come. The programs ask the kernel to wake the reader only when it has read
//! everything (the ring buffer's default, see their `wake_flags`): a reader
//! that keeps a record is never caught up, and no record wakes it. Once it
//! gives back everything, the next record does, and so do the programs that
//! write a record of nothing to wake it when the ring is empty.
//!
//! The layout is the kernel's (`kernel/bpf/ringbuf.c`): a page with the
//! position the reader has read to, which it writes; a page with the
//! position the programs have reserved to, followed by the data, mapped
//! twice in a row so that a record that wraps around reads as one piece.
//! A record starts on 8 bytes, with a header of 8: its length, with a bit
//! for a record still being written and one for a record thrown away.

use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use aya::maps::MapData;

/// Bits of a record's length word.
const BUSY: u32 = 1 << 31;
const DISCARD: u32 = 1 << 30;
/// Bytes of a record's header.
const HEADER: u64 = 8;

pub(crate) struct Ring {
    /// Owns the descriptor the pages are mapped from.
    map: MapData,
    /// The page with the reader's position.
    consumer: *mut libc::c_void,
    /// The page with the programs' position, then the data twice.
    producer: *mut libc::c_void,
    page: usize,
    /// Bytes of data, a power of two.
    size: u64,
    /// Where the next record to read starts.
    read: u64,
    /// Where the last record read starts.
    last: u64,
}

// SAFETY: the mappings belong to the ring and are used by its owner only;
// what the kernel writes into them is read through atomics.
unsafe impl Send for Ring {}

impl Ring {
    pub(crate) fn new(map: MapData) -> Result<Ring> {
        let size = map.info().context("cannot read the ring buffer's size")?.max_entries() as u64;
        if !size.is_power_of_two() {
            bail!("the ring buffer's size, {size}, is no power of two");
        }
        // SAFETY: plain system calls; the mappings are checked before use and
        // unmapped in `drop`.
        unsafe {
            let page = libc::sysconf(libc::_SC_PAGESIZE) as usize;
            let fd = map.fd().as_fd().as_raw_fd();
            let rw = libc::PROT_READ | libc::PROT_WRITE;
            let consumer = libc::mmap(std::ptr::null_mut(), page, rw, libc::MAP_SHARED, fd, 0);
            if consumer == libc::MAP_FAILED {
                bail!("mapping the ring buffer's reader page: {}", std::io::Error::last_os_error());
            }
            let len = page + 2 * size as usize;
            let producer = libc::mmap(std::ptr::null_mut(), len, libc::PROT_READ, libc::MAP_SHARED, fd, page as i64);
            if producer == libc::MAP_FAILED {
                let e = std::io::Error::last_os_error();
                libc::munmap(consumer, page);
                bail!("mapping the ring buffer's data: {e}");
            }
            let read = (*consumer.cast::<AtomicU64>()).load(Ordering::Acquire);
            Ok(Ring { map, consumer, producer, page, size, read, last: read })
        }
    }

    fn consumer(&self) -> &AtomicU64 {
        // SAFETY: the first word of the reader's page, mapped while `self` lives.
        unsafe { &*self.consumer.cast::<AtomicU64>() }
    }

    fn producer(&self) -> &AtomicU64 {
        // SAFETY: the first word of the programs' page, mapped while `self` lives.
        unsafe { &*self.producer.cast::<AtomicU64>() }
    }

    /// The next record written in full after those read, skipping records
    /// thrown away; `None` at the end, or at a record still being written.
    /// Its room is not given back.
    pub(crate) fn next(&mut self) -> Option<&[u8]> {
        loop {
            if self.read >= self.producer().load(Ordering::Acquire) {
                return None;
            }
            let at = (self.read & (self.size - 1)) as usize;
            // SAFETY: `at` is within the data, which follows the programs'
            // page; the kernel wrote the header before moving its position
            // past it.
            let data = unsafe { self.producer.cast::<u8>().add(self.page + at) };
            // SAFETY: as above; records start on 8 bytes.
            let word = unsafe { &*data.cast::<AtomicU32>() }.load(Ordering::Acquire);
            if word & BUSY != 0 {
                return None;
            }
            let len = (word & !(BUSY | DISCARD)) as u64;
            let start = self.read;
            self.read += (HEADER + len).next_multiple_of(8);
            if word & DISCARD == 0 {
                self.last = start;
                // SAFETY: the record's bytes follow its header, all within
                // the data mapped twice, and stay until given back.
                return Some(unsafe { std::slice::from_raw_parts(data.add(HEADER as usize), len as usize) });
            }
        }
    }

    /// Gives back the room of every record read but the last, which keeps
    /// the kernel from waking the reader for the next.
    pub(crate) fn keep_last(&mut self) {
        self.consumer().store(self.last.max(self.consumer().load(Ordering::Relaxed)), Ordering::Release);
    }

    /// Gives back the room of every record read: the next record wakes the
    /// reader. A record written in full before then woke nobody, the reader
    /// keeping one: [`Ring::pending`] tells it. The fence orders the position
    /// given back before that look, as the kernel orders a record before its
    /// look at the position; so the kernel sees everything given back, or the
    /// look sees the record.
    pub(crate) fn release(&mut self) {
        self.consumer().store(self.read, Ordering::Release);
        std::sync::atomic::fence(Ordering::SeqCst);
    }

    /// Whether a record written in full waits past what was read. One still
    /// being written does not count: once everything before it is given
    /// back, it wakes the reader as it is finished.
    pub(crate) fn pending(&self) -> bool {
        if self.producer().load(Ordering::Acquire) <= self.read {
            return false;
        }
        let at = (self.read & (self.size - 1)) as usize;
        // SAFETY: as in `next`, the header of the record at `read`, which
        // the kernel wrote before moving its position past it.
        let word = unsafe { &*self.producer.cast::<u8>().add(self.page + at).cast::<AtomicU32>() };
        word.load(Ordering::Acquire) & BUSY == 0
    }

    /// The descriptor to wait on, which the kernel makes readable as it
    /// wakes the reader.
    pub(crate) fn fd(&self) -> i32 {
        self.map.fd().as_fd().as_raw_fd()
    }
}

/// What the reader waits on: the ring, once each time the kernel wakes the
/// reader (edge-triggered: records the reader keeps do not count as new), and
/// a bell that others ring to wake it.
pub(crate) struct Waiter {
    epoll: OwnedFd,
    bell: Bell,
}

/// Wakes the reader that waits on its [`Waiter`]: a grace period's end, a
/// stop.
#[derive(Clone)]
pub(crate) struct Bell(Arc<OwnedFd>);

impl Bell {
    pub(crate) fn ring(&self) {
        let one = 1u64;
        // SAFETY: writes 8 bytes from a valid u64 to an event descriptor.
        unsafe { libc::write(self.0.as_raw_fd(), (&one as *const u64).cast(), 8) };
    }
}

impl Waiter {
    /// Waits on `ring_fd` and on a bell of its own.
    pub(crate) fn new(ring_fd: i32) -> Result<Waiter> {
        // SAFETY: plain system calls; each descriptor made is owned at once.
        unsafe {
            let event = libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK);
            if event < 0 {
                bail!("making the reader's event descriptor: {}", std::io::Error::last_os_error());
            }
            let bell = Bell(Arc::new(OwnedFd::from_raw_fd(event)));
            let epoll = libc::epoll_create1(libc::EPOLL_CLOEXEC);
            if epoll < 0 {
                bail!("making the reader's epoll descriptor: {}", std::io::Error::last_os_error());
            }
            let epoll = OwnedFd::from_raw_fd(epoll);
            for fd in [ring_fd, event] {
                let mut ev = libc::epoll_event { events: (libc::EPOLLIN | libc::EPOLLET) as u32, u64: fd as u64 };
                if libc::epoll_ctl(epoll.as_raw_fd(), libc::EPOLL_CTL_ADD, fd, &mut ev) < 0 {
                    bail!("waiting on the ring buffer: {}", std::io::Error::last_os_error());
                }
            }
            Ok(Waiter { epoll, bell })
        }
    }

    pub(crate) fn bell(&self) -> Bell {
        self.bell.clone()
    }

    /// Waits until woken, or for `timeout` (rounded up to milliseconds) if
    /// it is given.
    pub(crate) fn wait(&self, timeout: Option<Duration>) {
        let ms = timeout.map_or(-1, |t| t.as_micros().div_ceil(1000).min(i32::MAX as u128) as i32);
        let mut events = [libc::epoll_event { events: 0, u64: 0 }; 2];
        // SAFETY: a wait on an owned epoll descriptor into a valid array.
        unsafe { libc::epoll_wait(self.epoll.as_raw_fd(), events.as_mut_ptr(), 2, ms) };
    }
}

impl Drop for Ring {
    fn drop(&mut self) {
        // SAFETY: the mappings made in `new`, with their lengths.
        unsafe {
            libc::munmap(self.consumer, self.page);
            libc::munmap(self.producer, self.page + 2 * self.size as usize);
        }
    }
}
