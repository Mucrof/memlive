//! System V shared memory segments that a process attached, as /proc shows
//! them.
//!
//! `shmat` returns where it attached a segment, but its size is among
//! neither the arguments nor the result. The kernel maps the segment whole,
//! named `/SYSV` and the segment's key, with the segment's id for inode
//! (see `mlv_core::Vma::attached_at`). So the mapping at that address tells
//! the size, read while it is still there.
//!
//! The lookup asks the kernel for the mappings from that address on, one at
//! a time, through the `PROCMAP_QUERY` ioctl (Linux 6.11 on), which costs
//! microseconds however many mappings the process has. An older kernel
//! refuses the ioctl, and the lookup reads `/proc/<pid>/maps` whole instead:
//! some 19 ms with 20 000 mappings on the development machine.

use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use mlv_core::Vma;
use mlv_core::vma::{Perms, classify};

use crate::target::{MapsRead, memory_file, read_maps};

/// The segment `id` that process `pid` attached at `at`, as one mapping
/// from there to the end of its last piece, those that follow one another
/// from the first. It has the permissions of the first piece, and the name,
/// device and inode /proc gives. None if no piece of it lies there now: the
/// process detached it, or has mapped something else at its start.
///
/// A piece the process unmapped since the attach is in the mapping, as it
/// was mapped then. A piece after another mapping, or after a gap, is not:
/// what lies further is not known to be the segment's.
pub fn attached_segment(pid: u32, at: u64, id: u64) -> Option<Vma> {
    static NO_QUERY: AtomicBool = AtomicBool::new(false);
    if !NO_QUERY.load(Ordering::Relaxed) {
        match File::open(memory_file(pid, "maps")).and_then(|maps| segment_by_queries(&maps, at, id)) {
            Ok(found) => return found,
            // A kernel older than 6.11 has no such ioctl.
            Err(e) if e.raw_os_error() == Some(libc::ENOTTY) => NO_QUERY.store(true, Ordering::Relaxed),
            Err(_) => return None,
        }
    }
    match read_maps(pid) {
        Ok(MapsRead::Live(vmas)) => segment_in(vmas.into_iter().skip_while(|v| v.end <= at), at, id),
        _ => None,
    }
}

/// The segment at `at`, from the mappings at and above it in address order.
fn segment_in(mut vmas: impl Iterator<Item = Vma>, at: u64, id: u64) -> Option<Vma> {
    let piece = |v: &Vma| v.inode == id && v.attached_at() == Some(at);
    let first = vmas.next().filter(piece)?;
    let mut end = first.end;
    for v in vmas {
        if v.start != end || !piece(&v) {
            break;
        }
        end = v.end;
    }
    Some(Vma { start: at, end, offset: 0, ..first })
}

/// The segment at `at`, asking the kernel for one mapping after another
/// until one is no piece of it.
fn segment_by_queries(maps: &File, at: u64, id: u64) -> io::Result<Option<Vma>> {
    let mut failed = None;
    let mut next = at;
    let pieces = std::iter::from_fn(|| {
        let v = match query(maps, next) {
            Ok(v) => v?,
            Err(e) => {
                failed = Some(e);
                return None;
            }
        };
        next = v.end;
        Some(v)
    });
    let found = segment_in(pieces, at, id);
    match failed {
        // A query failed before anything was found: no answer.
        Some(e) if found.is_none() => Err(e),
        _ => Ok(found),
    }
}

/// `_IOWR('f', 17, struct procmap_query)`: direction bits 3 (read and
/// write), a 104-byte argument, type 'f', number 17.
const PROCMAP_QUERY: libc::c_ulong = (3 << 30) | (104 << 16) | ((b'f' as libc::c_ulong) << 8) | 17;

// Values from include/uapi/linux/fs.h.
const VMA_READABLE: u64 = 0x01;
const VMA_WRITABLE: u64 = 0x02;
const VMA_EXECUTABLE: u64 = 0x04;
const VMA_SHARED: u64 = 0x08;
const COVERING_OR_NEXT_VMA: u64 = 0x10;

/// The kernel's `struct procmap_query`.
#[repr(C)]
#[derive(Default)]
struct ProcmapQuery {
    size: u64,
    query_flags: u64,
    query_addr: u64,
    vma_start: u64,
    vma_end: u64,
    vma_flags: u64,
    vma_page_size: u64,
    vma_offset: u64,
    inode: u64,
    dev_major: u32,
    dev_minor: u32,
    vma_name_size: u32,
    build_id_size: u32,
    vma_name_addr: u64,
    build_id_addr: u64,
}

/// The mapping that covers `addr` in the process whose `maps` is open as
/// `maps`, or else the first one above it; None if there is none.
fn query(maps: &File, addr: u64) -> io::Result<Option<Vma>> {
    // The longest path the kernel gives, and its terminating zero.
    let mut name = vec![0u8; libc::PATH_MAX as usize];
    let mut q = ProcmapQuery {
        size: size_of::<ProcmapQuery>() as u64,
        query_flags: COVERING_OR_NEXT_VMA,
        query_addr: addr,
        vma_name_size: name.len() as u32,
        vma_name_addr: name.as_mut_ptr() as u64,
        ..ProcmapQuery::default()
    };
    // SAFETY: `q` is the kernel's structure, of the size it says, and the
    // name's buffer is as long as `vma_name_size` says.
    if unsafe { libc::ioctl(maps.as_raw_fd(), PROCMAP_QUERY, &mut q as *mut ProcmapQuery) } < 0 {
        let e = io::Error::last_os_error();
        return if e.raw_os_error() == Some(libc::ENOENT) { Ok(None) } else { Err(e) };
    }
    // The size the kernel gives counts the terminating zero; 0 when the
    // mapping has no name.
    let len = (q.vma_name_size as usize).saturating_sub(1).min(name.len());
    let name: Option<Arc<str>> = (len > 0).then(|| String::from_utf8_lossy(&name[..len]).into());
    let perms = Perms {
        read: q.vma_flags & VMA_READABLE != 0,
        write: q.vma_flags & VMA_WRITABLE != 0,
        exec: q.vma_flags & VMA_EXECUTABLE != 0,
        shared: q.vma_flags & VMA_SHARED != 0,
    };
    Ok(Some(Vma {
        start: q.vma_start,
        end: q.vma_end,
        perms,
        offset: q.vma_offset,
        dev: (q.dev_major, q.dev_minor),
        inode: q.inode,
        kind: classify(perms, q.inode, name.as_deref()),
        name,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ioctl_number_matches_the_kernel_header() {
        assert_eq!(size_of::<ProcmapQuery>(), 104);
        assert_eq!(PROCMAP_QUERY, 0xc068_6611);
    }

    /// A segment of this process, attached, then cut by `mprotect` and
    /// `munmap`; removed when dropped.
    struct Attached {
        id: i32,
        at: u64,
    }

    impl Attached {
        fn new(len: usize, flags: i32) -> Attached {
            // SAFETY: a new private segment, attached where the kernel
            // chooses.
            let id = unsafe { libc::shmget(libc::IPC_PRIVATE, len, libc::IPC_CREAT | 0o600) };
            assert!(id >= 0, "shmget: {}", io::Error::last_os_error());
            let at = unsafe { libc::shmat(id, std::ptr::null(), flags) };
            // Removed now, it goes with its last detach, also if the test
            // fails.
            unsafe { libc::shmctl(id, libc::IPC_RMID, std::ptr::null_mut()) };
            assert_ne!(at as isize, -1, "shmat: {}", io::Error::last_os_error());
            Attached { id, at: at as u64 }
        }
    }

    impl Drop for Attached {
        fn drop(&mut self) {
            // SAFETY: the segment this attached; nothing else uses it.
            unsafe { libc::shmdt(self.at as *const libc::c_void) };
        }
    }

    /// The segment at `at`, by queries or from the maps read whole; None
    /// if the kernel has no queries.
    fn found(at: u64, id: i32, queries: bool) -> Option<Option<Vma>> {
        let pid = std::process::id();
        if !queries {
            let MapsRead::Live(vmas) = read_maps(pid).unwrap() else { panic!("no mappings") };
            return Some(segment_in(vmas.into_iter().skip_while(|v| v.end <= at), at, id as u64));
        }
        let maps = File::open(memory_file(pid, "maps")).unwrap();
        match segment_by_queries(&maps, at, id as u64) {
            Err(e) if e.raw_os_error() == Some(libc::ENOTTY) => {
                eprintln!("no PROCMAP_QUERY on this kernel");
                None
            }
            other => Some(other.unwrap()),
        }
    }

    #[test]
    fn a_segment_is_found_whole_where_it_was_attached() {
        const PAGE: u64 = 4096;
        let a = Attached::new(5 * PAGE as usize + 100, 0);
        let ro = Attached::new(2 * PAGE as usize, libc::SHM_RDONLY);
        for queries in [true, false] {
            let Some(v) = found(a.at, a.id, queries) else { continue };
            let v = v.expect("found");
            assert_eq!((v.start, v.end, v.offset, v.inode), (a.at, a.at + 6 * PAGE, 0, a.id as u64), "{v:?}");
            assert_eq!(v.perms.to_string(), "rw-s");
            assert!(v.name.as_deref().is_some_and(|n| n.starts_with("/SYSV")), "{v:?}");
            let r = found(ro.at, ro.id, queries).unwrap().expect("found");
            assert_eq!((r.start, r.end, r.perms.to_string()), (ro.at, ro.at + 2 * PAGE, "r--s".into()));
        }
        // Another segment's id at that address is not there.
        assert!(attached_segment(std::process::id(), a.at, ro.id as u64).is_none());
        // Split, and its last page unmapped: still from the attach on, to
        // the end of its last piece.
        // SAFETY: pages of the segment above, which nothing reads.
        unsafe {
            assert_eq!(libc::mprotect((a.at + PAGE) as *mut libc::c_void, PAGE as usize, libc::PROT_READ), 0);
            assert_eq!(libc::munmap((a.at + 5 * PAGE) as *mut libc::c_void, PAGE as usize), 0);
        }
        let v = attached_segment(std::process::id(), a.at, a.id as u64).unwrap();
        assert_eq!((v.start, v.end, v.perms.to_string()), (a.at, a.at + 5 * PAGE, "rw-s".into()));
        // Its first page gone, the rest is still found from the attach.
        // SAFETY: as above.
        unsafe { assert_eq!(libc::munmap(a.at as *mut libc::c_void, PAGE as usize), 0) };
        for queries in [true, false] {
            let Some(v) = found(a.at, a.id, queries) else { continue };
            let v = v.expect("found");
            assert_eq!((v.start, v.end, v.perms.to_string()), (a.at, a.at + 5 * PAGE, "r--s".into()));
        }
        // Detached, nothing is found.
        let at = a.at;
        let id = a.id as u64;
        drop(a);
        assert!(attached_segment(std::process::id(), at, id).is_none());
    }
}
