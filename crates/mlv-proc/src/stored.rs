//! Pointers to functions that a running program stored itself. A parser that
//! was given `malloc` and `free` keeps them in its own object, and so does a
//! `shared_ptr` of C++ that ends with `free`.
//!
//! memlive's agent takes over the pointers that the dynamic loader filled in.
//! One that the program stored may as well be a number, so the agent leaves it
//! as it is, and does not see the calls made through it. memlive looks for such
//! pointers once, and says how many there are. The program runs on meanwhile.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use mlv_core::leaks::image::cut;
use mlv_core::vma::Vma;

use crate::target::{self, MapsRead};
use crate::written::{Also, ByThread, Bytes, PART, what_it_wrote};

/// How long a search takes at most.
const BUDGET: Duration = Duration::from_secs(2);

/// What a search found.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stored {
    pub pointers: u64,
    /// Whether all of the memory was searched. What is swapped out is not, as the
    /// kernel would bring it back into RAM for it.
    pub all: bool,
}

/// Counts the words in the memory of process `pid` that are the address of one
/// of `functions`, until `stop` is set.
pub fn pointers_to(functions: &[u64], pid: u32, stop: &AtomicBool) -> Stored {
    match target::read_maps(pid) {
        Ok(MapsRead::Live(maps)) => count(functions, pid, &its_data(maps, &in_stacks(pid)), stop),
        _ => Stored::default(),
    }
}

/// As [`pointers_to`], in the mappings `data` of the process.
fn count(functions: &[u64], pid: u32, data: &[Vma], stop: &AtomicBool) -> Stored {
    let deadline = Instant::now() + BUDGET;
    let mut found = Stored::default();
    let (Some(&first), Some(&last)) = (functions.iter().min(), functions.iter().max()) else { return found };
    let Ok(written) = what_it_wrote(pid, data, Also::default(), deadline) else { return found };
    let whole = written.swapped.is_empty();
    let mut room = vec![0; PART];
    for ranges in cut(written.ranges, PART as u64) {
        if stop.load(Ordering::Relaxed) || Instant::now() > deadline {
            return found;
        }
        let len = ranges.iter().map(|r| (r.1 - r.0) as usize).sum();
        // What the program has unmapped since is read as zeros.
        ByThread(pid).read_ranges(&ranges, &mut room[..len]);
        let words = room[..len].as_chunks::<8>().0.iter().map(|w| u64::from_le_bytes(*w));
        // Most words are far from every function.
        found.pointers += words.filter(|w| (first..=last).contains(w) && functions.contains(w)).count() as u64;
    }
    found.all = whole;
    found
}

/// The mappings of `maps` in which the program stores data. The stacks are left
/// out, those that hold one of `in_stacks` and the main thread's: calls that
/// ended left the addresses of functions there. So is the data of the dynamic
/// loader and of memlive's agent, which have pointers to malloc and the like for
/// themselves.
fn its_data(maps: Vec<Vma>, in_stacks: &[u64]) -> Vec<Vma> {
    // Where the last mapping of one of these two ends.
    let mut theirs = 0;
    let is_its_data = |v: &Vma| {
        let file = v.name.as_deref().and_then(|name| name.rsplit(['/', ':']).next()).unwrap_or_default();
        // Zero-initialized data comes right after the file's.
        if ["libmlv_agent", "ld-linux", "ld-2."].iter().any(|name| file.starts_with(name))
            || v.is_anonymous() && v.start == theirs
        {
            theirs = v.end;
            return false;
        }
        let is_a_stack = file == "[stack]" || in_stacks.iter().any(|at| (v.start..v.end).contains(at));
        v.perms.write && !is_a_stack
    };
    maps.into_iter().filter(is_its_data).collect()
}

/// An address in the stack of each thread of process `pid`, but for the main
/// thread, whose stack has a name. glibc keeps what it knows of a thread at the
/// top of the thread's stack. The list of its locks is there, and the kernel
/// tells where, also while the thread runs.
fn in_stacks(pid: u32) -> Vec<u64> {
    let of = |tid: u32| {
        let (mut list, mut size) = (0u64, 0usize);
        // SAFETY: the kernel writes one word to each of the two.
        let failed = unsafe { libc::syscall(libc::SYS_get_robust_list, tid, &raw mut list, &raw mut size) };
        (failed == 0 && list != 0).then_some(list)
    };
    let threads = target::read_thread_ids(pid).unwrap_or_default();
    threads.into_iter().filter(|&tid| tid != pid).filter_map(of).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::parse_maps;

    fn own_maps() -> Vec<Vma> {
        let Ok(MapsRead::Live(maps)) = target::read_maps(std::process::id()) else {
            panic!("cannot read the mappings")
        };
        maps
    }

    /// Each word that is one of the addresses is counted, wherever it lies in the
    /// part of the memory that is searched.
    #[test]
    fn stored_addresses_are_counted() {
        const PAGE: usize = 1 << 16;
        const SIZE: usize = 2 * PART + 3 * PAGE;
        // Memory that cannot be used lies on both sides, so that the kernel makes
        // no larger mapping of it and its neighbours.
        // SAFETY: a new mapping.
        let all = unsafe {
            let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS;
            libc::mmap(std::ptr::null_mut(), SIZE + 2 * PAGE, libc::PROT_NONE, flags, -1, 0)
        };
        assert_ne!(all, libc::MAP_FAILED);
        // SAFETY: the part between lies in the mapping, and nothing else uses it.
        let words = unsafe {
            let part = all.byte_add(PAGE);
            assert_eq!(libc::mprotect(part, SIZE, libc::PROT_READ | libc::PROT_WRITE), 0);
            std::slice::from_raw_parts_mut(part.cast::<u64>(), SIZE / 8)
        };
        let functions = [0x7000_0000_1000, 0x7000_0000_3000, 0x7000_0000_2000];
        words[0] = functions[0];
        words[PART / 8 - 1] = functions[1];
        words[PART / 8] = functions[2];
        words[SIZE / 8 - 1] = functions[1];
        // Near them, and one that is not aligned.
        words[1] = functions[0] + 1;
        words[2] = functions[1] - 8;
        words[3] = functions[0] << 32;
        words[4] = functions[0] >> 32;
        let at = words.as_ptr() as u64;
        let data: Vec<Vma> = own_maps().into_iter().filter(|v| (v.start..v.end).contains(&at)).collect();
        assert_eq!(data.iter().map(Vma::len).sum::<u64>(), SIZE as u64);

        let count = |functions: &[u64], stop| count(functions, std::process::id(), &data, &AtomicBool::new(stop));
        assert_eq!(count(&functions, false), Stored { pointers: 4, all: true });
        assert_eq!(count(&functions[..1], false), Stored { pointers: 1, all: true });
        assert_eq!(count(&functions, true), Stored { pointers: 0, all: false }, "it was to stop");
        assert_eq!(count(&[], false).pointers, 0);
        // SAFETY: the mapping made above; `words` is not used any more.
        unsafe { libc::munmap(all, SIZE + 2 * PAGE) };
    }

    /// The stack of a thread is known while the thread runs, as this one does.
    #[test]
    fn the_stack_of_a_running_thread_is_known() {
        let here = 0u64;
        let at = &raw const here as u64;
        let maps = own_maps();
        let stack = maps.iter().find(|v| (v.start..v.end).contains(&at)).expect("this thread's stack");
        let known = in_stacks(std::process::id());
        assert!(known.iter().any(|at| (stack.start..stack.end).contains(at)), "{stack:?} has none of {known:x?}");
    }

    #[test]
    fn stacks_the_loader_and_the_agent_are_left_out() {
        let maps = parse_maps(
            "10000-20000 r--p 00000000 08:01 7 /usr/bin/demo\n\
             20000-30000 rw-p 00010000 08:01 7 /usr/bin/demo\n\
             30000-40000 rw-p 00000000 00:00 0 [heap]\n\
             40000-50000 rw-p 00000000 00:00 0 \n\
             60000-70000 rw-p 00000000 00:00 0 \n\
             80000-90000 rw-p 00010000 08:01 9 /home/someone/.cache/memlive/libmlv_agent.so.0123456789abcdef\n\
             90000-a0000 rw-p 00000000 00:00 0 \n\
             b0000-c0000 rw-p 00000000 00:00 0 \n\
             d0000-e0000 rw-p 00010000 00:01 5 /memfd:libmlv_agent.so (deleted)\n\
             e0000-f0000 rw-p 00010000 08:01 8 /usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2\n\
             100000-110000 rw-p 00000000 00:00 0 [stack]\n",
        )
        .unwrap();
        let data: Vec<u64> = its_data(maps, &[0x65000]).iter().map(|v| v.start).collect();
        assert_eq!(data, [0x20000, 0x30000, 0x40000, 0xb0000]);
    }
}
