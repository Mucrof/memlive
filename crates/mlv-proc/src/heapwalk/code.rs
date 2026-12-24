//! Whether a program was stopped in the middle of glibc's malloc where no lock says so.
//!
//! The only thread of a program takes no lock in malloc. So malloc's records do not say
//! that the thread was just changing them. A walk then takes the heap for damaged, or
//! finds a block that the program does not have. And no thread takes a lock to resize a
//! block that is mapped on its own, which a walk does not find just then. The
//! instruction that a thread goes on with tells both.
//!
//! The C library's file names only some of malloc's functions, but malloc's code lies in
//! one piece: from the end of the function before the first of those to the start of the
//! one after the last. While the kernel moves the end of the brk heap for malloc, or
//! resizes a block, the thread is in the function that asks for that.

use std::ops::ControlFlow;

use mlv_core::symbols::SymbolKind;
use mlv_core::vma::Vma;

use crate::elffile::ElfHeaders;
use crate::mapped::MappedFile;
use crate::stop::StoppedThread;
use crate::symtab::{self, Symbol};

/// Functions of glibc's malloc that its file names, some with `__libc_` before the name.
/// The first is named only in a program that is linked statically.
const OF_MALLOC: [&str; 23] = [
    "_int_malloc",
    "malloc",
    "calloc",
    "realloc",
    "free",
    "cfree",
    "free_sized",
    "free_aligned_sized",
    "memalign",
    "aligned_alloc",
    "posix_memalign",
    "valloc",
    "pvalloc",
    "malloc_trim",
    "malloc_usable_size",
    "malloc_stats",
    "malloc_info",
    "malloc_get_state",
    "malloc_set_state",
    "mallinfo",
    "mallinfo2",
    "mallopt",
    "__default_morecore",
];

/// Functions that move the end of the brk heap, and those that resize a mapping.
const OF_BRK: [&str; 4] = ["brk", "__brk", "sbrk", "__sbrk"];
const OF_MREMAP: [&str; 2] = ["mremap", "__mremap"];

/// The most bytes that malloc's code takes: it has some 25 KiB. Where functions with
/// these names lie farther apart, not all of them are glibc's.
const MOST: u64 = 256 << 10;

/// Where a program has the code of glibc's malloc, `[start, end)` each. Empty where that
/// is not known, as in a stripped program that is linked statically.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Code {
    /// What changes the arenas, under a lock if the program has several threads.
    arenas: Vec<(u64, u64)>,
    /// What resizes a block that is mapped on its own.
    resizes: Vec<(u64, u64)>,
}

impl Code {
    /// The code in a program that has the mappings `maps` and malloc from `file`, which
    /// the mappings call `name`.
    pub(super) fn of(file: &MappedFile, name: &str, maps: &[Vma]) -> Code {
        let of_file = maps.iter().filter(|v| v.name.as_deref() == Some(name));
        let of_file: Vec<(u64, u64, u64)> = of_file.map(|v| (v.start, v.end, v.offset)).collect();
        let Some(headers) = ElfHeaders::read(file) else { return Code::default() };
        let Some(bias) = headers.loaded(&of_file).first().map(|l| l.bias) else { return Code::default() };
        let (mut malloc, mut others, mut code) = (Vec::new(), Vec::new(), Code::default());
        let mut each = |f: &Symbol<'_>| {
            if f.kind != SymbolKind::Function {
                return ControlFlow::Continue(());
            }
            let plain = f.name.strip_prefix("__libc_").unwrap_or(&f.name);
            let is_one = |names: &[&str]| names.contains(&plain);
            let at = (f.address, f.address.saturating_add(f.size));
            if is_one(&OF_MALLOC) {
                malloc.push(at);
            } else if is_one(&OF_BRK) {
                code.arenas.push(at);
            } else if is_one(&OF_MREMAP) {
                code.resizes.push(at);
            } else if f.global {
                others.push(at);
            }
            ControlFlow::Continue(())
        };
        if symtab::for_each(file, &headers, &mut each).is_err() {
            return Code::default();
        }
        let ends = (malloc.iter().map(|at| at.0).min(), malloc.iter().map(|at| at.1).max());
        if let (Some(first), Some(last)) = ends {
            let start = others.iter().map(|at| at.1).filter(|&end| end <= first).max().unwrap_or(first);
            let end = others.iter().map(|at| at.0).filter(|&start| start >= last).min().unwrap_or(last);
            if end - start <= MOST {
                code.arenas.push((start, end));
            }
        }
        for (start, end) in code.arenas.iter_mut().chain(&mut code.resizes) {
            (*start, *end) = (start.wrapping_add(bias), end.wrapping_add(bias));
        }
        code
    }

    /// Code at `[start, end)` that changes the arenas.
    #[cfg(test)]
    pub(super) fn at(start: u64, end: u64) -> Code {
        Code { arenas: vec![(start, end)], ..Code::default() }
    }

    /// Whether one of `threads`, all that the program has, was stopped where it may have
    /// changed malloc's records halfway, and holds no lock that says so.
    pub(super) fn is_run_by(&self, threads: &[StoppedThread]) -> bool {
        let is_in = |t: &StoppedThread, code: &[(u64, u64)]| code.iter().any(|c| (c.0..c.1).contains(&t.ip));
        matches!(threads, [only] if is_in(only, &self.arenas)) || threads.iter().any(|t| is_in(t, &self.resizes))
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::CStr;

    use super::*;
    use crate::heapwalk::check_glibc;
    use crate::stop::REGISTER_NAMES;
    use crate::target::{MapsRead, read_maps};

    /// The code of malloc is found in this very process. No other function is taken for
    /// it. Of several threads, only one that resizes a block takes no lock.
    #[test]
    fn a_thread_in_the_middle_of_malloc_is_told_from_others() {
        let pid = std::process::id();
        let Ok(MapsRead::Live(maps)) = read_maps(pid) else { panic!("the mappings of this process") };
        let glibc = check_glibc(pid, &maps).expect("a glibc that the walker knows");
        // SAFETY: a valid name, and the handle that stands for all that is loaded.
        let at = |name: &CStr| unsafe { libc::dlsym(libc::RTLD_DEFAULT, name.as_ptr()) } as u64;
        let is_run = |by: &[&CStr]| {
            let stopped =
                |&name| StoppedThread { tid: 1, tp: 0, ip: at(name), regs: [0; REGISTER_NAMES.len()], signal: 0 };
            glibc.code.is_run_by(&by.iter().map(stopped).collect::<Vec<_>>())
        };
        for name in [c"malloc", c"free", c"realloc", c"malloc_trim", c"brk", c"sbrk"] {
            assert!(at(name) != 0 && is_run(&[name]), "{name:?}");
            assert!(!is_run(&[name, c"pause"]), "{name:?} of several threads");
        }
        assert!(is_run(&[c"mremap"]) && is_run(&[c"pause", c"mremap"]));
        for name in [c"pause", c"mmap", c"memcpy", c"qsort", c"exit"] {
            assert!(at(name) != 0 && !is_run(&[name]), "{name:?}");
        }
    }
}
