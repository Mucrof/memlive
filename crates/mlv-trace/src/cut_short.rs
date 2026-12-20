//! Files that are cut short while memlive reads them through a mapping.
//!
//! blazesym, aya and [`crate::dwarf`] map the files they read: programs,
//! libraries and debug files, which belong to the program watched or to whoever
//! installs them. Any of them can be cut short meanwhile. `cp` does so when it
//! writes over a file that is there, as `objcopy` does with a debug file. What
//! was mapped past the new end is then gone, and the kernel answers a read there
//! with SIGBUS, which ends the process.
//!
//! So memlive reads them inside [`reading`]. A read past the end finds zeros
//! there, as in a hole of the file, and [`reading`] fails once its function
//! returns: whatever it made of the zeros is thrown away. SIGBUS from anywhere
//! else does what it did before.

use std::ffi::{c_int, c_void};
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering, compiler_fence};
use std::sync::{Once, OnceLock};

use mlv_core::fault::contained;

// Atomics, since the handler changes them in the middle of code that the compiler
// sees no change in.
thread_local! {
    /// Whether this thread is inside [`reading`].
    static INSIDE: AtomicBool = const { AtomicBool::new(false) };
    /// Whether a read found its file cut short since that began.
    static CUT: AtomicBool = const { AtomicBool::new(false) };
}

/// What SIGBUS did before: Rust's own handler, which looks for a stack that
/// overflowed, and else the default.
static BEFORE: OnceLock<libc::sigaction> = OnceLock::new();

/// Bytes of a page here.
static PAGE: AtomicUsize = AtomicUsize::new(4096);

/// Why [`reading`] failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    /// The file was cut short meanwhile.
    CutShort,
    /// The reader panicked, saying this.
    Panicked(String),
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Failure::CutShort => f.write_str("the file was cut short while memlive was reading it"),
            Failure::Panicked(how) => write!(f, "its reader {how}"),
        }
    }
}

impl std::error::Error for Failure {}

/// Runs `f`, which reads files that others may change and whose contents nobody
/// vouches for.
pub(crate) fn reading<T>(f: impl FnOnce() -> T) -> Result<T, Failure> {
    static HANDLED: Once = Once::new();
    HANDLED.call_once(handle);
    let inside = INSIDE.with(|i| i.swap(true, Ordering::Relaxed));
    let cut = CUT.with(|c| c.swap(false, Ordering::Relaxed));
    compiler_fence(Ordering::SeqCst);
    let read = contained(f);
    compiler_fence(Ordering::SeqCst);
    INSIDE.with(|i| i.store(inside, Ordering::Relaxed));
    if CUT.with(|c| c.swap(cut, Ordering::Relaxed)) {
        return Err(Failure::CutShort);
    }
    read.map_err(Failure::Panicked)
}

/// Has [`on_bus`] called on SIGBUS.
fn handle() {
    // SAFETY: sigaction is plain data, for which zeros stand for no flags, an
    // empty mask and the default action; the calls get valid pointers. The
    // handler is of the type that SA_SIGINFO asks for.
    unsafe {
        let size = libc::sysconf(libc::_SC_PAGESIZE);
        if let Ok(size @ 1..) = usize::try_from(size) {
            PAGE.store(size, Ordering::Relaxed);
        }
        let mut action: libc::sigaction = std::mem::zeroed();
        if libc::sigaction(libc::SIGBUS, std::ptr::null(), &mut action) != 0 {
            return;
        }
        // Known before the handler can be called, which needs it.
        let _ = BEFORE.set(action);
        action = std::mem::zeroed();
        action.sa_sigaction = on_bus as extern "C" fn(c_int, *mut libc::siginfo_t, *mut c_void) as usize;
        // On the stack Rust gives each thread for this: the reader may have used
        // much of the thread's own.
        action.sa_flags = libc::SA_SIGINFO | libc::SA_ONSTACK;
        libc::sigaction(libc::SIGBUS, &action, std::ptr::null_mut());
    }
}

/// Puts zeros where this thread read past the end of a file inside [`reading`],
/// and lets it go on. Only calls what a signal handler may.
extern "C" fn on_bus(signal: c_int, info: *mut libc::siginfo_t, context: *mut c_void) {
    // SAFETY: the kernel gives a valid siginfo to a handler with SA_SIGINFO. Its
    // address is read only for a code that comes with one.
    let address = unsafe { ((*info).si_code == libc::BUS_ADRERR).then(|| (*info).si_addr() as usize) };
    if INSIDE.with(|i| i.load(Ordering::Relaxed)) && address.is_some_and(put_zeros) {
        CUT.with(|c| c.store(true, Ordering::Relaxed));
        return;
    }
    pass_on(signal, info, context);
}

/// Maps zeros in place of a file's pages, from the one at `address` to the end
/// of its mapping: all of them lie past the end of the file. True if it did.
fn put_zeros(address: usize) -> bool {
    let size = PAGE.load(Ordering::Relaxed);
    let page = address & !(size - 1);
    // Page by page, a long file would become more mappings than the kernel allows.
    let end = end_of_mapping(address).unwrap_or(page + size);
    let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED;
    // SAFETY: the pages replaced are of the mapping that this thread was reading,
    // which is mapped for as long as it reads. errno is the interrupted code's.
    unsafe {
        let errno = *libc::__errno_location();
        let put = libc::mmap(page as *mut c_void, end - page, libc::PROT_READ, flags, -1, 0);
        *libc::__errno_location() = errno;
        put as usize == page
    }
}

/// Where the mapping of this process ends that holds `address`, as
/// `/proc/self/maps` says. Allocates nothing.
fn end_of_mapping(address: usize) -> Option<usize> {
    // SAFETY: a valid path; reads into a buffer of its size; and closes the
    // descriptor it opened.
    unsafe {
        let errno = *libc::__errno_location();
        let fd = libc::open(c"/proc/self/maps".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
        let mut found = None;
        let mut buf = [0u8; 512];
        // Each line begins with START-END and a blank. Which of the two numbers
        // is being read, or 2 behind them.
        let (mut at, mut range) = (0, [0usize; 2]);
        while fd >= 0 && found.is_none() {
            let n = libc::read(fd, buf.as_mut_ptr().cast(), buf.len());
            if n <= 0 {
                break;
            }
            for &byte in &buf[..n as usize] {
                match (at, byte) {
                    (_, b'\n') => (at, range) = (0, [0; 2]),
                    (0, b'-') => at = 1,
                    (1, b' ') => {
                        at = 2;
                        if (range[0]..range[1]).contains(&address) {
                            found = Some(range[1]);
                            break;
                        }
                    }
                    (0 | 1, digit) => {
                        range[at] = range[at] << 4 | (digit as char).to_digit(16).unwrap_or(0) as usize;
                    }
                    _ => {}
                }
            }
        }
        if fd >= 0 {
            libc::close(fd);
        }
        *libc::__errno_location() = errno;
        found
    }
}

/// Does what SIGBUS did before [`handle`].
fn pass_on(signal: c_int, info: *mut libc::siginfo_t, context: *mut c_void) {
    let Some(before) = BEFORE.get() else { return };
    // SAFETY: the action's own handler, called as its flags say; or the default
    // action, taken as this handler returns and lets the signal in again.
    unsafe {
        match before.sa_sigaction {
            libc::SIG_DFL | libc::SIG_IGN => {
                let default: libc::sigaction = std::mem::zeroed();
                libc::sigaction(signal, &default, std::ptr::null_mut());
                libc::raise(signal);
            }
            handler if before.sa_flags & libc::SA_SIGINFO != 0 => {
                let handler: extern "C" fn(c_int, *mut libc::siginfo_t, *mut c_void) = std::mem::transmute(handler);
                handler(signal, info, context);
            }
            handler => {
                let handler: extern "C" fn(c_int) = std::mem::transmute(handler);
                handler(signal);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    use std::path::PathBuf;
    use std::process::Command;

    use memmap2::Mmap;

    use super::*;

    /// A file of `pages` pages of 1s, mapped, and gone from its directory.
    fn mapped(name: &str, pages: usize) -> (File, Mmap) {
        let path: PathBuf = std::env::temp_dir().join(format!("mlv-cut-short-{name}-{}", std::process::id()));
        std::fs::write(&path, vec![1u8; pages * 4096]).unwrap();
        let file = File::options().read(true).write(true).open(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        // SAFETY: the test cuts the file short on purpose, and reads the mapping
        // where that does no harm.
        let map = unsafe { Mmap::map(&file) }.unwrap();
        (file, map)
    }

    fn sum(bytes: &[u8]) -> usize {
        bytes.iter().map(|&b| usize::from(b)).sum()
    }

    /// What a file loses while it is read costs that reading, and nothing else:
    /// not the one around it, nor the readings after it.
    #[test]
    fn a_file_cut_short_fails_the_reading_alone() {
        let (file, map) = mapped("alone", 6);
        assert_eq!(reading(|| sum(&map)), Ok(6 * 4096));
        file.set_len(2 * 4096 + 1).unwrap();
        // The first two pages are there still, and the rest of the third is
        // zeros, as the kernel leaves them.
        assert_eq!(reading(|| sum(&map[..3 * 4096])), Ok(2 * 4096 + 1));
        let around = reading(|| {
            let inner = reading(|| sum(&map));
            assert_eq!(inner, Err(Failure::CutShort));
            7
        });
        assert_eq!(around, Ok(7));
        // Zeros are in place of all that was lost: the last page was never read.
        assert_eq!(sum(&map[5 * 4096..]), 0);
        assert_eq!(reading(|| 1), Ok(1));
        let panicked = reading(|| -> u32 { panic!("a damaged table") });
        assert!(panicked.as_ref().is_err_and(|e| e.to_string().contains("a damaged table")), "{panicked:?}");
    }

    /// A file much longer than there may be mappings, read here and there from its
    /// end to its start, is read to the end of the function.
    #[test]
    fn a_long_file_becomes_no_more_than_two_mappings() {
        let (file, _) = mapped("long", 1);
        file.set_len(4 << 30).unwrap();
        // SAFETY: as in `mapped`.
        let map = unsafe { Mmap::map(&file) }.unwrap();
        file.set_len(0).unwrap();
        let read = reading(|| map.chunks(256 << 10).rev().map(|chunk| usize::from(chunk[0])).sum::<usize>());
        assert_eq!(read, Err(Failure::CutShort));
        let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
        let (start, end) = (map.as_ptr() as usize, map.as_ptr() as usize + map.len());
        let inside = maps.lines().filter(|line| {
            let first = line.split('-').next().and_then(|a| usize::from_str_radix(a, 16).ok());
            first.is_some_and(|a| (start..end).contains(&a))
        });
        assert!(inside.count() <= 2, "{maps}");
    }

    /// Elsewhere such a read ends the process with SIGBUS, as it does without
    /// this: a child of the test's own makes it.
    #[test]
    fn a_read_anywhere_else_ends_the_process() {
        const ASKED: &str = "MLV_TEST_SIGBUS";
        if std::env::var_os(ASKED).is_some() {
            let (file, map) = mapped("elsewhere", 1);
            assert_eq!(reading(|| sum(&map)), Ok(4096));
            file.set_len(0).unwrap();
            println!("read {}", sum(&map));
            return;
        }
        let name = "cut_short::tests::a_read_anywhere_else_ends_the_process";
        let mut child = Command::new(std::env::current_exe().unwrap());
        child.args(["--exact", name, "--test-threads=1"]).env(ASKED, "1");
        // SAFETY: setrlimit is async-signal-safe. No core file is left behind.
        unsafe {
            child.pre_exec(|| {
                let none = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
                libc::setrlimit(libc::RLIMIT_CORE, &none);
                Ok(())
            })
        };
        let out = child.output().unwrap();
        assert_eq!(out.status.signal(), Some(libc::SIGBUS), "{out:?}");
    }
}
