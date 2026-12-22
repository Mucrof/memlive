//! What memlive tells the agent through the environment.
//!
//! A program that memlive starts has the agent's library in LD_PRELOAD, and in
//! [`ENV`] where the file with the rings is. The programs that it starts inherit
//! both, and so do the programs that those start.
//!
//! # Finding the file
//!
//! The program inherits a descriptor of the file, under a high number. It does
//! not know of it. Python closes every descriptor in the programs that it
//! starts, and a program may have opened a file of its own under the number. So
//! the agent checks which file it is ([`Place`]), and looks for it in turn:
//!
//! 1. under the number that memlive gave it;
//! 2. among memlive's own descriptors in /proc, which programs of the same user
//!    may open;
//! 3. among the descriptors of the parent process, when memlive runs as root and
//!    the program does not.
//!
//! A program that finds the file among memlive's descriptors does not need one of
//! its own. It closes that, and then has the descriptors that it has without
//! memlive. A program that runs as root keeps it: the programs that it starts can
//! belong to another user, who may not open memlive's.
//!
//! # Programs that are not recorded
//!
//! A shell hands the variables on to every program that it starts, for as long as
//! it runs: long after memlive has left, too. A program that is not recorded takes
//! them out of its environment as it starts ([`leave`]). It then goes on as it
//! does without memlive, and so do the programs that it starts.
//!
//! # Programs that memlive attached to
//!
//! Nothing in their environment speaks of the agent. When such a program executes
//! another, the agent adds the variables to the environment that it passes on
//! ([`with_agent`]).

use core::cell::UnsafeCell;
use core::ffi::{CStr, c_char, c_int};
use core::sync::atomic::{AtomicI32, AtomicU64, AtomicUsize, Ordering};

use mlv_ebpf_common::agent::{ASAN_OPTION, ENV, Place};

use crate::sys;

pub(crate) type Argv = *const *const c_char;

unsafe extern "C" {
    static mut environ: *mut *mut c_char;
}

/// The value in `entry` of the environment, if it is the variable `name`.
unsafe fn value<'a>(entry: *const c_char, name: &str) -> Option<&'a [u8]> {
    CStr::from_ptr(entry).to_bytes().strip_prefix(name.as_bytes())?.strip_prefix(b"=")
}

/// The value of [`ENV`]. None before the C library has started: the runtime of a
/// sanitizer calls malloc that early, and the agent stays out of such a program.
unsafe fn told() -> Option<&'static [u8]> {
    let mut e = environ;
    while !e.is_null() && !(*e).is_null() {
        if let Some(v) = value(*e, ENV) {
            return Some(v);
        }
        e = e.add(1);
    }
    None
}

/// Where memlive says that the file with the rings is, and the agent's library
/// as LD_PRELOAD names it.
pub(crate) unsafe fn place() -> Option<(Place, &'static [u8])> {
    Place::read(told()?)
}

// ----- finding the file ------------------------------------------------------------

/// The path of a descriptor of a process in /proc.
struct Path([u8; 40]);

impl Path {
    fn of(pid: c_int, fd: c_int) -> Path {
        let mut text = [0; 40];
        let mut w = Writer { buf: &mut text, at: 0 };
        w.bytes(b"/proc/");
        w.number(pid as u64);
        w.bytes(b"/fd/");
        w.number(fd as u64);
        // The longest numbers leave room for the zero that ends the path.
        Path(text)
    }

    fn as_ptr(&self) -> *const c_char {
        self.0.as_ptr().cast()
    }
}

/// The device and the inode of the file at `path`, from the directory `at`, or
/// of the descriptor `at` for an empty path.
unsafe fn identity(at: c_int, path: *const c_char) -> Option<(u64, u64)> {
    let mut st: libc::stat = core::mem::zeroed();
    let flags = if *path == 0 { libc::AT_EMPTY_PATH } else { 0 };
    let a = [at as i64 as u64, path as u64, &raw mut st as u64, flags as u64, 0, 0];
    // newfstatat: aarch64 has no stat.
    (sys(libc::SYS_newfstatat, a) == 0).then_some((st.st_dev, st.st_ino))
}

unsafe fn is_open(place: &Place, fd: c_int) -> bool {
    identity(fd, c"".as_ptr()) == Some((place.dev, place.ino))
}

unsafe fn is_at(place: &Place, path: &Path) -> bool {
    identity(libc::AT_FDCWD, path.as_ptr()) == Some((place.dev, place.ino))
}

/// The system calls themselves: the program may have functions of its own by
/// the names of the C library's, and in the C library they are points where a
/// thread can be cancelled.
unsafe fn close(fd: c_int) {
    sys(libc::SYS_close, [fd as u64, 0, 0, 0, 0, 0]);
}

unsafe fn control(fd: c_int, command: c_int, arg: c_int) -> c_int {
    sys(libc::SYS_fcntl, [fd as u64, command as u64, arg as u64, 0, 0, 0]) as c_int
}

/// Opens the file with the rings (see the module's documentation).
pub(crate) unsafe fn open(place: &Place) -> Option<c_int> {
    if is_open(place, place.inherited) {
        return Some(place.inherited);
    }
    [(place.pid, place.fd), (libc::getppid(), place.inherited)].into_iter().find_map(|(pid, fd)| {
        let path = Path::of(pid, fd);
        // Only that very file is opened: to open a pipe or a device can wait, or
        // have an effect.
        if !is_at(place, &path) {
            return None;
        }
        let flags = libc::O_RDWR | libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOCTTY;
        let a = [libc::AT_FDCWD as i64 as u64, path.as_ptr() as u64, flags as u64, 0, 0, 0];
        let fd = sys(libc::SYS_openat, a) as c_int;
        if fd >= 0 && !is_open(place, fd) {
            close(fd);
            return None;
        }
        (fd >= 0).then_some(fd)
    })
}

/// Done with the descriptor `fd` of the file: the rings are mapped, or, unless
/// `recorded`, not wanted. It is closed, or kept under the number where the
/// programs that this one starts look for it, if they cannot open memlive's.
pub(crate) unsafe fn settle(place: &Place, fd: c_int, recorded: bool) {
    if recorded && (libc::geteuid() == 0 || !is_at(place, &Path::of(place.pid, place.fd))) {
        let kept = if fd == place.inherited { fd } else { control(fd, libc::F_DUPFD, place.inherited) };
        if kept == place.inherited {
            RINGS.keep(kept);
        } else if kept >= 0 {
            close(kept);
        }
    }
    if RINGS.fd.load(Ordering::Relaxed) != fd {
        close(fd);
    }
}

/// A descriptor kept for the programs that this one starts, and its file.
struct Kept {
    fd: AtomicI32,
    dev: AtomicU64,
    ino: AtomicU64,
}

static RINGS: Kept = Kept::none();
/// The agent's library, where LD_PRELOAD names it by a descriptor.
static LIBRARY: Kept = Kept::none();

impl Kept {
    const fn none() -> Kept {
        Kept { fd: AtomicI32::new(-1), dev: AtomicU64::new(0), ino: AtomicU64::new(0) }
    }

    unsafe fn keep(&self, fd: c_int) {
        if let Some((dev, ino)) = identity(fd, c"".as_ptr()) {
            self.dev.store(dev, Ordering::Relaxed);
            self.ino.store(ino, Ordering::Relaxed);
            self.fd.store(fd, Ordering::Release);
        }
    }

    /// The descriptor, unless the program has closed it: the number may be that
    /// of a file of its own by now.
    unsafe fn get(&self) -> Option<c_int> {
        let fd = self.fd.load(Ordering::Acquire);
        let file = (self.dev.load(Ordering::Relaxed), self.ino.load(Ordering::Relaxed));
        (fd >= 0 && identity(fd, c"".as_ptr()) == Some(file)).then_some(fd)
    }

    unsafe fn close(&self) {
        if let Some(fd) = self.get() {
            close(fd);
        }
        self.fd.store(-1, Ordering::Relaxed);
    }
}

/// Closes the descriptors kept for the programs that this one starts.
pub(crate) unsafe fn close_kept() {
    RINGS.close();
    LIBRARY.close();
}

/// Forgets them: memlive closes them itself.
pub(crate) fn forget_kept() {
    RINGS.fd.store(-1, Ordering::Relaxed);
    LIBRARY.fd.store(-1, Ordering::Relaxed);
}

// ----- programs that are not recorded ----------------------------------------------

/// Takes what memlive put into the environment out again. Not while the program
/// has other threads, which may be reading the environment: that is a program
/// that a memlive started, and another attaches to.
pub(crate) unsafe fn leave() {
    let Some(told) = told() else { return };
    if !single_threaded() {
        return;
    }
    let library = Place::read(told).map_or(&b""[..], |(_, library)| library);
    environ = take_out(environ, library, is_the_kernels(environ));
}

/// Whether `list` is the environment that the kernel made, at the beginning of the
/// stack, and not one that the C library allocated since. The random bytes that
/// every program gets lie behind it, at most 6 MiB from where it begins, and
/// nothing but the stack is as near.
unsafe fn is_the_kernels(list: *const *mut c_char) -> bool {
    (libc::getauxval(libc::AT_RANDOM) as usize).wrapping_sub(list as usize) < 6 << 20
}

/// Takes what memlive put into the environment `list` out of it, `library` in
/// LD_PRELOAD. Returns where the list begins then.
///
/// Behind the list that the kernel made comes what else the kernel tells a
/// program, the auxiliary vector. Go's runtime looks for it behind the zero that
/// ends the list. So with `end_stays` that zero keeps its place, and the list
/// begins later. Go reads its variables from where the list began, too. It finds
/// empty strings there, which it passes over.
///
/// A list that the C library allocated for `setenv` keeps its beginning, by which
/// the C library knows it.
unsafe fn take_out(list: *mut *mut c_char, library: &[u8], end_stays: bool) -> *mut *mut c_char {
    let mut end = list;
    while !(*end).is_null() {
        end = end.add(1);
    }
    let (mut from, mut to) = (end, end);
    let mut nothing = core::ptr::null_mut();
    while from != list {
        from = from.sub(1);
        let entry = *from;
        if stays(entry, library) {
            to = to.sub(1);
            *to = entry;
        } else {
            // The zero that ends the string.
            nothing = entry.add(CStr::from_ptr(entry).count_bytes());
        }
    }
    if !end_stays {
        // With the zero that ends the list.
        core::ptr::copy(to, list, end.offset_from_unsigned(to) + 1);
        return list;
    }
    while from != to {
        *from = nothing;
        from = from.add(1);
    }
    to
}

/// Whether the program has one thread: the directory of its threads in /proc has
/// two links, and one more for each of them.
unsafe fn single_threaded() -> bool {
    let mut st: libc::stat = core::mem::zeroed();
    let path = c"/proc/self/task".as_ptr();
    let a = [libc::AT_FDCWD as i64 as u64, path as u64, &raw mut st as u64, 0, 0, 0];
    sys(libc::SYS_newfstatat, a) == 0 && st.st_nlink == 3
}

/// Whether `entry` stays in the environment, once what memlive put into it is
/// out. `library` is the agent's in LD_PRELOAD.
unsafe fn stays(entry: *mut c_char, library: &[u8]) -> bool {
    if value(entry, ENV).is_some() {
        return false;
    }
    for (name, item) in [("LD_PRELOAD", library), ("ASAN_OPTIONS", ASAN_OPTION.as_bytes())] {
        if let Some(len) = value(entry, name).map(<[u8]>::len) {
            return !cut(entry.add(name.len() + 1).cast(), len, item);
        }
    }
    true
}

/// Where `item` stands in `list`, whose items are separated by colons or spaces.
fn find(list: &[u8], item: &[u8]) -> Option<usize> {
    let separates = |c: Option<&u8>| matches!(c, None | Some(b':' | b' '));
    let is_there = |&i: &usize| {
        list.get(i..).is_some_and(|l| l.starts_with(item))
            && separates(list.get(i + item.len()))
            && separates(i.checked_sub(1).and_then(|before| list.get(before)))
    };
    (0..list.len()).find(is_there).filter(|_| !item.is_empty())
}

/// Cuts `item` out of the list of `len` bytes at `list`, at the end of a string of
/// the environment, with one of the separators around it. Returns whether nothing
/// else was in the list.
unsafe fn cut(list: *mut u8, len: usize, item: &[u8]) -> bool {
    let Some(start) = find(core::slice::from_raw_parts(list, len), item) else { return false };
    if item.len() == len {
        return true;
    }
    let (from, to) = match start {
        0 => (item.len() + 1, 0),
        _ => (start + item.len(), start - 1),
    };
    // With the zero that ends the string.
    core::ptr::copy(list.add(from), list.add(to), len - from + 1);
    false
}

// ----- programs that memlive attached to -------------------------------------------

/// Room for what memlive said when it attached: as [`ENV`] has it.
const MAX_TOLD: usize = 1024;

/// What memlive said when it attached. Written while the agent starts, and read
/// by the exec wrappers once it has.
struct Told {
    text: UnsafeCell<[u8; MAX_TOLD]>,
    len: AtomicUsize,
}

// SAFETY: one thread at a time starts the agent, and the text is read only once
// it has started.
unsafe impl Sync for Told {}

static TOLD: Told = Told { text: UnsafeCell::new([0; MAX_TOLD]), len: AtomicUsize::new(0) };

impl Told {
    fn get(&self) -> &[u8] {
        // SAFETY: as for `Sync`; the length never exceeds the buffer.
        unsafe { core::slice::from_raw_parts(self.text.get().cast(), self.len.load(Ordering::Acquire)) }
    }
}

/// memlive attaches, and says `text`, as it says it to a program that it starts
/// in [`ENV`]. The descriptors named there are kept, until the agent stops.
pub(crate) unsafe fn attached(text: *const c_char) -> Option<Place> {
    let text = CStr::from_ptr(text).to_bytes();
    let (place, library) = Place::read(text)?;
    if text.len() > MAX_TOLD {
        return None;
    }
    core::ptr::copy_nonoverlapping(text.as_ptr(), TOLD.text.get().cast(), text.len());
    TOLD.len.store(text.len(), Ordering::Release);
    RINGS.keep(place.inherited);
    if let Some(fd) = library.strip_prefix(b"/proc/self/fd/") {
        LIBRARY.keep(fd.iter().fold(0, |n, c| n * 10 + (c - b'0') as c_int));
    }
    Some(place)
}

/// Most entries of an environment passed on with the agent's variables; a
/// larger one is passed on as it is (the program executed then runs
/// without the agent, and memlive says so).
const MAX_ENV: usize = 1024;
/// Room for the three variables, with what the program has in them itself.
const MAX_TEXT: usize = 2048;

/// Where an environment with the agent's variables is made: on the stack of the
/// thread that executes a program. It may be a child of vfork, which must not
/// allocate.
pub(crate) struct Room {
    entries: [*const c_char; MAX_ENV + 4],
    text: [u8; MAX_TEXT],
}

impl Room {
    pub(crate) const fn new() -> Room {
        Room { entries: [core::ptr::null(); MAX_ENV + 4], text: [0; MAX_TEXT] }
    }
}

/// `envp` with what a program that memlive starts has in its environment, made in
/// `room`. The descriptors named there stay open in the program executed.
pub(crate) unsafe fn with_agent(envp: Argv, room: &mut Room) -> Argv {
    let told = TOLD.get();
    let Some((_, library)) = Place::read(told).filter(|_| !envp.is_null()) else { return envp };
    let (mut theirs, mut options): (&[u8], &[u8]) = (b"", b"");
    let mut n = 0;
    let mut e = envp;
    while !(*e).is_null() {
        let entry = *e;
        e = e.add(1);
        if let Some(v) = value(entry, "LD_PRELOAD") {
            theirs = v;
        } else if let Some(v) = value(entry, "ASAN_OPTIONS") {
            options = v;
        } else if value(entry, ENV).is_none() {
            if n == MAX_ENV {
                return envp;
            }
            room.entries[n] = entry;
            n += 1;
        }
    }
    // A program that an earlier memlive started can have them already.
    let library = if find(theirs, library).is_some() { b"" } else { library };
    let option = if find(options, ASAN_OPTION.as_bytes()).is_some() { b"" } else { ASAN_OPTION.as_bytes() };
    let mut w = Writer { buf: &mut room.text, at: 0 };
    let mut variable = |name: &str, first: &[u8], second: &[u8]| {
        let at = w.at;
        w.bytes(name.as_bytes());
        w.bytes(b"=");
        w.bytes(first);
        if !first.is_empty() && !second.is_empty() {
            w.bytes(b":");
        }
        w.bytes(second);
        w.bytes(b"\0");
        at
    };
    let at =
        [variable("LD_PRELOAD", library, theirs), variable(ENV, told, b""), variable("ASAN_OPTIONS", options, option)];
    if w.at > MAX_TEXT {
        return envp;
    }
    for (entry, at) in room.entries[n..].iter_mut().zip(at) {
        *entry = room.text.as_ptr().add(at).cast();
    }
    room.entries[n + 3] = core::ptr::null();
    close_on_exec(false);
    room.entries.as_ptr()
}

/// The program goes on: it could not execute the other one.
pub(crate) unsafe fn exec_failed() {
    let _errno = crate::KeepErrno::new();
    close_on_exec(true);
}

/// The descriptors kept in a program that memlive attached to close as it executes
/// another in a way that the agent does not see.
unsafe fn close_on_exec(yes: bool) {
    for kept in [&RINGS, &LIBRARY] {
        if let Some(fd) = kept.get() {
            control(fd, libc::F_SETFD, if yes { libc::FD_CLOEXEC } else { 0 });
        }
    }
}

/// Bytes written into a buffer, past whose end nothing is written (`at`
/// then tells that it was too small).
struct Writer<'a> {
    buf: &'a mut [u8],
    at: usize,
}

impl Writer<'_> {
    fn bytes(&mut self, b: &[u8]) {
        for &c in b {
            if let Some(to) = self.buf.get_mut(self.at) {
                *to = c;
            }
            self.at += 1;
        }
    }

    fn number(&mut self, mut v: u64) {
        let mut digits = [0u8; 20];
        let mut first = digits.len();
        loop {
            first -= 1;
            digits[first] = b'0' + (v % 10) as u8;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        self.bytes(&digits[first..]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A string of the environment, which `cut` changes in place.
    fn after(list: &str, item: &str) -> (bool, String) {
        let mut text = format!("{list}\0").into_bytes();
        // SAFETY: a string of the test's own, with its zero.
        let empty = unsafe { cut(text.as_mut_ptr(), list.len(), item.as_bytes()) };
        (empty, CStr::from_bytes_until_nul(&text).unwrap().to_str().unwrap().to_string())
    }

    /// The agent's library leaves LD_PRELOAD wherever it stands in the list, and
    /// the libraries of the program's own stay.
    #[test]
    fn an_item_is_cut_out_of_a_list() {
        let left = |list: &str| after(list, "/a/agent.so").1;
        assert!(after("/a/agent.so", "/a/agent.so").0, "nothing else in it");
        assert_eq!(left("/a/agent.so:mine.so"), "mine.so");
        assert_eq!(left("mine.so:/a/agent.so"), "mine.so");
        assert_eq!(left("one.so /a/agent.so:two.so"), "one.so:two.so");
        for other in ["/a/agent.so.1:b", "b:/a/a/agent.so", "", "x"] {
            assert_eq!(after(other, "/a/agent.so"), (false, other.to_string()));
        }
        assert_eq!(after("a:b", ""), (false, "a:b".to_string()));
    }

    /// What memlive put into an environment goes, and the rest stays in its order.
    /// The list that the kernel made ends where it ended, and has empty strings
    /// where it began. One of the C library's begins where it began.
    #[test]
    fn memlives_variables_are_taken_out() {
        let entries = [
            "A=1",
            "LD_PRELOAD=/a/agent.so",
            "MEMLIVE_AGENT=1:2:3:4:5:/a/agent.so",
            "ASAN_OPTIONS=x=1",
            "B=",
            "LD_PRELOAD=/a/agent.so:mine.so",
        ];
        let left = ["A=1", "ASAN_OPTIONS=x=1", "B=", "LD_PRELOAD=mine.so"];
        for end_stays in [true, false] {
            let mut texts = entries.map(|e| format!("{e}\0").into_bytes());
            let mut list: Vec<*mut c_char> = texts.iter_mut().map(|t| t.as_mut_ptr().cast()).collect();
            list.push(core::ptr::null_mut());
            let begins = list.as_mut_ptr();
            // SAFETY: a list of the test's own, as an environment is.
            let now = unsafe { take_out(begins, b"/a/agent.so", end_stays) };
            let first = usize::from(end_stays) * 2;
            assert_eq!(now, begins.wrapping_add(first));
            // SAFETY: strings with their zeros.
            let text = |p: &*mut c_char| unsafe { CStr::from_ptr(*p) }.to_str().unwrap();
            assert_eq!(list[first..first + 4].iter().map(text).collect::<Vec<_>>(), left);
            assert!(list[first + 4].is_null());
            assert!(list[..first].iter().all(|p| text(p).is_empty()));
        }
    }

    #[test]
    fn a_place_reads_as_it_was_written() {
        let place = Place { dev: 1, ino: u64::MAX, inherited: 1023, pid: 4_194_304, fd: 7 };
        let text = format!("{place}:/run/memlive/agent.so");
        assert_eq!(Place::read(text.as_bytes()), Some((place, &b"/run/memlive/agent.so"[..])));
        for wrong in ["", "4", "1:2:3:4:5", "1:2::4:5:x", "1:2:3:4:4294967296:x", "1:2:-3:4:5:x"] {
            assert_eq!(Place::read(wrong.as_bytes()), None, "{wrong}");
        }
    }

    /// The longest path fits, with its zero.
    #[test]
    fn a_path_in_proc() {
        let text = |pid, fd| {
            // SAFETY: a path with its zero.
            unsafe { CStr::from_ptr(Path::of(pid, fd).as_ptr()) }.to_str().unwrap().to_string()
        };
        assert_eq!(text(12, 0), "/proc/12/fd/0");
        assert_eq!(text(c_int::MAX, c_int::MAX), "/proc/2147483647/fd/2147483647");
    }
}
