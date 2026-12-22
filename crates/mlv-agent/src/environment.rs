//! What memlive tells the agent through the environment.
//!
//! A program that memlive starts has the agent's library in LD_PRELOAD, and in
//! [`ENV`] where the file with the rings is. When it executes another program, the
//! agent passes both on if that one is recorded, and otherwise takes them out
//! ([`pass_on`], which module `exec` calls).
//!
//! # Finding the file
//!
//! The program inherits a descriptor of the file, under a high number. It does
//! not know of it. Python closes every descriptor in the programs that it
//! starts, and a program may have opened a file of its own under the number. So
//! the agent checks which file it is ([`Place`]), and looks for it in turn:
//!
//! 1. under the number that memlive gave it;
//! 2. among memlive's own descriptors in /proc, which most programs of the same
//!    user may open;
//! 3. among the descriptors of the parent process, when memlive runs as root and
//!    the program does not.
//!
//! A recorded program keeps the descriptor, though its rings are mapped: the
//! programs that it executes may not be allowed to open memlive's. That is so for
//! another user, under a profile of AppArmor, and in another user namespace, as
//! `unshare` and `bwrap` make one. They would go on without being recorded, and
//! memlive would show the figures of the program before them. The descriptor closes
//! as a program is executed, unless the agent passes it on to one that is recorded.
//!
//! # Finding the library
//!
//! A program that is executed in another root finds no library by the path that
//! memlive gave. It gets a descriptor then: the agent opens the library among
//! memlive's descriptors, and names it `/proc/self/fd/N`. That one stays open, for
//! the programs that this one executes in turn.
//!
//! # Programs that are not recorded
//!
//! Some programs get the variables and are not recorded: a shell that `system`
//! starts, or one that was made in a way that the agent does not see. Such a program
//! takes them out of its environment as it starts, and so does a child process
//! that is not recorded as `fork` makes it ([`leave`]). It then goes on as it does
//! without memlive, and so do the programs that it starts. A child that the program
//! makes with a system call keeps them. The agent sees such a child only at its
//! first call, and `setenv` can make that one while it works on the environment.

use core::cell::UnsafeCell;
use core::ffi::{CStr, c_char, c_int};
use core::sync::atomic::{AtomicI32, AtomicPtr, AtomicU64, AtomicUsize, Ordering};

use mlv_ebpf_common::agent::{ASAN_OPTION, ENV, LibraryFile, Place};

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
    told_in(environ as Argv)
}

/// The same in the environment `list`.
unsafe fn told_in<'a>(list: Argv) -> Option<&'a [u8]> {
    let mut e = list;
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
pub(crate) struct Path([u8; 40]);

impl Path {
    const fn none() -> Path {
        Path([0; 40])
    }

    fn of(pid: c_int, fd: c_int) -> Path {
        Path::new(Some(pid), fd)
    }

    /// Of a descriptor of the program that reads the path.
    pub(crate) fn of_own(fd: c_int) -> Path {
        Path::new(None, fd)
    }

    fn new(pid: Option<c_int>, fd: c_int) -> Path {
        let mut path = Path::none();
        let mut w = Writer { buf: &mut path.0, at: 0 };
        w.bytes(b"/proc/");
        match pid {
            Some(pid) => w.number(pid as u64),
            None => w.bytes(b"self"),
        }
        w.bytes(b"/fd/");
        w.number(fd as u64);
        // The longest numbers leave room for the zero that ends the path.
        path
    }

    pub(crate) fn as_ptr(&self) -> *const c_char {
        self.0.as_ptr().cast()
    }

    fn bytes(&self) -> &[u8] {
        CStr::from_bytes_until_nul(&self.0).map_or(b"", CStr::to_bytes)
    }
}

/// The device and the inode of the file at `path`, from the directory `at`, or
/// of the descriptor `at` for an empty path.
pub(crate) unsafe fn identity(at: c_int, path: *const c_char) -> Option<(u64, u64)> {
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
/// `recorded`, not wanted. A recorded program keeps it under the number where the
/// programs that it executes look for it, unless it has a file of its own there.
pub(crate) unsafe fn settle(place: &Place, fd: c_int, recorded: bool) {
    if recorded {
        let kept = if fd == place.inherited { fd } else { control(fd, libc::F_DUPFD, place.inherited) };
        if kept == place.inherited {
            RINGS.keep(kept);
            RINGS.close_on_exec(true);
        } else if kept >= 0 {
            close(kept);
        }
    }
    if RINGS.fd.load(Ordering::Relaxed) != fd {
        close(fd);
    }
}

/// A descriptor kept for the programs that this one executes, and its file.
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

    /// Whether it closes as the program executes another.
    unsafe fn close_on_exec(&self, yes: bool) {
        if let Some(fd) = self.get() {
            control(fd, libc::F_SETFD, if yes { libc::FD_CLOEXEC } else { 0 });
        }
    }

    unsafe fn close(&self) {
        if let Some(fd) = self.get() {
            close(fd);
        }
        self.fd.store(-1, Ordering::Relaxed);
    }
}

/// Closes the descriptors kept for the programs that this one executes.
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

/// The empty string that stands where memlive's variables were (see [`take_out`]).
static NOTHING: AtomicPtr<c_char> = AtomicPtr::new(core::ptr::null_mut());

/// Takes what memlive put into the environment out again, in a program that starts,
/// or in a child of one that runs (`forked`). Not while the program has other
/// threads, which may be reading the environment: that is a program that a memlive
/// started, and another attaches to.
pub(crate) unsafe fn leave(forked: bool) {
    let Some(told) = told() else { return };
    if !single_threaded() {
        return;
    }
    let library = Place::read(told).map_or(&b""[..], |(_, library)| library);
    // A program that runs has read what lies behind the list. Its child can pass on
    // the list from where it began, the third argument of `main`.
    environ = take_out(environ, library, !forked && is_the_kernels(environ));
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
    NOTHING.store(nothing, Ordering::Relaxed);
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

/// What stands before `item` in `list` and what after it, without a separator next
/// to it. None if it is not there.
fn without<'a>(list: &'a [u8], item: &[u8]) -> Option<(&'a [u8], &'a [u8])> {
    let i = find(list, item)?;
    Some((&list[..i.saturating_sub(1)], list.get(i + item.len() + 1..).unwrap_or(b"")))
}

/// Cuts `item` out of the list of `len` bytes at `list`, at the end of a string of
/// the environment. Returns whether nothing else was in the list.
unsafe fn cut(list: *mut u8, len: usize, item: &[u8]) -> bool {
    let Some((before, after)) = without(core::slice::from_raw_parts(list, len), item) else { return false };
    let (before, after) = (before.len(), after.len());
    if before + after == 0 {
        return true;
    }
    if after == 0 {
        // The zero that ends the string.
        *list.add(before) = 0;
    } else if before == 0 {
        core::ptr::copy(list.add(len - after), list, after + 1);
    } else {
        // With the separator before it, and the zero.
        core::ptr::copy(list.add(len - after - 1), list.add(before), after + 2);
    }
    false
}

// ----- programs that are executed ----------------------------------------------------

/// Room for what memlive said: as [`ENV`] has it, and a zero.
const MAX_TOLD: usize = 1024;

/// What memlive said as the program started, or as memlive attached. Written while
/// the agent starts, and read as a program is executed once it has.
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

/// Remembers what memlive said. Returns whether there is room for it.
unsafe fn remember(text: &[u8]) -> bool {
    let fits = text.len() < MAX_TOLD;
    if fits {
        let to: *mut u8 = TOLD.text.get().cast();
        core::ptr::copy_nonoverlapping(text.as_ptr(), to, text.len());
        *to.add(text.len()) = 0;
        TOLD.len.store(text.len(), Ordering::Release);
    }
    fits
}

/// The program was started with the agent, and is recorded.
pub(crate) unsafe fn started() {
    if let Some(text) = told() {
        remember(text);
        keep_library(text);
    }
}

/// memlive attaches, and says `text`, as it says it to a program that it starts
/// in [`ENV`]. The descriptors named there are kept, until the agent stops.
pub(crate) unsafe fn attached(text: *const c_char) -> Option<Place> {
    let text = CStr::from_ptr(text).to_bytes();
    let (place, _) = Place::read(text)?;
    if !remember(text) {
        return None;
    }
    RINGS.keep(place.inherited);
    keep_library(text);
    Some(place)
}

/// Keeps the descriptor of the library, if `text` names it by one.
unsafe fn keep_library(text: &[u8]) {
    if let Some(fd) = Place::read(text).and_then(|(_, library)| descriptor(library)) {
        LIBRARY.keep(fd);
    }
}

/// The descriptor by which `library` is named (see [`Path::of_own`]).
fn descriptor(library: &[u8]) -> Option<c_int> {
    let fd = library.strip_prefix(b"/proc/self/fd/")?;
    Some(fd.iter().fold(0, |n, c| n * 10 + (c - b'0') as c_int))
}

/// memlive's variables, in the order in which they are added.
const VARIABLES: [&str; 3] = ["LD_PRELOAD", ENV, "ASAN_OPTIONS"];
const PRELOAD: usize = 0;
const PLACE: usize = 1;

/// What a program that is executed gets of memlive's.
enum Gets<'a> {
    Nothing,
    /// The variables. `place` is what [`ENV`] holds before the library.
    Agent {
        place: &'a [u8],
        library: &'a [u8],
    },
}

/// What a variable of an environment becomes in the one that is passed on.
#[derive(Debug, PartialEq, Eq)]
enum Becomes<'a> {
    Same,
    /// These parts that are not empty, with colons between them. Without any, the
    /// variable goes.
    Joined([&'a [u8]; 3]),
}

impl<'a> Gets<'a> {
    /// What the variable `i` of [`VARIABLES`] becomes, which holds `value`. `earlier`
    /// is the agent's library in LD_PRELOAD by what [`ENV`] says there.
    fn becomes(&self, i: usize, value: &'a [u8], earlier: &[u8]) -> Becomes<'a> {
        let option = ASAN_OPTION.as_bytes();
        match (i, self) {
            (PRELOAD, Gets::Agent { library, .. }) if find(value, library).is_none() => {
                let (before, after) = without(value, earlier).unwrap_or((value, b""));
                Becomes::Joined([library, before, after])
            }
            (PLACE, Gets::Agent { place, library }) => {
                let rest = value.strip_prefix(*place).and_then(|v| v.strip_prefix(b":"));
                if rest == Some(library) { Becomes::Same } else { Becomes::Joined([place, library, b""]) }
            }
            (PRELOAD, Gets::Agent { .. }) => Becomes::Same,
            (_, Gets::Agent { .. }) if find(value, option).is_none() => Becomes::Joined([value, option, b""]),
            (_, Gets::Agent { .. }) => Becomes::Same,
            (PLACE, Gets::Nothing) => Becomes::Joined([b""; 3]),
            (_, Gets::Nothing) => match without(value, if i == PRELOAD { earlier } else { option }) {
                Some((before, after)) => Becomes::Joined([before, after, b""]),
                None => Becomes::Same,
            },
        }
    }

    /// `envp` as the program gets it, made in `entries` and `text`; `envp` itself if
    /// that is what it gets. None if there is too little room.
    unsafe fn environment(&self, envp: Argv, entries: &mut [*const c_char], text: &mut [u8]) -> Option<Argv> {
        if envp.is_null() {
            return Some(envp);
        }
        // The library stays in LD_PRELOAD where a program took out [`ENV`] alone.
        let told = told_in(envp).unwrap_or(TOLD.get());
        let earlier = Place::read(told).map_or(&b""[..], |(_, library)| library);
        let nothing = NOTHING.load(Ordering::Relaxed);
        let mut out = List { entries, len: 0, text: Writer { buf: text, at: 0 }, changed: false };
        let mut there = [false; VARIABLES.len()];
        let mut e = envp;
        while !(*e).is_null() {
            let entry = *e;
            e = e.add(1);
            if core::ptr::eq(entry, nothing) {
                out.changed = true;
                continue;
            }
            let mut found = (0..VARIABLES.len()).filter_map(|i| Some((i, value(entry, VARIABLES[i])?)));
            match found.next() {
                None => out.push(entry),
                Some((i, value)) => {
                    there[i] = true;
                    match self.becomes(i, value, earlier) {
                        Becomes::Same => out.push(entry),
                        Becomes::Joined(parts) => out.join(VARIABLES[i], parts),
                    }
                }
            }
        }
        if let Gets::Agent { .. } = self {
            for i in (0..VARIABLES.len()).filter(|&i| !there[i]) {
                if let Becomes::Joined(parts) = self.becomes(i, b"", earlier) {
                    out.join(VARIABLES[i], parts);
                }
            }
        }
        if !out.changed {
            return Some(envp);
        }
        // The entry after the last one is null, as all were made.
        let fits = out.len < out.entries.len() && out.text.at <= out.text.buf.len();
        fits.then_some(out.entries.as_ptr())
    }
}

/// An environment that is being made.
struct List<'a> {
    entries: &'a mut [*const c_char],
    /// How many entries it has. Those for which there is no room count, too.
    len: usize,
    text: Writer<'a>,
    changed: bool,
}

impl List<'_> {
    fn push(&mut self, entry: *const c_char) {
        if let Some(to) = self.entries.get_mut(self.len) {
            *to = entry;
        }
        self.len += 1;
    }

    /// Adds the variable `name` with `parts` (see [`Becomes::Joined`]).
    fn join(&mut self, name: &str, parts: [&[u8]; 3]) {
        self.changed = true;
        let start = self.text.at;
        let mut parts = parts.into_iter().filter(|p| !p.is_empty());
        let Some(first) = parts.next() else { return };
        for part in [name.as_bytes(), b"=", first] {
            self.text.bytes(part);
        }
        for part in parts {
            self.text.bytes(b":");
            self.text.bytes(part);
        }
        self.text.bytes(b"\0");
        // Without room for the text, the entry is not used.
        self.push(self.text.buf.as_ptr().wrapping_add(start).cast());
    }
}

/// How a program that is executed is to load the agent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Loads {
    Nothing,
    Library,
    /// The copy in memory, by a descriptor.
    Copy,
}

/// Executes a program through `execute`, which gets the environment for it: `envp`,
/// with memlive's variables if the program `loads` the agent, or else without them.
/// The same goes for the descriptors that the variables name. If the program may not
/// inherit those (`may_close`), it gets nothing that it needs them for.
///
/// The descriptor of the rings is open for a program that is executed only while the
/// agent passes it on. Another thread can execute a program meanwhile, and that one
/// inherits it too. Without children followed this does no harm: a program is then
/// passed the descriptor only in the place of this one.
pub(crate) unsafe fn pass_on(envp: Argv, loads: Loads, may_close: bool, execute: &dyn Fn(Argv) -> c_int) -> c_int {
    let recorded = loads != Loads::Nothing;
    let errno = crate::KeepErrno::new();
    let told = TOLD.get();
    let mut opened = None;
    let name;
    let gets = match Place::read(told) {
        Some((place, library)) if recorded => {
            let before = &told[..told.len() - library.len() - 1];
            // The zero after it is in the buffer.
            match find_library(&place, library.as_ptr().cast(), loads, may_close) {
                Found::ByName => Gets::Agent { place: before, library },
                Found::Open(fd) => {
                    opened = Some(fd);
                    name = Path::of_own(fd);
                    Gets::Agent { place: before, library: name.bytes() }
                }
                Found::Nowhere => Gets::Nothing,
            }
        }
        // memlive said more than there is room for: the variables stay.
        None if recorded => return execute(envp),
        _ => Gets::Nothing,
    };
    let passed = !matches!(gets, Gets::Nothing);
    if passed {
        RINGS.close_on_exec(false);
    }
    LIBRARY.close_on_exec(!passed);
    drop(errno);
    let result = with_room::<64, 512>(envp, &gets, execute)
        .or_else(|| with_room::<256, 512>(envp, &gets, execute))
        .or_else(|| with_room::<512, 1024>(envp, &gets, execute))
        .or_else(|| with_room::<1024, 4096>(envp, &gets, execute))
        .unwrap_or_else(|| execute(envp));
    // The program goes on: the other one is its child, or could not be executed.
    let _errno = crate::KeepErrno::new();
    if let Some(fd) = opened {
        close(fd);
    }
    if passed {
        RINGS.close_on_exec(true);
    }
    // In a program that memlive started, the variables stay in the environment, for
    // programs that are executed in a way that the agent does not see. So the
    // library's descriptor stays open for them.
    LIBRARY.close_on_exec(crate::got::attached());
    result
}

/// Calls `execute` with the environment that a program gets. None if there is too
/// little room for it. The room is on the stack, which can be a small one, and stays
/// taken while the program is executed. So it is little for a usual environment.
#[inline(never)]
unsafe fn with_room<const ENTRIES: usize, const TEXT: usize>(
    envp: Argv,
    gets: &Gets,
    execute: &dyn Fn(Argv) -> c_int,
) -> Option<c_int> {
    let mut entries = [core::ptr::null(); ENTRIES];
    let mut text = [0; TEXT];
    let envp = gets.environment(envp, &mut entries, &mut text)?;
    Some(execute(envp))
}

/// How a program that is executed now can open the agent's library.
enum Found {
    /// As memlive said.
    ByName,
    /// By this descriptor, opened for it.
    Open(c_int),
    Nowhere,
}

/// Looks for the agent's library, called `name` here, as a program finds it that is
/// executed now and `loads` it. `may_close` as for [`pass_on`].
unsafe fn find_library(place: &Place, name: *const c_char, loads: Loads, may_close: bool) -> Found {
    let h = crate::header();
    let named = identity(libc::AT_FDCWD, name);
    let is = |file: LibraryFile| named == Some((file.dev, file.ino));
    // Every program can load the copy. One that is started in a sandbox by a program
    // with a profile, as bwrap is, may have no other way.
    let by_name = is(h.library_copy) || loads == Loads::Library && is(h.library);
    if may_close && !(by_name && descriptor(CStr::from_ptr(name).to_bytes()).is_none()) {
        return Found::Nowhere;
    }
    if by_name {
        return Found::ByName;
    }
    let file = if loads == Loads::Copy { h.library_copy } else { h.library };
    let library = Some((file.dev, file.ino));
    let path = Path::of(place.pid, file.fd);
    if identity(libc::AT_FDCWD, path.as_ptr()) != library {
        return Found::Nowhere;
    }
    let flags = libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOCTTY;
    let low =
        sys(libc::SYS_openat, [libc::AT_FDCWD as i64 as u64, path.as_ptr() as u64, flags as u64, 0, 0, 0]) as c_int;
    if low < 0 {
        return Found::Nowhere;
    }
    // Next to that of the rings, or where there is room.
    let high = control(low, libc::F_DUPFD, place.inherited - 1);
    let fd = if high < 0 { low } else { high };
    if fd != low {
        close(low);
    }
    if identity(fd, c"".as_ptr()) != library {
        close(fd);
        return Found::Nowhere;
    }
    Found::Open(fd)
}

/// Whether the kernel can read the environment `list`. A program can hand on a bad
/// address, or one to a string that is not there, and gets an error from the kernel
/// (EFAULT). The agent reads the list first, and would end the program there.
pub(crate) unsafe fn can_be_read(list: Argv) -> bool {
    // They lie on few pages, one after another.
    let (mut entries, mut strings) = (Readable::new(), Readable::new());
    let mut e = list;
    while !e.is_null() {
        if !entries.holds(e as usize) {
            return false;
        }
        if (*e).is_null() {
            break;
        }
        if !strings.holds(*e as usize) {
            return false;
        }
        e = e.add(1);
    }
    true
}

/// Asks the kernel whether addresses can be read, once for those on the same page.
pub(crate) struct Readable {
    page: usize,
}

impl Readable {
    pub(crate) fn new() -> Readable {
        Readable { page: usize::MAX }
    }

    /// Whether the byte at `at` can be read.
    pub(crate) unsafe fn holds(&mut self, at: usize) -> bool {
        // The smallest page that there is. The first of all holds nothing.
        let page = at & !0xfff;
        if page == 0 {
            return false;
        }
        if page != self.page {
            // The call reads the set, and then finds that it does not know what it is
            // to do with it: so nothing changes.
            let a = [u64::MAX, page as u64, 0, 8, 0, 0];
            if sys(libc::SYS_rt_sigprocmask, a) < 0 && *libc::__errno_location() == libc::EFAULT {
                return false;
            }
            self.page = page;
        }
        true
    }
}

/// Bytes written into a buffer, past whose end nothing is written (`at`
/// then tells that it was too small).
pub(crate) struct Writer<'a> {
    pub(crate) buf: &'a mut [u8],
    pub(crate) at: usize,
}

impl Writer<'_> {
    pub(crate) fn bytes(&mut self, b: &[u8]) {
        for &c in b {
            if let Some(to) = self.buf.get_mut(self.at) {
                *to = c;
            }
            self.at += 1;
        }
    }

    pub(crate) fn number(&mut self, mut v: u64) {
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
            // The program can pass on the list from where it began.
            let mut room = [core::ptr::null(); 8];
            // SAFETY: the same list, and strings with their zeros.
            unsafe {
                let mut e = Gets::Nothing.environment(begins.cast(), &mut room, &mut []).unwrap();
                for left in left {
                    assert_eq!(CStr::from_ptr(*e).to_str().unwrap(), left);
                    e = e.add(1);
                }
                assert!((*e).is_null());
            }
        }
    }

    /// An environment is read only where the kernel can read it: a program gets an
    /// error for a bad one, and does not end.
    #[test]
    fn a_bad_environment_is_not_read() {
        // SAFETY: two new pages, the second of which nobody can read.
        let pages = unsafe {
            let prot = libc::PROT_READ | libc::PROT_WRITE;
            let at = libc::mmap(core::ptr::null_mut(), 8192, prot, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0);
            assert_ne!(at, libc::MAP_FAILED);
            assert_eq!(libc::mprotect(at.byte_add(4096), 4096, libc::PROT_NONE), 0);
            at.cast::<*const c_char>()
        };
        let good = c"A=1".as_ptr();
        let bad = pages.wrapping_add(512);
        let read = |list: &[*const c_char]| unsafe { can_be_read(list.as_ptr()) };
        assert!(read(&[good, good, core::ptr::null()]));
        assert!(!read(&[good, bad.cast(), core::ptr::null()]) && !read(&[core::ptr::without_provenance(1)]));
        // SAFETY: the last entry of the first page, and an address that is not read.
        unsafe {
            *pages.add(511) = good;
            assert!(!can_be_read(pages.add(511)), "the end of the list is missing");
            *pages.add(511) = core::ptr::null();
            assert!(can_be_read(pages.add(511)));
            assert!(!can_be_read(bad) && can_be_read(core::ptr::null()));
            libc::munmap(pages.cast(), 8192);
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
        let text = |path: Path| String::from_utf8(path.bytes().to_vec()).unwrap();
        assert_eq!(text(Path::of(12, 0)), "/proc/12/fd/0");
        assert_eq!(text(Path::of(c_int::MAX, c_int::MAX)), "/proc/2147483647/fd/2147483647");
        assert_eq!(text(Path::of_own(1022)), "/proc/self/fd/1022");
    }

    /// The environment that a program gets instead of `entries`, with room for that
    /// many entries and bytes of text. None without that room.
    fn passed_on(entries: &[&str], gets: &Gets, room: (usize, usize)) -> Option<Vec<String>> {
        let texts: Vec<_> = entries.iter().map(|e| format!("{e}\0")).collect();
        let list: Vec<*const c_char> = texts.iter().map(|t| t.as_ptr().cast()).chain([core::ptr::null()]).collect();
        let (mut made, mut text) = (vec![core::ptr::null(); room.0], vec![0; room.1]);
        // SAFETY: a list of strings with their zeros, as an environment is, and so
        // is what is made of it.
        unsafe {
            let mut e = gets.environment(list.as_ptr(), &mut made, &mut text)?;
            let mut passed = Vec::new();
            while !(*e).is_null() {
                passed.push(CStr::from_ptr(*e).to_str().unwrap().to_string());
                e = e.add(1);
            }
            Some(passed)
        }
    }

    /// A program that is executed gets memlive's variables whatever became of them in
    /// the environment that was meant for it, or it gets none of them. Everything
    /// else stays, in its order.
    #[test]
    fn what_a_program_that_is_executed_gets() {
        const ROOM: (usize, usize) = (16, 512);
        let started = [
            "A=1",
            "LD_PRELOAD=/a/agent.so:mine.so",
            "MEMLIVE_AGENT=1:2:3:4:5:/a/agent.so",
            "ASAN_OPTIONS=x=1:verify_asan_link_order=no",
            "B=",
        ];
        let agent = |library| Gets::Agent { place: b"1:2:3:4:5", library };
        let same = agent(b"/a/agent.so");
        let descriptor = agent(b"/proc/self/fd/9");
        assert_eq!(passed_on(&started, &same, (0, 0)).unwrap(), started, "nothing to make");
        assert_eq!(
            passed_on(&started, &Gets::Nothing, ROOM).unwrap(),
            ["A=1", "LD_PRELOAD=mine.so", "ASAN_OPTIONS=x=1", "B="]
        );
        assert_eq!(
            passed_on(&started, &descriptor, ROOM).unwrap(),
            [
                "A=1",
                "LD_PRELOAD=/proc/self/fd/9:mine.so",
                "MEMLIVE_AGENT=1:2:3:4:5:/proc/self/fd/9",
                "ASAN_OPTIONS=x=1:verify_asan_link_order=no",
                "B="
            ]
        );

        // The program has made an environment of its own. The user had the same option
        // for AddressSanitizer, as people write it.
        let options = ["ASAN_OPTIONS=verify_asan_link_order=0", "A=1"];
        assert_eq!(passed_on(&options, &Gets::Nothing, (0, 0)).unwrap(), options);
        let own = ["LD_PRELOAD=mine.so", "A=1"];
        let with_ours = [
            "LD_PRELOAD=/a/agent.so:mine.so",
            "A=1",
            "MEMLIVE_AGENT=1:2:3:4:5:/a/agent.so",
            "ASAN_OPTIONS=verify_asan_link_order=no",
        ];
        assert_eq!(passed_on(&own, &same, ROOM).unwrap(), with_ours);
        assert_eq!(passed_on(&own, &Gets::Nothing, (0, 0)).unwrap(), own);

        // The entries and the null after them, and the bytes of the three strings.
        let bytes = [0, 2, 3].iter().map(|&i| with_ours[i].len() + 1).sum();
        assert!(passed_on(&own, &same, (5, bytes)).is_some());
        assert_eq!(passed_on(&own, &same, (4, bytes)), None);
        assert_eq!(passed_on(&own, &same, (5, bytes - 1)), None);
    }
}
