//! The programs that a program executes.
//!
//! A program that memlive started has memlive's variables in its environment, and
//! passes them on to every program that it executes (see module `environment`). The
//! dynamic loader of such a program reads LD_PRELOAD before any code of the agent
//! runs, and it cannot always load the library:
//!
//! - in another root (`chroot`, a container) there is no such file, or the
//!   libraries that the agent needs are older ones, or not there. That is so too for
//!   a program that brings a C library of its own;
//! - under a profile of AppArmor the program may not open it;
//! - a program of 32 bits, or of another C library than glibc, cannot use it.
//!
//! The loader then complains on the program's error output, or does not start the
//! program. So the agent stands in for the functions that execute programs. A
//! program that is not recorded gets none of memlive's variables, and neither does
//! one whose loader could not use the library ([`can_load`]). One that is recorded
//! gets a library that it can open where it runs. That is the program that takes
//! the place of the recorded one, and with [`FOLLOW_FORKS`] a child too.
//!
//! # AppArmor
//!
//! A profile names the files that its programs may open. A descriptor that a
//! program inherits does not help, unless it is of a file in memory. So memlive
//! keeps a copy of the library there, for the programs that have a profile
//! ([`has_a_profile`]).
//!
//! # What goes past
//!
//! `system`, `popen` and the variants of `execl` do not call these functions in the C
//! library. The agent does not stand in for `fexecve`, `execveat` and `pidfd_spawn`,
//! and a program can make the system call itself. A program started in such a way can
//! still have the variables. It takes them out itself ([`environment::leave`]).
//!
//! `posix_spawn` can close descriptors in the child before it executes the program, as
//! Python's `subprocess` asks it to. The agent cannot see what it is asked for. So a
//! program that needs a descriptor for the library is not recorded if it is started
//! with such requests.
//!
//! # In a child of vfork
//!
//! Programs are often executed in a child that has its parent's memory (`vfork`).
//! So nothing is allocated here, no lock is taken, and the environment that is
//! passed on is made on the stack, from strings that stay as they are. A thread can
//! have a small stack. The functions that only prepare for the program are not
//! inlined, so that they take nothing of it while the program is executed.

use core::ffi::{CStr, c_char, c_int, c_void};
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use mlv_ebpf_common::arch::native::MACHINE;

use crate::environment::{self, Argv, Loads, Readable, Writer};
use crate::{FOLLOW_FORKS, PID, STARTING, STATE, UNINIT, got, sys};

unsafe extern "C" {
    static environ: Argv;
}

/// The functions that the agent stands in for.
pub(crate) const NAMES: [&CStr; 6] = [c"execve", c"execv", c"execvp", c"execvpe", c"posix_spawn", c"posix_spawnp"];
const EXECVE: usize = 0;
const EXECV: usize = 1;
const EXECVP: usize = 2;
const EXECVPE: usize = 3;
const SPAWN: usize = 4;
const SPAWNP: usize = 5;

type ExecFn = unsafe extern "C" fn(*const c_char, Argv) -> c_int;
type ExecWithFn = unsafe extern "C" fn(*const c_char, Argv, Argv) -> c_int;
type SpawnFn = unsafe extern "C" fn(*mut libc::pid_t, *const c_char, *const c_void, *const c_void, Argv, Argv) -> c_int;

/// The agent's function for each of [`NAMES`].
pub(crate) fn ours(i: usize) -> usize {
    match i {
        EXECVE => execve as ExecWithFn as usize,
        EXECV => execv as ExecFn as usize,
        EXECVP => execvp as ExecFn as usize,
        EXECVPE => execvpe as ExecWithFn as usize,
        SPAWN => posix_spawn as SpawnFn as usize,
        _ => posix_spawnp as SpawnFn as usize,
    }
}

/// The function of each name that the program would call without the agent.
static NEXT: [AtomicUsize; NAMES.len()] = [const { AtomicUsize::new(0) }; NAMES.len()];

/// Finds them as the agent is loaded: those of the next library that has them.
pub(crate) unsafe fn look_up() {
    remember_home();
    for (name, next) in NAMES.iter().zip(&NEXT) {
        next.store(libc::dlsym(libc::RTLD_NEXT, name.as_ptr()) as usize, Ordering::Release);
    }
}

/// Finds them in a running program: those that its calls were bound to.
pub(crate) unsafe fn look_up_in_program() {
    remember_home();
    for (name, next) in NAMES.iter().zip(&NEXT) {
        let f = got::definition(name);
        if f != 0 {
            next.store(f, Ordering::Release);
        }
    }
}

/// The next function of the name `i`. A library that is started before the agent
/// can call one, too.
unsafe fn next(i: usize) -> usize {
    if NEXT[i].load(Ordering::Acquire) == 0 {
        look_up();
    }
    match NEXT[i].load(Ordering::Acquire) {
        0 => missing as unsafe extern "C" fn() -> c_int as usize,
        f => f,
    }
}

/// For a function that the C library does not have.
unsafe extern "C" fn missing() -> c_int {
    *libc::__errno_location() = libc::ENOSYS;
    -1
}

/// Which process executes the program.
#[derive(Clone, Copy, PartialEq, Eq)]
enum By {
    /// The one that calls, in its place. It is a child of the recorded one if it was
    /// made by `vfork` or by `clone`, without the fork handlers.
    Caller,
    /// A child made for it. With `actions`, the child first does with its descriptors
    /// what the program asks for.
    Child { actions: bool },
}

/// Whether the program that is executed now will be recorded.
unsafe fn recorded(by: By) -> bool {
    let child = || by != By::Caller || sys(libc::SYS_getpid, [0; 6]) as u32 != PID.load(Ordering::Relaxed);
    crate::recording() && (FOLLOW_FORKS.load(Ordering::Relaxed) != 0 || !child())
}

/// The program that is executed, as the function gets it.
enum Program {
    At(*const c_char),
    /// Looked for in the directories of PATH if it has no slash.
    Named(*const c_char),
}

impl Program {
    /// Whether its name can be read. The kernel answers a bad address with an error
    /// (EFAULT), and a program can go on after that.
    unsafe fn is_there(&self) -> bool {
        let (Program::At(name) | Program::Named(name)) = *self;
        Readable::new().holds(name as usize)
    }
}

/// Executes `program` with the environment that it is to have instead of `envp`.
unsafe fn passing_on(program: Program, envp: Argv, by: By, execute: &dyn Fn(Argv) -> c_int) -> c_int {
    let errno = crate::KeepErrno::new();
    if matches!(STATE.load(Ordering::Acquire), UNINIT | STARTING)
        || !program.is_there()
        || !environment::can_be_read(envp)
    {
        drop(errno);
        return execute(envp);
    }
    let loads = if !envp.is_null() && recorded(by) { can_load(program, Facts::told()) } else { Loads::Nothing };
    drop(errno);
    environment::pass_on(envp, loads, by == By::Child { actions: true }, execute)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn execve(path: *const c_char, argv: Argv, envp: Argv) -> c_int {
    let next: ExecWithFn = core::mem::transmute(next(EXECVE));
    passing_on(Program::At(path), envp, By::Caller, &|envp| next(path, argv, envp))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn execvpe(file: *const c_char, argv: Argv, envp: Argv) -> c_int {
    let next: ExecWithFn = core::mem::transmute(next(EXECVPE));
    passing_on(Program::Named(file), envp, By::Caller, &|envp| next(file, argv, envp))
}

// These two take the environment of the program. If it stays as it is, the next
// function of the same name is called: another library can stand in for that one
// alone.

#[unsafe(no_mangle)]
pub unsafe extern "C" fn execv(path: *const c_char, argv: Argv) -> c_int {
    let same: ExecFn = core::mem::transmute(next(EXECV));
    let with: ExecWithFn = core::mem::transmute(next(EXECVE));
    let execute = |envp| if envp == environ { same(path, argv) } else { with(path, argv, envp) };
    passing_on(Program::At(path), environ, By::Caller, &execute)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn execvp(file: *const c_char, argv: Argv) -> c_int {
    let same: ExecFn = core::mem::transmute(next(EXECVP));
    let with: ExecWithFn = core::mem::transmute(next(EXECVPE));
    let execute = |envp| if envp == environ { same(file, argv) } else { with(file, argv, envp) };
    passing_on(Program::Named(file), environ, By::Caller, &execute)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn posix_spawn(
    pid: *mut libc::pid_t,
    path: *const c_char,
    actions: *const c_void,
    attributes: *const c_void,
    argv: Argv,
    envp: Argv,
) -> c_int {
    let next: SpawnFn = core::mem::transmute(next(SPAWN));
    let by = By::Child { actions: !actions.is_null() };
    passing_on(Program::At(path), envp, by, &|envp| next(pid, path, actions, attributes, argv, envp))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn posix_spawnp(
    pid: *mut libc::pid_t,
    file: *const c_char,
    actions: *const c_void,
    attributes: *const c_void,
    argv: Argv,
    envp: Argv,
) -> c_int {
    let next: SpawnFn = core::mem::transmute(next(SPAWNP));
    let by = By::Child { actions: !actions.is_null() };
    passing_on(Program::Named(file), envp, by, &|envp| next(pid, file, actions, attributes, argv, envp))
}

// ----- the file of a program --------------------------------------------------------

/// What memlive says in the header, for [`can_load`].
#[derive(Clone, Copy)]
struct Facts<'a> {
    /// See [`mlv_ebpf_common::agent::Header::library_glibc`].
    glibc: u32,
    /// The profiles of AppArmor that confine their programs (see
    /// [`mlv_ebpf_common::agent::Header::confined`]). None if there was no room for
    /// all of them.
    profiles: Option<&'a [u8]>,
}

impl Facts<'_> {
    unsafe fn told() -> Facts<'static> {
        let h = crate::header();
        Facts { glibc: h.library_glibc, profiles: h.confined.get(..h.confined_len as usize) }
    }
}

/// How the loader that starts `program` can load the agent. Only glibc's for this
/// machine can. A program without a loader ignores the variables, and may pass them
/// on to others. So they are kept from no program of which this is not known. That of
/// a setuid program ignores the library, and takes LD_PRELOAD out.
#[inline(never)]
unsafe fn can_load(program: Program, facts: Facts) -> Loads {
    let mut found = Path::new();
    let (Program::At(path) | Program::Named(path)) = program;
    let name = CStr::from_ptr(path).to_bytes();
    let fits = match program {
        Program::Named(_) if !name.contains(&b'/') => {
            !found.look_up(name) || loader_fits(found.0.as_ptr().cast(), facts.glibc, SCRIPTS)
        }
        _ => loader_fits(path, facts.glibc, SCRIPTS),
    };
    let file = name.rsplit(|c| *c == b'/').next().unwrap_or(name);
    if !fits {
        Loads::Nothing
    } else if facts.profiles.is_none_or(|profiles| has_a_profile(profiles, file)) {
        Loads::Copy
    } else {
        Loads::Library
    }
}

/// Whether one of `profiles`, each with a zero after it, is for programs with the name
/// `file`. The kernel does not say for which paths a profile is, but it nearly always
/// has the name of its program: `lsblk`, or `usr.bin.man` for `/usr/bin/man`.
fn has_a_profile(profiles: &[u8], file: &[u8]) -> bool {
    let is_for = |profile: &[u8]| profile.strip_suffix(file).is_some_and(|p| p.is_empty() || p.ends_with(b"."));
    !file.is_empty() && profiles.split(|c| *c == 0).any(is_for)
}

/// How many interpreters the kernel follows from script to script.
const SCRIPTS: u32 = 4;

/// Room for the path of a program or of its loader, with its zero. A longer one is
/// not looked at.
struct Path([u8; 256]);

impl Path {
    fn new() -> Path {
        Path([0; 256])
    }

    /// Makes it these parts. Returns whether there is room.
    fn set(&mut self, parts: [&[u8]; 3]) -> bool {
        let mut len = 0;
        for part in parts {
            let Some(to) = self.0.get_mut(len..len + part.len()) else { return false };
            to.copy_from_slice(part);
            len += part.len();
        }
        self.0.get_mut(len).map(|zero| *zero = 0).is_some()
    }

    /// Finds the program `name` as the C library does.
    unsafe fn look_up(&mut self, name: &[u8]) -> bool {
        let path = libc::getenv(c"PATH".as_ptr());
        let path = if path.is_null() { &b"/bin:/usr/bin"[..] } else { CStr::from_ptr(path).to_bytes() };
        path.split(|c| *c == b':').any(|directory| {
            let slash: &[u8] = if directory.is_empty() { b"" } else { b"/" };
            let there = [libc::AT_FDCWD as i64 as u64, self.0.as_ptr() as u64, libc::X_OK as u64, 0, 0, 0];
            self.set([directory, slash, name]) && sys(libc::SYS_faccessat, there) == 0
        })
    }
}

/// Reads up to `into.len()` bytes at `offset` of the file `fd`; how many there are.
unsafe fn read_at(fd: c_int, into: &mut [u8], offset: u64) -> usize {
    let n = sys(libc::SYS_pread64, [fd as u64, into.as_mut_ptr() as u64, into.len() as u64, offset, 0, 0]);
    usize::try_from(n).unwrap_or(0)
}

/// See [`can_load`]. `scripts` is how many more scripts may lead to the program.
unsafe fn loader_fits(path: *const c_char, glibc: u32, scripts: u32) -> bool {
    let mut st: libc::stat = core::mem::zeroed();
    let there = [libc::AT_FDCWD as i64 as u64, path as u64, &raw mut st as u64, 0, 0, 0];
    if sys(libc::SYS_newfstatat, there) != 0 || st.st_mode & libc::S_IFMT != libc::S_IFREG {
        return true;
    }
    let flags = libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOCTTY;
    let fd = sys(libc::SYS_openat, [libc::AT_FDCWD as i64 as u64, path as u64, flags as u64, 0, 0, 0]) as c_int;
    if fd < 0 {
        return true;
    }
    let mut start = [0; size_of::<libc::Elf64_Ehdr>()];
    let mut interpreter = Path::new();
    let read = read_at(fd, &mut start, 0);
    let fits = if start.starts_with(b"#!") {
        read_at(fd, &mut interpreter.0[..255], 2);
        None
    } else if read < start.len() || !start.starts_with(b"\x7fELF") {
        Some(true)
    } else {
        Some(program_fits(fd, &start, &mut interpreter, glibc))
    };
    sys(libc::SYS_close, [fd as u64, 0, 0, 0, 0, 0]);
    fits.unwrap_or_else(|| {
        // The interpreter's path stands before the first space of the line.
        let line = interpreter.0;
        let line = line.split(|c| matches!(c, b'\n' | 0)).next().unwrap_or(b"").trim_ascii_start();
        let name = line.split(|c| matches!(c, b' ' | b'\t')).next().unwrap_or(b"");
        scripts == 0
            || !interpreter.set([name, b"", b""])
            || loader_fits(interpreter.0.as_ptr().cast(), glibc, scripts - 1)
    })
}

/// The same for the program in the file `fd` that starts with `header`. `loader` is
/// room for the path of its loader.
unsafe fn program_fits(fd: c_int, header: &[u8], loader: &mut Path, glibc: u32) -> bool {
    // SAFETY: the caller has read a whole header.
    let header: libc::Elf64_Ehdr = core::ptr::read_unaligned(header.as_ptr().cast());
    if header.e_ident[libc::EI_CLASS] != libc::ELFCLASS64 || header.e_machine != MACHINE {
        return false;
    }
    for i in 0..u64::from(header.e_phnum) {
        let mut segment = [0; size_of::<libc::Elf64_Phdr>()];
        if read_at(fd, &mut segment, header.e_phoff + i * u64::from(header.e_phentsize)) < segment.len() {
            break;
        }
        // SAFETY: a whole one was read.
        let segment: libc::Elf64_Phdr = core::ptr::read_unaligned(segment.as_ptr().cast());
        if segment.p_type == libc::PT_INTERP {
            read_at(fd, &mut loader.0[..255], segment.p_offset);
            let loader = loader.0.as_ptr().cast();
            return got::is_loader(loader) && (at_home(loader) || needs_are_met(loader, glibc));
        }
    }
    true
}

/// A file or a directory: its device and its inode. Zeros if it is not known.
struct File([AtomicU64; 2]);

impl File {
    const fn unknown() -> File {
        File([const { AtomicU64::new(0) }; 2])
    }

    unsafe fn remember(&self, path: *const c_char) {
        let (dev, ino) = environment::identity(libc::AT_FDCWD, path).unwrap_or_default();
        self.0[0].store(dev, Ordering::Relaxed);
        self.0[1].store(ino, Ordering::Relaxed);
    }

    unsafe fn is_at(&self, path: *const c_char) -> bool {
        let file = (self.0[0].load(Ordering::Relaxed), self.0[1].load(Ordering::Relaxed));
        file != (0, 0) && environment::identity(libc::AT_FDCWD, path) == Some(file)
    }
}

/// The root directory where the agent was loaded, and the loader that loaded it.
static ROOT: File = File::unknown();
static LOADER: File = File::unknown();

unsafe fn remember_home() {
    ROOT.remember(c"/".as_ptr());
    if let Some(loader) = own_loader() {
        LOADER.remember(loader);
    }
}

/// The path of the loader that started this program, as its file has it. None if it
/// was started through a loader (`ld-linux-x86-64.so.2 ./program`), which need not be
/// the one that the file names.
unsafe fn own_loader() -> Option<*const c_char> {
    let first = libc::getauxval(libc::AT_PHDR) as *const libc::Elf64_Phdr;
    // That is where the kernel loaded the loader, unless it started that alone.
    if first.is_null() || libc::getauxval(libc::AT_BASE) == 0 {
        return None;
    }
    // SAFETY: the kernel says where the program's headers are, and how many.
    let segments = core::slice::from_raw_parts(first, libc::getauxval(libc::AT_PHNUM) as usize);
    let find = |kind| segments.iter().find(|s| s.p_type == kind).map(|s| s.p_vaddr as usize);
    // Their own entry tells how far the program lies from the addresses in its file.
    let moved = (first as usize).wrapping_sub(find(libc::PT_PHDR)?);
    Some(moved.wrapping_add(find(libc::PT_INTERP)?) as *const c_char)
}

/// Whether `loader` is the one that loaded the agent here, and the program still has
/// the same root. What the agent needs is there then.
unsafe fn at_home(loader: *const c_char) -> bool {
    LOADER.is_at(loader) && ROOT.is_at(c"/".as_ptr())
}

/// Whether the libraries are there that the agent needs: that of GCC, and glibc in
/// version 2.`glibc` or later. They lie beside the loader, which this one starts
/// with. Without them it would not start the program.
unsafe fn needs_are_met(loader: *const c_char, glibc: u32) -> bool {
    let open = |path: *const c_char, flags: c_int| {
        sys(libc::SYS_openat, [libc::AT_FDCWD as i64 as u64, path as u64, (flags | libc::O_CLOEXEC) as u64, 0, 0, 0])
    };
    let close = |fd: i64| sys(libc::SYS_close, [fd as u64, 0, 0, 0, 0, 0]);
    let fd = open(loader, libc::O_PATH);
    if fd < 0 {
        return false;
    }
    // Links lead from the path that programs name to the directory of the libraries.
    let mut place = Path::new();
    let link = environment::Path::of_own(fd as c_int);
    let to = [libc::AT_FDCWD as i64 as u64, link.as_ptr() as u64, place.0.as_mut_ptr() as u64, 255, 0, 0];
    let len = usize::try_from(sys(libc::SYS_readlinkat, to)).unwrap_or(0);
    close(fd);
    let Some(slash) = place.0[..len].iter().rposition(|c| *c == b'/') else { return false };
    let mut library = Path::new();
    if !library.set([&place.0[..=slash], b"libgcc_s.so.1", b""])
        || environment::identity(libc::AT_FDCWD, library.0.as_ptr().cast()).is_none()
        || !library.set([&place.0[..=slash], b"libc.so.6", b""])
    {
        return false;
    }
    let fd = open(library.0.as_ptr().cast(), libc::O_RDONLY | libc::O_NONBLOCK);
    if fd < 0 {
        return false;
    }
    // The names of its versions are strings in the file.
    let mut version = [0; 24];
    let mut name = Writer { buf: &mut version, at: 0 };
    name.bytes(b"GLIBC_2.");
    name.number(u64::from(glibc));
    let len = name.at + 1;
    let there = holds(fd as c_int, &version[..len]);
    close(fd);
    there
}

/// Whether the file `fd` holds `text`.
unsafe fn holds(fd: c_int, text: &[u8]) -> bool {
    let mut part = [0; 1024];
    let mut at = 0;
    loop {
        let len = read_at(fd, &mut part, at);
        if part[..len].windows(text.len()).any(|w| w[0] == text[0] && w == text) {
            return true;
        }
        if len < part.len() {
            return false;
        }
        // The text can lie across the end of the part.
        at += (len - text.len()) as u64;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A program keeps memlive's variables if glibc's loader of this machine starts
    /// it, itself or for its script, or if nothing is known about it.
    #[test]
    fn which_loader_can_load_the_agent() {
        let dir = std::env::temp_dir().join(format!("memlive-test-exec-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let write = |name: &str, contents: &[u8]| {
            let path = dir.join(name);
            std::fs::write(&path, contents).unwrap();
            format!("{}\0", path.display())
        };
        // A header, one segment that names the loader, and the name.
        let program = |class: u8, machine: u16, loader: &[u8]| {
            let mut file = vec![0; 64 + 56];
            file[..5].copy_from_slice(&[0x7f, b'E', b'L', b'F', class]);
            file[18..20].copy_from_slice(&machine.to_le_bytes());
            file[32] = 64;
            file[54] = 56;
            file[56] = 1;
            let segment = &mut file[64..];
            segment[0] = libc::PT_INTERP as u8;
            segment[8] = 64 + 56;
            file.extend(loader);
            file.push(0);
            file
        };
        // SAFETY: the path in the test's own headers.
        let glibc = unsafe { CStr::from_ptr(own_loader().unwrap()) }.to_bytes();
        let (c64, c32) = (libc::ELFCLASS64, libc::ELFCLASS32);
        let mine = write("glibc", &program(c64, MACHINE, glibc));
        // Without the libraries that the agent needs beside it.
        let own = write("ld-linux.so.2", b"");
        let own = write("own", &program(c64, MACHINE, own.trim_end_matches('\0').as_bytes()));
        let musl = write("musl", &program(c64, MACHINE, b"/lib/ld-musl-x86_64.so.1"));
        let script =
            |name: &str, of: &str| write(name, format!("#! {} -x\necho\n", of.trim_end_matches('\0')).as_bytes());
        let to_itself = format!("{}\0", dir.join("itself").display());
        let cases = [
            (mine.clone(), true),
            (musl.clone(), false),
            (own, false),
            (write("small", &program(c32, MACHINE, glibc)), false),
            (write("foreign", &program(c64, MACHINE + 1, glibc)), false),
            (script("glibc.sh", &mine), true),
            (script("musl.sh", &musl), false),
            (script("script.sh", &format!("{}\0", dir.join("musl.sh").display())), false),
            (script("itself", &to_itself), true),
            (write("text", b"echo\n"), true),
            (write("empty", b""), true),
            (format!("{}\0", dir.display()), true),
            (format!("{}\0", dir.join("missing").display()), true),
        ];
        let loads = |path: &str, profiles| {
            // SAFETY: a path with its zero.
            unsafe { can_load(Program::At(path.as_ptr().cast()), Facts { glibc: 34, profiles }) }
        };
        for (path, takes) in &cases {
            assert_eq!(loads(path, Some(b"")), if *takes { Loads::Library } else { Loads::Nothing }, "{path}");
        }
        assert_eq!(loads(&mine, Some(b"other\0a.path.glibc\0")), Loads::Copy);
        assert_eq!(loads(&mine, None), Loads::Copy, "memlive had no room for all profiles");
        assert_eq!(loads(&musl, None), Loads::Nothing);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A program in another root gets the agent if what the agent needs is beside
    /// its loader. The loader would not start it otherwise.
    #[test]
    fn what_the_agent_needs_in_another_root() {
        let dir = std::env::temp_dir().join(format!("memlive-test-root-{}", std::process::id()));
        let libraries = dir.join("usr/lib");
        std::fs::create_dir_all(&libraries).unwrap();
        std::fs::write(libraries.join("ld-2.40.so"), "").unwrap();
        std::os::unix::fs::symlink("usr/lib/ld-2.40.so", dir.join("ld-linux.so.2")).unwrap();
        let loader = format!("{}\0", dir.join("ld-linux.so.2").display());
        // SAFETY: a path with its zero.
        let met = || unsafe { needs_are_met(loader.as_ptr().cast(), 34) };
        // The name lies across the end of the first part that is read.
        let libc = |version: &str| {
            std::fs::write(libraries.join("libc.so.6"), format!("{}GLIBC_2.{version}\0", "-".repeat(2042))).unwrap();
        };
        assert!(!met(), "without any library");
        libc("34");
        assert!(!met(), "without GCC's library");
        std::fs::write(libraries.join("libgcc_s.so.1"), "").unwrap();
        assert!(met());
        libc("3");
        assert!(!met(), "with an old glibc");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The profiles of AppArmor are found by the name of the program, also behind a
    /// path.
    #[test]
    fn programs_with_a_profile() {
        let has = |file: &str| has_a_profile(b"lsblk\0usr.bin.man\0python3.14\0", file.as_bytes());
        assert!(has("lsblk") && has("man") && has("python3.14"));
        assert!(!has("blk") && !has("bin") && !has("an") && !has("") && !has("ls") && !has("14.usr"));
        assert!(!has_a_profile(b"", b"lsblk"), "without AppArmor");
    }

    /// A program without a slash in its name is found as the C library finds it.
    #[test]
    fn a_program_of_the_path() {
        let mut path = Path::new();
        // SAFETY: nothing changes the environment meanwhile.
        assert!(unsafe { path.look_up(b"true") });
        assert!(!unsafe { path.look_up(b"no-such-program-anywhere") });
    }
}
