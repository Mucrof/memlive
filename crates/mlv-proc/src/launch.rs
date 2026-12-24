//! Starting the target as our child (`memlive run -- cmd`).

use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};

/// The limit on open files memlive started with, when
/// [`raise_open_files_limit`] raised it.
static STARTING_NOFILE: OnceLock<libc::rlimit> = OnceLock::new();

/// Raises memlive's soft limit on open files to the hard limit. Each eBPF
/// tracer holds about a hundred descriptors (its programs, maps and
/// attachments), and following child processes (`-f`) runs one per
/// process: under sudo, whose soft limit is 1024, the tenth or so would
/// fail. The programs memlive starts get the limit it started with back
/// (see [`command`]), since some close every descriptor up to the limit
/// or use `select`, which cannot go beyond 1024.
pub fn raise_open_files_limit() {
    // SAFETY: rlimit is plain data, which getrlimit fills.
    let mut lim: libc::rlimit = unsafe { std::mem::zeroed() };
    // SAFETY: a valid out-parameter.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } != 0 || lim.rlim_cur >= lim.rlim_max {
        return;
    }
    let raised = libc::rlimit { rlim_cur: lim.rlim_max, rlim_max: lim.rlim_max };
    // SAFETY: a valid limit, no higher than the hard one.
    if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raised) } == 0 {
        let _ = STARTING_NOFILE.set(lim);
    }
}

/// Numbers for `N` descriptors that a program inherits without knowing of them:
/// the highest that its limit on open files allows, and that are free in
/// memlive. Programs get the lowest free numbers for their own files, and
/// scripts name descriptors from 3 on. Past 1023 the kernel's table of a
/// process's descriptors would be large, and copied at each fork.
pub fn high_numbers<const N: usize>() -> [RawFd; N] {
    let limit = STARTING_NOFILE.get().copied().unwrap_or_else(|| {
        // SAFETY: rlimit is plain data, which getrlimit fills.
        let mut lim: libc::rlimit = unsafe { std::mem::zeroed() };
        // SAFETY: a valid out-parameter. Should it fail, the numbers are low.
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) };
        lim
    });
    let mut number = high_number(limit.rlim_cur);
    std::array::from_fn(|_| {
        // SAFETY: only asks whether the descriptor is open.
        while number > 3 && unsafe { libc::fcntl(number, libc::F_GETFD) } >= 0 {
            number -= 1;
        }
        number -= 1;
        number + 1
    })
}

/// The highest of these numbers for a program whose limit on open files is
/// `limit`.
pub fn high_number(limit: u64) -> RawFd {
    limit.clamp(16, 1024) as RawFd - 1
}

/// The command that starts `program` with `args`.
///
/// The terminal belongs to the viewer's interface, so the child cannot use
/// it: stdin is connected to /dev/null, and stdout and stderr go to `output`
/// (a file opened to append, as `mlv_format::output` opens it: safely under
/// sudo) or are discarded when no file is given. Otherwise the child's
/// output would be painted over the interface.
pub fn command(program: &OsString, args: &[OsString], output: Option<File>) -> Result<Command> {
    let mut cmd = command_on_terminal(program, args);
    cmd.stdin(Stdio::null());
    match output {
        Some(file) => {
            cmd.stdout(file.try_clone()?).stderr(file);
        }
        None => {
            cmd.stdout(Stdio::null()).stderr(Stdio::null());
        }
    }
    Ok(cmd)
}

/// The command that starts `program` with `args` on memlive's own
/// terminal: the program reads and writes it as if the shell had started
/// it. For `memlive serve`, whose interface runs in another terminal, so
/// that an interactive program keeps the one it was started from.
pub fn command_on_terminal(program: &OsString, args: &[OsString]) -> Command {
    let mut cmd = Command::new(program);
    cmd.args(args);
    if let Some(&lim) = STARTING_NOFILE.get() {
        // SAFETY: setrlimit is async-signal-safe, as code between fork and
        // exec must be.
        unsafe {
            cmd.pre_exec(move || {
                libc::setrlimit(libc::RLIMIT_NOFILE, &lim);
                Ok(())
            });
        }
    }
    cmd
}

/// Spawns `program` with `args` (see [`command`]).
///
/// `Command::spawn` returns only once `execve` has succeeded, so the first
/// snapshot already shows the new program rather than a copy of memlive.
pub fn launch(program: &OsString, args: &[OsString], output: Option<File>) -> Result<Child> {
    let mut cmd = command(program, args, output)?;
    cmd.spawn().with_context(|| format!("cannot start {}", program.to_string_lossy()))
}

/// The error of a program that could not be executed.
#[derive(Debug)]
pub struct NotExecuted {
    /// What was wrong with its file, as the kernel says it.
    pub kind: io::ErrorKind,
    why: String,
}

impl NotExecuted {
    pub(crate) fn new(program: &str, e: &io::Error) -> NotExecuted {
        NotExecuted { kind: e.kind(), why: format!("cannot start {program}: {e}") }
    }

    /// Whether there is no such file. Otherwise the kernel did not take the one that
    /// is there.
    pub fn is_missing(&self) -> bool {
        self.kind == io::ErrorKind::NotFound
    }

    /// The same error, which goes on to say `more`.
    pub fn and_say(self, more: &str) -> NotExecuted {
        NotExecuted { why: format!("{}. {more}", self.why), ..self }
    }
}

impl std::fmt::Display for NotExecuted {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(&self.why)
    }
}

impl std::error::Error for NotExecuted {}

/// The user as whom a program runs that memlive starts for them as root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    pub uid: u32,
    pub gid: u32,
    /// All of the user's groups. They are looked up before the fork: the user
    /// database takes locks, and may ask another machine.
    pub groups: Vec<u32>,
}

impl Identity {
    /// Gives this process the identity, for good: with the real, the effective and
    /// the saved IDs all changed, nothing in it can become root again. For a child
    /// between fork and exec.
    fn take(&self) -> io::Result<()> {
        // The C library's functions change every thread of the process and take locks
        // for that, so these are the system calls. The user comes last: without root,
        // the groups cannot be changed.
        // SAFETY: plain system calls with IDs, and a list with its length.
        let refused = unsafe {
            libc::syscall(libc::SYS_setgroups, self.groups.len(), self.groups.as_ptr()) != 0
                || libc::syscall(libc::SYS_setresgid, self.gid, self.gid, self.gid) != 0
                || libc::syscall(libc::SYS_setresuid, self.uid, self.uid, self.uid) != 0
        };
        if refused { Err(io::Error::last_os_error()) } else { Ok(()) }
    }

    /// Has the child that `cmd` starts take the identity before it executes anything.
    pub(crate) fn given_to(self, cmd: &mut Command) {
        // SAFETY: `take` only makes system calls.
        unsafe { cmd.pre_exec(move || self.take()) };
    }
}

/// A child that has been forked but not yet executed its program: its pid is
/// known, so tracing can be set up for it, and it waits until [`Held::release`]
/// lets it call `execve`. Dropping it without releasing makes the child exit
/// instead.
pub struct Held {
    pid: u32,
    /// It has taken another user's [`Identity`].
    another_user: bool,
    /// Writing a byte releases the child; closing it unreleased stops it.
    release: OwnedFd,
    /// The thread inside `Command::spawn`, which returns once the child has
    /// executed the program (or failed to).
    spawner: JoinHandle<io::Result<Child>>,
}

fn pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0; 2];
    // SAFETY: valid array of two; the result is checked.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: two fresh descriptors that nothing else owns.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

/// Forks `cmd` and holds the child before `execve`. `inherit` are descriptors
/// of memlive's that the program inherits, each with the number that it has
/// there (see [`high_numbers`]).
pub fn spawn_held(cmd: Command, inherit: Vec<(RawFd, RawFd)>) -> Result<Held> {
    spawn_held_as(None, cmd, inherit)
}

/// The same for a program that runs as another user than memlive, root. The child
/// is that user's from the start: if it cannot be, the program never runs.
pub fn spawn_held_as(user: Option<Identity>, mut cmd: Command, inherit: Vec<(RawFd, RawFd)>) -> Result<Held> {
    let another_user = user.is_some();
    let (pid_r, pid_w) = pipe().context("cannot create a pipe")?;
    let (hold_r, hold_w) = pipe().context("cannot create a pipe")?;
    let (pid_w_raw, hold_r_raw) = (pid_w.as_raw_fd(), hold_r.as_raw_fd());
    let (pid_r_raw, hold_w_raw) = (pid_r.as_raw_fd(), hold_w.as_raw_fd());
    // SAFETY: the closure runs in the forked child before exec and only
    // makes async-signal-safe system calls.
    unsafe {
        cmd.pre_exec(move || {
            // The parent's ends: without closing them here, the child would
            // keep the hold pipe open itself and never see it closed.
            libc::close(pid_r_raw);
            libc::close(hold_w_raw);
            for &(fd, number) in &inherit {
                pass_on(fd, number)?;
            }
            let taken = user.as_ref().map_or(Ok(()), Identity::take);
            // No process has the pid 0, which says that there will be none.
            let pid = if taken.is_ok() { libc::getpid() as u32 } else { 0 };
            libc::write(pid_w_raw, (&pid as *const u32).cast(), 4);
            taken?;
            let mut byte = 0u8;
            if libc::read(hold_r_raw, (&mut byte as *mut u8).cast(), 1) != 1 {
                return Err(io::Error::other("memlive stopped before the program was started"));
            }
            Ok(())
        });
    }
    let spawner = thread::Builder::new().name("mlv-launch".into()).spawn(move || {
        let child = cmd.spawn();
        // Ends the parent's wait for a pid if the fork itself failed.
        drop(pid_w);
        drop(hold_r);
        child
    })?;
    let mut buf = [0u8; 4];
    let mut file = std::fs::File::from(pid_r);
    let told = file.read_exact(&mut buf).is_ok();
    let pid = u32::from_ne_bytes(buf);
    if pid == 0 {
        let err = match spawner.join() {
            Ok(Err(e)) => anyhow::Error::from(e),
            _ => anyhow::anyhow!("the child did not report its pid"),
        };
        return Err(err.context(match told {
            true => "memlive could not become the user who is to run it",
            false => "cannot start the program",
        }));
    }
    Ok(Held { pid, another_user, release: hold_w, spawner })
}

/// Gives descriptor `fd` of this process the number `number` too, where it stays
/// open as the process executes a program. For a child between fork and exec.
pub fn pass_on(fd: RawFd, number: RawFd) -> io::Result<()> {
    // SAFETY: async-signal-safe calls. The copy that dup2 makes is not
    // close-on-exec; a descriptor copied to itself stays as it is.
    let passed = unsafe {
        match fd == number {
            true => libc::fcntl(fd, libc::F_SETFD, 0),
            false => libc::dup2(fd, number),
        }
    };
    if passed < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

impl Held {
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Lets the child execute its program, and returns it once it has.
    pub fn release(self) -> Result<Child> {
        let mut file = std::fs::File::from(self.release);
        file.write_all(&[1]).context("cannot release the program")?;
        drop(file);
        let child = match self.spawner.join() {
            Ok(result) => result.map_err(|e| NotExecuted::new("the program", &e))?,
            Err(_) => bail!("the launcher thread panicked"),
        };
        if self.another_user {
            wait_for_its_owner(self.pid);
        }
        Ok(child)
    }
}

/// Waits until /proc says to whom process `pid` belongs, which executes a program
/// after it has become another user. Its files there are root's until the kernel has
/// decided who may read the new program (see `target::owner`). `spawn` returns a
/// moment before that. The program's arguments come after it.
fn wait_for_its_owner(pid: u32) {
    let deadline = Instant::now() + Duration::from_secs(1);
    let begins = || std::fs::read(format!("/proc/{pid}/cmdline")).is_ok_and(|args| args.is_empty());
    while begins() && crate::target::is_alive(pid) && Instant::now() < deadline {
        thread::sleep(Duration::from_micros(200));
    }
}

/// Stops a launched child: SIGTERM first, so it can clean up, then SIGKILL
/// if it is still running after a second. The child is always reaped, here
/// or by another: one that `wait` no longer knows (the kernel reaps the
/// children of a process that ignores SIGCHLD) has ended, and its pid may
/// be another process's already, which no signal is to reach.
pub fn terminate(child: &mut Child) {
    // No thread of the child is held stopped while this looks (see `stop`).
    // Between the looks one can be: a program that exits on SIGTERM waits
    // while its memory is copied (see `exit_copy`).
    let runs = |child: &mut Child| {
        let _lock = crate::stop::wait_lock();
        matches!(child.try_wait(), Ok(None))
    };
    if !runs(child) {
        return;
    }
    // SAFETY: plain signal delivery to our own child's pid.
    unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
    let deadline = Instant::now() + Duration::from_secs(1);
    while Instant::now() < deadline {
        if !runs(child) {
            return;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let _lock = crate::stop::wait_lock();
    let _ = child.kill();
    let _ = child.wait();
}

/// The file of `program`, as `execvp` would find it: as given if it contains a
/// slash, else in the first directory of PATH that has it. An error if this user
/// cannot execute it, which is better known before memlive prepares anything.
pub fn resolve(program: &OsString) -> Result<PathBuf, NotExecuted> {
    use std::os::unix::fs::PermissionsExt;
    let p = Path::new(program);
    let name = program.to_string_lossy();
    if program.as_encoded_bytes().contains(&b'/') {
        return match p.metadata() {
            Ok(m) if m.is_dir() => {
                let kind = io::ErrorKind::IsADirectory;
                Err(NotExecuted { kind, why: format!("cannot start {name}: it is a directory") })
            }
            Ok(_) => executable(p).map_err(|e| NotExecuted::new(&name, &e)),
            Err(e) => Err(NotExecuted::new(&name, &e)),
        }
        .map(|()| p.to_path_buf());
    }
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path)
        .map(|dir| dir.join(p))
        .find(|c| c.metadata().is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0))
        .ok_or_else(|| NotExecuted { kind: io::ErrorKind::NotFound, why: format!("{name}: command not found") })
}

/// Whether this user may execute the file `path`.
fn executable(path: &Path) -> io::Result<()> {
    let path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())?;
    // SAFETY: a plain system call with a valid path.
    match unsafe { libc::faccessat(libc::AT_FDCWD, path.as_ptr(), libc::X_OK, libc::AT_EACCESS) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// The value of LD_PRELOAD for a program that is to load `library` before any that
/// the user has there.
pub fn preloading(library: &Path) -> OsString {
    let mut all = library.as_os_str().to_owned();
    if let Some(theirs) = std::env::var_os("LD_PRELOAD").filter(|v| !v.as_encoded_bytes().trim_ascii().is_empty()) {
        all.push(":");
        all.push(theirs);
    }
    all
}

/// The C library the dynamic loader will map for `program`, asked of the
/// loader itself: with `LD_TRACE_LOADED_OBJECTS` set, glibc's ld.so lists
/// the libraries it would load and exits before the program runs, which is
/// what `ldd` does. The loader finds them by the program's own search path
/// and the environment memlive passes on, which may lead to another C
/// library than memlive's own. Only glibc's loader is asked, and not for a
/// setuid or setgid program or one with file capabilities: another loader
/// (musl's reads no such variable), or glibc's for such a program, would
/// run the program itself, an extra time before the launch. A loader that
/// has not answered within two seconds is stopped.
pub fn c_library(program: &Path) -> Option<PathBuf> {
    loaded_objects(program).into_iter().find(|(name, _)| name.starts_with("libc.so")).map(|(_, path)| path)
}

/// The shared libraries `program` will load, each with its file, as the
/// dynamic loader lists them without running the program
/// (`LD_TRACE_LOADED_OBJECTS`, what `ldd` does): its needed libraries,
/// theirs, and what LD_PRELOAD in this environment adds. Empty for a
/// static program, or one that does not answer within two seconds. As
/// for [`c_library`], never for a setuid or setgid program or one with file
/// capabilities, nor for one whose dynamic loader is not glibc's (see
/// [`is_glibc_loader`]): asking would run it.
pub fn loaded_objects(program: &Path) -> Vec<(String, PathBuf)> {
    loaded_with(program, None, None).0
}

/// The same for `program` started with `library` in LD_PRELOAD, which is among
/// them if the program can open it. A program under a profile of AppArmor may open
/// only some files. And why the program would not start with it, if so: it can bring
/// a C library of its own that is too old for `library`, or have none of GCC's.
///
/// The loader is code of the program's choice, so it runs as `user`, who will run
/// the program, if that is not memlive's own.
pub fn loaded_with(
    program: &Path,
    library: Option<&Path>,
    user: Option<&Identity>,
) -> (Vec<(String, PathBuf)>, Option<String>) {
    match inspect_program(program) {
        Ok(f) if f.dynamic && !f.privileged && f.glibc_loader() => {}
        _ => return Default::default(),
    }
    let Some((list, errors)) = ask_loader(program, library, user) else { return Default::default() };
    let alone = || ask_loader(program, None, user).map_or(String::new(), |(list, _)| list);
    let lacks = library.and_then(|library| lacking(library, &list, &errors, alone));
    (listed(&list), lacks)
}

/// What the loader of `program` lists that it would load, with `library` in
/// LD_PRELOAD, and what it complains of.
fn ask_loader(program: &Path, library: Option<&Path>, user: Option<&Identity>) -> Option<(String, String)> {
    let mut cmd = Command::new(program);
    if let Some(library) = library {
        cmd.env("LD_PRELOAD", preloading(library));
    }
    if let Some(user) = user {
        user.clone().given_to(&mut cmd);
    }
    cmd.env("LD_TRACE_LOADED_OBJECTS", "1").stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().ok()?;
    let deadline = Instant::now() + Duration::from_secs(2);
    // Until it ends, reaped here or by another (see `terminate`).
    while matches!(child.try_wait(), Ok(None)) {
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        thread::sleep(Duration::from_millis(5));
    }
    let (mut list, mut errors) = (String::new(), String::new());
    child.stdout.take()?.read_to_string(&mut list).ok()?;
    child.stderr.take()?.read_to_string(&mut errors).ok()?;
    Some((list, errors))
}

/// What `library` needs that a program's loader does not find, by the loader's list
/// and its errors. For a C library that is too old, the errors name a version of
/// GLIBC that is "not found (required by LIBRARY)". For a missing library, the list
/// says "\tlibgcc_s.so.1 => not found". What the program itself lacks is missing in
/// the list of the program `alone` too: it does not start then, and says so.
fn lacking(library: &Path, list: &str, errors: &str, alone: impl FnOnce() -> String) -> Option<String> {
    let needed = format!("' not found (required by {})", library.display());
    if errors.lines().any(|l| l.contains(": version `GLIBC_") && l.ends_with(&needed)) {
        let (_, c_library) = listed(list).into_iter().find(|(name, _)| name.starts_with("libc.so"))?;
        return Some(format!("a newer C library than the program's, {}", c_library.display()));
    }
    let not_found = |list: &str| -> Vec<String> {
        list.lines().filter_map(|l| l.trim().strip_suffix(" => not found")).map(String::from).collect()
    };
    let mut missing = not_found(list);
    if !missing.is_empty() {
        let own = not_found(&alone());
        missing.retain(|name| !own.contains(name));
    }
    Some(format!("{}, which the program's dynamic loader does not find", missing.first()?))
}

/// The libraries in what a loader lists: lines such as
/// "\tlibc.so.6 => /usr/lib/x86_64-linux-gnu/libc.so.6 (0x7f…)", or, for a preloaded
/// library, "\t/usr/lib/libjemalloc.so.2 (0x7f…)".
fn listed(out: &str) -> Vec<(String, PathBuf)> {
    out.lines()
        .filter_map(|l| {
            let l = l.trim();
            let (name, path) = match l.split_once(" => ") {
                Some((name, rest)) => (name, rest.rsplit_once(" (").map_or(rest, |(p, _)| p)),
                None => {
                    let path = l.rsplit_once(" (").map_or(l, |(p, _)| p);
                    (path.rsplit('/').next().unwrap_or(path), path)
                }
            };
            path.starts_with('/').then(|| (name.to_string(), PathBuf::from(path)))
        })
        .collect()
}

/// What matters about a program file for tracing it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProgramFile {
    /// It has a program interpreter (the dynamic loader), so LD_PRELOAD
    /// applies; a statically linked program has none.
    pub dynamic: bool,
    /// Runs with other privileges (setuid or setgid, or file capabilities):
    /// run by a user who gains them, the loader is in secure mode, ignores
    /// LD_PRELOAD, and runs the program whatever `LD_TRACE_LOADED_OBJECTS`
    /// says. For a script, its interpreter's count too: the kernel gives
    /// the program it runs that file's privileges.
    pub privileged: bool,
    /// Of those, file capabilities (`setcap`: the `security.capability`
    /// attribute), which the mode does not show.
    pub capabilities: bool,
    /// A script (`#!`): the interpreter is what runs.
    pub script: bool,
    /// A 32-bit program, or a script that one runs. Nothing more is read of it.
    pub of_32_bits: bool,
    /// The dynamic loader the kernel starts for it: the program interpreter
    /// its `PT_INTERP` header names, or for a script, that of the program
    /// its `#!` line names (followed through scripts, as the kernel does).
    /// None for a statically linked program, a script whose interpreter is
    /// one, or one that could not be read.
    pub loader: Option<PathBuf>,
}

impl ProgramFile {
    /// Whether its dynamic loader is glibc's (see [`is_glibc_loader`]).
    pub fn glibc_loader(&self) -> bool {
        self.loader.as_deref().is_some_and(is_glibc_loader)
    }
}

/// Whether `loader`, a program interpreter, is glibc's dynamic loader, by
/// the name glibc gives it, which every distribution keeps, whatever the
/// directory: `ld-linux-x86-64.so.2` on x86-64 (in /lib64, as the ABI has
/// it: a real file on Fedora, a link into /lib/x86_64-linux-gnu on Debian
/// and Ubuntu, a file in the store on NixOS or Guix), `ld-linux-aarch64.so.1`
/// on 64-bit ARM (in /lib), `ld-linux*.so.N` on the others; up to glibc
/// 2.33 those names were links to `ld-2.NN.so`. Both the name the program
/// gives and the file it leads to through links must be glibc's, so that a
/// link under glibc's name to another loader (a compatibility layer could
/// make one) is not taken for it. Others, such as musl's
/// `ld-musl-x86_64.so.1`, run the program whatever
/// `LD_TRACE_LOADED_OBJECTS` says, and do not take the agent, built for
/// glibc. A loader that is not there is no one's.
pub fn is_glibc_loader(loader: &Path) -> bool {
    let named = |p: &Path| p.file_name().and_then(|n| n.to_str()).is_some_and(glibc_loader_name);
    named(loader) && std::fs::canonicalize(loader).is_ok_and(|file| named(&file))
}

/// Whether `name` is one glibc gives its dynamic loader: `ld-linux` then a
/// version after `.so.` (`ld-linux-x86-64.so.2`, `ld-linux-aarch64.so.1`,
/// `ld-linux.so.2`), or `ld-2.NN.so`.
fn glibc_loader_name(name: &str) -> bool {
    let number = |v: &str| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit());
    if let Some(rest) = name.strip_prefix("ld-linux") {
        return rest.rsplit_once(".so.").is_some_and(|(_, version)| number(version));
    }
    name.strip_prefix("ld-2.").and_then(|v| v.strip_suffix(".so")).is_some_and(number)
}

/// Reads the ELF program headers of `path` to tell whether it is
/// dynamically linked (a `PT_INTERP` header), and which loader it names.
/// Little-endian only, like the rest of memlive.
pub fn inspect_program(path: &Path) -> io::Result<ProgramFile> {
    inspect_at(path, 0)
}

/// How many scripts the kernel follows to the program that runs them
/// (`#!` lines naming scripts, `binfmt_script`).
const MAX_SCRIPTS: u32 = 4;

/// [`inspect_program`], `depth` scripts deep.
fn inspect_at(path: &Path, depth: u32) -> io::Result<ProgramFile> {
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::metadata(path)?;
    let capabilities = has_capabilities(path);
    let privileged = meta.permissions().mode() & 0o6000 != 0 || capabilities;
    let mut f = std::fs::File::open(path)?;
    // As much as the kernel reads of a `#!` line (`BINPRM_BUF_SIZE`).
    let mut head = [0u8; 256];
    let n = f.read(&mut head)?;
    if n >= 2 && &head[..2] == b"#!" {
        // The interpreter: the line's first word. The loader is that of
        // the program it is, through MAX_SCRIPTS scripts at most.
        let line = head[2..n].split(|&b| b == b'\n').next().unwrap_or_default();
        let word = line.split(|&b| b == b' ' || b == b'\t' || b == 0).find(|w| !w.is_empty());
        use std::os::unix::ffi::OsStrExt;
        let interpreter = word
            .filter(|_| depth < MAX_SCRIPTS)
            .and_then(|w| inspect_at(Path::new(std::ffi::OsStr::from_bytes(w)), depth + 1).ok());
        let (privileged, capabilities) = match &interpreter {
            Some(i) => (privileged || i.privileged, capabilities || i.capabilities),
            None => (privileged, capabilities),
        };
        let of_32_bits = interpreter.as_ref().is_some_and(|i| i.of_32_bits);
        let loader = interpreter.and_then(|i| i.loader);
        return Ok(ProgramFile { dynamic: true, privileged, capabilities, script: true, of_32_bits, loader });
    }
    let ehdr = &head[..n.min(64)];
    if ehdr.starts_with(b"\x7fELF\x01") {
        let (dynamic, script) = (true, false);
        return Ok(ProgramFile { dynamic, privileged, capabilities, script, of_32_bits: true, loader: None });
    }
    if n < 64 || &ehdr[..4] != b"\x7fELF" || ehdr[4] != 2 || ehdr[5] != 1 {
        return Err(io::Error::other("not a 64-bit little-endian ELF file"));
    }
    let u16_at = |b: &[u8], i: usize| u16::from_le_bytes([b[i], b[i + 1]]) as usize;
    let phoff = u64::from_le_bytes(ehdr[32..40].try_into().expect("8 bytes"));
    let (phentsize, phnum) = (u16_at(ehdr, 54), u16_at(ehdr, 56));
    // The table is read whole: only one of ELF's own entries, inside the
    // file, is, not what any header claims.
    const PHDR_SIZE: usize = 56;
    let size = (PHDR_SIZE * phnum) as u64;
    if phentsize != PHDR_SIZE || phoff.checked_add(size).is_none_or(|end| end > meta.len()) {
        return Err(io::Error::other(format!(
            "its program header table ({phnum} entries of {phentsize} bytes at {phoff:#x}) is not ELF's, or lies \
             past the end of the file"
        )));
    }
    let mut phdrs = vec![0u8; PHDR_SIZE * phnum];
    use std::io::{Seek, SeekFrom};
    f.seek(SeekFrom::Start(phoff))?;
    f.read_exact(&mut phdrs)?;
    const PT_INTERP: u32 = 3;
    let interp = phdrs
        .as_chunks::<PHDR_SIZE>()
        .0
        .iter()
        .find(|ph| u32::from_le_bytes([ph[0], ph[1], ph[2], ph[3]]) == PT_INTERP);
    // The loader's path, NUL-terminated in the file: read only if it lies
    // inside it, and no longer than a path can be.
    let loader = interp.and_then(|ph| {
        let at = |i: usize| u64::from_le_bytes(ph[i..i + 8].try_into().expect("8 bytes"));
        let (offset, size) = (at(8), at(32));
        if size == 0 || size > libc::PATH_MAX as u64 || offset.checked_add(size).is_none_or(|end| end > meta.len()) {
            return None;
        }
        let mut name = vec![0u8; size as usize];
        f.seek(SeekFrom::Start(offset)).ok()?;
        f.read_exact(&mut name).ok()?;
        let name = name.split(|&b| b == 0).next().filter(|n| !n.is_empty())?;
        use std::os::unix::ffi::OsStrExt;
        Some(PathBuf::from(std::ffi::OsStr::from_bytes(name)))
    });
    Ok(ProgramFile { dynamic: interp.is_some(), privileged, capabilities, script: false, of_32_bits: false, loader })
}

/// Whether the file at `path` has file capabilities: a `security.capability`
/// extended attribute, which `setcap` writes. Run by a user without them,
/// such a program gains them, and glibc's loader runs it in secure mode
/// (`AT_SECURE`): measured with glibc 2.43, it then ignores LD_PRELOAD
/// without a word and runs the program under `LD_TRACE_LOADED_OBJECTS`
/// rather than list its libraries. An attribute that cannot be read counts
/// as none.
fn has_capabilities(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(path) = std::ffi::CString::new(path.as_os_str().as_bytes()) else { return false };
    // SAFETY: two NUL-terminated strings; a null buffer of size 0 only asks
    // for the attribute's size.
    let size = unsafe { libc::getxattr(path.as_ptr(), c"security.capability".as_ptr(), std::ptr::null_mut(), 0) };
    size > 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use mlv_testkit::{Need, is_root, skip};

    /// The loader names the C library a program will map, without running
    /// the program.
    #[test]
    fn the_loader_names_the_c_library_a_program_will_map() {
        let sh = resolve(&OsString::from("sh")).expect("sh is on PATH");
        let libc = c_library(&sh).expect("sh is dynamically linked");
        assert!(libc.file_name().is_some_and(|f| f.to_string_lossy().starts_with("libc.so")), "{libc:?}");
        assert!(libc.exists());
    }

    #[test]
    fn a_held_child_runs_only_once_released() {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "exit 7"]);
        let held = spawn_held(cmd, Vec::new()).unwrap();
        let pid = held.pid();
        // Before release, the child is still a copy of this test program.
        let exe = std::fs::read_link(format!("/proc/{pid}/exe")).unwrap();
        assert_eq!(exe, std::env::current_exe().unwrap());
        let mut child = held.release().unwrap();
        assert_eq!(child.id(), pid, "the pid survives exec");
        assert_eq!(child.wait().unwrap().code(), Some(7));
    }

    /// A program that memlive starts for another user is theirs, with their groups, as
    /// soon as it runs. Until then its files in /proc are root's, and then the kernel
    /// closes many descriptors first, as here: `release` waits for that.
    #[test]
    fn a_program_of_another_user_is_theirs_once_released() {
        if !is_root() {
            return skip(Need::Root, "it starts programs as another user");
        }
        let nobody = Identity { uid: 65534, gid: 65533, groups: vec![65533, 100] };
        let _many: Vec<File> = (0..900).map_while(|_| File::open("/dev/null").ok()).collect();
        for _ in 0..50 {
            let mut cmd = Command::new("sleep");
            cmd.arg("30");
            let held = spawn_held_as(Some(nobody.clone()), cmd, Vec::new()).unwrap();
            let pin = crate::target::Pin::held(held.pid(), nobody.uid).unwrap();
            assert_eq!(pin.owner(), Some(nobody.uid));
            let mut child = held.release().unwrap();
            assert!(!pin.changed_owner(), "its files in /proc are still root's");
            let status = crate::target::read_text(format!("/proc/{}/status", child.id())).unwrap();
            let has = |line: &str| status.lines().any(|l| l.trim_end() == line);
            assert!(has("Uid:\t65534\t65534\t65534\t65534") && has("Gid:\t65533\t65533\t65533\t65533"), "{status}");
            assert!(has("Groups:\t100 65533") && has("CapPrm:\t0000000000000000"), "{status}");
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    /// A program that cannot run as the user it is for does not run.
    #[test]
    fn a_program_that_cannot_become_its_user_never_runs() {
        if is_root() {
            return skip(Need::User, "root can become anyone");
        }
        let nobody = Identity { uid: 65534, gid: 65534, groups: vec![65534] };
        let marker = std::env::temp_dir().join(format!("mlv-not-its-user-{}", std::process::id()));
        let mut cmd = Command::new("touch");
        cmd.arg(&marker);
        let refused = spawn_held_as(Some(nobody), cmd, Vec::new()).err().expect("no program without root");
        assert_eq!(
            format!("{refused:#}"),
            "memlive could not become the user who is to run it: Operation not permitted (os error 1)"
        );
        assert!(!marker.exists());
    }

    #[test]
    fn a_child_never_released_exits_without_running_the_program() {
        let marker = std::env::temp_dir().join(format!("mlv-held-{}", std::process::id()));
        let mut cmd = Command::new("touch");
        cmd.arg(&marker);
        let held = spawn_held(cmd, Vec::new()).unwrap();
        let pid = held.pid();
        drop(held);
        // The child notices, fails its spawn and exits; wait for that.
        for _ in 0..100 {
            if !Path::new(&format!("/proc/{pid}")).exists() {
                break;
            }
            let stat = crate::target::read_text(format!("/proc/{pid}/stat")).unwrap_or_default();
            if stat.contains(") Z") {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(!marker.exists());
    }

    #[test]
    fn programs_are_recognized() {
        let sh = resolve(&"sh".into()).unwrap();
        let p = inspect_program(&std::fs::canonicalize(sh).unwrap()).unwrap();
        assert!(p.dynamic && !p.privileged && !p.script, "{p:?}");
        assert!(p.glibc_loader(), "{p:?}");
        let exe = std::env::current_exe().unwrap();
        assert!(inspect_program(&exe).unwrap().dynamic);
    }

    /// What a library needs that a program's loader does not find: glibc's says so in
    /// these words. What the program itself lacks is not the library's.
    #[test]
    fn what_a_library_lacks() {
        let list = "\tlinux-vdso.so.1 (0x00007ffc)\n\t/run/agent.so (0x00007f01)\n\tlibc.so.6 => /opt/own/libc.so.6 \
                    (0x00007f02)\n\t/opt/own/ld-linux-x86-64.so.2 (0x00007f03)\n";
        let objects = listed(list);
        let paths: Vec<_> = objects.iter().map(|(name, path)| (name.as_str(), path.to_str().unwrap())).collect();
        assert_eq!(
            paths,
            [
                ("agent.so", "/run/agent.so"),
                ("libc.so.6", "/opt/own/libc.so.6"),
                ("ld-linux-x86-64.so.2", "/opt/own/ld-linux-x86-64.so.2")
            ]
        );
        let lacks = |list: &str, errors: &str| {
            lacking(Path::new("/run/agent.so"), list, errors, || "\tlibown.so => not found\n".into())
        };
        assert_eq!(lacks(list, ""), None);
        let confined = "ERROR: ld.so: object '/run/agent.so' from LD_PRELOAD cannot be preloaded: ignored.\n";
        assert_eq!(lacks(list, confined), None);
        let old =
            |by: &str| format!("./program: /opt/own/libc.so.6: version `GLIBC_2.34' not found (required by {by})\n");
        assert_eq!(
            lacks(list, &old("/run/agent.so")).unwrap(),
            "a newer C library than the program's, /opt/own/libc.so.6"
        );
        assert_eq!(lacks(list, &old("./program")), None);
        let own = format!("{list}\tlibown.so => not found\n");
        assert_eq!(lacks(&own, ""), None);
        let gcc = lacks(&format!("{own}\tlibgcc_s.so.1 => not found\n"), "").unwrap();
        assert_eq!(gcc, "libgcc_s.so.1, which the program's dynamic loader does not find");
    }

    /// The names glibc gives its dynamic loader, and others'.
    #[test]
    fn glibc_loaders_are_told_by_name() {
        for name in
            ["ld-linux-x86-64.so.2", "ld-linux-aarch64.so.1", "ld-linux.so.2", "ld-linux-armhf.so.3", "ld-2.31.so"]
        {
            assert!(glibc_loader_name(name), "{name}");
        }
        for name in
            ["ld-musl-x86_64.so.1", "ld-musl-aarch64.so.1", "ld-uClibc.so.0", "linker64", "libc.so.6", "ld-2.so"]
        {
            assert!(!glibc_loader_name(name), "{name}");
        }
        assert!(!glibc_loader_name("ld-linux-x86-64.so."));
    }

    /// A program's loader is read from its file; a script's is its
    /// interpreter's, followed through scripts. A link under glibc's name
    /// to another file is not glibc's loader.
    #[test]
    fn loaders_are_read_and_followed_through_scripts() {
        let sh = std::fs::canonicalize(resolve(&"sh".into()).unwrap()).unwrap();
        let loader = inspect_program(&sh).unwrap().loader.expect("sh names its loader");
        assert!(is_glibc_loader(&loader), "{loader:?}");
        let dir = std::env::temp_dir().join(format!("mlv-loader-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let script = |name: &str, line: String| {
            let path = dir.join(name);
            std::fs::write(&path, format!("{line}\necho\n")).unwrap();
            path
        };
        let one = script("one", format!("#! {} -e", sh.display()));
        let two = script("two", format!("#!{}", one.display()));
        let gone = script("gone", "#!/nonexistent/interpreter".into());
        for (path, expected) in [(&one, Some(&loader)), (&two, Some(&loader)), (&gone, None)] {
            let p = inspect_program(path).unwrap();
            assert!(p.script && p.dynamic, "{p:?}");
            assert_eq!(p.loader.as_ref(), expected, "{path:?}");
        }
        // Named as glibc's, leading to another file; and leading to glibc's.
        let other = dir.join("ld-musl-x86_64.so.1");
        std::fs::write(&other, "").unwrap();
        let disguised = dir.join(loader.file_name().unwrap());
        std::os::unix::fs::symlink(&other, &disguised).unwrap();
        assert!(!is_glibc_loader(&disguised));
        std::fs::remove_file(&disguised).unwrap();
        std::os::unix::fs::symlink(&loader, &disguised).unwrap();
        assert!(is_glibc_loader(&disguised));
        assert!(!is_glibc_loader(Path::new("/nonexistent/ld-linux-x86-64.so.2")));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// File capabilities count as privileges, also through a script's
    /// interpreter. Root alone can give them; the copies stay next to this
    /// test, since a file system mounted `nosuid` (/tmp here) ignores them.
    #[test]
    fn file_capabilities_count_as_privileges() {
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            return skip(Need::Root, "giving a file capabilities needs root (run the test binary with sudo)");
        }
        let exe = std::env::current_exe().unwrap();
        let dir = exe.parent().unwrap().join(format!("mlv-caps-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let sh = std::fs::canonicalize(resolve(&"sh".into()).unwrap()).unwrap();
        let (plain, capable) = (dir.join("plain"), dir.join("capable"));
        std::fs::copy(&sh, &plain).unwrap();
        std::fs::copy(&sh, &capable).unwrap();
        // CAP_NET_RAW permitted and effective, as `setcap cap_net_raw+ep`
        // writes it (VFS_CAP_REVISION_2, little-endian words).
        let mut caps = Vec::new();
        for word in [0x0200_0001u32, 1 << 13, 0, 0, 0] {
            caps.extend_from_slice(&word.to_le_bytes());
        }
        let c = std::ffi::CString::new(capable.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: NUL-terminated strings and a buffer of the length given.
        let set =
            unsafe { libc::setxattr(c.as_ptr(), c"security.capability".as_ptr(), caps.as_ptr().cast(), caps.len(), 0) };
        assert_eq!(set, 0, "setting the capability: {}", io::Error::last_os_error());
        let script = dir.join("script");
        std::fs::write(&script, format!("#!{}\n", capable.display())).unwrap();
        let p = inspect_program(&plain).unwrap();
        assert!(!p.privileged && !p.capabilities, "{p:?}");
        for path in [&capable, &script] {
            let p = inspect_program(path).unwrap();
            assert!(p.privileged && p.capabilities, "{path:?}: {p:?}");
        }
        assert!(loaded_objects(&capable).is_empty(), "the loader of a program with capabilities was asked");
        assert!(!loaded_objects(&plain).is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
