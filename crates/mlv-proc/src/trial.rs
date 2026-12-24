//! Whether a program could be started now, found out without running it: for a
//! moment at which another one has to end first, and would have ended in vain.
//!
//! Much can be wrong with a program's file. It is gone, it may not be executed,
//! another program still writes it, it is not whole, or the interpreter that it
//! names is missing. Only `execve` knows all of that. So the kernel executes the
//! program here, in a process that is traced: one that is stops before the first
//! instruction of its new program, and there it is killed.

use std::io;
use std::os::unix::process::CommandExt as _;
use std::process::Command;

use crate::launch::{Identity, NotExecuted};

/// What the child reports if it cannot be traced. `execve` has no such error.
const NOT_TRACED: libc::c_int = libc::ENOANO;

/// Whether `cmd` can be executed, by `user` if that is not who runs memlive. Its
/// `program` is called so in the error. Where the system lets nobody be traced,
/// this knows of no error.
pub fn can_execute(program: &str, mut cmd: Command, user: Option<Identity>) -> Result<(), NotExecuted> {
    if let Some(user) = user {
        user.given_to(&mut cmd);
    }
    // Out of reach of the signals that the terminal sends to memlive's group.
    cmd.process_group(0);
    // SAFETY: the closure only makes system calls that are allowed between fork
    // and exec.
    unsafe { cmd.pre_exec(be_traced) };
    match cmd.spawn() {
        Ok(child) => {
            end(child.id() as libc::pid_t);
            Ok(())
        }
        Err(e) if e.raw_os_error() == Some(NOT_TRACED) => Ok(()),
        Err(e) => Err(NotExecuted::new(program, &e)),
    }
}

/// Has the thread that forked this process trace it: `execve` then ends in a
/// SIGTRAP, with which it stops.
fn be_traced() -> io::Result<()> {
    // SAFETY: plain system calls, and a set of signals that is filled first.
    unsafe {
        // Any other signal would stop it before `execve`, where nobody has it go on
        // and `spawn` would wait for ever.
        let mut held: libc::sigset_t = std::mem::zeroed();
        libc::sigfillset(&mut held);
        libc::sigdelset(&mut held, libc::SIGTRAP);
        libc::sigprocmask(libc::SIG_SETMASK, &held, std::ptr::null_mut());
        // If memlive dies now, the program is not traced any more, and would run.
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
        if libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0) != 0 {
            return Err(io::Error::from_raw_os_error(NOT_TRACED));
        }
    }
    Ok(())
}

/// Kills the child `pid`, which has not run its program, and waits for its end.
fn end(pid: libc::pid_t) {
    // SAFETY: a signal to a child that nothing has waited for yet.
    unsafe { libc::kill(pid, libc::SIGKILL) };
    let mut status = 0;
    loop {
        // SAFETY: waits for that child, with a valid out-parameter.
        let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
        let interrupted = waited < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted;
        // Its stop can still be reported before its end.
        if !interrupted && (waited < 0 || !libc::WIFSTOPPED(status)) {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs::{File, Permissions};
    use std::io::Read as _;
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};
    use std::process::Stdio;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    use mlv_testkit::{Need, is_root, skip, skip_part};

    use super::*;

    /// A directory of the test's own, with a script that leaves a file behind. Another
    /// process writes the script: nobody can execute a file that is open for writing, and
    /// a process that a test beside this one starts has all open files for a moment.
    fn script(name: &str, interpreter: &str) -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!("mlv-trial-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let (text, program) = (dir.join("text"), dir.join("program"));
        std::fs::write(&text, format!("#!{interpreter}\necho ran >> {}\n", dir.join("ran").display())).unwrap();
        assert!(Command::new("install").arg("-m755").args([&text, &program]).status().unwrap().success());
        (dir, program)
    }

    fn try_it(program: &Path) -> Result<(), NotExecuted> {
        can_execute("./program", Command::new(program), None)
    }

    /// Neither a script nor a program with an ELF file runs, nor stays there.
    #[test]
    fn what_can_be_executed_does_not_run() {
        let (dir, program) = script("runs", "/bin/sh");
        for _ in 0..50 {
            try_it(&program).unwrap();
        }
        let ran = dir.join("ran");
        let mut touch = Command::new("touch");
        touch.arg(&ran);
        can_execute("touch", touch, None).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        assert!(!ran.exists(), "it ran");
        // SAFETY: asks for a child of this thread without waiting.
        let left = unsafe { libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG | libc::__WNOTHREAD) };
        assert_eq!(left, -1, "a child is left");
        assert!(Command::new(&program).status().unwrap().success());
        assert!(ran.exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Each of these is known before anything has to end for the program.
    #[test]
    fn what_cannot_be_executed_is_told() {
        if try_it(Path::new("/nonexistent/program")).is_ok() {
            return skip(Need::Ptrace, "a process may not trace its child here");
        }
        let (dir, program) = script("cannot", "/bin/sh");
        let why = |program: &Path| try_it(program).unwrap_err();
        let mut writer = Command::new("sh");
        writer.args(["-c", "exec 3>>\"$0\" && echo opened && read -r end"]).arg(&program);
        let mut writer = writer.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
        writer.stdout.as_mut().unwrap().read_exact(&mut [0]).unwrap();
        if Command::new(&program).status().is_ok() {
            skip_part(Need::Kernel, "this kernel executes a file that is being written");
        } else {
            let busy = why(&program);
            assert_eq!(busy.to_string(), "cannot start ./program: Text file busy (os error 26)");
            assert_eq!(busy.kind, io::ErrorKind::ExecutableFileBusy);
        }
        drop(writer.stdin.take());
        writer.wait().unwrap();
        try_it(&program).unwrap();
        std::fs::set_permissions(&program, Permissions::from_mode(0o644)).unwrap();
        assert_eq!(why(&program).kind, io::ErrorKind::PermissionDenied);
        std::fs::remove_file(&program).unwrap();
        assert_eq!(why(&program).kind, io::ErrorKind::NotFound);
        std::fs::remove_dir_all(dir).unwrap();
        // The interpreter of a script is missing.
        let (dir, program) = script("interpreter", "/nonexistent/sh");
        assert_eq!(why(&program).kind, io::ErrorKind::NotFound);
        assert!(!dir.join("ran").exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Signals that come before the child has executed the program do not stop it there,
    /// where nobody would have it go on: also those that a process ignores.
    #[test]
    fn a_signal_does_not_hold_it() {
        let (dir, program) = script("signal", "/bin/sh");
        let (tell, trials) = mpsc::channel();
        let tried = std::thread::spawn(move || {
            // SAFETY: gettid has no preconditions.
            tell.send(unsafe { libc::gettid() }).unwrap();
            for _ in 0..300 {
                try_it(&program).unwrap();
                tell.send(0).unwrap();
            }
        });
        let children = format!("/proc/self/task/{}/children", trials.recv().unwrap());
        let mut done = 0;
        let mut latest = Instant::now();
        while !tried.is_finished() {
            for child in std::fs::read_to_string(&children).unwrap_or_default().split_whitespace() {
                let pid = child.parse().unwrap();
                for _ in 0..50 {
                    // SAFETY: a plain system call. The child may be gone meanwhile, and no
                    // process that gets its pid later minds this signal.
                    unsafe { libc::kill(pid, libc::SIGWINCH) };
                }
            }
            if trials.try_iter().count() > 0 {
                (done, latest) = (done + 1, Instant::now());
            }
            assert!(latest.elapsed() < Duration::from_secs(20), "held after {done} looks");
        }
        tried.join().unwrap();
        assert!(!dir.join("ran").exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Under root, what counts is what the user may execute for whom it is started.
    #[test]
    fn it_is_tried_as_the_user_who_is_to_run_it() {
        if !is_root() {
            return skip(Need::Root, "it tries programs as another user");
        }
        let (dir, program) = script("user", "/bin/sh");
        let nobody = || Some(Identity { uid: 65534, gid: 65534, groups: vec![65534] });
        std::fs::set_permissions(&dir, Permissions::from_mode(0o777)).unwrap();
        can_execute("./program", Command::new(&program), nobody()).unwrap();
        std::fs::set_permissions(&program, Permissions::from_mode(0o700)).unwrap();
        let refused = can_execute("./program", Command::new(&program), nobody()).unwrap_err();
        assert_eq!(refused.kind, io::ErrorKind::PermissionDenied);
        can_execute("./program", Command::new(&program), None).unwrap();
        assert!(File::open(dir.join("ran")).is_err(), "it ran");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
