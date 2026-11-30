//! Starting the target as our child (`mviewer run -- cmd`).

use std::ffi::OsString;
use std::fs::OpenOptions;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};

/// Spawns `program` with `args`.
///
/// The terminal belongs to the viewer's interface, so the child cannot use
/// it: stdin is connected to /dev/null, and stdout and stderr go to `output`
/// (appended) or are discarded when no file is given. Otherwise the child's
/// output would be painted over the interface.
///
/// `Command::spawn` returns only once `execve` has succeeded, so the first
/// snapshot already shows the new program rather than a copy of mviewer.
pub fn launch(program: &OsString, args: &[OsString], output: Option<&Path>) -> Result<Child> {
    let mut cmd = Command::new(program);
    cmd.args(args).stdin(Stdio::null());
    match output {
        Some(path) => {
            let file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .with_context(|| format!("opening {} for the program's output", path.display()))?;
            cmd.stdout(file.try_clone()?).stderr(file);
        }
        None => {
            cmd.stdout(Stdio::null()).stderr(Stdio::null());
        }
    }
    cmd.spawn().with_context(|| format!("starting {}", program.to_string_lossy()))
}

/// Stops a launched child: SIGTERM first, so it can clean up, then SIGKILL
/// if it is still running after a second. The child is always reaped.
pub fn terminate(child: &mut Child) {
    if let Ok(Some(_)) = child.try_wait() {
        return;
    }
    // SAFETY: plain signal delivery to our own child's pid.
    unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
    let deadline = Instant::now() + Duration::from_secs(1);
    while Instant::now() < deadline {
        if let Ok(Some(_)) = child.try_wait() {
            return;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let _ = child.kill();
    let _ = child.wait();
}
