//! A process that keeps files of memlive's open for the programs of another user.
//!
//! A program that memlive records executes others, and the agent in those looks for
//! memlive's files among memlive's descriptors in /proc. The kernel lets a program open
//! them there only if both run as the same user. When memlive runs as root, and the
//! program as the person who ran sudo, the agent looks among the descriptors of this
//! process instead. It runs as that person, and has the files under the same numbers.
//!
//! It is a shell that waits for the end of its input, a pipe from memlive. So it ends
//! when memlive does, also when memlive is killed. A fork of memlive would not do: a
//! person can read the memory of their own processes, and that one's would be root's.

use std::io;
use std::os::fd::RawFd;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};

use crate::launch::{Identity, pass_on};

/// The process, which ends when this is dropped.
pub struct StandIn(Child);

impl StandIn {
    /// Starts it as `user`, with the descriptors `files` of memlive's.
    pub fn start(user: &Identity, files: Vec<RawFd>) -> io::Result<StandIn> {
        let mut cmd = Command::new("/bin/sh");
        // For people who come across the process in a list: whose it is, and what for.
        cmd.arg0("memlive").args(["-c", "read -r _ # keeps the files of memlive's agent open"]);
        cmd.env_clear().current_dir("/");
        cmd.stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null());
        // Ctrl-C in the terminal is not meant for it.
        cmd.process_group(0);
        user.clone().given_to(&mut cmd);
        // SAFETY: `pass_on` only makes system calls.
        unsafe { cmd.pre_exec(move || files.iter().try_for_each(|&file| pass_on(file, file))) };
        Ok(StandIn(cmd.spawn()?))
    }

    pub fn pid(&self) -> u32 {
        self.0.id()
    }
}

impl Drop for StandIn {
    fn drop(&mut self) {
        // The person may have stopped the process. It would not see the end of its input.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::io::Write;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::time::{Duration, Instant};

    use mlv_testkit::person::keeps_files;
    use mlv_testkit::{Need, is_root, skip};

    use super::*;

    const NOBODY: u32 = 65534;

    /// A program of the user reads a file through the process that it cannot read through
    /// root's. The process has none of root's other files, and ends without memlive.
    #[test]
    fn a_program_of_the_user_finds_the_files() {
        if !is_root() {
            return skip(Need::Root, "it starts processes as another user");
        }
        // SAFETY: a valid name; the descriptor is checked, and owned from here on.
        let mut file = unsafe {
            let fd = libc::memfd_create(c"kept".as_ptr(), libc::MFD_CLOEXEC);
            assert!(fd >= 0);
            File::from_raw_fd(fd)
        };
        file.write_all(b"what is in it").unwrap();
        let reads = |pid: u32| {
            let path = format!("/proc/{pid}/fd/{}", file.as_raw_fd());
            let cat = Command::new("cat").arg(path).uid(NOBODY).gid(NOBODY).output().unwrap();
            cat.status.success().then_some(cat.stdout)
        };
        assert_eq!(reads(std::process::id()), None);
        let user = Identity { uid: NOBODY, gid: NOBODY, groups: vec![NOBODY] };
        let mut stand_in = StandIn::start(&user, vec![file.as_raw_fd()]).unwrap();
        let pid = stand_in.pid();
        // The start counts as done a moment before the kernel has the new arguments in place.
        let deadline = Instant::now() + Duration::from_secs(30);
        while !keeps_files(pid) {
            assert!(Instant::now() < deadline, "the tests take it for the program");
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(reads(pid).as_deref(), Some(&b"what is in it"[..]));
        let mut open: Vec<RawFd> = std::fs::read_dir(format!("/proc/{pid}/fd"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_str().unwrap().parse().unwrap())
            .collect();
        open.sort();
        assert_eq!(open, [0, 1, 2, file.as_raw_fd()]);

        drop(stand_in.0.stdin.take());
        let deadline = Instant::now() + Duration::from_secs(30);
        while stand_in.0.try_wait().unwrap().is_none() {
            assert!(Instant::now() < deadline, "the process goes on without memlive");
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}
