//! The person who ran sudo, for tests that run as root through it.

use std::io;
use std::os::unix::process::CommandExt;
use std::process::Command;

use crate::is_root;

pub struct Person {
    pub uid: u32,
    pub gid: u32,
    /// All their groups, sorted.
    pub groups: Vec<u32>,
    pub name: String,
    pub home: String,
    pub shell: String,
}

/// Whether process `pid` is the one that keeps the agent's files open for the programs of
/// the person (mlv-proc's `stand_in`). As root, memlive has it as a child beside the
/// program, and starts it first.
pub fn keeps_files(pid: u32) -> bool {
    std::fs::read(format!("/proc/{pid}/cmdline")).is_ok_and(|args| args.starts_with(b"memlive\0-c\0"))
}

/// What `cmd` prints, without the last line's end. It must exist and do well.
fn told_by(cmd: &str, args: &[&str]) -> String {
    let out = Command::new(cmd).args(args).output().unwrap_or_else(|e| panic!("{cmd}: {e}"));
    assert!(out.status.success(), "{cmd} {args:?}: {out:?}");
    String::from_utf8(out.stdout).unwrap().trim_end().to_string()
}

impl Person {
    /// None if the test does not run as root through sudo ([`Need::Sudo`]).
    ///
    /// [`Need::Sudo`]: crate::Need::Sudo
    pub fn who_ran_sudo() -> Option<Person> {
        let id = |name| std::env::var(name).ok()?.parse::<u32>().ok();
        let (uid, gid) = Some((id("SUDO_UID")?, id("SUDO_GID")?)).filter(|&(uid, _)| uid != 0 && is_root())?;
        let entry = told_by("getent", &["passwd", &uid.to_string()]);
        let fields: Vec<&str> = entry.split(':').collect();
        let [name, home, shell] = [fields[0], fields[5], fields[6]].map(String::from);
        let mut groups: Vec<u32> =
            told_by("id", &["-G", &name]).split(' ').map(|g| g.parse().expect("a group's ID")).collect();
        groups.sort();
        Some(Person { uid, gid, groups, name, home, shell })
    }

    /// Has `cmd` run as them, with their environment, as if they had not used sudo.
    pub fn runs(&self, cmd: &mut Command) {
        for (name, value) in
            [("HOME", &self.home), ("SHELL", &self.shell), ("USER", &self.name), ("LOGNAME", &self.name)]
        {
            cmd.env(name, value);
        }
        for (name, _) in std::env::vars_os().filter(|(name, _)| name.as_encoded_bytes().starts_with(b"SUDO_")) {
            cmd.env_remove(name);
        }
        let (uid, gid, groups) = (self.uid, self.gid, self.groups.clone());
        // SAFETY: only system calls between fork and exec.
        unsafe {
            cmd.pre_exec(move || {
                let done = libc::setgroups(groups.len(), groups.as_ptr()) == 0
                    && libc::setresgid(gid, gid, gid) == 0
                    && libc::setresuid(uid, uid, uid) == 0;
                if done { Ok(()) } else { Err(io::Error::last_os_error()) }
            });
        }
    }
}
