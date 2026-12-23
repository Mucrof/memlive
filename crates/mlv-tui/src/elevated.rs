//! What memlive cannot see of the user's terminal under `sudo`, `doas` or `pkexec`.
//!
//! These start memlive with a fresh environment, without the variables that a
//! terminal, tmux or GNU screen set for the programs in them. sudo may also give
//! memlive a terminal of its own, and passes on to the user's what is drawn
//! there. The processes above memlive still have both: sudo itself, and the
//! user's shell.

use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;

/// The most processes looked at above memlive. sudo takes two of them.
const MOST: usize = 8;

/// The environment variable `name`: memlive's own or, under sudo, that of the
/// nearest process above memlive that has it.
pub(crate) fn variable(name: &str) -> Option<OsString> {
    std::env::var_os(name).or_else(|| above().into_iter().find_map(|pid| variable_of(pid, name)))
}

/// What memlive reads from and, under sudo, what the processes above it do: the
/// paths of terminals, as far as these are any.
pub(crate) fn terminals() -> Vec<PathBuf> {
    let input = |pid| std::fs::read_link(format!("/proc/{pid}/fd/0")).ok();
    std::iter::once(std::process::id()).chain(above()).filter_map(input).collect()
}

/// The environment variable `name` that process `pid` was started with. Root can
/// read that of every process, and other users that of their own.
fn variable_of(pid: u32, name: &str) -> Option<OsString> {
    let environment = std::fs::read(format!("/proc/{pid}/environ")).ok()?;
    let mut all = environment.split(|&b| b == 0);
    let value = all.find_map(|var| var.strip_prefix(name.as_bytes())?.strip_prefix(b"="))?;
    Some(OsString::from_vec(value.to_vec()))
}

/// The processes above memlive under sudo, the nearest first, up to the user's
/// shell. None if memlive does not run under sudo.
fn above() -> Vec<u32> {
    if !["SUDO_UID", "DOAS_USER", "PKEXEC_UID"].iter().any(|var| std::env::var_os(var).is_some()) {
        return Vec::new();
    }
    let parent = |pid| {
        let parent = parent_of(&std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?)?;
        Some((parent, std::fs::metadata(format!("/proc/{parent}")).ok()?.uid()))
    };
    up_to_the_users(std::process::id(), parent)
}

/// The processes above `pid`, up to the first that is not root's. `parent` gives a
/// process's parent and whose that is. Above the user's shell may be a terminal
/// that was itself started in a tmux: it has that one's variables, and is no
/// longer in it.
fn up_to_the_users(mut pid: u32, parent: impl Fn(u32) -> Option<(u32, u32)>) -> Vec<u32> {
    let mut found = Vec::new();
    while found.len() < MOST
        && let Some((above, owner)) = parent(pid)
        && above > 1
    {
        found.push(above);
        if owner != 0 {
            break;
        }
        pid = above;
    }
    found
}

/// The parent's process ID from the contents of `/proc/PID/stat`. The
/// command name comes in parentheses and may itself contain spaces and
/// parentheses, so the fields are counted from the last `)`: the state,
/// then the parent's ID.
fn parent_of(stat: &str) -> Option<u32> {
    stat[stat.rfind(')')? + 1..].split_whitespace().nth(1)?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parent_process_from_stat() {
        assert_eq!(parent_of("4242 (bash) S 4100 4242 4100 34816"), Some(4100));
        assert_eq!(parent_of("77 (we (ird) name) R 1 77 77 0"), Some(1));
        assert_eq!(parent_of("garbage"), None);
        assert!(parent_of(&std::fs::read_to_string("/proc/self/stat").unwrap()).is_some());
    }

    /// sudo's own processes and the shells that root started in it lie between
    /// memlive and the user's shell. What is above that says nothing of memlive's
    /// terminal.
    #[test]
    fn the_processes_above_are_followed_to_the_users_shell() {
        // Each process with its parent and whose that is: a terminal (40) with the
        // user's shell (30), sudo's two processes and root's shell (20 to 22).
        let sudo = [(10, 22, 0), (22, 21, 0), (21, 20, 0), (20, 30, 1000), (30, 40, 1000)];
        let parent = |pid| sudo.iter().find(|p| p.0 == pid).map(|p| (p.1, p.2));
        assert_eq!(up_to_the_users(10, parent), [22, 21, 20, 30]);
        // Where root's processes lead to the first one, or never end.
        assert_eq!(up_to_the_users(10, |pid| Some((pid - 3, 0))), [7, 4]);
        assert_eq!(up_to_the_users(100, |pid| Some((pid - 1, 0))).len(), MOST);
    }

    #[test]
    fn a_process_is_read_as_it_was_started() {
        let own = std::process::id();
        assert_eq!(variable_of(own, "PATH"), std::env::var_os("PATH"));
        assert_eq!(variable_of(own, "MEMLIVE_NO_SUCH_VARIABLE"), None);
    }
}
