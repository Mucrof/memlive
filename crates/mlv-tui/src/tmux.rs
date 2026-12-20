//! The tmux or GNU screen that memlive may run in. tmux is asked with its own
//! command.
//!
//! A tmux server can have the command that asks it run a program. So root never
//! asks one that another user runs: under sudo, where the tmux around memlive is
//! the user's, the command runs as that user.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};

use mlv_format::output::invoking_user;

/// Whether a tmux or a GNU screen lies between memlive and the terminal. TMUX
/// names tmux, but a terminal started from inside tmux inherits it too, so the
/// pane is checked; TMUX and STY are gone under sudo, where TERM stays.
pub(crate) fn is_between() -> bool {
    let set = |var: &str| std::env::var_os(var).is_some_and(|v| !v.is_empty());
    let term = std::env::var("TERM").unwrap_or_default();
    (set("TMUX") && may_be_in_a_pane()) || set("STY") || term.starts_with("tmux") || term.starts_with("screen")
}

/// Whether memlive's terminal is a window of GNU screen. A terminal started from
/// inside one inherits STY, but not TERM.
pub(crate) fn in_screen() -> bool {
    std::env::var("TERM").is_ok_and(|term| term.starts_with("screen")) && around("STY").is_some()
}

/// Whether this terminal is a pane of the tmux that TMUX names, as far as that
/// one can be asked.
fn may_be_in_a_pane() -> bool {
    let Ok(tty) = std::fs::read_link("/proc/self/fd/0") else { return false };
    let Some(mut tmux) = command() else { return true };
    tmux.args(["list-panes", "-a", "-F", "#{pane_tty}"])
        .output()
        .is_ok_and(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).lines().any(|l| Path::new(l) == tty))
}

/// The `tmux` command, to ask the tmux around memlive. None where there is none,
/// or it must not be asked.
pub(crate) fn command() -> Option<Command> {
    let server = around("TMUX")?;
    let socket = server.as_bytes().split(|&b| b == b',').next()?;
    // SAFETY: geteuid has no preconditions.
    let root = unsafe { libc::geteuid() } == 0;
    let asker = asker(root, invoking_user(), || only_roots(Path::new(OsStr::from_bytes(socket))))?;
    let mut tmux = Command::new("tmux");
    tmux.stdin(Stdio::null()).stderr(Stdio::null());
    // It tells the server all of its environment: what it needs itself is enough.
    let needed =
        ["PATH", "LANG", "LC_ALL", "LC_CTYPE"].into_iter().filter_map(|var| Some((var, std::env::var_os(var)?)));
    tmux.env_clear().envs(needed).env("TMUX", &server).envs(around("TMUX_PANE").map(|pane| ("TMUX_PANE", pane)));
    if let Asker::User(uid, gid) = asker {
        // Root's other groups go with the user's id.
        tmux.uid(uid).gid(gid);
    }
    Some(tmux)
}

/// What `variable`, set by a tmux or a screen for the programs in it, says. sudo
/// takes it away from the program it starts, and keeps its own.
fn around(variable: &str) -> Option<OsString> {
    let of_sudo = || {
        let environment = std::fs::read(format!("/proc/{}/environ", std::os::unix::process::parent_id())).ok()?;
        let mut vars = environment.split(|&b| b == 0);
        let value = vars.find_map(|var| var.strip_prefix(variable.as_bytes())?.strip_prefix(b"="))?;
        Some(OsString::from_vec(value.to_vec()))
    };
    std::env::var_os(variable).or_else(of_sudo).filter(|value| !value.is_empty())
}

/// Who the command runs as.
#[derive(Debug, PartialEq, Eq)]
enum Asker {
    /// Whoever memlive runs as.
    Itself,
    /// The user with these user and group ids.
    User(u32, u32),
}

/// Who may ask the tmux around memlive, if anyone may: not `root`, unless the
/// server is `roots_own`. The `user` is the one whom memlive works for as root.
fn asker(root: bool, user: Option<(u32, u32)>, roots_own: impl FnOnce() -> bool) -> Option<Asker> {
    match user {
        _ if !root => Some(Asker::Itself),
        Some((uid, gid)) if uid != 0 => Some(Asker::User(uid, gid)),
        _ => roots_own().then_some(Asker::Itself),
    }
}

/// Whether what is at `path` is root's, and no other user can put something else
/// there.
fn only_roots(path: &Path) -> bool {
    let is_roots =
        |path: &Path| path.symlink_metadata().is_ok_and(|m| m.uid() == 0 && only_its_owner_changes(m.mode()));
    path.is_absolute() && path.ancestors().all(is_roots)
}

/// Whether only the owner of a file with this mode can change what a path
/// through it leads to. Not of a link: the way on from there is not looked at.
fn only_its_owner_changes(mode: u32) -> bool {
    // 16 bits on macOS.
    let mode = mode as libc::mode_t;
    match mode & libc::S_IFMT {
        libc::S_IFLNK => false,
        // The sticky bit, as on /tmp, leaves each file to its owner.
        libc::S_IFDIR => mode & 0o022 == 0 || mode & libc::S_ISVTX != 0,
        // Who may connect to a socket is for its server to say.
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    /// Root asks a server of root's own alone. Under sudo it is asked as the user,
    /// whosever it is: that user can do no more with it than before.
    #[test]
    fn root_does_not_ask_another_users_tmux() {
        let user = Some((1000, 1001));
        assert_eq!(asker(false, None, || panic!("nothing to look at")), Some(Asker::Itself));
        assert_eq!(asker(true, user, || panic!("nothing to look at")), Some(Asker::User(1000, 1001)));
        // A root login, and root that used sudo itself.
        for user in [None, Some((0, 0))] {
            assert_eq!(asker(true, user, || false), None);
            assert_eq!(asker(true, user, || true), Some(Asker::Itself));
        }
    }

    /// A path counts as root's alone only where nobody else could have put the
    /// socket there, or can change it between the look and the use.
    #[test]
    fn a_socket_that_others_can_replace_is_not_roots() {
        let (dir, socket, link) = (libc::S_IFDIR, libc::S_IFSOCK, libc::S_IFLNK);
        // The root directory, /tmp, and what tmux makes there.
        for mode in [dir | 0o755, dir | 0o1777, dir | 0o700, socket | 0o660] {
            assert!(only_its_owner_changes(mode), "{mode:o}");
        }
        for mode in [dir | 0o777, dir | 0o775, link | 0o777] {
            assert!(!only_its_owner_changes(mode), "{mode:o}");
        }
        assert!(only_roots(Path::new("/")));
        assert!(!only_roots(Path::new("")) && !only_roots(Path::new("default")), "where it is depends");
        assert!(!only_roots(Path::new("/nonexistent/default")));
        let dir = std::env::temp_dir().join(format!("memlive-tmux-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("open")).unwrap();
        std::fs::write(dir.join("open/default"), "").unwrap();
        std::fs::set_permissions(dir.join("open"), std::fs::Permissions::from_mode(0o777)).unwrap();
        std::os::unix::fs::symlink("/", dir.join("link")).unwrap();
        assert!(!only_roots(&dir.join("open/default")), "in a directory that everybody writes to");
        assert!(!only_roots(&dir.join("link")), "a link, if to something of root's");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
