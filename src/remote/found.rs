//! The sessions that `memlive view` finds by itself: what each `memlive serve` on this
//! machine offers this user.
//!
//! # Where
//!
//! serve puts its socket into the user's runtime directory, where `sudo memlive serve`
//! puts it too: that works for the person who ran sudo. If there is no such directory,
//! the socket is in the temporary directory. A socket that was put elsewhere with
//! `--socket` is not found.
//!
//! # Whose
//!
//! All users share the temporary directory. Anyone can listen there at a name like
//! serve's, and show a viewer what they like. So a socket only counts if its file is
//! this user's or root's. A link does not count, wherever it leads. Once connected,
//! the process at the other end must be theirs as well ([`peer`]).
//!
//! # Whether serve is still there
//!
//! A serve that was killed leaves its socket behind. serve tells its user of everyone
//! who connects and leaves at once, so the kernel's list of sockets is asked first
//! ([`is_served`]).

use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::{fs, io};

use anyhow::{Context, Result, bail};

use crate::as_root::as_root;
use crate::remote::described;
use crate::rewind::{invoking_user, rewind_dir};

/// What a `memlive serve` offers.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Session {
    socket: PathBuf,
    /// The process that it collects from.
    pid: u32,
}

/// Connects to the one session that there is, and gives its socket too.
pub(super) fn connect() -> Result<(UnixStream, PathBuf)> {
    let user = user();
    let session = only_one(offered(&directories(user), user))?;
    let at = session.socket.display();
    let stream = UnixStream::connect(&session.socket).with_context(|| format!("cannot connect to {at}"))?;
    let peer = peer(&stream).with_context(|| format!("cannot find out who listens at {at}"))?;
    if ![user, 0].contains(&peer.uid) {
        bail!("another user (with the ID {}) listens at {at}, so memlive doesn't use this socket", peer.uid);
    }
    Ok((stream, session.socket))
}

/// The session that the user can only mean. If there are several, they have to choose.
fn only_one(mut sessions: Vec<Session>) -> Result<Session> {
    if sessions.len() > 1 {
        let list = sessions.iter().map(|s| format!("\n  memlive view {}\n    {}", s.socket.display(), s.process()));
        bail!(
            "there are {} sessions of `memlive serve` on this machine. To see one of them, run its command:{}",
            sessions.len(),
            list.collect::<String>()
        );
    }
    sessions.pop().with_context(|| {
        format!(
            "no `memlive serve` of yours is running on this machine. Start one in another terminal, for example:\n  {}     \
             watch a process that is running\n  memlive serve CMD ARGS     start a program and watch it\nIf you \
             started one with --socket PATH, run: memlive view PATH",
            as_root("serve PID")
        )
    })
}

impl Session {
    /// The process with its command line. A program that serve only starts for its first
    /// viewer has the one of serve until then, which names the program.
    fn process(&self) -> String {
        let args = fs::read(format!("/proc/{}/cmdline", self.pid)).unwrap_or_default();
        let args: Vec<_> = args.split(|&b| b == 0).filter(|a| !a.is_empty()).map(String::from_utf8_lossy).collect();
        described(self.pid, &args.join(" "))
    }
}

/// Whom memlive works for: who ran sudo, or who runs it.
fn user() -> u32 {
    // SAFETY: geteuid has no preconditions.
    invoking_user().map_or_else(|| unsafe { libc::geteuid() }, |(uid, _)| uid)
}

/// Where a serve of `user` puts its socket, whatever it finds in its environment.
fn directories(user: u32) -> Vec<PathBuf> {
    let known = [rewind_dir(), format!("/run/user/{user}").into(), std::env::temp_dir(), "/tmp".into()];
    let mut seen = Vec::new();
    let is_new = |dir: &PathBuf| {
        let Ok(id) = fs::metadata(dir).map(|m| (m.dev(), m.ino())) else { return false };
        let new = !seen.contains(&id);
        seen.push(id);
        new
    };
    known.into_iter().filter(is_new).collect()
}

/// The sessions in `directories` that `user` can connect to.
fn offered(directories: &[PathBuf], user: u32) -> Vec<Session> {
    let sockets = fs::read("/proc/net/unix").unwrap_or_default();
    let sockets = String::from_utf8_lossy(&sockets);
    let mut sessions = Vec::new();
    for entry in directories.iter().filter_map(|dir| fs::read_dir(dir).ok()).flatten().flatten() {
        let name = entry.file_name();
        let pid = name.to_str().and_then(|name| name.strip_prefix("memlive-")?.strip_suffix(".sock")?.parse().ok());
        let Some(pid) = pid else { continue };
        let socket = entry.path();
        if is_for(user, &socket) && is_served(&socket, &sockets) {
            sessions.push(Session { socket, pid });
        }
    }
    sessions.sort_by_key(|session| session.pid);
    sessions
}

/// Whether the file at `path` is a socket of `user` or of root that memlive may connect to.
fn is_for(user: u32, path: &Path) -> bool {
    let theirs = |m: fs::Metadata| m.file_type().is_socket() && [user, 0].contains(&m.uid());
    let Ok(name) = std::ffi::CString::new(path.as_os_str().as_bytes()) else { return false };
    // Root's own are for root alone.
    // SAFETY: a string that ends with a zero.
    fs::symlink_metadata(path).is_ok_and(theirs) && unsafe { libc::access(name.as_ptr(), libc::W_OK) } == 0
}

/// Whether a program listens at `socket`. `sockets` is the kernel's list of them
/// (/proc/net/unix), which leaves out those of other network namespaces, as a container
/// has one. The kernel refuses a connection to a socket that nobody has open.
fn is_served(socket: &Path, sockets: &str) -> bool {
    const LISTENS: &str = "00010000";
    let path = socket.to_string_lossy();
    let is_it = |line: &str| line.strip_suffix(&*path).is_some_and(|rest| rest.ends_with(' '));
    let listed = sockets.lines().any(|line| is_it(line) && line.split_whitespace().nth(3) == Some(LISTENS));
    listed || UnixStream::connect(socket).is_ok()
}

/// The process at the other end of `stream` and its user, as the kernel gives
/// them (`SO_PEERCRED`).
pub(super) fn peer(stream: &UnixStream) -> io::Result<libc::ucred> {
    // SAFETY: ucred is plain data, which getsockopt fills.
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: our own socket, an out-parameter of the size given.
    let status = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if status == 0 { Ok(cred) } else { Err(io::Error::last_os_error()) }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixListener;

    use mlv_testkit::{Need, is_root, skip};

    use super::*;

    /// A directory of the test's own, removed when dropped.
    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str) -> Dir {
            let dir = std::env::temp_dir().join(format!("memlive-found-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir(&dir).unwrap();
            Dir(dir)
        }

        fn listen(&self, name: &str) -> UnixListener {
            UnixListener::bind(self.0.join(name)).unwrap()
        }

        /// The pids in the names of the sessions that `user` is offered here.
        fn offers(&self, user: u32) -> Vec<u32> {
            offered(std::slice::from_ref(&self.0), user).iter().map(|session| session.pid).collect()
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// Only sockets where a serve listens are sessions: not the one of a serve that was
    /// killed, nor another program's, nor a file or a link that has such a name.
    #[test]
    fn a_session_is_a_socket_where_a_serve_listens() {
        let dir = Dir::new("listens");
        let _serves = [dir.listen("memlive-20.sock"), dir.listen("memlive-7.sock")];
        drop(dir.listen("memlive-30.sock"));
        assert!(dir.0.join("memlive-30.sock").exists(), "a listener that is closed leaves its file");
        let _others = [dir.listen("memlive-a.sock"), dir.listen("other-40.sock"), dir.listen("memlive-50")];
        fs::write(dir.0.join("memlive-60.sock"), "").unwrap();
        std::os::unix::fs::symlink(dir.0.join("memlive-20.sock"), dir.0.join("memlive-70.sock")).unwrap();
        assert_eq!(dir.offers(user()), [7, 20]);
    }

    /// Nobody who looks for a session comes to a socket that another user put there.
    #[test]
    fn a_socket_of_another_user_is_no_session() {
        if !is_root() {
            return skip(Need::Root, "it gives a socket to another user");
        }
        let dir = Dir::new("others");
        let _serves = [dir.listen("memlive-10.sock"), dir.listen("memlive-20.sock")];
        std::os::unix::fs::chown(dir.0.join("memlive-20.sock"), Some(54321), None).unwrap();
        assert_eq!(dir.offers(0), [10]);
        assert_eq!(dir.offers(54321), [10, 20], "root's and their own");
        assert_eq!(dir.offers(54322), [10]);
    }

    /// Looking for the sessions connects to none of them: serve would tell its user that
    /// somebody came and left.
    #[test]
    fn looking_for_sessions_disturbs_no_serve() {
        let dir = Dir::new("quiet");
        let serve = dir.listen("memlive-10.sock");
        serve.set_nonblocking(true).unwrap();
        assert_eq!(dir.offers(user()), [10]);
        assert!(serve.accept().is_err(), "it connected");
    }

    /// The user is told what to run: for each of several sessions its command, and how to
    /// start one if there is none.
    #[test]
    fn a_user_who_has_to_choose_or_to_start_one_is_told_how() {
        let own = std::process::id();
        let of = |pid| Session { socket: format!("/run/user/1000/memlive-{pid}.sock").into(), pid };
        assert_eq!(only_one(vec![of(own)]).unwrap(), of(own));
        let several = only_one(vec![of(u32::MAX), of(own)]).unwrap_err().to_string();
        let lines: Vec<&str> = several.lines().collect();
        assert_eq!(lines[1..3], ["  memlive view /run/user/1000/memlive-4294967295.sock", "    process 4294967295"]);
        assert_eq!(lines[3], format!("  memlive view /run/user/1000/memlive-{own}.sock"));
        assert!(lines[4].starts_with(&format!("    process {own} (")) && lines.len() == 5, "{several}");
        let none = only_one(Vec::new()).unwrap_err().to_string();
        assert!(none.contains("\n  sudo ") && none.contains(" serve PID     watch"), "{none}");
        // The path of memlive can be of any length.
        let mut lines = several.lines().chain(none.lines()).filter(|line| !line.contains("sudo "));
        assert!(lines.all(|line| line.chars().count() <= 100), "{several}\n{none}");
    }
}
