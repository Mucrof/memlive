//! The socket where serve listens, and who may connect to it.

use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};

use crate::rewind::invoking_user;

/// The socket where serve listens. Its file is removed when this is dropped,
/// unless another file has taken its place.
pub(super) struct Socket {
    listener: UnixListener,
    path: PathBuf,
    /// The file's device and inode. No other file has them as long as
    /// `listener` is open.
    file: (u64, u64),
}

impl Socket {
    /// The next viewer's connection, which waits for what it reads and writes;
    /// `None` if nobody has connected.
    pub(super) fn accept(&self) -> io::Result<Option<UnixStream>> {
        match self.listener.accept() {
            Ok((stream, _)) => stream.set_nonblocking(false).map(|()| Some(stream)),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(e) => Err(e),
        }
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        let _ = mlv_format::output::as_owner(invoking_user(), || match file_at(&self.path)? {
            now if now == self.file => std::fs::remove_file(&self.path),
            _ => Ok(()),
        });
    }
}

/// The device and the inode of the file at `path`.
fn file_at(path: &Path) -> io::Result<(u64, u64)> {
    std::fs::symlink_metadata(path).map(|m| (m.dev(), m.ino()))
}

/// Listens at `path`, for the user memlive works for: under sudo the socket
/// is made with that user's file-system identity, so that it is theirs and
/// made only where they may write, and with a umask that leaves it readable and
/// writable by its owner alone from the start, with no `chmod` after `bind`,
/// which a link put at the path meanwhile would redirect. A socket that an
/// earlier serve left is replaced; nothing else is, nor the socket of a serve
/// that still listens there, whose viewers could no longer find it.
pub(super) fn listen(path: &Path) -> io::Result<Socket> {
    mlv_format::output::as_owner(invoking_user(), || {
        if let Ok(m) = std::fs::symlink_metadata(path) {
            if !m.file_type().is_socket() {
                return Err(io::Error::other(format!("{} already exists and is not a socket", path.display())));
            }
            // The kernel refuses a connection to a socket that nobody has open.
            match UnixStream::connect(path) {
                Ok(other) => return Err(io::Error::other(in_use(&other, path))),
                Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => std::fs::remove_file(path)?,
                Err(e) => return Err(e),
            }
        }
        // SAFETY: umask only swaps the process's mask, put back at once.
        // Files other threads make meanwhile are private too.
        let mask = unsafe { libc::umask(0o177) };
        let bound = UnixListener::bind(path);
        // SAFETY: as above.
        unsafe { libc::umask(mask) };
        let socket = Socket { listener: bound?, path: path.into(), file: file_at(path)? };
        socket.listener.set_nonblocking(true)?;
        Ok(socket)
    })
}

/// What to say when a program at the other end of `connected` listens at `path`
/// already.
fn in_use(connected: &UnixStream, path: &Path) -> String {
    let path = path.display();
    let pid = peer(connected).map(|peer| peer.pid).unwrap_or_default();
    match std::fs::read_to_string(format!("/proc/{pid}/comm")).as_deref().map(str::trim) {
        Ok("memlive") => format!(
            "another `memlive serve` (process {pid}) uses this socket already. Run `memlive view {path}` to see what \
             it collects, or choose another socket with --socket"
        ),
        Ok(name) => format!(
            "{} (process {pid}) uses this socket already. Choose another one with --socket",
            mlv_core::text::printable(name)
        ),
        Err(_) => "another program uses this socket already. Choose another one with --socket".into(),
    }
}

/// The process at the other end of `stream` and its user, as the kernel gives
/// them (`SO_PEERCRED`).
fn peer(stream: &UnixStream) -> io::Result<libc::ucred> {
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

/// Whether the peer of `stream` may view: the user memlive works for (who
/// ran sudo, or who runs serve) and root. The socket is theirs alone already;
/// this holds even if its mode were changed. Gives the pid of the process that
/// connected.
pub(super) fn admitted(stream: &UnixStream) -> Result<u32, String> {
    let cred = peer(stream)
        .map_err(|e| format!("refused a viewer, because memlive serve could not find out who runs it ({e})"))?;
    // SAFETY: geteuid has no preconditions.
    let user = invoking_user().map_or_else(|| unsafe { libc::geteuid() }, |(uid, _)| uid);
    if cred.uid == user || cred.uid == 0 {
        Ok(cred.pid as u32)
    } else {
        Err(format!("refused a viewer of user {} (pid {}): only user {user} and root can connect", cred.uid, cred.pid))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A serve that ends removes its own socket, and not the one that another
    /// serve has made at the same path since: a viewer could no longer find
    /// that serve.
    #[test]
    fn a_socket_goes_with_its_own_serve() {
        let path = std::env::temp_dir().join(format!("memlive-test-{}-own.sock", std::process::id()));
        let first = listen(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        let second = listen(&path).unwrap();
        drop(first);
        assert!(path.exists(), "the first serve removed the socket of the second");
        assert!(UnixStream::connect(&path).is_ok());
        drop(second);
        assert!(!path.exists(), "a serve left its socket");
    }

    /// What is at the path already: the socket of a serve that was killed is
    /// replaced, a socket where a program listens is not, nor is another file.
    #[test]
    fn only_a_socket_that_nobody_uses_is_replaced() {
        let path = std::env::temp_dir().join(format!("memlive-test-{}-used.sock", std::process::id()));
        drop(UnixListener::bind(&path).unwrap());
        assert!(path.exists(), "a listener that is closed leaves its file");
        let serve = listen(&path).unwrap();
        let refused = listen(&path).err().expect("two serves at one socket").to_string();
        assert!(refused.contains(&format!("(process {}) uses this socket already", std::process::id())), "{refused}");
        assert!(path.exists() && UnixStream::connect(&path).is_ok(), "the first serve listens on");
        drop(serve);
        std::fs::write(&path, "a file").unwrap();
        let refused = listen(&path).err().expect("a file replaced").to_string();
        assert!(refused.contains("is not a socket"), "{refused}");
        assert_eq!(std::fs::read(&path).unwrap(), b"a file");
        std::fs::remove_file(&path).unwrap();
    }
}
