//! `memlive serve --stdio`: one viewer, which started serve, perhaps on
//! another machine through ssh, and talks to it over its standard input and
//! output.
//!
//! # What ends when
//!
//! - The viewer quits, or the connection that carries the two streams drops:
//!   standard input ends, and serve with it. It stops a program it started.
//! - The viewer is there but reads nothing for half a minute while the
//!   program waits for room: serve lets it go, as it does any viewer, and ends.
//!   The program is never held up for longer by a connection that hangs.
//! - The viewer speaks another version of the wire: it leaves at the greeting,
//!   which goes before anything is done to the program.

use std::fs::File;
use std::io::{self, IsTerminal, Read, Write};
use std::net::Shutdown;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use mlv_format::wire::{self, ToServer};

use crate::remote::serve::viewer::Viewer;
use crate::remote::serve::{INTERRUPTED, hello};

/// Serve's standard input and output, which carry the wire.
pub(super) struct Wire {
    input: File,
    output: File,
}

impl Wire {
    /// A test's own, in place of the streams of the process all tests share.
    #[cfg(test)]
    pub(super) fn of(input: File, output: File) -> Wire {
        Wire { input, output }
    }

    /// Takes them, to be done before anything is printed or started. They move
    /// to descriptors of their own, which no program inherits, and /dev/null
    /// and standard error take their places: what memlive, a library or a
    /// program prints to standard output after that cannot come between two
    /// frames.
    pub(super) fn take() -> Result<Wire> {
        let (input, output) = (io::stdin(), io::stdout());
        let terminal = match (input.is_terminal(), output.is_terminal()) {
            (true, _) => Some("input"),
            (_, true) => Some("output"),
            _ => None,
        };
        if let Some(which) = terminal {
            bail!(
                "--stdio only works if a viewer starts this command, but standard {which} is a terminal. Run \
                 `memlive view -- COMMAND`, with this command as COMMAND (if ssh or podman starts it, leave out -t)"
            );
        }
        let taken = || -> io::Result<Wire> {
            let wire = Wire {
                input: input.as_fd().try_clone_to_owned()?.into(),
                output: output.as_fd().try_clone_to_owned()?.into(),
            };
            replace(input.as_fd(), File::open("/dev/null")?.as_fd())?;
            replace(output.as_fd(), io::stderr().as_fd())?;
            Ok(wire)
        };
        taken().context("cannot use standard input and output")
    }

    /// Serve's end of a connection to the viewer, whose other end two threads
    /// join to standard input and output. Unlike those, it can be shut down,
    /// which ends a read or a write that waits: so serve lets a viewer go that
    /// reads nothing.
    fn connect(self) -> io::Result<UnixStream> {
        let (ours, theirs) = UnixStream::pair()?;
        let Wire { input, output } = self;
        let requests = theirs.try_clone()?;
        std::thread::Builder::new().name("mlv-serve-stdin".into()).spawn(move || {
            pass(&input, &requests, "reading the viewer's requests");
            let _ = requests.shutdown(Shutdown::Both);
        })?;
        std::thread::Builder::new().name("mlv-serve-stdout".into()).spawn(move || {
            pass(&theirs, &output, "writing to the viewer");
            let _ = theirs.shutdown(Shutdown::Both);
        })?;
        Ok(ours)
    }

    /// Greets the viewer and waits for its go-ahead (see [`wire::go_ahead`]).
    /// Nothing has been done to the program until then.
    pub(super) fn greet(self, follows: bool) -> Result<Greeted> {
        let stream = self.connect().context("cannot create the viewer's connection")?;
        let viewer = Viewer::start(&stream, None)?;
        viewer.answer(&hello(follows, 1));
        stream.set_read_timeout(Some(Duration::from_millis(100)))?;
        let first = wire::read_request(&mut UntilTold(&stream));
        stream.set_read_timeout(None)?;
        match first {
            Ok(first) => Ok(Greeted::Viewer { viewer, stream, first }),
            Err(_) if INTERRUPTED.load(Ordering::Relaxed) => Ok(Greeted::Interrupted),
            Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                bail!("the data on standard input is not from `memlive view` ({e})")
            }
            Err(_) => Ok(Greeted::Left),
        }
    }
}

/// What came of the greeting.
pub(super) enum Greeted {
    /// The viewer goes on, with its first request.
    Viewer { viewer: Arc<Viewer>, stream: UnixStream, first: ToServer },
    /// It left.
    Left,
    /// Serve was told to stop meanwhile.
    Interrupted,
}

/// A viewer's connection, read until serve is told to stop. It must have a
/// read timeout, at which that is looked at.
struct UntilTold<'a>(&'a UnixStream);

impl Read for UntilTold<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            match self.0.read(buf) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock && !INTERRUPTED.load(Ordering::Relaxed) => {}
                read => return read,
            }
        }
    }
}

/// Passes on what comes from `from` to `to` as it comes, until either ends. Says
/// why if that is an error and not the viewer's leaving.
fn pass(mut from: impl Read, mut to: impl Write, doing: &str) {
    let mut buf = vec![0; 64 << 10];
    loop {
        let passed = match from.read(&mut buf) {
            Ok(0) => return,
            Ok(n) => to.write_all(&buf[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => Err(e),
        };
        match passed {
            Ok(()) => {}
            Err(e) if matches!(e.kind(), io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset) => return,
            Err(e) => {
                say!("{doing}: {e}");
                return;
            }
        }
    }
}

/// Makes the descriptor `old` another name for what `new` is.
fn replace(old: BorrowedFd, new: BorrowedFd) -> io::Result<()> {
    // SAFETY: two open descriptors; `old` is standard input or output, which
    // no owner closes.
    match unsafe { libc::dup2(new.as_raw_fd(), old.as_raw_fd()) } {
        -1 => Err(io::Error::last_os_error()),
        _ => Ok(()),
    }
}
