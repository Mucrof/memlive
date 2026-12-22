//! The first viewer, at whose coming collection starts. Until one is there that
//! goes on past the greeting, nothing is done to the program: a viewer of
//! another version leaves at the greeting, and other programs connect only to
//! see whether anything listens. The one after them can still be the first.

use std::io::{self, Read};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use mlv_format::wire::{self, ToServer};
use mlv_proc::target;

use crate::remote::serve::socket::{Socket, admitted};
use crate::remote::serve::viewer::Viewer;
use crate::remote::serve::{INTERRUPTED, hello};

/// The first viewer, greeted, with what it asked first: its go-ahead (see
/// [`wire::go_ahead`]).
pub(super) struct First {
    pub(super) viewer: Arc<Viewer>,
    pub(super) stream: UnixStream,
    pub(super) asked: ToServer,
}

/// How long a viewer that connected to the socket may take for its go-ahead,
/// which it sends as soon as it has read the greeting. Others wait meanwhile.
const GO_AHEAD: Duration = if cfg!(test) { Duration::from_secs(1) } else { Duration::from_secs(10) };

/// How often serve looks whether it has to stop while it waits.
const TICK: Duration = Duration::from_millis(100);

/// Greets the viewer on `stream`, that process `peer` connected, and waits for
/// its go-ahead as long as `go_on` says so.
pub(super) fn greet(
    stream: UnixStream,
    peer: Option<u32>,
    follows: bool,
    go_on: impl Fn() -> bool,
) -> io::Result<First> {
    let viewer = Viewer::start(&stream, peer)?;
    viewer.answer(&hello(follows, 1));
    stream.set_read_timeout(Some(TICK))?;
    let asked = wire::read_request(&mut While { stream: &stream, go_on });
    stream.set_read_timeout(None)?;
    match asked {
        Ok(asked) => Ok(First { viewer, stream, asked }),
        Err(e) => {
            viewer.leave(None);
            Err(e)
        }
    }
}

/// A viewer's connection, read as long as `go_on` says so. It must have a read
/// timeout, at which that is asked.
struct While<'a, F> {
    stream: &'a UnixStream,
    go_on: F,
}

impl<F: Fn() -> bool> Read for While<'_, F> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            match self.stream.read(buf) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock && (self.go_on)() => {}
                read => return read,
            }
        }
    }
}

/// Waits for the first viewer to connect that is admitted and goes on past the
/// greeting; `None` once serve is told to stop. Fails once the process that
/// `pin` holds has ended: there is nothing to view any more.
pub(super) fn first_to_connect(socket: &Socket, pin: &target::Pin, follows: bool) -> Result<Option<First>> {
    let interrupted = || INTERRUPTED.load(Ordering::Relaxed);
    loop {
        if interrupted() {
            return Ok(None);
        }
        if pin.ended() {
            bail!("process {} ended before memlive could collect anything", pin.pid());
        }
        let Some(stream) = socket.accept().context("cannot wait for a viewer")? else {
            std::thread::sleep(TICK);
            continue;
        };
        let peer = match admitted(&stream) {
            Ok(peer) => peer,
            Err(why) => {
                say!("{why}");
                continue;
            }
        };
        let connected = Instant::now();
        let first =
            greet(stream, Some(peer), follows, || connected.elapsed() < GO_AHEAD && !interrupted() && !pin.ended());
        match first {
            Ok(first) => return Ok(Some(first)),
            Err(_) if interrupted() || pin.ended() => {}
            Err(e) => {
                let why = match e.kind() {
                    io::ErrorKind::WouldBlock => format!("sent nothing for {} s", GO_AHEAD.as_secs()),
                    io::ErrorKind::InvalidData => format!("is not `memlive view` ({e})"),
                    _ => "left at once".into(),
                };
                say!("process {peer} connected, but it {why}. memlive still waits for a viewer");
            }
        }
    }
}
