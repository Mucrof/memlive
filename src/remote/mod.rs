//! Collecting and viewing in two processes: `sudo memlive serve PID` runs the
//! collectors, with the privileges eBPF and ptrace need, and serves their
//! stream on a Unix socket that belongs to the user who ran sudo; `memlive
//! view SOCKET` runs the interface as that user. The interface then has the
//! user's terminal settings and environment, and writes its rewind buffer as
//! the user, in the user's runtime directory.
//!
//! `memlive serve -- PROGRAM` starts a program instead, without root as
//! `run` does, and the program keeps serve's terminal: an interactive program,
//! a shell or Python's prompt, is then used in one terminal and watched from
//! another.
//!
//! One connection carries several processes: with `-f`, the viewer asks serve
//! to follow each child it sees in its parent's stream, as the interface asks
//! its own collectors without serve.
//!
//! Serve keeps a model of each process it collects from, kept up to date with
//! what it sends. A viewer that connects later (a second one, or one that
//! comes back) starts from the state the process is in and goes on from
//! there. The model also gives a child followed from its fork its parent's
//! memory at the fork, as the interface copies it without serve.
//!
//! `memlive view -- COMMAND` starts `memlive serve --stdio` itself, on another
//! machine through ssh, in a container or as another user, and is its one
//! viewer, over the command's standard input and output in place of a socket.
//!
//! The protocol is `mlv_format::wire`. The viewer asks the collector for
//! what only the collector can do: scan the range on screen most often,
//! collect write heat, walk the heap, read memory for the hex view, scan
//! for pointers, put the user's marks into the stream, and copy memory
//! contents to keep at a mark.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use crate::rewind::rewind_dir;

mod carrier;
mod memory;
#[cfg(feature = "collect")]
mod serve;
mod view;

#[cfg(feature = "collect")]
pub use serve::{Served, serve};
pub use view::view;

/// How a viewer reaches serve.
#[derive(Clone, Copy)]
pub enum Reached<'a> {
    /// At the socket where it listens.
    At(&'a Path),
    /// By a command that starts `memlive serve --stdio`.
    By(&'a [OsString]),
}

/// Where `serve` listens unless told otherwise: the runtime directory of
/// the user memlive works for, which only that user can enter.
pub fn default_socket(pid: u32) -> PathBuf {
    rewind_dir().join(format!("memlive-{pid}.sock"))
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}
