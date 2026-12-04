//! The protocol between a collector and a viewer in two processes: `sudo
//! mviewer serve PID` collects, with the privileges that needs, and `mviewer
//! view SOCKET` shows, as the user. The collector sends the stream of events
//! the sequencer releases, as a recording would hold it; the viewer sends what
//! the collector must know or do for it: which range is on screen, whether
//! write heat is shown, walks of the heap, reads of memory for the hex view,
//! pointer scans, marks, and copies of memory contents to keep at marks.
//!
//! Each frame is the length of its body (4 bytes, little-endian), then the
//! body in postcard, like the payloads of recordings. A connection starts
//! with [`Hello`] from the collector.

use std::io::{self, Read, Write};

use mv_core::contents::CaptureRequest;
use mv_core::pointers::{PointerHit, Reachability};
use mv_core::{Event, Model};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

/// Frames larger than this are refused: a batch of events is at most a few
/// MiB, and a heap walk of millions of chunks some tens.
const MAX_FRAME: u32 = 256 << 20;

/// The first frame from the collector.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello {
    /// The protocol's version: both ends must agree.
    pub version: u32,
    /// The collector's CLOCK_MONOTONIC when it sent this: on another
    /// machine the viewer's clock differs, and the present must be the
    /// collector's.
    pub monotonic_ns: u64,
    /// It follows the target's child processes (`serve -f`): the viewer
    /// may ask it to follow one ([`ToServer::Follow`]).
    pub follows: bool,
    /// How many processes it serves now: a [`Process`] frame for each
    /// comes next, the target first.
    pub processes: u32,
}

/// A process the collector serves: the target, or a child it follows.
/// Its stream comes in [`ToViewer::Events`] and [`ToViewer::Warning`]
/// frames that carry its pid.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Process {
    pub pid: u32,
    /// For a child process: the process that started it.
    pub parent: Option<u32>,
    pub name: String,
    pub cmdline: String,
    pub launched: bool,
    /// How residency and events are collected, for the header.
    pub residency: String,
    pub events: String,
    /// The architecture and page size of the collector's machine, for the
    /// header of the viewer's recording: a viewer on another machine, or a
    /// replay-only build of it on another system, has its own.
    pub arch: String,
    pub page_size: u64,
    /// What the collector can do for the viewer.
    pub memory: bool,
    pub walker: bool,
    pub pointers: bool,
    /// It can keep memory contents at marks (it may stop the program).
    pub capture: bool,
    /// The model so far, compressed ([`encode_model`]): what a viewer that
    /// connects after collection began starts from, or for a child
    /// followed from its fork, its parent's model at the fork and what it
    /// did since. Empty when nothing was collected yet.
    pub model: Vec<u8>,
    /// A child collected from its fork, which started as a copy of its
    /// parent.
    pub from_fork: bool,
}

/// Version 2 tells access heat apart from write heat; version 3 adds the
/// copy-on-write view; version 4, the target's child processes; version 5,
/// the programs the target executes; version 6, the call stacks of changes
/// to the address space; version 7, memory contents kept at marks, asked
/// for by the viewer and sent in the stream with their bytes; version 8,
/// several processes on one connection (`serve -f`) and viewers that
/// connect after collection began, which start from the collector's model;
/// version 9, the model's heap keeps the blocks an unmap took whose free has
/// not arrived yet; version 10, the lifetimes of each call stack's freed
/// blocks and its temporary allocations; version 11, frees with their call
/// stack and the heap's wrong frees; version 12, what a heap walk read of
/// glibc's records (arenas, bins, caches, malloc's parameters, what malloc_trim
/// would give back), in the walk and in the model; version 13, the collector's
/// architecture and page size in each process's description, for the header of
/// the viewer's recording; version 14, losses by kind, collectors' warnings and
/// failures and the collection method as events, and the ledger they make in
/// the model. New fields go into [`Process`], which comes after the version is
/// checked, not into [`Hello`], whose fields an older or newer viewer must
/// still decode to find the version.
pub const VERSION: u32 = 14;

/// From the collector to the viewer.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum ToViewer {
    Hello(Hello),
    /// A process served from now on: one of those [`Hello`] counted, or a
    /// child the viewer asked to follow.
    Process(Process),
    /// A child the viewer asked to follow cannot be, and why.
    NotFollowed {
        pid: u32,
        why: String,
    },
    Events {
        pid: u32,
        events: Vec<Event>,
    },
    Warning {
        pid: u32,
        text: String,
    },
    Reply {
        id: u64,
        reply: Reply,
    },
}

/// The answer to a request that has one.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Reply {
    Memory(Result<Vec<u8>, String>),
    Pointers(Result<Vec<PointerHit>, String>),
    Reach(Result<Reachability, String>),
}

/// From the viewer to the collector.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum ToServer {
    /// A request about one of the processes served.
    For { pid: u32, request: Request },
    /// Follow `child`, a child process of `parent` the viewer saw in its
    /// parent's stream, and serve it ([`ToViewer::Process`]), or say why
    /// not ([`ToViewer::NotFollowed`]).
    Follow { child: u32, parent: u32 },
    /// `child` is not followed: the viewer has no room for it.
    Decline(u32),
    /// The viewer no longer shows `child`, which ended: its stream can go.
    Unfollow(u32),
}

/// What the viewer asks of the collector of one process.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Request {
    /// The range on screen, scanned for residency most often.
    Focus {
        start: u64,
        end: u64,
    },
    /// Whether write heat and access heat are shown (and must be
    /// collected).
    Heat {
        writes: bool,
        accesses: bool,
    },
    /// Whether the copy-on-write view is shown (and pages in view must be
    /// scanned for sharing).
    Sharing(bool),
    /// Walk the heap.
    Walk,
    /// A mark the user set, to put into the stream.
    Mark(Event),
    /// Keep the contents of a range at a new mark: the mark and the copy come
    /// back in the stream.
    Capture(CaptureRequest),
    /// Read memory for the hex view.
    Read {
        id: u64,
        addr: u64,
        len: u32,
    },
    WhoPoints {
        id: u64,
        start: u64,
        end: u64,
        limit: u32,
    },
    Reach {
        id: u64,
        blocks: Vec<(u64, u64)>,
    },
}

/// A model for a [`Process`] frame: postcard, compressed with zstd, as
/// keyframes are in recordings but without their chunk.
pub fn encode_model(model: &Model) -> io::Result<Vec<u8>> {
    let raw = crate::codec::encode_model(model).map_err(invalid)?;
    zstd::bulk::compress(&raw, 1)
}

pub fn decode_model(bytes: &[u8]) -> io::Result<Model> {
    // The size limit only bounds what a corrupt frame could make it
    // allocate: a frame is at most [`MAX_FRAME`], and a model compresses
    // well over ten times.
    let mut raw = Vec::new();
    zstd::stream::read::Decoder::new(bytes)?.take(16 * MAX_FRAME as u64).read_to_end(&mut raw)?;
    crate::codec::decode_model(&raw).map_err(invalid)
}

fn invalid(e: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e.to_string())
}

pub fn write_frame<T: Serialize>(w: &mut impl Write, value: &T) -> io::Result<()> {
    w.write_all(&encode_frame(value)?)?;
    w.flush()
}

/// The frame [`write_frame`] writes, its length then its body, to be
/// written later as it is.
pub fn encode_frame<T: Serialize>(value: &T) -> io::Result<Vec<u8>> {
    let body = postcard::to_stdvec(value).map_err(invalid)?;
    // A viewer refuses a larger frame, and a length past 4 GiB would not
    // even fit: refuse to send it rather than leave the viewer to fail.
    if body.len() > MAX_FRAME as usize {
        return Err(invalid(format!("a frame of {} bytes is more than a viewer takes", body.len())));
    }
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&(body.len() as u32).to_le_bytes());
    frame.extend_from_slice(&body);
    Ok(frame)
}

pub fn read_frame<T: DeserializeOwned>(r: &mut impl Read) -> io::Result<T> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len)?;
    let len = u32::from_le_bytes(len);
    if len > MAX_FRAME {
        return Err(invalid(format!("a frame of {len} bytes")));
    }
    let mut body = vec![0u8; len as usize];
    r.read_exact(&mut body)?;
    postcard::from_bytes(&body).map_err(invalid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mv_core::{Body, Source};

    #[test]
    fn frames_round_trip_through_a_socket() {
        let (mut a, mut b) = std::os::unix::net::UnixStream::pair().unwrap();
        let events = vec![Event::new(5, Source::Agent, Body::Alloc { addr: 0x1000, size: 32, stack: 3 })];
        write_frame(&mut a, &ToViewer::Events { pid: 4, events: events.clone() }).unwrap();
        let read = ToServer::For { pid: 4, request: Request::Read { id: 7, addr: 0x2000, len: 64 } };
        write_frame(&mut a, &read).unwrap();
        assert_eq!(read_frame::<ToViewer>(&mut b).unwrap(), ToViewer::Events { pid: 4, events });
        assert_eq!(read_frame::<ToServer>(&mut b).unwrap(), read);
        drop(a);
        assert!(read_frame::<ToViewer>(&mut b).is_err(), "the other end closed");
    }

    #[test]
    fn a_model_survives_its_trip() {
        let mut m = Model::default();
        m.apply(Event::new(5, Source::Agent, Body::Alloc { addr: 0x1000, size: 32, stack: 3 }));
        let back = decode_model(&encode_model(&m).unwrap()).unwrap();
        assert_eq!(back.heap().total().live_bytes, 32);
        assert_eq!(back.events_applied(), 1);
    }
}
