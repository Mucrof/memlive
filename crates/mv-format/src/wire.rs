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

use mv_core::Event;
use mv_core::contents::CaptureRequest;
use mv_core::pointers::{PointerHit, Reachability};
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
    pub pid: u32,
    pub name: String,
    pub cmdline: String,
    pub launched: bool,
    /// How residency and events are collected, for the header.
    pub residency: String,
    pub events: String,
    /// The collector's CLOCK_MONOTONIC when it sent this: on another
    /// machine the viewer's clock differs, and the present must be the
    /// collector's.
    pub monotonic_ns: u64,
    /// What the collector can do for the viewer.
    pub memory: bool,
    pub walker: bool,
    pub pointers: bool,
    /// It can keep memory contents at marks (it may stop the program).
    pub capture: bool,
}

/// Version 2 tells access heat apart from write heat; version 3 adds the
/// copy-on-write view; version 4, the target's child processes; version 5,
/// the programs the target executes; version 6, the call stacks of changes
/// to the address space; version 7, memory contents kept at marks, asked
/// for by the viewer and sent in the stream with their bytes.
pub const VERSION: u32 = 7;

/// From the collector to the viewer.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum ToViewer {
    Hello(Hello),
    Events(Vec<Event>),
    Warning(String),
    Reply { id: u64, reply: Reply },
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

fn invalid(e: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e.to_string())
}

pub fn write_frame<T: Serialize>(w: &mut impl Write, value: &T) -> io::Result<()> {
    let body = postcard::to_stdvec(value).map_err(invalid)?;
    w.write_all(&(body.len() as u32).to_le_bytes())?;
    w.write_all(&body)?;
    w.flush()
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
        write_frame(&mut a, &ToViewer::Events(events.clone())).unwrap();
        write_frame(&mut a, &ToServer::Read { id: 7, addr: 0x2000, len: 64 }).unwrap();
        assert_eq!(read_frame::<ToViewer>(&mut b).unwrap(), ToViewer::Events(events));
        assert_eq!(read_frame::<ToServer>(&mut b).unwrap(), ToServer::Read { id: 7, addr: 0x2000, len: 64 });
        drop(a);
        assert!(read_frame::<ToViewer>(&mut b).is_err(), "the other end closed");
    }
}
