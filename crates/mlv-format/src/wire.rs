//! The protocol between a collector and a viewer in two processes: `sudo
//! memlive serve PID` collects, with the privileges that needs, and `memlive
//! view SOCKET` shows, as the user. The collector sends the stream of events
//! the sequencer releases, as a recording would hold it; the viewer sends what
//! the collector must know or do for it: which range is on screen, whether
//! write heat is shown, walks of the heap, reads of memory for the hex view,
//! searches for contents, pointer scans, marks, and copies of memory contents to
//! keep at marks.
//!
//! Each frame is the length of its body (4 bytes, little-endian), then the
//! body in postcard, like the payloads of recordings. A connection starts
//! with [`Hello`] from the collector.

use std::io::{self, Read, Write};

use mlv_core::contents::CaptureRequest;
use mlv_core::pointers::{Pointers, Reachability};
use mlv_core::search::{Pattern, Step};
use mlv_core::{Event, Model, stored};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

/// Frames larger than this are refused: a batch of events is at most a few
/// MiB, and a heap walk of millions of chunks some tens.
const MAX_FRAME: u32 = 256 << 20;

/// The most blocks a leak scan through serve asks about
/// ([`Request::Reach`]), 32 MiB once decoded: more are refused from their
/// count, which comes before them, before any is decoded (see
/// [`read_request`]).
pub const MAX_REACH_BLOCKS: usize = 2 << 20;

/// Requests larger than this are refused (see [`read_request`]): the
/// largest a viewer makes is a leak scan of [`MAX_REACH_BLOCKS`] blocks,
/// at most 20 bytes each, with a few bytes before them.
pub const MAX_REQUEST: u32 = 20 * MAX_REACH_BLOCKS as u32 + 64;

/// Requests other than a leak scan larger than this are refused: on serve,
/// a mark's or a copy's label is at most 256 bytes. What a request's body
/// decodes to may be many times its size, an allocation for every empty
/// string of a byte, so that only the leak scan's, whose blocks are
/// bounded, may be large.
const SMALL_REQUEST: usize = 64 << 10;

/// The longest first frame a collector sends: a [`Hello`] of a few bytes, or
/// a sentence that says why it takes no viewer. Text read as a frame claims a
/// length above this, and so does a greeting with a single stray byte before
/// it (see [`read_greeting`]).
const MAX_GREETING: u32 = 1 << 10;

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
/// the model; version 15, in the model's account of the latest heap walk, the
/// blocks it found that it could not check against frees newer than it; version
/// 16, how a program ended beyond its status, a core dump and the out-of-memory
/// killer; version 17, whether a call stack was cut at the frames kept;
/// version 18, the model's call stacks with each name of their frames once;
/// version 19, events sent as recordings store them, each name of a stack
/// frame once a batch; version 20, each frame named by its source, the
/// functions at its address with their files and lines; version 21, the leak
/// scan at the program's exit, which the collector makes, as events and in the
/// model, and the heap's peak there; version 22, the search for contents of
/// memory; version 23, where events are missing from a damaged recording, as
/// events and in the model; version 24, the first viewer's go-ahead over a
/// socket too ([`go_ahead`]), and what a scan for pointers did not search.
/// New fields go into [`Process`], which comes after the version is
/// checked, not into [`Hello`], whose fields an older or newer viewer must
/// still decode to find the version.
pub const VERSION: u32 = 24;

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
    /// Events of process `pid`, in the form a recording's chunks store them
    /// (see [`crate::codec`]): each name of a stack frame once a batch.
    Events {
        pid: u32,
        #[serde(with = "crate::codec::batch")]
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
    Pointers(Result<Pointers, String>),
    Reach(Result<Reachability, String>),
    Found(Result<Step, String>),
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
    /// Look for contents in memory, from address `from` on: a step of a search,
    /// which says where the next goes on (see [`mlv_core::search`]).
    Search {
        id: u64,
        what: Pattern,
        from: u64,
        limit: u32,
    },
}

/// What a viewer sends first, once it has read the greeting and speaks the same
/// version. It is a request about no process and asks for nothing. The collector
/// starts a program, or attaches to one, only once its first viewer sent this: a
/// viewer that leaves at the greeting, being of another version, has then done
/// nothing to the program.
pub fn go_ahead() -> ToServer {
    ToServer::For { pid: 0, request: Request::Heat { writes: false, accesses: false } }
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
    // well over ten times. What it decodes into is held to the same.
    let mut raw = Vec::new();
    zstd::stream::read::Decoder::new(bytes)?.take(16 * MAX_FRAME as u64).read_to_end(&mut raw)?;
    crate::codec::decode_model(&raw, stored::NEWEST, 16 * MAX_FRAME as u64).map_err(|e| invalid(format_args!("{e:#}")))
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
    decode(&read_body(r, MAX_FRAME)?)
}

/// What the other end sent, which speaks the same version: its events are in
/// the newest form stored.
fn decode<T: DeserializeOwned>(body: &[u8]) -> io::Result<T> {
    stored::reading(stored::NEWEST, || postcard::from_bytes(body)).map_err(invalid)
}

/// Why there is no greeting (see [`read_greeting`]).
#[derive(Debug)]
pub enum NoGreeting {
    /// The connection closed or failed before anything came, or with a
    /// greeting cut short.
    Closed(io::Error),
    /// Something came that no collector sends: the start of it.
    NotServe(Vec<u8>),
}

impl NoGreeting {
    fn ended() -> NoGreeting {
        NoGreeting::Closed(io::ErrorKind::UnexpectedEof.into())
    }
}

/// Reads what a collector sends first, its [`ToViewer::Hello`], or a
/// [`ToViewer::Warning`] that says why it takes no viewer. What a command
/// writes to its standard output may begin with something else, such as what
/// the startup files of a shell print: that is given back, to be shown, rather
/// than taken for a frame's length.
pub fn read_greeting(r: &mut impl Read) -> Result<ToViewer, NoGreeting> {
    let mut came = Vec::new();
    if !read_up_to(r, 4, &mut came)? {
        return Err(if came.is_empty() { NoGreeting::ended() } else { NoGreeting::NotServe(came) });
    }
    let len = u32::from_le_bytes([came[0], came[1], came[2], came[3]]);
    if len > MAX_GREETING {
        return Err(NoGreeting::NotServe(came));
    }
    if !read_up_to(r, 4 + len as usize, &mut came)? {
        return Err(NoGreeting::ended());
    }
    match postcard::from_bytes(&came[4..]) {
        Ok(frame @ (ToViewer::Hello(_) | ToViewer::Warning { .. })) => Ok(frame),
        _ => Err(NoGreeting::NotServe(came)),
    }
}

/// Reads on until `came` holds `len` bytes; false if the connection closes
/// first.
fn read_up_to(r: &mut impl Read, len: usize, came: &mut Vec<u8>) -> Result<bool, NoGreeting> {
    r.by_ref().take((len - came.len()) as u64).read_to_end(came).map_err(NoGreeting::Closed)?;
    Ok(came.len() == len)
}

/// Reads a request of a viewer, refused before it is decoded if its frame is
/// larger than [`MAX_REQUEST`], or than [`SMALL_REQUEST`] for anything but a
/// leak scan: a request costs serve its frame and what that decodes to, and a
/// leak scan's blocks decode to about eight times their frame.
pub fn read_request(r: &mut impl Read) -> io::Result<ToServer> {
    let body = read_body(r, MAX_REQUEST)?;
    match leak_scan_blocks(&body) {
        Some(n) if n > MAX_REACH_BLOCKS as u64 => {
            return Err(invalid(format!("a leak scan of {n} blocks: at most {MAX_REACH_BLOCKS}")));
        }
        None if body.len() > SMALL_REQUEST => {
            return Err(invalid(format!("a request of {} bytes that is not a leak scan", body.len())));
        }
        _ => {}
    }
    decode(&body)
}

/// The body of a frame of at most `max` bytes, read from its length on.
fn read_body(r: &mut impl Read, max: u32) -> io::Result<Vec<u8>> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len)?;
    let len = u32::from_le_bytes(len);
    if len > max {
        return Err(invalid(format!("a frame of {len} bytes")));
    }
    let mut body = vec![0u8; len as usize];
    r.read_exact(&mut body)?;
    Ok(body)
}

/// How many blocks `body` asks about, if it is a leak scan's, read from
/// what it starts with, before anything is decoded: postcard's varints of
/// the variant `ToServer::For`, the pid, the variant `Request::Reach`, the
/// request's id, then the count of the blocks.
fn leak_scan_blocks(body: &[u8]) -> Option<u64> {
    let sample = ToServer::For { pid: 0, request: Request::Reach { id: 0, blocks: Vec::new() } };
    let sample = postcard::to_stdvec(&sample).ok()?;
    let sample = &mut sample.as_slice();
    let (outer, _pid, inner) = (varint(sample)?, varint(sample)?, varint(sample)?);
    let body = &mut &body[..];
    if varint(body)? != outer {
        return None;
    }
    varint(body)?; // The pid.
    if varint(body)? != inner {
        return None;
    }
    varint(body)?; // The request's id.
    varint(body)
}

/// The varint `bytes` start with, taken out of them: seven bits a byte,
/// the low ones first, every byte but the last with its top bit set.
fn varint(bytes: &mut &[u8]) -> Option<u64> {
    let mut value = 0u64;
    for (i, &b) in bytes.iter().enumerate().take(10) {
        value |= u64::from(b & 0x7f) << (7 * i);
        if b & 0x80 == 0 {
            *bytes = &bytes[i + 1..];
            return Some(value);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use mlv_core::{Body, Source};

    #[test]
    fn frames_round_trip_through_a_socket() {
        let (mut a, mut b) = std::os::unix::net::UnixStream::pair().unwrap();
        // A batch keeps its times, a late event's too, and its stacks' names.
        let names = |names: &[&str]| names.iter().map(|&n| n.into()).collect();
        let events = vec![
            Event::new(5, Source::Agent, Body::Alloc { addr: 0x1000, size: 32, stack: 3 }),
            Event::new(9, Source::Agent, Body::StackNames { id: 3, names: names(&["malloc", "load", "main"]) }),
            Event::new(7, Source::Agent, Body::StackNames { id: 5, names: names(&["load", "main"]) }),
        ];
        write_frame(&mut a, &ToViewer::Events { pid: 4, events: events.clone() }).unwrap();
        let read = ToServer::For { pid: 4, request: Request::Read { id: 7, addr: 0x2000, len: 64 } };
        write_frame(&mut a, &read).unwrap();
        assert_eq!(read_frame::<ToViewer>(&mut b).unwrap(), ToViewer::Events { pid: 4, events });
        assert_eq!(read_frame::<ToServer>(&mut b).unwrap(), read);
        drop(a);
        assert!(read_frame::<ToViewer>(&mut b).is_err(), "the other end closed");
    }

    /// A request larger than serve takes is refused before it is read or
    /// decoded: past [`MAX_REQUEST`], or past [`SMALL_REQUEST`] if it is not a
    /// leak scan, or a leak scan of more than [`MAX_REACH_BLOCKS`] blocks, from
    /// their count. The largest leak scan of [`MAX_REACH_BLOCKS`] blocks is
    /// taken.
    #[test]
    fn requests_larger_than_serve_takes_are_refused_before_they_are_decoded() {
        let refused = |frame: Vec<u8>| {
            let e = read_request(&mut frame.as_slice()).expect_err("taken");
            assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{e}");
            e.to_string()
        };
        // Its length alone, past the most a request may be.
        refused((MAX_REQUEST + 1).to_le_bytes().to_vec());
        // A mark of more than a small request, which decodes to as much.
        let label = "x".repeat(SMALL_REQUEST);
        let mark = Event::new(0, Source::Launcher, Body::Mark { label: label.into() });
        let mark = encode_frame(&ToServer::For { pid: 1, request: Request::Mark(mark) }).unwrap();
        assert!(refused(mark).contains("not a leak scan"));
        // A leak scan that says it has one block more than serve takes,
        // with fewer: refused from the count.
        let mut body =
            postcard::to_stdvec(&ToServer::For { pid: 1000, request: Request::Reach { id: 300, blocks: vec![] } })
                .unwrap();
        body.pop();
        body.extend(postcard::to_stdvec(&(MAX_REACH_BLOCKS as u64 + 1)).unwrap());
        body.resize(SMALL_REQUEST + 1, 0);
        let mut frame = (body.len() as u32).to_le_bytes().to_vec();
        frame.extend(body);
        let why = refused(frame);
        assert_eq!(why, format!("a leak scan of {} blocks: at most {MAX_REACH_BLOCKS}", MAX_REACH_BLOCKS + 1));
        // The largest the viewer sends is taken.
        let blocks = vec![(u64::MAX, u64::MAX); MAX_REACH_BLOCKS];
        let largest = ToServer::For { pid: u32::MAX, request: Request::Reach { id: u64::MAX, blocks } };
        let frame = encode_frame(&largest).unwrap();
        assert!(frame.len() - 4 <= MAX_REQUEST as usize, "{} bytes", frame.len());
        assert_eq!(read_request(&mut frame.as_slice()).unwrap(), largest);
    }

    /// A greeting is read whole and nothing after it. What is none is given
    /// back, whatever it starts with: text, a stray byte before a greeting, or
    /// a frame that is not sent first. Taken for a length, a stray line break
    /// would have the viewer wait for thousands of bytes that never come.
    #[test]
    fn what_is_no_greeting_is_given_back() {
        let hello = Hello { version: 99, monotonic_ns: 1 << 40, follows: false, processes: 1 };
        let greeting = encode_frame(&ToViewer::Hello(hello.clone())).unwrap();
        let mut sent = greeting.clone();
        sent.extend(b"more");
        let mut reader = sent.as_slice();
        assert!(matches!(read_greeting(&mut reader), Ok(ToViewer::Hello(h)) if h == hello));
        assert_eq!(reader, b"more");
        let refusal = ToViewer::Warning { pid: 0, text: "serve has 8 viewers already".into() };
        assert_eq!(read_greeting(&mut encode_frame(&refusal).unwrap().as_slice()).unwrap(), refusal);

        let given_back = |sent: &[u8]| match read_greeting(&mut &sent[..]) {
            Err(NoGreeting::NotServe(start)) => {
                assert!(!start.is_empty() && sent.starts_with(&start), "{start:?}");
            }
            other => panic!("{sent:?}: {other:?}"),
        };
        given_back(b"Welcome to the machine\n");
        given_back(b"ok");
        for stray in [&b"\n"[..], b"\0", b"\r\n", b"x\n\n"] {
            given_back(&[stray, &greeting].concat());
        }
        given_back(&encode_frame(&ToViewer::Events { pid: 1, events: Vec::new() }).unwrap());

        for cut in [0, greeting.len() - 1] {
            assert!(matches!(read_greeting(&mut &greeting[..cut]), Err(NoGreeting::Closed(_))), "{cut} bytes");
        }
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
