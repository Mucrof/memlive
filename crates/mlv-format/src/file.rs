//! The `.mlvr` file: layout, writer and reader.
//!
//! ```text
//! "MLVREC\0\0"   u32 version  u32 prefix length  prefix (lines of key=value)
//!                u32 header length  header (postcard)
//!                u32 CRC-32 of all before it
//! chunk*         48-byte chunk header + zstd payload: events, a keyframe,
//!                or the bytes of a capture of memory contents
//! index chunk    the list of all chunks (postcard), written on close
//! footer         u64 offset of the index chunk, "MLVINDEX"
//! ```
//!
//! Every chunk header starts with a magic number and carries a CRC-32 of
//! the version, itself and its payload, so a whole chunk is known wherever it
//! is found, and none is read in the form of another version. A
//! file whose writer crashed or was killed has no index and no footer. The
//! reader then finds the chunks by walking them from the start, past those that
//! are damaged (see `crate::damage`): what it lists says where events are
//! missing. The opening before the first chunk has a checksum too. Where that
//! is wrong, the reader takes from the opening what it can and says that it
//! can be wrong ([`Origin::doubtful`]): the chunks do not depend on it.
//!
//! A writer whose write fails, on a full disk or at the file size limit,
//! ends the file itself: after the last chunk written whole come a warning
//! of the recorder saying why it stopped, the index and the footer, in
//! disk space kept for them from the start (see `Room`).
//!
//! The prefix says who wrote the file ([`Origin`]) in a form that never
//! changes, so that every build reads it whatever the version; what comes
//! after it is read by builds of the same version and of later ones (see
//! [`OLDEST`]).

use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, Sender, SyncSender, channel, sync_channel};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use mlv_core::contents::Capture;
use mlv_core::{Body, Collector, Event, Gap, Model};
use serde::{Deserialize, Serialize};

use crate::biography::Touches;
use crate::codec;
use crate::damage::{self, Hole, Missing, Survey};
use crate::origin::{self, Origin};
use crate::output::{self, Existing};
use crate::redact::Redaction;

pub(crate) const FILE_MAGIC: &[u8; 8] = b"MLVREC\0\0";
pub(crate) const CHUNK_MAGIC: &[u8; 4] = b"MLVC";
pub(crate) const FOOTER_MAGIC: &[u8; 8] = b"MLVINDEX";
/// The format's version, in which recordings are written. Each version
/// added to the one before:
///
/// - 2: signed timestamp steps, and the model of the address space and its
///   threads.
/// - 3: the preload agent's events, heap tracing from a program's start, and
///   the tracer's cost.
/// - 4: heap walks, and what the model keeps of them.
/// - 5: the pools and marks programs report themselves, and access heat.
/// - 6: which recent frees found no block (the heap model pairs them with
///   allocations delivered late).
/// - 7: the copy-on-write view.
/// - 8: the target's child processes.
/// - 9: the parent of a child process followed with `-f`.
/// - 10: the heap kept page by page in keyframes.
/// - 11: costs estimated for uprobes.
/// - 12: the mappings a creation replaced, which a late mremap may still
///   move.
/// - 13: the programs the target executed.
/// - 14: the call stacks of changes to the address space, and which call
///   made each part of it.
/// - 15: memory contents captured at marks: their bytes in chunks of their
///   own, their descriptions in the stream and the model.
/// - 16: what a filtered recording kept, in its header.
/// - 17: blocks across pages and whole free pages, kept apart from the
///   heap's page records.
/// - 18: the blocks an unmap took whose free has not arrived yet.
/// - 19: a summary of the timeline and what each event chunk touched, at the
///   end.
/// - 20: how long the freed blocks of each call stack lived and how many
///   were temporary, and the last block each thread allocated.
/// - 21: frees that carry their call stack, and the wrong frees the heap
///   found.
/// - 22: what a heap walk read of glibc's records (each arena's top, memory
///   from the system and bins, the threads' caches, malloc's parameters,
///   what malloc_trim would give back), in walk events and, for the latest
///   walk, in the model.
/// - 23: the prefix every build reads, after the version: who wrote the file
///   (the tool, its commit), the machine's architecture and page size, and
///   how changes were collected.
/// - 24: losses by kind, collectors' warnings and failures, and the
///   collection method, as events, and the ledger they make in the model,
///   which keyframes carry.
/// - 25: in the model's account of the latest heap walk, the blocks it found
///   that it could not check against frees newer than it.
/// - 26: how the program ended beyond its status: whether it dumped core,
///   and whether the out-of-memory killer killed it.
/// - 27: magic numbers that begin with "MLV", for memlive, at the start, in
///   each chunk's header and in the footer. Earlier versions began with
///   "MV", for the program's former name, mviewer, and this build does not
///   recognize their files at all.
/// - 28: whether a call stack was cut, having gone deeper than the frames
///   kept, in its event and in the model.
/// - 29: keyframes that hold each name of the call stacks' frames once, the
///   stacks naming their frames by places among those names.
/// - 30: chunks of events that hold each name of a stack frame once too,
///   before their events.
/// - 31: each stack frame named by its source, the functions at its address
///   innermost first (those the compiler inlined there, then the frame's
///   own), each at its file and line; the strings, then the sources, held
///   once in keyframes and in chunks of events.
/// - 32: the leak scan at the program's exit, what it found or why there was
///   none, as events and in the model; and in the model's heap, the most
///   bytes live at once, what the process did itself since its fork, and what
///   the programs it ran before its last one left.
/// - 33: where events are missing from a recording that was damaged, as events
///   and in the model's ledger; and chunk checksums that cover the chunk's
///   header too.
/// - 34: in what the leak scan at the exit found, the blocks that the program
///   lost and what leaked with them; and a checksum of the opening, which is all
///   that comes before the first chunk.
/// - 35: below which size memlive was told to leave blocks out, as an event and
///   in the model's heap; and chunk checksums that cover the version.
///
/// The versions from [`OLDEST`] on are read. A build that cannot read a file
/// still reads its prefix, and its refusal names the build that wrote the
/// file.
pub const VERSION: u32 = 35;
/// The oldest version this build reads. The types stored say at each field
/// which version it came with, and are told which one they read (see
/// `mlv_core::stored`, which says how a stored type may change). From this
/// version on, a recording of each is kept that has one of everything
/// (`src/forms.rs`), and tests read it; nothing holds the types to the
/// versions before.
pub const OLDEST: u32 = 32;
/// The first version whose chunks' checksums cover their headers.
const HEADERS_CHECKED: u32 = 33;
/// The first version whose opening ends with a checksum of it.
const OPENING_CHECKED: u32 = 34;
/// The first version whose chunks' checksums cover the version.
const VERSION_CHECKED: u32 = 35;
pub(crate) const CHUNK_HEADER_LEN: u64 = 48;
/// Refuse chunks claiming to be larger than this: a damaged length field
/// must not make the reader allocate gigabytes.
const MAX_CHUNK_BYTES: u32 = 1 << 30;

/// Facts about the recorded session, stored at the start of the file.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Header {
    /// The version of the format the file is in. A writer writes [`VERSION`],
    /// whatever this says.
    pub version: u32,
    /// Who wrote the file, on which machine, and how changes were
    /// collected: stored apart, before the rest of the header, in the
    /// prefix every build reads.
    #[serde(skip)]
    pub origin: Origin,
    /// Wall-clock time at the start, in milliseconds since 1970.
    pub created_unix_ms: u64,
    /// The same instant on CLOCK_MONOTONIC, which all event timestamps use,
    /// so that event times can be converted to wall-clock times.
    pub monotonic_at_creation_ns: u64,
    /// Kernel and architecture of the machine that recorded.
    pub host: String,
    pub target_pid: u32,
    pub target_name: String,
    pub target_cmdline: String,
    pub launched: bool,
    /// How residency was collected, for example "PAGEMAP_SCAN".
    pub residency: String,
    /// For a child process followed with `-f`: the process that started
    /// it.
    pub parent_pid: Option<u32>,
    /// At the filtered level, which heap blocks the recording kept, in words;
    /// `None` when it kept every event.
    pub filter: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChunkKind {
    Events = 1,
    Keyframe = 2,
    Index = 3,
    /// The bytes of one capture of memory contents, kept apart so that
    /// replaying events never decodes them. Its time is the capture's, and its
    /// `first_index` the position of the capture's description in the stream of
    /// events.
    Contents = 4,
    /// The timeline of the whole recording, as its summarizer kept it: bytes
    /// that only the interface reads.
    Summary = 5,
    /// What each event chunk changed ([`Touches`]), for biographies: a list
    /// of (the chunk's offset, its touches), written at close.
    Touches = 6,
}

impl ChunkKind {
    fn from_u8(v: u8) -> Option<ChunkKind> {
        match v {
            1 => Some(ChunkKind::Events),
            2 => Some(ChunkKind::Keyframe),
            3 => Some(ChunkKind::Index),
            4 => Some(ChunkKind::Contents),
            5 => Some(ChunkKind::Summary),
            6 => Some(ChunkKind::Touches),
            _ => None,
        }
    }
}

/// Where a chunk is and what it covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkMeta {
    /// File offset of the chunk header.
    pub offset: u64,
    pub kind: ChunkKind,
    /// Index (in the whole recording) of the first event in the chunk; for a
    /// keyframe, the number of events its model has already applied.
    pub first_index: u64,
    /// Number of events (0 for keyframes).
    pub count: u32,
    /// Time of the first and last event (for a keyframe: of the last event
    /// it contains).
    pub t_first: u64,
    pub t_last: u64,
    pub raw_len: u32,
    pub comp_len: u32,
    /// The chunk's checksum: see [`ChunkMeta::checksum`].
    pub crc: u32,
}

impl ChunkMeta {
    /// A chunk at `offset` that holds no event and nothing yet.
    pub(crate) fn new(kind: ChunkKind, offset: u64) -> ChunkMeta {
        ChunkMeta { offset, kind, first_index: 0, count: 0, t_first: 0, t_last: 0, raw_len: 0, comp_len: 0, crc: 0 }
    }

    /// The CRC-32 of this chunk in a file of `version`: of the version, of the
    /// chunk's header up to the checksum, then of its `payload`. Before version 35 it
    /// was not of the version: where that is damaged into another one, no chunk may
    /// seem whole, or it would be read in the wrong form. Before version 33 it was of
    /// the payload alone, and a header damaged in a file without an index went
    /// unseen until the chunk was read.
    pub fn checksum(&self, version: u32, payload: &[u8]) -> u32 {
        let mut crc = crc32fast::Hasher::new();
        if version >= VERSION_CHECKED {
            crc.update(&version.to_le_bytes());
        }
        if version >= HEADERS_CHECKED {
            let header = self.encode_header();
            crc.update(&header[..header.len() - size_of::<u32>()]);
        }
        crc.update(payload);
        crc.finalize()
    }

    /// This chunk with the sizes and the checksum of its `payload`, which
    /// decompresses to `raw_len` bytes, as it is written.
    fn holding(self, payload: &[u8], raw_len: usize) -> ChunkMeta {
        let meta = ChunkMeta { raw_len: raw_len as u32, comp_len: payload.len() as u32, ..self };
        ChunkMeta { crc: meta.checksum(VERSION, payload), ..meta }
    }

    fn encode_header(&self) -> [u8; CHUNK_HEADER_LEN as usize] {
        let mut h = [0u8; CHUNK_HEADER_LEN as usize];
        h[0..4].copy_from_slice(CHUNK_MAGIC);
        h[4] = self.kind as u8;
        h[8..12].copy_from_slice(&self.count.to_le_bytes());
        h[12..20].copy_from_slice(&self.first_index.to_le_bytes());
        h[20..28].copy_from_slice(&self.t_first.to_le_bytes());
        h[28..36].copy_from_slice(&self.t_last.to_le_bytes());
        h[36..40].copy_from_slice(&self.raw_len.to_le_bytes());
        h[40..44].copy_from_slice(&self.comp_len.to_le_bytes());
        h[44..48].copy_from_slice(&self.crc.to_le_bytes());
        h
    }

    pub(crate) fn decode_header(offset: u64, h: &[u8; CHUNK_HEADER_LEN as usize]) -> Option<ChunkMeta> {
        if &h[0..4] != CHUNK_MAGIC {
            return None;
        }
        let u32_at = |i: usize| u32::from_le_bytes(h[i..i + 4].try_into().expect("4 bytes"));
        let u64_at = |i: usize| u64::from_le_bytes(h[i..i + 8].try_into().expect("8 bytes"));
        Some(ChunkMeta {
            offset,
            kind: ChunkKind::from_u8(h[4])?,
            count: u32_at(8),
            first_index: u64_at(12),
            t_first: u64_at(20),
            t_last: u64_at(28),
            raw_len: u32_at(36),
            comp_len: u32_at(40),
            crc: u32_at(44),
        })
    }

    /// File offset just after this chunk.
    pub fn end(&self) -> u64 {
        self.offset + CHUNK_HEADER_LEN + self.comp_len as u64
    }
}

/// The chunk list of a recording, shared between a writer and readers of
/// the same file while it is still being written (live rewind).
pub type SharedIndex = Arc<Mutex<Index>>;

/// The chunks written so far, and what each event chunk among them
/// touched, by its offset: shared by the writer and the readers of a
/// recording still being written.
#[derive(Clone, Debug, Default)]
pub struct Index {
    pub chunks: Vec<ChunkMeta>,
    pub touches: std::collections::HashMap<u64, Arc<Touches>>,
}

/// Keeps a summary of a recording while it is written, stored at its end
/// ([`ChunkKind::Summary`]). The format does not read it: whoever replays the
/// recording does (the interface's timeline).
pub trait Summarizer: Send {
    /// After `event` was applied to `model`.
    fn observe(&mut self, model: &Model, event: &Event);
    /// The summary, once every event was observed.
    fn finish(&mut self) -> Vec<u8>;
}

/// Makes a summarizer for a recording.
pub type SummarizerFactory = fn() -> Box<dyn Summarizer>;

#[derive(Clone, Copy, Debug)]
pub struct WriterConfig {
    /// Write keyframes at most this often (in recorded time), and only once
    /// the compressed events written since the last keyframe are at least as
    /// large as that keyframe. A keyframe exists to bound how much a seek has
    /// to replay; when few events arrive, replaying them is cheap, and a
    /// full copy of the model every few seconds would dominate the file (for
    /// a process with 20 000 mappings, 0.5 GiB per hour of an idle target).
    pub keyframe_every: Duration,
    /// Write a keyframe after this many events even if less time has
    /// passed, or after a quarter as many as the model holds heap blocks if
    /// that is more.
    pub keyframe_every_events: u64,
    /// Close an events chunk after this many events...
    pub chunk_events: usize,
    /// ...or once its oldest event has waited this long (wall time), so that
    /// live readers see recent events promptly.
    pub flush_every: Duration,
    /// Create the file only if nothing exists at its path yet, which also
    /// means never through a symbolic link. For a file whose name memlive
    /// chose in a directory another user can write: running as root, it
    /// must not be tricked into overwriting what such a link points to.
    pub exclusive: bool,
    /// Hand the file to this user and group as soon as it exists. Done on
    /// the open file, so that nothing put in its place can redirect it.
    pub owner: Option<(u32, u32)>,
    /// Keep no events, only a keyframe this often (recorded time) and one
    /// at the end: the "snapshots" recording level, for programs watched for
    /// hours or days. A replay then moves from one snapshot to the next.
    pub snapshots_every: Option<Duration>,
    /// For a [`crate::Recorder`]: forward only warnings and the program's
    /// exit, for a caller that shows no events (`memlive record`); the
    /// events are then recorded without a copy for the caller.
    pub forward_exit_only: bool,
    /// Keeps a summary of the recording, stored at its end: for recordings that
    /// are kept, not for a rewind buffer.
    pub summarizer: Option<SummarizerFactory>,
}

impl Default for WriterConfig {
    fn default() -> Self {
        WriterConfig {
            keyframe_every: Duration::from_secs(2),
            keyframe_every_events: 50_000,
            chunk_events: 4096,
            flush_every: Duration::from_millis(250),
            exclusive: false,
            owner: None,
            snapshots_every: None,
            forward_exit_only: false,
            summarizer: None,
        }
    }
}

/// Writes a recording. It applies every event to a model of its own, so
/// that it can write keyframes without depending on the interface, and
/// decides where keyframes go. Encoding, compressing and writing the chunks
/// happen in a thread of their own (`mlv-writer`), in the order they were
/// handed over: at millions of events a second, they took a third of the
/// time of the thread that records. A writer whose keyframes come from
/// outside encodes the events it is lent ([`Writer::push_ref`]) itself, as
/// they come, rather than copy them for that thread.
pub struct Writer {
    sink: Option<Sink>,
    index: SharedIndex,
    cfg: WriterConfig,
    model: Model,
    pending: Vec<Event>,
    /// Events lent while keyframes come from outside, encoded as they came
    /// (see [`Writer::push_ref`]). Those in `pending` were recorded after
    /// them.
    encoded: codec::EventEncoder,
    pending_since: Option<Instant>,
    written_events: u64,
    last_keyframe: Option<(u64, u64)>,
    /// Keyframes come from outside: the interface of a live session applies
    /// every event to its own model, so this one keeps none and asks it for
    /// keyframes instead.
    external: bool,
    /// The position a keyframe was asked for at, until it comes, and
    /// whether the request was handed out.
    asked: Option<u64>,
    told: bool,
    /// Heap blocks and frames of call stacks in the latest keyframe from
    /// outside, for the rule.
    external_blocks: u64,
    external_frames: u64,
    /// Captures of memory contents written, and the bytes they copied.
    captures: (u64, u64),
    /// Keeps the summary written at the end, if asked for.
    summary: Option<Box<dyn Summarizer>>,
    /// Each copy in flight holds another reference to this (see
    /// [`Writer::copying`]).
    copies: Arc<()>,
}

/// The thread that writes chunks, and what it reports.
struct Sink {
    jobs: SyncSender<Job>,
    thread: JoinHandle<()>,
    state: Arc<SinkState>,
}

/// Counters the writing thread keeps for the writer.
#[derive(Default)]
struct SinkState {
    /// Bytes written to the file so far.
    pos: AtomicU64,
    /// Bytes of chunks given back so far.
    forgotten: AtomicU64,
    bytes_raw: AtomicU64,
    /// Compressed size of the last keyframe, and of the events since.
    last_keyframe_bytes: AtomicU64,
    event_bytes_since_keyframe: AtomicU64,
    /// Writing failed, and the file was ended: how is in `stopped`, set
    /// before this.
    failed: AtomicBool,
    stopped: Mutex<Option<Stopped>>,
}

impl SinkState {
    fn check(&self) -> Result<()> {
        if !self.failed.load(Ordering::Acquire) {
            return Ok(());
        }
        let stopped = self.stopped.lock().ok().and_then(|s| s.clone()).unwrap_or_default();
        Err(stopped.into())
    }
}

/// A recording that stopped early because writing it failed: what failed,
/// and what the file holds. The writer ends the file after the last chunk
/// it wrote whole, with a warning of the recorder saying why, so that it
/// opens as any finished recording does.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Stopped {
    /// What failed, as the system said it.
    pub why: String,
    /// The position the file's events end at: it holds the first so many
    /// (at the snapshots level, those its last snapshot applied).
    pub events: u64,
    /// The events recorded after those, which it does not hold: the
    /// recorder counts them until the session ends ([`Recorder`]); the
    /// writer leaves 0.
    ///
    /// [`Recorder`]: crate::Recorder
    pub after: u64,
    /// Whether the file ends properly, with its index. If writing the end
    /// failed too, the file ends after its last whole chunk, and opening it
    /// recovers what it holds.
    pub ended: bool,
}

impl std::fmt::Display for Stopped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "writing the recording failed: {}", self.why)
    }
}

impl std::error::Error for Stopped {}

/// Work for the writing thread, done in order.
enum Job {
    Events {
        events: Vec<Event>,
        first_index: u64,
    },
    /// Events encoded as they were recorded (see [`Writer::push_ref`]).
    Encoded {
        chunk: codec::EncodedEvents,
        first_index: u64,
    },
    Keyframe {
        raw: Vec<u8>,
        applied: u64,
        ts: u64,
    },
    Contents {
        capture: Arc<Capture>,
        ts: u64,
        first_index: u64,
    },
    /// Reply once everything handed over before is written.
    Sync(Sender<()>),
    Forget {
        keep: u64,
        reply: Sender<Result<Option<u64>>>,
    },
    /// See [`Writer::forget_before`].
    ForgetBefore {
        ts: u64,
        reply: Sender<Result<Option<u64>>>,
    },
    Copy(CopyJob),
    /// The summary of the recording, written as a chunk of its own.
    Summary(Vec<u8>),
    Finish(Sender<Result<()>>),
}

/// A copy to make of what the recording keeps (see
/// [`Writer::start_save_copy`] and [`Writer::start_save_since`]).
struct CopyJob {
    path: PathBuf,
    /// If something is at `path` already: refused, or, with a number, the
    /// copy goes to the first name from this number on that is free (see
    /// [`output::create_free`]).
    number: Option<u32>,
    /// The first time it must hold, or `None` for all that is kept.
    since: Option<u64>,
    owner: Option<(u32, u32)>,
    reply: Sender<Result<SavedCopy>>,
    /// Dropped once the copy is written or given up (see
    /// [`Writer::copying`]).
    in_flight: Arc<()>,
}

/// The writing thread's side: the file and where it stands.
struct Out {
    /// Written at given offsets: after a failed write, the end goes where
    /// the last whole chunk ends, over what that write left.
    file: File,
    /// Where the first chunk starts: the file's header ends there.
    header_len: u64,
    /// Where the last chunk written whole ends.
    pos: u64,
    index: SharedIndex,
    /// Where the chunks still kept start, after [`Writer::forget_oldest`]
    /// gave back the space of those before.
    kept_from: u64,
    forgotten: u64,
    bytes_raw: u64,
    state: Arc<SinkState>,
    room: Room,
    /// Whether the recording holds events, not only snapshots: one that
    /// stops early then ends with a warning saying why.
    events: bool,
    /// The position the events written end at, and the latest time
    /// written: where and when such a warning goes.
    events_end: u64,
    latest_ns: u64,
    /// Encodes the events of each chunk; its room is kept from chunk to
    /// chunk.
    encoder: codec::EventEncoder,
    /// Copies of what the recording keeps, each written in a thread of its
    /// own ([`Writer::start_save_copy`]). A copy reads the kept part as it
    /// was when the copy started: its space is given back only once the
    /// copy is written.
    copies: Vec<JoinHandle<()>>,
}

impl Out {
    fn run(mut self, jobs: Receiver<Job>) {
        for job in jobs {
            let failed = self.state.failed.load(Ordering::Acquire);
            // The time of the first event a failed job loses, if it holds
            // events or the bytes their description stands for.
            let mut lost_from = None;
            let result = match job {
                Job::Events { .. } | Job::Encoded { .. } | Job::Keyframe { .. } | Job::Contents { .. } if failed => {
                    Ok(())
                }
                Job::Events { events, first_index } => {
                    lost_from = events.first().map(|e| e.ts_ns);
                    self.write_events(&events, first_index)
                }
                Job::Encoded { chunk, first_index } => {
                    lost_from = Some(chunk.t_first);
                    self.write_encoded(chunk, first_index)
                }
                Job::Keyframe { raw, applied, ts } => self.write_keyframe(&raw, applied, ts),
                Job::Contents { capture, ts, first_index } => {
                    lost_from = Some(ts);
                    self.write_contents(&capture, ts, first_index)
                }
                Job::Summary(_) if failed => Ok(()),
                Job::Summary(raw) => self.write_summary(&raw),
                Job::Sync(reply) => {
                    let _ = reply.send(());
                    Ok(())
                }
                Job::Forget { keep, reply } => {
                    let _ =
                        reply.send(if failed { self.state.check().map(|_| None) } else { self.forget_oldest(keep) });
                    Ok(())
                }
                Job::ForgetBefore { ts, reply } => {
                    let _ = reply.send(if failed { self.state.check().map(|_| None) } else { self.forget_before(ts) });
                    Ok(())
                }
                Job::Copy(copy) => {
                    if failed {
                        let why =
                            self.state.check().err().unwrap_or_else(|| anyhow::anyhow!("writing the recording failed"));
                        let _ = copy.reply.send(Err(why));
                    } else {
                        self.start_copy(copy);
                    }
                    Ok(())
                }
                Job::Finish(reply) => {
                    // memlive may exit once the recording is finished: a
                    // copy cut short then would be left half written.
                    self.wait_for_copies();
                    let _ = reply.send(if failed { self.state.check() } else { self.finish() });
                    return;
                }
            };
            if let Err(e) = result {
                self.stop(&e, lost_from);
            }
        }
        self.wait_for_copies();
    }

    /// Writing failed with `error`: ends the file after its last whole
    /// chunk, with a warning of the recorder at `lost_from` or the latest
    /// time written, whichever is later, and tells the writer.
    fn stop(&mut self, error: &anyhow::Error, lost_from: Option<u64>) {
        let mut why = format!("{error:#}");
        if why.len() > WHY_MAX {
            let mut cut = WHY_MAX;
            while !why.is_char_boundary(cut) {
                cut -= 1;
            }
            why.truncate(cut);
        }
        let mut stopped = Stopped { why, events: self.events_end, after: 0, ended: false };
        // The words of the warning the recorder shows the live session.
        let warning = format!("recording stopped: {stopped}");
        let ts = lost_from.unwrap_or(0).max(self.latest_ns);
        stopped.ended = self.end(Some((ts, warning))).is_ok();
        if let Ok(mut s) = self.state.stopped.lock() {
            *s = Some(stopped);
        }
        self.state.failed.store(true, Ordering::Release);
    }

    fn write_chunk(&mut self, meta: ChunkMeta, raw: &[u8], touched: u64) -> Result<()> {
        // A reader refuses a larger chunk as damaged: fail here, loudly,
        // rather than write a recording that cannot be read past it.
        if raw.len() > MAX_CHUNK_BYTES as usize {
            bail!("a chunk of {} is more than a recording can hold", mlv_core::units::format_size(raw.len() as u64));
        }
        let compressed = codec::compress(raw)?;
        let meta = ChunkMeta { offset: self.pos, ..meta }.holding(&compressed, raw.len());
        // The chunk is written only where it and the end after it fit.
        let entry = serialized_len(&meta);
        self.room.take(&self.file, meta.end() + self.room.end_len(entry, touched))?;
        self.file.write_all_at(&meta.encode_header(), self.pos)?;
        self.file.write_all_at(&compressed, self.pos + CHUNK_HEADER_LEN)?;
        self.room.index += entry;
        self.room.touches += touched;
        self.pos = meta.end();
        self.bytes_raw += raw.len() as u64;
        self.state.pos.store(self.pos, Ordering::Release);
        self.state.bytes_raw.store(self.bytes_raw, Ordering::Relaxed);
        match meta.kind {
            ChunkKind::Events => self.events_end = self.events_end.max(meta.first_index + u64::from(meta.count)),
            ChunkKind::Keyframe => self.events_end = self.events_end.max(meta.first_index),
            _ => {}
        }
        self.latest_ns = self.latest_ns.max(meta.t_last);
        if let Ok(mut idx) = self.index.lock() {
            idx.chunks.push(meta);
        }
        Ok(())
    }

    fn write_events(&mut self, events: &[Event], first_index: u64) -> Result<()> {
        let chunk = self.encoder.encode(events)?;
        self.write_encoded(chunk, first_index)
    }

    fn write_encoded(&mut self, chunk: codec::EncodedEvents, first_index: u64) -> Result<()> {
        let codec::EncodedEvents { raw, count, t_first, t_last, touches } = chunk;
        let meta = ChunkMeta { first_index, count, t_first, t_last, ..ChunkMeta::new(ChunkKind::Events, 0) };
        let before = self.pos;
        // What the chunk touched, for biographies: known to readers as soon
        // as the chunk is, and its entry at the end kept room for.
        let touches = Arc::new(touches);
        let touched = serialized_len(&(before, &*touches));
        if let Ok(mut idx) = self.index.lock() {
            idx.touches.insert(before, touches);
        }
        if let Err(e) = self.write_chunk(meta, &raw, touched) {
            if let Ok(mut idx) = self.index.lock() {
                idx.touches.remove(&before);
            }
            return Err(e);
        }
        self.state.event_bytes_since_keyframe.fetch_add(self.pos - before, Ordering::Relaxed);
        Ok(())
    }

    fn write_summary(&mut self, raw: &[u8]) -> Result<()> {
        self.write_chunk(ChunkMeta::new(ChunkKind::Summary, 0), raw, 0)
    }

    fn write_keyframe(&mut self, raw: &[u8], applied: u64, ts: u64) -> Result<()> {
        let meta =
            ChunkMeta { first_index: applied, t_first: ts, t_last: ts, ..ChunkMeta::new(ChunkKind::Keyframe, 0) };
        let before = self.pos;
        self.write_chunk(meta, raw, 0)?;
        self.state.last_keyframe_bytes.store(self.pos - before, Ordering::Relaxed);
        self.state.event_bytes_since_keyframe.store(0, Ordering::Relaxed);
        Ok(())
    }

    /// The bytes of a capture, encoded here rather than by the thread that
    /// records: a capture holds up to 64 MiB.
    fn write_contents(&mut self, capture: &Capture, ts: u64, first_index: u64) -> Result<()> {
        let raw = codec::encode_capture(capture)?;
        let meta = ChunkMeta { first_index, t_first: ts, t_last: ts, ..ChunkMeta::new(ChunkKind::Contents, 0) };
        self.write_chunk(meta, &raw, 0)
    }

    /// See [`Writer::forget_oldest`].
    fn forget_oldest(&mut self, keep: u64) -> Result<Option<u64>> {
        let at_least = self.pos.saturating_sub(keep);
        let cut = {
            let index = self.index.lock().map_err(|_| anyhow::anyhow!("the index lock is poisoned"))?;
            index.chunks.iter().find(|c| c.kind == ChunkKind::Keyframe && c.offset >= at_least).copied()
        };
        match cut {
            Some(k) => self.forget_to(k),
            None => Ok(None),
        }
    }

    /// See [`Writer::forget_before`].
    fn forget_before(&mut self, ts: u64) -> Result<Option<u64>> {
        let cut = {
            let index = self.index.lock().map_err(|_| anyhow::anyhow!("the index lock is poisoned"))?;
            keyframe_before(&index, ts)
        };
        match cut {
            Some(k) => self.forget_to(k),
            None => Ok(None),
        }
    }

    /// Gives back the space of every chunk before the keyframe `cut`, which
    /// is where what is kept starts from then on; returns its time, or
    /// `None` when it is kept from there already.
    fn forget_to(&mut self, cut: ChunkMeta) -> Result<Option<u64>> {
        if cut.offset <= self.kept_from {
            return Ok(None);
        }
        // A copy in flight reads what this gives back: a hole punched under
        // it would leave zeros in the copy.
        self.wait_for_copies();
        // The chunks before the cut, in write order, so by offset.
        let taken = {
            let mut index = self.index.lock().map_err(|_| anyhow::anyhow!("the index lock is poisoned"))?;
            let first = index.chunks.partition_point(|c| c.offset < cut.offset);
            let taken: Vec<ChunkMeta> = index.chunks.drain(..first).collect();
            let touches: Vec<_> =
                taken.iter().filter_map(|c| index.touches.remove(&c.offset).map(|t| (c.offset, t))).collect();
            (taken, touches)
        };
        let len = cut.offset - self.kept_from;
        if let Err(e) = punch_hole(&self.file, self.kept_from, len) {
            // Their bytes are still there: readers may go back to them.
            if let Ok(mut index) = self.index.lock() {
                let (chunks, touches) = taken;
                index.chunks.splice(0..0, chunks);
                index.touches.extend(touches);
            }
            return Err(e).context("cannot give back the oldest part of the recording");
        }
        // Their entries leave the end, and the room it needs.
        let (chunks, touches) = taken;
        self.room.index = self.room.index.saturating_sub(chunks.iter().map(serialized_len).sum());
        self.room.touches =
            self.room.touches.saturating_sub(touches.iter().map(|(o, t)| serialized_len(&(*o, &**t))).sum());
        self.forgotten += len;
        self.state.forgotten.store(self.forgotten, Ordering::Release);
        self.kept_from = cut.offset;
        Ok(Some(cut.t_last))
    }

    /// See [`Writer::start_save_copy`]: the copy is written in a thread of
    /// its own, which sends its `reply` the outcome.
    fn start_copy(&mut self, copy: CopyJob) {
        self.copies.retain(|c| !c.is_finished());
        let CopyJob { path, number, since, owner, reply, in_flight } = copy;
        let part = match self.kept_part(since) {
            Ok(part) => part,
            Err(e) => {
                let _ = reply.send(Err(e));
                return;
            }
        };
        let told = reply.clone();
        let copy = std::thread::Builder::new().name("mlv-copy".into()).spawn(move || {
            let _ = reply.send(part.write(&path, number, owner));
            drop(in_flight);
        });
        match copy {
            Ok(copy) => self.copies.push(copy),
            Err(e) => {
                let _ =
                    told.send(Err(anyhow::Error::new(e).context("cannot start the thread that copies the recording")));
            }
        }
    }

    /// Waits until every copy in flight is written.
    fn wait_for_copies(&mut self) {
        for copy in self.copies.drain(..) {
            let _ = copy.join();
        }
    }

    /// What the recording keeps now, to copy (see [`KeptPart`]): all of it,
    /// or from the latest keyframe at or before `since`.
    fn kept_part(&self, since: Option<u64>) -> Result<KeptPart> {
        let (start, chunks, touches) = {
            let index = self.index.lock().map_err(|_| anyhow::anyhow!("the index lock is poisoned"))?;
            let keyframe = since.and_then(|ts| keyframe_before(&index, ts));
            let start = keyframe.map_or(self.kept_from, |k| k.offset.max(self.kept_from));
            let chunks: Vec<ChunkMeta> = index.chunks.iter().filter(|c| c.offset >= start).copied().collect();
            let mut touches: Vec<(u64, Touches)> =
                index.touches.iter().filter(|&(&o, _)| o >= start).map(|(&o, t)| (o, (**t).clone())).collect();
            touches.sort_unstable_by_key(|(o, _)| *o);
            (start, chunks, touches)
        };
        let file = self.file.try_clone().context("cannot open the recording to copy it")?;
        Ok(KeptPart { file, header_len: self.header_len, start, end: self.pos, chunks, touches })
    }

    /// Ends the recording as it should: what each event chunk touched, the
    /// index and the footer. If that fails, the recording stops there.
    fn finish(&mut self) -> Result<()> {
        if let Err(e) = self.end(None) {
            let stopped = Stopped { why: format!("{e:#}"), events: self.events_end, after: 0, ended: false };
            if let Ok(mut s) = self.state.stopped.lock() {
                *s = Some(stopped);
            }
            self.state.failed.store(true, Ordering::Release);
            return self.state.check();
        }
        Ok(())
    }

    /// Writes the end of the recording where its last whole chunk ends:
    /// with `stopped`, the time and words of a warning of the recorder
    /// saying why it stopped early, in a chunk of events; then what each
    /// event chunk touched, the index and the footer. The file is then cut
    /// where the end ends, which drops what a failed write left after the
    /// last whole chunk and gives back the room kept beyond. If the end
    /// cannot be written, the file is cut after its last whole chunk, and
    /// opening it recovers them all.
    fn end(&mut self, stopped: Option<(u64, String)>) -> Result<()> {
        let result = self.write_end(stopped);
        if result.is_err() {
            let _ = self.file.set_len(self.pos);
        }
        result
    }

    fn write_end(&mut self, stopped: Option<(u64, String)>) -> Result<()> {
        let (mut chunks, touches) = self
            .index
            .lock()
            .map(|i| {
                let mut t: Vec<(u64, Touches)> = i.touches.iter().map(|(&o, t)| (o, (**t).clone())).collect();
                t.sort_unstable_by_key(|(o, _)| *o);
                (i.chunks.clone(), t)
            })
            .unwrap_or_default();
        let mut bytes = Vec::new();
        let mut at = self.pos;
        // At the snapshots level, a chunk of events would make the replay
        // take the recording for one of events.
        if let Some((ts, text)) = stopped
            && self.events
        {
            let raw = codec::encode_events(&[Event::warning(ts, Collector::Recorder, text)], ts)?;
            let compressed = codec::compress(&raw)?;
            let meta = ChunkMeta {
                first_index: self.events_end,
                count: 1,
                t_first: ts,
                t_last: ts,
                ..ChunkMeta::new(ChunkKind::Events, at)
            }
            .holding(&compressed, raw.len());
            bytes.extend_from_slice(&meta.encode_header());
            bytes.extend_from_slice(&compressed);
            chunks.push(meta);
            at = meta.end();
        }
        let end = write_tail(&mut bytes, at, chunks, &touches)?;
        self.file.write_all_at(&bytes, self.pos)?;
        self.file.set_len(end)?;
        Ok(())
    }
}

/// The most bytes of what failed that a recording that stopped early keeps
/// in its warning: the room for that warning is kept from the start.
const WHY_MAX: usize = 512;

/// How far beyond what the next chunk needs room is taken at once: one
/// `fallocate` per MiB written rather than one per chunk, which costs 15 µs
/// a chunk on ext4 on the development machine. A recording killed before
/// its end keeps up to that much more on the disk than its size says, with
/// the room for its end.
const AHEAD: u64 = 1 << 20;

/// Room on the disk kept for the end of a recording, so that a full disk
/// still leaves it room to end.
///
/// # How
///
/// The end (a warning when writing failed, what each event chunk touched,
/// the index and the footer) is written only at the close, when a full disk
/// would leave it no room. So before each chunk is written, the disk space
/// of that chunk and of the end after it is taken with
/// `fallocate(FALLOC_FL_KEEP_SIZE)`, which allocates past the file's end
/// without changing its size. A chunk that does not fit is not written:
/// the end goes where it would have gone, over space already taken. Once
/// the end is written, the file is cut where it ends (`ftruncate` to its own
/// size), which gives back the rest.
///
/// # Where
///
/// - tmpfs, ext4, XFS, btrfs and vfat keep such room, across closing and
///   opening the file again, and a full disk lets it be written; ext2 and
///   exfat refuse it (EOPNOTSUPP). There no room is kept, and the end is
///   written only if the disk still has room for it.
/// - btrfs stores a file of a few hundred bytes, a recording before its
///   first chunks, in its metadata, and writing past that needs new space:
///   a disk already full then leaves such a recording without its end.
/// - The file size limit (`RLIMIT_FSIZE`, `ulimit -f`) is checked here,
///   before each chunk: a write past it fails, and asking tmpfs to keep room
///   past it raises SIGXFSZ, which ends the process.
struct Room {
    /// The file's disk space is taken up to here: what was written, and the
    /// room kept beyond.
    taken: u64,
    /// Whether the file system keeps room past a file's end: false once it
    /// refused.
    keeps: bool,
    /// The raw bytes of the index's entries, and of the entries saying what
    /// each event chunk touched, for the chunks written.
    index: u64,
    touches: u64,
    /// The most a chunk of the warning that ends a recording stopped early
    /// takes, at the snapshots level none.
    stopped: u64,
}

impl Room {
    fn new(taken: u64, events: bool) -> Room {
        let stopped = if events {
            let why = Stopped { why: "x".repeat(WHY_MAX), ..Stopped::default() };
            let warning = Event::warning(u64::MAX, Collector::Recorder, format!("recording stopped: {why}"));
            let raw = codec::encode_events(&[warning], u64::MAX).map_or(4096, |r| r.len() as u64);
            CHUNK_HEADER_LEN + compressed_len_max(raw)
        } else {
            0
        };
        Room { taken, keeps: true, index: 0, touches: 0, stopped }
    }

    /// The most bytes the end takes, with entries of `index` and `touches`
    /// bytes more.
    fn end_len(&self, index: u64, touches: u64) -> u64 {
        // A list's length takes at most 10 bytes. The index lists the
        // chunks of the end too: the warning and the touches.
        let chunk = |raw: u64| CHUNK_HEADER_LEN + compressed_len_max(raw);
        let index = 10 + self.index + index + 2 * serialized_len(&CHUNK_META_MAX);
        self.stopped + chunk(10 + self.touches + touches) + chunk(index) + FOOTER_LEN
    }

    /// Makes the file's disk space reach `to`, or says why it cannot: the
    /// disk is full, or the file would pass its size limit.
    fn take(&mut self, file: &File, to: u64) -> std::io::Result<()> {
        let limit = file_size_limit();
        if let Some(limit) = limit
            && to > limit
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::FileTooLarge,
                format!(
                    "the file would be larger than {}, the limit for this process (RLIMIT_FSIZE, set with ulimit -f)",
                    mlv_core::units::format_size(limit)
                ),
            ));
        }
        if !self.keeps || to <= self.taken {
            return Ok(());
        }
        // Ahead when the disk has room, else just what is needed.
        for want in [to.saturating_add(AHEAD).min(limit.unwrap_or(u64::MAX)), to] {
            loop {
                match keep_room(file, self.taken, want - self.taken) {
                    Ok(()) => {
                        self.taken = want;
                        return Ok(());
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) if is_full(&e) && want == to => return Err(e),
                    Err(e) if is_full(&e) => break,
                    // Not kept on this file system: written as if it were.
                    Err(_) => {
                        self.keeps = false;
                        return Ok(());
                    }
                }
            }
        }
        Ok(())
    }
}

/// The largest index entry: every number at its longest.
const CHUNK_META_MAX: ChunkMeta = ChunkMeta {
    offset: u64::MAX,
    kind: ChunkKind::Touches,
    first_index: u64::MAX,
    count: u32::MAX,
    t_first: u64::MAX,
    t_last: u64::MAX,
    raw_len: u32::MAX,
    comp_len: u32::MAX,
    crc: u32::MAX,
};

pub(crate) const FOOTER_LEN: u64 = 16;

/// The bytes `value` takes encoded (postcard).
fn serialized_len<T: Serialize + ?Sized>(value: &T) -> u64 {
    postcard::serialize_with_flavor::<T, postcard::ser_flavors::Size, usize>(value, Default::default())
        .map_or(0, |n| n as u64)
}

/// The most bytes `raw` bytes take compressed.
fn compressed_len_max(raw: u64) -> u64 {
    zstd::zstd_safe::compress_bound(raw as usize) as u64
}

/// Whether `e` says that the file cannot grow: the disk or the quota is
/// full, or the file would pass the largest the system allows.
fn is_full(e: &std::io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::ENOSPC | libc::EDQUOT | libc::EFBIG))
}

/// The largest file this process may write (`RLIMIT_FSIZE`), if it has a
/// limit.
fn file_size_limit() -> Option<u64> {
    let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: getrlimit writes into `limit`, which is valid and writable.
    let read = unsafe { libc::getrlimit(libc::RLIMIT_FSIZE, &mut limit) } == 0;
    (read && limit.rlim_cur != libc::RLIM_INFINITY).then_some(limit.rlim_cur)
}

/// Allocates the disk space of `[offset, offset + len)` of `file`, past
/// its end, without changing its size.
#[cfg(target_os = "linux")]
fn keep_room(file: &File, offset: u64, len: u64) -> std::io::Result<()> {
    let fd = std::os::fd::AsRawFd::as_raw_fd(file);
    // SAFETY: fallocate on our own open file; it only allocates.
    let status = unsafe { libc::fallocate(fd, libc::FALLOC_FL_KEEP_SIZE, offset as libc::off_t, len as libc::off_t) };
    if status == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
}

#[cfg(not(target_os = "linux"))]
fn keep_room(_file: &File, _offset: u64, _len: u64) -> std::io::Result<()> {
    Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
}

/// Chunks handed to the writing thread and not written yet, at most: the
/// writer waits beyond, so that a slow disk slows down recording rather
/// than fills memory.
const SINK_DEPTH: usize = 4;

impl Writer {
    /// Creates `path` (readable and writable by the owner only: a recording
    /// describes another process and may become sensitive once memory
    /// contents can be captured). Never through a symbolic link, and a
    /// file that exists is replaced only if it is a regular file of the
    /// owner's with one name, unless `cfg.exclusive` refuses it (see
    /// [`output::open`]). Readable too, for a copy of what it keeps
    /// (`start_save_copy`). Room for the end of the recording is kept on the disk
    /// from the start, so that a write that fails later still leaves the
    /// file ending properly (see `Room`).
    pub fn create(path: &Path, header: &Header, cfg: WriterConfig) -> Result<Writer> {
        let existing = if cfg.exclusive { Existing::Refuse } else { Existing::Replace };
        let mut file = output::open(path, existing, cfg.owner)?;
        let start = opening(header)?;
        file.write_all(&start)?;
        let pos = start.len() as u64;
        let index: SharedIndex = Arc::new(Mutex::new(Index::default()));
        let state = Arc::new(SinkState { pos: AtomicU64::new(pos), ..SinkState::default() });
        let events = cfg.snapshots_every.is_none();
        let mut room = Room::new(pos, events);
        // A disk without room for the end of an empty recording takes no
        // recording.
        room.take(&file, pos + room.end_len(0, 0))?;
        let out = Out {
            file,
            header_len: pos,
            pos,
            index: index.clone(),
            kept_from: pos,
            forgotten: 0,
            bytes_raw: 0,
            state: state.clone(),
            room,
            events,
            events_end: 0,
            latest_ns: 0,
            encoder: codec::EventEncoder::default(),
            copies: Vec::new(),
        };
        let (jobs, rx) = sync_channel(SINK_DEPTH);
        let thread = std::thread::Builder::new()
            .name("mlv-writer".into())
            .spawn(move || out.run(rx))
            .context("cannot start the thread that writes the recording")?;
        Ok(Writer {
            sink: Some(Sink { jobs, thread, state }),
            index,
            cfg,
            model: Model::default(),
            pending: Vec::new(),
            encoded: codec::EventEncoder::default(),
            pending_since: None,
            written_events: 0,
            last_keyframe: None,
            external: false,
            asked: None,
            told: false,
            external_blocks: 0,
            external_frames: 0,
            captures: (0, 0),
            summary: cfg.summarizer.map(|make| make()),
            copies: Arc::new(()),
        })
    }

    pub fn index(&self) -> SharedIndex {
        self.index.clone()
    }

    /// Starts the recording from `model` rather than from an empty one: a
    /// forked child starts with its parent's memory. The model is the first
    /// keyframe, at its latest time, so that a replay of the child starts
    /// there. Call it before recording events; the model must count no event as
    /// applied (see `Model::inherit`).
    pub fn start_from(&mut self, model: Model) -> Result<()> {
        if self.written_events > 0 || self.pending_len() > 0 || model.events_applied() > 0 {
            bail!("a recording starts from a model before its first event, and the model from no event");
        }
        self.model = model;
        self.write_keyframe(self.model.last_ts_ns())
    }

    /// Goes on from `model` in place of the one kept so far, after the same
    /// events: the one that a snapshot of the recording written anew held, made
    /// with events which that recording lacks. The next keyframe is this.
    pub(crate) fn go_on_from(&mut self, mut model: Model) -> Result<()> {
        self.flush_events()?;
        model.read_after([], self.written_events);
        self.model = model;
        self.write_keyframe(self.model.last_ts_ns())
    }

    /// Writes the bytes of a capture of memory contents taken at `ts`, in a
    /// recording of snapshots written anew, which describe it themselves.
    pub(crate) fn add_contents(&mut self, capture: Arc<Capture>, ts: u64, first_index: u64) -> Result<()> {
        self.send(Job::Contents { capture, ts, first_index })
    }

    fn sink(&self) -> &Sink {
        self.sink.as_ref().expect("present until finished")
    }

    fn send(&self, job: Job) -> Result<()> {
        let sink = self.sink();
        sink.state.check()?;
        sink.jobs.send(job).map_err(|_| anyhow::anyhow!("the thread writing the recording has stopped"))
    }

    /// Waits until everything handed over so far is written.
    pub fn sync(&self) -> Result<()> {
        let (tx, rx) = channel();
        self.send(Job::Sync(tx))?;
        rx.recv().map_err(|_| anyhow::anyhow!("the thread writing the recording has stopped"))?;
        self.sink().state.check()
    }

    /// Bytes written to the file so far.
    pub fn bytes_written(&self) -> u64 {
        self.sink().state.pos.load(Ordering::Acquire)
    }

    /// Bytes the file holds: those written, less the chunks given back.
    pub fn bytes_kept(&self) -> u64 {
        let state = &self.sink().state;
        state.pos.load(Ordering::Acquire) - state.forgotten.load(Ordering::Acquire)
    }

    /// Gives back the space of the oldest chunks, so that the recording
    /// holds at most about `keep` bytes, and returns the time of the
    /// earliest moment it still holds, or `None` if there was nothing to
    /// give back. The chunks kept start with a keyframe, from which a
    /// reader rebuilds the model. They are taken out of the shared index
    /// first, so that readers no longer go there, and then their bytes are
    /// punched out of the file: their offsets, and those of the chunks
    /// after, stay where they are, but the file system frees the space.
    /// Fails where the file system cannot punch holes into a file. Waits
    /// until everything handed over before is written.
    ///
    /// This turns a recording that would stop at its size limit into one
    /// that keeps its latest part, as a rewind buffer should. A copy in
    /// flight ([`Writer::start_save_copy`]) reads that part: giving it back
    /// waits until the copy is written ([`Writer::copying`] tells).
    pub fn forget_oldest(&mut self, keep: u64) -> Result<Option<u64>> {
        let (tx, rx) = channel();
        self.send(Job::Forget { keep, reply: tx })?;
        rx.recv().map_err(|_| anyhow::anyhow!("the thread writing the recording has stopped"))?
    }

    /// Gives back the space of every chunk before the latest keyframe at or
    /// before `ts` (CLOCK_MONOTONIC), as [`Writer::forget_oldest`] does by
    /// size: what is kept then starts at a keyframe and holds everything
    /// since `ts`. Returns that keyframe's time, or `None` when nothing was
    /// given back. For the flight recorder, which asks every second: while a
    /// copy is being written this gives back nothing rather than wait for
    /// it, as that would hold up the stream.
    pub fn forget_before(&mut self, ts: u64) -> Result<Option<u64>> {
        if self.copying() {
            return Ok(None);
        }
        let (tx, rx) = channel();
        self.send(Job::ForgetBefore { ts, reply: tx })?;
        rx.recv().map_err(|_| anyhow::anyhow!("the thread writing the recording has stopped"))?
    }

    /// Writes what the recording keeps now, from its first kept keyframe
    /// to its latest event, to `path` as a recording of its own: compact
    /// (the chunks copied with their offsets moved back, so that no hole
    /// remains) and finished (index and footer).
    ///
    /// A thread of its own writes the copy, and the recording goes on
    /// meanwhile. A rewind buffer of a few hundred MiB takes seconds to
    /// copy, and a recorder that waited that long would hold up the stream,
    /// and with it the program watched. `reply` gets what the copy holds, or
    /// why there is none. A file at `path` already is left as it is; a file
    /// this copy began is removed if writing it fails. [`Writer::finish`]
    /// waits for the copy.
    pub fn start_save_copy(&mut self, path: &Path, reply: Sender<Result<SavedCopy>>) -> Result<()> {
        self.start_copy(path, None, None, reply)
    }

    /// As [`Writer::start_save_copy`], of what the recording keeps since
    /// `since`: from the latest keyframe at or before it (from the first one
    /// kept if none is that old). For the flight recorder, whose saves are
    /// numbered: the copy goes to `path` with the number `number`, or with the
    /// first one after it where nothing is yet, such as an earlier crash.
    pub fn start_save_since(
        &mut self,
        path: &Path,
        number: u32,
        since: u64,
        reply: Sender<Result<SavedCopy>>,
    ) -> Result<()> {
        self.start_copy(path, Some(number), Some(since), reply)
    }

    fn start_copy(
        &mut self,
        path: &Path,
        number: Option<u32>,
        since: Option<u64>,
        reply: Sender<Result<SavedCopy>>,
    ) -> Result<()> {
        self.flush_events()?;
        let (path, owner, in_flight) = (path.to_path_buf(), self.cfg.owner, self.copies.clone());
        self.send(Job::Copy(CopyJob { path, number, since, owner, reply, in_flight }))
    }

    /// Whether a copy is being written.
    pub fn copying(&self) -> bool {
        Arc::strong_count(&self.copies) > 1
    }

    /// The model the writer keeps (empty when it takes keyframes from
    /// outside, see [`Writer::keyframes_from_outside`]).
    pub fn model(&self) -> &Model {
        &self.model
    }

    /// Bytes of payload before compression, for reporting the ratio.
    pub fn bytes_raw(&self) -> u64 {
        self.sink().state.bytes_raw.load(Ordering::Relaxed)
    }

    /// Events recorded so far; at the snapshots level, events seen.
    pub fn events_written(&self) -> u64 {
        match self.cfg.snapshots_every {
            Some(_) => self.model.events_applied(),
            None => self.written_events + self.pending_len() as u64,
        }
    }

    /// Captures of memory contents recorded so far, and the bytes they
    /// copied.
    pub fn captures(&self) -> (u64, u64) {
        self.captures
    }

    /// Takes keyframes from outside from now on (see [`Writer::add_keyframe`])
    /// instead of applying events to a model of its own: for a live session
    /// whose interface applies them anyway. Not for the snapshots level, which
    /// writes nothing but keyframes. A summary, which needs the model, comes
    /// with the model if one is handed over ([`Writer::take_over`]); none is
    /// kept until then.
    pub fn keyframes_from_outside(&mut self) {
        if self.cfg.snapshots_every.is_none() {
            self.external = true;
            self.summary = None;
        }
    }

    /// Whether keyframes come from outside (see
    /// [`Writer::keyframes_from_outside`]).
    pub fn takes_keyframes_from_outside(&self) -> bool {
        self.external
    }

    /// The one who made the keyframes from outside hands over its `model`
    /// and the `summary` it kept (a recording kept with `--record` whose
    /// interface leaves): from now on this writer applies every event to that
    /// model, has the summary observe it, and makes its own keyframes. The
    /// model must have applied exactly the events recorded so far; if it has
    /// not, nothing is taken, the recording goes on without keyframes or a
    /// summary, and the counts are returned as an error.
    pub fn take_over(&mut self, model: Model, summary: Box<dyn Summarizer>) -> Result<()> {
        let written = self.written_events + self.pending_len() as u64;
        if !self.external || model.events_applied() != written {
            bail!(
                "a model that applied {} events handed over to a recording of {written} events{}",
                model.events_applied(),
                if self.external { "" } else { " that keeps its own" }
            );
        }
        self.model = model;
        self.summary = Some(summary);
        self.external = false;
        self.asked = None;
        self.told = false;
        Ok(())
    }

    /// The position at which a keyframe is wanted from outside, once: the
    /// one who applies the events answers with [`Writer::add_keyframe`]
    /// when it has applied exactly that many.
    pub fn keyframe_wanted(&mut self) -> Option<u64> {
        if self.told {
            return None;
        }
        self.told = self.asked.is_some();
        self.asked
    }

    /// A keyframe from outside: the model `raw` encodes (see
    /// `codec::encode_model`), after `applied` events, at `ts`, holding
    /// `blocks` heap blocks and call stacks of `frames` frames in all.
    pub fn add_keyframe(&mut self, raw: Vec<u8>, applied: u64, ts: u64, blocks: u64, frames: u64) -> Result<()> {
        self.flush_events()?;
        self.send(Job::Keyframe { raw, applied, ts })?;
        self.last_keyframe = Some((ts, applied));
        self.external_blocks = blocks;
        self.external_frames = frames;
        if self.asked.is_some_and(|a| a <= applied) {
            self.asked = None;
            self.told = false;
        }
        Ok(())
    }

    /// Records one event. The bytes of a capture of memory contents go
    /// into a chunk of their own, after the events before it, and the
    /// stream keeps its description. The copy a leak scan looks through is
    /// not recorded, and not kept until the chunk is written.
    pub fn push(&mut self, event: Event) -> Result<()> {
        let event = match &event.body {
            Body::Contents(capture) if !capture.bytes.is_empty() => {
                let body = self.set_aside(capture, event.ts_ns)?;
                Event { body, ..event }
            }
            Body::ExitScan(scan) if scan.image().is_some() => {
                let body = Body::ExitScan(Arc::new(scan.without_image()));
                Event { body, ..event }
            }
            _ => event,
        };
        let ts = event.ts_ns;
        if let Some(every) = self.cfg.snapshots_every {
            self.model.apply_ref(&event);
            if let Some(s) = &mut self.summary {
                s.observe(&self.model, &event);
            }
            if self.last_keyframe.is_none_or(|(t, _)| ts.saturating_sub(t) >= every.as_nanos() as u64) {
                self.write_keyframe(self.model.last_ts_ns())?;
            }
            return Ok(());
        }
        if !self.external {
            self.model.apply_ref(&event);
        }
        if let Some(s) = &mut self.summary {
            s.observe(&self.model, &event);
        }
        if self.pending_len() == 0 {
            self.pending_since = Some(Instant::now());
        }
        self.pending.push(event);
        if self.pending.len() >= self.cfg.chunk_events {
            self.flush_events()?;
        }
        self.keyframe_if_due(ts)
    }

    /// Records one event as [`Writer::push`] does, from a reference. A
    /// writer whose keyframes come from outside keeps no model and no
    /// summary: it needs nothing of the event but its encoding. So it
    /// encodes the event at once, without a copy, and hands its thread
    /// encoded chunks, byte for byte those `push` makes. Any other writer
    /// applies the event and keeps it whole until its chunk is written: it
    /// takes a copy.
    pub fn push_ref(&mut self, event: &Event) -> Result<()> {
        if !self.external {
            return self.push(event.clone());
        }
        // Events kept whole were recorded before this one: they go first.
        if !self.pending.is_empty() {
            self.flush_events()?;
        }
        let described = match &event.body {
            Body::Contents(capture) if !capture.bytes.is_empty() => Some(self.set_aside(capture, event.ts_ns)?),
            _ => None,
        };
        if self.encoded.is_empty() {
            self.pending_since = Some(Instant::now());
        }
        let pushed = match described {
            Some(body) => self.encoded.push(&Event { ts_ns: event.ts_ns, tid: event.tid, src: event.src, body }),
            None => self.encoded.push(event),
        };
        if let Err(e) = pushed {
            // The chunk is damaged: dropped, not written.
            let _ = self.encoded.finish();
            return Err(e);
        }
        if self.encoded.len() >= self.cfg.chunk_events {
            self.flush_events()?;
        }
        self.keyframe_if_due(event.ts_ns)
    }

    /// Hands the bytes of a capture of memory contents taken at `ts` to a
    /// chunk of their own, after the events recorded before it, and returns
    /// what the stream keeps in its place: its description.
    fn set_aside(&mut self, capture: &Arc<Capture>, ts: u64) -> Result<Body> {
        self.flush_events()?;
        // At the snapshots level no event is written, and positions are
        // those of the model, as its keyframes give them.
        let first_index = match self.cfg.snapshots_every {
            Some(_) => self.model.events_applied(),
            None => self.written_events,
        };
        self.send(Job::Contents { capture: capture.clone(), ts, first_index })?;
        self.captures.0 += 1;
        self.captures.1 += capture.bytes.len() as u64;
        Ok(Body::Contents(Arc::new(capture.description())))
    }

    /// After an event at `ts` was recorded: writes a keyframe if one is
    /// due, or asks for it when keyframes come from outside. Inlined into
    /// both callers: it runs for every event, and the compiler left it a
    /// call of its own in [`Writer::push`] when only asked to inline it.
    #[inline(always)]
    fn keyframe_if_due(&mut self, ts: u64) -> Result<()> {
        let applied =
            if self.external { self.written_events + self.pending_len() as u64 } else { self.model.events_applied() };
        let due = match self.last_keyframe {
            None => true,
            Some((t, n)) => {
                let state = &self.sink().state;
                let waited = ts.saturating_sub(t) >= self.cfg.keyframe_every.as_nanos() as u64;
                let worth_it = state.event_bytes_since_keyframe.load(Ordering::Relaxed)
                    >= state.last_keyframe_bytes.load(Ordering::Relaxed);
                // After many events: 50 000, or a quarter as many as the
                // model holds heap blocks, plus as many as its call stacks
                // hold frames. A keyframe of a million blocks takes 7 MiB and
                // 0.1 s to write, which every 50 000 events throttled
                // recording to about 400 000 events a second; a quarter of
                // the blocks keeps the replay of a seek (or of a pause, which
                // seeks to the end) to a few hundred thousand events in such
                // a heap. A keyframe also holds every call stack with the
                // names of its frames: a frame takes about 50 bytes there and
                // 0.23 µs to write, a block 14 bytes and 0.11 µs, so a frame
                // counts as four blocks. Without the frames, a compiler's
                // hundreds of thousands of stacks would make a keyframe of
                // 138 MB every 50 000 events and slow the compile 22 times.
                // (Counting events, not the bytes the writer thread has
                // compressed so far, keeps it the same from one run to the
                // next.)
                let (blocks, frames) = if self.external {
                    (self.external_blocks, self.external_frames)
                } else {
                    (self.model.heap().len() as u64, self.model.heap().stack_frames())
                };
                let many = self.cfg.keyframe_every_events.max(blocks / 4 + frames);
                (waited && worth_it) || applied - n >= many
            }
        };
        if due && self.external {
            // Asked once; the answer comes after the events it covers.
            self.asked.get_or_insert(applied);
            return Ok(());
        }
        if due {
            self.flush_events()?;
            self.write_keyframe(self.model.last_ts_ns())?;
        }
        Ok(())
    }

    /// Writes the pending events if they have waited long enough, and then
    /// waits until they are written, so that readers of the file see them.
    /// Call this regularly when no events arrive. Under a steady stream,
    /// chunks fill up and go before they wait that long, and this costs
    /// nothing.
    pub fn tick(&mut self) -> Result<()> {
        if self.pending_since.is_some_and(|t| t.elapsed() >= self.cfg.flush_every) {
            self.flush_events()?;
            self.sync()?;
        }
        Ok(())
    }

    /// Events recorded and not yet handed to the writing thread.
    fn pending_len(&self) -> usize {
        self.pending.len() + self.encoded.len()
    }

    fn flush_events(&mut self) -> Result<()> {
        // Events encoded as they came go first: any kept whole were
        // recorded after them.
        if !self.encoded.is_empty() {
            let chunk = self.encoded.finish()?;
            self.pending_since = None;
            let first_index = self.written_events;
            self.written_events += u64::from(chunk.count);
            self.send(Job::Encoded { chunk, first_index })?;
        }
        if self.pending.is_empty() {
            return Ok(());
        }
        let events = std::mem::replace(&mut self.pending, Vec::with_capacity(self.cfg.chunk_events.min(1 << 16)));
        self.pending_since = None;
        let first_index = self.written_events;
        self.written_events += events.len() as u64;
        self.send(Job::Events { events, first_index })
    }

    fn write_keyframe(&mut self, ts: u64) -> Result<()> {
        let raw = codec::encode_model(&self.model)?;
        let applied = self.model.events_applied();
        self.send(Job::Keyframe { raw, applied, ts })?;
        self.last_keyframe = Some((ts, applied));
        Ok(())
    }

    /// Writes the remaining events (at the snapshots level, the last
    /// state), the index and the footer, and waits for the writing thread
    /// to end. After writing failed, the file was ended already; this
    /// returns the [`Stopped`] that says how.
    pub fn finish(self) -> Result<()> {
        self.finish_and_model().0
    }

    /// As [`Writer::finish`], and the model the writer kept: the program's
    /// end, which a caller without a model of its own tells the user of.
    pub fn finish_and_model(mut self) -> (Result<()>, Model) {
        // The end is asked for even if this fails, so that the file ends
        // properly with what was written.
        let handed = self.hand_over_the_rest();
        let sink = self.sink.take().expect("present until finished");
        let (tx, rx) = channel();
        let sent = sink.jobs.send(Job::Finish(tx));
        drop(sink.jobs);
        let result = match sent {
            Ok(()) => rx.recv().unwrap_or_else(|_| Err(anyhow::anyhow!("the thread writing the recording stopped"))),
            Err(_) => sink.state.check().and(Err(anyhow::anyhow!("the thread writing the recording stopped"))),
        };
        let _ = sink.thread.join();
        (result.and(handed), std::mem::take(&mut self.model))
    }

    fn hand_over_the_rest(&mut self) -> Result<()> {
        self.flush_events()?;
        if self.cfg.snapshots_every.is_some() && self.last_keyframe.is_none_or(|(_, n)| n < self.model.events_applied())
        {
            self.write_keyframe(self.model.last_ts_ns())?;
        }
        if let Some(mut s) = self.summary.take() {
            let raw = s.finish();
            if !raw.is_empty() {
                self.send(Job::Summary(raw))?;
            }
        }
        Ok(())
    }
}

enum IndexSource {
    Fixed(Vec<ChunkMeta>),
    Live(SharedIndex),
}

/// Reads a recording, finished or still being written.
pub struct Reader {
    path: std::path::PathBuf,
    file: File,
    header: Header,
    /// Its opening's checksum is wrong.
    opening_damaged: bool,
    index: IndexSource,
    recovered: bool,
    closed: bool,
    /// What of the file could not be read, and the events missing for it from
    /// the chunks listed (see `crate::damage`).
    holes: Arc<[Hole]>,
    missing: Arc<[Missing]>,
    /// What every string read goes through (see [`Reader::redacted`]).
    redaction: Option<Arc<Redaction>>,
}

/// The opening of a recording, all that comes before its first chunk: the magic
/// number, the version, who wrote it (the prefix every build reads), the rest
/// of the header, and the checksum of all that.
fn opening(header: &Header) -> Result<Vec<u8>> {
    let header = Header { version: VERSION, ..header.clone() };
    let rest = postcard::to_stdvec(&header).context("cannot encode the header")?;
    let mut bytes = FILE_MAGIC.to_vec();
    bytes.extend_from_slice(&VERSION.to_le_bytes());
    origin::write(&mut bytes, &header.origin)?;
    bytes.extend_from_slice(&(rest.len() as u32).to_le_bytes());
    bytes.extend_from_slice(&rest);
    let checksum = crc32fast::hash(&bytes);
    bytes.extend_from_slice(&checksum.to_le_bytes());
    Ok(bytes)
}

/// The opening of a recording, as it is read.
struct Opening {
    version: u32,
    /// Who wrote it.
    origin: Origin,
    /// The rest of its header, as it is stored.
    header: Vec<u8>,
    /// Where the first chunk starts.
    end: u64,
    /// Its checksum is wrong.
    damaged: bool,
}

/// The header of the recording `file`, where its first chunk starts, and
/// whether the opening that says so is damaged. No chunk depends on it: of a
/// damaged one, the header is what can be read, or that of a program not known,
/// and the first chunk is where one is found.
fn read_header(file: &mut File) -> Result<(Header, u64, bool)> {
    let budget = crate::budget::of_file(file.metadata()?.len());
    let read = read_opening(file).and_then(|Opening { version, origin, header, end, damaged }| {
        let header: Header = crate::budget::decode(&header, version, budget)
            .map_err(anyhow::Error::msg)
            .context("cannot decode the file header")?;
        let origin = Origin { doubtful: origin.doubtful || damaged, ..origin };
        Ok((Header { version, origin, ..header }, end, damaged))
    });
    if let Ok((_, _, false)) = read {
        return read;
    }
    file.seek(SeekFrom::Start(0))?;
    let Ok(version @ OLDEST..=VERSION) = origin::read_version(file) else { return read };
    let Some(first) = damage::first_chunk(file, version)? else { return read };
    let unknown = |_| Header {
        version,
        origin: Origin { doubtful: true, ..Origin::default() },
        monotonic_at_creation_ns: first.t_first,
        target_name: "unknown".into(),
        ..Header::default()
    };
    Ok((read.map_or_else(unknown, |(header, ..)| header), first.offset, true))
}

fn read_opening(file: &mut File) -> Result<Opening> {
    // What every build reads, whatever the version: a version this build
    // does not read is refused, naming the build that wrote the file.
    let (version, origin, prefix) = origin::read_start(file)?;
    if !(OLDEST..=VERSION).contains(&version) {
        bail!(origin::refusal(version, &origin));
    }
    let mut len = [0u8; 4];
    file.read_exact(&mut len).context("cannot read the file header")?;
    let len = u32::from_le_bytes(len);
    // Within the file, before anything is made for it.
    let before = 12 + prefix + 4;
    let end = before + len as u64;
    if len > MAX_CHUNK_BYTES || end > file.metadata()?.len() {
        bail!("the file header is damaged");
    }
    let mut header = vec![0u8; len as usize];
    file.read_exact(&mut header).context("cannot read the file header")?;
    if version < OPENING_CHECKED {
        return Ok(Opening { version, origin, header, end, damaged: false });
    }
    let mut checksum = [0u8; 4];
    file.read_exact(&mut checksum).context("cannot read the file header")?;
    let mut start = vec![0u8; before as usize];
    file.read_exact_at(&mut start, 0).context("cannot read the file header")?;
    let mut crc = crc32fast::Hasher::new();
    crc.update(&start);
    crc.update(&header);
    let damaged = crc.finalize() != u32::from_le_bytes(checksum);
    Ok(Opening { version, origin, header, end: end + 4, damaged })
}

impl Reader {
    /// Opens a finished recording, or recovers what a crashed writer left: all
    /// the whole chunks of a file without its index, whatever lies between
    /// them. What is missing is told by [`Reader::holes`] and
    /// [`Reader::gaps`], and by the events and the snapshots read.
    ///
    /// The chunks an index lists are not looked at, which would take as long as
    /// reading them all: one that is damaged is refused when it is read.
    pub fn open(path: &Path) -> Result<Reader> {
        let (mut reader, data_start) = Reader::start(path)?;
        match reader.read_footer_index(data_start) {
            Ok(Some(chunks)) => reader.index = IndexSource::Fixed(chunks),
            _ => {
                reader.recovered = true;
                let found = damage::survey(&reader.file, reader.version(), data_start)?;
                reader.mend(found, data_start);
            }
        }
        Ok(reader)
    }

    /// Opens a recording to write what is left of it anew: as
    /// [`Reader::open`], but every chunk is read, whether an index lists it or
    /// not, and one that cannot be is left out. So all that is listed can be
    /// read, and a recording without holes that was not recovered is whole, but
    /// for its opening (see [`Reader::opening_is_damaged`]).
    pub fn open_to_repair(path: &Path) -> Result<Reader> {
        let (mut reader, data_start) = Reader::start(path)?;
        let mut found = match reader.read_footer_index(data_start) {
            Ok(Some(chunks)) => Survey { chunks, holes: Vec::new(), closed: true },
            _ => {
                reader.recovered = true;
                damage::survey(&reader.file, reader.version(), data_start)?
            }
        };
        for c in std::mem::take(&mut found.chunks) {
            match reader.read_any(&c) {
                Ok(()) => found.chunks.push(c),
                Err(e) => {
                    let why = e.downcast_ref::<Damaged>().map_or_else(|| format!("{e:#}"), |d| d.why.clone());
                    found.holes.push(Hole { bytes: c.offset..c.end(), kind: Some(c.kind), why });
                }
            }
        }
        found.holes.sort_by_key(|h| h.bytes.start);
        reader.mend(found, data_start);
        Ok(reader)
    }

    /// Opens a recording that a writer in this process is still writing,
    /// using the writer's live chunk list.
    pub fn open_live(path: &Path, index: SharedIndex) -> Result<Reader> {
        let (reader, _) = Reader::start(path)?;
        Ok(Reader { index: IndexSource::Live(index), ..reader })
    }

    /// A reader of the file at `path` that lists no chunk yet, and where the
    /// first one starts.
    fn start(path: &Path) -> Result<(Reader, u64)> {
        let open = || {
            let mut file = File::open(path)?;
            let (header, data_start, opening_damaged) = read_header(&mut file)?;
            anyhow::Ok((file, header, data_start, opening_damaged))
        };
        let (file, header, data_start, opening_damaged) =
            open().with_context(|| format!("cannot open {}", path.display()))?;
        let reader = Reader {
            path: path.to_path_buf(),
            file,
            header,
            opening_damaged,
            index: IndexSource::Fixed(Vec::new()),
            recovered: false,
            closed: true,
            holes: Arc::default(),
            missing: Arc::default(),
            redaction: None,
        };
        Ok((reader, data_start))
    }

    /// Lists the chunks `found`, which start at `start`, with what is missing
    /// between them.
    fn mend(&mut self, mut found: Survey, start: u64) {
        let mended = damage::mend(&mut found, start, self.header.monotonic_at_creation_ns);
        self.closed = found.closed;
        self.holes = found.holes.into();
        self.missing = mended.missing.into();
        self.index = IndexSource::Fixed(mended.chunks);
    }

    /// Reads a chunk of whatever kind, for whether it can be.
    fn read_any(&mut self, meta: &ChunkMeta) -> Result<()> {
        match meta.kind {
            ChunkKind::Events => self.read_events(meta).map(drop),
            ChunkKind::Keyframe => self.read_keyframe(meta).map(drop),
            ChunkKind::Contents => self.read_contents(meta).map(drop),
            ChunkKind::Summary | ChunkKind::Touches | ChunkKind::Index => self.read_payload(meta).map(drop),
        }
    }

    /// Another reader of the same recording, with a position of its own,
    /// for reading it in another thread.
    pub fn reopen(&self) -> Result<Reader> {
        let file = File::open(&self.path).with_context(|| format!("cannot open {}", self.path.display()))?;
        let index = match &self.index {
            IndexSource::Fixed(c) => IndexSource::Fixed(c.clone()),
            IndexSource::Live(shared) => IndexSource::Live(shared.clone()),
        };
        Ok(Reader {
            path: self.path.clone(),
            file,
            header: self.header.clone(),
            opening_damaged: self.opening_damaged,
            index,
            recovered: self.recovered,
            closed: self.closed,
            holes: self.holes.clone(),
            missing: self.missing.clone(),
            redaction: self.redaction.clone(),
        })
    }

    /// This recording as it may be shown to others: without the program's
    /// arguments, the names of home directories, labels and memory contents
    /// (see `crate::redact`). All that is read from it from here on is so,
    /// and what another reader of it reads ([`Reader::reopen`]).
    pub fn redacted(mut self) -> Reader {
        let redaction = Redaction::new();
        self.header = redaction.header(&self.header);
        self.redaction = Some(Arc::new(redaction));
        self
    }

    /// Whether what is read is redacted.
    pub fn is_redacted(&self) -> bool {
        self.redaction.is_some()
    }

    /// What the file says of the session, with the version it is in.
    pub fn header(&self) -> &Header {
        &self.header
    }

    /// Whose file it is, on which file system and with which mode: of the file
    /// read, whatever is at its path by now.
    pub fn metadata(&self) -> std::io::Result<std::fs::Metadata> {
        self.file.metadata()
    }

    /// The version the file is in, which decides how what it holds is
    /// decoded.
    fn version(&self) -> u32 {
        self.header.version
    }

    /// Whether the opening of this file is not as it was written. What it says
    /// of the session is what could be read of it, and doubtful (see
    /// [`Origin::doubtful`]); a repaired recording says so too, and its own
    /// opening is whole.
    pub fn opening_is_damaged(&self) -> bool {
        self.opening_damaged
    }

    /// True when the file had no valid index and was reconstructed.
    pub fn was_recovered(&self) -> bool {
        self.recovered
    }

    /// Whether its recorder came to the end, as far as the file says: it has
    /// something of what is written then, if not all of it.
    pub fn was_closed(&self) -> bool {
        self.closed
    }

    /// What of the file could not be read: a chunk cut short by a crash, or
    /// damaged ones.
    pub fn holes(&self) -> &[Hole] {
        &self.holes
    }

    /// How many bytes that is.
    pub fn unread_bytes(&self) -> u64 {
        self.holes.iter().map(Hole::len).sum()
    }

    /// Where events are missing for it. Those that were missing when the file
    /// was written are among its events, and in its snapshots' ledgers.
    pub fn gaps(&self) -> impl Iterator<Item = &Gap> {
        self.missing.iter().map(|m| &m.gap)
    }

    /// Current chunk list (it grows while a live recording is written). One
    /// read for others lists no memory contents, nor the summary, whose names
    /// and labels are the program's.
    pub fn chunks(&self) -> Vec<ChunkMeta> {
        let mut chunks = match &self.index {
            IndexSource::Fixed(c) => c.clone(),
            IndexSource::Live(shared) => shared.lock().map(|i| i.chunks.clone()).unwrap_or_default(),
        };
        if self.is_redacted() {
            chunks.retain(|c| !matches!(c.kind, ChunkKind::Contents | ChunkKind::Summary));
        }
        chunks
    }

    /// The chunks the index lists, if the file ends with one that holds
    /// together (see [`Claims`]); none otherwise, and the chunks are then
    /// found by walking them, as in a recording whose writer crashed.
    fn read_footer_index(&mut self, data_start: u64) -> Result<Option<Vec<ChunkMeta>>> {
        let Some(meta) = self.index_chunk()? else { return Ok(None) };
        let (raw, budget) = self.read_payload(&meta)?;
        let chunks: Vec<ChunkMeta> =
            crate::budget::decode(&raw, self.version(), budget).map_err(|e| damaged(&meta, e))?;
        let mut claims = Claims::new(self.file.metadata()?.len(), data_start);
        let mut next_event = None;
        for c in &chunks {
            // The events of one chunk follow those of the one before, as the
            // player looks them up.
            let follows = claims.check(c, meta.offset).and_then(|()| match (c.kind, next_event) {
                (ChunkKind::Index, _) => Err("the index itself".into()),
                (ChunkKind::Events, Some(next)) if next != c.first_index => {
                    Err(format!("of events from {}, not {next}", c.first_index))
                }
                _ => Ok(()),
            });
            follows.map_err(|e| damaged(&meta, format_args!("it lists a chunk at {}: {e}", c.offset)))?;
            claims.take(c);
            if c.kind == ChunkKind::Events {
                next_event = Some(c.first_index + c.count as u64);
            }
        }
        Ok(Some(chunks))
    }

    /// The chunk of the index, if the file ends with a footer that leads to
    /// one.
    fn index_chunk(&mut self) -> Result<Option<ChunkMeta>> {
        let len = self.file.metadata()?.len();
        if len < FOOTER_LEN {
            return Ok(None);
        }
        self.file.seek(SeekFrom::Start(len - FOOTER_LEN))?;
        let mut footer = [0u8; FOOTER_LEN as usize];
        self.file.read_exact(&mut footer)?;
        if &footer[8..16] != FOOTER_MAGIC {
            return Ok(None);
        }
        let offset = u64::from_le_bytes(footer[0..8].try_into().expect("8 bytes"));
        let meta = self.read_chunk_header(offset)?;
        // The writer ends the index where the footer starts.
        Ok(meta.filter(|m| m.kind == ChunkKind::Index && m.end() == len - FOOTER_LEN))
    }

    fn read_chunk_header(&mut self, offset: u64) -> Result<Option<ChunkMeta>> {
        self.file.seek(SeekFrom::Start(offset))?;
        let mut h = [0u8; CHUNK_HEADER_LEN as usize];
        if self.file.read_exact(&mut h).is_err() {
            return Ok(None);
        }
        Ok(ChunkMeta::decode_header(offset, &h))
    }

    /// Reads, checks and decompresses a chunk's payload, whose sizes must
    /// be those a chunk of this file may claim (see [`claim`]); returns it
    /// with what is left of the chunk's budget for decoding it.
    fn read_payload(&mut self, meta: &ChunkMeta) -> Result<(Vec<u8>, u64)> {
        let stored = self.as_stored(meta);
        let len = self.file.metadata()?.len();
        let compressed = whole_chunk(&self.file, self.version(), &stored, len).map_err(|e| damaged(meta, e))?;
        let raw = codec::decompress(&compressed, meta.raw_len as usize).map_err(|e| damaged(meta, e))?;
        Ok((raw, budget_of(meta, len) - meta.raw_len as u64))
    }

    /// The events missing before position `position`, and what its number
    /// is in the file.
    fn missing_before(&self, position: u64) -> (&[Missing], u64) {
        let before = &self.missing[..self.missing.partition_point(|m| m.at < position)];
        (before, position + before.last().map_or(0, |m| m.behind))
    }

    /// A chunk listed, numbered as the file has it.
    fn as_stored(&self, meta: &ChunkMeta) -> ChunkMeta {
        match meta.kind {
            ChunkKind::Events | ChunkKind::Keyframe => {
                ChunkMeta { first_index: self.missing_before(meta.first_index).1, ..*meta }
            }
            _ => *meta,
        }
    }

    /// What reading a chunk of this recording may take, its bytes once
    /// decompressed and what they decode into (see `crate::budget`; a
    /// capture of memory contents may take more). A payload the reader
    /// hands over undecoded, as the [`summary`](Reader::summary), is to be
    /// decoded within what its bytes leave of it (see [`codec::decode`]).
    pub fn budget(&self) -> u64 {
        crate::budget::of_file(self.file.metadata().map_or(0, |m| m.len()))
    }

    /// The summary the recorder kept, if the recording has one: written at
    /// close, so not in a recording still being written or recovered after a
    /// crash.
    pub fn summary(&mut self) -> Option<Vec<u8>> {
        let meta = self.chunks().into_iter().rfind(|c| c.kind == ChunkKind::Summary)?;
        self.read_payload(&meta).ok().map(|(raw, _)| raw)
    }

    /// What each event chunk touched, by the chunk's offset, as far as the
    /// recording says: a chunk without an entry may hold anything.
    pub fn touches(&mut self) -> std::collections::HashMap<u64, Arc<Touches>> {
        if let IndexSource::Live(shared) = &self.index {
            return shared.lock().map(|i| i.touches.clone()).unwrap_or_default();
        }
        let Some(meta) = self.chunks().into_iter().rfind(|c| c.kind == ChunkKind::Touches) else {
            return Default::default();
        };
        // A list that does not hold together says nothing: a biography
        // then decodes every chunk, as without one.
        let list: Vec<(u64, Touches)> = self
            .read_payload(&meta)
            .ok()
            .and_then(|(raw, budget)| crate::budget::decode::<Vec<(u64, Touches)>>(&raw, self.version(), budget).ok())
            .filter(|list| list.iter().all(|(_, t)| t.is_whole()))
            .unwrap_or_default();
        list.into_iter().map(|(o, t)| (o, Arc::new(t))).collect()
    }

    /// The events of a chunk of events, which must be those its header
    /// gives: as many, the first at its first time and none after its last.
    pub fn read_events(&mut self, meta: &ChunkMeta) -> Result<Vec<Event>> {
        // One that is not in the file stands for events missing from it.
        if meta.raw_len == 0
            && let Ok(i) = self.missing.binary_search_by_key(&meta.first_index, |m| m.at)
        {
            return Ok(vec![self.missing[i].gap.event()]);
        }
        let (raw, budget) = self.read_payload(meta)?;
        let redaction = self.redaction.as_deref();
        let events = codec::decode_events_redacted(&raw, self.version(), meta.t_first, budget, redaction)
            .map_err(|e| damaged(meta, e))?;
        if events.len() != meta.count as usize {
            return Err(damaged(meta, format_args!("it holds {} events, not {}", events.len(), meta.count)));
        }
        let last = events.iter().map(|e| e.ts_ns).max();
        if events.first().is_some_and(|e| e.ts_ns != meta.t_first) || last.is_some_and(|t| t != meta.t_last) {
            return Err(damaged(meta, "its events are not at the times its header gives"));
        }
        Ok(events)
    }

    /// The model a keyframe holds, which must be the one its header gives:
    /// after as many events, at its time. It was made with the events missing
    /// before it: it is right, and its ledger says that the recording lacks
    /// them.
    pub fn read_keyframe(&mut self, meta: &ChunkMeta) -> Result<Model> {
        let (raw, budget) = self.read_payload(meta)?;
        let mut model = codec::decode_model_redacted(&raw, self.version(), budget, self.redaction.as_deref())
            .map_err(|e| damaged(meta, e))?;
        let (missing, stored_index) = self.missing_before(meta.first_index);
        let (applied, ts) = (model.events_applied(), model.last_ts_ns());
        if (applied, ts) != (stored_index, meta.t_last) {
            let said = format!("{stored_index} events, at {}", meta.t_last);
            return Err(damaged(
                meta,
                format_args!("its model is the one after {applied} events, at {ts}, not {said}"),
            ));
        }
        if !missing.is_empty() {
            model.read_after(damage::for_a_ledger(missing), meta.first_index);
        }
        Ok(model)
    }

    /// The capture of memory contents a chunk of kind
    /// [`ChunkKind::Contents`] holds, with its bytes.
    pub fn read_contents(&mut self, meta: &ChunkMeta) -> Result<Capture> {
        if self.is_redacted() {
            bail!("memory contents are left out of a recording read for others");
        }
        let (raw, budget) = self.read_payload(meta)?;
        codec::decode_capture(&raw, self.version(), budget).map_err(|e| damaged(meta, e))
    }
}

/// What a recording holds undecoded, for the tests of its form.
#[cfg(test)]
impl Reader {
    pub(crate) fn raw_header(path: &Path) -> Vec<u8> {
        read_opening(&mut File::open(path).unwrap()).unwrap().header
    }

    pub(crate) fn raw(&mut self, meta: &ChunkMeta) -> Vec<u8> {
        self.read_payload(meta).unwrap().0
    }

    pub(crate) fn raw_index(&mut self) -> Vec<u8> {
        let index = self.index_chunk().unwrap().expect("a recording closed properly");
        self.raw(&index)
    }
}

/// A chunk that cannot be read. The rest of its recording can be, once
/// `repair` has left this one out, so the words of the error say so wherever
/// they are shown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Damaged {
    /// Where the chunk is in the file.
    pub offset: u64,
    /// What is wrong with it.
    pub why: String,
}

impl std::fmt::Display for Damaged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Damaged { offset, why } = self;
        write!(f, "the chunk at {offset} is damaged ({why}). `memlive repair` can save the rest")
    }
}

impl std::error::Error for Damaged {}

/// That the chunk `meta` is damaged, and why.
fn damaged(meta: &ChunkMeta, why: impl std::fmt::Display) -> anyhow::Error {
    Damaged { offset: meta.offset, why: format!("{why:#}") }.into()
}

/// The compressed bytes of the chunk `meta` in `file`, which is `len` bytes
/// long and in `version` of the format, or why they are not whole: what it
/// claims must be within what a chunk may (see [`claim`]) and within the
/// file, its checksum must be that of its bytes, and its zstd frame must
/// give the sizes it does.
///
/// Nothing is decompressed for this: opening a recording without its index
/// looks at every chunk, and one made by hand could hold 32 768 times its
/// size. A chunk whose bytes do not decompress as they claim is refused when
/// it is read.
pub(crate) fn whole_chunk(file: &File, version: u32, meta: &ChunkMeta, len: u64) -> Result<Vec<u8>, String> {
    claim(meta, len)?;
    if meta.offset.checked_add(CHUNK_HEADER_LEN + meta.comp_len as u64).is_none_or(|end| end > len) {
        return Err("it is cut short by the end of the file".into());
    }
    let mut compressed = vec![0u8; meta.comp_len as usize];
    file.read_exact_at(&mut compressed, meta.offset + CHUNK_HEADER_LEN).map_err(|e| format!("cannot read it: {e}"))?;
    if meta.checksum(version, &compressed) != meta.crc {
        return Err("checksum mismatch".into());
    }
    codec::frame_fits(&compressed, meta.raw_len as u64)?;
    Ok(compressed)
}

/// What reading the chunk `meta` of a file of `len` bytes may take (see
/// `crate::budget`). A capture of memory contents has a budget of its own.
fn budget_of(meta: &ChunkMeta, len: u64) -> u64 {
    match meta.kind {
        ChunkKind::Contents => crate::budget::CAPTURE.max(crate::budget::of_file(len)),
        _ => crate::budget::of_file(len),
    }
}

/// Whether the sizes of the chunk `meta` of a file of `len` bytes are those
/// a chunk may claim: no more than any chunk holds, and once decompressed no
/// more than its budget. Otherwise, why not.
fn claim(meta: &ChunkMeta, len: u64) -> Result<(), String> {
    if meta.comp_len > MAX_CHUNK_BYTES || meta.raw_len > MAX_CHUNK_BYTES {
        return Err("it claims an impossible size".into());
    }
    let budget = budget_of(meta, len);
    if meta.raw_len as u64 > budget {
        let size = mlv_core::units::format_size;
        let (raw, len, budget) = (size(meta.raw_len as u64), size(len), size(budget));
        return Err(format!(
            "it claims {raw} once decompressed, more than reading a recording of {len} may take ({budget})"
        ));
    }
    Ok(())
}

/// What the chunks of a recording claim, as its index lists them or as
/// they are walked, held to what the writer makes: each chunk after the one
/// before, and within what a chunk may claim (see [`claim`]); and all of them
/// but captures of memory contents decompressing to no more than the
/// file's budget together, so that reading the whole recording takes no
/// more work than that.
pub(crate) struct Claims {
    len: u64,
    budget: u64,
    /// Where the next chunk may start.
    at: u64,
    /// What the chunks so far decompress to, but captures and the index.
    raw: u64,
}

impl Claims {
    /// For a file of `len` bytes whose chunks start at `start`.
    pub(crate) fn new(len: u64, start: u64) -> Claims {
        Claims { len, budget: crate::budget::of_file(len), at: start, raw: 0 }
    }

    /// Whether `c`, which must end by `end`, can be, or why it cannot.
    pub(crate) fn check(&self, c: &ChunkMeta, end: u64) -> Result<(), String> {
        let c_end = c.offset.checked_add(CHUNK_HEADER_LEN + c.comp_len as u64);
        if c.offset < self.at {
            return Err("it begins before the one before it ends".into());
        }
        if c_end.is_none_or(|e| e > end) {
            return Err("it is cut short by the end of the file".into());
        }
        claim(c, self.len)?;
        let raw = self.raw + Claims::raw(c);
        if raw > self.budget {
            let size = mlv_core::units::format_size;
            let (raw, len, budget) = (size(raw), size(self.len), size(self.budget));
            return Err(format!(
                "with it, the chunks claim {raw} once decompressed, more than reading a recording of {len} may take \
                 ({budget})"
            ));
        }
        if c.first_index.checked_add(c.count as u64).is_none() {
            return Err("it is said to hold events past any count".into());
        }
        Ok(())
    }

    /// Counts `c`, which [`Claims::check`] let pass.
    pub(crate) fn take(&mut self, c: &ChunkMeta) {
        self.raw += Claims::raw(c);
        self.at = c.end();
    }

    fn raw(c: &ChunkMeta) -> u64 {
        match c.kind {
            ChunkKind::Contents | ChunkKind::Index => 0,
            _ => c.raw_len as u64,
        }
    }
}

/// Whether a recording in directory `dir` can give back its oldest part
/// (punch holes, see [`Writer::forget_oldest`]): tried on a small file of
/// its own, which is removed. The flight recorder needs it. An error is one
/// of writing that file, which says nothing of the file system's kind.
pub fn can_punch_holes(dir: &Path) -> std::io::Result<bool> {
    let probe = dir.join(format!(".memlive-probe-{}", std::process::id()));
    let mut file = OpenOptions::new().write(true).create_new(true).open(&probe)?;
    let written = file.write_all(&[1u8; 3 * 4096]);
    let can = written.map(|()| punch_hole(&file, 0, 4096).is_ok());
    let _ = std::fs::remove_file(&probe);
    can
}

/// Whether the file at `path` ends as a recording does that was closed
/// properly, with its footer. Reads only that.
pub fn is_closed(path: &Path) -> bool {
    use std::os::unix::fs::{FileExt, OpenOptionsExt};
    let ending = || -> std::io::Result<[u8; FOOTER_MAGIC.len()]> {
        let file = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path)?;
        let mut ending = [0; FOOTER_MAGIC.len()];
        file.read_exact_at(&mut ending, file.metadata()?.len().saturating_sub(FOOTER_MAGIC.len() as u64))?;
        Ok(ending)
    };
    ending().is_ok_and(|e| &e == FOOTER_MAGIC)
}

/// What a recording keeps at one moment, to copy into a recording of its
/// own (see [`Writer::start_save_copy`]): its header, its chunks from a
/// keyframe on, and what those touched.
struct KeptPart {
    /// The recording's file, through a descriptor of its own. A copy reads
    /// at given offsets, as the writing thread writes, so neither moves
    /// where the other reads or writes.
    file: File,
    header_len: u64,
    /// Where those chunks start and end in the file.
    start: u64,
    end: u64,
    chunks: Vec<ChunkMeta>,
    touches: Vec<(u64, Touches)>,
}

impl KeptPart {
    /// Writes the part to a new file at `path`, or at the first name from
    /// `number` on that is free (see [`CopyJob`]), as a recording of its own:
    /// the header, then every chunk of it (its bytes as they are: a chunk does
    /// not hold its own offset), then what they touched and the index with
    /// their offsets moved back by what comes before the part, and the footer.
    /// If writing it fails, the file is removed again.
    fn write(self, path: &Path, number: Option<u32>, owner: Option<(u32, u32)>) -> Result<SavedCopy> {
        let (file, path) = match number {
            Some(number) => output::create_free(path, number, owner)?,
            None => (output::open(path, Existing::Refuse, owner)?, path.to_path_buf()),
        };
        self.write_to(file, &path).inspect_err(|_| {
            let _ = output::as_owner(owner, || std::fs::remove_file(&path));
        })
    }

    fn write_to(self, file: File, path: &Path) -> Result<SavedCopy> {
        let mut dst = BufWriter::new(file);
        copy_range(&self.file, 0, self.header_len, &mut dst)?;
        copy_range(&self.file, self.start, self.end, &mut dst)?;
        let shift = self.start - self.header_len;
        let moved: Vec<ChunkMeta> = self.chunks.iter().map(|c| ChunkMeta { offset: c.offset - shift, ..*c }).collect();
        let touches: Vec<(u64, Touches)> = self.touches.into_iter().map(|(o, t)| (o - shift, t)).collect();
        let bytes = write_tail(&mut dst, self.end - shift, moved, &touches)?;
        dst.flush()?;
        let events = self.chunks.iter().filter(|c| c.kind == ChunkKind::Events);
        Ok(SavedCopy {
            path: path.to_path_buf(),
            bytes,
            from_ns: self.chunks.first().map_or(0, |c| c.t_first),
            to_ns: self.chunks.iter().map(|c| c.t_last).max().unwrap_or(0),
            events: events.map(|c| u64::from(c.count)).sum(),
        })
    }
}

/// A recording [`Writer::start_save_copy`] wrote: where, its size, the time
/// of its first chunk and of its last, and its events.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SavedCopy {
    pub path: PathBuf,
    pub bytes: u64,
    pub from_ns: u64,
    pub to_ns: u64,
    pub events: u64,
}

/// The latest keyframe at or before `ts`.
fn keyframe_before(index: &Index, ts: u64) -> Option<ChunkMeta> {
    index.chunks.iter().rev().find(|c| c.kind == ChunkKind::Keyframe && c.t_last <= ts).copied()
}

/// Copies `[from, to)` of `src` to `dst`.
fn copy_range(src: &File, from: u64, to: u64, dst: &mut impl Write) -> Result<()> {
    use std::os::unix::fs::FileExt;
    let mut buf = vec![0u8; 1 << 20];
    let mut at = from;
    while at < to {
        let n = (to - at).min(buf.len() as u64) as usize;
        src.read_exact_at(&mut buf[..n], at).context("cannot read the recording to copy it")?;
        dst.write_all(&buf[..n])?;
        at += n as u64;
    }
    Ok(())
}

/// Writes, at offset `pos` of `out`, what each event chunk touched, the
/// index of `chunks` and the footer, as [`Writer::finish`] ends a
/// recording; returns where the file then ends.
fn write_tail(
    out: &mut impl Write,
    mut pos: u64,
    mut chunks: Vec<ChunkMeta>,
    touches: &[(u64, Touches)],
) -> Result<u64> {
    let put = |out: &mut dyn Write, kind: ChunkKind, count: usize, raw: &[u8], pos: u64| -> Result<ChunkMeta> {
        let compressed = codec::compress(raw)?;
        let meta = ChunkMeta { count: count as u32, ..ChunkMeta::new(kind, pos) }.holding(&compressed, raw.len());
        out.write_all(&meta.encode_header())?;
        out.write_all(&compressed)?;
        Ok(meta)
    };
    if !touches.is_empty() {
        let raw = postcard::to_stdvec(touches).context("cannot encode what the chunks touched")?;
        let meta = put(out, ChunkKind::Touches, touches.len(), &raw, pos)?;
        pos = meta.end();
        chunks.push(meta);
    }
    let raw = postcard::to_stdvec(&chunks).context("cannot encode the index")?;
    let index_offset = pos;
    pos = put(out, ChunkKind::Index, chunks.len(), &raw, pos)?.end();
    out.write_all(&index_offset.to_le_bytes())?;
    out.write_all(FOOTER_MAGIC)?;
    Ok(pos + 16)
}

/// Frees the disk space of `[offset, offset + len)` of `file`, keeping its
/// size and the offsets of what follows.
#[cfg(target_os = "linux")]
fn punch_hole(file: &File, offset: u64, len: u64) -> std::io::Result<()> {
    let fd = std::os::fd::AsRawFd::as_raw_fd(file);
    // SAFETY: fallocate on our own open file, within what was written.
    let status = unsafe {
        libc::fallocate(
            fd,
            libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
            offset as libc::off_t,
            len as libc::off_t,
        )
    };
    if status == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
}

/// Frees the disk space of `[offset, offset + len)` of `file` (APFS).
#[cfg(target_os = "macos")]
fn punch_hole(file: &File, offset: u64, len: u64) -> std::io::Result<()> {
    let fd = std::os::fd::AsRawFd::as_raw_fd(file);
    let hole = libc::fpunchhole_t {
        fp_flags: 0,
        reserved: 0,
        fp_offset: offset as libc::off_t,
        fp_length: len as libc::off_t,
    };
    // SAFETY: fcntl on our own open file with a valid argument.
    let status = unsafe { libc::fcntl(fd, libc::F_PUNCHHOLE, &hole) };
    if status == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn punch_hole(_file: &File, _offset: u64, _len: u64) -> std::io::Result<()> {
    Err(std::io::Error::other("this system cannot free part of a file"))
}
