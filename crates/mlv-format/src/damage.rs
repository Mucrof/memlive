//! What a damaged recording still holds, and what it lacks.
//!
//! # Finding the chunks
//!
//! `survey` goes through a file from chunk to chunk. Where none begins, or
//! the one that does is not whole, it goes on where that one says it ends, if
//! another begins there, and otherwise at the next place where a whole one
//! does. What lies between is a [`Hole`]. A chunk's checksum tells a whole one
//! from bytes that only look like one.
//!
//! # Finding what is missing
//!
//! The chunks of events number their events one after the other, so the chunk
//! after a hole says how many were lost in it. `mend` puts an event in their
//! place ([`Body::Gap`]), and numbers the events on from there. So a position
//! in a damaged recording is a number of events as in any other, and a replay,
//! an export or a repair goes through it in the same way.
//!
//! A snapshot made after missing events was made with them: it sets the model
//! right, and a replay takes the next one it comes to (see [`Player`]). One
//! from among the missing events parts a gap in two. The snapshots know
//! nothing of the gaps: the reader adds those before each to its ledger.
//!
//! [`Body::Gap`]: mlv_core::Body::Gap
//! [`Player`]: crate::Player

use std::collections::HashSet;
use std::fs::File;
use std::ops::Range;
use std::os::unix::fs::FileExt;

use anyhow::Result;
use mlv_core::Gap;
use mlv_core::ledger::MAX_GAPS;

use crate::file::{CHUNK_HEADER_LEN, CHUNK_MAGIC, ChunkKind, ChunkMeta, Claims, FOOTER_LEN, FOOTER_MAGIC, whole_chunk};

/// A stretch of a recording that holds no whole chunk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hole {
    /// Where it is in the file.
    pub bytes: Range<u64>,
    /// The kind of the chunk that begins there, if one does.
    pub kind: Option<ChunkKind>,
    /// What is wrong there.
    pub why: String,
}

impl Hole {
    /// How long it is.
    pub fn len(&self) -> u64 {
        self.bytes.end - self.bytes.start
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

/// What [`survey`] finds in a file.
#[derive(Debug, Default)]
pub(crate) struct Survey {
    /// The whole chunks, in the order of the file, but its index.
    pub chunks: Vec<ChunkMeta>,
    /// What lies between them, in the same order.
    pub holes: Vec<Hole>,
    /// The file has the footer, or one of the chunks before it that its recorder
    /// writes last: it came to the end.
    pub closed: bool,
}

/// Goes through `file`, a recording of `version` whose first chunk begins at
/// `start`, whatever is damaged in it.
pub(crate) fn survey(file: &File, version: u32, start: u64) -> Result<Survey> {
    let len = file.metadata()?.len();
    let mut look = Look { file, version, len, claims: Claims::new(len, start), effort: (4 * len).max(LEAST_EFFORT) };
    let mut found = Survey::default();
    let mut at = start;
    while at < len {
        if look.footer_at(at) {
            found.closed = true;
            at += FOOTER_LEN;
            continue;
        }
        match look.chunk_at(at) {
            Ok(meta) => {
                look.claims.take(&meta);
                at = meta.end();
                found.closed |= written_last(meta.kind);
                if meta.kind != ChunkKind::Index {
                    found.chunks.push(meta);
                }
            }
            Err(Broken { meta, why }) => {
                found.closed |= meta.is_some_and(|m| written_last(m.kind));
                let next = if look.effort == 0 { len } else { look.next_after(at, meta.as_ref()) };
                found.holes.push(Hole { bytes: at..next, kind: meta.map(|m| m.kind), why });
                at = next;
            }
        }
    }
    Ok(found)
}

/// The first whole chunk of `file`, a recording of `version` whose opening does
/// not tell where that is.
pub(crate) fn first_chunk(file: &File, version: u32) -> Result<Option<ChunkMeta>> {
    let len = file.metadata()?.len();
    let mut look = Look { file, version, len, claims: Claims::new(len, 0), effort: (4 * len).max(LEAST_EFFORT) };
    Ok(look.search(0).and_then(|at| look.header_at(at)))
}

/// Whether a recorder writes chunks of `kind` only when it closes the file.
fn written_last(kind: ChunkKind) -> bool {
    matches!(kind, ChunkKind::Summary | ChunkKind::Touches | ChunkKind::Index)
}

/// What is read at least of places that look like chunks and hold none,
/// before the search gives up (see [`Look::effort`]).
const LEAST_EFFORT: u64 = 64 << 20;

/// What looking at such a place costs beside the bytes read there.
const LOOK: u64 = 4096;

/// How much of the file is searched at a time.
const WINDOW: usize = 1 << 20;

/// Looks for chunks in a file.
struct Look<'f> {
    file: &'f File,
    version: u32,
    len: u64,
    /// What the chunks found so far leave to the others.
    claims: Claims,
    /// The bytes it may still read of chunks that turn out not to be whole,
    /// each place counted as [`LOOK`] more; then the rest is left unread.
    /// Damage costs each chunk's bytes once or twice. A file made by hand can
    /// begin a chunk in every few bytes, each said to reach to the end.
    effort: u64,
}

/// Why no whole chunk is at a place, and what begins there says, if it is a
/// chunk's header.
struct Broken {
    meta: Option<ChunkMeta>,
    why: String,
}

impl Look<'_> {
    /// What the header of a chunk at `at` says, if one is there.
    fn header_at(&self, at: u64) -> Option<ChunkMeta> {
        let mut h = [0u8; CHUNK_HEADER_LEN as usize];
        self.file.read_exact_at(&mut h, at).ok()?;
        ChunkMeta::decode_header(at, &h)
    }

    /// The whole chunk that begins at `at`.
    fn chunk_at(&mut self, at: u64) -> Result<ChunkMeta, Broken> {
        let Some(meta) = self.header_at(at) else {
            return Err(Broken { meta: None, why: "no chunk begins there".into() });
        };
        let mut read = LOOK;
        let whole = self.claims.check(&meta, self.len).and_then(|()| {
            read += meta.comp_len as u64;
            whole_chunk(self.file, self.version, &meta, self.len).map(drop)
        });
        match whole {
            Ok(()) => Ok(meta),
            Err(why) => {
                self.effort = self.effort.saturating_sub(read);
                Err(Broken { meta: Some(meta), why })
            }
        }
    }

    /// Whether the footer is at `at`, after which nothing belongs to the
    /// recording.
    fn footer_at(&self, at: u64) -> bool {
        let mut magic = [0u8; FOOTER_MAGIC.len()];
        self.file.read_exact_at(&mut magic, at.saturating_add(8)).is_ok() && &magic == FOOTER_MAGIC
    }

    /// Where the recording goes on after `at`, where no whole chunk begins: the
    /// end of the file if nothing whole comes any more. `broken` is what the
    /// header there says, if there is one.
    fn next_after(&mut self, at: u64, broken: Option<&ChunkMeta>) -> u64 {
        // First where the broken chunk says it ends: what is in it can look
        // like a chunk, as memory contents that held part of a recording.
        if let Some(end) = broken.map(ChunkMeta::end).filter(|&end| end <= self.len)
            && (end == self.len || self.footer_at(end) || self.header_at(end).is_some())
        {
            return end;
        }
        self.search(at + 1).unwrap_or(self.len)
    }

    /// The first place from `at` on where a whole chunk begins.
    fn search(&mut self, mut at: u64) -> Option<u64> {
        let mut window = vec![0u8; WINDOW];
        while at + CHUNK_HEADER_LEN <= self.len {
            at = data_from(self.file, at)?;
            let n = read_up_to(self.file, &mut window, at);
            let read = &window[..n];
            for i in 0..n.saturating_sub(CHUNK_MAGIC.len() - 1) {
                if !read[i..].starts_with(CHUNK_MAGIC) {
                    continue;
                }
                if self.effort == 0 {
                    return None;
                }
                if self.chunk_at(at + i as u64).is_ok() {
                    return Some(at + i as u64);
                }
            }
            // The next window begins with the bytes that were too few here.
            match n.checked_sub(CHUNK_MAGIC.len() - 1) {
                Some(done) if done > 0 => at += done as u64,
                _ => return None,
            }
        }
        None
    }
}

/// Reads what `file` holds at `at` into `buf`, as much as there is, and
/// returns how many bytes.
fn read_up_to(file: &File, buf: &mut [u8], at: u64) -> usize {
    let mut n = 0;
    while n < buf.len() {
        match file.read_at(&mut buf[n..], at + n as u64) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    n
}

/// Where the next bytes written in `file` are, from `at` on: what was never
/// written, or given back (`Writer::forget_oldest`), reads as zeros, and can
/// be far longer than the rest. `None` if there are no more.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn data_from(file: &File, at: u64) -> Option<u64> {
    let fd = std::os::fd::AsRawFd::as_raw_fd(file);
    // SAFETY: lseek on our own open file; every read of it says where.
    let found = unsafe { libc::lseek(fd, at as libc::off_t, libc::SEEK_DATA) };
    if found >= 0 {
        return Some(found as u64);
    }
    // A file system that does not know reads everything.
    (std::io::Error::last_os_error().raw_os_error() != Some(libc::ENXIO)).then_some(at)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn data_from(_file: &File, at: u64) -> Option<u64> {
    Some(at)
}

/// Events that are missing, as the list of chunks has them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Missing {
    /// The position of the event that stands for them.
    pub at: u64,
    /// How much lower the events after it are numbered than in the file.
    pub behind: u64,
    /// How many are missing from the start of the recording up to here.
    pub events: u64,
    pub gap: Gap,
}

/// The gaps `missing`, as a ledger keeps them: those beyond its bound are one
/// with the last it keeps. So the ledger of each of many snapshots after many
/// gaps is made in little time.
pub(crate) fn for_a_ledger(missing: &[Missing]) -> Vec<Gap> {
    let kept = &missing[..missing.len().min(MAX_GAPS)];
    let mut gaps: Vec<Gap> = kept.iter().map(|m| m.gap).collect();
    if let (Some(last), Some(all)) = (gaps.last_mut(), missing.last())
        && missing.len() > MAX_GAPS
    {
        last.events += all.events - kept[MAX_GAPS - 1].events;
        (last.until_ns, last.right_ns) = (all.gap.until_ns, all.gap.right_ns);
    }
    gaps
}

/// The chunks of a recording as a replay goes through them.
#[derive(Debug, Default)]
pub(crate) struct Mended {
    pub chunks: Vec<ChunkMeta>,
    pub missing: Vec<Missing>,
}

/// Puts what is missing between the chunks that `found` holds, which begin at
/// `start` in a recording made from `began_ns` on. A chunk of events or a
/// snapshot that does not fit between the others becomes a hole.
pub(crate) fn mend(found: &mut Survey, start: u64, began_ns: u64) -> Mended {
    let of = |kind: ChunkKind| -> Vec<ChunkMeta> { found.chunks.iter().filter(|c| c.kind == kind).copied().collect() };
    let (events, snapshots) = (of(ChunkKind::Events), of(ChunkKind::Keyframe));
    let others = [of(ChunkKind::Contents), of(ChunkKind::Touches)].concat();
    let nothing_else = events.is_empty();
    // A window of a longer session begins with a snapshot, and so does what is
    // left of a recording whose first events are lost.
    let begins = snapshots.first().filter(|k| precedes(k, events.first())).copied();
    let (events, mut misplaced) = in_turn(&events, begins.map_or(0, |k| k.first_index));
    let (snapshots, wrong) = in_place(snapshots, &events);
    misplaced.extend(wrong);
    if !misplaced.is_empty() {
        let places: HashSet<u64> = misplaced.iter().map(|c| c.offset).collect();
        found.chunks.retain(|c| !places.contains(&c.offset));
        found.holes.extend(misplaced.iter().map(|c| Hole {
            bytes: c.offset..c.end(),
            kind: Some(c.kind),
            why: match c.kind {
                ChunkKind::Keyframe => format!("it is said to be made after {} events", c.first_index),
                _ => format!("it is said to hold the events from {} on", c.first_index),
            } + ", which does not fit its place",
        }));
        found.holes.sort_by_key(|h| h.bytes.start);
    }
    let mut mender = Mender { chunks: Vec::new(), missing: Vec::new(), next: 0, new: 0, last_ns: began_ns, start };
    if let Some(k) = begins {
        let lost = found.holes.first().is_some_and(|h| h.bytes.start == start);
        mender.begin_with(&k, lost.then_some(if nothing_else { 0 } else { k.first_index }));
    }
    if nothing_else {
        mender.snapshots(&snapshots, &found.holes);
        return Mended { chunks: found.chunks.clone(), missing: mender.finish().missing };
    }
    let mut snapshots = snapshots.into_iter().peekable();
    for c in &events {
        while let Some(k) = snapshots.next_if(|k| k.first_index <= c.first_index) {
            mender.push(&k);
        }
        mender.push(c);
    }
    snapshots.for_each(|k| mender.push(&k));
    let mut mended = mender.finish();
    if mended.missing.is_empty() {
        return Mended { chunks: found.chunks.clone(), ..mended };
    }
    // The summary is of the recording as it was: with what is missing.
    mended.chunks.extend(others);
    mended
}

/// Whether the snapshot `k` can stand before `next`, the first chunk of events
/// after it: it was made after no event that was not written yet. (Before
/// format 33 nothing but its place tells that a chunk's number is damaged.)
fn precedes(k: &ChunkMeta, next: Option<&ChunkMeta>) -> bool {
    next.is_none_or(|c| k.offset < c.offset && k.first_index <= c.first_index)
}

/// The snapshots of `all` that can be where they are in the file among
/// `events`, and those that cannot.
fn in_place(all: Vec<ChunkMeta>, events: &[ChunkMeta]) -> (Vec<ChunkMeta>, Vec<ChunkMeta>) {
    let mut latest = 0;
    all.into_iter().partition(|k| {
        let next = events.get(events.partition_point(|c| c.offset < k.offset));
        let fits = k.first_index >= latest && precedes(k, next);
        if fits {
            latest = k.first_index;
        }
        fits
    })
}

/// The chunks of events of `all` that go on from event `next`, in the order of
/// the file, and those that do not fit: one that begins before the ones
/// before it end (a copy of what was there already, or said to), and one
/// that is said to reach past where the next one begins.
fn in_turn(all: &[ChunkMeta], mut next: u64) -> (Vec<ChunkMeta>, Vec<ChunkMeta>) {
    let (mut kept, mut misplaced) = (Vec::new(), Vec::new());
    for (i, c) in all.iter().enumerate() {
        let end = c.first_index.saturating_add(c.count as u64);
        let overlaps = |n: &ChunkMeta| n.first_index >= next && n.first_index < end;
        if c.first_index < next || (c.first_index > next && all.get(i + 1).is_some_and(overlaps)) {
            misplaced.push(*c);
        } else {
            kept.push(*c);
            next = end;
        }
    }
    (kept, misplaced)
}

/// Numbers the events on over what is missing.
struct Mender {
    chunks: Vec<ChunkMeta>,
    missing: Vec<Missing>,
    /// The number of the next event, in the file and here.
    next: u64,
    new: u64,
    /// The latest time known so far.
    last_ns: u64,
    start: u64,
}

impl Mender {
    /// The recording begins with the snapshot `k`, as a window of a longer
    /// session does, and a child's; or because the `lost` events before it are
    /// missing.
    fn begin_with(&mut self, k: &ChunkMeta, lost: Option<u64>) {
        (self.next, self.new) = (k.first_index, k.first_index);
        if let Some((at, events)) = k.first_index.checked_sub(1).zip(lost) {
            self.miss(at, events, k.t_last);
        }
        self.last_ns = k.t_last;
    }

    /// Notes `events` missing until `until_ns`, whose place is `at`.
    fn miss(&mut self, at: u64, events: u64, until_ns: u64) {
        let from_ns = self.last_ns.min(until_ns);
        let gap = Gap { from_ns, until_ns, events, right_ns: None };
        let before = self.missing.last().map_or(0, |m| m.events);
        self.missing.push(Missing { at, behind: self.next - self.new, events: before.saturating_add(events), gap });
    }

    /// Takes in the next chunk of events or snapshot, and before it an event
    /// for those missing, if it begins after the next.
    fn push(&mut self, c: &ChunkMeta) {
        if c.first_index > self.next {
            // At the last byte of what is before it, where no chunk begins.
            let offset = self.chunks.last().map_or(self.start, ChunkMeta::end) - 1;
            let (at, events) = (self.new, c.first_index - self.next);
            let from_ns = self.last_ns.min(c.t_first);
            self.chunks.push(ChunkMeta {
                offset,
                kind: ChunkKind::Events,
                first_index: at,
                count: 1,
                t_first: from_ns,
                t_last: from_ns,
                raw_len: 0,
                comp_len: 0,
                crc: 0,
            });
            (self.next, self.new) = (c.first_index, self.new + 1);
            self.miss(at, events, c.t_first);
        }
        let first_index = c.first_index.saturating_sub(self.next - self.new);
        self.chunks.push(ChunkMeta { first_index, ..*c });
        if c.kind == ChunkKind::Events {
            self.next = self.next.saturating_add(c.count as u64);
            self.new = self.new.saturating_add(c.count as u64);
        }
        self.last_ns = self.last_ns.max(c.t_last);
    }

    /// The snapshots of a recording that has nothing else: where there is a
    /// hole before one, others may have been.
    fn snapshots(&mut self, snapshots: &[ChunkMeta], holes: &[Hole]) {
        for pair in snapshots.windows(2) {
            let (before, k) = (pair[0], pair[1]);
            let next = holes.get(holes.partition_point(|h| h.bytes.start < before.end()));
            if k.first_index > before.first_index && next.is_some_and(|h| h.bytes.start < k.offset) {
                self.last_ns = before.t_last;
                self.miss(k.first_index - 1, 0, k.t_last);
            }
        }
        self.chunks.extend(snapshots);
    }

    /// What was taken in, each gap set right by the first snapshot after it.
    fn finish(mut self) -> Mended {
        let snapshots: Vec<(u64, u64)> =
            self.chunks.iter().filter(|c| c.kind == ChunkKind::Keyframe).map(|k| (k.first_index, k.t_last)).collect();
        for m in &mut self.missing {
            let after = snapshots.partition_point(|&(applied, _)| applied <= m.at);
            m.gap.right_ns = snapshots.get(after).map(|&(_, t)| t);
        }
        Mended { chunks: self.chunks, missing: self.missing }
    }
}
