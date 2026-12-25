//! Encoding events and keyframes into chunk payloads.
//!
//! Events are written with postcard, a compact serde format in which every
//! integer is a variable-length number: small values take one byte. Two
//! transformations make the numbers small before that:
//!
//! - timestamps are stored as the difference to the previous event of the
//!   chunk, usually a few microseconds. The difference is signed: events
//!   are in timestamp order except for the rare one that arrived too late
//!   to be sorted in (see `mlv_core::sequencer`), and that one must keep its
//!   true time, because the model uses it to decide what it may change;
//! - residency scans are stored as gaps and lengths in pages instead of
//!   absolute addresses. A scan of a large process can hold a hundred
//!   thousand runs, and an absolute 47-bit address costs seven bytes, while
//!   "skip one page, then one page" costs two;
//! - the names of call stacks' frames are stored once a chunk, before its
//!   events: each string, a function's name or a file's path, once, then
//!   each frame's source once (the functions at its address with their
//!   files and lines, see [`FrameName`]), as places among the strings. The
//!   events name each frame by its source's place. A program's stacks share
//!   most of their names: a compiler's recording held 201 MB of names in
//!   its events, of 12 220 functions (226 KB).
//!
//! The payload is then compressed with zstd, which removes most of what
//! remains, because consecutive scans and polls are very similar.
//!
//! The wire sends its batches of events in the same form ([`batch`]).

use std::io::Read;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use mlv_core::contents::Capture;
use mlv_core::heap::{FastMap, StackId};
use mlv_core::pages::{PAGE_SIZE, PageFlags, PageRun};
use mlv_core::{Body, Event, FrameName, Model, Source, SourceLine, stored};
use serde::{Deserialize, Serialize};

use crate::budget;
use crate::redact::Redaction;

/// zstd level 2: on a keyframe of a million heap blocks, as small as level
/// 3 in half the time (67 against 123 ms for 14.4 MiB); on events, 3.7%
/// larger in three quarters of the time (82 against 111 ns per event).
const ZSTD_LEVEL: i32 = 2;

/// An event's body as stored. It is written from the event, borrowed
/// ([`StoredBodyOut`]), and read into this: the two must keep the same
/// variants, in the same order, with the same fields.
#[derive(Deserialize)]
enum StoredBody {
    Plain(Body),
    /// A residency scan of `[start, end)`. Each run is `(gap, length,
    /// flags)`: the number of pages between the end of the previous run (or
    /// `start`) and this run, and the run's length in pages.
    Runs {
        start: u64,
        end: u64,
        runs: Vec<(u64, u64, u8)>,
    },
    /// The names of a call stack's frames, as places among the sources of
    /// the chunk.
    StackNames {
        id: StackId,
        names: Vec<u32>,
    },
}

#[derive(Serialize)]
enum StoredBodyOut<'a> {
    Plain(&'a Body),
    Runs { start: u64, end: u64, runs: Vec<(u64, u64, u8)> },
    StackNames { id: StackId, names: Vec<u32> },
}

#[derive(Deserialize)]
struct StoredEvent {
    /// Nanoseconds since the previous event (negative for a late event).
    /// postcard stores signed numbers in zigzag form, so small negative
    /// steps stay as small as positive ones.
    dt: i64,
    tid: u32,
    src: Source,
    body: StoredBody,
}

#[derive(Serialize)]
struct StoredEventOut<'a> {
    dt: i64,
    tid: u32,
    src: Source,
    body: StoredBodyOut<'a>,
}

/// A frame's source as a chunk stores it: for each function, innermost
/// first, the places of its name and of its file among the chunk's strings
/// (the file's place plus one, 0 where the file is not known), and its line.
type StoredSource = Vec<(u32, u32, u32)>;

/// A chunk's events as stored: the strings of the stack frames its events
/// name, each once, then the frames' sources, each once, then the events.
#[derive(Deserialize)]
pub(crate) struct StoredEvents {
    #[serde(deserialize_with = "stored::told")]
    names: Vec<Arc<str>>,
    sources: Vec<StoredSource>,
    events: Vec<StoredEvent>,
}

#[derive(Serialize)]
struct StoredEventsOut<'a> {
    names: Vec<Arc<str>>,
    sources: Vec<StoredSource>,
    events: Vec<StoredEventOut<'a>>,
}

/// The strings and the frames' sources of a chunk, each once, as the chunk
/// is written: the place of each.
#[derive(Default)]
struct Sources {
    names: Vec<Arc<str>>,
    places: FastMap<Arc<str>, u32>,
    sources: Vec<StoredSource>,
    source_places: FastMap<FrameName, u32>,
}

impl Sources {
    /// The place of the source `name`, added at the end with its strings if
    /// it is new.
    fn place(&mut self, name: &FrameName) -> u32 {
        if let Some(&place) = self.source_places.get(name) {
            return place;
        }
        let (names, places) = (&mut self.names, &mut self.places);
        let mut string = |s: &Arc<str>| match places.get(&**s) {
            Some(&place) => place,
            None => {
                let place = names.len() as u32;
                names.push(s.clone());
                places.insert(s.clone(), place);
                place
            }
        };
        let stored = name
            .lines()
            .iter()
            .map(|l| (string(&l.function), l.file.as_ref().map_or(0, |f| string(f) + 1), l.line))
            .collect();
        let place = self.sources.len() as u32;
        self.sources.push(stored);
        self.source_places.insert(name.clone(), place);
        place
    }

    fn clear(&mut self) {
        self.names.clear();
        self.places.clear();
        self.sources.clear();
        self.source_places.clear();
    }
}

/// `events` (in order) in their stored form, their times relative to
/// `t_first`, the timestamp of the first one.
fn store(events: &[Event], t_first: u64) -> StoredEventsOut<'_> {
    let mut sources = Sources::default();
    let mut prev = t_first;
    let events = events
        .iter()
        .map(|e| {
            let dt = e.ts_ns.wrapping_sub(prev) as i64;
            prev = e.ts_ns;
            let body = match &e.body {
                Body::PageRuns { start, end, runs } => {
                    StoredBodyOut::Runs { start: *start, end: *end, runs: pack_runs(*start, runs) }
                }
                Body::StackNames { id, names: frames } => {
                    StoredBodyOut::StackNames { id: *id, names: frames.iter().map(|n| sources.place(n)).collect() }
                }
                other => StoredBodyOut::Plain(other),
            };
            StoredEventOut { dt, tid: e.tid, src: e.src, body }
        })
        .collect();
    StoredEventsOut { names: sources.names, sources: sources.sources, events }
}

/// The frames' sources a chunk stores, made of its strings `names`; an error
/// if one names a string the chunk does not hold, or none.
fn restore_sources(names: &[Arc<str>], sources: Vec<StoredSource>) -> Result<Vec<FrameName>, String> {
    sources
        .into_iter()
        .enumerate()
        .map(|(place, stored)| {
            let lines = stored.into_iter().map(|(function, file, line)| {
                let function = names.get(function as usize).cloned()?;
                let file = match file {
                    0 => None,
                    f => Some(names.get(f as usize - 1).cloned()?),
                };
                Some(SourceLine { function, file, line })
            });
            let lines: Option<Vec<SourceLine>> = lines.collect();
            lines
                .and_then(FrameName::new)
                .ok_or_else(|| format!("frame source {place} names a string outside the chunk's names, or none"))
        })
        .collect()
}

/// The events stored as `stored`, the first at `t_first`. A stack frame
/// named by a place outside the chunk's names, or a scan whose runs pass
/// the end of the address space, makes it an error: the chunk was damaged
/// or made by hand.
fn restore(stored: StoredEvents, t_first: u64) -> Result<Vec<Event>, String> {
    let StoredEvents { names, sources, events } = stored;
    let sources = restore_sources(&names, sources)?;
    let mut ts = t_first;
    events
        .into_iter()
        .map(|s| {
            // Wrapping, as the writer took the difference: every time comes
            // back as it was. A damaged difference makes a time like any
            // other, which the chunk's first and last times then check.
            ts = ts.wrapping_add_signed(s.dt);
            let body = match s.body {
                StoredBody::Plain(b) => b,
                StoredBody::Runs { start, end, runs } => {
                    let runs = unpack_runs(start, &runs)
                        .ok_or_else(|| format!("the scan of {start:#x}-{end:#x} holds runs past the address space"))?;
                    Body::PageRuns { start, end, runs }
                }
                StoredBody::StackNames { id, names: places } => {
                    let named = places.iter().map(|&place| sources.get(place as usize).cloned());
                    let frames: Option<Vec<FrameName>> = named.collect();
                    let frames =
                        frames.ok_or_else(|| format!("call stack {id} names a frame outside the chunk's names"))?;
                    Body::StackNames { id, names: frames }
                }
            };
            Ok(Event { ts_ns: ts, tid: s.tid, src: s.src, body })
        })
        .collect()
}

fn pack_runs(start: u64, runs: &[PageRun]) -> Vec<(u64, u64, u8)> {
    let mut prev = start;
    runs.iter()
        .map(|r| {
            let gap = r.start.saturating_sub(prev) / PAGE_SIZE;
            prev = r.end;
            (gap, (r.end - r.start) / PAGE_SIZE, r.flags.0)
        })
        .collect()
}

/// The runs `packed` holds, from `start`; `None` if one passes the end of
/// the address space, which no scan reaches.
fn unpack_runs(start: u64, packed: &[(u64, u64, u8)]) -> Option<Vec<PageRun>> {
    let mut pos = start;
    packed
        .iter()
        .map(|&(gap, len, flags)| {
            let s = gap.checked_mul(PAGE_SIZE).and_then(|gap| pos.checked_add(gap))?;
            pos = len.checked_mul(PAGE_SIZE).and_then(|len| s.checked_add(len))?;
            // Recordings can hold the bits of guard pages as the kernel
            // reports them.
            Some(PageRun { start: s, end: pos, flags: PageFlags::of(flags) })
        })
        .collect()
}

/// Encodes events (in order) relative to `t_first`, the timestamp of the
/// first one, and returns the uncompressed payload.
pub fn encode_events(events: &[Event], t_first: u64) -> Result<Vec<u8>> {
    postcard::to_stdvec(&store(events, t_first)).context("cannot encode events")
}

/// Encodes chunks of events into what [`encode_events`] makes of them, in
/// one pass that also finds the chunk's times and what it touched, with
/// room kept from chunk to chunk. The allocator's events, by far the most,
/// are written without serde (see `push_plain`): through serde, postcard
/// copies the bytes of each number with a call of its own.
///
/// A chunk is encoded whole ([`EventEncoder::encode`]) or an event at a
/// time ([`EventEncoder::push`], then [`EventEncoder::finish`]): both make
/// the same bytes.
#[derive(Default)]
pub struct EventEncoder {
    /// The strings and the sources of the stack frames the chunk's events
    /// name, each once, and the place of each.
    sources: Sources,
    /// The events encoded so far, after their count in the payload.
    events: Vec<u8>,
    count: u32,
    t_first: u64,
    t_last: u64,
    prev: u64,
    touches: crate::biography::Touches,
}

/// A chunk's events encoded (see [`EventEncoder`]).
pub struct EncodedEvents {
    pub raw: Vec<u8>,
    pub count: u32,
    pub t_first: u64,
    pub t_last: u64,
    pub touches: crate::biography::Touches,
}

/// Appends `v` as postcard writes an unsigned number: seven bits a byte,
/// the lowest first, the top bit set on every byte but the last.
fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push(v as u8 | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

impl EventEncoder {
    /// The payload of `events` (in order), with what the chunk's header and
    /// its entry among the touches say of them.
    pub fn encode(&mut self, events: &[Event]) -> Result<EncodedEvents> {
        let pushed = events.iter().try_for_each(|e| self.push(e));
        // The encoder starts the next chunk afresh either way.
        let chunk = self.finish();
        pushed.and(chunk)
    }

    /// Events pushed since the chunk began.
    pub fn len(&self) -> usize {
        self.count as usize
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Adds `e` to the chunk. After an error the chunk is damaged: drop it
    /// with [`EventEncoder::finish`].
    ///
    /// Inlined: it runs for every event, and [`EventEncoder::encode`]'s loop
    /// pays a call for each otherwise.
    #[inline]
    pub fn push(&mut self, e: &Event) -> Result<()> {
        if self.count == 0 {
            (self.t_first, self.t_last, self.prev) = (e.ts_ns, e.ts_ns, e.ts_ns);
        }
        let dt = e.ts_ns.wrapping_sub(self.prev) as i64;
        self.prev = e.ts_ns;
        self.t_last = self.t_last.max(e.ts_ns);
        self.count += 1;
        self.touches.observe(e);
        if self.push_plain(dt, e) {
            return Ok(());
        }
        let body = match &e.body {
            Body::PageRuns { start, end, runs } => {
                StoredBodyOut::Runs { start: *start, end: *end, runs: pack_runs(*start, runs) }
            }
            Body::StackNames { id, names: frames } => {
                StoredBodyOut::StackNames { id: *id, names: frames.iter().map(|n| self.sources.place(n)).collect() }
            }
            other => StoredBodyOut::Plain(other),
        };
        let stored = StoredEventOut { dt, tid: e.tid, src: e.src, body };
        self.events = postcard::to_extend(&stored, std::mem::take(&mut self.events)).context("cannot encode events")?;
        Ok(())
    }

    /// Writes an allocator's event as postcard writes it, and says whether
    /// it did; any other event is left to postcard. The fields of
    /// [`StoredEventOut`] come first, then [`StoredBodyOut::Plain`] and the
    /// body's variant and fields, each number a varint (zigzag for the
    /// signed difference of times). Each variant's number is its place in
    /// its enum: the test of this encoder against [`encode_events`] holds
    /// them to postcard's.
    fn push_plain(&mut self, dt: i64, e: &Event) -> bool {
        // Most bytes such an event takes, but for a stack's frames: ten a
        // number, five a u32.
        const MOST: usize = 72;
        let zigzag = ((dt << 1) ^ (dt >> 63)) as u64;
        let variant = match &e.body {
            Body::Alloc { .. } => 23,
            Body::Free { .. } => 24,
            Body::Realloc { .. } => 25,
            Body::Stack { id, frames, cut } => {
                let out = &mut self.events;
                put_varint(out, zigzag);
                put_varint(out, u64::from(e.tid));
                out.extend_from_slice(&[e.src as u8, 0, 26]);
                put_varint(out, u64::from(*id));
                put_varint(out, frames.len() as u64);
                for &f in frames {
                    put_varint(out, f);
                }
                out.push(u8::from(*cut));
                return true;
            }
            _ => return false,
        };
        // Written into room made for the most, then cut to what was
        // written: pushing byte after byte checks the room for each.
        let at = self.events.len();
        self.events.resize(at + MOST, 0);
        let buf = &mut self.events[at..];
        let mut n = 0;
        let mut put = |mut v: u64| {
            while v >= 0x80 {
                buf[n] = v as u8 | 0x80;
                n += 1;
                v >>= 7;
            }
            buf[n] = v as u8;
            n += 1;
        };
        put(zigzag);
        put(u64::from(e.tid));
        put(e.src as u64);
        put(0);
        put(variant);
        match &e.body {
            Body::Alloc { addr, size, stack } => {
                put(*addr);
                put(*size);
                put(u64::from(*stack));
            }
            Body::Free { addr, size, stack } => {
                put(*addr);
                match size {
                    None => put(0),
                    Some(size) => {
                        put(1);
                        put(*size);
                    }
                }
                put(u64::from(*stack));
            }
            Body::Realloc { old, new, size, begin_ns, stack } => {
                for v in [*old, *new, *size, *begin_ns, u64::from(*stack)] {
                    put(v);
                }
            }
            _ => unreachable!("an allocator's event"),
        }
        self.events.truncate(at + n);
        true
    }

    /// The payload of the events pushed since the last call, and what the
    /// chunk's header and its entry among the touches say of them; the
    /// encoder starts a new chunk.
    pub fn finish(&mut self) -> Result<EncodedEvents> {
        let names = &self.sources.names;
        let text: usize = names.iter().map(|n| n.len() + 5).sum();
        let held: usize = self.sources.sources.iter().map(|s| 5 + 15 * s.len()).sum();
        let raw = Vec::with_capacity(text + held + 20 + self.events.len());
        // The events' count after the strings and the sources, as a list's
        // length precedes its elements.
        let head = postcard::to_extend(names, raw)
            .and_then(|raw| postcard::to_extend(&self.sources.sources, raw))
            .and_then(|raw| postcard::to_extend(&u64::from(self.count), raw));
        let chunk = head.map(|mut raw| {
            raw.extend_from_slice(&self.events);
            EncodedEvents {
                raw,
                count: self.count,
                t_first: self.t_first,
                t_last: self.t_last,
                touches: std::mem::take(&mut self.touches),
            }
        });
        self.sources.clear();
        self.events.clear();
        self.count = 0;
        self.touches = crate::biography::Touches::default();
        chunk.context("cannot encode events")
    }
}

/// The events `raw` holds, stored in `version` of the format, the first at
/// `t_first`, decoded in at most `budget` bytes of memory (see
/// `crate::budget`), the events made from what is decoded included.
pub fn decode_events(raw: &[u8], version: u32, t_first: u64, budget: u64) -> Result<Vec<Event>> {
    decode_events_redacted(raw, version, t_first, budget, None)
}

/// [`decode_events`], each string as `redaction` leaves it, if there is one.
pub(crate) fn decode_events_redacted(
    raw: &[u8],
    version: u32,
    t_first: u64,
    budget: u64,
    redaction: Option<&Redaction>,
) -> Result<Vec<Event>> {
    let (stored, left): (StoredEvents, u64) = budget::decode_redacted(raw, version, budget, redaction)
        .map_err(anyhow::Error::msg)
        .context("cannot decode events")?;
    // The events are made while what they are made from is still held.
    if restored_size(&stored) > left {
        return Err(anyhow::anyhow!("it decodes into more than the {budget} bytes it may take"))
            .context("cannot decode events");
    }
    restore(stored, t_first).map_err(anyhow::Error::msg).context("cannot decode events")
}

/// What making events of `stored` takes beyond what decoding it took: the
/// frames' sources, the events, the runs of each scan unpacked, and the
/// names of each stack.
fn restored_size(stored: &StoredEvents) -> u64 {
    let room = |n: usize, size: usize| (n as u64).saturating_mul(size as u64);
    // A source's lines, behind the two counts of its shared pointer.
    let sources = stored.sources.iter().fold(0u64, |sum, s| {
        sum.saturating_add(room(s.len(), size_of::<SourceLine>())).saturating_add(room(3, size_of::<usize>()))
    });
    stored.events.iter().fold(sources.saturating_add(room(stored.events.len(), size_of::<Event>())), |sum, s| {
        sum.saturating_add(match &s.body {
            StoredBody::Plain(_) => 0,
            StoredBody::Runs { runs, .. } => room(runs.len(), size_of::<PageRun>()),
            StoredBody::StackNames { names, .. } => room(names.len(), size_of::<FrameName>()),
        })
    })
}

/// A batch of events in a frame of the wire, in the form chunks store
/// them, after the first event's time: for `#[serde(with = "...")]`.
pub mod batch {
    use serde::de::Error as _;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use super::{Event, StoredEvents, restore, store};

    pub fn serialize<S: Serializer>(events: &[Event], serializer: S) -> Result<S::Ok, S::Error> {
        let t_first = events.first().map_or(0, |e| e.ts_ns);
        (t_first, store(events, t_first)).serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<Event>, D::Error> {
        let (t_first, stored) = <(u64, StoredEvents)>::deserialize(deserializer)?;
        restore(stored, t_first).map_err(D::Error::custom)
    }
}

pub fn encode_model(model: &Model) -> Result<Vec<u8>> {
    postcard::to_stdvec(model).context("cannot encode a keyframe")
}

/// The model a keyframe holds, stored in `version` of the format, decoded in
/// at most `budget` bytes of memory (see `crate::budget`), if it holds
/// together (`Model::check`): a damaged or crafted one would replay what no
/// program did, or panic.
pub fn decode_model(raw: &[u8], version: u32, budget: u64) -> Result<Model> {
    decode_model_redacted(raw, version, budget, None)
}

/// [`decode_model`], each string as `redaction` leaves it, if there is one.
pub(crate) fn decode_model_redacted(
    raw: &[u8],
    version: u32,
    budget: u64,
    redaction: Option<&Redaction>,
) -> Result<Model> {
    let (mut model, _): (Model, u64) = budget::decode_redacted(raw, version, budget, redaction)
        .map_err(anyhow::Error::msg)
        .context("cannot decode a keyframe")?;
    model.check().map_err(anyhow::Error::msg).context("cannot decode a keyframe")?;
    // As with the runs of an event (see `unpack_runs`).
    model.keep_guards_apart();
    model.leave_out_new();
    Ok(model)
}

/// A capture of memory contents, with its bytes, for a chunk of its own.
pub fn encode_capture(capture: &Capture) -> Result<Vec<u8>> {
    postcard::to_stdvec(capture).context("cannot encode a capture of memory contents")
}

/// The capture a chunk holds, stored in `version` of the format, decoded in
/// at most `budget` bytes of memory, if it holds together
/// (`Capture::check`).
pub fn decode_capture(raw: &[u8], version: u32, budget: u64) -> Result<Capture> {
    let what = "decoding a capture of memory contents";
    let capture: Capture = budget::decode(raw, version, budget).map_err(anyhow::Error::msg).context(what)?;
    capture.check().map_err(anyhow::Error::msg).context(what)?;
    Ok(capture)
}

/// The `T` that is the whole of `raw`, decoded in at most `budget` bytes of
/// memory (see `crate::budget`): for a payload the reader hands over
/// undecoded, as a recording's summary (see [`Reader::budget`]). It has a
/// version of its own, which the caller has found to be today's.
///
/// [`Reader::budget`]: crate::Reader::budget
pub fn decode<'de, T: Deserialize<'de>>(raw: &'de [u8], budget: u64) -> Result<T> {
    budget::decode(raw, stored::NEWEST, budget).map_err(anyhow::Error::msg)
}

pub fn compress(raw: &[u8]) -> Result<Vec<u8>> {
    zstd::bulk::compress(raw, ZSTD_LEVEL).context("cannot compress a chunk")
}

/// The bytes of a chunk whose header says they decompress to `raw_len`,
/// which must be exactly what they hold: the writer said what it wrote.
///
/// zstd makes up to 32 768 bytes of each byte, so what a chunk claims is
/// held to its file's budget before this is called, and its frame must say
/// the same (see [`frame_fits`]). The decoder streams into room for that
/// much, made at once, and cannot write past it. Given room for a whole
/// frame that says its size, zstd decodes it in one pass, about as fast as
/// the one-call decompression and without a window of its own, which a
/// crafted frame could ask to be 128 MiB. A payload that decompresses to
/// less or more than it claims is refused.
pub fn decompress(compressed: &[u8], raw_len: usize) -> Result<Vec<u8>> {
    frame_fits(compressed, raw_len as u64).map_err(anyhow::Error::msg)?;
    let mut decoder = zstd::stream::read::Decoder::with_buffer(compressed).context("cannot decompress a chunk")?;
    let mut raw = vec![0u8; raw_len];
    match decoder.read_exact(&mut raw) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            bail!("it decompresses to less than the {raw_len} bytes it claims")
        }
        Err(e) => bail!("it does not decompress ({e})"),
    }
    match decoder.read(&mut [0u8]) {
        Ok(0) => Ok(raw),
        Ok(_) => bail!("it decompresses to more than the {raw_len} bytes it claims"),
        Err(e) => bail!("it does not decompress ({e})"),
    }
}

/// Whether `compressed` is one whole zstd frame, as long as it is, whose
/// header says it holds `raw_len` bytes, as the writer's frames do: read
/// from its header and the headers of its blocks, without decompressing
/// anything.
pub fn frame_fits(compressed: &[u8], raw_len: u64) -> Result<(), String> {
    use zstd::zstd_safe;
    match zstd_safe::get_frame_content_size(compressed) {
        Ok(Some(n)) if n == raw_len => {}
        Ok(Some(n)) => return Err(format!("its frame holds {n} bytes, not the {raw_len} it claims")),
        Ok(None) => return Err("its frame does not say how many bytes it holds".into()),
        Err(_) => return Err("it is no zstd frame".into()),
    }
    match zstd_safe::find_frame_compressed_size(compressed) {
        Ok(n) if n == compressed.len() => Ok(()),
        Ok(n) => Err(format!("its frame takes {n} of its {} bytes", compressed.len())),
        Err(_) => Err("its frame is cut short or damaged".into()),
    }
}

#[cfg(test)]
mod tests {
    use mlv_core::site::SiteRule;

    use super::*;

    /// A frame named by its function alone.
    fn frame(s: &str) -> FrameName {
        s.into()
    }

    fn label(s: &str) -> Arc<str> {
        Arc::from(s)
    }

    #[test]
    fn runs_round_trip_through_gaps_and_lengths() {
        let p = PageFlags(PageFlags::PRESENT);
        let runs = vec![
            PageRun { start: 0x10000, end: 0x12000, flags: p },
            PageRun { start: 0x20000, end: 0x21000, flags: PageFlags(PageFlags::SWAPPED) },
        ];
        let ev = Event::new(5, Source::PageScan, Body::PageRuns { start: 0x10000, end: 0x30000, runs });
        let raw = encode_events(std::slice::from_ref(&ev), 5).unwrap();
        assert_eq!(decode_events(&raw, stored::NEWEST, 5, u64::MAX).unwrap(), vec![ev]);
    }

    /// A stored model says only in a message that blocks from C++'s `new` are left out.
    #[test]
    fn a_stored_heap_still_lacks_what_the_tracer_left_out() {
        let mut model = Model::default();
        model.apply(Event::new(1, Source::Ebpf, Body::HeapTraced { from_start: true }));
        model.apply(Event::warning(1, mlv_core::Collector::Ebpf, mlv_core::ledger::WITHOUT_NEW));
        let read = decode_model(&encode_model(&model).unwrap(), stored::NEWEST, u64::MAX).unwrap();
        assert_eq!(read.heap().omitted(), Some(mlv_core::heap::Omitted::FromNew));
        assert!(!read.heap().checks_frees());
    }

    /// Recordings exist whose guard pages are swapped out as well, as the
    /// kernel reports them. Read back, from an event and from a keyframe, they
    /// are guard pages alone.
    #[test]
    fn a_recorded_guard_page_is_read_as_nothing_else() {
        let (start, end) = (0x10000, 0x14000);
        let both = PageFlags(PageFlags::GUARD | PageFlags::SWAPPED);
        let runs = vec![PageRun { start, end: start + PAGE_SIZE, flags: both }];
        let scan = Event::new(5, Source::PageScan, Body::PageRuns { start, end, runs });
        let raw = encode_events(std::slice::from_ref(&scan), 5).unwrap();
        let read = decode_events(&raw, stored::NEWEST, 5, u64::MAX).unwrap();
        let guard = PageFlags(PageFlags::GUARD);
        assert!(matches!(&read[0].body, Body::PageRuns { runs, .. } if runs[0].flags == guard), "{read:?}");

        let (perms, offset, dev, inode, kind) = (Default::default(), 0, (0, 0), 0, mlv_core::VmaKind::Anon);
        let vma = mlv_core::Vma { start, end, perms, offset, dev, inode, name: None, kind };
        let mut model = Model::default();
        model.apply(Event::new(1, Source::ProcPoll, Body::map(vma)));
        model.apply(scan);
        assert_eq!(model.residency().counts(start, end).swapped, 1);
        let read = decode_model(&encode_model(&model).unwrap(), stored::NEWEST, u64::MAX).unwrap();
        let c = read.residency().counts(start, end);
        assert_eq!((c.guard, c.swapped, c.known), (1, 0, 4));
    }

    /// A chunk holds each name of a stack frame once, whatever the number
    /// of frames that have it; read back, its events share one string a
    /// name.
    #[test]
    fn a_chunk_holds_each_name_of_a_frame_once() {
        let long =
            frame("void std::vector<Block, std::allocator<Block> >::_M_realloc_append<Block const&>(Block const&)");
        let evs: Vec<Event> = (1..=100)
            .map(|id| {
                let names = vec![frame("malloc"), long.clone(), frame(&format!("load_{id}(int)")), frame("main")];
                Event::new(u64::from(id), Source::Agent, Body::StackNames { id, names })
            })
            .collect();
        let raw = encode_events(&evs, 1).unwrap();
        let held = |text: &str| raw.windows(text.len()).filter(|w| *w == text.as_bytes()).count();
        assert_eq!((held(long.function()), held("main"), held("load_7(int)")), (1, 1, 1));
        let back = decode_events(&raw, stored::NEWEST, 1, u64::MAX).unwrap();
        assert_eq!(back, evs);
        let name = |e: &Event, i: usize| match &e.body {
            Body::StackNames { names, .. } => names[i].clone(),
            other => panic!("{other:?}"),
        };
        assert!(Arc::ptr_eq(name(&back[0], 1).function(), name(&back[99], 1).function()));
    }

    /// A frame's source, the functions inlined at its address with their
    /// files and lines, comes back whole; each file is held once, and each
    /// source once, whatever the number of stacks through it.
    #[test]
    fn a_chunk_holds_the_lines_and_inlined_functions_of_each_frame_once() {
        let file = "/home/someone/project/src/node.h";
        let at = |function: &str, line| SourceLine { function: function.into(), file: Some(file.into()), line };
        let inlined = FrameName::new(vec![at("make_node(int)", 12), at("build()", 57)]).unwrap();
        let evs: Vec<Event> = (1..=50)
            .map(|id| {
                let names = vec![frame("malloc"), inlined.clone(), FrameName::new(vec![at("main", id)]).unwrap()];
                Event::new(u64::from(id), Source::Agent, Body::StackNames { id, names })
            })
            .collect();
        let raw = encode_events(&evs, 1).unwrap();
        assert_eq!(raw.windows(file.len()).filter(|w| *w == file.as_bytes()).count(), 1);
        let back = decode_events(&raw, stored::NEWEST, 1, u64::MAX).unwrap();
        assert_eq!(back, evs);
        let Body::StackNames { names, .. } = &back[9].body else { panic!() };
        let lines: Vec<(&str, u32)> = names[1].lines().iter().map(|l| (&*l.function, l.line)).collect();
        assert_eq!(lines, [("make_node(int)", 12), ("build()", 57)]);
        assert_eq!(names[2].lines()[0].line, 10);
    }

    /// A chunk whose stack names a place outside the chunk's names, damaged
    /// or made by hand, is refused rather than read with frames unnamed.
    #[test]
    fn a_chunk_naming_a_place_outside_its_names_is_refused() {
        let stored = |place| StoredEventsOut {
            names: vec![label("malloc"), label("main")],
            sources: vec![vec![(0, 0, 0)], vec![(1, 0, 0)]],
            events: vec![StoredEventOut {
                dt: 0,
                tid: 1,
                src: Source::Agent,
                body: StoredBodyOut::StackNames { id: 3, names: vec![0, place] },
            }],
        };
        let raw = |place| postcard::to_stdvec(&stored(place)).unwrap();
        let read = decode_events(&raw(1), stored::NEWEST, 5, u64::MAX).unwrap();
        let names = vec![frame("malloc"), frame("main")];
        assert_eq!(read, [Event { ts_ns: 5, tid: 1, src: Source::Agent, body: Body::StackNames { id: 3, names } }]);
        let refused = decode_events(&raw(2), stored::NEWEST, 5, u64::MAX).unwrap_err();
        assert!(format!("{refused:#}").contains("outside the chunk's names"), "{refused:#}");
        // A source naming a string the chunk does not hold.
        let mut bad = stored(1);
        bad.sources[1] = vec![(1, 7, 3)];
        let refused = decode_events(&postcard::to_stdvec(&bad).unwrap(), stored::NEWEST, 5, u64::MAX).unwrap_err();
        assert!(format!("{refused:#}").contains("frame source 1"), "{refused:#}");
    }

    /// The encoder makes the payload postcard makes of the same events, the
    /// allocator's with numbers of every length, and the chunk's times and
    /// touches; nothing of one chunk is left in the next.
    #[test]
    fn the_encoder_makes_the_chunks_postcard_makes() {
        use mlv_core::vma::classify;
        let perms = mlv_core::Perms::parse("rw-p").unwrap();
        let vma = mlv_core::Vma {
            start: 0x7f00_0000_0000,
            end: 0x7f00_0010_0000,
            perms,
            offset: 0,
            dev: (0, 0),
            inode: 0,
            name: Some(label("[anon:pool]")),
            kind: classify(perms, 0, None),
        };
        let p = PageFlags(PageFlags::PRESENT);
        let names = |n: &[&str]| n.iter().map(|s| frame(s)).collect::<Vec<_>>();
        let bodies = vec![
            Body::map(vma),
            Body::Alloc { addr: 0x5555_0000_1000, size: 24, stack: 1 },
            Body::Free { addr: 0x5555_0000_1000, size: Some(24), stack: 3 },
            Body::Free { addr: 0x5555_0000_2000, size: None, stack: 0 },
            Body::Realloc { old: 0x5555_0000_3000, new: 0x5555_0000_4000, size: 900, begin_ns: 7, stack: 1 },
            Body::Stack { id: 5, frames: vec![0x401000, 0x7ffd_1234_5678], cut: false },
            Body::Alloc { addr: u64::MAX, size: 1 << 40, stack: u32::MAX },
            Body::Free { addr: 0, size: Some(u64::MAX), stack: 300 },
            Body::Realloc { old: 0, new: 0x7f12_3456_7000, size: 0, begin_ns: u64::MAX, stack: 128 },
            Body::Stack { id: 1 << 20, frames: Vec::new(), cut: true },
            Body::StackNames { id: 5, names: names(&["malloc", "main"]) },
            Body::StackNames { id: 7, names: names(&["calloc", "load(int)", "main"]) },
            Body::PageRuns {
                start: 0x10000,
                end: 0x30000,
                runs: vec![PageRun { start: 0x11000, end: 0x13000, flags: p }],
            },
            Body::Mark { label: label("here") },
            Body::Lost { loss: mlv_core::Loss::AgentDamaged, count: 3 },
        ];
        // Late events go back in time; a stack named in both chunks is named
        // in each.
        let times =
            [1_000u64, 1_050, 1_050, 900, 5_000, 70_000, 70_001, 1 << 40, 3, u64::MAX, 69_000, 1 << 41, 7, 8, 2];
        let events: Vec<Event> = bodies
            .into_iter()
            .zip(times)
            .enumerate()
            .map(|(i, (body, ts))| {
                let src = if i % 3 == 0 { Source::Ebpf } else { Source::Agent };
                Event { ts_ns: ts, tid: i as u32 * 400_037, src, body }
            })
            .collect();
        assert_eq!(events.len(), times.len());
        let mut encoder = EventEncoder::default();
        for chunk in [&events[..11], &events[9..], &events[14..]] {
            let got = encoder.encode(chunk).unwrap();
            let t_first = chunk[0].ts_ns;
            assert_eq!(got.raw, encode_events(chunk, t_first).unwrap());
            assert_eq!(got.count as usize, chunk.len());
            assert_eq!((got.t_first, got.t_last), (t_first, chunk.iter().map(|e| e.ts_ns).max().unwrap()));
            assert_eq!(got.touches, crate::biography::Touches::of(chunk));
            assert_eq!(decode_events(&got.raw, stored::NEWEST, t_first, u64::MAX).unwrap(), chunk);
        }
    }

    #[test]
    fn timestamps_are_restored_from_deltas() {
        // 120 arrived late and is stored behind 150, with its own time.
        let evs: Vec<Event> = [100, 150, 150, 120, 400]
            .iter()
            .map(|&t| Event::new(t, Source::ProcPoll, Body::Mark { label: label("x") }))
            .collect();
        let raw = encode_events(&evs, 100).unwrap();
        assert_eq!(decode_events(&raw, stored::NEWEST, 100, u64::MAX).unwrap(), evs);
    }

    /// The count of the stack table's frames, which spaces keyframes, is
    /// made again when a keyframe is read: it is not stored.
    #[test]
    fn a_keyframe_brings_back_the_count_of_stack_frames() {
        let mut model = Model::default();
        for (id, frames) in [(2, vec![0x10, 0x20, 0x30]), (4, vec![0x10])] {
            model.apply(Event::new(1, Source::Agent, Body::Stack { id, frames, cut: false }));
        }
        model.apply(Event::new(2, Source::Agent, Body::StackNames { id: 2, names: vec![frame("f"), frame("main")] }));
        assert_eq!(model.heap().stack_frames(), 4);
        let back = decode_model(&encode_model(&model).unwrap(), stored::NEWEST, u64::MAX).unwrap();
        assert_eq!((back.heap().stacks().len(), back.heap().stack_frames()), (2, 4));
    }

    /// The sums the heap keeps per group of pages are not stored either:
    /// read back, they are made again from the pages and the blocks, so
    /// that a cell summed a group at a time shows what it showed.
    #[test]
    fn a_keyframe_brings_back_the_sums_of_each_group_of_pages() {
        let mut model = Model::default();
        model.apply(Event::new(1, Source::Agent, Body::HeapTraced { from_start: true }));
        let base = 0x7f00_0000_0000u64;
        let alloc = |addr, size| Body::Alloc { addr, size, stack: 1 };
        // Small blocks, one freed; a block across two pages; a block of
        // 1 MiB, longer than a group of pages.
        for (i, body) in [
            alloc(base + 0x10, 100),
            alloc(base + 0x100, 300),
            alloc(base + 0xf00, 0x300),
            alloc(base + 0x4_0000, 1 << 20),
            Body::Free { addr: base + 0x10, size: None, stack: 0 },
        ]
        .into_iter()
        .enumerate()
        {
            model.apply(Event::new(2 + i as u64, Source::Agent, body));
        }
        let back = decode_model(&encode_model(&model).unwrap(), stored::NEWEST, u64::MAX).unwrap();
        back.heap().check_sums().unwrap();
        for (start, len) in [(base, 1 << 18), (base, 1 << 21), (base + 0x4_0000, 1 << 18)] {
            assert_eq!(back.heap().summary(start, start + len), model.heap().summary(start, start + len));
            assert_eq!(back.heap().largest_block(start, start + len), model.heap().largest_block(start, start + len));
        }
        assert_eq!(back.heap().summary(base, base + (1 << 21)).known_free, 100);
    }

    /// A keyframe holds the sites its writer's rule chose, which a reader
    /// given another rule must not show: each is chosen again, by the
    /// rule of the process that reads (here the built-in one, which this
    /// test binary never changes).
    #[test]
    fn a_keyframe_read_names_its_sites_by_the_readers_rule() {
        let mut model = Model::default();
        model.set_site_rule(SiteRule::skipping(["xmalloc"]));
        model.apply(Event::new(1, Source::Agent, Body::Stack { id: 1, frames: vec![0x10, 0x20], cut: false }));
        let names = vec![frame("xmalloc"), frame("parse_config(char const*)")];
        model.apply(Event::new(2, Source::Agent, Body::StackNames { id: 1, names }));
        assert_eq!(model.heap().stack(1).and_then(|s| s.site()), Some("parse_config(char const*)"));
        let back = decode_model(&encode_model(&model).unwrap(), stored::NEWEST, u64::MAX).unwrap();
        assert_eq!(back.site_rule(), &SiteRule::builtin());
        assert_eq!(back.heap().stack(1).and_then(|s| s.site()), Some("xmalloc"));
    }

    #[test]
    fn dense_scans_encode_compactly() {
        // Every other page of 1 GiB: 131 072 runs.
        let p = PageFlags(PageFlags::PRESENT);
        let runs: Vec<PageRun> = (0..131_072u64)
            .map(|i| 0x7f00_0000_0000 + 2 * i * PAGE_SIZE)
            .map(|s| PageRun { start: s, end: s + PAGE_SIZE, flags: p })
            .collect();
        let ev =
            Event::new(1, Source::PageScan, Body::PageRuns { start: 0x7f00_0000_0000, end: 0x7f00_4000_0000, runs });
        let raw = encode_events(&[ev], 1).unwrap();
        let packed = compress(&raw).unwrap();
        assert!(raw.len() < 131_072 * 4, "about three bytes per run before compression: {}", raw.len());
        assert!(packed.len() < 4096, "a regular pattern compresses to almost nothing: {}", packed.len());
    }

    /// The meter charges the events that say least, empty names, empty
    /// sources and the sources' smallest lines, no more than
    /// `budget::MOST_PER_BYTE` times their bytes, with what is made of
    /// them: postcard alone may decode what is that many times smaller than
    /// its budget.
    #[test]
    fn what_says_least_is_charged_within_the_most_per_byte() {
        let charged = |raw: &[u8]| {
            let (stored, left) = budget::metered::<StoredEvents>(raw, stored::NEWEST, u64::MAX).unwrap();
            (u64::MAX - left + restored_size(&stored)) as f64 / raw.len() as f64
        };
        let events: Vec<Event> =
            (0..1000).map(|_| Event::new(0, Source::Agent, Body::HeapTraced { from_start: false })).collect();
        let events = charged(&postcard::to_stdvec(&store(&events, 0)).unwrap());
        let names = charged(&postcard::to_stdvec(&(vec![""; 1000], Vec::<u8>::new(), Vec::<u8>::new())).unwrap());
        let empty: Vec<StoredSource> = vec![Vec::new(); 1000];
        let sources = charged(&postcard::to_stdvec(&(Vec::<u8>::new(), empty, Vec::<u8>::new())).unwrap());
        let least: Vec<StoredSource> = vec![vec![(0, 0, 0)]; 1000];
        let lines = charged(&postcard::to_stdvec(&(Vec::<u8>::new(), least, Vec::<u8>::new())).unwrap());
        assert!(events <= budget::MOST_PER_BYTE as f64, "an event that says least: {events:.1} per byte");
        assert!(names <= budget::MOST_PER_BYTE as f64, "an empty name: {names:.1} per byte");
        assert!(sources <= budget::MOST_PER_BYTE as f64, "an empty source: {sources:.1} per byte");
        assert!(lines <= budget::MOST_PER_BYTE as f64, "a source's line that says least: {lines:.1} per byte");
        assert!(events > 20.0 && names > 20.0, "{events:.1} and {names:.1} per byte");
    }
}
