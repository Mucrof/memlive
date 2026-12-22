//! Exporting a recording for other tools.
//!
//! - pprof: the live heap at a moment, as a profile with two sample types
//!   (live blocks and live bytes) per call stack, for `go tool pprof`,
//!   speedscope or any other pprof viewer; or a window of time, with four
//!   (blocks and bytes allocated in it, and those of them still live at its
//!   end). The format is a gzipped protocol buffer (github.com/google/pprof,
//!   proto/profile.proto); the handful of fields needed are written by hand
//!   below.
//! - JSON lines: the events, one object per line, for scripts.
//! - Chrome trace JSON: RSS and live heap as counters over time, one track
//!   per thread and the marks, for the Perfetto UI or chrome://tracing.
//! - CSV: the mappings and the live blocks at a moment, one per line.
//! - A recording: what a reader reads of another, written anew, for one that
//!   is redacted, or damaged (see [`mod@crate::repair`]).

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use mlv_core::heap::{StackId, TCACHE_STRUCT, WALKED};
use mlv_core::{Body, Collector, Event, Model};

use crate::file::{ChunkKind, ChunkMeta, Header, Reader, Writer, WriterConfig};
use crate::player::Player;
use crate::{codec, output};

/// Writes a recording to `path` from what `reader` reads, in the newest
/// version of the format, and returns how many events it holds, or snapshots
/// if it holds nothing else. `header` says what it is of and who writes it.
///
/// The events go through a writer as when they were recorded, which makes
/// the snapshots between them, the list of what they touched, and the
/// summary anew. Nothing of the file read is copied as it is, so nothing is
/// left of what a redacted reader leaves out, nor of what is damaged. The part
/// written is removed if not all of it could be: it would pass for the whole.
pub fn recording(reader: &mut Reader, header: &Header, path: &Path, cfg: WriterConfig) -> Result<u64> {
    recording_with(reader, header, path, cfg, None)
}

/// [`recording`], and at its end the recorder's warning `last`, if there is
/// one. A recording of snapshots holds no events, and none is added.
pub(crate) fn recording_with(
    reader: &mut Reader,
    header: &Header,
    path: &Path,
    cfg: WriterConfig,
    last: Option<String>,
) -> Result<u64> {
    let chunks = reader.chunks();
    let first = chunks.first().context("the recording is empty")?;
    let events = chunks.iter().any(|c| c.kind == ChunkKind::Events);
    let cfg = match (events, first.kind) {
        // Its snapshots are all it holds, and a replay makes its curves from
        // them.
        (false, _) => WriterConfig { snapshots_every: Some(Duration::MAX), summarizer: None, ..cfg },
        // It begins with a snapshot (a window of a longer session, or a
        // child's, which had its parent's memory): a summary would lack what
        // came before the first event.
        (true, ChunkKind::Keyframe) => WriterConfig { summarizer: None, ..cfg },
        (true, _) => cfg,
    };
    let mut writer = Writer::create(path, header, cfg)?;
    let copied = if events {
        copy_events(reader, &chunks, &mut writer).and_then(|n| match last {
            Some(text) => {
                let at = writer.model().last_ts_ns();
                writer.push(Event::warning(at, Collector::Recorder, text)).map(|()| n + 1)
            }
            None => Ok(n),
        })
    } else {
        copy_snapshots(reader, &chunks, &mut writer)
    };
    copied.and_then(|n| writer.finish().map(|()| n)).inspect_err(|_| {
        let _ = output::as_owner(cfg.owner, || std::fs::remove_file(path));
    })
}

/// Records the events of `chunks` from where the first of them begins, with
/// the memory contents kept at marks.
///
/// Where events are missing, the model the writer keeps does not know what
/// they did. It goes on from the next snapshot read, which was made with them,
/// as a replay does.
fn copy_events(reader: &mut Reader, chunks: &[ChunkMeta], writer: &mut Writer) -> Result<u64> {
    let snapshots = chunks.iter().filter(|c| c.kind == ChunkKind::Keyframe);
    let mut snapshots = snapshots.peekable();
    if chunks.first().is_some_and(|c| c.kind == ChunkKind::Keyframe) {
        let mut model = reader.read_keyframe(snapshots.next().expect("the first chunk"))?;
        model.restart_count();
        writer.start_from(model)?;
    }
    let contents: HashMap<u64, ChunkMeta> =
        chunks.iter().filter(|c| c.kind == ChunkKind::Contents).map(|c| (c.t_first, *c)).collect();
    // Before the event at `at`, and after the last one.
    let mut set_right = |reader: &mut Reader, writer: &mut Writer, at: u64| -> Result<()> {
        let mut made_here = None;
        while let Some(k) = snapshots.next_if(|k| k.first_index <= at) {
            made_here = Some(k).filter(|k| k.first_index == at);
        }
        match made_here {
            Some(k) if writer.model().ledger().in_gap().is_some() => match reader.read_keyframe(k) {
                Ok(model) => writer.go_on_from(model),
                // Damaged too: the next one will do.
                Err(_) => Ok(()),
            },
            _ => Ok(()),
        }
    };
    let mut at = 0;
    for c in chunks.iter().filter(|c| c.kind == ChunkKind::Events) {
        at = c.first_index;
        for e in reader.read_events(c)? {
            set_right(reader, writer, at)?;
            writer.push(with_contents(reader, &contents, e))?;
            at += 1;
        }
    }
    set_right(reader, writer, at)?;
    Ok(writer.events_written())
}

/// `event`, with the bytes of the memory it describes if it is of contents
/// kept at a mark and a chunk of `held`, by its time, still holds them.
fn with_contents(reader: &mut Reader, held: &HashMap<u64, ChunkMeta>, event: Event) -> Event {
    if !matches!(event.body, Body::Contents(_)) {
        return event;
    }
    match held.get(&event.ts_ns).and_then(|c| reader.read_contents(c).ok()) {
        Some(capture) => Event { body: Body::Contents(Arc::new(capture)), ..event },
        None => event,
    }
}

/// Writes the snapshots of `chunks`, which no events tell between, and the
/// memory contents kept at marks.
fn copy_snapshots(reader: &mut Reader, chunks: &[ChunkMeta], writer: &mut Writer) -> Result<u64> {
    let mut snapshots = 0;
    for c in chunks {
        match c.kind {
            ChunkKind::Keyframe => {
                let model = reader.read_keyframe(c)?;
                let (blocks, frames) = (model.heap().len() as u64, model.heap().stack_frames());
                writer.add_keyframe(codec::encode_model(&model)?, c.first_index, c.t_last, blocks, frames)?;
                snapshots += 1;
            }
            ChunkKind::Contents => {
                writer.add_contents(Arc::new(reader.read_contents(c)?), c.t_first, c.first_index)?;
            }
            _ => {}
        }
    }
    Ok(snapshots)
}

// ----- a minimal protocol buffer writer --------------------------------------

fn varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

/// Field header: number and wire type (0 varint, 2 length-delimited).
fn key(out: &mut Vec<u8>, field: u32, wire: u8) {
    varint(out, ((field as u64) << 3) | wire as u64);
}

fn int_field(out: &mut Vec<u8>, field: u32, v: u64) {
    if v != 0 {
        key(out, field, 0);
        varint(out, v);
    }
}

fn bytes_field(out: &mut Vec<u8>, field: u32, bytes: &[u8]) {
    key(out, field, 2);
    varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

fn packed_field(out: &mut Vec<u8>, field: u32, values: &[u64]) {
    let mut inner = Vec::new();
    for &v in values {
        varint(&mut inner, v);
    }
    bytes_field(out, field, &inner);
}

#[derive(Default)]
struct Strings {
    table: Vec<String>,
    index: HashMap<String, u64>,
}

impl Strings {
    fn new() -> Strings {
        let mut s = Strings::default();
        s.get(""); // index 0 must be the empty string
        s
    }

    fn get(&mut self, s: &str) -> u64 {
        if let Some(&i) = self.index.get(s) {
            return i;
        }
        let i = self.table.len() as u64;
        self.table.push(s.to_string());
        self.index.insert(s.to_string(), i);
        i
    }
}

/// A profile with the given sample types (name, unit) and, per call stack,
/// one value of each; names of frames from `model`'s heap, the files they
/// lie in from its mappings.
///
/// - One location per distinct frame address. Its lines are the functions
///   of the frame's source, innermost first, each at its line: pprof's own
///   order for functions inlined at an address, in which "the last entry
///   represents the caller into which the preceding entries were inlined".
///   A frame not named stands as its address.
/// - One function per name and file, with its file's path.
/// - One mapping per file mapping that holds a frame, as the model has it
///   at the profile's moment, marked as having functions, file names, line
///   numbers and inlined frames, so that pprof does not name them again.
///   Its build ID is read from the file at its path if that file is still
///   the one mapped (see [`build_id`]). A program that executed another
///   while watched gets none: the stacks of the program before would be
///   given the files of the one after.
/// - A stack cut at the frames kept ends in a location of its own, with no
///   address, named "[cut at N frames]": pprof shows the cut where the
///   missing callers would be.
fn profile(
    model: &Model,
    types: &[(&str, &str)],
    samples: &[(StackId, Vec<u64>)],
    time_ns: u64,
    duration_ns: u64,
) -> Vec<u8> {
    let heap = model.heap();
    let mut strings = Strings::new();
    let mut out = Vec::new();
    // sample_type = 1
    for (ty, unit) in types {
        let mut vt = Vec::new();
        int_field(&mut vt, 1, strings.get(ty));
        int_field(&mut vt, 2, strings.get(unit));
        bytes_field(&mut out, 1, &vt);
    }
    let mut ids = Ids { with_mappings: model.execs().is_empty(), ..Ids::default() };
    for (id, values) in samples {
        let mut loc_ids = Vec::new();
        if let Some(st) = heap.stack(*id) {
            for (i, &addr) in st.frames.iter().enumerate() {
                if let Some(&loc) = ids.at.get(&addr) {
                    loc_ids.push(loc);
                    continue;
                }
                let mut lines: Vec<(u64, u64)> =
                    st.source(i).map(|l| (ids.function(l.function, l.file.map(|f| &**f)), u64::from(l.line))).collect();
                if lines.is_empty() {
                    lines.push((ids.function(&format!("{addr:#x}"), None), 0));
                }
                let mapping = ids.mapping(model, addr);
                loc_ids.push(ids.location(addr, mapping, lines));
            }
            if st.cut {
                let loc = match ids.cuts.get(&st.frames.len()) {
                    Some(&loc) => loc,
                    None => {
                        let lines = vec![(ids.function(&format!("[cut at {} frames]", st.frames.len()), None), 0)];
                        let loc = ids.location(0, 0, lines);
                        ids.cuts.insert(st.frames.len(), loc);
                        loc
                    }
                };
                loc_ids.push(loc);
            }
        }
        let mut sample = Vec::new();
        packed_field(&mut sample, 1, &loc_ids);
        packed_field(&mut sample, 2, values);
        bytes_field(&mut out, 2, &sample);
    }
    // mapping = 3
    for mapping in &ids.mappings {
        let mut m = Vec::new();
        int_field(&mut m, 1, mapping.id);
        int_field(&mut m, 2, mapping.start);
        int_field(&mut m, 3, mapping.end);
        int_field(&mut m, 4, mapping.offset);
        int_field(&mut m, 5, strings.get(&mapping.path));
        if let Some(build) = &mapping.build {
            int_field(&mut m, 6, strings.get(build));
        }
        for has in 7..=10 {
            int_field(&mut m, has, 1);
        }
        bytes_field(&mut out, 3, &m);
    }
    // location = 4
    for location in &ids.locations {
        let mut loc = Vec::new();
        int_field(&mut loc, 1, location.id);
        if location.mapping != 0 {
            int_field(&mut loc, 2, location.mapping);
        }
        int_field(&mut loc, 3, location.addr);
        for &(f, number) in &location.lines {
            let mut line = Vec::new();
            int_field(&mut line, 1, f);
            if number != 0 {
                int_field(&mut line, 2, number);
            }
            bytes_field(&mut loc, 4, &line);
        }
        bytes_field(&mut out, 4, &loc);
    }
    // function = 5
    let mut by_id: Vec<(&(String, Option<String>), &u64)> = ids.functions.iter().collect();
    by_id.sort_by_key(|(_, id)| **id);
    for ((name, file), id) in by_id {
        let mut f = Vec::new();
        int_field(&mut f, 1, *id);
        let n = strings.get(name);
        int_field(&mut f, 2, n);
        int_field(&mut f, 3, n);
        if let Some(file) = file {
            int_field(&mut f, 4, strings.get(file));
        }
        bytes_field(&mut out, 5, &f);
    }
    for s in &strings.table {
        bytes_field(&mut out, 6, s.as_bytes());
    }
    int_field(&mut out, 9, time_ns);
    int_field(&mut out, 10, duration_ns);
    out
}

/// The ids a profile gives its locations, functions and mappings, from 1,
/// with what each holds.
#[derive(Default)]
struct Ids {
    /// Whether frames get the mappings that hold them (see [`profile`]).
    with_mappings: bool,
    /// The location of each frame address, and of each stack cut at so many
    /// frames.
    at: BTreeMap<u64, u64>,
    cuts: BTreeMap<usize, u64>,
    locations: Vec<Location>,
    functions: HashMap<(String, Option<String>), u64>,
    /// The mapping of each mapping's start.
    mapping_at: BTreeMap<u64, u64>,
    mappings: Vec<Mapping>,
}

/// A location of a profile: a frame's address, and its lines, each a
/// function's id and its line (0 where not known).
struct Location {
    id: u64,
    addr: u64,
    /// The mapping that holds the address; 0 for none.
    mapping: u64,
    lines: Vec<(u64, u64)>,
}

/// A mapping of a profile: a file mapped from `offset` at `[start, end)`.
struct Mapping {
    id: u64,
    start: u64,
    end: u64,
    offset: u64,
    path: String,
    build: Option<String>,
}

impl Ids {
    fn location(&mut self, addr: u64, mapping: u64, lines: Vec<(u64, u64)>) -> u64 {
        let id = self.locations.len() as u64 + 1;
        if addr != 0 {
            self.at.insert(addr, id);
        }
        self.locations.push(Location { id, addr, mapping, lines });
        id
    }

    fn function(&mut self, name: &str, file: Option<&str>) -> u64 {
        let next = self.functions.len() as u64 + 1;
        *self.functions.entry((name.to_string(), file.map(str::to_string))).or_insert(next)
    }

    /// The mapping of the file mapping that holds the return address
    /// `addr` in `model`, or 0.
    fn mapping(&mut self, model: &Model, addr: u64) -> u64 {
        if !self.with_mappings {
            return 0;
        }
        let Some(v) = model.vma_at(addr.saturating_sub(1)) else { return 0 };
        let Some(path) = v.name.as_deref().filter(|p| p.starts_with('/') && v.inode != 0) else { return 0 };
        if let Some(&id) = self.mapping_at.get(&v.start) {
            return id;
        }
        let id = self.mappings.len() as u64 + 1;
        let build = build_id(path, v.dev, v.inode);
        let (start, end, offset, path) = (v.start, v.end, v.offset, path.to_string());
        self.mappings.push(Mapping { id, start, end, offset, path, build });
        self.mapping_at.insert(v.start, id);
        id
    }
}

/// The GNU build ID of the file at `path`, in hexadecimal, if that file is
/// still the one a mapping held: a regular file of device `dev` and inode
/// `inode`. On another machine, or after a rebuild, there is none. Only the
/// ELF headers and the note that holds it are read; a path that is no
/// regular file is not opened, as a FIFO would make the export wait.
fn build_id(path: &str, dev: (u32, u32), inode: u64) -> Option<String> {
    use object::Object as _;
    use std::os::unix::fs::MetadataExt as _;
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.ino() != inode || device(meta.dev()) != dev {
        return None;
    }
    let data = object::ReadCache::new(std::fs::File::open(path).ok()?);
    let id = object::File::parse(&data).ok()?.build_id().ok()??;
    Some(id.iter().map(|b| format!("{b:02x}")).collect())
}

/// The major and minor numbers of device `dev`, as Linux encodes them and
/// /proc's maps show them.
fn device(dev: u64) -> (u32, u32) {
    let major = ((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff);
    let minor = (dev & 0xff) | ((dev >> 12) & !0xff);
    (major as u32, minor as u32)
}

/// The live heap of `model` as an uncompressed pprof profile, taken at
/// `unix_ns`, in nanoseconds since the Unix epoch as pprof wants it (the
/// recording's own times count from the machine's boot).
pub fn pprof_profile(model: &Model, unix_ns: u64) -> Vec<u8> {
    let heap = model.heap();
    let mut stacks: Vec<(StackId, Vec<u64>)> = heap
        .sites()
        .iter()
        .filter(|(_, t)| t.live_count > 0)
        .map(|(id, t)| (*id, vec![t.live_count, t.live_bytes]))
        .collect();
    stacks.sort_by_key(|(id, _)| *id);
    profile(model, &[("inuse_objects", "count"), ("inuse_space", "bytes")], &stacks, unix_ns, 0)
}

/// What a call stack allocated in a window of time (see [`window`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WindowTally {
    /// Successful allocation calls in the window (malloc, calloc, realloc,
    /// operator new and the like): a realloc allocates its new block.
    pub alloc_count: u64,
    pub alloc_bytes: u64,
    /// Blocks allocated in the window and still live at its end.
    pub live_count: u64,
    pub live_bytes: u64,
}

/// A window of time `(from, to]` of a recording, per call stack.
#[derive(Clone, Debug)]
pub struct Window {
    pub from_ns: u64,
    pub to_ns: u64,
    pub stacks: BTreeMap<StackId, WindowTally>,
}

/// Replays the recording from `from` to `to` and tallies, per call stack,
/// what was allocated after `from` up to `to` included, and what of it is
/// still live at `to`. The player is left at `to`, whose model has the
/// names of the stacks.
pub fn window(player: &mut Player, from: u64, to: u64) -> Result<Window> {
    player.seek_window(from)?;
    let mut stacks: BTreeMap<StackId, WindowTally> = BTreeMap::new();
    let mut allocated = |stack: StackId, size: u64| {
        let t = stacks.entry(stack).or_default();
        t.alloc_count += 1;
        t.alloc_bytes += size;
    };
    player.advance_to(to, |_, e| {
        match &e.body {
            Body::Alloc { addr, size, stack } if *addr != 0 => allocated(*stack, *size),
            Body::Realloc { new, size, stack, .. } if *new != 0 => allocated(*stack, *size),
            _ => {}
        }
        false
    })?;
    // Blocks found by a heap walk were allocated before tracing, whenever
    // the walk found them.
    for (_, al) in player.model().heap().allocations() {
        if al.born_ns > from && al.born_ns <= to && al.stack != WALKED && al.stack != TCACHE_STRUCT {
            let t = stacks.entry(al.stack).or_default();
            t.live_count += 1;
            t.live_bytes += al.size;
        }
    }
    Ok(Window { from_ns: from, to_ns: to, stacks })
}

/// A window as an uncompressed pprof profile with four sample types, as Go
/// heap profiles have them: blocks and bytes allocated in the window, and
/// those of them still live at its end. Names come from `model`'s heap. The
/// window starts at `start_unix_ns`, its start in nanoseconds since the Unix
/// epoch.
pub fn pprof_window_profile(model: &Model, w: &Window, start_unix_ns: u64) -> Vec<u8> {
    let samples: Vec<(StackId, Vec<u64>)> =
        w.stacks.iter().map(|(id, t)| (*id, vec![t.alloc_count, t.alloc_bytes, t.live_count, t.live_bytes])).collect();
    let types =
        [("alloc_objects", "count"), ("alloc_space", "bytes"), ("inuse_objects", "count"), ("inuse_space", "bytes")];
    profile(model, &types, &samples, start_unix_ns, w.to_ns - w.from_ns)
}

/// A window as a gzipped pprof profile.
pub fn pprof_window(model: &Model, w: &Window, start_unix_ns: u64) -> Result<Vec<u8>> {
    gzip(&pprof_window_profile(model, w, start_unix_ns))
}

fn gzip(bytes: &[u8]) -> Result<Vec<u8>> {
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(bytes)?;
    gz.finish().context("cannot compress the profile")
}

/// The live heap as a gzipped pprof profile, as pprof tools expect it,
/// taken at `unix_ns` (see [`pprof_profile`]).
pub fn pprof(model: &Model, unix_ns: u64) -> Result<Vec<u8>> {
    gzip(&pprof_profile(model, unix_ns))
}

// ----- JSON lines ----------------------------------------------------------------

/// One event as a JSON object on one line: `t` (seconds from `first`),
/// `ts_ns`, `tid`, `src`, `kind` (the event's name, as `Alloc` or `Map`) and
/// the event's own fields, by the names of mlv-core's `Body` (see
/// [`JsonLines`]).
pub fn json_line(e: &Event, first: u64) -> Result<String> {
    let mut line = Vec::new();
    JsonLines::default().write(&mut line, e, first)?;
    line.pop();
    Ok(String::from_utf8(line)?)
}

/// Writes events as lines of JSON (see [`json_line`]), each ended by a new
/// line, without building a `serde_json::Value`: the body is written by serde
/// into a buffer kept from one event to the next, and its members follow the
/// event's own. A member of the body named as one of the event's own (`tid` in
/// `ThreadStart`) takes its place; a body that is a value but not an object is
/// the line's `value`.
#[derive(Default)]
pub struct JsonLines {
    scratch: Vec<u8>,
    /// For each kind of body met, which of the event's own members
    /// ([`OWN`], one bit each) it has itself. Found once per kind: serde
    /// writes every member of a kind of body, always the same ones.
    kinds: Vec<(Box<[u8]>, u8)>,
}

/// The event's own members of a line, which come before the body's.
const OWN: [&[u8]; 5] = [b"t", b"ts_ns", b"tid", b"src", b"kind"];

impl JsonLines {
    /// Writes `e` as a line, `t` counted from `first`.
    pub fn write(&mut self, out: &mut impl Write, e: &Event, first: u64) -> Result<()> {
        let JsonLines { scratch, kinds } = self;
        scratch.clear();
        serde_json::to_writer(&mut *scratch, &e.body)?;
        // Serde writes an enum as "Variant", or as {"Variant":VALUE}; a
        // variant's name holds no quote.
        let (kind, members) = match scratch.first() {
            Some(b'{') => {
                let name_end = 2 + scratch[2..].iter().position(|&b| b == b'"').context("a variant's name")?;
                let value = &scratch[name_end + 2..scratch.len() - 1];
                let members = match value.first() {
                    Some(b'{') => Members::Object(&value[1..value.len() - 1]),
                    _ => Members::Value(value),
                };
                (&scratch[1..=name_end], members)
            }
            _ => (&scratch[..], Members::Object(&[])),
        };
        let shadowed = match kinds.iter().find(|(k, _)| **k == *kind) {
            Some(&(_, bits)) => bits,
            None => {
                let bits = match members {
                    Members::Object(m) => own_members(m),
                    Members::Value(_) => 0,
                };
                kinds.push((kind.into(), bits));
                bits
            }
        };
        let mut opened = false;
        if shadowed & 1 == 0 {
            json_key(out, &mut opened, OWN[0])?;
            serde_json::to_writer(&mut *out, &(e.ts_ns.saturating_sub(first) as f64 / 1e9))?;
        }
        if shadowed & 2 == 0 {
            json_key(out, &mut opened, OWN[1])?;
            serde_json::to_writer(&mut *out, &e.ts_ns)?;
        }
        if shadowed & 4 == 0 {
            json_key(out, &mut opened, OWN[2])?;
            serde_json::to_writer(&mut *out, &e.tid)?;
        }
        if shadowed & 8 == 0 {
            json_key(out, &mut opened, OWN[3])?;
            serde_json::to_writer(&mut *out, &e.src)?;
        }
        if shadowed & 16 == 0 {
            json_key(out, &mut opened, OWN[4])?;
            out.write_all(kind)?;
        }
        match members {
            Members::Object([]) => {}
            Members::Object(m) => {
                out.write_all(if std::mem::replace(&mut opened, true) { b"," } else { b"{" })?;
                out.write_all(m)?;
            }
            Members::Value(v) => {
                json_key(out, &mut opened, b"value")?;
                out.write_all(v)?;
            }
        }
        out.write_all(if opened { b"}\n" } else { b"{}\n" })?;
        Ok(())
    }
}

/// Writes the key of the next member of a line: after the brace that
/// opens it, or after a comma.
fn json_key(out: &mut impl Write, opened: &mut bool, key: &[u8]) -> std::io::Result<()> {
    out.write_all(if std::mem::replace(opened, true) { b",\"" } else { b"{\"" })?;
    out.write_all(key)?;
    out.write_all(b"\":")
}

/// What a body holds besides its kind, as serde_json wrote it.
#[derive(Clone, Copy)]
enum Members<'a> {
    /// The members of an object, without its braces.
    Object(&'a [u8]),
    /// Any other value.
    Value(&'a [u8]),
}

/// Which of the event's own members ([`OWN`], one bit each) the members of
/// a JSON object as serde_json writes them (without the braces) have, at
/// their own level.
fn own_members(members: &[u8]) -> u8 {
    let mut bits = 0;
    let mut i = 0;
    while i < members.len() {
        let end = skip_string(members, i);
        if let Some(key) = members.get(i + 1..end.saturating_sub(1)) {
            for (bit, own) in OWN.iter().enumerate() {
                if key == *own {
                    bits |= 1 << bit;
                }
            }
        }
        i = skip_value(members, end + 1) + 1;
    }
    bits
}

/// Where the string that starts at `i` (a quote) ends: after its closing
/// quote.
fn skip_string(s: &[u8], i: usize) -> usize {
    let mut j = i + 1;
    while j < s.len() {
        match s[j] {
            b'\\' => j += 2,
            b'"' => return j + 1,
            _ => j += 1,
        }
    }
    s.len()
}

/// Where the value that starts at `i` ends: at the comma after it, or at
/// the end.
fn skip_value(s: &[u8], mut i: usize) -> usize {
    let mut depth = 0usize;
    while i < s.len() {
        match s[i] {
            b'"' => {
                i = skip_string(s, i);
                continue;
            }
            b'{' | b'[' => depth += 1,
            b'}' | b']' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => return i,
            _ => {}
        }
        i += 1;
    }
    s.len()
}

/// The events of `(from, to]` as JSON lines, after the call stacks known at
/// `from` (as `Stack` and `StackNames` lines), so that every stack the
/// window's allocations name is in the output. A stack whose names came only
/// after `to` has them in a line at the end, if the player knows them (see
/// [`Player::go_to_named_end`]). Residency scans and other
/// observations are events too, and come along. Each line is written as
/// it is made, and the window's events are read without being applied to
/// the model; returns how many events were written.
pub fn jsonl(player: &mut Player, from: u64, to: u64, out: &mut impl Write) -> Result<u64> {
    let (first, _) = player.time_range().context("the recording is empty")?;
    player.seek_window(from)?;
    let mut n = 0u64;
    let mut lines = JsonLines::default();
    let mut stacks: Vec<_> =
        player.model().heap().stacks().map(|(id, st)| (id, st.frames.clone(), st.cut, st.frame_names())).collect();
    stacks.sort_by_key(|&(id, ..)| id);
    let of_memlive = |ts_ns, body| Event { ts_ns, tid: 0, src: mlv_core::Source::Launcher, body };
    // The stacks written so far without their names.
    let mut unnamed = BTreeSet::new();
    for (id, frames, cut, names) in stacks {
        lines.write(out, &of_memlive(from, Body::Stack { id, frames, cut }), first)?;
        if names.is_empty() {
            unnamed.insert(id);
        } else {
            lines.write(out, &of_memlive(from, Body::StackNames { id, names }), first)?;
        }
    }
    let mut failed = None;
    player.read_ahead(to, |e| {
        match &e.body {
            Body::Stack { id, .. } => _ = unnamed.insert(*id),
            Body::StackNames { id, .. } => _ = unnamed.remove(id),
            _ => {}
        }
        match lines.write(out, e, first) {
            Ok(()) => {
                n += 1;
                false
            }
            Err(err) => {
                failed = Some(err);
                true
            }
        }
    })?;
    if let Some(e) = failed {
        return Err(e);
    }
    for id in unnamed {
        let names = player.names().and_then(|known| known.get(id)).map(|st| st.frame_names()).unwrap_or_default();
        if !names.is_empty() {
            lines.write(out, &of_memlive(to, Body::StackNames { id, names }), first)?;
        }
    }
    Ok(n)
}

// ----- CSV ---------------------------------------------------------------------

/// A field of the CSV export. Quoted when it holds a separator, a quote or
/// a line break, a carriage return included, which spreadsheets also break
/// lines at. A field that would start a formula (with `=`, `+`, `-` or `@`,
/// or a tab or a carriage return, which some spreadsheets skip before one)
/// is written after a `'`, which makes spreadsheets read it as text: a name
/// the program chose cannot run when the file is opened.
fn csv_field(s: &str) -> Cow<'_, str> {
    let formula = s.starts_with(['=', '+', '-', '@', '\t', '\r']);
    if formula || s.contains([',', '"', '\n', '\r']) {
        Cow::Owned(format!("\"{}{}\"", if formula { "'" } else { "" }, s.replace('"', "\"\"")))
    } else {
        Cow::Borrowed(s)
    }
}

/// Mappings and live blocks, one per line, written as they are made. Names
/// that would start a formula are written after a `'` (see `csv_field`).
pub fn csv(model: &Model, out: &mut impl Write) -> Result<()> {
    out.write_all(b"type,start,end,size,perms,kind,name,tid,site\n")?;
    for v in model.vmas() {
        writeln!(
            out,
            "mapping,{:#x},{:#x},{},{},{},{},,",
            v.start,
            v.end,
            v.len(),
            v.perms,
            v.kind.label(),
            csv_field(v.display_name())
        )?;
    }
    let heap = model.heap();
    for (a, al) in heap.allocations() {
        let site = heap.stack(al.stack).and_then(|s| s.site()).unwrap_or("");
        writeln!(out, "block,{a:#x},{:#x},{},,,,{},{}", a + al.size, al.size, al.tid, csv_field(site))?;
    }
    Ok(())
}

// ----- Chrome trace JSON -----------------------------------------------------------

fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Writes the elements of a JSON array, a comma and a new line between two.
struct Elements<'a, W: Write> {
    out: &'a mut W,
    first: bool,
}

impl<W: Write> Elements<'_, W> {
    fn push(&mut self, element: std::fmt::Arguments) -> std::io::Result<()> {
        if !std::mem::take(&mut self.first) {
            self.out.write_all(b",\n")?;
        }
        self.out.write_fmt(element)
    }
}

/// The whole recording as a Chrome trace: RSS and live heap counters
/// (sampled every `step_ns` of recorded time, and written where they changed),
/// a track per thread from its start to its exit, and the marks. Written as it
/// is made.
pub fn chrome_trace(player: &mut Player, step_ns: u64, out: &mut impl Write) -> Result<()> {
    let (first, last) = player.time_range().context("the recording is empty")?;
    let us = |t: u64| t.saturating_sub(first) as f64 / 1000.0;
    let pid = 1;
    let mut thread_start: HashMap<u32, (u64, String)> = HashMap::new();
    player.seek_index(0)?;
    out.write_all(b"{\"traceEvents\":[\n")?;
    let mut events = Elements { out, first: true };
    let mut t = first;
    // The counters written last: a trace holds each value until the next.
    let (mut memory, mut heap) = (None, None);
    loop {
        let mut failed = None;
        player.advance_to(t, |_, e| {
            let written = match &e.body {
                Body::ThreadStart { tid, name } => {
                    thread_start.entry(*tid).or_insert((e.ts_ns, name.to_string()));
                    Ok(())
                }
                Body::ThreadRename { tid, name } => {
                    if let Some(s) = thread_start.get_mut(tid) {
                        s.1 = name.to_string();
                    }
                    Ok(())
                }
                Body::ThreadExit { tid } => match thread_start.remove(tid) {
                    Some((start, name)) => events.push(format_args!(
                        r#"{{"name":{},"ph":"X","pid":{pid},"tid":{tid},"ts":{:.3},"dur":{:.3}}}"#,
                        json_str(&name),
                        us(start),
                        us(e.ts_ns) - us(start)
                    )),
                    None => Ok(()),
                },
                Body::Mark { label } => events.push(format_args!(
                    r#"{{"name":{},"ph":"i","s":"g","pid":{pid},"tid":0,"ts":{:.3}}}"#,
                    json_str(label),
                    us(e.ts_ns)
                )),
                Body::Fork { child, name } => events.push(format_args!(
                    r#"{{"name":{},"ph":"i","s":"p","pid":{pid},"tid":{},"ts":{:.3}}}"#,
                    json_str(&format!("child process {child} ({name})")),
                    e.tid,
                    us(e.ts_ns)
                )),
                _ => Ok(()),
            };
            match written {
                Ok(()) => false,
                Err(err) => {
                    failed = Some(err);
                    true
                }
            }
        })?;
        if let Some(e) = failed {
            return Err(e.into());
        }
        let m = player.model();
        let c = m.counters();
        // The end is always written: a counter's track ends at its last value.
        let now = Some((c.rss, c.rss_anon, c.rss_file, c.swap));
        if memory != now || t >= last {
            memory = now;
            events.push(format_args!(
                r#"{{"name":"memory","ph":"C","pid":{pid},"ts":{:.3},"args":{{"rss":{},"anon":{},"file":{},"swap":{}}}}}"#,
                us(t),
                c.rss,
                c.rss_anon,
                c.rss_file,
                c.swap
            ))?;
        }
        let h = m.heap().total();
        let now = m.heap().since_ns.map(|_| (h.live_bytes, h.live_count));
        if now.is_some() && (heap != now || t >= last) {
            heap = now;
            events.push(format_args!(
                r#"{{"name":"heap","ph":"C","pid":{pid},"ts":{:.3},"args":{{"live bytes":{},"live blocks":{}}}}}"#,
                us(t),
                h.live_bytes,
                h.live_count
            ))?;
        }
        if t >= last {
            break;
        }
        t = player.next_step(t, step_ns, last)?;
    }
    // Threads still running at the end, by their start (a map's order
    // would change from one export to the next).
    let mut running: Vec<_> = thread_start.into_iter().collect();
    running.sort_by_key(|(tid, (start, _))| (*start, *tid));
    for (tid, (start, name)) in running {
        events.push(format_args!(
            r#"{{"name":{},"ph":"X","pid":{pid},"tid":{tid},"ts":{:.3},"dur":{:.3}}}"#,
            json_str(&name),
            us(start),
            us(last) - us(start)
        ))?;
    }
    events.out.write_all(b"\n]}\n")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use mlv_core::{Event, Source};

    /// The line `json_line` made before exports were streamed, through a
    /// `serde_json::Value` per event: the reference the streamed lines must
    /// equal.
    fn value_line(e: &Event, first: u64) -> serde_json::Value {
        use serde_json::{Map, Value};
        let mut obj = Map::new();
        obj.insert("t".into(), Value::from(e.ts_ns.saturating_sub(first) as f64 / 1e9));
        obj.insert("ts_ns".into(), Value::from(e.ts_ns));
        obj.insert("tid".into(), Value::from(e.tid));
        obj.insert("src".into(), serde_json::to_value(e.src).unwrap());
        match serde_json::to_value(&e.body).unwrap() {
            Value::String(kind) => {
                obj.insert("kind".into(), Value::String(kind));
            }
            Value::Object(outer) => {
                for (kind, fields) in outer {
                    obj.insert("kind".into(), Value::String(kind));
                    match fields {
                        Value::Object(fields) => obj.extend(fields),
                        other => {
                            obj.insert("value".into(), other);
                        }
                    }
                }
            }
            other => {
                obj.insert("value".into(), other);
            }
        }
        Value::Object(obj)
    }

    /// Lines written as they are made hold what the lines built as values held,
    /// for events of every shape: fields, a nested structure, a newtype around
    /// a structure or a list, a field named as one of the event's own (which
    /// takes its place), and strings that look like keys.
    #[test]
    fn streamed_json_lines_hold_what_values_held() {
        let vma = mlv_core::Vma {
            start: 0x1000,
            end: 0x3000,
            perms: mlv_core::Perms::parse("rw-p").unwrap(),
            offset: 0,
            dev: (8, 1),
            inode: 7,
            kind: mlv_core::VmaKind::Heap,
            name: Some("[heap]".into()),
        };
        let bodies = vec![
            Body::Alloc { addr: 0x10, size: 100, stack: 1 },
            Body::Free { addr: 0x10, size: None, stack: 2 },
            Body::Realloc { old: 0x10, new: 0x20, size: 60, begin_ns: 4, stack: 1 },
            Body::ThreadStart { tid: 77, name: "worker \"one\"".into() },
            Body::ThreadExit { tid: 77 },
            Body::Exit(mlv_core::ExitInfo::from_wait_status(3 << 8)),
            Body::Mark { label: "a\",\"tid\":5,\"x\":{\"y\":[1,{\"z\":\"\\\"}]}\u{1b}]0;t\u{7}".into() },
            Body::HeapTraced { from_start: true },
            Body::Stack { id: 3, frames: vec![0x10, 0x20], cut: false },
            Body::StackNames { id: 3, names: vec!["make_a".into(), "main".into()] },
            Body::Usage(Vec::new()),
            Body::Counters(Box::new(mlv_core::Counters { rss: 5, ..Default::default() })),
            Body::map(vma),
            Body::Fork { child: 9, name: "child".into() },
        ];
        // One writer for all, each kind met twice: the second time, what it
        // shadows is known already.
        let mut lines = JsonLines::default();
        let mut out = Vec::new();
        let events: Vec<Event> = bodies
            .into_iter()
            .enumerate()
            .flat_map(|(i, body)| {
                let e = Event { ts_ns: 1_500_000_000 + i as u64, tid: 4242, src: Source::Agent, body };
                [e.clone(), Event { ts_ns: e.ts_ns + 7, ..e }]
            })
            .collect();
        for e in &events {
            lines.write(&mut out, e, 1_000_000_000).unwrap();
        }
        let text = String::from_utf8(out).unwrap();
        assert_eq!(text.lines().count(), events.len());
        for (line, e) in text.lines().zip(&events) {
            let streamed: serde_json::Value = serde_json::from_str(line).unwrap();
            assert_eq!(streamed, value_line(e, 1_000_000_000), "{line}");
            assert_eq!(json_line(e, 1_000_000_000).unwrap(), line);
        }
    }

    #[test]
    fn varints_and_fields_follow_the_protobuf_encoding() {
        let mut v = Vec::new();
        varint(&mut v, 300);
        assert_eq!(v, [0xac, 0x02]);
        let mut f = Vec::new();
        int_field(&mut f, 1, 150);
        assert_eq!(f, [0x08, 0x96, 0x01]);
    }

    /// CSV that spreadsheets cannot run: a field that would start a formula is
    /// text, and a carriage return is quoted.
    #[test]
    fn csv_fields_start_no_formula_and_break_no_line() {
        assert_eq!(csv_field("make_thing"), "make_thing");
        assert_eq!(csv_field("a,b"), "\"a,b\"");
        assert_eq!(csv_field("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_field("a\rb"), "\"a\rb\"");
        assert_eq!(csv_field("operator-"), "operator-");
        for formula in ["=HYPERLINK(\"http://x\";\"y\")", "+1+1", "-2+3", "@SUM(A1:A2)", "\t=1", "\r=1"] {
            let field = csv_field(formula);
            assert!(field.starts_with("\"'") && field.ends_with('"'), "{formula:?} as {field}");
        }
        // Through the export: a mapping and a site named as formulas.
        let mut m = Model::default();
        let ev = |body| Event { ts_ns: 5, tid: 9, src: Source::Ebpf, body };
        let perms = mlv_core::Perms::parse("rw-p").unwrap();
        let name = Some("=1+2\r".into());
        let vma = mlv_core::Vma {
            start: 0x1000,
            end: 0x2000,
            perms,
            offset: 0,
            dev: (0, 0),
            inode: 0,
            kind: mlv_core::VmaKind::Anon,
            name,
        };
        m.apply(ev(Body::map(vma)));
        m.apply(ev(Body::HeapTraced { from_start: false }));
        m.apply(ev(Body::Stack { id: 1, frames: vec![0x1000], cut: false }));
        m.apply(ev(Body::StackNames { id: 1, names: vec!["=cmd|'/C calc'!A0".into()] }));
        m.apply(ev(Body::Alloc { addr: 0x10, size: 100, stack: 1 }));
        let mut out = Vec::new();
        csv(&m, &mut out).unwrap();
        let csv = String::from_utf8(out).unwrap();
        assert!(csv.contains(",\"'=1+2\r\",,\n"), "{csv:?}");
        assert!(csv.contains("block,0x10,0x74,100,,,,9,\"'=cmd|'/C calc'!A0\"\n"), "{csv:?}");
    }

    /// A stack cut at the frames kept ends in a location that says so, where
    /// its missing callers would be; a whole stack of the same frames does not.
    #[test]
    fn a_cut_stack_ends_in_a_location_that_says_so() {
        let mut m = Model::default();
        let ev = |body| Event { ts_ns: 5, tid: 9, src: Source::Agent, body };
        m.apply(ev(Body::HeapTraced { from_start: false }));
        for (id, cut) in [(2, true), (4, false)] {
            m.apply(ev(Body::Stack { id, frames: vec![0x1000, 0x2000], cut }));
            m.apply(ev(Body::StackNames { id, names: vec!["make_thing".into(), "run".into()] }));
        }
        m.apply(ev(Body::Alloc { addr: 0x10, size: 100, stack: 2 }));
        m.apply(ev(Body::Alloc { addr: 0x100, size: 50, stack: 4 }));
        let p = pprof_profile(&m, 5);
        assert_eq!(String::from_utf8_lossy(&p).matches("[cut at 2 frames]").count(), 1);
        // Locations 1 and 2 are the frames, 3 the cut.
        for locations in [&[1, 2, 3][..], &[1, 2]] {
            let mut sample = Vec::new();
            packed_field(&mut sample, 1, locations);
            assert!(p.windows(sample.len()).any(|w| w == sample), "a sample at {locations:?}");
        }
    }

    /// A frame whose helper was inlined has one location, whose lines are
    /// the helper's then its caller's, innermost first, each at its line;
    /// each function carries its file.
    #[test]
    fn a_frame_with_an_inlined_function_has_a_line_for_each() {
        let mut m = Model::default();
        let ev = |body| Event { ts_ns: 5, tid: 9, src: Source::Agent, body };
        m.apply(ev(Body::HeapTraced { from_start: false }));
        let at = |function: &str, file: &str, line| mlv_core::SourceLine {
            function: function.into(),
            file: Some(file.into()),
            line,
        };
        let inlined =
            mlv_core::FrameName::new(vec![at("make_node(int)", "/src/node.h", 12), at("build()", "/src/tree.cc", 57)]);
        m.apply(ev(Body::Stack { id: 1, frames: vec![0x1000, 0x2000], cut: false }));
        m.apply(ev(Body::StackNames { id: 1, names: vec![inlined.unwrap(), "main".into()] }));
        m.apply(ev(Body::Alloc { addr: 0x10, size: 100, stack: 1 }));
        let p = pprof_profile(&m, 5);
        let mut location = Vec::new();
        int_field(&mut location, 1, 1);
        int_field(&mut location, 3, 0x1000);
        for (function, number) in [(1, 12), (2, 57)] {
            let mut line = Vec::new();
            int_field(&mut line, 1, function);
            int_field(&mut line, 2, number);
            bytes_field(&mut location, 4, &line);
        }
        let mut expected = Vec::new();
        bytes_field(&mut expected, 4, &location);
        assert!(p.windows(expected.len()).any(|w| w == expected), "the frame's location, with two lines");
        let text = String::from_utf8_lossy(&p);
        assert!(text.contains("/src/node.h") && text.contains("/src/tree.cc"), "the functions' files");
    }

    /// A frame in a file mapping gets that mapping, with the file's build
    /// ID while the file at its path is the one mapped; frames of a program
    /// that executed another get none.
    #[test]
    fn frames_get_the_mappings_that_hold_them() {
        use std::os::unix::fs::MetadataExt as _;
        let exe = std::env::current_exe().unwrap();
        let (meta, path) = (std::fs::metadata(&exe).unwrap(), exe.to_str().unwrap());
        let build = build_id(path, device(meta.dev()), meta.ino()).expect("the test binary's build ID");
        assert!(build.len() >= 16 && build.bytes().all(|b| b.is_ascii_hexdigit()), "{build}");
        assert_eq!(build_id(path, device(meta.dev()), meta.ino() + 1), None, "another file at the path");
        assert_eq!(build_id("/dev/null", (1, 3), 4), None, "no regular file");
        let profile = |exec: bool| {
            let mut m = Model::default();
            let ev = |body| Event { ts_ns: 5, tid: 9, src: Source::Agent, body };
            let perms = mlv_core::Perms::parse("r-xp").unwrap();
            let kind = mlv_core::vma::classify(perms, meta.ino(), Some(path));
            let (dev, inode, name) = (device(meta.dev()), meta.ino(), Some(path.into()));
            m.apply(ev(Body::map(mlv_core::Vma {
                start: 0x1000,
                end: 0x3000,
                perms,
                offset: 0x4000,
                dev,
                inode,
                name,
                kind,
            })));
            if exec {
                m.apply(ev(Body::Exec { name: "next".into() }));
            }
            m.apply(ev(Body::HeapTraced { from_start: false }));
            m.apply(ev(Body::Stack { id: 1, frames: vec![0x1010, 0x9000], cut: false }));
            m.apply(ev(Body::StackNames { id: 1, names: vec!["make_thing".into(), "main".into()] }));
            m.apply(ev(Body::Alloc { addr: 0x10, size: 100, stack: 1 }));
            pprof_profile(&m, 5)
        };
        let p = profile(false);
        let text = String::from_utf8_lossy(&p);
        assert!(text.contains(path) && text.contains(&build), "the mapping's file and build ID");
        let mut location = Vec::new();
        int_field(&mut location, 1, 1);
        int_field(&mut location, 2, 1);
        int_field(&mut location, 3, 0x1010);
        assert!(p.windows(location.len()).any(|w| w == location), "the frame's location in mapping 1");
        let p = profile(true);
        assert!(!String::from_utf8_lossy(&p).contains(path), "no mapping after an exec");
    }

    #[test]
    fn a_profile_holds_the_live_blocks_per_stack() {
        let mut m = Model::default();
        let ev = |body| Event { ts_ns: 5, tid: 9, src: Source::Ebpf, body };
        m.apply(ev(Body::HeapTraced { from_start: false }));
        m.apply(ev(Body::Stack { id: 1, frames: vec![0x1000, 0x2000], cut: false }));
        m.apply(ev(Body::StackNames { id: 1, names: vec!["make_thing".into(), "main".into()] }));
        m.apply(ev(Body::Alloc { addr: 0x10, size: 100, stack: 1 }));
        m.apply(ev(Body::Alloc { addr: 0x100, size: 50, stack: 1 }));
        let p = pprof_profile(&m, 5);
        // The names and both sample values are in there.
        let text = String::from_utf8_lossy(&p);
        assert!(text.contains("make_thing") && text.contains("inuse_space"));
        let mut values = Vec::new();
        packed_field(&mut values, 2, &[2, 150]);
        assert!(p.windows(values.len()).any(|w| w == values), "2 blocks, 150 bytes");
        let mut csv_out = Vec::new();
        csv(&m, &mut csv_out).unwrap();
        let csv = String::from_utf8(csv_out).unwrap();
        assert!(csv.contains("block,0x10,0x74,100,,,,9,make_thing"), "{csv}");
    }
}
