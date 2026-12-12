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

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::io::Write;

use anyhow::{Context, Result};
use mlv_core::heap::{Heap, StackId, TCACHE_STRUCT, WALKED};
use mlv_core::{Body, Event, Model};

use crate::player::Player;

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
/// one value of each; names of frames from `heap`.
fn profile(
    heap: &Heap,
    types: &[(&str, &str)],
    samples: &[(StackId, Vec<u64>)],
    time_ns: u64,
    duration_ns: u64,
) -> Vec<u8> {
    let mut strings = Strings::new();
    let mut out = Vec::new();
    // sample_type = 1
    for (ty, unit) in types {
        let mut vt = Vec::new();
        int_field(&mut vt, 1, strings.get(ty));
        int_field(&mut vt, 2, strings.get(unit));
        bytes_field(&mut out, 1, &vt);
    }
    // One location per distinct frame address, one function per name. A
    // stack cut at the frames kept ends in a location of its own, with no
    // address, named "[cut at N frames]": pprof shows the cut where the
    // missing callers would be.
    let mut locations: BTreeMap<u64, u64> = BTreeMap::new();
    let mut cuts: BTreeMap<usize, u64> = BTreeMap::new();
    let mut functions: HashMap<String, u64> = HashMap::new();
    let mut loc_function: Vec<(u64, u64, u64)> = Vec::new(); // (id, address, function id)
    for (id, values) in samples {
        let mut loc_ids = Vec::new();
        if let Some(st) = heap.stack(*id) {
            for (i, &addr) in st.frames.iter().enumerate() {
                let next = (locations.len() + cuts.len()) as u64 + 1;
                let loc = *locations.entry(addr).or_insert_with(|| {
                    let name = st.name(i).map(|n| n.to_string()).unwrap_or_else(|| format!("{addr:#x}"));
                    let next_fn = functions.len() as u64 + 1;
                    let f = *functions.entry(name).or_insert(next_fn);
                    loc_function.push((next, addr, f));
                    next
                });
                loc_ids.push(loc);
            }
            if st.cut {
                let next = (locations.len() + cuts.len()) as u64 + 1;
                let loc = *cuts.entry(st.frames.len()).or_insert_with(|| {
                    let next_fn = functions.len() as u64 + 1;
                    let f = *functions.entry(format!("[cut at {} frames]", st.frames.len())).or_insert(next_fn);
                    loc_function.push((next, 0, f));
                    next
                });
                loc_ids.push(loc);
            }
        }
        let mut sample = Vec::new();
        packed_field(&mut sample, 1, &loc_ids);
        packed_field(&mut sample, 2, values);
        bytes_field(&mut out, 2, &sample);
    }
    for (id, addr, f) in loc_function {
        let mut loc = Vec::new();
        int_field(&mut loc, 1, id);
        int_field(&mut loc, 3, addr);
        let mut line = Vec::new();
        int_field(&mut line, 1, f);
        bytes_field(&mut loc, 4, &line);
        bytes_field(&mut out, 4, &loc);
    }
    let mut by_id: Vec<(String, u64)> = functions.into_iter().collect();
    by_id.sort_by_key(|(_, id)| *id);
    for (name, id) in by_id {
        let mut f = Vec::new();
        int_field(&mut f, 1, id);
        let n = strings.get(&name);
        int_field(&mut f, 2, n);
        int_field(&mut f, 3, n);
        bytes_field(&mut out, 5, &f);
    }
    for s in &strings.table {
        bytes_field(&mut out, 6, s.as_bytes());
    }
    int_field(&mut out, 9, time_ns);
    int_field(&mut out, 10, duration_ns);
    out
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
    profile(heap, &[("inuse_objects", "count"), ("inuse_space", "bytes")], &stacks, unix_ns, 0)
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
    player.seek_time(from)?;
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
/// those of them still live at its end. Names come from `heap`. The window
/// starts at `start_unix_ns`, its start in nanoseconds since the Unix
/// epoch.
pub fn pprof_window_profile(heap: &Heap, w: &Window, start_unix_ns: u64) -> Vec<u8> {
    let samples: Vec<(StackId, Vec<u64>)> =
        w.stacks.iter().map(|(id, t)| (*id, vec![t.alloc_count, t.alloc_bytes, t.live_count, t.live_bytes])).collect();
    let types =
        [("alloc_objects", "count"), ("alloc_space", "bytes"), ("inuse_objects", "count"), ("inuse_space", "bytes")];
    profile(heap, &types, &samples, start_unix_ns, w.to_ns - w.from_ns)
}

/// A window as a gzipped pprof profile.
pub fn pprof_window(heap: &Heap, w: &Window, start_unix_ns: u64) -> Result<Vec<u8>> {
    gzip(&pprof_window_profile(heap, w, start_unix_ns))
}

fn gzip(bytes: &[u8]) -> Result<Vec<u8>> {
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(bytes)?;
    gz.finish().context("compressing the profile")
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
/// window's allocations name is in the output. Residency scans and other
/// observations are events too, and come along. Each line is written as
/// it is made, and the window's events are read without being applied to
/// the model; returns how many events were written.
pub fn jsonl(player: &mut Player, from: u64, to: u64, out: &mut impl Write) -> Result<u64> {
    let (first, _) = player.time_range().context("the recording is empty")?;
    player.seek_time(from)?;
    let mut n = 0u64;
    let mut lines = JsonLines::default();
    let mut stacks: Vec<_> = player
        .model()
        .heap()
        .stacks()
        .map(|(id, st)| (id, st.frames.clone(), st.cut, st.names().cloned().collect::<Vec<_>>()))
        .collect();
    stacks.sort_by_key(|&(id, ..)| id);
    for (id, frames, cut, names) in stacks {
        let at = Event { ts_ns: from, tid: 0, src: mlv_core::Source::Launcher, body: Body::Stack { id, frames, cut } };
        lines.write(out, &at, first)?;
        if !names.is_empty() {
            let names = Event { body: Body::StackNames { id, names }, ..at };
            lines.write(out, &names, first)?;
        }
    }
    let mut failed = None;
    player.read_ahead(to, |e| match lines.write(out, e, first) {
        Ok(()) => {
            n += 1;
            false
        }
        Err(err) => {
            failed = Some(err);
            true
        }
    })?;
    match failed {
        Some(e) => Err(e),
        None => Ok(n),
    }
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
/// (sampled every `step_ns` of recorded time), a track per thread from its
/// start to its exit, and the marks. Written as it is made.
pub fn chrome_trace(player: &mut Player, step_ns: u64, out: &mut impl Write) -> Result<()> {
    let (first, last) = player.time_range().context("the recording is empty")?;
    let us = |t: u64| t.saturating_sub(first) as f64 / 1000.0;
    let pid = 1;
    let mut thread_start: HashMap<u32, (u64, String)> = HashMap::new();
    player.seek_index(0)?;
    out.write_all(b"{\"traceEvents\":[\n")?;
    let mut events = Elements { out, first: true };
    let mut t = first;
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
        events.push(format_args!(
            r#"{{"name":"memory","ph":"C","pid":{pid},"ts":{:.3},"args":{{"rss":{},"anon":{},"file":{},"swap":{}}}}}"#,
            us(t),
            c.rss,
            c.rss_anon,
            c.rss_file,
            c.swap
        ))?;
        if m.heap().since_ns.is_some() {
            let h = m.heap().total();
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
        t = (t + step_ns).min(last);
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
