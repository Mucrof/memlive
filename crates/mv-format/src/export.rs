//! Exporting a recording for other tools.
//!
//! - pprof: the live heap at a moment, as a profile with two sample types
//!   (live blocks and live bytes) per call stack, for `go tool pprof`,
//!   speedscope or any other pprof viewer. The format is a gzipped protocol
//!   buffer (github.com/google/pprof, proto/profile.proto); the handful of
//!   fields needed are written by hand below.
//! - Chrome trace JSON: RSS and live heap as counters over time, one track
//!   per thread and the marks, for the Perfetto UI or chrome://tracing.
//! - CSV: the mappings and the live blocks at a moment, one per line.

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::io::Write;

use anyhow::{Context, Result};
use mv_core::heap::StackId;
use mv_core::{Body, Model};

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

/// The live heap of `model` as an uncompressed pprof profile.
pub fn pprof_profile(model: &Model, time_ns: u64) -> Vec<u8> {
    let heap = model.heap();
    let mut strings = Strings::new();
    let mut out = Vec::new();
    // sample_type = 1: (inuse_objects, count), (inuse_space, bytes)
    for (ty, unit) in [("inuse_objects", "count"), ("inuse_space", "bytes")] {
        let mut vt = Vec::new();
        int_field(&mut vt, 1, strings.get(ty));
        int_field(&mut vt, 2, strings.get(unit));
        bytes_field(&mut out, 1, &vt);
    }
    // One location per distinct frame address, one function per name.
    let mut locations: BTreeMap<u64, u64> = BTreeMap::new();
    let mut functions: HashMap<String, u64> = HashMap::new();
    let mut loc_function: Vec<(u64, u64, u64)> = Vec::new(); // (id, address, function id)
    let mut samples = Vec::new();
    let mut stacks: Vec<(&StackId, &mv_core::heap::Tally)> =
        heap.sites().iter().filter(|(_, t)| t.live_count > 0).collect();
    stacks.sort_by_key(|(id, _)| **id);
    for (id, tally) in stacks {
        let mut loc_ids = Vec::new();
        if let Some(st) = heap.stack(*id) {
            for (i, &addr) in st.frames.iter().enumerate() {
                let next = locations.len() as u64 + 1;
                let loc = *locations.entry(addr).or_insert_with(|| {
                    let name = st.names.get(i).map(|n| n.to_string()).unwrap_or_else(|| format!("{addr:#x}"));
                    let next_fn = functions.len() as u64 + 1;
                    let f = *functions.entry(name).or_insert(next_fn);
                    loc_function.push((next, addr, f));
                    next
                });
                loc_ids.push(loc);
            }
        }
        let mut sample = Vec::new();
        packed_field(&mut sample, 1, &loc_ids);
        packed_field(&mut sample, 2, &[tally.live_count, tally.live_bytes]);
        samples.push(sample);
    }
    for s in samples {
        bytes_field(&mut out, 2, &s);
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
    out
}

/// The live heap as a gzipped pprof profile, as pprof tools expect it.
pub fn pprof(model: &Model, time_ns: u64) -> Result<Vec<u8>> {
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(&pprof_profile(model, time_ns))?;
    gz.finish().context("compressing the profile")
}

// ----- CSV ---------------------------------------------------------------------

fn csv_field(s: &str) -> String {
    if s.contains([',', '"', '\n']) { format!("\"{}\"", s.replace('"', "\"\"")) } else { s.to_string() }
}

/// Mappings and live blocks, one per line.
pub fn csv(model: &Model) -> String {
    let mut out = String::from("type,start,end,size,perms,kind,name,tid,site\n");
    for v in model.vmas() {
        let _ = writeln!(
            out,
            "mapping,{:#x},{:#x},{},{},{},{},,",
            v.start,
            v.end,
            v.len(),
            v.perms,
            v.kind.label(),
            csv_field(v.display_name())
        );
    }
    let heap = model.heap();
    for (a, al) in heap.allocations() {
        let site = heap.stack(al.stack).and_then(|s| s.site()).unwrap_or("");
        let _ = writeln!(out, "block,{a:#x},{:#x},{},,,,{},{}", a + al.size, al.size, al.tid, csv_field(site));
    }
    out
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

/// The whole recording as a Chrome trace: RSS and live heap counters
/// (sampled every `step_ns` of recorded time), a track per thread from its
/// start to its exit, and the marks.
pub fn chrome_trace(player: &mut Player, step_ns: u64) -> Result<String> {
    let (first, last) = player.time_range().context("the recording is empty")?;
    let us = |t: u64| t.saturating_sub(first) as f64 / 1000.0;
    let mut events: Vec<String> = Vec::new();
    let pid = 1;
    let mut thread_start: HashMap<u32, (u64, String)> = HashMap::new();
    player.seek_index(0)?;
    let mut t = first;
    loop {
        let mut seen = Vec::new();
        player.advance_to(t, |_, e| {
            seen.push(e.clone());
            false
        })?;
        for e in seen {
            match &e.body {
                Body::ThreadStart { tid, name } => {
                    thread_start.entry(*tid).or_insert((e.ts_ns, name.to_string()));
                }
                Body::ThreadRename { tid, name } => {
                    if let Some(s) = thread_start.get_mut(tid) {
                        s.1 = name.to_string();
                    }
                }
                Body::ThreadExit { tid } => {
                    if let Some((start, name)) = thread_start.remove(tid) {
                        events.push(format!(
                            r#"{{"name":{},"ph":"X","pid":{pid},"tid":{tid},"ts":{:.3},"dur":{:.3}}}"#,
                            json_str(&name),
                            us(start),
                            us(e.ts_ns) - us(start)
                        ));
                    }
                }
                Body::Mark { label } => events.push(format!(
                    r#"{{"name":{},"ph":"i","s":"g","pid":{pid},"tid":0,"ts":{:.3}}}"#,
                    json_str(label),
                    us(e.ts_ns)
                )),
                Body::Fork { child, name } => events.push(format!(
                    r#"{{"name":{},"ph":"i","s":"p","pid":{pid},"tid":{},"ts":{:.3}}}"#,
                    json_str(&format!("child process {child} ({name})")),
                    e.tid,
                    us(e.ts_ns)
                )),
                _ => {}
            }
        }
        let m = player.model();
        let c = m.counters();
        events.push(format!(
            r#"{{"name":"memory","ph":"C","pid":{pid},"ts":{:.3},"args":{{"rss":{},"anon":{},"file":{},"swap":{}}}}}"#,
            us(t),
            c.rss,
            c.rss_anon,
            c.rss_file,
            c.swap
        ));
        if m.heap().since_ns.is_some() {
            let h = m.heap().total();
            events.push(format!(
                r#"{{"name":"heap","ph":"C","pid":{pid},"ts":{:.3},"args":{{"live bytes":{},"live blocks":{}}}}}"#,
                us(t),
                h.live_bytes,
                h.live_count
            ));
        }
        if t >= last {
            break;
        }
        t = (t + step_ns).min(last);
    }
    // Threads still running at the end.
    for (tid, (start, name)) in thread_start {
        events.push(format!(
            r#"{{"name":{},"ph":"X","pid":{pid},"tid":{tid},"ts":{:.3},"dur":{:.3}}}"#,
            json_str(&name),
            us(start),
            us(last) - us(start)
        ));
    }
    Ok(format!("{{\"traceEvents\":[\n{}\n]}}\n", events.join(",\n")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use mv_core::{Event, Source};

    #[test]
    fn varints_and_fields_follow_the_protobuf_encoding() {
        let mut v = Vec::new();
        varint(&mut v, 300);
        assert_eq!(v, [0xac, 0x02]);
        let mut f = Vec::new();
        int_field(&mut f, 1, 150);
        assert_eq!(f, [0x08, 0x96, 0x01]);
    }

    #[test]
    fn a_profile_holds_the_live_blocks_per_stack() {
        let mut m = Model::default();
        let ev = |body| Event { ts_ns: 5, tid: 9, src: Source::Ebpf, body };
        m.apply(ev(Body::HeapTraced { from_start: false }));
        m.apply(ev(Body::Stack { id: 1, frames: vec![0x1000, 0x2000] }));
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
        let csv = csv(&m);
        assert!(csv.contains("block,0x10,0x74,100,,,,9,make_thing"), "{csv}");
    }
}
