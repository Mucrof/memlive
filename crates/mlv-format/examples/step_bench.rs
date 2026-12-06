//! What stepping back costs in a large, busy recording, and what a large heap
//! costs the model: a recording of a heap of `LIVE` blocks, then `CHURN` frees
//! and allocations that replace random ones, written with the recorder's
//! default keyframes; then the player steps back from the end, seeks, and
//! decodes a keyframe. `cargo run --release -p mlv-format --example step_bench
//! [LIVE] [CHURN]`.

use std::time::Instant;

use mlv_core::vma::classify;
use mlv_core::{Body, Event, Model, Perms, Source, Vma};
use mlv_format::file::{Header, Reader, Writer, WriterConfig};
use mlv_format::player::Player;

/// Resident memory of this process, from /proc/self/statm.
fn rss() -> u64 {
    let statm = std::fs::read_to_string("/proc/self/statm").unwrap_or_default();
    statm.split_whitespace().nth(1).and_then(|p| p.parse::<u64>().ok()).unwrap_or(0) * 4096
}

fn main() {
    let mut args = std::env::args().skip(1).map(|a| a.parse::<u64>().expect("a number"));
    let live = args.next().unwrap_or(1_000_000);
    let churn = args.next().unwrap_or(4_000_000);
    // STEP_BENCH_FILE keeps the recording there, and reuses it if it
    // exists (to profile reading alone).
    let kept = std::env::var_os("STEP_BENCH_FILE").map(std::path::PathBuf::from);
    let dir = std::env::temp_dir().join(format!("mlv-step-bench-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = kept.clone().unwrap_or_else(|| dir.join("big.mlvr"));
    let reuse = kept.is_some() && path.exists();

    // A heap mapping large enough for every block, 64 bytes apart.
    let base = 0x7f00_0000_0000u64;
    let perms = Perms::parse("rw-p").unwrap();
    let end = base + (live * 64).next_multiple_of(4096) + (1 << 20);
    let vma =
        Vma { start: base, end, perms, offset: 0, dev: (0, 0), inode: 0, name: None, kind: classify(perms, 0, None) };
    let mut events = vec![
        Event::new(1_000, Source::ProcPoll, Body::map(vma)),
        Event::new(1_000, Source::Agent, Body::HeapTraced { from_start: true }),
    ];
    let mut ts = 2_000u64;
    for i in 0..live {
        ts += 100;
        events.push(Event {
            ts_ns: ts,
            tid: 1,
            src: Source::Agent,
            body: Body::Alloc { addr: base + i * 64, size: 48, stack: 1 + (i % 7) as u32 },
        });
    }
    let mut rng = 0x9e37_79b9_7f4a_7c15u64;
    for _ in 0..churn / 2 {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        let addr = base + (rng % live) * 64;
        ts += 500;
        events.push(Event {
            ts_ns: ts,
            tid: 2,
            src: Source::Agent,
            body: Body::Free { addr, size: None, stack: mlv_core::heap::NO_STACK },
        });
        ts += 500;
        events.push(Event { ts_ns: ts, tid: 2, src: Source::Agent, body: Body::Alloc { addr, size: 48, stack: 3 } });
    }
    let n = events.len();

    // The model alone, for its memory.
    let before = rss();
    let mut m = Model::default();
    for e in &events[..live as usize + 2] {
        m.apply_ref(e);
    }
    let after = rss();
    println!(
        "model of {live} live blocks: {:.0} bytes per block of RSS ({} blocks counted)",
        (after.saturating_sub(before)) as f64 / live as f64,
        m.heap().len()
    );
    drop(m);

    let t = Instant::now();
    if !reuse {
        let mut w = Writer::create(&path, &Header::default(), WriterConfig::default()).unwrap();
        for e in events {
            w.push(e).unwrap();
        }
        w.finish().unwrap();
    }
    let size = std::fs::metadata(&path).unwrap().len();
    println!("wrote {n} events, {:.1} MiB, in {:.2?}", size as f64 / (1 << 20) as f64, t.elapsed());

    let reader = Reader::open(&path).unwrap();
    let chunks = reader.chunks();
    let keyframes: Vec<_> = chunks.iter().filter(|c| c.kind == mlv_format::file::ChunkKind::Keyframe).collect();
    println!("{} chunks, {} keyframes", chunks.len(), keyframes.len());
    let mut r2 = reader.reopen().unwrap();
    if let Some(k) = keyframes.last() {
        let t = Instant::now();
        let model = r2.read_keyframe(k).unwrap();
        println!(
            "decoding the last keyframe ({:.1} MiB compressed, {} blocks): {:.2?}",
            k.comp_len as f64 / (1 << 20) as f64,
            model.heap().len(),
            t.elapsed()
        );
        let t = Instant::now();
        let copy = model.clone();
        println!("copying that model: {:.2?} ({} blocks)", t.elapsed(), copy.heap().len());
        let t = Instant::now();
        let raw = mlv_format::codec::encode_model(&model).unwrap();
        let encoded = t.elapsed();
        let t = Instant::now();
        let packed = mlv_format::codec::compress(&raw).unwrap();
        println!(
            "encoding it: {encoded:.2?} ({:.1} MiB), compressing: {:.2?} ({:.1} MiB)",
            raw.len() as f64 / (1 << 20) as f64,
            t.elapsed(),
            packed.len() as f64 / (1 << 20) as f64
        );
        for level in [-3, 1, 2] {
            let t = Instant::now();
            let packed = zstd::bulk::compress(&raw, level).unwrap();
            println!(
                "  at zstd level {level}: {:.2?} ({:.1} MiB)",
                t.elapsed(),
                packed.len() as f64 / (1 << 20) as f64
            );
        }
    }

    let mut p = Player::new(reader);
    let t = Instant::now();
    p.seek_index(p.total_events()).unwrap();
    println!("seek to the end: {:.2?}", t.elapsed());
    let mut times = Vec::new();
    for _ in 0..20 {
        let t = Instant::now();
        p.step_back().unwrap();
        times.push(t.elapsed());
    }
    times.sort();
    println!("step back from the end: median {:.2?}, worst {:.2?}", times[10], times[19]);
    // Step back from just after a keyframe: the farthest replay.
    if let Some(k) = keyframes.get(keyframes.len().saturating_sub(2)) {
        p.seek_index(k.first_index + 1).unwrap();
        let t = Instant::now();
        p.step_back().unwrap();
        println!("step back across a keyframe (to event {}): {:.2?}", k.first_index, t.elapsed());
        p.seek_index(k.first_index.saturating_sub(1)).unwrap();
        let t = Instant::now();
        p.step_back().unwrap();
        println!("step back just before a keyframe: {:.2?}", t.elapsed());
    }
    std::fs::remove_dir_all(&dir).ok();
}
