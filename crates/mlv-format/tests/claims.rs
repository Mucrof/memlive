//! Recordings made by hand to claim more than they hold, as a file from
//! someone else may: the start of the newest golden recording, then chunks
//! whose headers say what the test wants. What reading them takes is held
//! to the file's budget before anything is made for it, a payload must
//! decompress to what it claims and decode into what its header says, and
//! recovery passes over nothing it should not.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use mlv_core::{Body, Event, Source};
use mlv_format::file::VERSION;
use mlv_format::{ChunkKind, ChunkMeta, Header, Origin, Player, Reader, Writer, WriterConfig, codec};

/// The time of the chunks made here.
const T: u64 = 1_000_000_000;

/// A gigabyte, which a chunk's header may claim.
const GIB: u32 = 1 << 30;

fn temp_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("memlive-test-{}-claims-{name}.mlvr", std::process::id()))
}

/// The start of the newest golden recording: its magic number, its version,
/// who wrote it and its header, which every chunk follows.
fn start() -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("tests/fixtures/v{VERSION}.mlvr"));
    let bytes = std::fs::read(path).unwrap();
    let prefix = u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize;
    let at = 16 + prefix;
    let header = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
    bytes[..at + 4 + header].to_vec()
}

/// What a chunk's header says, at `offset`.
fn meta(offset: u64, kind: ChunkKind, count: u32, raw_len: u32, payload: &[u8]) -> ChunkMeta {
    ChunkMeta {
        offset,
        kind,
        first_index: 0,
        count,
        t_first: T,
        t_last: T,
        raw_len,
        comp_len: payload.len() as u32,
        crc: crc32fast::hash(payload),
    }
}

/// A chunk as a recording holds it: its 48-byte header as the writer lays
/// it out, then its payload.
fn chunk(m: &ChunkMeta, payload: &[u8]) -> Vec<u8> {
    let mut out = b"MLVC".to_vec();
    out.extend([m.kind as u8, 0, 0, 0]);
    out.extend(m.count.to_le_bytes());
    out.extend(m.first_index.to_le_bytes());
    out.extend(m.t_first.to_le_bytes());
    out.extend(m.t_last.to_le_bytes());
    out.extend(m.raw_len.to_le_bytes());
    out.extend(m.comp_len.to_le_bytes());
    out.extend(m.crc.to_le_bytes());
    out.extend(payload);
    out
}

/// `n` zero bytes, compressed as the writer compresses, the frame saying
/// how many it holds: the payload of a chunk of no event, followed by
/// what the chunk does not need. zstd makes 128 KiB of zeros from 4 bytes.
fn zeros(n: u64) -> Vec<u8> {
    let mut encoder = zstd::stream::write::Encoder::new(Vec::new(), 1).unwrap();
    encoder.set_pledged_src_size(Some(n)).unwrap();
    let block = vec![0u8; 1 << 20];
    let mut left = n;
    while left > 0 {
        let k = left.min(block.len() as u64) as usize;
        encoder.write_all(&block[..k]).unwrap();
        left -= k as u64;
    }
    encoder.finish().unwrap()
}

/// A recording of the golden start and `chunks`, at `path`, and where each
/// chunk starts.
fn write(path: &Path, chunks: &[(ChunkKind, u32, u32, Vec<u8>)]) -> Vec<ChunkMeta> {
    let mut bytes = start();
    let mut metas = Vec::new();
    for (kind, count, raw_len, payload) in chunks {
        let m = meta(bytes.len() as u64, *kind, *count, *raw_len, payload);
        bytes.extend(chunk(&m, payload));
        metas.push(m);
    }
    std::fs::write(path, bytes).unwrap();
    metas
}

/// A chunk of events whose header claims a gigabyte, and whose payload
/// decompresses to that gigabyte (an empty chunk, then zeros): 33 KB of
/// file. Opening it, recovery takes the chunk for damage before
/// decompressing anything; read through its header, it is refused before
/// anything is made for it; and the recording, without any chunk it can
/// read, exports nothing.
#[test]
fn a_chunk_that_claims_a_gigabyte_is_refused_before_it_is_read() {
    let path = temp_path("gigabyte");
    let payload = zeros(u64::from(GIB));
    assert!(payload.len() < 40 << 10, "{} bytes", payload.len());
    let metas = write(&path, &[(ChunkKind::Events, 0, GIB, payload)]);
    let len = std::fs::metadata(&path).unwrap().len();
    let mut reader = Reader::open(&path).unwrap();
    assert!(reader.was_recovered());
    assert!(reader.chunks().is_empty());
    assert_eq!(reader.unread_bytes(), len - metas[0].offset);
    let refused = format!("{:#}", reader.read_events(&metas[0]).unwrap_err());
    assert!(refused.starts_with(&format!("chunk at {} claims 1 GiB once decompressed", metas[0].offset)), "{refused}");
    let mut player = Player::new(reader);
    let mut out = Vec::new();
    assert!(mlv_format::export::jsonl(&mut player, 0, u64::MAX, &mut out).is_err(), "nothing to export");
    std::fs::remove_file(&path).unwrap();
}

/// A file of about a kilobyte whose chunks each claim a gigabyte: refused
/// as damage from the first, nothing decompressed.
#[test]
fn a_small_file_of_chunks_claiming_a_gigabyte_each_reads_none() {
    let path = temp_path("kilobyte");
    let small = zeros(64);
    let chunks: Vec<_> = (0..4).map(|_| (ChunkKind::Events, 0, GIB, small.clone())).collect();
    let metas = write(&path, &chunks);
    let len = std::fs::metadata(&path).unwrap().len();
    assert!(len < 4 << 10, "{len} bytes");
    let mut reader = Reader::open(&path).unwrap();
    assert!(reader.chunks().is_empty() && reader.unread_bytes() == len - metas[0].offset);
    for m in &metas {
        assert!(format!("{:#}", reader.read_events(m).unwrap_err()).contains("claims 1 GiB"));
    }
    std::fs::remove_file(&path).unwrap();
}

/// A payload must decompress to exactly what its chunk claims, and its
/// frame must say so: a frame that says another size, or none, or whose
/// blocks hold more or less than it says, is damage, found before what the
/// payload holds is decoded.
#[test]
fn a_payload_decompresses_to_what_its_chunk_claims() {
    let path = temp_path("sizes");
    let empty = codec::encode_events(&[], 0).unwrap();
    assert_eq!(empty.len(), 3, "no strings, no sources, no events");
    let said = codec::compress(&empty).unwrap();
    // The same three bytes, in a frame that does not say how many it holds.
    let mut unsaid = zstd::stream::write::Encoder::new(Vec::new(), 1).unwrap();
    unsaid.include_contentsize(false).unwrap();
    unsaid.write_all(&empty).unwrap();
    let unsaid = unsaid.finish().unwrap();
    // The frame of the three bytes, made to say it holds `n`: in a frame
    // this small, its size is the byte after the magic number and the
    // frame's descriptor.
    let lying = |n: u8| {
        let mut frame = said.clone();
        assert_eq!(frame[5], 3, "the size of a small frame follows its descriptor");
        frame[5] = n;
        frame
    };
    let chunks = [
        (ChunkKind::Events, 0, 1000, said.clone()),
        (ChunkKind::Events, 0, 1, said.clone()),
        (ChunkKind::Events, 0, 3, unsaid),
        (ChunkKind::Events, 0, 4, lying(4)),
        (ChunkKind::Events, 0, 1, lying(1)),
        (ChunkKind::Events, 0, 3, said),
    ];
    let metas = write(&path, &chunks);
    let mut reader = Reader::open(&path).unwrap();
    let mut refused = |i: usize| format!("{:#}", reader.read_events(&metas[i]).unwrap_err());
    assert!(refused(0).contains("is damaged (its frame holds 3 bytes, not the 1000 it claims)"));
    assert!(refused(1).contains("is damaged (its frame holds 3 bytes, not the 1 it claims)"));
    assert!(refused(2).contains("is damaged (its frame does not say how many bytes it holds)"));
    assert!(refused(3).contains("is damaged (it does not decompress"));
    assert!(refused(4).contains("is damaged (it does not decompress"));
    assert!(reader.read_events(&metas[5]).unwrap().is_empty(), "as claimed");
    // Recovery, which does not decompress, finds what the first chunk's
    // frame says against its claim: neither it nor any after it is taken.
    assert!(reader.chunks().is_empty());
    std::fs::remove_file(&path).unwrap();
}

/// What a payload holds must be all of it, and decode into no more memory
/// than the file's budget: a list of thirty million empty names, 30 MB of
/// zeros once decompressed, would take 480 MB as names, and is refused
/// from its count.
#[test]
fn a_payload_decodes_into_what_it_holds_within_the_budget() {
    let path = temp_path("decoded");
    let mut trailing = codec::encode_events(&[], 0).unwrap();
    trailing.extend([1, 2, 3]);
    let names = 30_000_000u64;
    let mut many = postcard::to_stdvec(&names).unwrap();
    many.resize(many.len() + names as usize + 1, 0);
    let chunks = [
        (ChunkKind::Events, 0, trailing.len() as u32, codec::compress(&trailing).unwrap()),
        (ChunkKind::Events, 0, many.len() as u32, codec::compress(&many).unwrap()),
    ];
    let metas = write(&path, &chunks);
    let mut reader = Reader::open(&path).unwrap();
    let trailing = format!("{:#}", reader.read_events(&metas[0]).unwrap_err());
    assert!(trailing.ends_with("(decoding events: 3 bytes follow what it holds)"), "{trailing}");
    let many = format!("{:#}", reader.read_events(&metas[1]).unwrap_err());
    assert!(many.contains("decoding events: it decodes into more than the"), "{many}");
    std::fs::remove_file(&path).unwrap();
}

/// The events a chunk holds must be those its header gives: as many, the
/// first at its first time, none after its last.
#[test]
fn a_chunk_holds_the_events_its_header_gives() {
    let path = temp_path("events");
    let events: Vec<Event> =
        [T, T + 5, T + 3].iter().map(|&t| Event::new(t, Source::Launcher, Body::Mark { label: "m".into() })).collect();
    let raw = codec::encode_events(&events, T).unwrap();
    // The same events, stored as if the chunk started before the first.
    let early = codec::encode_events(&events, T - 7).unwrap();
    let chunks = [
        (ChunkKind::Events, 3, raw.len() as u32, codec::compress(&raw).unwrap()),
        (ChunkKind::Events, 3, early.len() as u32, codec::compress(&early).unwrap()),
    ];
    let metas = write(&path, &chunks);
    let mut reader = Reader::open(&path).unwrap();
    let m = ChunkMeta { t_last: T + 5, ..metas[0] };
    assert_eq!(reader.read_events(&m).unwrap(), events);
    let times = "its events are not at the times its header gives";
    for (wrong, why) in [
        (ChunkMeta { count: 4, ..m }, "it holds 3 events, not 4"),
        (ChunkMeta { t_last: T + 9, ..m }, times),
        (ChunkMeta { t_first: T - 7, t_last: T + 5, ..metas[1] }, times),
    ] {
        let refused = format!("{:#}", reader.read_events(&wrong).unwrap_err());
        assert!(refused.contains(why), "{refused}");
    }
    std::fs::remove_file(&path).unwrap();
}

fn header() -> Header {
    let origin = Origin { tool: "test".into(), ..Default::default() };
    Header { version: VERSION, origin, target_pid: 42, ..Default::default() }
}

/// A recording of `n` marks, finished, and its chunks.
fn finished(path: &Path, n: u64) -> Vec<ChunkMeta> {
    let cfg = WriterConfig { chunk_events: 100, keyframe_every_events: 250, ..WriterConfig::default() };
    let mut w = Writer::create(path, &header(), cfg).unwrap();
    for i in 0..n {
        w.push(Event::new(T + i * 1000, Source::Launcher, Body::Mark { label: format!("mark {i}").into() })).unwrap();
    }
    w.finish().unwrap();
    Reader::open(path).unwrap().chunks()
}

/// A keyframe must hold the model its header gives: after as many events,
/// at its time.
#[test]
fn a_keyframe_holds_the_model_its_header_gives() {
    let path = temp_path("keyframe");
    let chunks = finished(&path, 1000);
    let k = *chunks.iter().rfind(|c| c.kind == ChunkKind::Keyframe && c.first_index > 0).unwrap();
    let mut reader = Reader::open(&path).unwrap();
    assert_eq!(reader.read_keyframe(&k).unwrap().events_applied(), k.first_index);
    for wrong in [ChunkMeta { first_index: k.first_index + 1, ..k }, ChunkMeta { t_last: k.t_last + 1, ..k }] {
        let refused = format!("{:#}", reader.read_keyframe(&wrong).unwrap_err());
        assert!(refused.contains("its model is the one after"), "{refused}");
    }
    std::fs::remove_file(&path).unwrap();
}

/// Recovery keeps every chunk before one that claims more than the file
/// may take, and counts that one and what follows as unread.
#[test]
fn recovery_stops_at_a_chunk_that_claims_more_than_the_file_may_take() {
    let path = temp_path("recovery");
    let chunks = finished(&path, 1000);
    let index = chunks.last().unwrap().end();
    let mut bytes = std::fs::read(&path).unwrap();
    // Without the index and the footer, as a writer that crashed leaves
    // it, then the chunk.
    bytes.truncate(index as usize);
    let small = zeros(64);
    let m = ChunkMeta { first_index: 1000, ..meta(index, ChunkKind::Events, 0, GIB, &small) };
    bytes.extend(chunk(&m, &small));
    std::fs::write(&path, &bytes).unwrap();
    let reader = Reader::open(&path).unwrap();
    assert!(reader.was_recovered());
    assert_eq!(reader.chunks(), chunks);
    assert_eq!(reader.unread_bytes(), bytes.len() as u64 - index);
    let mut player = Player::new(reader);
    player.seek_index(1000).unwrap();
    assert_eq!(player.position(), 1000);
    std::fs::remove_file(&path).unwrap();
}

/// An index whose chunks of events do not follow each other is passed
/// over: the chunks are found by walking them, as when it is lost.
#[test]
fn an_index_that_does_not_hold_together_is_passed_over() {
    let path = temp_path("index");
    let mut chunks = finished(&path, 1000);
    let index = chunks.last().unwrap().end();
    let mut bytes = std::fs::read(&path).unwrap();
    bytes.truncate(index as usize);
    let events: Vec<usize> = (0..chunks.len()).filter(|&i| chunks[i].kind == ChunkKind::Events).collect();
    chunks[events[1]].first_index += 1;
    let raw = postcard::to_stdvec(&chunks).unwrap();
    let payload = codec::compress(&raw).unwrap();
    let m = ChunkMeta {
        count: chunks.len() as u32,
        t_first: 0,
        t_last: 0,
        ..meta(index, ChunkKind::Index, 0, raw.len() as u32, &payload)
    };
    bytes.extend(chunk(&m, &payload));
    bytes.extend(index.to_le_bytes());
    bytes.extend(b"MLVINDEX");
    std::fs::write(&path, &bytes).unwrap();
    let reader = Reader::open(&path).unwrap();
    assert!(reader.was_recovered(), "its index passed over");
    assert_eq!(reader.unread_bytes(), 0, "every chunk found, the index last");
    let found = reader.chunks();
    assert_eq!(found[events[1]].first_index + 1, chunks[events[1]].first_index);
    std::fs::remove_file(&path).unwrap();
}
