//! Recordings of other format versions: what every build reads of a recording
//! whatever its version, who wrote it, and the refusal of a version this build
//! does not read, which names that build; and the golden recordings of
//! `tests/fixtures`, one per format version from 27 on, the first whose magic
//! numbers this build recognizes: each is the testbed's `pools`
//! (`cpp/pools.c`) recorded with `memlive record` without root, so through
//! the agent and polling.

use std::path::{Path, PathBuf};

use mlv_core::{Body, ExitInfo};
use mlv_format::file::VERSION;
use mlv_format::{ChunkKind, Header, Origin, Player, Reader, Writer, WriterConfig, origin};

fn temp_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("memlive-test-{}-{name}.mlvr", std::process::id()))
}

/// The build that wrote these recordings.
fn author() -> Origin {
    Origin {
        tool: "memlive 0.1.0".into(),
        commit: "0123456789abcdef0123456789abcdef01234567".into(),
        arch: "x86_64".into(),
        page_size: 4096,
        collection: "agent + polling /proc 10 Hz".into(),
    }
}

/// A finished recording of no event, which `origin` wrote.
fn written(name: &str, origin: Origin) -> PathBuf {
    let path = temp_path(name);
    let header = Header { version: VERSION, origin, target_pid: 42, ..Default::default() };
    Writer::create(&path, &header, WriterConfig::default()).unwrap().finish().unwrap();
    path
}

/// Makes the recording at `path` claim another format version.
fn claim(path: &Path, version: u32) {
    let mut bytes = std::fs::read(path).unwrap();
    bytes[8..12].copy_from_slice(&version.to_le_bytes());
    std::fs::write(path, bytes).unwrap();
}

#[test]
fn a_recording_says_who_wrote_it() {
    let path = written("origin", author());
    let reader = Reader::open(&path).unwrap();
    assert!(!reader.was_recovered());
    assert_eq!((&reader.header().origin, reader.header().target_pid), (&author(), 42));
    assert_eq!(origin::of_recording(&path).unwrap(), (VERSION, Some(author())));
    // Right after the magic number and the version, in text anyone reads.
    let bytes = std::fs::read(&path).unwrap();
    let text = String::from_utf8_lossy(&bytes[16..]);
    assert!(text.starts_with("tool=memlive 0.1.0\ncommit=0123456789abcdef"), "{text:.60}");
    std::fs::remove_file(&path).unwrap();
}

/// A recording of a later version, or of an earlier one from 23 on: this
/// build still reads who wrote it, and says so when it refuses it.
#[test]
fn another_version_is_refused_naming_the_build_that_wrote_it() {
    let path = written("other", author());
    for version in [VERSION + 1, u32::MAX] {
        claim(&path, version);
        assert_eq!(origin::of_recording(&path).unwrap(), (version, Some(author())));
        let refused = format!("{:#}", Reader::open(&path).err().expect("another version"));
        assert_eq!(
            refused,
            format!(
                "written by memlive 0.1.0 (commit 0123456789ab, x86_64), format {version}; this build reads format \
                 {VERSION}"
            )
        );
    }
    // A build without git, which says so, and an unnamed writer.
    let unknown = written("unknown", Origin { commit: "unknown".into(), ..author() });
    claim(&unknown, VERSION + 1);
    let refused = format!("{:#}", Reader::open(&unknown).err().expect("another version"));
    assert!(refused.starts_with("written by memlive 0.1.0 (commit unknown, x86_64), format"), "{refused}");
    std::fs::remove_file(&path).unwrap();
    std::fs::remove_file(&unknown).unwrap();
}

/// Before version 23 a recording had no prefix, but its header, postcard
/// like the rest, began with the same fields in every version: the
/// version, the tool, the wall-clock and monotonic times of creation, and
/// the host. A refusal names what they say.
#[test]
fn a_recording_from_before_the_prefix_is_refused_with_what_its_header_says() {
    let path = temp_path("v22");
    // 2026-12-02 14:03:00 UTC.
    let created_ms = 1_796_220_180_000u64;
    let host = "Linux 7.0.0-44-generic x86_64";
    let header =
        postcard::to_stdvec(&(22u32, "memlive 0.1.0", created_ms, 5_000_000_000u64, host, 42u32, "pools")).unwrap();
    let mut bytes = b"MLVREC\0\0".to_vec();
    bytes.extend(22u32.to_le_bytes());
    bytes.extend((header.len() as u32).to_le_bytes());
    bytes.extend(&header);
    std::fs::write(&path, &bytes).unwrap();
    assert_eq!(origin::of_recording(&path).unwrap(), (22, None));
    let refused = format!("{:#}", Reader::open(&path).err().expect("an older version"));
    assert_eq!(
        refused,
        format!(
            "written by memlive 0.1.0 on {host} at 2026-12-02 14:03 UTC, format 22, which does not name the commit of \
             its build; this build reads format {VERSION}"
        )
    );
    // A header cut short still gives the versions.
    std::fs::write(&path, &bytes[..19]).unwrap();
    let refused = format!("{:#}", Reader::open(&path).err().expect("an older version"));
    assert_eq!(
        refused,
        format!("format 22, which does not name the commit of its build; this build reads format {VERSION}")
    );
    std::fs::remove_file(&path).unwrap();
}

/// A prefix claiming more than a recording holds is damage, not something
/// to allocate.
#[test]
fn a_prefix_too_long_is_damage() {
    let path = written("damaged", author());
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
    std::fs::write(&path, bytes).unwrap();
    let refused = format!("{:#}", Reader::open(&path).err().expect("damaged"));
    assert!(refused.starts_with(&format!("damaged file header (format {VERSION}")), "{refused}");
    std::fs::remove_file(&path).unwrap();
}

/// The golden recordings of `tests/fixtures`, with their version and who
/// wrote them, as every build reads them, oldest first.
fn golden() -> Vec<(PathBuf, u32, Option<Origin>)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let mut all: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "mlvr"))
        .map(|p| {
            let (version, origin) = origin::of_recording(&p).unwrap();
            (p, version, origin)
        })
        .collect();
    all.sort_by_key(|(_, v, _)| *v);
    all
}

/// A commit's hash, as build.rs gives it: 40 hexadecimal digits, then
/// "-dirty" for a build of a tree that differed from it.
fn is_commit(commit: &str) -> bool {
    let hash = commit.strip_suffix("-dirty").unwrap_or(commit);
    hash.len() == 40 && hash.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The recording of this build's version opens whole, and replays to its
/// end what the program did: `pools` (crates/mlv-testbed/cpp/pools.c)
/// marks "start", takes 64 KiB from malloc, cuts blocks of 100, 200 and
/// 300 bytes from it for its pool "bump", frees the second, marks "pool
/// ready", and ends with status 1 when its input, empty under `record`,
/// gives it no line.
#[test]
fn the_golden_recording_of_this_version_replays_what_the_program_did() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("tests/fixtures/v{VERSION}.mlvr"));
    assert!(path.exists(), "no golden recording of format {VERSION}: the module's documentation says how to make one");
    let mut reader = Reader::open(&path).unwrap();
    assert!(!reader.was_recovered(), "closed properly");
    let h = reader.header().clone();
    assert!(h.origin.tool.starts_with("memlive "), "{:?}", h.origin);
    assert!(is_commit(&h.origin.commit), "{:?}", h.origin);
    assert_eq!((h.origin.arch.as_str(), h.origin.page_size), ("x86_64", 4096));
    assert!(h.origin.collection.contains("agent"), "{:?}", h.origin);
    assert_eq!((h.target_name.as_str(), h.launched, h.version), ("pools", true, VERSION));
    // Every chunk decodes.
    let chunks = reader.chunks();
    for c in &chunks {
        match c.kind {
            ChunkKind::Events => assert_eq!(reader.read_events(c).unwrap().len(), c.count as usize),
            ChunkKind::Keyframe => assert_eq!(reader.read_keyframe(c).unwrap().events_applied(), c.first_index),
            ChunkKind::Contents => {
                reader.read_contents(c).unwrap();
            }
            ChunkKind::Summary | ChunkKind::Touches | ChunkKind::Index => {}
        }
    }
    assert!(reader.summary().is_some_and(|s| !s.is_empty()), "the summary of its timeline");
    assert!(!reader.touches().is_empty(), "what each chunk of events touched");
    let counted: u64 = chunks.iter().filter(|c| c.kind == ChunkKind::Events).map(|c| c.count as u64).sum();
    let mut player = Player::new(reader);
    let (mut marks, mut seen) = (Vec::new(), 0u64);
    player
        .for_each_event(|e| {
            seen += 1;
            if let Body::Mark { label } = &e.body {
                marks.push(label.to_string());
            }
        })
        .unwrap();
    assert_eq!(marks, ["start", "pool ready"]);
    // Every event once, as many as the chunks say.
    assert_eq!((seen, player.total_events()), (counted, counted));
    player.seek_index(player.total_events()).unwrap();
    let m = player.model();
    assert_eq!(m.exited(), Some(ExitInfo::from_wait_status(1 << 8)));
    let bump = m.heap().pools().get("bump").expect("the pool");
    assert_eq!((bump.allocs, bump.frees, bump.live_count, bump.live_bytes), (3, 1, 2, 400));
    let (arena, _) = m.heap().allocations().find(|(_, a)| a.size == 1 << 16).expect("the block of the pool");
    let blocks: Vec<(u64, u64)> =
        m.heap().pool_blocks_in(arena, arena + (1 << 16)).map(|(a, b)| (a - arena, b.size)).collect();
    // The freed block started at 112 (100 bytes rounded up to 16) and took
    // 208, so the third starts at 320.
    assert_eq!(blocks, [(0, 100), (320, 300)]);
}

/// Every golden recording says who wrote it, which every build reads; this
/// build refuses those of other versions, naming that build.
#[test]
fn every_golden_recording_names_its_writer_and_other_versions_are_refused() {
    let golden = golden();
    assert!(golden.iter().any(|(_, v, _)| *v == VERSION), "{golden:?}");
    for (path, version, origin) in &golden {
        let origin = origin.as_ref().expect("golden recordings start at version 23");
        assert!(origin.tool.starts_with("memlive ") && is_commit(&origin.commit), "{path:?}: {origin:?}");
        assert!(!origin.arch.is_empty() && origin.page_size > 0 && !origin.collection.is_empty(), "{origin:?}");
        if *version != VERSION {
            let refused = format!("{:#}", Reader::open(path).err().expect("another version"));
            assert_eq!(
                refused,
                format!("written by {}, format {version}; this build reads format {VERSION}", origin.build())
            );
        }
    }
}
