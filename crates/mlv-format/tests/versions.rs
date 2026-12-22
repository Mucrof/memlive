//! Recordings of other format versions: what every build reads of a recording
//! whatever its version, who wrote it, and the refusal of a version this build
//! does not read, which names that build; and the golden recordings of
//! `tests/fixtures`, one per format version from 27 on, the first whose magic
//! numbers this build recognizes: each is the testbed's `pools`
//! (`cpp/pools.c`) recorded with `memlive record` without root, so through
//! the agent and polling. Those from `OLDEST` on replay what the program did.

use std::path::{Path, PathBuf};

use mlv_core::leaks::Outcome;
use mlv_core::{Body, ExitInfo};
use mlv_format::file::{OLDEST, VERSION};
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
        collection: "agent + /proc, read 10 times per second".into(),
        ..Origin::default()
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

/// What a build says it reads.
fn read_here() -> String {
    if OLDEST == VERSION { format!("format {VERSION}") } else { format!("formats {OLDEST} to {VERSION}") }
}

#[test]
fn a_recording_says_who_wrote_it() {
    let path = written("origin", author());
    let reader = Reader::open(&path).unwrap();
    assert!(!reader.was_recovered());
    assert_eq!((&reader.header().origin, reader.header().target_pid), (&author(), 42));
    assert_eq!(origin::of_recording(&path).unwrap(), (VERSION, author()));
    // Right after the magic number and the version, in text anyone reads.
    let bytes = std::fs::read(&path).unwrap();
    let text = String::from_utf8_lossy(&bytes[16..]);
    assert!(text.starts_with("tool=memlive 0.1.0\ncommit=0123456789abcdef"), "{text:.60}");
    std::fs::remove_file(&path).unwrap();
}

/// A recording of a version this build does not read: it still reads who
/// wrote it, and says so when it refuses it.
#[test]
fn another_version_is_refused_naming_the_build_that_wrote_it() {
    let path = written("other", author());
    for version in [OLDEST - 1, VERSION + 1, u32::MAX] {
        claim(&path, version);
        assert_eq!(origin::of_recording(&path).unwrap(), (version, author()));
        let refused = format!("{:#}", Reader::open(&path).err().expect("another version"));
        assert_eq!(
            refused,
            format!(
                "cannot open {}: written by memlive 0.1.0 (commit 0123456789ab, x86_64) in format {version}, but this \
                 memlive reads {}",
                path.display(),
                read_here()
            )
        );
    }
    // A build without git, which says so, and an unnamed writer.
    let unknown = written("unknown", Origin { commit: "unknown".into(), ..author() });
    claim(&unknown, VERSION + 1);
    let refused = format!("{:#}", Reader::open(&unknown).err().expect("another version"));
    assert!(refused.contains(": written by memlive 0.1.0 (commit unknown, x86_64) in format"), "{refused}");
    std::fs::remove_file(&path).unwrap();
    std::fs::remove_file(&unknown).unwrap();
}

/// A prefix claiming more than a recording holds is damage, not something
/// to allocate. What comes after it is found without it; where there is
/// nothing, the file is refused.
#[test]
fn a_prefix_too_long_is_damage() {
    let path = written("damaged", author());
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
    std::fs::write(&path, &bytes).unwrap();
    let reader = Reader::open(&path).unwrap();
    assert!(reader.opening_is_damaged() && !reader.was_recovered());
    assert_eq!((&*reader.header().target_name, &*reader.header().origin.tool), ("unknown", ""));
    std::fs::write(&path, &bytes[..100]).unwrap();
    let refused = format!("{:#}", Reader::open(&path).err().expect("damaged"));
    assert!(refused.contains(&format!(": the file header is damaged: in format {VERSION}")), "{refused}");
    std::fs::remove_file(&path).unwrap();
}

/// The golden recordings of `tests/fixtures`, with their version and who
/// wrote them, as every build reads them, oldest first.
fn golden() -> Vec<(PathBuf, u32, Origin)> {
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

/// The recordings of every version this build reads open whole, and replay to
/// their end what the program did.
#[test]
fn the_golden_recordings_replay_what_the_program_did() {
    let read: Vec<_> = golden().into_iter().filter(|(_, v, _)| *v >= OLDEST).collect();
    let versions: Vec<u32> = read.iter().map(|(_, v, _)| *v).collect();
    let all: Vec<u32> = (OLDEST..=VERSION).collect();
    assert_eq!(versions, all, "a golden recording of each: the module's documentation says how to make one");
    for (path, version, _) in read {
        replays_what_pools_did(&path, version);
    }
}

/// Each thread knows by itself which version it reads: a recording of the
/// oldest and one of the newest, which have everything their versions store,
/// are read at the same time, as the interface reads several recordings and
/// searches them, and each thread gets what it gets alone.
#[test]
fn recordings_of_two_versions_are_read_at_once() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/types");
    let read = |version: u32| {
        let mut reader = Reader::open(&dir.join(format!("v{version}.mlvr"))).unwrap();
        let mut held = Vec::new();
        for c in reader.chunks() {
            match c.kind {
                ChunkKind::Events => held.push(serde_json::to_value(reader.read_events(&c).unwrap()).unwrap()),
                ChunkKind::Keyframe => held.push(serde_json::to_value(reader.read_keyframe(&c).unwrap()).unwrap()),
                _ => {}
            }
        }
        held
    };
    let alone = [OLDEST, VERSION].map(|version| (version, read(version)));
    assert!(OLDEST == VERSION || alone[0].1 != alone[1].1);
    std::thread::scope(|s| {
        for (version, alone) in &alone {
            s.spawn(move || (0..50).for_each(|_| assert!(read(*version) == *alone, "format {version}")));
        }
    });
}

/// `pools` (crates/mlv-testbed/cpp/pools.c) marks "start", takes 64 KiB from
/// malloc in `main`, cuts blocks of 100, 200 and 300 bytes from it for its
/// pool "bump", frees the second, marks "pool ready", and ends with status 1
/// when its input, empty under `record`, gives it no line.
fn replays_what_pools_did(path: &Path, version: u32) {
    let mut reader = Reader::open(path).unwrap();
    assert!(!reader.was_recovered(), "closed properly");
    let h = reader.header().clone();
    assert!(h.origin.tool.starts_with("memlive "), "{:?}", h.origin);
    assert!(is_commit(&h.origin.commit), "{:?}", h.origin);
    assert_eq!((h.origin.arch.as_str(), h.origin.page_size), ("x86_64", 4096));
    assert!(h.origin.collection.contains("agent"), "{:?}", h.origin);
    assert_eq!((h.target_name.as_str(), h.launched, h.version), ("pools", true, version));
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
    let (arena, block) = m.heap().allocations().find(|(_, a)| a.size == 1 << 16).expect("the block of the pool");
    // Its call stack, named as the recording's events say: from main.
    assert_eq!(m.heap().stack(block.stack).and_then(|s| s.site()), Some("main"));
    let blocks: Vec<(u64, u64)> =
        m.heap().pool_blocks_in(arena, arena + (1 << 16)).map(|(a, b)| (a - arena, b.size)).collect();
    // The freed block started at 112 (100 bytes rounded up to 16) and took
    // 208, so the third starts at 320.
    assert_eq!(blocks, [(0, 100), (320, 300)]);
    // Its memory was copied as it exited, and it points at all of its blocks.
    let scan = m.exit_scan().expect("a leak scan at its exit");
    let Outcome::Found(found) = &scan.outcome else { panic!("{scan:?}") };
    assert_eq!((found.leaked.blocks, found.complete), (0, true));
    assert!(found.live.bytes >= 1 << 16 && scan.copied_bytes > 0 && scan.stopped_ns > 0, "{scan:?}");
}

/// Every golden recording says who wrote it, which every build reads; this
/// build refuses those of the versions it does not read, naming that build.
#[test]
fn every_golden_recording_names_its_writer_and_the_versions_not_read_are_refused() {
    let golden = golden();
    assert!(golden.iter().any(|(_, v, _)| *v < OLDEST), "{golden:?}");
    for (path, version, origin) in &golden {
        assert!(origin.tool.starts_with("memlive ") && is_commit(&origin.commit), "{path:?}: {origin:?}");
        assert!(!origin.arch.is_empty() && origin.page_size > 0 && !origin.collection.is_empty(), "{origin:?}");
        if *version < OLDEST {
            let refused = format!("{:#}", Reader::open(path).err().expect("another version"));
            let said =
                format!(": written by {} in format {version}, but this memlive reads {}", origin.build(), read_here());
            assert!(refused.starts_with("cannot open ") && refused.ends_with(&said), "{refused}");
        }
    }
}
