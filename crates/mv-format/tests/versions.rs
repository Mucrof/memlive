//! Recordings of other format versions: what every build reads of a recording
//! whatever its version, who wrote it, and the refusal of a version this build
//! does not read, which names that build.

use std::path::{Path, PathBuf};

use mv_format::file::VERSION;
use mv_format::{Header, Origin, Reader, Writer, WriterConfig, origin};

fn temp_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("mviewer-test-{}-{name}.mvr", std::process::id()))
}

/// The build that wrote these recordings.
fn author() -> Origin {
    Origin {
        tool: "mviewer 0.1.0".into(),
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
    assert!(text.starts_with("tool=mviewer 0.1.0\ncommit=0123456789abcdef"), "{text:.60}");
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
                "written by mviewer 0.1.0 (commit 0123456789ab, x86_64), format {version}; this build reads format \
                 {VERSION}"
            )
        );
    }
    // A build without git, which says so, and an unnamed writer.
    let unknown = written("unknown", Origin { commit: "unknown".into(), ..author() });
    claim(&unknown, VERSION + 1);
    let refused = format!("{:#}", Reader::open(&unknown).err().expect("another version"));
    assert!(refused.starts_with("written by mviewer 0.1.0 (commit unknown, x86_64), format"), "{refused}");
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
        postcard::to_stdvec(&(22u32, "mviewer 0.1.0", created_ms, 5_000_000_000u64, host, 42u32, "pools")).unwrap();
    let mut bytes = b"MVREC\0\0\0".to_vec();
    bytes.extend(22u32.to_le_bytes());
    bytes.extend((header.len() as u32).to_le_bytes());
    bytes.extend(&header);
    std::fs::write(&path, &bytes).unwrap();
    assert_eq!(origin::of_recording(&path).unwrap(), (22, None));
    let refused = format!("{:#}", Reader::open(&path).err().expect("an older version"));
    assert_eq!(
        refused,
        format!(
            "written by mviewer 0.1.0 on {host} at 2026-12-02 14:03 UTC, format 22, which does not name the commit of \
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
