//! Tests that hold what this build stores to what each version of the format
//! stored.
//!
//! A chunk's payload does not say what it holds: postcard writes the fields
//! of the live types one after the other. So a change of any of those types is
//! a change of the format, and the compiler does not say so.
//!
//! # What is kept
//!
//! `tests/fixtures/types` has two files for each version from 32 on:
//!
//! - `vN.mlvr`, a recording of a session that has one of everything a
//!   recording stores (`tests/everything`), as the build that brought the
//!   version wrote it;
//! - `vN.txt`, the form of what is in it, in words: each structure's fields
//!   in their order with their types, each enum's variants with their numbers.
//!
//! They are never made again once a build with that version is out.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use mlv_core::contents::Capture;
use mlv_core::{Body, Event, Model, stored};
use mlv_testkit::form::Form;
use postcard::Deserializer;
use serde::Deserialize;
use serde_json::Value;

use crate::biography::Touches;
use crate::codec::StoredEvents;
use crate::file::{ChunkKind, ChunkMeta, Header, Reader, VERSION, Writer, WriterConfig};
use crate::{Origin, Summarizer};

#[path = "../tests/everything/mod.rs"]
mod everything;

/// What the types could store and no recording does.
const NEVER_STORED: [&str; 4] = [
    // Scans of pages and the names of stacks have forms of their own in a
    // chunk of events, and the model's log of events keeps neither.
    "Body.PageRuns",
    "Body.StackNames",
    // What /proc showed is compared with the model as it is collected, and
    // the corrections are recorded.
    "Body.VmaSync",
    // The index does not list itself.
    "ChunkKind.Index",
];

/// Fields of the model that came with a later version than the first, each
/// with that version and the end of its path (`.heap.peak.bytes`). An older
/// recording's events make them, and its snapshots cannot tell them: they are
/// read as the default, which must be true of such a snapshot.
const NOT_KNOWN_BEFORE: &[(u32, &str)] = &[];

/// What it means that a recording is no longer read as it was written.
const CHANGED: &str = "A type that recordings store has changed, which is a new version of the format: the module \
                       mlv_core::stored says how to make one";

/// Stands for the interface's summary, which the format does not read.
struct Summary;

impl Summarizer for Summary {
    fn observe(&mut self, _: &Model, _: &Event) {}

    fn finish(&mut self) -> Vec<u8> {
        everything::HOME.into()
    }
}

/// Writes the session that has everything to `path`, as this build does.
fn write(path: &Path) {
    let told = |what: &str| format!("{what} {}", everything::HOME);
    let header = Header {
        version: VERSION,
        origin: Origin {
            tool: "memlive's tests".into(),
            commit: "unknown".into(),
            arch: "x86_64".into(),
            page_size: 4096,
            collection: told("from"),
            ..Origin::default()
        },
        created_unix_ms: 1_796_000_000_000,
        monotonic_at_creation_ns: 900_000_000,
        host: told("Linux"),
        target_pid: everything::CHILD,
        target_name: told("server"),
        target_cmdline: told("./server --config"),
        launched: true,
        residency: told("PAGEMAP_SCAN"),
        parent_pid: Some(7),
        filter: Some(told("site")),
    };
    let cfg = WriterConfig {
        keyframe_every: Duration::MAX,
        keyframe_every_events: 30,
        summarizer: Some(|| Box::new(Summary)),
        ..WriterConfig::default()
    };
    let mut writer = Writer::create(path, &header, cfg).unwrap();
    writer.start_from(everything::at_the_fork(VERSION)).unwrap();
    everything::events(VERSION).into_iter().try_for_each(|e| writer.push(e)).unwrap();
    writer.finish().unwrap();
}

/// The form of everything the recording at `path` holds.
fn form(path: &Path) -> Form {
    /// Reads what one kind of payload holds, as of a version.
    struct Reading(Form, u32);

    impl Reading {
        fn read<'de, T: Deserialize<'de>>(&self, what: &'static str, raw: &'de [u8]) {
            let mut de = Deserializer::from_bytes(raw);
            let read: Result<T, _> = stored::reading(self.1, || self.0.read(what, &mut de));
            let rest = read.map_err(|e| e.to_string()).and_then(|_| match de.finalize() {
                Ok([]) => Ok(()),
                Ok(rest) => Err(format!("{} bytes follow what is read", rest.len())),
                Err(e) => Err(e.to_string()),
            });
            if let Err(why) = rest {
                panic!("this build does not read the {what} of format {}: {why}. {CHANGED}", self.1);
            }
        }
    }

    let mut reader = Reader::open(path).unwrap();
    let form = Reading(Form::default(), reader.header().version);
    form.read::<Header>("header", &Reader::raw_header(path));
    assert!(!reader.was_recovered(), "{}: closed properly", path.display());
    let chunks = reader.chunks();
    for c in &chunks {
        let raw = reader.raw(c);
        match c.kind {
            ChunkKind::Events => form.read::<StoredEvents>("events", &raw),
            ChunkKind::Keyframe => form.read::<Model>("keyframe", &raw),
            ChunkKind::Contents => form.read::<Capture>("contents", &raw),
            ChunkKind::Touches => form.read::<Vec<(u64, Touches)>>("touches", &raw),
            // The interface's own, with a version of its own.
            ChunkKind::Summary => {}
            ChunkKind::Index => unreachable!("the index does not list itself"),
        }
    }
    form.read::<Vec<ChunkMeta>>("index", &reader.raw_index());
    form.0
}

/// The golden recordings of everything, with their versions and the forms
/// written down for them, oldest first.
fn golden() -> Vec<(u32, PathBuf, String)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/types");
    let mut all = Vec::new();
    for path in std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().path()) {
        if path.extension().is_some_and(|x| x == "mlvr") {
            let version = crate::origin::of_recording(&path).unwrap().0;
            assert_eq!(path.file_stem().unwrap().to_str(), Some(&*format!("v{version}")));
            let form = std::fs::read_to_string(path.with_extension("txt")).unwrap_or_default();
            all.push((version, path, form));
        }
    }
    all.sort_by_key(|(version, ..)| *version);
    all
}

/// The golden recording of the newest version, and its form. Where there is none
/// yet, writes one, and fails saying how to keep it.
fn newest() -> (PathBuf, String) {
    static WRITING: Mutex<()> = Mutex::new(());
    if let Some((_, path, form)) = golden().into_iter().find(|(version, ..)| *version == VERSION) {
        return (path, form);
    }
    let _alone = WRITING.lock().unwrap_or_else(PoisonError::into_inner);
    let dir = std::env::temp_dir().join("memlive-golden-types");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("v{VERSION}.mlvr"));
    write(&path);
    std::fs::write(path.with_extension("txt"), form(&path).text()).unwrap();
    panic!(
        "no recording of everything format {VERSION} stores is kept yet. One was written; keep it with\n  cp {}/v{VERSION}.* \
         crates/mlv-format/tests/fixtures/types/",
        dir.display()
    );
}

/// The types whose form differs, each with the lines that are gone and those
/// that are new, as `diff` marks them.
fn changes(was: &str, is: &str) -> String {
    /// The lines of each type's form, by its name.
    fn types(form: &str) -> BTreeMap<&str, Vec<&str>> {
        let parts = form.split("\n\n").map(|part| part.split_once('\n').unwrap_or((part, "")));
        parts.map(|(name, lines)| (name, lines.lines().collect())).collect()
    }
    let (was, is) = (types(was), types(is));
    let mut told = String::new();
    for name in was.keys().chain(is.keys()).collect::<BTreeSet<_>>() {
        let (mut gone, mut new) = match (was.get(name), is.get(name)) {
            (Some(was), Some(is)) if was == is => continue,
            (was, is) => (was.cloned().unwrap_or_default(), is.cloned().unwrap_or_default()),
        };
        let same = gone.iter().zip(&new).take_while(|(a, b)| a == b).count();
        (gone, new) = (gone.split_off(same), new.split_off(same));
        let same = gone.iter().rev().zip(new.iter().rev()).take_while(|(a, b)| a == b).count();
        gone.truncate(gone.len() - same);
        new.truncate(new.len() - same);
        told += &format!("  {name}\n");
        gone.iter().for_each(|l| told += &format!("- {l}\n"));
        new.iter().for_each(|l| told += &format!("+ {l}\n"));
    }
    told
}

/// Every version is read in the form it was written in: a field that was
/// added to a stored type, or that moved, or whose type is another, shows
/// here.
#[test]
fn each_version_is_read_in_the_form_it_was_written_in() {
    newest();
    for (version, path, was) in golden() {
        let is = form(&path).text();
        assert!(
            is == was,
            "this build reads format {version} otherwise than it was written:\n{}{CHANGED}. If only a name changed, \
             change it in {} too.",
            changes(&was, &is),
            path.with_extension("txt").display()
        );
    }
}

/// What this build writes has the form of the newest version: a change of a
/// stored type that leaves the version as it is shows here.
#[test]
fn what_this_build_writes_is_the_newest_version() {
    let path = temp_path("written");
    write(&path);
    let is = form(&path).text();
    let (_, was) = newest();
    assert!(is == was, "what this build writes is not format {VERSION}:\n{}{CHANGED}.", changes(&was, &is));
    std::fs::remove_file(&path).unwrap();
}

/// The wire sends the same types: the two ends of a connection must be of
/// builds that have them alike, so its version is raised with the format's.
#[test]
fn a_new_version_is_one_of_the_wire_too() {
    assert_eq!((VERSION, crate::wire::VERSION), (34, 24), "raise both, and write them here");
}

/// The newest recording has everything its version can store: a variant or a
/// list added since shows here, and must be added to the session.
#[test]
fn the_session_has_everything_that_is_stored() {
    let (path, _) = newest();
    let mut missing = form(&path).unseen();
    missing.retain(|m| !NEVER_STORED.contains(&m.as_str()));
    assert!(
        missing.is_empty(),
        "the recording of everything format {VERSION} stores has none of {missing:?}: add them to \
         tests/everything, as of a new version of the format if {VERSION} is out"
    );
}

/// Every string of the session names what a redaction takes out, so that the
/// test of the redaction tries it on each of them.
#[test]
fn every_string_of_the_session_is_one_to_redact() {
    let path = temp_path("strings");
    write(&path);
    let strings = form(&path).strings();
    assert!(strings.len() > 30, "{:?}", strings.keys());
    for (place, texts) in strings {
        assert!(
            texts.iter().any(|t| t.contains("someone")),
            "{place} is a string that a recording stores. Give it a text to redact in tests/everything"
        );
    }
    std::fs::remove_file(&path).unwrap();
}

/// A recording of each version holds what its session did: the events as
/// they are told today, and in its snapshots the model those events make.
#[test]
fn each_version_holds_what_its_session_did() {
    for (version, path, _) in golden() {
        let mut reader = Reader::open(&path).unwrap();
        let chunks = reader.chunks();
        let mut events = Vec::new();
        for c in chunks.iter().filter(|c| c.kind == ChunkKind::Events) {
            events.extend(reader.read_events(c).unwrap());
        }
        // Memory kept at a mark is described among the events, its bytes
        // apart.
        let mut told = everything::events(version);
        for e in &mut told {
            if let Body::Contents(c) = &e.body {
                let kept = chunks.iter().find(|k| k.kind == ChunkKind::Contents).unwrap();
                assert_eq!(reader.read_contents(kept).unwrap(), **c, "format {version}");
                e.body = Body::Contents(Arc::new(c.description()));
            }
        }
        assert_eq!(events.len(), told.len(), "format {version}");
        for (i, (held, told)) in events.iter().zip(&told).enumerate() {
            assert_eq!(held, told, "event {i} of format {version}");
        }
        let snapshots: Vec<&ChunkMeta> = chunks.iter().filter(|c| c.kind == ChunkKind::Keyframe).collect();
        assert!(snapshots.len() > 3, "format {version}");
        let mut model = reader.read_keyframe(snapshots[0]).unwrap();
        for k in &snapshots[1..] {
            for e in &events[model.events_applied() as usize..k.first_index as usize] {
                model.apply_ref(e);
            }
            let read = reader.read_keyframe(k).unwrap();
            let (read, made) = (serde_json::to_value(&read).unwrap(), serde_json::to_value(&model).unwrap());
            let unknown: Vec<&str> =
                NOT_KNOWN_BEFORE.iter().filter(|(since, _)| version < *since).map(|(_, field)| *field).collect();
            if let Some(what) = difference(&read, &made, "model", &unknown) {
                panic!(
                    "format {version}, the snapshot after {} events: {what}. If it is a field that came later, see \
                     that its default is true of a snapshot that does not know it, and add it to NOT_KNOWN_BEFORE",
                    k.first_index
                );
            }
        }
    }
}

/// What a chunk holds decodes only where its version was told: a thread that
/// decodes without saying which version it reads finds out, and takes no old
/// recording for a new one.
#[test]
fn nothing_decodes_before_its_version_is_told() {
    let (version, path, _) = golden().remove(0);
    let mut reader = Reader::open(&path).unwrap();
    let chunks = reader.chunks();
    let mut raw = |kind| reader.raw(chunks.iter().find(|c| c.kind == kind).unwrap());
    let (events, keyframe) = (raw(ChunkKind::Events), raw(ChunkKind::Keyframe));
    let decode =
        || (postcard::from_bytes::<StoredEvents>(&events).is_ok(), postcard::from_bytes::<Model>(&keyframe).is_ok());
    assert_eq!(decode(), (false, false), "nobody said");
    assert_eq!(stored::reading(version, decode), (true, true));
    stored::reading(version, || {
        std::thread::scope(|s| assert_eq!(s.spawn(decode).join().unwrap(), (false, false), "in another thread"));
    });
}

/// Where `read` first differs from `made`, but in the fields `unknown`, and how.
fn difference(read: &Value, made: &Value, at: &str, unknown: &[&str]) -> Option<String> {
    // What the ledger says of a loss is in the words of the build that wrote it.
    let worded = at.starts_with("model.ledger.notes[") && at.ends_with(".text");
    if worded || unknown.iter().any(|field| at.ends_with(field)) {
        return None;
    }
    match (read, made) {
        (Value::Object(a), Value::Object(b)) => {
            let keys: BTreeSet<&String> = a.keys().chain(b.keys()).collect();
            let none = Value::Null;
            keys.into_iter().find_map(|k| {
                let (a, b) = (a.get(k).unwrap_or(&none), b.get(k).unwrap_or(&none));
                difference(a, b, &format!("{at}.{k}"), unknown)
            })
        }
        (Value::Array(a), Value::Array(b)) if a.len() == b.len() => {
            a.iter().zip(b).enumerate().find_map(|(i, (a, b))| difference(a, b, &format!("{at}[{i}]"), unknown))
        }
        (a, b) => (a != b).then(|| format!("{at} is read as {a}, and the events make it {b}")),
    }
}

fn temp_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("memlive-test-{}-forms-{name}.mlvr", std::process::id()))
}
