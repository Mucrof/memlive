//! A recording read for others to see: nothing read from it names a home
//! directory, an argument or a label, wherever the session had one.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use mlv_core::contents::Capture;
use mlv_core::leaks::ExitScan;
use mlv_core::walk::HeapWalk;
use mlv_core::{Body, Collector, Event, FrameName, Layers, Model, Perms, Source, SourceLine, Vma, VmaKind};
use mlv_format::{
    ChunkKind, Header, Origin, Player, Reader, Summarizer, SummarizerFactory, Writer, WriterConfig, export,
};

const S: u64 = 1_000_000_000;
const ARENA: u64 = 0x7f00_0000_0000;

/// A text that names a home directory.
const HOME: &str = "/home/someone/work/secret-project";

/// What must be nowhere.
const GONE: [&str; 4] = ["/home/", "someone", "--token", "hunter2"];

fn temp_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("memlive-test-{}-redacted-{name}.mlvr", std::process::id()))
}

fn header() -> Header {
    Header {
        version: mlv_format::file::VERSION,
        origin: Origin { tool: "test".into(), collection: format!("polling, see {HOME}"), ..Default::default() },
        host: "Linux 1.2".into(),
        target_pid: 7,
        target_name: "server".into(),
        target_cmdline: format!("{HOME}/server --token=hunter2 {HOME}/data"),
        residency: format!("none: {HOME}"),
        filter: Some(format!("site {HOME}")),
        ..Default::default()
    }
}

/// A session that has the text in every string of every event that has one.
fn session() -> Vec<Event> {
    let text: Arc<str> = HOME.into();
    let vma = Vma {
        start: 0x1000,
        end: 0x2000,
        perms: Perms { read: true, write: false, exec: true, shared: false },
        offset: 0,
        dev: (8, 1),
        inode: 9,
        name: Some(format!("{HOME}/lib.so").into()),
        kind: VmaKind::Code,
    };
    let names = vec![
        FrameName::from("malloc"),
        FrameName::new(vec![SourceLine { function: text.clone(), file: Some(format!("{HOME}/a.c").into()), line: 3 }])
            .unwrap(),
    ];
    let mut kept = Capture::new(ARENA, ARENA + 4096, "the password of someone, hunter2".into());
    kept.push_copied(ARENA, &b"hunter2!".repeat(512));
    let walk = HeapWalk { skipped: vec![HOME.into()], glibc: HOME.into(), ..Default::default() };
    let mut bodies = vec![
        Body::map(vma),
        Body::ThreadStart { tid: 7, name: text.clone() },
        Body::ThreadRename { tid: 7, name: format!("[{HOME}]").into() },
        Body::HeapTraced { from_start: true },
        Body::Stack { id: 1, frames: vec![0x1010, 0x1020], cut: false },
        Body::StackNames { id: 1, names },
        Body::Alloc { addr: ARENA, size: 100, stack: 1 },
        Body::PoolAlloc { pool: text.clone(), addr: ARENA + 512, size: 32, stack: 1 },
        Body::Mark { label: "before someone logs in with hunter2".into() },
        Body::Mark { label: "mark 1".into() },
        Body::Contents(Arc::new(kept)),
        Body::Fork { child: 8, name: text.clone() },
        Body::HeapWalk(Arc::new(walk)),
        Body::Warning { from: Collector::Agent, text: format!("cannot open \"{HOME}/x\"").into() },
        Body::Fault { from: Collector::Walker, stops: Layers::NONE, text: text.clone() },
        Body::Collection { method: text.clone() },
        Body::Collection { method: format!("{HOME} again").into() },
        Body::ExitScan(Arc::new(ExitScan::nothing(text.clone()))),
        Body::Exec { name: text.clone() },
    ];
    // Enough of them for snapshots between.
    bodies.extend((0..300).map(|i| Body::PoolAlloc {
        pool: text.clone(),
        addr: ARENA + 0x1000 + i * 64,
        size: 32,
        stack: 1,
    }));
    bodies.into_iter().enumerate().map(|(i, b)| Event::new(S + i as u64 * S / 100, Source::Agent, b)).collect()
}

/// All that a recording says, in words: its header, its chunks decoded, and
/// the bytes of the summary as they are.
fn everything(reader: &mut Reader) -> String {
    let mut out = format!("{:?}", reader.header());
    for c in reader.chunks() {
        match c.kind {
            ChunkKind::Events => out.push_str(&format!("{:?}", reader.read_events(&c).unwrap())),
            ChunkKind::Keyframe => out.push_str(&format!("{:?}", reader.read_keyframe(&c).unwrap())),
            ChunkKind::Contents => out.push_str(&String::from_utf8_lossy(&reader.read_contents(&c).unwrap().bytes)),
            ChunkKind::Index | ChunkKind::Summary | ChunkKind::Touches => {}
        }
    }
    let summary = reader.summary().unwrap_or_default();
    out.push_str(&String::from_utf8_lossy(&summary));
    out
}

/// A summary that keeps the marks' labels, as the interface's does.
struct Labels(String);

impl Summarizer for Labels {
    fn observe(&mut self, _: &Model, event: &Event) {
        if let Body::Mark { label } = &event.body {
            self.0.push_str(label);
        }
    }

    fn finish(&mut self) -> Vec<u8> {
        format!("summary: {}", self.0).into_bytes()
    }
}

fn holds_nothing(what: &str, said: &str) {
    for gone in GONE {
        let around = said.find(gone).map(|at| {
            let before = said[..at].chars().rev().take(60).collect::<Vec<_>>().into_iter().rev();
            before.chain(said[at..].chars().take(60)).collect::<String>()
        });
        assert_eq!(around, None, "{what} says {gone}");
    }
}

fn write(path: &Path, cfg: WriterConfig) {
    let mut writer = Writer::create(path, &header(), cfg).unwrap();
    session().into_iter().try_for_each(|e| writer.push(e)).unwrap();
    writer.finish().unwrap();
}

/// Read for others, a recording says nothing of them in its events, its
/// snapshots, its header and what it lists; as it is, it does.
#[test]
fn a_redacted_reader_reads_no_name_and_no_argument() {
    let path = temp_path("read");
    let summarizer: Option<SummarizerFactory> = Some(|| Box::new(Labels(String::new())));
    write(&path, WriterConfig { keyframe_every_events: 40, summarizer, ..WriterConfig::default() });
    let mut plain = Reader::open(&path).unwrap();
    let said = everything(&mut plain);
    for text in GONE.into_iter().chain(["hunter2!hunter2!", "summary: before someone logs in"]) {
        assert!(said.contains(text), "{text} is there to take out");
    }
    let mut reader = plain.reopen().unwrap().redacted();
    let left = everything(&mut reader);
    holds_nothing("a redacted reader", &left);
    holds_nothing("another one of it", &everything(&mut reader.reopen().unwrap()));
    // Nor does what is exported from it.
    let mut player = Player::new(reader.reopen().unwrap());
    let mut exported = Vec::new();
    export::jsonl(&mut player, 0, u64::MAX, &mut exported).unwrap();
    export::chrome_trace(&mut player, S / 10, &mut exported).unwrap();
    export::csv(player.model(), &mut exported).unwrap();
    exported.extend(export::pprof_profile(player.model(), 0));
    holds_nothing("an export", &String::from_utf8_lossy(&exported));
    // What is no secret stays.
    assert_eq!(reader.header().target_cmdline, "~/work/secret-project/server");
    for stays in ["~/work/secret-project/lib.so", "~/work/secret-project/a.c", "mark 1", "malloc", "Linux 1.2"] {
        assert!(left.contains(stays), "{stays}");
    }
    assert!(reader.chunks().iter().any(|c| c.kind == ChunkKind::Keyframe), "snapshots were read");
    assert!(
        reader.read_contents(&plain.chunks().into_iter().find(|c| c.kind == ChunkKind::Contents).unwrap()).is_err()
    );
    std::fs::remove_file(&path).unwrap();
}
