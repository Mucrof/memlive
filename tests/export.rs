//! `memlive export -o -` writes to standard output exactly what it writes to
//! a file, and leaves no file named "-" behind. With `--redact`, no format
//! names the one who recorded.

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use mlv_core::{Body, Event, FrameName, Perms, Source, Vma, VmaKind};
use mlv_format::{Header, Writer, WriterConfig};

const MEMLIVE: &str = env!("CARGO_BIN_EXE_memlive");

/// A small recording kept with the sources, of the format this build reads:
/// a few mappings, heap blocks and call stacks.
fn recording() -> String {
    let version = mlv_format::file::VERSION;
    format!("{}/crates/mlv-format/tests/fixtures/v{version}.mlvr", env!("CARGO_MANIFEST_DIR"))
}

/// A directory of the test's own, removed when dropped.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!("memlive-export-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        Dir(dir)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn an_export_to_standard_output_is_the_export_to_a_file() {
    let (dir, recording) = (Dir::new("stdout"), recording());
    for format in ["html", "cast", "pprof", "chrome", "csv", "jsonl"] {
        let file = dir.0.join(format!("export.{format}"));
        let args = ["export", &recording, "--format", format, "-o"];
        let to_file = Command::new(MEMLIVE).args(args).arg(&file).output().unwrap();
        assert!(to_file.status.success(), "{format}: {}", String::from_utf8_lossy(&to_file.stderr));
        // Run in the directory, where a file named "-" would land.
        let to_stdout = Command::new(MEMLIVE)
            .args(["export", &recording, "--format", format, "-o", "-"])
            .current_dir(&dir.0)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&to_stdout.stderr);
        assert!(to_stdout.status.success(), "{format}: {said}");
        assert!(said.starts_with("wrote standard output ("), "{format}: {said}");
        let written = std::fs::read(&file).unwrap();
        assert!(!written.is_empty(), "{format}");
        assert!(to_stdout.stdout == written, "{format}: standard output differs from the file");
        assert!(!dir.0.join("-").exists(), "{format}: a file named - was written");
    }
}

/// Runs `memlive export RECORDING` with `args`.
fn export(recording: &Path, args: &[&str]) -> Output {
    Command::new(MEMLIVE).arg("export").arg(recording).args(args).stdin(Stdio::null()).output().unwrap()
}

/// An export without `-o` goes beside the recording and beside what is there:
/// a table of the user's own that has the recording's name stays. A file
/// they name is replaced.
#[test]
fn an_export_replaces_only_a_file_that_is_named() {
    let dir = Dir::new("names");
    let session = dir.0.join("server.mlvr");
    write_session(&session);
    let kinds = [
        ("html", "server.html", "server-2.html"),
        ("cast", "server.cast", "server-2.cast"),
        ("pprof", "server.pb.gz", "server-2.pb.gz"),
        ("chrome", "server.json", "server-2.json"),
        ("csv", "server.csv", "server-2.csv"),
        ("jsonl", "server.jsonl", "server-2.jsonl"),
        ("recording", "server-redacted.mlvr", "server-redacted-2.mlvr"),
    ];
    // Two exports begin alike. The rest of a recording can differ: how many snapshots
    // it has depends on how fast it is written.
    let begins = |path: &Path| std::fs::read(path).unwrap()[..8].to_vec();
    for (format, name, second) in kinds {
        let (first, second) = (dir.0.join(name), dir.0.join(second));
        let out = export(&session, &["--format", format, "--redact"]);
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success() && said.starts_with(&format!("wrote {} (", first.display())), "{said}");
        assert!(!said.contains("exists already"), "{said}");
        let made = begins(&first);

        std::fs::write(&first, b"the user's own").unwrap();
        let out = export(&session, &["--format", format, "--redact"]);
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success() && said.starts_with(&format!("wrote {} (", second.display())), "{said}");
        let kept = format!("{0} exists already, and memlive kept it. To replace it: -o {0}\n", first.display());
        assert!(said.ends_with(&kept), "{said}");
        assert_eq!(std::fs::read(&first).unwrap(), b"the user's own", "{format}");
        assert_eq!(begins(&second), made, "{format}");

        let out = export(&session, &["--format", format, "--redact", "-o", first.to_str().unwrap()]);
        assert!(out.status.success() && !String::from_utf8_lossy(&out.stderr).contains("kept"), "{format}");
        assert_eq!(begins(&first), made, "{format}: replaced");
    }
}

/// A session of a program started as `~/bin/server --token=secret`, which
/// maps a file of its user's and has a function and a mark named after them.
fn write_session(path: &Path) {
    let header = Header {
        version: mlv_format::file::VERSION,
        target_pid: 7,
        target_name: "server".into(),
        target_cmdline: "/home/someone/bin/server --token=secret".into(),
        ..Header::default()
    };
    let library = Vma {
        start: 0x1000,
        end: 0x2000,
        perms: Perms { read: true, write: false, exec: true, shared: false },
        offset: 0,
        dev: (8, 1),
        inode: 9,
        name: Some("/home/someone/lib/libserve.so".into()),
        kind: VmaKind::Code,
    };
    let bodies = [
        Body::map(library),
        Body::HeapTraced { from_start: true },
        Body::Stack { id: 1, frames: vec![0x1010], cut: false },
        Body::StackNames { id: 1, names: vec![FrameName::from("serve")] },
        Body::Alloc { addr: 0x10_0000, size: 100, stack: 1 },
        Body::Mark { label: "the secret of someone".into() },
        Body::Free { addr: 0x20_0000, size: None, stack: 1 },
    ];
    let mut writer = Writer::create(path, &header, WriterConfig::default()).unwrap();
    for (i, body) in bodies.into_iter().enumerate() {
        writer.push(Event::new(1_000_000_000 * (i as u64 + 1), Source::Agent, body)).unwrap();
    }
    writer.finish().unwrap();
}

/// memlive looks up the names of a call stack beside the program, so they are
/// in the recording some milliseconds after its first block. An export of the
/// moment in between has them.
#[test]
fn an_export_of_a_moment_has_the_names_recorded_after_it() {
    let dir = Dir::new("late-names");
    let session = dir.0.join("s.mlvr");
    let at = |ms: u64, body| Event::new(1_000_000_000 + ms * 1_000_000, Source::Agent, body);
    let events = [
        at(0, Body::HeapTraced { from_start: true }),
        at(100, Body::Stack { id: 1, frames: vec![0x1010, 0x1020], cut: false }),
        at(100, Body::Alloc { addr: 0x10_0000, size: 100, stack: 1 }),
        at(150, Body::StackNames { id: 1, names: vec!["malloc".into(), "make_node".into()] }),
        at(200, Body::Free { addr: 0x10_0000, size: None, stack: 1 }),
    ];
    let header = Header { version: mlv_format::file::VERSION, target_pid: 7, ..Header::default() };
    let mut writer = Writer::create(&session, &header, WriterConfig::default()).unwrap();
    events.into_iter().try_for_each(|e| writer.push(e)).unwrap();
    writer.finish().unwrap();
    let written = |args: &[&str]| {
        let out = export(&session, &[args, &["-o", "-"]].concat());
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let csv = written(&["--format", "csv", "--at", "0.12"]);
    assert!(csv.ends_with("block,0x100000,0x100064,100,,,,0,make_node\n"), "{csv}");
    let jsonl = written(&["--format", "jsonl", "--range", "0.05..0.12"]);
    assert!(jsonl.lines().count() == 3 && jsonl.lines().last().unwrap().contains("make_node"), "{jsonl}");
    let html = written(&["--format", "html", "--at", "0.12"]);
    assert!(html.contains("make_node") && !html.contains("looking up"), "{html}");
}

/// What `memlive export` wrote to standard output, if it did, and what it said.
fn exported(recording: &Path, args: &[&str]) -> (Option<Vec<u8>>, String) {
    let out = export(recording, &[args, &["-o", "-"]].concat());
    (out.status.success().then_some(out.stdout), String::from_utf8_lossy(&out.stderr).into_owned())
}

/// A moment after the end is the end, however far, and a range that starts
/// after it is refused: there is nothing in it.
#[test]
fn a_moment_after_the_end_is_the_end() {
    let dir = Dir::new("after-the-end");
    let session = dir.0.join("s.mlvr");
    write_session(&session);
    let end = exported(&session, &["--format", "csv"]);
    assert!(end.1.ends_with(" at +6.0s\n"), "{}", end.1);
    for at in ["7", "1e11", "1e300", "inf"] {
        assert_eq!(exported(&session, &["--format", "csv", "--at", at]), end, "--at {at}");
    }
    let all = exported(&session, &["--format", "jsonl"]);
    assert_eq!(exported(&session, &["--format", "jsonl", "--range", "0.."]).0, all.0, "from the first event on");
    let whole = exported(&session, &["--format", "pprof", "--range", "0.5.."]);
    assert!(whole.0.is_some(), "{}", whole.1);
    assert_eq!(exported(&session, &["--format", "pprof", "--range", "0.5..1e11"]), whole);
    for range in ["6..", "1e11..", "7..9"] {
        for format in ["pprof", "jsonl", "cast"] {
            let (wrote, said) = exported(&session, &["--format", format, "--range", range]);
            assert!(wrote.is_none() && said.contains("the recording ends at +6.000s, before this range"), "{said}");
        }
    }
}

/// A profile of a moment at which no block is live is empty, as at the end of every
/// program that frees all it allocated. So is a table of a moment with no mappings
/// either. The export says why, and the profile of the whole recording has what the
/// program allocated.
#[test]
fn an_empty_export_says_why() {
    let dir = Dir::new("empty");
    let session = dir.0.join("s.mlvr");
    let header = Header { version: mlv_format::file::VERSION, target_pid: 7, ..Header::default() };
    for snapshots in [false, true] {
        let every = snapshots.then_some(std::time::Duration::from_secs(1));
        let cfg = WriterConfig { snapshots_every: every, ..WriterConfig::default() };
        let mut writer = Writer::create(&session, &header, cfg).unwrap();
        let bodies = [
            (0, Body::HeapTraced { from_start: true }),
            (0, Body::Stack { id: 1, frames: vec![0x40_1000], cut: false }),
            (2, Body::Alloc { addr: 0x1000, size: 100, stack: 1 }),
            (4, Body::Free { addr: 0x1000, size: None, stack: 0 }),
            (6, Body::Mark { label: "end".into() }),
        ];
        for (s, body) in bodies {
            writer.push(Event::new((s + 1) * 1_000_000_000, Source::Agent, body)).unwrap();
        }
        writer.finish().unwrap();
        let said = |args: &[&str]| {
            let (wrote, said) = exported(&session, args);
            assert!(wrote.is_some_and(|bytes| !bytes.is_empty()), "{said}");
            said.lines().skip(1).map(String::from).collect::<Vec<_>>()
        };
        let none_live = "the profile is empty, because no block was live at this moment. ";
        let instead = match snapshots {
            true => "To choose another one, use --at",
            false => "To export what the program allocated during the whole recording, use --range 0..",
        };
        assert_eq!(said(&["--format", "pprof"]), [format!("{none_live}{instead}")]);
        assert_eq!(said(&["--format", "pprof", "--at", "3"]), Vec::<String>::new(), "a block is live");
        let before = "the profile is empty, because memlive had not seen any allocation by then";
        assert_eq!(said(&["--format", "pprof", "--at", "1"]), [before]);
        let no_table = "the table is empty, because memlive knows no mappings and no blocks at this moment";
        assert_eq!(said(&["--format", "csv"]), [no_table]);
        assert_eq!(said(&["--format", "csv", "--at", "3"]), Vec::<String>::new());
        if !snapshots {
            assert_eq!(said(&["--format", "pprof", "--range", "0.."]), Vec::<String>::new());
            let nothing = "the profile is empty, because the program allocated nothing in this time";
            assert_eq!(said(&["--format", "pprof", "--range", "4.5..6"]), [nothing]);
        }
    }
}

/// A recording of snapshots has no events. What needs them is refused, and says
/// what works instead; the others tell which snapshot they are of.
#[test]
fn an_export_of_snapshots_has_a_snapshot_or_says_why_not() {
    let dir = Dir::new("snapshots");
    let session = dir.0.join("s.mlvr");
    let header = Header { version: mlv_format::file::VERSION, target_pid: 7, ..Header::default() };
    let every = Some(std::time::Duration::from_secs(2));
    let mut writer =
        Writer::create(&session, &header, WriterConfig { snapshots_every: every, ..WriterConfig::default() }).unwrap();
    writer.push(Event::new(1_000_000_000, Source::Agent, Body::HeapTraced { from_start: true })).unwrap();
    for i in 1..=10u64 {
        let body = Body::Alloc { addr: 0x1000 * i, size: 100, stack: 0 };
        writer.push(Event::new(1_000_000_000 + i * 500_000_000, Source::Agent, body)).unwrap();
    }
    writer.finish().unwrap();
    for args in [&["--format", "jsonl"][..], &["--format", "pprof", "--range", "1..3"]] {
        let (wrote, said) = exported(&session, args);
        assert!(wrote.is_none() && said.contains("this recording consists of snapshots"), "{said}");
        assert!(said.contains("--at"), "{said}");
    }
    let (table, said) = exported(&session, &["--format", "csv", "--at", "3.2"]);
    assert_eq!(String::from_utf8(table.unwrap()).unwrap().matches("\nblock,").count(), 4, "those by +2 s");
    assert!(said.ends_with(" at the snapshot of +2.0s\n"), "{said}");
    let (trace, said) = exported(&session, &["--format", "chrome"]);
    let trace = String::from_utf8(trace.unwrap_or_else(|| panic!("{said}"))).unwrap();
    assert!(trace.contains(r#""live blocks":4"#) && trace.contains(r#""live blocks":10"#), "{trace}");
}

#[test]
fn a_redacted_export_names_nobody() {
    let dir = Dir::new("redact");
    let session = dir.0.join("s.mlvr");
    write_session(&session);
    let names_them = |bytes: &[u8]| {
        let text = String::from_utf8_lossy(bytes);
        ["secret", "/home/", "someone"].into_iter().find(|name| text.contains(name))
    };
    for format in ["html", "cast", "chrome", "csv", "jsonl"] {
        let given = ["--format", format, "-o", "-"];
        let plain = export(&session, &given);
        let redacted = export(&session, &[&given[..], &["--redact"]].concat());
        assert!(plain.status.success() && redacted.status.success(), "{format}");
        assert_eq!(names_them(&redacted.stdout), None, "{format}");
        assert!(redacted.stdout.len() * 2 > plain.stdout.len(), "{format}: the rest is there");
        // Only the map's inspector and the header would, and neither shows
        // the whole command line.
        assert!(format == "cast" || names_them(&plain.stdout).is_some(), "{format}: nothing to leave out");
    }
    // A recording, under a name of its own, which the other formats read.
    let out = export(&session, &["--format", "recording", "--redact"]);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success() && said.contains("s-redacted.mlvr (") && said.contains("7 events"), "{said}");
    let anew = dir.0.join("s-redacted.mlvr");
    assert_eq!(names_them(&std::fs::read(&anew).unwrap()), None);
    let (of_it, of_the_first) = (
        export(&anew, &["--format", "jsonl", "-o", "-"]),
        export(&session, &["--format", "jsonl", "-o", "-", "--redact"]),
    );
    assert!(of_it.stdout == of_the_first.stdout, "it holds the same events");
    // As it is, a recording is a file to copy.
    let refused = export(&session, &["--format", "recording"]);
    assert!(!refused.status.success() && String::from_utf8_lossy(&refused.stderr).contains("--redact"));
}
