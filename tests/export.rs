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
