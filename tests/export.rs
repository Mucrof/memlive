//! `memlive export -o -` writes to standard output exactly what it writes to
//! a file, and leaves no file named "-" behind.

use std::path::PathBuf;
use std::process::{Command, Stdio};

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
    fn new() -> Dir {
        let dir = std::env::temp_dir().join(format!("memlive-export-{}", std::process::id()));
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
    let (dir, recording) = (Dir::new(), recording());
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
