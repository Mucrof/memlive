//! A collector that fails says so: `MEMLIVE_PANIC` makes a collector panic as
//! it starts. The recording of the session keeps the page scanner's failure,
//! with the panic's message and place, and the layer it stopped; the
//! sequencer's stops every layer, and `record` fails; the recorder's, which the
//! recording it stopped cannot keep, `record` prints and logs.
#![cfg(feature = "collect")]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use mlv_core::ledger::NoteKind;
use mlv_core::{Collector, Layer, Model};

const MEMLIVE: &str = env!("CARGO_BIN_EXE_memlive");

/// A directory of the test's own, removed when dropped. Anyone may write
/// in it: as root, memlive writes its files as the user who ran sudo.
struct Dir(PathBuf);

impl Dir {
    fn new(what: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!("memlive-r91-{what}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o1777)).unwrap();
        Dir(dir)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The model at the end of the recording at `path`.
fn replayed(path: &Path) -> Model {
    let reader = mlv_format::Reader::open(path).expect("opening the recording");
    let mut player = mlv_format::Player::new(reader);
    player.seek_index(player.total_events()).expect("replaying to the end");
    player.model().clone()
}

/// The sequencer's fault stops every layer: `record` says so and exits with
/// failure, and the recording keeps the fault (a review found it exiting
/// with success).
#[test]
fn a_fault_that_stops_every_layer_fails_the_recording() {
    let dir = Dir::new("sequencer");
    let path = dir.0.join("r.mlvr");
    let out = Command::new(MEMLIVE)
        .env("MEMLIVE_PANIC", "sequencer")
        .arg("record")
        .arg("-o")
        .arg(&path)
        .args(["--", "sleep", "5"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let printed = String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).into_owned();
    assert!(!out.status.success(), "{printed}");
    assert!(printed.contains("the sequencer failed: panicked at "), "record prints the fault:\n{printed}");
    assert!(printed.contains("a fault stopped every layer"), "record says why it failed:\n{printed}");
    let model = replayed(&path);
    let ledger = model.ledger();
    assert_eq!(ledger.failed(), [Collector::Sequencer]);
    let stopped = |l: Layer| ledger.layer(l).is_some_and(|st| st.stopped.is_some());
    assert!(Layer::ALL.into_iter().all(stopped), "{ledger:?}");
}

/// The recorder's fault is kept as a collector's is, although the
/// recording it stopped cannot keep it: `record` prints it and logs it, and
/// fails (a review found it only printed, as a warning).
#[test]
fn the_recorders_fault_is_printed_and_logged() {
    let dir = Dir::new("recorder");
    let (path, log) = (dir.0.join("r.mlvr"), dir.0.join("messages.log"));
    let out = Command::new(MEMLIVE)
        .env("MEMLIVE_PANIC", "recorder")
        .arg("record")
        .arg("-o")
        .arg(&path)
        .arg("--log")
        .arg(&log)
        .args(["--", "sleep", "1"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let printed = String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).into_owned();
    assert!(!out.status.success(), "the recording is incomplete:\n{printed}");
    let said = "the recorder failed: panicked at crates/mlv-core/src/fault.rs:";
    assert!(printed.lines().any(|l| l.starts_with(said)), "record prints the fault:\n{printed}");
    let logged = std::fs::read_to_string(&log).unwrap_or_default();
    assert!(logged.lines().any(|l| l.contains(&format!("): {said}"))), "the log has the fault:\n{logged}");
}

#[test]
fn a_collector_that_panics_is_a_fault_of_the_recording() {
    let dir = Dir::new("pages");
    let path = dir.0.join("r.mlvr");
    let out = Command::new(MEMLIVE)
        .env("MEMLIVE_PANIC", "pages")
        .arg("record")
        .arg("-o")
        .arg(&path)
        .args(["--", "sleep", "1"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let printed = String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).into_owned();
    assert!(out.status.success(), "{printed}");
    // Rust prints a panic as "thread '<name>' (<id>) panicked at …";
    // `record` prints the fault as it comes.
    let rust = printed.lines().any(|l| l.starts_with("thread '") && l.contains(" panicked at "));
    assert!(!rust, "a collector's panic is not printed as Rust prints it:\n{printed}");
    assert!(
        printed.contains("the page scanner failed: panicked at crates/mlv-core/src/fault.rs:"),
        "record prints the fault:\n{printed}"
    );
    let model = replayed(&path);
    let ledger = model.ledger();
    let stopped = ledger.layer(Layer::Pages).and_then(|st| st.stopped);
    assert_eq!(stopped.map(|(_, by)| by), Some(Collector::Pages), "{ledger:?}");
    assert_eq!(ledger.failed(), [Collector::Pages]);
    let fault =
        ledger.notes().iter().find(|n| n.kind == NoteKind::Fault(Collector::Pages)).expect("the fault's message");
    assert!(fault.text.starts_with("panicked at crates/mlv-core/src/fault.rs:"), "{}", fault.text);
    assert!(fault.text.ends_with(": MEMLIVE_PANIC=pages asked the page scanner to fail"), "{}", fault.text);
    // The other collectors went on: the program's end was seen.
    assert!(model.exited().is_some(), "the program's end is in the recording");
}
