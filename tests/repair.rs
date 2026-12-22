//! `memlive repair`: a recording whose memlive was killed, or whose file was
//! damaged, becomes a whole one beside it, or in its place when told. A whole one
//! is left alone, and so is one that is still being written.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use mlv_core::{Body, Event, Source};
use mlv_format::{ChunkKind, Header, Player, Reader, Writer, WriterConfig};

const MEMLIVE: &str = env!("CARGO_BIN_EXE_memlive");

/// A directory of the test's own, removed when dropped.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!("memlive-repair-{name}-{}", std::process::id()));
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

/// Runs `memlive repair` with `args`, and returns whether it went well and
/// what it said.
fn repair(file: &Path, args: &[&str]) -> (bool, String) {
    let Output { status, stderr, .. } =
        Command::new(MEMLIVE).arg("repair").arg(file).args(args).stdin(Stdio::null()).output().unwrap();
    (status.success(), String::from_utf8_lossy(&stderr).into_owned())
}

/// A recording of a mark a second, with a chunk for every hundred.
fn write_marks(path: &Path, marks: u64) {
    let header = Header { target_name: "server".into(), target_pid: 7, ..Header::default() };
    let cfg = WriterConfig {
        chunk_events: 100,
        keyframe_every: Duration::MAX,
        keyframe_every_events: 1000,
        ..WriterConfig::default()
    };
    let mut writer = Writer::create(path, &header, cfg).unwrap();
    for i in 0..marks {
        let body = Body::Mark { label: format!("mark {i}").into() };
        writer.push(Event::new(1_000_000_000 * (i + 5), Source::Agent, body)).unwrap();
    }
    writer.finish().unwrap();
}

#[test]
fn a_damaged_recording_is_made_whole_beside_it() {
    let dir = Dir::new("damaged");
    let file = dir.0.join("s.mlvr");
    write_marks(&file, 950);
    let whole = repair(&file, &[]);
    assert_eq!(whole, (true, format!("{} is not damaged, so there is nothing to repair\n", file.display())));
    assert_eq!(std::fs::read_dir(&dir.0).unwrap().count(), 1, "nothing written");

    let chunks = Reader::open(&file).unwrap().chunks();
    let chunk = chunks.iter().filter(|c| c.kind == ChunkKind::Events).nth(3).unwrap();
    let mut bytes = std::fs::read(&file).unwrap();
    bytes[chunk.offset as usize + 60] ^= 1;
    std::fs::write(&file, &bytes).unwrap();
    let (done, said) = repair(&file, &[]);
    assert!(done, "{said}");
    let said: Vec<&str> = said.lines().collect();
    assert!(
        said[0].contains("s.mlvr is damaged. memlive cannot read ") && said[0].ends_with(" in 1 place:"),
        "{said:?}"
    );
    let place = format!(" at byte {}: events: checksum mismatch", chunk.offset);
    assert!(said[1].ends_with(&place), "{said:?}");
    // Marks 201 to 300, between those before and after them.
    assert_eq!(said[2], "missing: 100 events from +200.000s to +301.000s");
    let repaired = dir.0.join("s-repaired.mlvr");
    assert!(said[3].starts_with(&format!("wrote {} (", repaired.display())), "{said:?}");
    assert!(said[3].contains(", 851 events). To replay it: memlive replay ") && said.len() == 4, "{said:?}");
    assert_eq!(std::fs::read(&file).unwrap(), bytes, "the damaged one is as it was");
    let reader = Reader::open(&repaired).unwrap();
    assert!(!reader.was_recovered() && reader.holes().is_empty());
    assert_eq!((reader.header().target_name.as_str(), reader.header().target_pid), ("server", 7));
    assert!(reader.header().origin.tool.starts_with("memlive "), "{:?}", reader.header().origin);
    assert!(repair(&repaired, &[]).1.ends_with("nothing to repair\n"));

    // Never over the one it is made from, unless told; then under its name,
    // with its permissions.
    let (done, said) = repair(&file, &["-o", file.to_str().unwrap()]);
    assert!(!done && said.contains("is the recording that you want to repair"), "{said}");
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o640)).unwrap();
    let (done, said) = repair(&file, &["--in-place"]);
    assert!(done && said.contains(&format!("wrote {} (", file.display())), "{said}");
    assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o640);
    assert!(!Reader::open(&file).unwrap().was_recovered());
    assert_eq!(std::fs::read_dir(&dir.0).unwrap().count(), 2, "no other file is left");
    let (done, said) = repair(&dir.0.join("none.mlvr"), &[]);
    assert!(!done && said.contains("No such file"), "{said}");

    // Repaired once more, it goes beside the first one, unless that is named.
    std::fs::write(&file, &bytes).unwrap();
    std::fs::write(&repaired, b"another").unwrap();
    let (done, said) = repair(&file, &[]);
    let second = dir.0.join("s-repaired-2.mlvr");
    assert!(done && said.contains(&format!("\nwrote {} (", second.display())), "{said}");
    assert!(said.ends_with(&format!("To replace it: -o {}\n", repaired.display())), "{said}");
    assert_eq!(std::fs::read(&repaired).unwrap(), b"another");
    assert!(!Reader::open(&second).unwrap().was_recovered());
    let (done, said) = repair(&file, &["-o", repaired.to_str().unwrap()]);
    assert!(done && !said.contains("exists already"), "{said}");
    assert_eq!(Player::new(Reader::open(&repaired).unwrap()).total_events(), 851);
}

/// The beginning of a file says which program it is of. Where it is damaged,
/// that is told by whatever opens it, and by the repaired one from then on.
#[test]
fn a_damaged_beginning_is_told() {
    let dir = Dir::new("beginning");
    let file = dir.0.join("s.mlvr");
    write_marks(&file, 10);
    let mut bytes = std::fs::read(&file).unwrap();
    let name = bytes.windows(6).position(|w| w == b"server").unwrap();
    bytes[name] = b'S';
    std::fs::write(&file, &bytes).unwrap();
    let doubt = "its process ID or the start time may be wrong, because the beginning of the file was damaged";
    let (done, said) = repair(&file, &[]);
    assert!(done && said.starts_with(&format!("{} is damaged: ", file.display())), "{said}");
    let repaired = dir.0.join("s-repaired.mlvr");
    assert!(said.contains(doubt) && said.contains(&format!("\nwrote {} (", repaired.display())), "{said}");
    assert!(repair(&repaired, &[]).1.ends_with("nothing to repair\n"));
    for recording in [&file, &repaired] {
        assert_eq!(Reader::open(recording).unwrap().header().target_name, "Server");
        let mut export = Command::new(MEMLIVE);
        let out = export.args(["export", "--format", "html", "-o", "-"]).arg(recording).output().unwrap();
        assert!(String::from_utf8_lossy(&out.stdout).contains(doubt), "{}", recording.display());
        assert!(String::from_utf8_lossy(&out.stderr).contains(doubt), "{}", recording.display());
    }

    // With the length of its first part, all that it says is lost.
    bytes[12 + 3] = 0xff;
    std::fs::write(&file, &bytes).unwrap();
    let out = Command::new(MEMLIVE).args(["export", "--format", "html", "-o", "-"]).arg(&file).output().unwrap();
    let (report, said) = (String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success() && said.contains(doubt), "{said}");
    assert!(report.contains("<title>unknown: memlive report</title>"), "{report}");
    assert!(report.contains("The file does not say which process this is"), "{report}");
}

/// A recording goes on being written by the memlive that records it: until
/// that one is gone, what it holds can be copied, and nothing is put in its
/// place. Killed, it leaves a file without an index, which `repair` ends.
#[test]
fn a_recording_is_made_whole_once_its_memlive_was_killed() {
    let dir = Dir::new("killed");
    let file = dir.0.join("s.mlvr");
    let mut recorder = Command::new(MEMLIVE)
        .args(["record", "-o"])
        .arg(&file)
        .args(["--", "sh", "-c", "for i in 1 2 3 4 5 6 7 8 9 10; do sleep 1; done"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let began = Instant::now();
    let events = |path: &Path| Reader::open(path).map_or(0, |r| Player::new(r).total_events());
    while events(&file) < 10 && began.elapsed() < Duration::from_secs(20) {
        std::thread::sleep(Duration::from_millis(50));
    }
    let (held, written) = (events(&file), repair(&file, &[]));
    let in_place = repair(&file, &["--in-place"]);
    let exported =
        Command::new(MEMLIVE).arg("export").arg(&file).args(["--format", "csv", "-o", "-"]).output().unwrap();
    recorder.kill().unwrap();
    recorder.wait().unwrap();
    assert!(held >= 10, "{held} events after {:?}", began.elapsed());
    assert!(written.0 && written.1.contains("memlive is still recording to it"), "{}", written.1);
    assert!(events(&dir.0.join("s-repaired.mlvr")) > held);
    assert!(!in_place.0 && in_place.1.contains("Stop that recording first"), "{in_place:?}");

    let exported = String::from_utf8_lossy(&exported.stderr);
    assert!(
        exported.ends_with("memlive is still recording to this file, so you only see the part so far\n"),
        "{exported}"
    );

    let left = events(&file);
    assert!(Reader::open(&file).unwrap().was_recovered(), "it has no index");
    let (done, said) = repair(&file, &["--in-place"]);
    assert!(done && said.contains("was not closed properly"), "{said}");
    let reader = Reader::open(&file).unwrap();
    assert!(!reader.was_recovered() && reader.header().target_name == "sh");
    let mut player = Player::new(reader);
    assert_eq!(player.total_events(), left + 1, "and a word of the recorder's");
    player.seek_index(left + 1).unwrap();
    let last = player.model().ledger().notes().last().unwrap().text.to_string();
    assert_eq!(last, "the recording was cut short here, so everything after this is lost");
}
