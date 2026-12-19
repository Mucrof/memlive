//! The names of a stripped program, which are in its debug file: `lines`
//! (`cpp/lines.c`) is recorded with `memlive record`, without root, as it was
//! built, and stripped with its debug file beside it. The sites of its blocks are
//! the same, functions, files and lines. `memlive doctor PID` says which of a
//! program's files have names, and whence.

mod common;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use mlv_testkit::{Need, built, skip};

/// A directory of the test's own, removed when dropped.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!("memlive-names-{name}-{}", std::process::id()));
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

/// A stripped program, alone in a directory of the test's own.
struct Stripped {
    program: PathBuf,
    /// Its debug file, and where its link leads.
    debug: Vec<u8>,
    place: PathBuf,
    /// The build ID of both.
    id: String,
}

impl Stripped {
    /// A copy in `dir` of `program`, which the build made, as its debug file.
    fn new(dir: &Dir, program: &str) -> Stripped {
        let (copy, debug) = (dir.0.join("program"), format!("{program}.debug"));
        std::fs::copy(program, &copy).unwrap();
        let place = dir.0.join(Path::new(&debug).file_name().unwrap());
        let debug = std::fs::read(debug).unwrap();
        let note = mlv_testkit::elf::section(&debug, ".note.gnu.build-id");
        let id = note[16..].iter().map(|b| format!("{b:02x}")).collect();
        Stripped { program: copy, debug, place, id }
    }

    /// `lines`, to be recorded; `None` once the test skipped.
    fn lines(dir: &Dir) -> Option<Stripped> {
        let program = built!("MLV_LINES_STRIPPED")?;
        if !mlv_trace::agent::built_in() {
            skip(Need::Agent, "memlive was built without the preload agent");
            return None;
        }
        Some(Stripped::new(dir, program))
    }
}

/// Records `program` to its end.
fn record(dir: &Dir, program: &Path) -> PathBuf {
    let recording = dir.0.join("lines.mlvr");
    let out = Command::new(common::memlive())
        .arg("record")
        .arg("-o")
        .arg(&recording)
        .arg("--")
        .arg(program)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(out.status.success(), "record: {}", String::from_utf8_lossy(&out.stderr));
    recording
}

/// The sites of the blocks in a recording, by the blocks' sizes: the function,
/// whether it was inlined, its file and line.
fn sites(recording: &Path) -> BTreeMap<u64, (String, bool, Option<String>, u32)> {
    let mut player = mlv_format::Player::new(mlv_format::Reader::open(recording).unwrap());
    player.seek_index(player.total_events()).unwrap();
    let heap = player.model().heap();
    let mut sites = BTreeMap::new();
    for (_, al) in heap.allocations().filter(|(_, al)| [48, 1000, 3000].contains(&al.size)) {
        let site = heap.stack(al.stack).and_then(|st| st.site_line()).expect("a site");
        sites.insert(al.size, (site.function.to_string(), site.inlined, site.file.map(|f| f.to_string()), site.line));
    }
    assert_eq!(sites.len(), 3, "{sites:?}");
    sites
}

/// The sites with the program as it was built, which says them itself.
fn as_built(dir: &Dir) -> BTreeMap<u64, (String, bool, Option<String>, u32)> {
    let sites = sites(&record(dir, Path::new(built!("MLV_LINES").expect("built"))));
    assert_eq!((&*sites[&48].0, &*sites[&1000].0), ("make_node", "build"));
    assert!(sites.values().all(|(_, _, file, line)| file.is_some() && *line > 0), "{sites:?}");
    sites
}

/// Whether the function of each site is an address.
fn nameless(sites: &BTreeMap<u64, (String, bool, Option<String>, u32)>) -> bool {
    sites.values().all(|(function, _, file, _)| function.starts_with("0x") && file.is_none())
}

#[test]
fn a_stripped_program_is_recorded_with_the_names_of_its_debug_file() {
    let dir = Dir::new("recorded");
    let Some(lines) = Stripped::lines(&dir) else { return };
    let before = sites(&record(&dir, &lines.program));
    assert!(nameless(&before), "named with no debug file: {before:?}");
    std::fs::write(&lines.place, &lines.debug).unwrap();
    assert_eq!(sites(&record(&dir, &lines.program)), as_built(&dir));
}

/// `doctor` names the build that would name a stripped program, and the debug
/// file that does, without acting on what a file's name asks of a terminal.
#[test]
fn doctor_says_what_names_the_functions_of_a_program() {
    let dir = Dir::new("doctor");
    let Some(program) = built!("MLV_POINTERS_STRIPPED") else { return };
    let Stripped { program: copy, debug, place, id } = Stripped::new(&dir, program);
    let program = dir.0.join("clears\u{1b}[2J");
    std::fs::rename(copy, &program).unwrap();
    // It waits for a line.
    let mut running = Command::new(&program).stdin(Stdio::piped()).stdout(Stdio::null()).spawn().unwrap();
    let said = || {
        let out = Command::new(common::memlive()).args(["doctor", &running.id().to_string()]).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(!text.contains('\u{1b}'), "{text:?}");
        let names = text.split("Names of the functions").nth(1).unwrap_or_else(|| panic!("{text}"));
        names.lines().find(|l| l.contains("clears")).unwrap_or_else(|| panic!("{text}")).to_string()
    };
    let before = said();
    std::fs::write(&place, &debug).unwrap();
    let after = said();
    running.kill().unwrap();
    running.wait().unwrap();
    let missing = format!("only the functions it exports; its debug file is not here (build ID {id})");
    assert!(before.contains("✗") && before.ends_with(&missing), "{before}");
    assert!(after.contains("✓"), "{after}");
    assert!(after.ends_with(&format!("functions, files and lines, from {}", place.display())), "{after}");
}
