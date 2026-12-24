//! What the panel calls the memory under the cursor, with the interface on a terminal
//! of the test's: in `memlive run`, also once the program was built anew and started
//! again, through serve, and in a recording for as long as nobody changes the program's
//! file. The program is mlv-testkit's `variables.c`, which has a variable of 6 MiB.
#![cfg(feature = "collect")]

use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

use mlv_testkit::terminal::{Screen, Terminal};
use mlv_testkit::{Need, is_root, programs, skip};

const MEMLIVE: &str = env!("CARGO_BIN_EXE_memlive");

/// The program and the library that it loads, where memlive can trace it.
fn variables() -> Option<(&'static str, &'static str)> {
    if !is_root() && !mlv_trace::agent::built_in() {
        skip(Need::Agent, "memlive was built without the preload agent");
        return None;
    }
    programs::variables()
}

/// memlive with `args`, once `ready` is on the screen and the cursor is in the
/// middle of the variable.
fn in_the_variable(args: &[&str], ready: &str) -> Terminal {
    let mut cmd = Command::new(MEMLIVE);
    cmd.args(args).env("MEMLIVE_GRAPHICS", "off").env("TERM", "xterm-256color");
    let mut memlive = Terminal::start(&mut cmd, (160, 44), Duration::from_secs(40));
    memlive.until_text(ready);
    std::thread::sleep(Duration::from_secs(1));
    memlive.write(b"=64K\rgimage_cache\r");
    memlive.until_text("variable image_cache (");
    memlive.write(b"llll");
    memlive
}

const NAMED: &str = "is in   variable image_cache";

/// The panel names the variable by itself, and the hex view says where in it the
/// cursor is.
fn is_named(mut memlive: Terminal) {
    memlive.until_text(NAMED);
    memlive.write(b"x");
    memlive.until_text(&format!("{NAMED}+0x"));
    memlive.write(b"xq");
    memlive.ends();
}

#[test]
fn the_variable_under_the_cursor_has_its_name() {
    let Some((program, library)) = variables() else { return };
    is_named(in_the_variable(&["run", "--", program, library], "LIVE"));
}

/// The viewer reads the names itself, as the program runs on its computer.
#[test]
fn the_variable_has_its_name_through_serve_on_one_computer() {
    let Some((program, library)) = variables() else { return };
    let args = ["view", "--", MEMLIVE, "serve", "--stdio", "--", program, library];
    is_named(in_the_variable(&args, "LIVE"));
}

/// The process that memlive says it has started again.
fn started_again(screen: &Screen) -> Option<String> {
    let text = screen.text();
    let (_, pid) = text.split_once("started variables again, as process ")?;
    Some(pid.chars().take_while(char::is_ascii_digit).collect())
}

/// `Ctrl+R` starts the program again in the same memlive, which has read the names of the
/// last build. The next one is a new file at the same path here, as gcc makes it. The one
/// after that is written into the file that is there, as some linkers do.
#[test]
fn each_run_has_the_names_of_its_own_build() {
    let (Some((program, library)), Some(other)) = (variables(), programs::variables_cpp()) else { return };
    let dir = Dir::new("again");
    let path = dir.0.join("variables");
    // Another process does it: no program can be started from a file that the test, or what
    // it has just forked, can write to.
    let build = |from: &str, how: &[&str]| {
        assert!(Command::new("cp").args(how).arg(from).arg(&path).status().expect("starting cp").success());
    };
    build(program, &[]);
    let mut memlive = in_the_variable(&["run", "--", path.to_str().unwrap(), library], "LIVE");
    memlive.until_text(NAMED);

    build(other, &["--remove-destination"]);
    memlive.write(b"\x12");
    memlive.until_text("End it and start it again?");
    memlive.write(b"y");
    memlive.until("the second run", |screen| started_again(screen).is_some());
    let second = started_again(&memlive.screen).unwrap();
    std::thread::sleep(Duration::from_secs(1));
    memlive.write(b"xgshop::Shape::made\r");
    memlive.until_text("is in   variable shop::Shape::made+0x0");
    assert!(!memlive.screen.text().contains("image_cache"), "{}", memlive.screen.text());

    assert!(Command::new("kill").args(["-9", &second]).status().expect("starting kill").success());
    memlive.until_text("Ctrl+R start again");
    build(program, &[]);
    memlive.write(b"\x12");
    memlive.until("the third run", |screen| started_again(screen).is_some_and(|third| third != second));
    std::thread::sleep(Duration::from_secs(1));
    memlive.write(b"gimage_cache\r");
    memlive.until_text("variable image_cache (");
    memlive.write(b"llll");
    memlive.until_text(NAMED);
    assert!(!memlive.screen.text().contains("shop::"), "{}", memlive.screen.text());
    memlive.write(b"q");
    memlive.ends();
}

/// Somebody can have built the program anew since the recording, into the same file. No
/// name of that is told, and the whole panel says why.
#[test]
fn a_recording_has_the_names_of_the_very_file() {
    let Some((program, library)) = variables() else { return };
    let dir = Dir::new("recorded");
    let (copy, recording) = (dir.0.join("variables"), dir.0.join("rec.mlvr"));
    std::fs::copy(program, &copy).expect("copying the program");
    let mut record = Command::new(MEMLIVE);
    record.args(["record", "--duration", "1s", "--program-output", "/dev/null", "-o"]).arg(&recording).arg("--");
    record.args([copy.to_str().unwrap(), library]).stdin(Stdio::null());
    // Without sudo's variables the recording is root's, as the directory is.
    for var in ["SUDO_UID", "SUDO_GID", "PKEXEC_UID", "DOAS_USER"] {
        record.env_remove(var);
    }
    let recorded = record.output().expect("starting memlive");
    assert!(recorded.status.success(), "{}", String::from_utf8_lossy(&recorded.stderr));
    let replay = ["replay", recording.to_str().unwrap()];
    let mut memlive = in_the_variable(&replay, "REPLAY");
    memlive.until_text(NAMED);
    memlive.write(b"q");
    memlive.ends();
    std::fs::write(&copy, std::fs::read(program).unwrap()).expect("writing into the program's file");
    let mut memlive = in_the_variable(&replay, "REPLAY");
    memlive.write(b"e");
    memlive.until_text("memlive knows no names in variables: somebody has changed the file");
    assert!(!memlive.screen.text().contains(NAMED), "{}", memlive.screen.text());
    memlive.write(b"eq");
    memlive.ends();
}

/// A directory of the test's own, removed with what is in it.
struct Dir(PathBuf);

impl Dir {
    fn new(what: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!("memlive-names-{what}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("making a directory");
        Dir(dir)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
