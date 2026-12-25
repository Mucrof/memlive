//! `R` with the interface on a terminal of the test's: in `memlive run`, and
//! through serve. The programs are mlv-testkit's.
//!
//! `grows.c` allocates all the time. What it did last is still on its way to
//! memlive when the scan stops it. By the blocks known by then, a list that grows
//! at its head is lost, all of it: the only pointer to its second node lies in the
//! first one, a block that memlive does not know yet. The program keeps such a
//! list, and leaks nothing.
//!
//! `keeps.c` has a known amount of memory in each of its variables.
//!
//! `rebuilds.c` frees a part of its data and builds more when it is told to. With
//! `--alloc off` nobody sees that: what an earlier heap walk found is old by then.
//!
//! `loses.c` loses a few blocks, most of them with text.
#![cfg(feature = "collect")]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use mlv_format::{ChunkKind, Reader, codec};
use mlv_testkit::terminal::Terminal;
use mlv_testkit::{Need, is_root, programs, skip};

const MEMLIVE: &str = env!("CARGO_BIN_EXE_memlive");

/// Whether memlive can trace a program.
fn can_trace() -> bool {
    let can = is_root() || mlv_trace::agent::built_in();
    if !can {
        skip(Need::Agent, "memlive was built without the preload agent");
    }
    can
}

/// The program that always allocates, where memlive can trace it.
fn grows() -> Option<&'static str> {
    can_trace().then(programs::grows).flatten()
}

/// Runs memlive with `args` until it shows the program.
fn started(args: &[&str]) -> Terminal {
    let mut cmd = Command::new(MEMLIVE);
    cmd.args(args).env("MEMLIVE_GRAPHICS", "off").env("TERM", "xterm-256color");
    let mut memlive = Terminal::start(&mut cmd, (160, 40), Duration::from_secs(40));
    memlive.until_text("LIVE");
    memlive
}

/// Runs memlive with `args`, and presses `R` once `ready` is on the screen.
/// Returns the screen with what the scan found.
fn scanned(args: &[&str], ready: &str) -> String {
    let mut memlive = started(args);
    memlive.until_text(ready);
    std::thread::sleep(Duration::from_secs(1));
    memlive.write(b"R");
    memlive.until_text("what keeps the memory");
    let text = memlive.screen.text();
    memlive.write(b"q");
    memlive.ends();
    text
}

/// Has memlive, run with `args`, look for leaks while the program's list grows.
fn finds_no_leak(args: &[&str]) {
    let text = scanned(args, "heap");
    let title = text.split("what keeps the memory").nth(1).unwrap_or_default();
    let blocks = title.split_whitespace().find_map(|word| word.parse::<u64>().ok());
    assert!(title.contains("nothing leaked") && blocks > Some(100), "{text}");
}

/// Has memlive, run with `args`, tell what the variables of `keeps.c` keep.
fn names_the_variables(args: &[&str]) {
    let text = scanned(args, "threads 4");
    let rows: Vec<String> = (text.lines())
        .map(|row| row.trim_matches(['│', ' ']).split_whitespace().collect::<Vec<_>>().join(" "))
        .collect();
    let expected = [
        "203.1K 203.1K 400 cache keeps",
        "2.1K 40B 4 left keeps",
        "2.1K 40B 4 right keeps",
        "728B 5 nothing: these blocks leaked",
        "320B 320B 8 ring keeps",
        "40B 40B 1 both keeps",
        "40B 40B 1 other memory of the program",
    ];
    for row in expected {
        assert!(rows.iter().any(|r| r == row), "{row:?} in\n{text}");
    }
}

#[test]
fn a_growing_list_is_no_leak() {
    let Some(program) = grows() else { return };
    finds_no_leak(&["run", "--", program]);
}

#[test]
fn a_growing_list_is_no_leak_through_serve() {
    let Some(program) = grows() else { return };
    finds_no_leak(&["view", "--", MEMLIVE, "serve", "--stdio", "--", program]);
}

#[test]
fn the_variables_that_keep_the_memory_are_named() {
    let Some(program) = can_trace().then(programs::keeps).flatten() else { return };
    names_the_variables(&["run", "--", program]);
}

#[test]
fn the_variables_that_keep_the_memory_are_named_through_serve() {
    let Some(program) = can_trace().then(programs::keeps).flatten() else { return };
    names_the_variables(&["view", "--", MEMLIVE, "serve", "--stdio", "--", program]);
}

/// The file that `rebuilds.c` writes about its blocks to, removed at the end.
struct Says(PathBuf);

impl Drop for Says {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

impl Says {
    fn new(name: &str) -> Says {
        Says(std::env::temp_dir().join(format!("memlive-rebuilds-{name}-{}", std::process::id())))
    }

    /// What the program says, once it is ready for the `n`th time: its lines since
    /// the time before, and its id.
    fn at(&self, n: usize) -> (Vec<String>, i32) {
        for _ in 0..1000 {
            let text = std::fs::read_to_string(&self.0).unwrap_or_default();
            let said: Vec<&str> = text.split("ready\n").collect();
            if said.len() > n {
                let pid = text.lines().find_map(|line| line.strip_prefix("pid ")).and_then(|pid| pid.parse().ok());
                return (said[n - 1].lines().map(String::from).collect(), pid.expect("its id"));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("the program is not ready");
    }
}

/// Has memlive, run with `args` and a program that it does not trace, tell what the
/// program lost once that has freed much of its data and built more. If `walked`, the
/// heap was walked before that.
fn finds_what_was_lost(name: &str, args: &[&str], walked: bool) {
    let Some(program) = programs::rebuilds() else { return };
    let says = Says::new(name);
    let mut memlive = started(&[args, &["--alloc", "off", "--", program, says.0.to_str().unwrap()]].concat());
    let (_, pid) = says.at(1);
    if walked {
        memlive.write(b"W");
        memlive.until_text("heap walk:");
    }
    // SAFETY: a signal to the program that memlive started, and which it has not
    // waited for.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGUSR1) }, 0);
    let (said, _) = says.at(2);
    memlive.write(b"R");
    memlive.until_text("what keeps the memory");
    let list = memlive.screen.text();
    assert!(list.contains(", 3 leaked") && !list.contains("does not know"), "{list}");
    // The blocks that leaked have the fewest bytes: theirs is the last row, which End
    // goes to.
    memlive.write(b"\x1b[F\r");
    memlive.until_text("the program lost");
    let text = memlive.screen.text();
    memlive.write(b"q");
    memlive.ends();
    let hex = |digits: &str| u64::from_str_radix(digits, 16).ok();
    let lost: BTreeSet<u64> = said.iter().filter_map(|line| hex(line.strip_prefix("lost 0x")?)).collect();
    let rows = text.lines().map(|row| row.trim_start_matches(['│', ' ']));
    let listed = rows.filter_map(|row| hex(row.split_once(' ')?.0)).filter(|&at| at > u64::from(u32::MAX));
    assert_eq!((lost.len(), listed.collect::<BTreeSet<_>>()), (3, lost), "{text}");
}

/// Has memlive, run with `args`, list the blocks that `loses.c` lost, with the text in
/// each. Returns what memlive said once its interface was closed.
fn shows_the_text_in_lost_blocks(args: &[&str]) -> String {
    let mut memlive = started(args);
    memlive.until_text("in 4 blocks");
    std::thread::sleep(Duration::from_secs(1));
    memlive.write(b"R");
    memlive.until_text("what keeps the memory");
    // The program keeps no block, so there is one row.
    memlive.write(b"\r");
    memlive.until_text("nothing points to 4 of 4 blocks");
    let functions = ["read_request", "add_customer", "log_payment", "make_table"];
    // On a busy computer, their names come after the list.
    for function in functions {
        memlive.until_text(function);
    }
    let screen = memlive.screen.text();
    let text = |function: &str| {
        let row =
            screen.lines().find(|row| row.contains(function)).unwrap_or_else(|| panic!("{function} in\n{screen}"));
        // After the address, the size, the function and the age.
        row.trim_matches(['│', ' ']).split_whitespace().skip(4).collect::<Vec<_>>().join(" ")
    };
    let texts = functions.map(text);
    let expected = ["\"GET /orders/206 HTTP/1.1\"", "+0x8 \"Ana Kovač\"", "\"payment failed\"", ""];
    assert_eq!(texts, expected, "{screen}");
    memlive.write(b"q");
    memlive.ends();
    let written = String::from_utf8_lossy(&memlive.written).into_owned();
    assert!(!written.contains("a title of its own"), "the terminal got an escape sequence of the program's");
    written.rsplit_once("\x1b[?1049l").expect("the interface closes").1.to_string()
}

/// Whether any event or snapshot of the recording at `path` has `text`.
fn is_recorded(path: &Path, text: &str) -> bool {
    let mut reader = Reader::open(path).unwrap_or_else(|e| panic!("{e:#}"));
    let holds = |bytes: Vec<u8>| bytes.windows(text.len()).any(|part| part == text.as_bytes());
    reader.chunks().iter().any(|chunk| match chunk.kind {
        ChunkKind::Events => holds(codec::encode_events(&reader.read_events(chunk).unwrap(), chunk.t_first).unwrap()),
        ChunkKind::Keyframe => holds(codec::encode_model(&reader.read_keyframe(chunk).unwrap()).unwrap()),
        ChunkKind::Contents => panic!("nobody asked for contents"),
        _ => false,
    })
}

/// The texts are for the screen: neither the recording has them, nor what memlive says at
/// the end.
#[test]
fn a_lost_block_shows_its_text_and_no_recording_has_it() {
    let Some(program) = can_trace().then(programs::loses).flatten() else { return };
    let path = std::env::temp_dir().join(format!("memlive-loses-{}.mlvr", std::process::id()));
    let said = shows_the_text_in_lost_blocks(&["run", "--record", path.to_str().unwrap(), "--", program]);
    let texts = ["GET /orders", "Kova", "payment failed"].map(|text| said.contains(text) || is_recorded(&path, text));
    let has_functions = is_recorded(&path, "read_request");
    let _ = std::fs::remove_file(&path);
    assert!(has_functions, "the recording was read");
    assert_eq!(texts, [false; 3], "{said}");
}

#[test]
fn a_lost_block_shows_its_text_through_serve() {
    let Some(program) = can_trace().then(programs::loses).flatten() else { return };
    shows_the_text_in_lost_blocks(&["view", "--", MEMLIVE, "serve", "--stdio", "--", program]);
}

#[test]
fn a_program_that_is_not_traced_is_judged_by_its_blocks_of_now() {
    finds_what_was_lost("run", &["run"], true);
}

#[test]
fn a_program_that_is_not_traced_is_judged_by_its_blocks_of_now_through_serve() {
    finds_what_was_lost("serve", &["view", "--", MEMLIVE, "serve", "--stdio"], false);
}
