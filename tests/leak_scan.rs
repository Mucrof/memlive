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
#![cfg(feature = "collect")]

use std::process::Command;
use std::time::Duration;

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

/// Runs memlive with `args`, and presses `R` once `ready` is on the screen.
/// Returns the screen with what the scan found.
fn scanned(args: &[&str], ready: &str) -> String {
    let mut cmd = Command::new(MEMLIVE);
    cmd.args(args).env("MEMLIVE_GRAPHICS", "off").env("TERM", "xterm-256color");
    let mut memlive = Terminal::start(&mut cmd, (160, 40), Duration::from_secs(40));
    memlive.until_text("LIVE");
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
