//! `R` on a program that allocates all the time, with the interface on a
//! terminal of the test's: in `memlive run`, and through serve. What the
//! program did last is still on its way to memlive when the scan stops it. By
//! the blocks known by then, a list that grows at its head is lost, all of it:
//! the only pointer to its second node lies in the first one, a block that
//! memlive does not know yet. The program (`grows.c` of mlv-testkit) keeps such
//! a list, and leaks nothing.
#![cfg(feature = "collect")]

use std::process::Command;
use std::time::Duration;

use mlv_testkit::terminal::Terminal;
use mlv_testkit::{Need, is_root, programs, skip};

const MEMLIVE: &str = env!("CARGO_BIN_EXE_memlive");

/// The program, where memlive can trace it.
fn grows() -> Option<&'static str> {
    if !is_root() && !mlv_trace::agent::built_in() {
        skip(Need::Agent, "memlive was built without the preload agent");
        return None;
    }
    programs::grows()
}

/// Runs memlive with `args`, and has it look for leaks while the program's list
/// grows.
fn finds_no_leak(args: &[&str]) {
    let mut cmd = Command::new(MEMLIVE);
    cmd.args(args).env("MEMLIVE_GRAPHICS", "off").env("TERM", "xterm-256color");
    let mut memlive = Terminal::start(&mut cmd, (160, 40), Duration::from_secs(40));
    memlive.until_text("LIVE");
    std::thread::sleep(Duration::from_secs(1));
    memlive.write(b"R");
    memlive.until("the result", |screen| {
        let text = screen.text();
        text.contains("nothing points to ") || text.contains("no leak in ")
    });
    let text = memlive.screen.text();
    let found = text.split("no leak in ").nth(1).unwrap_or_default();
    let blocks = found.split(' ').next().and_then(|n| n.parse::<u64>().ok());
    assert!(blocks > Some(100), "none in {blocks:?} blocks:\n{text}");
    memlive.write(b"q");
    memlive.ends();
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
