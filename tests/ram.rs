//! `memlive ram`, which shows the RAM of the whole computer, where it cannot: what it
//! shows as root is tested in mlv-testbed (`the_programs_of_the_computer_are_told_apart`)
//! and mlv-tui.
#![cfg(feature = "collect")]

use std::process::{Command, Stdio};

use mlv_testkit::{Need, is_root, skip};

/// Without root it says why it needs that, and the full command to type, before it
/// asks for a terminal.
#[test]
fn without_root_it_says_what_to_type() {
    if is_root() {
        return skip(Need::User, "it checks what memlive does without root");
    }
    let memlive = env!("CARGO_BIN_EXE_memlive");
    let out = Command::new(memlive).arg("ram").stdin(Stdio::null()).output().expect("running memlive");
    // sudo does not look for programs where this one is, so the command has its path.
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        format!(
            "Error: to show what is in the RAM of this computer, memlive needs root: the kernel tells nobody else. \
             Run: sudo {memlive} ram\n"
        )
    );
    assert_eq!((out.status.code(), out.stdout), (Some(1), Vec::new()));
}
