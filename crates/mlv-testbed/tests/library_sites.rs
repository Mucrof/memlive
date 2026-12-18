//! Blocks the C++ standard library makes for a program, through functions of
//! its own that are not inlined, as in a program built without
//! optimization (`shared-nodes`, `cpp/shared_nodes.cpp`). Their sites are the
//! program's functions that asked for them, never one of the library's.
//! `std::make_shared` is the case that tells: GCC writes a condition into
//! its signature that the demangler cannot read. No root needed.

mod common;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use mlv_core::symbols::bare_name;
use mlv_testkit::{Need, built, skip};

/// A directory of the test's own, removed when dropped.
struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn blocks_made_by_make_shared_are_the_callers() {
    let Some(program) = built!("MLV_SHARED_NODES") else { return };
    if !mlv_trace::agent::built_in() {
        return skip(Need::Agent, "memlive was built without the preload agent");
    }
    let dir = Dir(std::env::temp_dir().join(format!("memlive-library-sites-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&dir.0);
    std::fs::create_dir(&dir.0).unwrap();
    let recording = dir.0.join("shared.mlvr");
    let out = Command::new(common::memlive())
        .args(["record", "-o"])
        .arg(&recording)
        .arg("--")
        .arg(program)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(out.status.success(), "record: {}", String::from_utf8_lossy(&out.stderr));

    let mut player = mlv_format::Player::new(mlv_format::Reader::open(&recording).unwrap());
    player.seek_index(player.total_events()).unwrap();
    let heap = player.model().heap();
    // The blocks made below the two functions, by their sites. The functions
    // are compared by name alone: the debug information gives no parameters.
    let (mut sites, mut named) = (BTreeMap::new(), 0);
    for (_, al) in heap.allocations() {
        let Some(stack) = heap.stack(al.stack) else { continue };
        if stack.names().any(|n| ["open_sessions", "load_users"].contains(&&*bare_name(n))) {
            *sites.entry(bare_name(stack.site().unwrap_or("(none)"))).or_insert(0) += 1;
            named += stack.names().any(|n| **n == *"std::make_shared<Node>") as u32;
        }
    }
    assert_eq!(sites, BTreeMap::from([("open_sessions".into(), 24), ("load_users".into(), 8)]));
    assert_eq!(named, 32, "blocks with a frame named as make_shared");
}
