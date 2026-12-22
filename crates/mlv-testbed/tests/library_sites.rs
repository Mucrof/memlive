//! Blocks that the libraries of C, C++ and Rust make for a program. Their sites
//! are the program's functions that asked for them, never one of the library's,
//! whether the library's are on the stack or inlined, and with debug
//! information or without. No root needed.
//!
//! The programs `library-sites` allocate in many ways, each in a function of
//! its own: `cpp/library_sites.c`, `cpp/library_sites.cpp` and
//! `rust/library_sites.rs`. In `shared-nodes` (`cpp/shared_nodes.cpp`),
//! `std::make_shared` is the case that tells: GCC writes a condition into its
//! signature that the demangler cannot read.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::process::{Command, Stdio};

use mlv_core::Model;
use mlv_core::symbols::bare_name;
use mlv_testkit::{Need, built, built_part, skip};

/// A directory of the test's own, removed when dropped.
struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The model at the end of a recording of `program`, from its start.
fn recorded(program: &str) -> Model {
    let name = program.rsplit('/').next().unwrap_or(program);
    let dir = Dir(std::env::temp_dir().join(format!("memlive-library-sites-{}-{name}", std::process::id())));
    let _ = std::fs::remove_dir_all(&dir.0);
    std::fs::create_dir(&dir.0).unwrap();
    let recording = dir.0.join("sites.mlvr");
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
    player.model().clone()
}

/// Checks the site of every call stack of `program` that goes through the
/// program's own functions, whose names start as one of `own`: the innermost
/// of them is the site. No stack has its site in memlive's agent. Each of `own`
/// is met, and each function `uses_*` of the `source`.
fn check(program: &str, source: &str, own: &[&str]) {
    let words = |text| str::split(text, |c: char| !c.is_alphanumeric() && c != '_');
    let uses = |text| words(text).filter(|w| w.starts_with("uses_") && w.len() > "uses_".len());
    let model = recorded(program);
    let (mut met, mut wrong) = (BTreeSet::new(), BTreeSet::new());
    for (_, stack) in model.heap().stacks() {
        let prefix = |name: &str| own.iter().find(|p| name.starts_with(**p)).copied();
        let functions = stack.lines().map(|l| &**l.function).filter(|name| prefix(name).is_some());
        let functions: Vec<&str> = functions.collect();
        met.extend(functions.iter().flat_map(|name| uses(name).chain(prefix(name))));
        if let Some(name) = functions.first()
            && stack.site() != Some(name)
        {
            wrong.insert((name.to_string(), stack.site().unwrap_or("(none)").to_string()));
        }
        let at_site = stack.lines().find(|l| Some(&**l.function) == stack.site());
        if at_site.is_some_and(|l| l.file.is_some_and(|f| f.contains("libmlv_agent"))) {
            wrong.insert(("a thread's first functions".to_string(), "memlive's agent".to_string()));
        }
    }
    assert!(wrong.is_empty(), "{program}: functions, with the sites shown in their place: {wrong:#?}");
    let missing: BTreeSet<&str> = uses(source).chain(own.iter().copied()).filter(|f| !met.contains(f)).collect();
    assert!(missing.is_empty(), "{program}: no stack goes through {missing:?}");
}

#[test]
fn blocks_made_by_the_c_library_are_the_callers() {
    if !mlv_trace::agent::built_in() {
        return skip(Need::Agent, "memlive was built without the preload agent");
    }
    let Some(program) = built!("MLV_LIBRARY_SITES_C") else { return };
    let source = include_str!("../cpp/library_sites.c");
    check(program, source, &["uses_", "malloc_buffer", "reallocate_table", "strdup_lower"]);
}

#[test]
fn blocks_made_by_the_cxx_library_are_the_callers() {
    if !mlv_trace::agent::built_in() {
        return skip(Need::Agent, "memlive was built without the preload agent");
    }
    let source = include_str!("../cpp/library_sites.cpp");
    for program in [built_part!("MLV_LIBRARY_SITES_CXX"), built_part!("MLV_LIBRARY_SITES_CXX_INLINED")] {
        let Some(program) = program else { continue };
        check(program, source, &["uses_", "Pooled::operator new", "Arena<int>::allocate", "alloc::fill_table"]);
    }
}

#[test]
fn blocks_made_by_rusts_library_are_the_callers() {
    if !mlv_trace::agent::built_in() {
        return skip(Need::Agent, "memlive was built without the preload agent");
    }
    let source = include_str!("../rust/library_sites.rs");
    let own = [
        "library_sites::uses_",
        "<alloc::vec::Vec<u8> as library_sites::Frame>::own_append",
        "<alloc::string::String as library_sites::Shout>::own_shout",
    ];
    for program in [built_part!("MLV_LIBRARY_SITES_RUST"), built_part!("MLV_LIBRARY_SITES_RUST_INLINED")] {
        let Some(program) = program else { continue };
        check(program, source, &own);
    }
}

#[test]
fn blocks_made_by_make_shared_are_the_callers() {
    if !mlv_trace::agent::built_in() {
        return skip(Need::Agent, "memlive was built without the preload agent");
    }
    let Some(program) = built!("MLV_SHARED_NODES") else { return };
    let model = recorded(program);
    let heap = model.heap();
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
