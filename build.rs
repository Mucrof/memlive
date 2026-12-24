//! Names the commit this build comes from, for the header of recordings: a
//! build that cannot read a recording names the build that wrote it, which can.
//! `MEMLIVE_COMMIT` is the hash of the commit checked out, followed by
//! "-dirty" when tracked files differ from it (changed, staged or deleted), or
//! "unknown" without git or outside memlive's own repository (a source
//! archive): such builds still compile, the replay-only one
//! (`--no-default-features`) included.
//!
//! It also keeps the program free of functions that only new systems have (see
//! [`leave_out_new_functions`]).

use std::path::Path;
use std::process::Command;

fn main() {
    let commit = commit();
    if commit.is_none() {
        println!("cargo::rerun-if-changed=build.rs");
    }
    println!("cargo::rustc-env=MEMLIVE_COMMIT={}", commit.as_deref().unwrap_or("unknown"));
    leave_out_new_functions();
}

/// Rust's standard library uses two functions of glibc 2.39 if they are there. memlive
/// never gets to them: they are for programs that ask for a child's pidfd. But linked on
/// a system that has them, the program names glibc 2.39, and then every start on an older
/// system prints a warning of the dynamic loader. Under another name, which no library
/// has, they are never there, and nothing names the version.
fn leave_out_new_functions() {
    let is = |key: &str, value: &str| std::env::var(key).is_ok_and(|v| v == value);
    if is("CARGO_CFG_TARGET_OS", "linux") && is("CARGO_CFG_TARGET_ENV", "gnu") {
        for function in ["pidfd_spawnp", "pidfd_getpid"] {
            println!("cargo::rustc-link-arg-bins=-Wl,--wrap={function}");
        }
    }
}

/// What `git ARGS` prints, run in this package's directory (cargo starts
/// build scripts there), or `None` if git is missing or fails.
fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim_end().to_string())
}

fn commit() -> Option<String> {
    // A source archive unpacked inside another repository must not take
    // that repository's commit.
    let top = git(&["rev-parse", "--show-toplevel"])?;
    let here = std::env::var_os("CARGO_MANIFEST_DIR")?;
    if Path::new(&top).canonicalize().ok()? != Path::new(&here).canonicalize().ok()? {
        return None;
    }
    let hash = git(&["rev-parse", "HEAD"])?;
    // Ask again when the answer may change: a commit, a checkout or a reset
    // (HEAD, its log and the branch it names), files staged (the index),
    // and any tracked file, edited or deleted. git's own files are named
    // only if they exist: cargo runs a build script whose named file is
    // missing every time.
    let mut watched: Vec<String> = Vec::new();
    let branch = git(&["symbolic-ref", "-q", "HEAD"]);
    for file in ["HEAD", "logs/HEAD", "index", "packed-refs"].into_iter().chain(branch.as_deref()) {
        if let Some(path) = git(&["rev-parse", "--git-path", file]).filter(|p| Path::new(p).exists()) {
            watched.push(path);
        }
    }
    let tracked = git(&["ls-files", "-z"])?;
    watched.extend(tracked.split('\0').filter(|p| !p.is_empty()).map(String::from));
    for path in watched.iter().filter(|p| !p.contains('\n')) {
        println!("cargo::rerun-if-changed={path}");
    }
    // Without taking git's lock to refresh the index: that would change
    // the index, which is watched, and run this again at the next build.
    let changes = git(&["--no-optional-locks", "status", "--porcelain", "--untracked-files=no"])?;
    Some(if changes.is_empty() { hash } else { format!("{hash}-dirty") })
}
