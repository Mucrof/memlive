//! Compiles the program that the scenarios of `memlive demo` run, in C, for
//! memlive to embed: someone who tries memlive needs no compiler.
//!
//! The C compiler is the one that links memlive itself, `cc`, or what `CC`
//! names. Where it cannot build the program, memlive is built without it and
//! `memlive demo` says so; or the build fails, where `MEMLIVE_REQUIRE_EBPF`
//! asks for a memlive with all its parts, as a release does.

use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

/// How the program is built: with debug information, for its functions' names
/// and lines, and not optimized. A compiler that optimizes may leave out a block
/// that is freed right after it is filled, or a call in the path to an
/// allocation, and what memlive shows would not be what the source says.
const FLAGS: [&str; 6] = ["-std=gnu11", "-O0", "-g", "-fno-omit-frame-pointer", "-pthread", "-Wall"];

fn main() {
    println!("cargo::rerun-if-changed=program");
    println!("cargo::rerun-if-changed=../../include");
    println!("cargo::rerun-if-env-changed=MEMLIVE_REQUIRE_EBPF");
    let program = PathBuf::from(env::var_os("OUT_DIR").expect("set by cargo")).join("demo");
    if let Err(why) = build(&program) {
        fs::write(&program, b"").expect("writing an empty program");
        let required = env::var_os("MEMLIVE_REQUIRE_EBPF").is_some_and(|v| v != "0");
        match required {
            true => println!("cargo::error=cannot build the example program of `memlive demo`: {why}"),
            false => println!("cargo::warning=memlive is built without the example program of `memlive demo`: {why}"),
        }
    }
}

fn build(program: &Path) -> Result<(), String> {
    // Cargo starts build scripts in their package's directory.
    let here = env::current_dir().map_err(|e| e.to_string())?;
    let mut sources: Vec<PathBuf> = fs::read_dir("program")
        .map_err(|e| format!("cannot read program/: {e}"))?
        .filter_map(|entry| Some(entry.ok()?.path()))
        .filter(|path| path.extension().is_some_and(|e| e == "c"))
        .collect();
    sources.sort();
    let compiler = cc::Build::new().cargo_metadata(false).try_get_compiler().map_err(|e| e.to_string())?;
    // The directory of the build says nothing to whoever runs memlive.
    let mut dirs = OsString::from("-ffile-prefix-map=");
    dirs.push(&here);
    dirs.push("=.");
    let output = compiler
        .to_command()
        .args(FLAGS)
        .arg(dirs)
        .args(["-I", "../../include"])
        .args(&sources)
        .arg("-o")
        .arg(program)
        .output()
        .map_err(|e| format!("cannot run {}: {e}", compiler.path().display()))?;
    if output.status.success() {
        return Ok(());
    }
    let said = String::from_utf8_lossy(&output.stderr);
    let error = said.lines().find(|l| l.contains("error")).or(said.lines().next()).unwrap_or("it said nothing");
    Err(format!("{} failed: {error}", compiler.path().display()))
}
