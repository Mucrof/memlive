//! Compiles the C programs, from `programs`, that the tests of memlive itself
//! and of the crates it links run (mlv-proc's, mlv-trace's), as mlv-testbed's
//! build script compiles its own: with gcc for this machine, or the target's
//! cross compiler. This crate is only ever a dev-dependency, so only a build of
//! tests runs this script, never a build of memlive itself.
//!
//! For each program this crate gets `MLV_X`, its path, or, when it could not
//! be built, `MLV_X_UNBUILT`, what it lacked as `NEED: WHY` in the words of
//! this crate's needs. Its `programs` module gives them to the tests, which
//! then skip for that need and say so, as with `built!`.

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The C compiler for the machine the tests are built for: gcc for this
/// machine, else Debian's and Ubuntu's cross compiler for the target
/// (aarch64-linux-gnu-gcc for aarch64-unknown-linux-gnu). MLV_TESTBED_SYSROOT
/// names a root file system of the target to compile and link against.
fn gcc() -> Command {
    compiler("gcc")
}

/// The compiler for the target, `gcc` or `g++`.
fn compiler(name: &str) -> Command {
    let target = env::var("TARGET").expect("set by cargo");
    let cross = env::var("HOST").is_ok_and(|host| host != target);
    let mut cmd = match target.split_once("-unknown-") {
        Some((arch, os)) if cross => Command::new(format!("{arch}-{os}-{name}")),
        _ => Command::new(name),
    };
    if let Some(root) = env::var_os("MLV_TESTBED_SYSROOT") {
        cmd.arg("--sysroot").arg(root);
    }
    cmd
}

/// Builds `source` into `file` of `out`, with each of `tries`' options in
/// turn until one builds it, and tells the tests where the program is, under
/// `var`, or why it is not; and warns then, so that the build says it too.
fn build(var: &str, file: &str, source: &str, tries: &[&[&str]], out: &Path) {
    let path = out.join(file);
    let name = if source.ends_with(".cpp") { "g++" } else { "gcc" };
    let mut why = String::new();
    for flags in tries {
        match compiler(name).args(*flags).arg(source).arg("-o").arg(&path).output() {
            Ok(o) if o.status.success() => {
                println!("cargo::rustc-env={var}={}", path.display());
                return;
            }
            // The compiler's first error says what was missing, or which
            // line did not compile.
            Ok(o) => {
                let stderr = String::from_utf8_lossy(&o.stderr);
                let error = stderr.lines().find(|l| l.contains("error") || l.contains("cannot find")).unwrap_or("");
                why = format!("{name} could not build it: {}", error.chars().take(160).collect::<String>());
            }
            Err(e) => why = format!("{name} for the target could not be run: {e}"),
        }
    }
    let why = format!("{file}: {why}").replace(['\n', '\r'], " ");
    println!("cargo::rustc-env={var}_UNBUILT={name}: {why}");
    println!("cargo::warning={var} not built, its tests will skip [{name}]: {why}");
}

/// Strips the program `from` of `out` as distributions strip theirs: `file` is
/// the program without symbols and debug information, and `file.debug`, to which
/// it has a link, has them. Tells the tests as [`build`] does.
fn strip(var: &str, from: &str, file: &str, out: &Path) {
    let objcopy = gcc().arg("-print-prog-name=objcopy").output().map(|o| o.stdout).unwrap_or_default();
    let objcopy = String::from_utf8_lossy(&objcopy).trim().to_string();
    let run = |args: [&str; 4]| Command::new(&objcopy).args(args).current_dir(out).status().is_ok_and(|s| s.success());
    let debug = format!("{file}.debug");
    let link = format!("--add-gnu-debuglink={debug}");
    if run(["--only-keep-debug", "--", from, &debug]) && run(["--strip-all", &link, from, file]) {
        println!("cargo::rustc-env={var}={}", out.join(file).display());
    } else {
        println!("cargo::rustc-env={var}_UNBUILT=gcc: {file}: objcopy could not strip {from}");
        println!("cargo::warning={var} not built, its tests will skip [gcc]: objcopy could not strip {from}");
    }
}

fn main() {
    println!("cargo::rerun-if-changed=programs");
    println!("cargo::rerun-if-env-changed=MLV_TESTBED_SYSROOT");
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("set by cargo"));
    build("MLV_AT_REST", "at-rest", "programs/at_rest.c", &[&["-O2"]], &out);
    build("MLV_LEADER_EXITS", "leader-exits", "programs/leader_exits.c", &[&["-O2", "-pthread"]], &out);
    build("MLV_MAPS_ANEW", "maps-anew", "programs/maps_anew.c", &[&["-O2", "-fno-omit-frame-pointer"]], &out);
    build("MLV_GROWS", "grows", "programs/grows.c", &[&["-O2", "-fno-omit-frame-pointer"]], &out);
    build("MLV_HELD_CALLS", "held-calls", "programs/held_calls.c", &[&["-O2", "-pthread"]], &out);
    build("MLV_KEEPS", "keeps", "programs/keeps.c", &[&["-O0", "-pthread"]], &out);
    build("MLV_KEEPS_STRIPPED", "keeps-stripped", "programs/keeps.c", &[&["-O0", "-pthread", "-s"]], &out);
    build("MLV_REBUILDS", "rebuilds", "programs/rebuilds.c", &[&["-O0"]], &out);
    build("MLV_REBUILDS_STATIC", "rebuilds-static", "programs/rebuilds.c", &[&["-O0", "-static"]], &out);
    build("MLV_LOSES", "loses", "programs/loses.c", &[&["-O0"]], &out);
    build("MLV_CHANGES_HEAP", "changes-heap", "programs/changes_heap.c", &[&["-O2"]], &out);
    build("MLV_CHANGES_HEAP_STATIC", "changes-heap-static", "programs/changes_heap.c", &[&["-O2", "-static"]], &out);
    let unoptimized: &[&str] = &["-O0", "-g", "-fno-omit-frame-pointer"];
    build("MLV_STRUCTURES", "structures", "programs/structures.c", &[unoptimized], &out);
    build("MLV_ALLOCATES", "allocates", "programs/allocates.c", &[&["-O2", "-fno-omit-frame-pointer"]], &out);
    // Static where the system has glibc's static library: linked
    // dynamically, the program maps the C library with other processes,
    // whose proportional shares move as those come and go, and its tests
    // then check less.
    let static_first: &[&[&str]] = &[&["-O2", "-static"], &["-O2"]];
    build("MLV_MAPS_A_FILE", "maps-a-file", "programs/maps_a_file.c", static_first, &out);
    // Each function in a section of its own, which the linker removes when
    // nothing calls it.
    let removed: &[&str] = &["-g", "-O1", "-ffunction-sections", "-Wl,--gc-sections"];
    build("MLV_REMOVED_CODE", "removed-code", "programs/removed_code.c", &[removed], &out);
    // A function whose rarely run part the compiler moves away, which GCC
    // does at -O2 by default for x86 only.
    let split: &[&str] = &["-g", "-O2", "-freorder-blocks-and-partition"];
    build("MLV_SPLIT_CODE", "split-code", "programs/split_code.c", &[split], &out);
    strip("MLV_SPLIT_CODE_STRIPPED", "split-code", "split-code-stripped", &out);
    build("MLV_TWO_NAMES", "two-names", "programs/two_names.c", &[split], &out);
    build("MLV_SCOPES", "scopes", "programs/scopes.cpp", &[&["-g", "-O2"]], &out);
    // The same, with most of the debug information in a file beside it.
    let split = ["-g", "-O2", "-gsplit-dwarf"];
    build("MLV_SCOPES_SPLIT", "scopes-split", "programs/scopes.cpp", &[&split], &out);
    let version_4 = [&split[..], &["-gdwarf-4"]].concat();
    build("MLV_SCOPES_SPLIT_4", "scopes-split-4", "programs/scopes.cpp", &[&version_4], &out);
    // Older C libraries have dlmopen in a library of its own.
    let loads: &[&str] = &["-O1", "-Wl,--no-as-needed", "-ldl"];
    build("MLV_VARIABLES", "variables", "programs/variables.c", &[loads], &out);
    let library: &[&str] = &["-O1", "-shared", "-fPIC", "-DLIBRARY"];
    build("MLV_VARIABLES_LIBRARY", "libvariables.so", "programs/variables.c", &[library], &out);
    build("MLV_VARIABLES_CPP", "variables-cpp", "programs/variables.cpp", &[&["-O1"]], &out);
    // A program that has its functions' names in another file, as dwz leaves
    // them: where each is there, and the build ID both agree on.
    let places = ["-nostdlib", "-DSHARED_WORK=12", "-DSHARED_STEP=25"];
    let names: &[&str] = &[&places[..], &["-static"]].concat();
    build("MLV_SHARED_NAMES", "shared-names", "programs/shared_names.S", &[names], &out);
    let id = format!("-Wl,--build-id=0x{}", "11".repeat(20));
    let part: &[&str] = &[&places[..], &["-shared", &id]].concat();
    build("MLV_SHARED_PART", "shared-part", "programs/shared_part.S", &[part], &out);
}
