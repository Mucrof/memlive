//! Compiles the testbed's programs for the tests: those in C and C++ with
//! the system's gcc and g++, with frame pointers and without tail calls, so
//! that their stacks can be walked, and the Rust ones on allocator crates
//! with a nested cargo.
//!
//! For each program the tests get `MLV_X`, its path, or, when it could not
//! be built, `MLV_X_UNBUILT`, what it lacked as `NEED: WHY` in the words of
//! mlv-testkit's needs. Its tests then skip for that need and say so
//! (mlv-testkit's `built!`); no test is compiled out.

use std::env;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// The C compiler, or the C++ one, for the machine the tests are built for:
/// the system's own (gcc, g++) for this machine, else Debian's and
/// Ubuntu's cross compiler for the target (aarch64-linux-gnu-gcc for
/// aarch64-unknown-linux-gnu). MLV_TESTBED_SYSROOT names a root file system of
/// the target to compile and link against, where the other allocators'
/// libraries are installed.
fn compiler(cxx: bool) -> Command {
    let name = if cxx { "g++" } else { "gcc" };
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

/// Whether the compiler runs at all. A program it could not build then
/// lacked what that program adds, such as a library, not the compiler.
fn runs(cxx: bool) -> bool {
    compiler(cxx).arg("--version").stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok_and(|s| s.success())
}

/// Tells the tests where the program `var` names was built.
fn built(var: &str, path: &Path) {
    println!("cargo::rustc-env={var}={}", path.display());
}

/// Tells the tests that the program `var` names could not be built, for
/// want of `need` (a need's name in mlv-testkit), and why, the program's
/// file first; and warns, so that the build says it too.
fn unbuilt(var: &str, need: &str, why: &str) {
    let why = why.replace(['\n', '\r'], " ");
    println!("cargo::rustc-env={var}_UNBUILT={need}: {why}");
    println!("cargo::warning={var} not built, its tests will skip [{need}]: {why}");
}

/// A program in C or C++ the tests run.
struct Program {
    /// The variable the tests read its path from.
    var: String,
    /// The file it is built into, in the build's output directory.
    file: String,
    /// Whether it is C++, built with g++.
    cxx: bool,
    /// The compiler's options before the source.
    flags: &'static [&'static str],
    source: &'static str,
    /// What follows the output file, such as libraries to link.
    libraries: &'static [&'static str],
    /// What a build that fails with a working compiler lacked: the need's
    /// name and what provides it. `None` when the program needs nothing but
    /// its compiler, whose failure is then the compiler's.
    lacks: Option<(&'static str, &'static str)>,
}

/// Builds `p` into `out`, and tells the tests where, or what it lacked.
fn build(p: &Program, out: &Path) {
    let path = out.join(&p.file);
    let compiler_name = if p.cxx { "g++" } else { "gcc" };
    let output = compiler(p.cxx).args(p.flags).arg(p.source).arg("-o").arg(&path).args(p.libraries).output();
    match output {
        Ok(o) if o.status.success() => built(&p.var, &path),
        _ if !runs(p.cxx) => {
            unbuilt(&p.var, compiler_name, &format!("{}: {compiler_name} for the target was not found", p.file))
        }
        Ok(o) => {
            // The compiler's first error says what was missing
            // ("cannot find -ljemalloc"), or which line did not compile.
            let stderr = String::from_utf8_lossy(&o.stderr);
            let error = stderr.lines().find(|l| l.contains("error") || l.contains("cannot find")).unwrap_or("");
            let error: String = error.chars().take(160).collect();
            match p.lacks {
                Some((need, what)) => {
                    unbuilt(&p.var, need, &format!("{}: {compiler_name} could not build it ({what}): {error}", p.file))
                }
                None => {
                    unbuilt(&p.var, compiler_name, &format!("{}: {compiler_name} could not build it: {error}", p.file))
                }
            }
        }
        Err(e) => unbuilt(&p.var, compiler_name, &format!("{}: {compiler_name} could not be run: {e}", p.file)),
    }
}

/// Strips the program `from` of `out` into `FROM-stripped`, as distributions do
/// what they install, with a link to its debug file, `FROM-stripped.debug`.
fn strip(var: &str, from: &str, out: &Path) {
    let objcopy = compiler(false).arg("-print-prog-name=objcopy").output().map(|o| o.stdout).unwrap_or_default();
    let objcopy = String::from_utf8_lossy(&objcopy).trim().to_string();
    let run = |args: [&str; 4]| Command::new(&objcopy).args(args).current_dir(out).status().is_ok_and(|s| s.success());
    let (file, debug) = (format!("{from}-stripped"), format!("{from}-stripped.debug"));
    let link = format!("--add-gnu-debuglink={debug}");
    match run(["--only-keep-debug", "--", from, &debug]) && run(["--strip-all", &link, from, &file]) {
        true => built(var, &out.join(file)),
        false => unbuilt(var, "gcc", &format!("{file}: objcopy could not strip {from}")),
    }
}

/// Removes what cargo set for this build script from a nested cargo
/// command: those settings name this build's compiler flags and target
/// directory (as mlv-trace's build script does).
fn clean_env(cmd: &mut Command) {
    for (key, _) in env::vars_os() {
        let k = key.to_string_lossy();
        let inherited = (k.starts_with("CARGO_") && k != "CARGO_HOME")
            || matches!(
                &*k,
                "CARGO"
                    | "RUSTC"
                    | "RUSTC_WRAPPER"
                    | "RUSTC_WORKSPACE_WRAPPER"
                    | "RUSTDOC"
                    | "RUSTFLAGS"
                    | "RUSTUP_TOOLCHAIN"
            );
        if inherited {
            cmd.env_remove(&key);
        }
    }
}

/// The Rust program `source`, of one file and without crates, built with the
/// compiler that builds this crate, for this machine only.
fn build_rust(var: &str, file: &str, flags: &[&str], source: &str, out: &Path) {
    let skip = |why: &str| unbuilt(var, "platform", &format!("{file}: {why}"));
    if env::var("HOST").ok() != env::var("TARGET").ok() {
        return skip("it is built for this machine only");
    }
    let path = out.join(file);
    let rustc = env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let built_it =
        Command::new(rustc).args(["--edition", "2024"]).args(flags).arg(source).arg("-o").arg(&path).output();
    match built_it {
        Ok(o) if o.status.success() => built(var, &path),
        Ok(o) => {
            let stderr = String::from_utf8_lossy(&o.stderr);
            skip(&format!("rustc could not build it: {}", stderr.lines().next().unwrap_or("")))
        }
        Err(e) => skip(&format!("rustc could not be run: {e}")),
    }
}

/// Rust programs whose global allocator is an allocator crate's, from `rust/`,
/// a workspace of their own with its own lock file, built by a nested cargo
/// into this build's output directory. The crates (mimalloc, tikv-jemallocator)
/// come from crates.io at the first build: later builds run offline from
/// cargo's cache. Without them, or for another machine, the tests of these
/// programs skip.
fn build_rust_programs() {
    println!("cargo::rerun-if-changed=rust");
    let programs = [("on-mimalloc", "MLV_ON_MIMALLOC"), ("on-jemalloc", "MLV_ON_JEMALLOC")];
    let skip = |why: &str| {
        for (bin, var) in programs {
            unbuilt(var, "rust-allocators", &format!("{bin}: {why}"));
        }
    };
    if env::var("HOST").ok() != env::var("TARGET").ok() {
        return skip("they are built for this machine only");
    }
    let manifest = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("set by cargo")).join("rust/Cargo.toml");
    let target_dir = PathBuf::from(env::var_os("OUT_DIR").expect("set by cargo")).join("rust-target");
    let cargo = env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let build = |offline: bool| {
        let mut cmd = Command::new(&cargo);
        cmd.args(["build", "--release", "--locked", "-j2", "--manifest-path"]).arg(&manifest);
        if offline {
            cmd.arg("--offline");
        }
        clean_env(&mut cmd);
        cmd.env("CARGO_TARGET_DIR", &target_dir);
        cmd.output()
    };
    let output = match build(true) {
        Ok(o) if o.status.success() => o,
        // The crates are not in cargo's cache yet.
        _ => match build(false) {
            Ok(o) => o,
            Err(e) => return skip(&format!("cargo could not be run: {e}")),
        },
    };
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        for line in stderr.lines().rev().take(6).collect::<Vec<_>>().into_iter().rev() {
            println!("cargo::warning=  {line}");
        }
        return skip("their build failed (without network, crates.io's crates are not in cargo's cache)");
    }
    for (bin, var) in programs {
        built(var, &target_dir.join("release").join(bin));
    }
}

fn main() {
    build_rust_programs();
    println!("cargo::rerun-if-changed=cpp");
    println!("cargo::rerun-if-changed=../../include");
    println!("cargo::rerun-if-env-changed=MLV_TESTBED_SYSROOT");
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("set by cargo"));
    const HEAP_WORKERS: &[&str] = &[
        "-O2",
        "-g",
        "-std=c++17",
        "-pthread",
        "-fno-omit-frame-pointer",
        "-fno-optimize-sibling-calls",
        "-I../../include",
    ];
    const THROWING: &[&str] = &["-O2", "-g", "-fno-omit-frame-pointer", "-fno-optimize-sibling-calls", "-pthread"];
    // Without optimization, which leaves out a malloc whose block is only freed.
    const SIZES: &[&str] = &["-O0"];
    let c = |var: &str, file: &str, flags: &'static [&'static str], source: &'static str| Program {
        var: var.into(),
        file: file.into(),
        cxx: false,
        flags,
        source,
        libraries: &[],
        lacks: None,
    };
    let mut programs = vec![
        Program {
            var: "MLV_HEAP_WORKERS".into(),
            file: "heap-workers".into(),
            cxx: true,
            flags: HEAP_WORKERS,
            source: "cpp/heap_workers.cpp",
            libraries: &[],
            lacks: None,
        },
        c("MLV_POINTERS", "pointers", &["-O0", "-g", "-fno-omit-frame-pointer"], "cpp/pointers.c"),
        // Leaks it counts itself, and every way to end.
        c(
            "MLV_LEAKS",
            "leaks",
            &["-O1", "-g", "-pthread", "-fno-omit-frame-pointer", "-fno-optimize-sibling-calls"],
            "cpp/leaks.c",
        ),
        c("MLV_HEAP_ERRORS", "heap-errors", &["-O0", "-g", "-fno-omit-frame-pointer"], "cpp/heap_errors.c"),
        c("MLV_SIZES", "sizes", SIZES, "cpp/sizes.c"),
        c("MLV_THREADS", "threads", &["-O2", "-pthread", "-fno-omit-frame-pointer"], "cpp/threads.c"),
        // More threads than the agent has rings, then an exec.
        c("MLV_CROWDED", "crowded", &["-O2", "-pthread"], "cpp/crowded.c"),
        // More threads than the agent has large rings.
        c("MLV_MANY_THREADS", "many-threads", &["-O2", "-pthread"], "cpp/many_threads.c"),
        // Blocks kept, then another program executed, as env starts one.
        // With frame pointers: its call stacks are walked by them as root.
        c("MLV_EXECS", "execs", &["-O2", "-fno-omit-frame-pointer"], "cpp/execs.c"),
        c("MLV_POOLS", "pools", &["-O2", "-fno-omit-frame-pointer", "-I../../include"], "cpp/pools.c"),
        c("MLV_FORKS", "forks", &["-O2", "-fno-omit-frame-pointer", "-fno-optimize-sibling-calls"], "cpp/forks.c"),
        // Allocations through the program's own wrappers of malloc.
        c("MLV_WRAPPERS", "wrappers", &["-O2", "-fno-omit-frame-pointer"], "cpp/wrappers.c"),
        // Memory of every kind, and a fork. With frame pointers: its call
        // stacks say which code mapped memory.
        c("MLV_MEMORY_KINDS", "memory-kinds", &["-O1", "-pthread", "-fno-omit-frame-pointer"], "cpp/memory_kinds.c"),
        // Blocks that only source lines tell apart: debug information.
        c("MLV_LINES", "lines", &["-O2", "-g", "-fno-omit-frame-pointer"], "cpp/lines.c"),
        // Blocks the standard library makes for the program, through
        // functions of its own that are not inlined at -O0.
        Program {
            cxx: true,
            ..c("MLV_SHARED_NODES", "shared-nodes", &["-O0", "-g", "-fno-omit-frame-pointer"], "cpp/shared_nodes.cpp")
        },
        // Blocks that the languages' libraries make in many ways: in C with
        // the names of the symbol tables alone, in C++ through functions that
        // are not inlined, and through ones that only the debug information
        // names.
        c("MLV_LIBRARY_SITES_C", "library-sites-c", &["-O2", "-pthread"], "cpp/library_sites.c"),
        Program {
            cxx: true,
            ..c("MLV_LIBRARY_SITES_CXX", "library-sites-cxx", &["-O0", "-pthread"], "cpp/library_sites.cpp")
        },
        Program {
            cxx: true,
            ..c(
                "MLV_LIBRARY_SITES_CXX_INLINED",
                "library-sites-cxx-inlined",
                &["-O2", "-g", "-pthread"],
                "cpp/library_sites.cpp",
            )
        },
        // A program that turns against memlive. With frame pointers: the
        // agent is loaded into it at a safe point, which a walk of its frame
        // pointers tells.
        Program {
            libraries: &["-ldl"],
            ..c("MLV_UNTRUSTED", "untrusted", &["-O2", "-fno-omit-frame-pointer"], "cpp/untrusted.c")
        },
        // Ends by a signal, for its core file. With debug information: its
        // code is named by file and line.
        c("MLV_CRASHES", "crashes", &["-O0", "-g", "-pthread"], "cpp/crashes.c"),
        // Holds known contents for the search, each in one place only. Built
        // without optimization, which would write its bytes as whole words,
        // from constants.
        c("MLV_CONTENTS", "contents", &["-O0", "-g", "-fno-omit-frame-pointer"], "cpp/contents.c"),
        // Heaps for the walker to read: linked dynamically, and statically
        // where the system has glibc's static library.
        c("MLV_HEAP_CASES", "heap-cases", &["-O2", "-pthread"], "cpp/heap_cases.c"),
        Program {
            lacks: Some(("static-libc", "glibc's static library, libc6-dev or glibc-static")),
            ..c("MLV_HEAP_CASES_STATIC", "heap-cases-static", &["-O2", "-pthread", "-static"], "cpp/heap_cases.c")
        },
    ];
    // heap-workers on other allocators, where the system has them: jemalloc
    // and mimalloc as shared libraries, whose malloc takes over from the C
    // library's, and tcmalloc linked into the program, which then defines
    // malloc itself. And throwing, a program that catches std::bad_alloc
    // from operator new, and sizes, on each.
    let allocators: [(&str, &[&str], &str); 3] = [
        ("jemalloc", &["-ljemalloc"], "libjemalloc-dev"),
        ("mimalloc", &["-lmimalloc"], "libmimalloc-dev"),
        (
            "tcmalloc",
            &["-Wl,-Bstatic", "-ltcmalloc_minimal", "-Wl,-Bdynamic"],
            "libgoogle-perftools-dev's static library",
        ),
    ];
    for (name, libraries, package) in allocators {
        let upper = name.to_uppercase();
        for (var, file, flags, source) in [
            (format!("MLV_HEAP_WORKERS_{upper}"), format!("heap-workers-{name}"), HEAP_WORKERS, "cpp/heap_workers.cpp"),
            (format!("MLV_THROWING_{upper}"), format!("throwing-{name}"), THROWING, "cpp/throwing.cpp"),
            (format!("MLV_SIZES_{upper}"), format!("sizes-{name}"), SIZES, "cpp/sizes.c"),
        ] {
            programs.push(Program { var, file, cxx: true, flags, source, libraries, lacks: Some((name, package)) });
        }
    }
    // throwing on the first and the last of them the other way round, linked in or shared,
    // and with the C++ library in the program itself: there, only its symbols say which
    // functions raise its exceptions, and without them nothing does.
    let throwing: [(&str, &[&str], (&str, &str)); 4] = [
        (
            "jemalloc-linked",
            &["-Wl,-Bstatic", "-ljemalloc", "-Wl,-Bdynamic"],
            ("jemalloc", "libjemalloc-dev's static library"),
        ),
        ("tcmalloc-shared", &["-ltcmalloc_minimal"], ("tcmalloc", "libgoogle-perftools-dev")),
        ("own", &["-ljemalloc", "-static-libstdc++", "-static-libgcc"], ("jemalloc", "libjemalloc-dev")),
        ("own-stripped", &["-ljemalloc", "-static-libstdc++", "-static-libgcc", "-s"], ("jemalloc", "libjemalloc-dev")),
    ];
    for (name, libraries, lacks) in throwing {
        programs.push(Program {
            var: format!("MLV_THROWING_{}", name.to_uppercase().replace('-', "_")),
            file: format!("throwing-{name}"),
            cxx: true,
            flags: THROWING,
            source: "cpp/throwing.cpp",
            libraries,
            lacks: Some(lacks),
        });
    }
    for p in &programs {
        build(p, &out);
    }
    // As the ones in C++: without optimization, and with functions inlined.
    // The first has the debug information, so that each kind of name is there.
    let sites = "rust/library_sites.rs";
    build_rust("MLV_LIBRARY_SITES_RUST", "library-sites-rust", &["-g"], sites, &out);
    build_rust("MLV_LIBRARY_SITES_RUST_INLINED", "library-sites-rust-inlined", &["-O"], sites, &out);
    // Named by their debug files alone.
    strip("MLV_HEAP_WORKERS_STRIPPED", "heap-workers", &out);
    strip("MLV_LINES_STRIPPED", "lines", &out);
    strip("MLV_POINTERS_STRIPPED", "pointers", &out);
}
