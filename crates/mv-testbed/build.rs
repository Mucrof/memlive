//! Compiles the C++ testbed programs with the system's g++, with frame
//! pointers and without tail calls, so that their stacks can be walked.
//! Without g++ the C++ tests are skipped.

use std::env;
use std::path::PathBuf;
use std::process::Command;

/// The C compiler, or the C++ one, for the machine the tests are built for:
/// the system's own (gcc, g++) for this machine, else Debian's and
/// Ubuntu's cross compiler for the target (aarch64-linux-gnu-gcc for
/// aarch64-unknown-linux-gnu). MV_TESTBED_SYSROOT names a root file system of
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
    if let Some(root) = env::var_os("MV_TESTBED_SYSROOT") {
        cmd.arg("--sysroot").arg(root);
    }
    cmd
}

fn main() {
    println!("cargo::rerun-if-changed=cpp");
    println!("cargo::rerun-if-env-changed=MV_TESTBED_SYSROOT");
    println!("cargo::rustc-check-cfg=cfg(heap_workers)");
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("set by cargo")).join("heap-workers");
    let status = compiler(true)
        .args(["-O2", "-g", "-std=c++17", "-pthread", "-fno-omit-frame-pointer", "-fno-optimize-sibling-calls"])
        .arg("-I../../include")
        .arg("cpp/heap_workers.cpp")
        .arg("-o")
        .arg(&out)
        .status();
    match status {
        Ok(s) if s.success() => {
            println!("cargo::rustc-env=MV_HEAP_WORKERS={}", out.display());
            println!("cargo::rustc-cfg=heap_workers");
        }
        _ => println!("cargo::warning=g++ not available: the C++ heap tests will be skipped"),
    }
    println!("cargo::rustc-check-cfg=cfg(pointers_program)");
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("set by cargo")).join("pointers");
    let status = compiler(false)
        .args(["-O0", "-g", "-fno-omit-frame-pointer"])
        .arg("cpp/pointers.c")
        .arg("-o")
        .arg(&out)
        .status();
    if status.is_ok_and(|s| s.success()) {
        println!("cargo::rustc-env=MV_POINTERS={}", out.display());
        println!("cargo::rustc-cfg=pointers_program");
    }
    println!("cargo::rustc-check-cfg=cfg(heap_errors_program)");
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("set by cargo")).join("heap-errors");
    let status = compiler(false)
        .args(["-O0", "-g", "-fno-omit-frame-pointer"])
        .arg("cpp/heap_errors.c")
        .arg("-o")
        .arg(&out)
        .status();
    if status.is_ok_and(|s| s.success()) {
        println!("cargo::rustc-env=MV_HEAP_ERRORS={}", out.display());
        println!("cargo::rustc-cfg=heap_errors_program");
    }
    println!("cargo::rustc-check-cfg=cfg(threads_program)");
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("set by cargo")).join("threads");
    let status = compiler(false)
        .args(["-O2", "-pthread", "-fno-omit-frame-pointer"])
        .arg("cpp/threads.c")
        .arg("-o")
        .arg(&out)
        .status();
    if status.is_ok_and(|s| s.success()) {
        println!("cargo::rustc-env=MV_THREADS={}", out.display());
        println!("cargo::rustc-cfg=threads_program");
    }
    // More threads than the agent has rings, then an exec.
    println!("cargo::rustc-check-cfg=cfg(crowded_program)");
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("set by cargo")).join("crowded");
    let status = compiler(false).args(["-O2", "-pthread"]).arg("cpp/crowded.c").arg("-o").arg(&out).status();
    if status.is_ok_and(|s| s.success()) {
        println!("cargo::rustc-env=MV_CROWDED={}", out.display());
        println!("cargo::rustc-cfg=crowded_program");
    }
    println!("cargo::rerun-if-changed=../../include");
    println!("cargo::rustc-check-cfg=cfg(pools_program)");
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("set by cargo")).join("pools");
    let status = compiler(false)
        .args(["-O2", "-fno-omit-frame-pointer", "-I../../include"])
        .arg("cpp/pools.c")
        .arg("-o")
        .arg(&out)
        .status();
    if status.is_ok_and(|s| s.success()) {
        println!("cargo::rustc-env=MV_POOLS={}", out.display());
        println!("cargo::rustc-cfg=pools_program");
    }
    println!("cargo::rustc-check-cfg=cfg(forks_program)");
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("set by cargo")).join("forks");
    let status = compiler(false)
        .args(["-O2", "-fno-omit-frame-pointer", "-fno-optimize-sibling-calls"])
        .arg("cpp/forks.c")
        .arg("-o")
        .arg(&out)
        .status();
    if status.is_ok_and(|s| s.success()) {
        println!("cargo::rustc-env=MV_FORKS={}", out.display());
        println!("cargo::rustc-cfg=forks_program");
    }
    // A program that turns against mviewer. With frame pointers: the agent is
    // loaded into it at a safe point, which a walk of its frame pointers tells.
    println!("cargo::rustc-check-cfg=cfg(untrusted_program)");
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("set by cargo")).join("untrusted");
    let status = compiler(false)
        .args(["-O2", "-fno-omit-frame-pointer"])
        .arg("cpp/untrusted.c")
        .arg("-o")
        .arg(&out)
        .arg("-ldl")
        .status();
    if status.is_ok_and(|s| s.success()) {
        println!("cargo::rustc-env=MV_UNTRUSTED={}", out.display());
        println!("cargo::rustc-cfg=untrusted_program");
    }
    // Heaps for the walker to read: linked dynamically, and statically where
    // the system has glibc's static library.
    for (name, flags) in [("heap_cases", &[][..]), ("heap_cases_static", &["-static"][..])] {
        println!("cargo::rustc-check-cfg=cfg({name})");
        let out = PathBuf::from(env::var_os("OUT_DIR").expect("set by cargo")).join(name.replace('_', "-"));
        let status = compiler(false)
            .args(["-O2", "-pthread"])
            .args(flags)
            .arg("cpp/heap_cases.c")
            .arg("-o")
            .arg(&out)
            .stderr(std::process::Stdio::null())
            .status();
        if status.is_ok_and(|s| s.success()) {
            println!("cargo::rustc-env=MV_{}={}", name.to_uppercase(), out.display());
            println!("cargo::rustc-cfg={name}");
        }
    }
    // heap-workers on other allocators, where the system has them: jemalloc and
    // mimalloc as shared libraries, whose malloc takes over from the C
    // library's, and tcmalloc linked into the program, which then defines
    // malloc itself.
    let allocators: [(&str, &[&str]); 3] = [
        ("jemalloc", &["-ljemalloc"]),
        ("mimalloc", &["-lmimalloc"]),
        ("tcmalloc", &["-Wl,-Bstatic", "-ltcmalloc_minimal", "-Wl,-Bdynamic"]),
    ];
    for (name, flags) in allocators {
        println!("cargo::rustc-check-cfg=cfg(heap_workers_{name})");
        let out = PathBuf::from(env::var_os("OUT_DIR").expect("set by cargo")).join(format!("heap-workers-{name}"));
        let status = compiler(true)
            .args(["-O2", "-g", "-std=c++17", "-pthread", "-fno-omit-frame-pointer", "-fno-optimize-sibling-calls"])
            .arg("-I../../include")
            .arg("cpp/heap_workers.cpp")
            .arg("-o")
            .arg(&out)
            .args(flags)
            .stderr(std::process::Stdio::null())
            .status();
        if status.is_ok_and(|s| s.success()) {
            println!("cargo::rustc-env=MV_HEAP_WORKERS_{}={}", name.to_uppercase(), out.display());
            println!("cargo::rustc-cfg=heap_workers_{name}");
        }
        // A program that catches std::bad_alloc from operator new.
        println!("cargo::rustc-check-cfg=cfg(throwing_{name})");
        let out = PathBuf::from(env::var_os("OUT_DIR").expect("set by cargo")).join(format!("throwing-{name}"));
        let status = compiler(true)
            .args(["-O2", "-g", "-fno-omit-frame-pointer", "-fno-optimize-sibling-calls"])
            .arg("cpp/throwing.cpp")
            .arg("-o")
            .arg(&out)
            .args(flags)
            .stderr(std::process::Stdio::null())
            .status();
        if status.is_ok_and(|s| s.success()) {
            println!("cargo::rustc-env=MV_THROWING_{}={}", name.to_uppercase(), out.display());
            println!("cargo::rustc-cfg=throwing_{name}");
        }
    }
}
