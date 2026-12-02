//! Compiles the C++ testbed programs with the system's g++, with frame
//! pointers and without tail calls, so that their stacks can be walked.
//! Without g++ the C++ tests are skipped.

use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo::rerun-if-changed=cpp");
    println!("cargo::rustc-check-cfg=cfg(heap_workers)");
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("set by cargo")).join("heap-workers");
    let status = Command::new("g++")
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
    let status = Command::new("gcc")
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
    let status = Command::new("gcc")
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
    let status = Command::new("gcc")
        .args(["-O2", "-pthread", "-fno-omit-frame-pointer"])
        .arg("cpp/threads.c")
        .arg("-o")
        .arg(&out)
        .status();
    if status.is_ok_and(|s| s.success()) {
        println!("cargo::rustc-env=MV_THREADS={}", out.display());
        println!("cargo::rustc-cfg=threads_program");
    }
    println!("cargo::rerun-if-changed=../../include");
    println!("cargo::rustc-check-cfg=cfg(pools_program)");
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("set by cargo")).join("pools");
    let status = Command::new("gcc")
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
    let status = Command::new("gcc")
        .args(["-O2", "-fno-omit-frame-pointer", "-fno-optimize-sibling-calls"])
        .arg("cpp/forks.c")
        .arg("-o")
        .arg(&out)
        .status();
    if status.is_ok_and(|s| s.success()) {
        println!("cargo::rustc-env=MV_FORKS={}", out.display());
        println!("cargo::rustc-cfg=forks_program");
    }
    // Heaps for the walker to read: linked dynamically, and statically where
    // the system has glibc's static library.
    for (name, flags) in [("heap_cases", &[][..]), ("heap_cases_static", &["-static"][..])] {
        println!("cargo::rustc-check-cfg=cfg({name})");
        let out = PathBuf::from(env::var_os("OUT_DIR").expect("set by cargo")).join(name.replace('_', "-"));
        let status = Command::new("gcc")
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
        let status = Command::new("g++")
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
        let status = Command::new("g++")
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
