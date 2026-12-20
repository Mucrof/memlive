//! Compiles the eBPF programs (crate `mlv-ebpf`) and the preload agent
//! (crate `mlv-agent`), both of which memlive embeds.
//!
//! # What the eBPF build needs
//!
//! BPF programs need the nightly toolchain that
//! `crates/mlv-ebpf/rust-toolchain.toml` names, the one place it is
//! pinned, with `rust-src`, and `bpf-linker` built for that nightly's LLVM
//! (see the README of `mlv-ebpf`). Without them memlive still builds: the
//! embedded object is empty, the build warns and says what was missing,
//! and at run time eBPF reports itself as unavailable, so memlive falls
//! back to polling /proc.
//!
//! # Settings
//!
//! - `MEMLIVE_NO_EBPF=1` leaves the eBPF programs out on purpose.
//! - `MEMLIVE_REQUIRE_EBPF=1` fails the build, with the reason, where it
//!   would leave the eBPF programs or the agent out, as a release must.
//!
//! # Nested builds
//!
//! Each of the two is a cargo of its own, run from here:
//!
//! - in one directory per profile and machine of the outer build (for a
//!   release build here, `target/release/nested`), which every build
//!   directory of the outer build shares: `cargo build`, `cargo test` and
//!   `cargo clippy` each have build directories of their own, and would
//!   otherwise each build the agent and the programs again;
//! - under a lock on that directory, so that an outer build never copies
//!   what another one is writing;
//! - within the outer build's limit of parallel jobs (its jobserver,
//!   `CARGO_MAKEFLAGS`), and with the lock files as they are (`--locked`).

use std::env;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn main() {
    println!("cargo::rerun-if-env-changed=MEMLIVE_REQUIRE_EBPF");
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("set by cargo"));
    let nested = nested_dir(&out_dir);
    // Held until both nested builds are copied: another outer build waits.
    let _lock = lock(&nested);
    build_agent(&out_dir, &nested);
    build_ebpf(&out_dir, &nested);
}

/// Takes the lock of the nested builds' directory, made if need be. None
/// if the directory cannot be made, and then neither can the builds.
fn lock(nested: &Path) -> Option<File> {
    fs::create_dir_all(nested).ok()?;
    let file = File::create(nested.join("lock")).ok()?;
    file.lock().ok()?;
    Some(file)
}

/// Whether memlive collects on the machine this build is for. For any
/// other machine, mlv-ebpf-common refuses the build with its own message,
/// and the nested builds are not run: they would fail with that message
/// again, printed as warnings.
fn collects_here() -> bool {
    matches!(env::var("CARGO_CFG_TARGET_ARCH").as_deref(), Ok("x86_64" | "aarch64"))
}

/// Whether a nested build that cannot be made fails the build rather than
/// leave its part out (`MEMLIVE_REQUIRE_EBPF`).
fn required() -> bool {
    env::var_os("MEMLIVE_REQUIRE_EBPF").is_some_and(|v| v != "0")
}

/// Says why a part is left out: a warning, or the build's error when it is
/// required.
fn left_out(part: &str, why: &str) {
    match required() {
        true => println!("cargo::error=cannot build {part}, but MEMLIVE_REQUIRE_EBPF is set: {why}"),
        false => println!("cargo::warning=memlive is built without {part}: {why}"),
    }
}

/// The directory of the nested builds: `nested` beside the `build`
/// directory that holds `out_dir`, in the directory of the outer build's
/// profile and machine (`target/release`, or
/// `target/aarch64-unknown-linux-gnu/release` for a build for another
/// machine). In `out_dir` itself if it lies elsewhere.
fn nested_dir(out_dir: &Path) -> PathBuf {
    out_dir
        .ancestors()
        .find(|p| p.file_name().is_some_and(|n| n == "build"))
        .and_then(Path::parent)
        .unwrap_or(out_dir)
        .join("nested")
}

/// Removes what cargo set for this build script from a nested cargo
/// command: those settings name this build's compiler flags and target
/// directory. Kept: cargo's home, the jobserver of the outer build, so
/// that a nested build runs within its limit of jobs (`-j`), and how
/// crates are fetched (`CARGO_NET_OFFLINE` among them).
fn clean_env(cmd: &mut Command) {
    for (key, _) in env::vars_os() {
        let k = key.to_string_lossy();
        let kept = matches!(&*k, "CARGO_HOME" | "CARGO_MAKEFLAGS")
            || ["CARGO_NET_", "CARGO_HTTP_", "CARGO_REGISTRIES_", "CARGO_REGISTRY_"].iter().any(|p| k.starts_with(p));
        let inherited = (k.starts_with("CARGO_") && !kept)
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

/// The last lines a failed command wrote, as warnings: they say why.
fn tell_tail(output: &Output) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    let tail: Vec<&str> = stderr.lines().rev().take(6).collect();
    for line in tail.into_iter().rev() {
        println!("cargo::warning=  {line}");
    }
}

/// The agent is a shared library that a launched program loads with
/// LD_PRELOAD. It is built by a nested cargo, with its own flags:
///
/// - frame pointers, because the agent walks the program's stack starting
///   from its own frame;
/// - `panic=abort`, because nothing may unwind out of a malloc;
/// - `-Bsymbolic-functions`, so that the agent's references to its own
///   functions (the addresses it writes into a program's global offset
///   tables when loaded into a running program) bind to them: loaded late, with
///   `RTLD_LOCAL`, its `malloc` would otherwise resolve to the program's.
///   Preloaded, it is the program's anyway.
///
/// If that build fails, memlive still builds, with an empty library, and
/// launch mode falls back to polling (or to uprobes as root).
fn build_agent(out_dir: &Path, nested: &Path) {
    let manifest = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("set by cargo"));
    let agent = manifest.join("../mlv-agent");
    let common = manifest.join("../mlv-ebpf-common");
    for p in [agent.join("src"), agent.join("Cargo.toml"), common.join("src")] {
        println!("cargo::rerun-if-changed={}", p.display());
    }
    println!("cargo::rustc-check-cfg=cfg(mlv_agent)");
    let library = out_dir.join("libmlv_agent.so");
    fs::write(&library, b"").expect("writing the empty agent library");
    if !collects_here() {
        return;
    }
    let skip = |why: &str| left_out("the preload agent", why);
    let cargo = env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let target_dir = nested.join("agent");
    let mut cmd = Command::new(cargo);
    cmd.args(["build", "--release", "--locked", "--package", "mlv-agent", "--manifest-path"])
        .arg(manifest.join("../../Cargo.toml"));
    // Built for another machine, memlive embeds an agent built for that
    // machine too.
    let target = env::var("TARGET").expect("set by cargo");
    let cross = env::var("HOST").is_ok_and(|host| host != target);
    if cross {
        cmd.args(["--target", &target]);
    }
    clean_env(&mut cmd);
    cmd.env("CARGO_TARGET_DIR", &target_dir);
    cmd.env(
        "CARGO_ENCODED_RUSTFLAGS",
        "-Cforce-frame-pointers=yes\x1f-Cpanic=abort\x1f-Clink-arg=-Wl,-Bsymbolic-functions",
    );
    let output = match cmd.output() {
        Ok(o) => o,
        Err(e) => return skip(&format!("could not run cargo ({e})")),
    };
    if !output.status.success() {
        tell_tail(&output);
        return skip("the agent build failed");
    }
    let built = match cross {
        true => target_dir.join(&target).join("release/libmlv_agent.so"),
        false => target_dir.join("release/libmlv_agent.so"),
    };
    if let Err(e) = fs::copy(&built, &library) {
        return skip(&format!("copying {}: {e}", built.display()));
    }
    println!("cargo::rustc-cfg=mlv_agent");
}

/// The nightly toolchain `rust-toolchain.toml` in `ebpf` pins (its
/// `channel`).
fn pinned_nightly(ebpf: &Path) -> Result<String, String> {
    let path = ebpf.join("rust-toolchain.toml");
    let text = fs::read_to_string(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    text.lines()
        .filter_map(|l| l.trim().strip_prefix("channel")?.trim().strip_prefix('='))
        .map(|v| v.trim().trim_matches('"').to_string())
        .next()
        .ok_or_else(|| format!("{} names no channel", path.display()))
}

/// What the eBPF build needs and lacks, said as what to install: the
/// pinned toolchain, its `rust-src`, and bpf-linker. Otherwise the version
/// of the pinned nightly's LLVM, which bpf-linker must be built for.
fn ebpf_tools(channel: &str) -> Result<String, String> {
    let install = format!("`rustup toolchain install {channel} --component rust-src`");
    let rustc = |arg: &str| {
        Command::new("rustup")
            .args(["run", channel, "rustc", arg])
            .env_remove("RUSTUP_TOOLCHAIN")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
    };
    let Some(version) = rustc("-vV") else {
        return Err(format!("the pinned nightly, {channel}, is not installed: {install}"));
    };
    let sysroot = rustc("--print=sysroot").unwrap_or_default();
    if !Path::new(&sysroot).join("lib/rustlib/src/rust/library/core").is_dir() {
        return Err(format!("{channel} lacks rust-src: {install}"));
    }
    if Command::new("bpf-linker").arg("--version").output().is_err() {
        return Err("bpf-linker is not installed (see crates/mlv-ebpf/README.md)".into());
    }
    Ok(version.lines().find_map(|l| l.strip_prefix("LLVM version: ")).unwrap_or("of unknown version").to_string())
}

fn build_ebpf(out_dir: &Path, nested: &Path) {
    let manifest = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("set by cargo"));
    let ebpf = manifest.join("../mlv-ebpf");
    let common = manifest.join("../mlv-ebpf-common");
    for p in [ebpf.join("src"), ebpf.join("Cargo.toml"), ebpf.join("rust-toolchain.toml"), common.join("src")] {
        println!("cargo::rerun-if-changed={}", p.display());
    }
    println!("cargo::rerun-if-env-changed=MEMLIVE_NO_EBPF");
    println!("cargo::rustc-check-cfg=cfg(mlv_ebpf)");
    let object = out_dir.join("mlv-ebpf.o");
    fs::write(&object, b"").expect("writing the empty eBPF object");
    if !collects_here() {
        return;
    }
    let skip = |why: &str| left_out("eBPF support", why);
    if env::var_os("MEMLIVE_NO_EBPF").is_some_and(|v| v != "0") {
        return skip("MEMLIVE_NO_EBPF is set");
    }
    let channel = match pinned_nightly(&ebpf) {
        Ok(c) => c,
        Err(e) => return skip(&e),
    };
    let llvm = match ebpf_tools(&channel) {
        Ok(v) => v,
        Err(e) => return skip(&e),
    };
    // The nested build must not inherit the settings cargo gave this build
    // script: they name the stable compiler, its flags and its target
    // directory. `rustup run` names the toolchain itself.
    let arch = env::var("CARGO_CFG_TARGET_ARCH").expect("set by cargo");
    let target_dir = nested.join("ebpf");
    let mut cmd = Command::new("rustup");
    cmd.args(["run", &channel, "cargo", "build", "--release", "--locked"]).current_dir(&ebpf);
    clean_env(&mut cmd);
    // The programs read saved registers, whose layout is the machine's that
    // memlive is built for (aya's `bpf_target_arch`).
    cmd.env("AYA_BPF_TARGET_ARCH", &arch);
    cmd.env("CARGO_TARGET_DIR", &target_dir);
    let output = match cmd.output() {
        Ok(o) => o,
        Err(e) => return skip(&format!("could not run rustup ({e})")),
    };
    if !output.status.success() {
        tell_tail(&output);
        // rustc's words when the linker fails, as bpf-linker does on code
        // of an LLVM other than its own.
        let why = match String::from_utf8_lossy(&output.stderr).contains("linking with `bpf-linker` failed") {
            true => format!(
                "bpf-linker failed; it must be built for the LLVM of {channel}, LLVM {llvm} \
                 (see crates/mlv-ebpf/README.md)"
            ),
            false => format!("the eBPF build failed with {channel} (above)"),
        };
        return skip(&why);
    }
    let built = target_dir.join("bpfel-unknown-none/release/mlv-ebpf");
    if let Err(e) = fs::copy(&built, &object) {
        return skip(&format!("copying {}: {e}", built.display()));
    }
    println!("cargo::rustc-cfg=mlv_ebpf");
}
