//! Compiles the eBPF programs (crate `mlv-ebpf`) and the preload agent
//! (crate `mlv-agent`), both of which memlive embeds.
//!
//! BPF programs need a nightly toolchain and `bpf-linker` (see the README
//! of `mlv-ebpf`). Without them memlive still builds: the embedded object is
//! empty, the build prints a warning, and at run time eBPF reports itself as
//! unavailable, so memlive falls back to polling /proc. Set MEMLIVE_NO_EBPF=1
//! to skip the eBPF build on purpose.

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    build_agent();
    build_ebpf();
}

/// Whether memlive collects on the machine this build is for. For any
/// other machine, mlv-ebpf-common refuses the build with its own message,
/// and the nested builds are not run: they would fail with that message
/// again, printed as warnings.
fn collects_here() -> bool {
    matches!(env::var("CARGO_CFG_TARGET_ARCH").as_deref(), Ok("x86_64" | "aarch64"))
}

/// Removes what cargo set for this build script from a nested cargo
/// command: those settings name this build's compiler flags and target
/// directory.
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
fn build_agent() {
    let manifest = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("set by cargo"));
    let agent = manifest.join("../mlv-agent");
    let common = manifest.join("../mlv-ebpf-common");
    for p in [agent.join("src"), agent.join("Cargo.toml"), common.join("src")] {
        println!("cargo::rerun-if-changed={}", p.display());
    }
    println!("cargo::rustc-check-cfg=cfg(mlv_agent)");
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("set by cargo"));
    let library = out_dir.join("libmlv_agent.so");
    if !collects_here() {
        return fs::write(&library, b"").expect("writing the empty agent library");
    }
    let skip = |why: &str| {
        println!("cargo::warning=building without the preload agent: {why}");
        fs::write(&library, b"").expect("writing the empty agent library");
    };
    let cargo = env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let target_dir = out_dir.join("agent-target");
    let mut cmd = Command::new(cargo);
    cmd.args(["build", "--release", "--package", "mlv-agent", "--manifest-path"])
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
        let stderr = String::from_utf8_lossy(&output.stderr);
        for line in stderr.lines().rev().take(6).collect::<Vec<_>>().into_iter().rev() {
            println!("cargo::warning=  {line}");
        }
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

fn build_ebpf() {
    let manifest = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("set by cargo"));
    let ebpf = manifest.join("../mlv-ebpf");
    let common = manifest.join("../mlv-ebpf-common");
    for p in [ebpf.join("src"), ebpf.join("Cargo.toml"), ebpf.join("rust-toolchain.toml"), common.join("src")] {
        println!("cargo::rerun-if-changed={}", p.display());
    }
    println!("cargo::rerun-if-env-changed=MEMLIVE_NO_EBPF");
    println!("cargo::rustc-check-cfg=cfg(mlv_ebpf)");
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("set by cargo"));
    let object = out_dir.join("mlv-ebpf.o");

    if !collects_here() {
        return fs::write(&object, b"").expect("writing the empty eBPF object");
    }
    let skip = |why: &str| {
        println!("cargo::warning=building without eBPF support: {why}");
        fs::write(&object, b"").expect("writing the empty eBPF object");
    };
    if env::var_os("MEMLIVE_NO_EBPF").is_some_and(|v| v != "0") {
        return skip("MEMLIVE_NO_EBPF is set");
    }

    // The nested build must not inherit the settings cargo gave this build
    // script: they name the stable compiler, its flags and its target
    // directory. `rustup run nightly` selects the toolchain explicitly.
    let target_dir = out_dir.join("ebpf-target");
    let mut cmd = Command::new("rustup");
    cmd.args(["run", "nightly", "cargo", "build", "--release"]).current_dir(&ebpf);
    clean_env(&mut cmd);
    // The programs read saved registers, whose layout is the machine's that
    // memlive is built for (aya's `bpf_target_arch`).
    cmd.env("AYA_BPF_TARGET_ARCH", env::var("CARGO_CFG_TARGET_ARCH").expect("set by cargo"));
    cmd.env("CARGO_TARGET_DIR", &target_dir);
    let output = match cmd.output() {
        Ok(o) => o,
        Err(e) => return skip(&format!("could not run rustup ({e})")),
    };
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let tail: Vec<&str> = stderr.lines().rev().take(6).collect();
        for line in tail.into_iter().rev() {
            println!("cargo::warning=  {line}");
        }
        return skip(
            "the eBPF build failed; it needs `rustup toolchain install nightly --component rust-src` \
             and bpf-linker (see crates/mlv-ebpf/README.md)",
        );
    }
    let built = target_dir.join("bpfel-unknown-none/release/mlv-ebpf");
    if let Err(e) = fs::copy(&built, &object) {
        return skip(&format!("copying {}: {e}", built.display()));
    }
    println!("cargo::rustc-cfg=mlv_ebpf");
}
