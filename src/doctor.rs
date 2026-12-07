//! The checks `memlive doctor` makes of the preload agent and of eBPF.

use mlv_proc::doctor;

/// The preload agent's part of `memlive doctor`: whether it is built in, and
/// whether it starts inside a program.
pub(super) fn agent_checks() -> (String, Vec<doctor::Check>) {
    use doctor::{Check, Status};
    let title = "Preload agent for `memlive run`".to_string();
    if !mlv_trace::agent::built_in() {
        let detail = "built without it (its build failed; see the build warnings)".into();
        return (title, vec![Check { label: "agent built in".into(), status: Status::No, detail }]);
    }
    let check = match mlv_trace::agent::self_test() {
        Ok(detail) => Check { label: "agent starts".into(), status: Status::Yes, detail },
        Err(e) => Check { label: "agent starts".into(), status: Status::No, detail: format!("{e:#}") },
    };
    (title, vec![check])
}

/// The eBPF part of `memlive doctor`: as root, it loads every program, so that
/// the kernel's verifier has its say.
pub(super) fn ebpf_checks() -> (String, Vec<doctor::Check>) {
    use doctor::{Check, Status};
    let check = |label: &str, status, detail: String| Check { label: label.into(), status, detail };
    let mut checks = Vec::new();
    let built = mlv_trace::built_in();
    checks.push(check(
        "programs built in",
        if built { Status::Yes } else { Status::No },
        if built {
            "this memlive contains its eBPF programs".into()
        } else {
            "built without nightly Rust or bpf-linker (see crates/mlv-ebpf/README.md)".into()
        },
    ));
    let lockdown = std::fs::read_to_string("/sys/kernel/security/lockdown").unwrap_or_default();
    if let Some(mode) = lockdown.split_whitespace().find(|w| w.starts_with('[')) {
        let ok = mode != "[confidentiality]";
        checks.push(check(
            "kernel lockdown",
            if ok { Status::Yes } else { Status::No },
            format!("{mode}: {}", if ok { "does not block tracing" } else { "blocks reading kernel memory from BPF" }),
        ));
    }
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        checks.push(check(
            "programs load",
            Status::Unknown,
            "run `sudo memlive doctor` to try loading them (tracefs and BPF need root)".into(),
        ));
        return ("eBPF tracing".into(), checks);
    }
    if !built {
        return ("eBPF tracing".into(), checks);
    }
    match mlv_trace::probe() {
        Ok(results) => {
            let ok = results.iter().filter(|(_, r)| r.is_ok()).count();
            checks.push(check(
                "programs load",
                if ok == results.len() { Status::Yes } else { Status::No },
                format!("{ok} of {} accepted by the kernel's verifier", results.len()),
            ));
            for (name, r) in results {
                if let Err(e) = r {
                    checks.push(check(&format!("  {name}"), Status::No, e));
                }
            }
        }
        Err(e) => checks.push(check("programs load", Status::No, format!("{e:#}"))),
    }
    // What tracing allocations will cost a program here, per call.
    match mlv_trace::uprobe_cost() {
        Ok(c) => checks.push(check(
            "uprobe cost",
            Status::Yes,
            format!(
                "{:.1} µs per malloc (entry and return probes), {:.1} µs per free, measured on memlive itself",
                c.entry_and_return_ns / 1e3,
                c.entry_ns / 1e3
            ),
        )),
        Err(e) => checks.push(check("uprobe cost", Status::Unknown, format!("not measured: {e:#}"))),
    }
    ("eBPF tracing".into(), checks)
}
