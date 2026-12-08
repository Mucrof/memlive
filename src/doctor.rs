//! The checks `memlive doctor` makes of the preload agent and of eBPF, and
//! for `memlive doctor PID`, of how attaching would trace the program's
//! allocations.

use mlv_proc::doctor;

use crate::collectors::{AttachPath, attach_path};

/// How attaching to `pid` traces its allocations: as root, the path memlive
/// would take and why, with what it costs a call and, under uprobes,
/// whether the program's code keeps the frame pointers their stacks follow;
/// as anyone else, that attaching traces none.
pub(super) fn target_checks(pid: u32) -> Vec<doctor::Check> {
    use doctor::{Check, Status};
    let check = |label: &str, status, detail: String| Check { label: label.into(), status, detail };
    let mut checks = Vec::new();
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        checks.push(check(
            "allocations, attached as you",
            Status::No,
            "not traced: the agent is loaded into a running program only as root, and uprobes need root; \
             `memlive run` starts a program with the agent, without root"
                .into(),
        ));
    }
    let path = attach_path(pid);
    checks.push(match &path {
        AttachPath::Agent => check(
            "allocations, attached as root",
            Status::Yes,
            "the preload agent, loaded into it while its threads stand still for a moment: tens to hundreds of \
             nanoseconds a call, call stacks walked by the call frame information"
                .into(),
        ),
        AttachPath::Uprobes(why) => check(
            "allocations, attached as root",
            Status::Yes,
            format!("eBPF uprobes on its allocator, a few microseconds a call (measured above, as root): {why}"),
        ),
        AttachPath::Untraced(why) => check("allocations, attached as root", Status::No, format!("not traced: {why}")),
    });
    // Uprobes walk the stack by frame pointers; where the program's code
    // keeps none, they unwind only the window of the stack sent with each
    // allocation (see `mlv_trace::cfi`).
    if let AttachPath::Uprobes(_) = path {
        let data = mlv_proc::mapped::open_exe(pid, mlv_proc::mapped::MAX_FILE_BYTES).and_then(|f| f.read());
        checks.push(match data.map(|d| mlv_trace::frameless::keeps_no_frame_pointers(&d)) {
            Ok(false) => {
                check("frame pointers", Status::Yes, "its code keeps them: uprobes' call stacks are whole".into())
            }
            Ok(true) => check(
                "frame pointers",
                Status::No,
                "its code keeps none: under uprobes a call stack holds only the callers found within 256 bytes \
                 of stack above each allocation; `memlive run` walks them all by the call frame information"
                    .into(),
            ),
            Err(e) => check("frame pointers", Status::Unknown, format!("its file could not be read ({e:#})")),
        });
    }
    checks
}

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
