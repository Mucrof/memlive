//! The checks `memlive doctor` makes of the preload agent and of eBPF, and
//! for `memlive doctor PID`, of how attaching would trace the program's
//! allocations.

use mlv_core::text::printable;
use mlv_proc::doctor::{self, Check, Status};
use mlv_trace::codefile::Origin;
use mlv_trace::frameless::Functions;

use crate::as_root::as_root;
use crate::collectors::{AttachPath, attach_path};
use crate::debuginfod::known_servers;

/// Whether `pid` is a process whose memory memlive sees. If not, the report's
/// part about the target says why, and what else there would be to say of it
/// would be made up.
fn sees(pid: u32) -> bool {
    mlv_proc::target::inspect(pid).is_ok() && mlv_proc::target::has_memory(pid)
}

/// How attaching to `pid` traces its allocations: as root, the path memlive
/// would take and why, with what it costs a call and, under uprobes,
/// whether the program's code keeps the frame pointers their stacks follow;
/// as anyone else, that attaching traces none. Of a program that has nothing to
/// trace, that. Nothing about what memlive does not see (see [`sees`]).
pub(super) fn target_checks(pid: u32) -> Vec<doctor::Check> {
    let check = |label: &str, status, detail: String| Check { label: label.into(), status, detail };
    let mut checks = Vec::new();
    if !sees(pid) {
        return checks;
    }
    let path = attach_path(pid);
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 && !matches!(path, AttachPath::Nothing(_)) {
        checks.push(check(
            "allocations, if you attach as yourself",
            Status::No,
            "not traced, because this needs root. Without root, start the program with `memlive run`".into(),
        ));
    }
    checks.push(match &path {
        AttachPath::Agent => check(
            "allocations, if you attach as root",
            Status::Yes,
            "traced with the agent, which memlive loads into the program. This costs tens to hundreds of nanoseconds \
             per call, and the program is stopped for a moment at the start"
                .into(),
        ),
        AttachPath::Uprobes { why, .. } => check(
            "allocations, if you attach as root",
            Status::Yes,
            format!("traced with eBPF uprobes, at a few microseconds per call (measured above, as root): {why}"),
        ),
        AttachPath::Untraced(why) => {
            check("allocations, if you attach as root", Status::No, format!("not traced: {why}"))
        }
        AttachPath::Nothing(why) => check("allocations", Status::No, format!("not traced: {why}")),
    });
    // Uprobes walk the stack by frame pointers; where the program's code
    // keeps none, they unwind only the window of the stack sent with each
    // allocation (see `mlv_trace::cfi`).
    if let AttachPath::Uprobes { started, .. } = path {
        let data = mlv_proc::mapped::open_exe(pid, mlv_proc::mapped::MAX_FILE_BYTES).and_then(|f| f.read());
        let (status, detail) = match data.map(|d| mlv_trace::frameless::functions(&d)) {
            Ok(Functions { framed: 0, frameless: 0 }) => {
                (Status::Unknown, "memlive cannot tell, because the program's file does not say".into())
            }
            Ok(Functions { frameless: 0, .. }) => {
                (Status::Yes, "the program has them, so call stacks are complete".into())
            }
            Ok(Functions { framed, frameless }) => {
                let who = if frameless > framed {
                    "the program has none".to_string()
                } else {
                    format!("some of the program's functions ({frameless} of {}) have none", framed + frameless)
                };
                let otherwise = if started { ". `memlive run` finds all of them" } else { "" };
                let detail = format!(
                    "{who}, so call stacks can be cut off: uprobes only find callers within 256 bytes of stack above \
                     each allocation{otherwise}"
                );
                (Status::No, detail)
            }
            Err(e) => (Status::Unknown, format!("memlive could not read its file ({e:#})")),
        };
        checks.push(check("frame pointers", status, detail));
    }
    checks
}

/// The preload agent's part of `memlive doctor`: whether it is built in, and
/// whether it starts inside a program.
pub(super) fn agent_checks() -> (String, Vec<doctor::Check>) {
    let title = "Agent for `memlive run`".to_string();
    if !mlv_trace::agent::built_in() {
        let detail = "no, because it could not be built (see the warnings of the build)".into();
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
    let check = |label: &str, status, detail: String| Check { label: label.into(), status, detail };
    let mut checks = Vec::new();
    let built = mlv_trace::built_in();
    checks.push(check(
        "programs built in",
        if built { Status::Yes } else { Status::No },
        if built {
            "this memlive has its eBPF programs".into()
        } else {
            "no, because nightly Rust or bpf-linker was missing in the build (see crates/mlv-ebpf/README.md)".into()
        },
    ));
    let lockdown = std::fs::read_to_string("/sys/kernel/security/lockdown").unwrap_or_default();
    if let Some(mode) = lockdown.split_whitespace().find_map(|w| w.strip_prefix('[')?.strip_suffix(']')) {
        let (status, what) = match mode {
            "none" => (Status::Yes, "the kernel does not limit tracing"),
            // The programs that put a return address back may not write it then
            // (`exception_raised`).
            "integrity" => (
                Status::Info,
                "tracing works. But if memlive has uprobes on a C++ program that uses jemalloc, tcmalloc or \
                 mimalloc, the program ends when its operator new throws an exception",
            ),
            _ => (Status::No, "the kernel does not allow tracing, so memlive reads /proc instead"),
        };
        checks.push(check("kernel lockdown", status, format!("{mode}: {what}")));
    }
    if !built {
        return ("eBPF tracing".into(), checks);
    }
    if let Some(why) = mlv_trace::unusable() {
        checks.push(check("process IDs", Status::No, why.into()));
        return ("eBPF tracing".into(), checks);
    }
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        checks.push(check("programs load", Status::Unknown, format!("to test this, run: {}", as_root("doctor"))));
        return ("eBPF tracing".into(), checks);
    }
    match mlv_trace::probe() {
        Ok(results) => {
            let ok = results.iter().filter(|(_, r)| r.is_ok()).count();
            checks.push(check(
                "programs load",
                if ok == results.len() { Status::Yes } else { Status::No },
                format!("the kernel accepts {ok} of {}", results.len()),
            ));
            for (name, r) in results {
                if let Err(e) = r {
                    checks.push(check(&format!("  {name}"), Status::No, e));
                }
            }
        }
        Err(e) => checks.push(check("programs load", Status::No, format!("{e:#}"))),
    }
    if let Some(warning) = mlv_trace::sandbox::warning() {
        checks.push(check("sandboxed programs", Status::No, warning));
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

/// Whom `--debuginfod` would ask for debug files.
pub(super) fn debuginfod_check() -> Check {
    let servers = known_servers();
    let detail = match &servers[..] {
        [] => "there is no server in DEBUGINFOD_URLS or /etc/debuginfod. You can give one with \
               --debuginfod=https://HOST"
            .into(),
        _ => format!("{} (memlive only asks for debug files if you use --debuginfod)", servers.join(" ")),
    };
    Check { label: "debuginfod".into(), status: Status::Info, detail }
}

/// What names the functions of the files that process `pid` maps code of, and
/// where those names come from. Nothing about what memlive does not see (see
/// [`sees`]), nor of a 32-bit program, whose calls it does not trace.
pub(super) fn names_checks(pid: u32) -> Vec<Check> {
    if !sees(pid) || mlv_proc::mapped::runs_32_bits(pid) {
        return Vec::new();
    }
    let files = match mlv_trace::codefile::origins(pid) {
        Ok(files) => files,
        Err(e) => vec![("its files".into(), Err(format!("not known: {e}")))],
    };
    let check = |(path, origin): (std::path::PathBuf, Result<Origin, String>)| {
        let label = path.file_name().unwrap_or(path.as_os_str()).to_string_lossy();
        let (status, detail) = match origin {
            Ok(origin) => names_of(&origin),
            Err(why) => (Status::Unknown, why),
        };
        // Names that the program's files and their debug files chose.
        Check { label: printable(&label).into(), status, detail: printable(&detail).into() }
    };
    files.into_iter().map(check).collect()
}

fn names_of(origin: &Origin) -> (Status, String) {
    let place = origin.debug_file.as_ref().map(|p| format!(", from {}", p.display())).unwrap_or_default();
    let (status, names) = match (origin.lines, origin.functions) {
        (true, _) => (Status::Yes, "functions, files and lines"),
        (false, true) => (Status::Yes, "functions, but no files and lines"),
        (false, false) => (Status::No, "only exported functions"),
    };
    let more = match (&origin.trouble, &origin.missing) {
        (Some(trouble), _) => format!("; {trouble}"),
        (None, Some(id)) => {
            let id: String = id.iter().map(|b| format!("{b:02x}")).collect();
            format!("; its debug file is not on this machine (build ID {id})")
        }
        (None, None) if !origin.functions => "; it has no build ID, so memlive cannot look for its debug file".into(),
        (None, None) => String::new(),
    };
    (status, format!("{names}{place}{more}"))
}
