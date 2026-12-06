//! `memlive doctor`: what this machine (and optionally one target) allows.
//!
//! Every data source needs some kernel feature or privilege. Rather than
//! failing later with an obscure error, `doctor` checks them up front and
//! explains which tiers are usable.

use std::fmt;
use std::fs;
use std::path::Path;

use mlv_core::text::{printable, printable_lines};

use crate::target;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Yes,
    No,
    Unknown,
    Info,
}

#[derive(Clone, Debug)]
pub struct Check {
    pub label: String,
    pub status: Status,
    pub detail: String,
}

#[derive(Clone, Debug, Default)]
pub struct Report {
    pub sections: Vec<(String, Vec<Check>)>,
}

fn check(label: &str, status: Status, detail: impl Into<String>) -> Check {
    Check { label: label.to_string(), status, detail: detail.into() }
}

fn read_trimmed(path: &str) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_string())
}

/// `(major, minor)` from a release string such as `7.0.0-44-generic`.
pub fn kernel_version(release: &str) -> Option<(u32, u32)> {
    let mut parts = release.split(|c: char| !c.is_ascii_digit());
    Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?))
}

/// Looks up `CONFIG_<name>` in the kernel's build configuration, which most
/// distributions ship as `/boot/config-<release>`.
fn kernel_config(release: &str, name: &str) -> Option<bool> {
    let text = fs::read_to_string(format!("/boot/config-{release}")).ok()?;
    let key = format!("CONFIG_{name}=");
    Some(text.lines().any(|l| l.starts_with(&key) && !l.ends_with("=n")))
}

fn glibc_version() -> Option<String> {
    // SAFETY: gnu_get_libc_version returns a pointer to a static string.
    let ptr = unsafe { libc::gnu_get_libc_version() };
    if ptr.is_null() {
        return None;
    }
    // SAFETY: non-null, NUL-terminated static string owned by glibc.
    Some(unsafe { std::ffi::CStr::from_ptr(ptr) }.to_string_lossy().into_owned())
}

pub fn run(pid: Option<u32>) -> Report {
    let mut report = Report::default();
    let release = read_trimmed("/proc/sys/kernel/osrelease").unwrap_or_default();
    let version = kernel_version(&release);
    let at_least = |maj: u32, min: u32| version.map(|v| v >= (maj, min));
    // SAFETY: geteuid has no preconditions.
    let root = unsafe { libc::geteuid() } == 0;
    let yes_no = |b: bool| if b { Status::Yes } else { Status::No };
    let by_version = |v: Option<bool>| v.map_or(Status::Unknown, yes_no);
    let by_config = |name: &str| kernel_config(&release, name).map_or(Status::Unknown, yes_no);

    report.sections.push((
        "System".into(),
        vec![
            check("kernel", Status::Info, format!("{release} ({})", std::env::consts::ARCH)),
            check("glibc", Status::Info, glibc_version().unwrap_or_else(|| "not found".into())),
            check("running as root", yes_no(root), if root { "all collectors can be used" } else { "no eBPF tracing" }),
        ],
    ));

    let ptrace_scope = read_trimmed("/proc/sys/kernel/yama/ptrace_scope");
    let paranoid = read_trimmed("/proc/sys/kernel/perf_event_paranoid");
    let unpriv_bpf = read_trimmed("/proc/sys/kernel/unprivileged_bpf_disabled");
    let debuginfod = std::env::var("DEBUGINFOD_URLS").ok().filter(|s| !s.trim().is_empty());
    report.sections.push((
        "Security settings".into(),
        vec![
            check(
                "kernel.yama.ptrace_scope",
                Status::Info,
                match ptrace_scope.as_deref() {
                    Some("0") => "0: memory contents of any same-user process are readable".to_string(),
                    Some("1") => "1: memory contents only of our own children (or as root); maps and pagemap of any same-user process".to_string(),
                    Some(v) => format!("{v}: memory contents need root"),
                    None => "Yama not enabled: same-user processes are fully readable".to_string(),
                },
            ),
            check(
                "perf_event_paranoid",
                Status::Info,
                format!("{}: eBPF tracing needs root unless this is at most 1", paranoid.as_deref().unwrap_or("?")),
            ),
            check(
                "unprivileged_bpf_disabled",
                Status::Info,
                format!("{}: non-zero means BPF programs need root or CAP_BPF", unpriv_bpf.as_deref().unwrap_or("?")),
            ),
            check(
                "debuginfod",
                Status::Info,
                format!(
                    "{} (not used by memlive yet)",
                    debuginfod.unwrap_or_else(|| "DEBUGINFOD_URLS unset".into())
                ),
            ),
        ],
    ));

    report.sections.push((
        "Kernel features".into(),
        vec![
            check(
                "BTF (/sys/kernel/btf/vmlinux)",
                yes_no(Path::new("/sys/kernel/btf/vmlinux").exists()),
                "eBPF type information",
            ),
            check("uprobes", by_config("UPROBES"), "malloc tracing on attach"),
            check(
                "PAGEMAP_SCAN ioctl",
                by_version(at_least(6, 7)),
                "fast page residency scans; judged by kernel version",
            ),
            check(
                "PROCMAP_QUERY ioctl",
                by_version(at_least(6, 11)),
                "VMA lookups and build-IDs; judged by kernel version",
            ),
            check(
                "soft-dirty bits",
                yes_no(crate::pagemap::soft_dirty_supported()),
                "write-heat overlay; a page memlive writes must read soft-dirty (none on arm64 so far)",
            ),
            check(
                "pages of 4 KiB",
                yes_no(crate::target::check_page_size().is_ok()),
                "memlive counts in them; it does not watch programs on kernels with larger pages",
            ),
            check(
                "idle page tracking",
                yes_no(Path::new("/sys/kernel/mm/page_idle").exists()),
                "access-heat overlay (root)",
            ),
            check("DAMON", yes_no(Path::new("/sys/kernel/mm/damon").exists()), "alternative access-heat engine"),
        ],
    ));

    if let Some(pid) = pid {
        let mut checks = Vec::new();
        match target::inspect(pid) {
            Ok(info) => {
                let mut cmdline = info.cmdline.clone();
                if cmdline.chars().count() > 100 {
                    cmdline = cmdline.chars().take(100).collect::<String>() + "…";
                }
                // The program's own text, which may hold escape sequences.
                let (name, cmdline) = (printable(&info.name), printable(&cmdline));
                checks.push(check("process", Status::Info, format!("{name} ({cmdline})")));
                checks.push(check("maps / threads readable", Status::Yes, "the address-space map works"));
                match target::can_read_memory(pid) {
                    Ok(()) => checks.push(check("memory contents readable", Status::Yes, "hex view works")),
                    Err(e) => checks.push(check(
                        "memory contents readable",
                        Status::No,
                        format!("{e}; needs root, or launching the program with `memlive run`"),
                    )),
                }
            }
            Err(e) => checks.push(check(
                "/proc/PID/maps readable",
                Status::No,
                printable_lines(&format!("{e:#}")).into_owned(),
            )),
        }
        report.sections.push((format!("Target {pid}"), checks));
    }
    report
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, (title, checks)) in self.sections.iter().enumerate() {
            if i > 0 {
                writeln!(f)?;
            }
            writeln!(f, "{title}")?;
            let width = checks.iter().map(|c| c.label.len()).max().unwrap_or(0);
            for c in checks {
                let mark = match c.status {
                    Status::Yes => "✓",
                    Status::No => "✗",
                    Status::Unknown => "?",
                    Status::Info => "·",
                };
                writeln!(f, "  {mark} {:<width$}  {}", c.label, c.detail)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_kernel_versions() {
        assert_eq!(kernel_version("7.0.0-44-generic"), Some((7, 0)));
        assert_eq!(kernel_version("6.11.2-arch1"), Some((6, 11)));
        assert_eq!(kernel_version("garbage"), None);
    }
}
