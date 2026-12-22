//! How much more memory a process can have.
//!
//! memlive takes memory of the program that it traces, for the agent's records.
//! Where memory is short, memlive takes less. A program that runs into a limit
//! fails, or the kernel kills it.

use std::fs;
use std::path::Path;

/// How many more bytes process `pid` can have: the least of what the machine has
/// free, what each of its control groups leaves it, and what its limit on
/// addresses does (`ulimit -v`).
pub fn room(pid: u32) -> u64 {
    let groups = fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap_or_default();
    [addresses(pid), machine(), group(Path::new("/sys/fs/cgroup"), &groups)]
        .into_iter()
        .flatten()
        .min()
        .unwrap_or(u64::MAX)
}

/// What the limit on the addresses of process `pid` leaves it. None without one.
fn addresses(pid: u32) -> Option<u64> {
    // SAFETY: rlimit is plain data, which prlimit fills.
    let mut limit: libc::rlimit = unsafe { std::mem::zeroed() };
    // SAFETY: a valid out-pointer, and no limit to set.
    if unsafe { libc::prlimit(pid as i32, libc::RLIMIT_AS, std::ptr::null(), &mut limit) } != 0
        || limit.rlim_cur == libc::RLIM_INFINITY
    {
        return None;
    }
    // Its size in pages comes first.
    let statm = fs::read_to_string(format!("/proc/{pid}/statm")).ok()?;
    let pages: u64 = statm.split_whitespace().next()?.parse().ok()?;
    Some(limit.rlim_cur.saturating_sub(pages * mlv_core::pages::PAGE_SIZE))
}

/// What the machine has free, or can free at once.
fn machine() -> Option<u64> {
    let info = fs::read_to_string("/proc/meminfo").ok()?;
    let kib = info.lines().find_map(|l| l.strip_prefix("MemAvailable:"))?.trim().strip_suffix("kB")?;
    Some(kib.trim().parse::<u64>().ok()? * 1024)
}

/// What the control groups in `groups` leave a process that is in them, as its
/// `/proc/<pid>/cgroup` lists them. The hierarchies are below `root`. None if no
/// group has a limit.
fn group(root: &Path, groups: &str) -> Option<u64> {
    let of = |line: &str| {
        let mut fields = line.splitn(3, ':');
        let (_, controllers, path) = (fields.next()?, fields.next()?, fields.next()?);
        let path = path.trim_start_matches('/');
        // The unified hierarchy, which can lie beside the others, and the one
        // before it, where memory has a hierarchy of its own.
        let hierarchies: &[(&str, &Files)] = match controllers {
            "" => &[("", &UNIFIED), ("unified", &UNIFIED)],
            c if c.split(',').any(|c| c == "memory") => &[("memory", &LEGACY)],
            _ => return None,
        };
        let left = hierarchies.iter().filter_map(|&(name, files)| {
            let top = root.join(name);
            // Each group up to the top can have a limit.
            let of = top.join(path);
            of.ancestors().take_while(|d| d.starts_with(&top)).filter_map(|d| files.left(d)).min()
        });
        left.min()
    };
    groups.lines().filter_map(of).min()
}

/// The files of a control group that tell of its memory.
struct Files {
    /// The limits. Above the first, a program is slowed down until it stands
    /// still.
    limits: &'static [&'static str],
    used: &'static str,
    /// What counts the pages of files in `memory.stat`: they can go. Those of
    /// shared memory are not among them.
    files: [&'static str; 2],
}

const UNIFIED: Files =
    Files { limits: &["memory.high", "memory.max"], used: "memory.current", files: ["active_file", "inactive_file"] };
const LEGACY: Files = Files {
    limits: &["memory.limit_in_bytes"],
    used: "memory.usage_in_bytes",
    files: ["total_active_file", "total_inactive_file"],
};

impl Files {
    /// What the group in `dir` leaves to its processes.
    fn left(&self, dir: &Path) -> Option<u64> {
        let read = |file: &str| fs::read_to_string(dir.join(file)).ok();
        let number = |file: &&str| read(file)?.trim().parse::<u64>().ok();
        // "max" where there is no limit.
        let limit = self.limits.iter().filter_map(number).min()?;
        let used = number(&self.used)?;
        let stat = read("memory.stat").unwrap_or_default();
        let files: u64 = stat
            .lines()
            .filter_map(|l| l.split_once(' '))
            .filter(|(name, _)| self.files.contains(name))
            .filter_map(|(_, bytes)| bytes.trim().parse::<u64>().ok())
            .sum();
        Some(limit.saturating_sub(used.saturating_sub(files)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The files of control groups, below a directory of the test's own.
    fn with_groups(name: &str, files: &[(&str, &str)], test: impl FnOnce(&Path)) {
        let root = std::env::temp_dir().join(format!("mlv-limits-{name}-{}", std::process::id()));
        for (path, text) in files {
            let path = root.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }
        test(&root);
        fs::remove_dir_all(&root).unwrap();
    }

    /// A container's limit holds for a program in a group further down, which
    /// says that it has none. Pages of files count as free, and shared memory,
    /// the agent's rings among it, does not.
    #[test]
    fn a_limit_of_a_group_above_holds() {
        let files = [
            ("box/memory.max", "104857600\n"),
            ("box/memory.high", "max\n"),
            ("box/memory.current", "73400320\n"),
            (
                "box/memory.stat",
                "anon 10\nfile 62914560\nshmem 41943040\nactive_file 4194304\ninactive_file 16777216\n",
            ),
            ("box/app/memory.max", "max\n"),
            ("box/app/memory.current", "4096\n"),
        ];
        with_groups("unified", &files, |root| {
            assert_eq!(group(root, "0::/box/app\n"), Some((100 - 70 + 20) << 20));
            assert_eq!(group(root, "0::/\n"), None, "the top has no limit");
            assert_eq!(group(root, "0::/../elsewhere\n"), None, "a group out of sight");
        });
    }

    #[test]
    fn the_hierarchy_of_its_own_that_memory_had_before() {
        let files = [
            ("memory/box/memory.limit_in_bytes", "1048576\n"),
            ("memory/box/memory.usage_in_bytes", "1000000\n"),
            ("memory/box/memory.stat", "inactive_file 7\ntotal_inactive_file 1000\n"),
        ];
        with_groups("legacy", &files, |root| {
            let groups = "5:cpu,cpuacct:/box\n4:memory:/box\n1:name=systemd:/box\n0::/box\n";
            assert_eq!(group(root, groups), Some(1048576 - 999_000));
        });
    }

    #[test]
    fn a_process_has_some_room() {
        let room = room(std::process::id());
        assert!(room > 0 && room < 1 << 50, "{room}");
    }
}
