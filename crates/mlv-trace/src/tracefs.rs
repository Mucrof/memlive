//! Field offsets of kernel tracepoints, read from their format description
//! in tracefs (`/sys/kernel/tracing/events/<category>/<name>/format`).

use std::fs;

const ROOTS: [&str; 2] = ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"];

/// The text of a tracepoint's format description.
pub fn format(category: &str, name: &str) -> Option<String> {
    ROOTS.iter().find_map(|root| fs::read_to_string(format!("{root}/events/{category}/{name}/format")).ok())
}

/// Whether the tracepoint exists on this kernel.
pub fn exists(category: &str, name: &str) -> bool {
    format(category, name).is_some()
}

/// The number perf knows the tracepoint by, given its format text.
pub fn id_in(format: &str) -> Option<u64> {
    format.lines().find_map(|line| line.strip_prefix("ID:")?.trim().parse().ok())
}

/// Offset of `field` in the record of a tracepoint, given its format text.
/// Lines look like `field:pid_t pid; offset:8; size:4; signed:1;` (with
/// tabs between the parts), and
/// arrays like `field:char comm[16];`.
pub fn offset_in(format: &str, field: &str) -> Option<u32> {
    format.lines().find_map(|line| {
        let decl = line.trim().strip_prefix("field:")?.split(';').next()?;
        let name = decl.rsplit([' ', '*']).next()?;
        let name = name.split('[').next()?;
        if name != field {
            return None;
        }
        let off = line.split("offset:").nth(1)?.split(';').next()?;
        off.trim().parse().ok()
    })
}

pub fn offset(category: &str, name: &str, field: &str) -> Option<u32> {
    offset_in(&format(category, name)?, field)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offsets_are_read_from_format_lines() {
        let text = "name: task_newtask\nID: 161\nformat:\n\tfield:unsigned short common_type;\toffset:0;\tsize:2;\tsigned:0;\n\
                    \tfield:pid_t pid;\toffset:8;\tsize:4;\tsigned:1;\n\tfield:char comm[16];\toffset:12;\tsize:16;\tsigned:0;\n\
                    \tfield:u64 clone_flags;\toffset:32;\tsize:8;\tsigned:0;\n\tfield:struct clone_args * uargs;\toffset:16;\n";
        assert_eq!(id_in(text), Some(161));
        assert_eq!(offset_in(text, "pid"), Some(8));
        assert_eq!(offset_in(text, "comm"), Some(12));
        assert_eq!(offset_in(text, "clone_flags"), Some(32));
        assert_eq!(offset_in(text, "uargs"), Some(16));
        assert_eq!(offset_in(text, "group_dead"), None);
    }
}
