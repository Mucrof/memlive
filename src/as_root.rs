//! The command that runs memlive as root, as memlive names it to the user.

use std::path::{Path, PathBuf};

use crate::full_command::quoted;

/// Where sudo looks for programs, in its order, as the distributions set it up. The user's
/// own PATH does not count.
const OF_THE_SYSTEM: [&str; 4] = ["/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin"];

/// The command that runs `memlive ARGS` as root, for a shell to take as it is. It has the
/// path of this memlive if sudo would not find it by its name.
pub(super) fn as_root(args: &str) -> String {
    let own = std::env::current_exe().ok();
    let by_name = OF_THE_SYSTEM.iter().map(|dir| Path::new(dir).join("memlive")).find(|path| path.exists());
    named(own.as_deref(), by_name, args)
}

/// As [`as_root`], for the program `own`, where sudo finds `by_name`.
fn named(own: Option<&Path>, by_name: Option<PathBuf>, args: &str) -> String {
    let is_found = || by_name.and_then(|path| path.canonicalize().ok()).as_deref() == own;
    match own {
        Some(own) if !is_found() => format!("sudo {} {args}", quoted(own.as_os_str())),
        _ => format!("sudo memlive {args}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// sudo finds a memlive that is installed for all users. One in the home directory it
    /// does not, nor one of two versions that is not the installed one.
    #[test]
    fn the_command_has_the_path_that_sudo_needs() {
        let own = std::env::current_exe().unwrap().canonicalize().unwrap();
        let other = Path::new("/home/me/my tools/memlive");
        assert_eq!(named(Some(&own), Some(own.clone()), "ram"), "sudo memlive ram");
        assert_eq!(named(Some(other), None, "ram"), "sudo '/home/me/my tools/memlive' ram");
        assert_eq!(named(Some(other), Some(own), "ram"), "sudo '/home/me/my tools/memlive' ram");
        assert_eq!(named(None, None, "attach 12"), "sudo memlive attach 12");
    }
}
