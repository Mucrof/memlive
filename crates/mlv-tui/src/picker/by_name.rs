//! The processes that a name means: `memlive attach NAME`.
//!
//! The program's name counts first: the one that the kernel has for the process, or
//! that of the program's file. If no process has the name, an argument that is the name
//! counts: `server.py` is one when Python runs it. If there is none either, a part of a
//! command line is enough. It can be there by chance, though, as a word in a script that
//! a shell runs, so memlive does not watch such a process before the user has said so.
//!
//! memlive never means itself, nor another memlive, nor the sudo or the shell that
//! started one: these have memlive's arguments in their command lines, the name among
//! them.

use std::cmp::Reverse;

use super::{Proc, counted, read_processes};

/// How many bytes of a program's name the kernel keeps.
const KEPT: usize = 15;

/// Where processes have a name.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Has {
    /// It is the name of the program, or of the program's file.
    #[default]
    Program,
    /// An argument is the name, or the path of a file that has it.
    Argument,
    /// It is a part of the command line.
    Part,
}

/// Processes by a name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ByName {
    pub name: String,
    /// The first of the places where any process had the name when it was looked for.
    /// It stays, so that a list of programs with the name does not go on to other
    /// processes when the last of them ends.
    pub has: Has,
    /// This memlive with its arguments, as sudo's command line has them.
    own: String,
}

/// Those that `name` means among the processes that `uid` may watch (every one for
/// root), the largest first.
pub fn find(name: &str, uid: u32) -> (ByName, Vec<Proc>) {
    let procs = read_processes(uid, std::process::id());
    let own: Vec<String> = std::env::args_os().map(|a| a.to_string_lossy().into_owned()).collect();
    let by = ByName::first(name, with_arguments(&own.join(" ")), &procs);
    let mut found: Vec<Proc> = by.among(&procs).into_iter().cloned().collect();
    found.sort_by_key(|p| (Reverse(p.rss), p.pid));
    (by, found)
}

impl ByName {
    /// `name` where any of `procs` has it first.
    fn first(name: &str, own: String, procs: &[Proc]) -> ByName {
        let mut by = ByName { name: name.into(), has: Has::Program, own };
        for has in [Has::Program, Has::Argument, Has::Part] {
            by.has = has;
            if !by.among(procs).is_empty() {
                break;
            }
        }
        by
    }

    /// Those of `procs` that are meant.
    pub(super) fn among<'a>(&self, procs: &'a [Proc]) -> Vec<&'a Proc> {
        let (memlives, others): (Vec<&Proc>, Vec<&Proc>) = procs.iter().partition(|p| is_memlive(p));
        let memlives: Vec<String> = memlives.iter().map(|p| with_arguments(&p.command)).collect();
        let starts_memlive = |p: &Proc| {
            let mut started = memlives.iter().chain([&self.own]).filter(|m| m.contains(' '));
            started.any(|memlive| p.command.contains(memlive.as_str()))
        };
        let has_the_name = |p: &Proc| match self.has {
            Has::Program => is_named(p, &self.name),
            Has::Argument => p.args.iter().any(|arg| is_or_leads_to(arg, &self.name)),
            Has::Part => p.command.contains(&self.name),
        };
        others.into_iter().filter(|p| has_the_name(p) && !starts_memlive(p)).collect()
    }

    /// What the list says once it is empty.
    pub(super) fn gone(&self) -> String {
        match self.has {
            Has::Program => format!("No process has the name {} any more", self.name),
            Has::Argument | Has::Part => format!("No process has {} in its command line any more", self.name),
        }
    }

    /// What the list says that it shows, when it shows `n` processes.
    pub(super) fn count(&self, n: usize) -> String {
        let processes = counted(n);
        match self.has {
            Has::Program => format!("{processes} named {}", self.name),
            Has::Argument | Has::Part => format!("{processes} with {} in the command line", self.name),
        }
    }
}

/// Whether the program of `p` has the name, or its file. The kernel cuts long names: a
/// script's file is its interpreter's, and only the command line then has all of it.
fn is_named(p: &Proc, name: &str) -> bool {
    let cut = || kept_of_name(p).is_some_and(|kept| name.starts_with(kept) && p.command.contains(name));
    p.name == name || p.file == name || cut()
}

/// What the kernel kept of the name of `p`, if that can be longer. A letter that it cut in two
/// is left out.
fn kept_of_name(p: &Proc) -> Option<&str> {
    match p.name.strip_suffix(char::REPLACEMENT_CHARACTER) {
        // At most three bytes of a letter are there.
        Some(kept) if (KEPT - 3..KEPT).contains(&kept.len()) => Some(kept),
        _ => (p.name.len() == KEPT).then_some(&p.name),
    }
}

/// Whether `arg` is `name`, or a path that ends with it.
fn is_or_leads_to(arg: &str, name: &str) -> bool {
    arg.strip_suffix(name).is_some_and(|path| path.is_empty() || path.ends_with('/'))
}

/// Whether `p` is memlive, or a shell that memlive runs for itself. The command line of
/// that one begins with memlive's name.
fn is_memlive(p: &Proc) -> bool {
    let named = |name: &str| name == "memlive";
    named(&p.name) || named(&p.file) || with_arguments(&p.command).split(' ').next().is_some_and(named)
}

/// The command line `command` from the name of the program's file on. A program that
/// starts it may have another path for it.
fn with_arguments(command: &str) -> String {
    let program = command.split(' ').next().unwrap_or_default();
    command[program.rfind('/').map_or(0, |slash| slash + 1)..].into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn process(pid: u32, name: &str, file: &str, args: &[&str]) -> Proc {
        let args: Vec<String> = args.iter().map(|&arg| arg.into()).collect();
        let (name, file, command) = (name.into(), file.into(), args.join(" "));
        Proc { pid, start: 1, uid: 1000, rss: 1 << 20, threads: 1, name, file, command, args }
    }

    /// The pids that `name` means among `procs`, and where these have it.
    fn meant(name: &str, procs: &[Proc]) -> (Vec<u32>, Has) {
        let own = with_arguments(&format!("/usr/local/bin/memlive attach {name}"));
        let by = ByName::first(name, own, procs);
        (by.among(procs).iter().map(|p| p.pid).collect(), by.has)
    }

    /// A program is found by its name or that of its file, whole. If no program has the
    /// name, a whole argument counts, and only then a part of a command line.
    #[test]
    fn a_programs_name_counts_first_and_a_part_of_a_command_line_last() {
        let procs = [
            process(10, "firefox", "firefox-bin", &["/usr/lib/firefox/firefox-bin"]),
            process(11, "Web Content", "firefox-bin", &["/usr/lib/firefox/firefox-bin", "-contentproc"]),
            process(12, "vim", "vim.basic", &["vim", "firefox.txt"]),
            process(13, "python3", "python3.14", &["python3", "-u", "server.py"]),
            process(14, "python3", "python3.14", &["python3", "/srv/app/server.py", "--port=80"]),
            process(15, "bash", "bash", &["bash", "-c", "sleep 9; python3 server.py; ./nightly 5"]),
        ];
        assert_eq!(meant("firefox", &procs), (vec![10], Has::Program));
        assert_eq!(meant("firefox-bin", &procs), (vec![10, 11], Has::Program));
        assert_eq!(meant("bash", &procs), (vec![15], Has::Program));
        assert_eq!(meant("server.py", &procs), (vec![13, 14], Has::Argument));
        assert_eq!(meant("app/server.py", &procs), (vec![14], Has::Argument));
        assert_eq!(meant("firefox.txt", &procs), (vec![12], Has::Argument));
        assert_eq!(meant("fire", &procs), (vec![10, 11, 12], Has::Part));
        assert_eq!(meant("erver.py", &procs), (vec![13, 14, 15], Has::Part));
        assert_eq!(meant("nightly", &procs), (vec![15], Has::Part));
        assert!(meant("chrome", &procs).0.is_empty());
    }

    /// The kernel cuts a program's name after 15 bytes, also in the middle of a letter. Another
    /// program can have the same start.
    #[test]
    fn a_name_that_the_kernel_cut_is_the_whole_name() {
        let procs = [
            process(20, "collect-metrics", "bash", &["/bin/bash", "./collect-metrics-daily.sh"]),
            process(21, "collect-metrics", "bash", &["/bin/bash", "./collect-metrics-hourly.sh"]),
            process(22, "nano", "nano", &["nano", "collect-metrics-daily.sh"]),
            process(23, "przeglądarka-\u{fffd}", "bash", &["/bin/bash", "./przeglądarka-żółta"]),
            process(24, "\u{fffd}", "bash", &["/bin/bash", "./przeglądarka-żółta"]),
        ];
        assert_eq!(meant("przeglądarka-żółta", &procs), (vec![23], Has::Program));
        assert_eq!(meant("collect-metrics-daily.sh", &procs), (vec![20], Has::Program));
        assert_eq!(meant("collect-metrics", &procs), (vec![20, 21], Has::Program));
    }

    /// No memlive is meant, nor what started one: the name is among memlive's arguments.
    #[test]
    fn memlive_and_what_starts_it_are_not_meant() {
        let procs = [
            process(30, "sudo", "sudo", &["sudo", "memlive", "attach", "server.py"]),
            process(31, "bash", "bash", &["bash", "-c", "/usr/local/bin/memlive attach server.py; echo done"]),
            process(32, "sudo", "sudo", &["sudo", "/home/me/memlive", "run", "--", "python3", "server.py"]),
            process(33, "memlive", "memlive", &["/home/me/memlive", "run", "--", "python3", "server.py"]),
            process(34, "python3", "python3.14", &["python3", "server.py"]),
        ];
        assert_eq!(meant("server.py", &procs), (vec![34], Has::Argument));
        for (name, procs) in [("server.py", &procs[..4]), ("memlive", &procs[2..]), ("sudo", &procs[2..])] {
            assert!(meant(name, procs).0.is_empty(), "{name}");
        }
        let helper =
            [process(35, "sh", "dash", &["memlive", "-c", "read -r _ # keeps the files of memlive's agent open"])];
        assert!(meant("sh", &helper).0.is_empty() && meant("read", &helper).0.is_empty());
        // One without arguments, which is about to print its help, hides nothing.
        let procs =
            [process(40, "memlive", "memlive", &["memlive"]), process(41, "vim", "vim", &["vim", "memlive/notes"])];
        assert_eq!(meant("notes", &procs), (vec![41], Has::Argument));
    }
}
