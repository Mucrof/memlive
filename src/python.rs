//! Python's small objects.
//!
//! Python keeps objects of up to 512 bytes in memory that it manages itself, so malloc,
//! and memlive with it, does not see them. If the variable `PYTHONMALLOC` is `malloc` as
//! it starts, it asks malloc for every object. `--python-objects` sets that for the
//! program, and somebody may have set it themselves. What a session says of its data then
//! tells which of the two it is ([`ALL_OBJECTS`]).

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::process::Command;

use mlv_core::python::{ALL_OBJECTS, is_free_threaded};

const VARIABLE: &str = "PYTHONMALLOC";

/// Whether Python asks malloc for every object with `value` in the variable.
fn is_malloc(value: &[u8]) -> bool {
    matches!(value, b"malloc" | b"malloc_debug")
}

/// Has the programs of Python that `cmd` starts ask malloc for every object. Or says why
/// that changes nothing for the program itself, whose file is at `path`.
pub(super) fn show_objects(cmd: &mut Command, path: &Path) -> Result<(), &'static str> {
    // `python3` can be a link to it.
    let file = std::fs::canonicalize(path).unwrap_or_else(|_| path.into());
    if is_free_threaded(&file.to_string_lossy()) {
        return Err(
            "--python-objects changes nothing here, because a free-threaded Python manages the memory of all its \
             objects itself",
        );
    }
    cmd.env(VARIABLE, "malloc");
    if !shows_objects(cmd) {
        return Err(
            "--python-objects changes nothing here, because Python ignores the setting for it when it is started \
             with -I or -E",
        );
    }
    Ok(())
}

/// Whether `command`, a program and its arguments, is a Python that ignores its variables,
/// as `python3 -I script.py` does.
fn ignores_variables<'a>(mut command: impl Iterator<Item = &'a [u8]>) -> bool {
    let program = command.next().and_then(|path| path.rsplit(|&b| b == b'/').next());
    if !program.is_some_and(|name| name.starts_with(b"python")) {
        return false;
    }
    while let Some(options) = command.next().and_then(|word| word.strip_prefix(b"-")) {
        // Options of one letter can stand in one word.
        for (i, option) in options.iter().enumerate() {
            match option {
                b'I' | b'E' => return true,
                // The program follows.
                b'c' | b'm' => return false,
                // A value follows, in this word or the next.
                b'W' | b'X' => {
                    if i + 1 == options.len() {
                        command.next();
                    }
                    break;
                }
                // A long option.
                b'-' => break,
                _ => {}
            }
        }
    }
    false
}

/// Whether the programs of Python that `cmd` starts do that.
pub(super) fn shows_objects(cmd: &Command) -> bool {
    let set = cmd.get_envs().find(|(name, _)| *name == VARIABLE);
    let value = match set {
        Some((_, value)) => value.map(OsStr::to_os_string),
        None => std::env::var_os(VARIABLE),
    };
    let words = std::iter::once(cmd.get_program()).chain(cmd.get_args());
    value.is_some_and(|value| is_malloc(value.as_bytes())) && !ignores_variables(words.map(OsStr::as_bytes))
}

/// Whether process `pid` does that, as far as it can be told: the variables that a
/// program was started with can be read by its user and by root.
pub(super) fn has_objects(pid: u32) -> bool {
    let started_with = |what: &str| std::fs::read(format!("/proc/{pid}/{what}")).unwrap_or_default();
    let (variables, command) = (started_with("environ"), started_with("cmdline"));
    let variables = variables.split(|&b| b == 0);
    let mut values = variables.filter_map(|v| v.strip_prefix(VARIABLE.as_bytes())?.strip_prefix(b"="));
    values.next().is_some_and(is_malloc) && !ignores_variables(command.split(|&b| b == 0))
}

/// What the agent traces, `what` in "agent (what)", with Python's objects if
/// `all_objects`.
pub(super) fn traces(what: &str, all_objects: bool) -> String {
    if all_objects { format!("agent ({what}, {ALL_OBJECTS})") } else { format!("agent ({what})") }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_shows_its_objects_if_the_variable_says_so() {
        let mut cmd = Command::new("python3");
        cmd.env(VARIABLE, "pymalloc");
        assert!(!shows_objects(&cmd));
        assert!(show_objects(&mut cmd, Path::new("/usr/bin/python3.14t")).is_err() && !shows_objects(&cmd));
        assert!(show_objects(&mut cmd, Path::new("/usr/bin/python3")).is_ok() && shows_objects(&cmd));
        cmd.env(VARIABLE, OsStr::new("malloc_debug"));
        assert!(shows_objects(&cmd));
        cmd.env_remove(VARIABLE);
        assert!(!shows_objects(&cmd));
    }

    #[test]
    fn python_can_be_told_to_ignore_its_variables() {
        let ignores = |command: &str| ignores_variables(command.split(' ').map(str::as_bytes));
        for command in ["python3 -I a.py", "/usr/bin/python3.14 -sEm a", "python3 -X dev -Werror -W ignore -I a.py"] {
            assert!(ignores(command), "{command}");
        }
        for command in ["python3 a.py -I", "python3 -c -I", "python3 -bm E -I", "python3 -XI a.py", "cat -E a.py"] {
            assert!(!ignores(command), "{command}");
        }
        let mut cmd = Command::new("python3");
        assert!(show_objects(cmd.args(["-I", "a.py"]), Path::new("/usr/bin/python3")).is_err());
        assert!(!shows_objects(&cmd));
    }

    #[test]
    fn what_the_agent_traces_says_whether_python_objects_are_in_it() {
        assert_eq!(traces("malloc, mmap", false), "agent (malloc, mmap)");
        assert_eq!(traces("malloc, mmap", true), "agent (malloc, mmap, all Python objects)");
    }
}
