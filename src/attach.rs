//! Which process `memlive attach` watches: the one with an ID, the one that a name means,
//! or the one that the user picks from a list.

use std::str::FromStr;

use anyhow::{Result, bail};
use mlv_core::text::printable;
use mlv_core::units::format_size_short;
use mlv_tui::picker::{self, ByName, Has, Proc};

use crate::as_root::as_root;
use crate::full_command::quoted;
use crate::{RECORD, needs_terminal};

/// What `attach` is given in place of a list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Given {
    Id(u32),
    Name(String),
}

impl FromStr for Given {
    type Err = &'static str;

    /// A number is always an ID, also if a program has it as its name.
    fn from_str(text: &str) -> Result<Given, &'static str> {
        match text.parse() {
            Ok(pid) => Ok(Given::Id(pid)),
            Err(_) if text.trim().is_empty() => Err("give the ID or the name of a process"),
            Err(_) if text.bytes().all(|b| b.is_ascii_digit()) => Err("no process has such a large ID"),
            Err(_) => Ok(Given::Name(text.into())),
        }
    }
}

/// The process to watch; `None` if the user left the list without picking one. Without a
/// terminal it is an error, which lists the processes if a name means several.
pub(super) fn process(given: Option<Given>) -> Result<Option<u32>> {
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    match given {
        Some(Given::Id(pid)) => needs_terminal(RECORD).map(|()| Some(pid)),
        Some(Given::Name(name)) => named(&name, uid),
        None => {
            needs_terminal(RECORD)?;
            picker::pick(uid, None)
        }
    }
}

/// The process that `name` means (see [`picker::find`]). The user picks it if there are
/// several, or if the name is only a part of its command line: a process that has it by
/// chance is not watched at once.
fn named(name: &str, uid: u32) -> Result<Option<u32>> {
    let (by, found) = picker::find(name, uid);
    match &found[..] {
        [] => bail!("{}", nothing("attach", name, uid)),
        [process] if by.has != Has::Part => {
            needs_terminal(RECORD)?;
            say!("watching process {} ({})", process.pid, printable(&process.command));
            Ok(Some(process.pid))
        }
        _ if mlv_tui::check_terminal().is_ok() => picker::pick(uid, Some(by)),
        found => bail!("{}", choice("attach", &by, found)),
    }
}

/// The process that `name` means for `memlive COMMAND NAME`, a command without a list to
/// pick from. An error if the user has to choose.
pub(super) fn only_one(command: &str, name: &str) -> Result<u32> {
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    let (by, found) = picker::find(name, uid);
    match &found[..] {
        [] => bail!("{}", nothing(command, name, uid)),
        [process] if by.has != Has::Part => Ok(process.pid),
        found => bail!("{}", choice(command, &by, found)),
    }
}

/// What to say when no process is meant.
fn nothing(command: &str, name: &str, uid: u32) -> String {
    let word = quoted(name.as_ref());
    let (name, word) = (printable(name), printable(&word));
    match uid {
        0 => format!("no process has the name {name}, and no command line contains it"),
        _ => format!(
            "none of your processes has the name {name}, and none of their command lines contains it. To look for it \
             among the processes of all users, run: {}",
            as_root(&format!("{command} {word}"))
        ),
    }
}

/// What to say when the user has to choose and there is no terminal for that.
fn choice(command: &str, by: &ByName, found: &[Proc]) -> String {
    const LONGEST: usize = 100;
    let name = printable(&by.name);
    let first = found[0].pid;
    let mut text = match (found.len(), by.has) {
        (1, _) => format!(
            "no process has the name {name}, but the command line of one contains it. If you mean this process, run: \
             memlive {command} {first}"
        ),
        (n, has) => {
            let have = match has {
                Has::Program => format!("have the name {name}"),
                Has::Argument | Has::Part => format!("have {name} in their command line"),
            };
            format!(
                "{n} processes {have}. Choose one of them by its process ID, for example: memlive {command} {first}"
            )
        }
    };
    text += &format!("\n{:>9} {:>8}  command", "pid", "RSS");
    for p in found {
        let mut line: String = printable(&p.command).chars().take(LONGEST + 1).collect();
        if line.chars().count() > LONGEST {
            line.pop();
            line.push('…');
        }
        text += &format!("\n{:>9} {:>8}  {line}", p.pid, format_size_short(p.rss));
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_number_is_an_id_and_anything_else_a_name() {
        let given = |text: &str| text.parse::<Given>();
        assert_eq!(given("1234"), Ok(Given::Id(1234)));
        for name in ["firefox", "server.py", "7zip", "12.5", "my server"] {
            assert_eq!(given(name), Ok(Given::Name(name.into())));
        }
        assert_eq!(given("99999999999"), Err("no process has such a large ID"));
        assert!(given("").is_err() && given(" ").is_err(), "every command line contains it");
    }

    /// The processes of others take root, so the whole command is there for the shell to
    /// take as it is. Root has seen them all.
    #[test]
    fn without_a_match_the_command_as_root_is_named() {
        let said = nothing("show", "my server", 1000);
        assert!(said.contains(" run: sudo ") && said.ends_with(" show 'my server'"), "{said}");
        assert!(!nothing("show", "my server", 0).contains("sudo"));
    }

    /// The list for somebody without a terminal has a line for each process, whatever is
    /// in its command line.
    #[test]
    fn a_choice_has_a_line_for_each_process() {
        let of = |pid, command: String| Proc { pid, rss: 3 << 19, command, ..Proc::default() };
        let mut by = ByName::default();
        by.name = "sh".into();
        let found = [of(12, "sh -c echo\n\u{1b}[2J".into()), of(4194304, "y".repeat(5000))];
        let text = choice("attach", &by, &found);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines[0],
            "2 processes have the name sh. Choose one of them by its process ID, for example: memlive attach 12"
        );
        assert_eq!(lines[1], "      pid      RSS  command");
        assert_eq!(lines[2], "       12     1.5M  sh -c echo\\u{a}\\u{1b}[2J");
        assert_eq!(lines[3], format!("  4194304     1.5M  {}…", "y".repeat(100)));
        assert_eq!(lines.len(), 4);
        by.has = Has::Part;
        let text = choice("show", &by, &found[..1]);
        assert_eq!(
            text.lines().next(),
            Some(
                "no process has the name sh, but the command line of one contains it. If you mean this process, run: \
                 memlive show 12"
            )
        );
        assert_eq!(text.lines().count(), 3);
    }
}
