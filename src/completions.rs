//! Completion with the Tab key, in bash, zsh and fish.
//!
//! `memlive completions SHELL` prints a script for the shell. At each Tab the script asks
//! memlive what can stand at the cursor, and gives the answer to the shell.
//!
//! # What a script asks
//!
//! A script can be older than the memlive that it asks: a shell keeps the script that it
//! read when it started, and it can be saved in a file. So the scripts know no command and
//! no option, and what they ask and get keeps its meaning:
//!
//! - `memlive completions zsh -- WORD… TYPED`, and the same for fish: the words before the
//!   one at the cursor without their quotes, memlive itself among them, and then what is
//!   typed of that one, which can be nothing.
//! - `memlive completions bash -- LINE PART WORD…`: the command line up to the cursor, the
//!   end of it that bash is about to replace, and the words before the cursor as bash
//!   splits them.
//! - `--for-root` in front of the `--` if the command line begins with sudo: root may
//!   watch the processes of all users.
//!
//! # What it gets
//!
//! Each line of the answer has a kind and up to two more fields, with tabs between them:
//!
//! - `word`, a word that can stand at the cursor, and what it means. For bash it is what
//!   replaces PART. For zsh it is what follows the `=` if TYPED is like `--format=ht`.
//! - `files`, and an ending or nothing: the files that have this ending, or all files. The
//!   shell lists them as it does for any command, together with the directories.
//! - `directories`: these alone.
//! - `command`, and the number of a word, from 0: another command line begins at this word,
//!   which the shell completes as it always does.
//!
//! A script leaves out the lines of a kind that it does not know.
//!
//! # Names
//!
//! The name and the command line of a process are another program's words. No character
//! that a terminal acts on is printed, and a name that has one is not offered
//! ([`picker::names`]). bash gets its words quoted ([`bash`]); zsh and fish quote them.
//!
//! Tab starts no program but memlive, which reads `/proc`, writes no file and ends.

use std::ffi::OsString;
use std::io::{ErrorKind, Write as _};

use anyhow::{Context as _, Result};
use clap::builder::StyledStr;
use clap::{Args, Command, CommandFactory as _, ValueEnum};
use mlv_core::text::{is_unsafe, printable};
use mlv_core::units::format_size_short;
use mlv_tui::picker::{self, Named, Proc};

use place::{Kind, Place};

mod bash;
mod place;

/// Under `memlive completions --help`.
pub(super) const HOW: &str = "\
To turn it on, add the line for your shell to its settings, and open a new
terminal. If memlive is not installed, use its path in this line:
  bash, in ~/.bashrc:                   source <(memlive completions bash)
  zsh, at the end of ~/.zshrc:          source <(memlive completions zsh)
  fish, in ~/.config/fish/config.fish:  memlive completions fish | source";

#[derive(Args)]
pub(super) struct Asked {
    /// The shell that you use.
    #[arg(value_enum)]
    shell: Shell,
    /// The script's: the command line begins with sudo.
    #[arg(long, hide = true)]
    for_root: bool,
    /// The script's: the command line to complete.
    #[arg(last = true, hide = true)]
    line: Vec<OsString>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum Shell {
    Bash,
    Zsh,
    Fish,
}

impl Shell {
    /// The script that `memlive completions` prints for the shell.
    fn script(self) -> &'static str {
        match self {
            Shell::Bash => include_str!("completions/memlive.bash"),
            Shell::Zsh => include_str!("completions/memlive.zsh"),
            Shell::Fish => include_str!("completions/memlive.fish"),
        }
    }
}

/// Prints the script for a shell, or answers one.
pub(super) fn print(asked: &Asked) -> Result<()> {
    let line: Vec<String> = asked.line.iter().map(|word| word.to_string_lossy().into_owned()).collect();
    let text = match line.is_empty() {
        true => asked.shell.script().into(),
        false => answer(asked.shell, &line, asked.for_root).iter().map(Answer::line).collect::<String>(),
    };
    match std::io::stdout().write_all(text.as_bytes()) {
        // `memlive completions bash | head`, for example.
        Err(e) if e.kind() == ErrorKind::BrokenPipe => Ok(()),
        written => written.context("cannot print the completions"),
    }
}

/// A line of what a script gets.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Answer {
    Word { word: String, about: String },
    Files { ending: &'static str },
    Directories,
    Command { from: usize },
}

impl Answer {
    fn line(&self) -> String {
        match self {
            // Nothing here has a tab or a line break, which are unsafe characters too.
            Answer::Word { word, .. } if word.contains(is_unsafe) => String::new(),
            Answer::Word { word, about } => format!("word\t{word}\t{}\n", printable(about)),
            Answer::Files { ending } => format!("files\t{ending}\n"),
            Answer::Directories => "directories\n".into(),
            Answer::Command { from } => format!("command\t{from}\n"),
        }
    }
}

/// What can stand at the cursor of `line`, which is as the script of `shell` gives it.
fn answer(shell: Shell, line: &[String], for_root: bool) -> Vec<Answer> {
    let mut memlive = crate::cli::Cli::command();
    memlive.build();
    if shell != Shell::Bash {
        let Some((typed, before)) = line.split_last() else { return Vec::new() };
        return answers(shell, &memlive, before, typed, for_root);
    }
    let [line, part, words @ ..] = line else { return Vec::new() };
    let Some(split) = bash::Line::split(line, part) else {
        // bash itself knows what `$HOME/` is.
        return vec![Answer::Files { ending: "" }];
    };
    if split.names_a_file {
        return vec![Answer::Files { ending: "" }];
    }
    let answers = answers(shell, &memlive, &split.before, &split.typed.word, for_root);
    let for_bash = |answer| match answer {
        Answer::Word { word, about } => split.typed.completed(&word).map(|word| Answer::Word { word, about }),
        Answer::Command { from } => {
            Some(Answer::Command { from: bash::number_of_word(line, words, *split.starts.get(from)?) })
        }
        other => Some(other),
    };
    answers.into_iter().filter_map(for_bash).collect()
}

/// What can stand after `before` where `typed` is.
fn answers(shell: Shell, memlive: &Command, before: &[String], typed: &str, for_root: bool) -> Vec<Answer> {
    let word = |word: &str, about: Option<&StyledStr>| {
        let about = about.map(first_sentence).unwrap_or_default();
        Answer::Word { word: word.into(), about }
    };
    match place::at(memlive, before, typed) {
        None => Vec::new(),
        Some(Place::Command(command)) => {
            let commands = command.get_subcommands().filter(|command| !command.is_hide_set());
            commands.map(|command| word(command.get_name(), command.get_about())).collect()
        }
        Some(Place::Option(options)) => {
            let long = options.iter().filter_map(|o| Some(word(&format!("--{}", o.get_long()?), o.get_help())));
            // The short form is not listed, but it is right as it is.
            let short = options.iter().filter_map(|o| Some(word(&format!("-{}", o.get_short()?), o.get_help())));
            let is_typed = |answer: &Answer| matches!(answer, Answer::Word { word, .. } if word == typed);
            long.chain(short.filter(is_typed)).collect()
        }
        Some(Place::Program(from)) => vec![Answer::Command { from }],
        Some(Place::Value(arg, from)) => {
            let (start, typed) = typed.split_at(from);
            let values = match Kind::of(arg) {
                Kind::Fixed(values) => {
                    values.iter().filter(|v| !v.is_hide_set()).map(|v| word(v.get_name(), v.get_help())).collect()
                }
                Kind::Process { names } => processes(names, typed, for_root),
                Kind::Recording => vec![Answer::Files { ending: "mlvr" }],
                Kind::Directory => vec![Answer::Directories],
                Kind::File => vec![Answer::Files { ending: "" }],
                Kind::Unknown => Vec::new(),
            };
            // zsh takes `--format=` off by itself, but knows nothing of `-p12`.
            let start = if shell == Shell::Zsh && start.ends_with('=') { "" } else { start };
            let behind_start = |answer| match answer {
                Answer::Word { word, about } => Answer::Word { word: format!("{start}{word}"), about },
                other => other,
            };
            values.into_iter().map(behind_start).collect()
        }
    }
}

/// The first sentence of a help text.
fn first_sentence(help: &StyledStr) -> String {
    let help = help.to_string();
    let words: Vec<&str> = help.split_whitespace().collect();
    let ends = |word: &&str| word.ends_with('.');
    let end = words.iter().position(ends).map_or(words.len(), |last| last + 1);
    words[..end].join(" ").trim_end_matches('.').into()
}

/// The processes for a user who has typed `typed`, the largest first: their names if
/// `names` can be given, or their IDs, also once a digit is typed.
fn processes(names: bool, typed: &str, for_root: bool) -> Vec<Answer> {
    // SAFETY: geteuid has no preconditions.
    let uid = if for_root { 0 } else { unsafe { libc::geteuid() } };
    let processes = picker::processes(uid);
    if names && !place::is_number(typed) {
        let names = picker::names(&processes, typed);
        names.iter().map(|named| Answer::Word { word: named.name.into(), about: about_name(named) }).collect()
    } else {
        processes.iter().map(|p| Answer::Word { word: p.pid.to_string(), about: about(p) }).collect()
    }
}

/// The process that a name means, or the IDs of all that have it.
fn about_name(named: &Named) -> String {
    if let [process] = named.processes[..] {
        return format!("process {}, {}", process.pid, about(process));
    }
    let ids: Vec<String> = named.processes.iter().map(|p| p.pid.to_string()).collect();
    format!("{} processes: {}", ids.len(), ids.join(", "))
}

/// The memory of `process` in RAM, and its command line, which can be very long.
fn about(process: &Proc) -> String {
    const LONGEST: usize = 200;
    let mut command: String = printable(&process.command.chars().take(LONGEST).collect::<String>()).into_owned();
    if process.command.chars().nth(LONGEST).is_some() {
        command.push('…');
    }
    format!("{} in RAM: {command}", format_size_short(process.rss))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The answer to a script of `shell` that asks `question`.
    fn ask(shell: Shell, question: &[&str]) -> String {
        let question: Vec<String> = question.iter().map(|&word| word.into()).collect();
        answer(shell, &question, false).iter().map(Answer::line).collect()
    }

    /// The first field of each line of `answer`, and the second.
    fn fields(answer: &str) -> Vec<(&str, &str)> {
        let fields = |line| {
            let mut fields = str::split(line, '\t');
            (fields.next().unwrap_or_default(), fields.next().unwrap_or_default())
        };
        answer.lines().map(fields).collect()
    }

    /// Whatever is added to the command line is completed: each command, and each option of
    /// each command. In a list, all of them say what they are for.
    #[test]
    fn every_command_and_option_is_offered_and_explained() {
        let mut memlive = crate::cli::Cli::command();
        memlive.build();
        let commands = ask(Shell::Fish, &["memlive", ""]);
        for command in memlive.get_subcommands() {
            assert!(fields(&commands).contains(&("word", command.get_name())), "{commands}");
            let options = ask(Shell::Fish, &["memlive", command.get_name(), "-"]);
            for option in command.get_opts().filter(|option| !option.is_hide_set()) {
                let option = format!("--{}", option.get_long().unwrap());
                assert!(fields(&options).contains(&("word", &option)), "{option}: {options}");
            }
            for line in commands.lines().chain(options.lines()) {
                assert!(line.split('\t').nth(2).is_some_and(|about| about.len() > 5), "{line}");
            }
        }
    }

    /// Each shell gets of a value what it puts into its command line: zsh what follows the
    /// `=`, fish the word, and bash what is in the place of the part that it replaces.
    #[test]
    fn a_value_is_answered_as_the_shell_takes_it() {
        let html = |answer: String| fields(&answer).first().map(|&(kind, word)| format!("{kind} {word}")).unwrap();
        assert_eq!(html(ask(Shell::Zsh, &["memlive", "export", "--format", "ht"])), "word html");
        assert_eq!(html(ask(Shell::Zsh, &["memlive", "export", "--format=ht"])), "word html");
        assert_eq!(html(ask(Shell::Fish, &["memlive", "export", "--format=ht"])), "word --format=html");
        let bash = |line, part, words: &[&str]| html(ask(Shell::Bash, &[&[line, part], words].concat()));
        assert_eq!(bash("memlive export --format ht", "ht", &["memlive", "export", "--format"]), "word html");
        assert_eq!(bash("memlive export --format=ht", "ht", &["memlive", "export", "--format", "="]), "word html");
        // Where `=` is taken out of COMP_WORDBREAKS.
        assert_eq!(bash("memlive export --format=ht", "--format=ht", &["memlive", "export"]), "word --format=html");
    }

    #[test]
    fn files_and_programs_are_left_to_the_shell() {
        assert_eq!(ask(Shell::Zsh, &["memlive", "replay", "a.mlvr", ""]), "files\tmlvr\n");
        assert_eq!(ask(Shell::Zsh, &["memlive", "replay", "--site-skip", ""]), "");
        assert_eq!(ask(Shell::Zsh, &["memlive", "view", ""]), "files\t\n");
        // bash knows what these words are, and memlive does not.
        assert_eq!(ask(Shell::Bash, &["memlive replay $HOME/", "$HOME/", "memlive", "replay"]), "files\t\n");
        let words = ["memlive", "view", ">", "f"];
        assert_eq!(ask(Shell::Bash, &[&["memlive view >f", "f"], &words[..3]].concat()), "files\t\n");
        let words = ["memlive", "view", "--record", "=", "r.mlvr", "--", "ssh"];
        let question = [&["memlive view --record=r.mlvr -- ssh -", "-"], &words[..]].concat();
        assert_eq!(ask(Shell::Bash, &question), "command\t6\n");
        assert_eq!(ask(Shell::Fish, &["memlive", "view", "--record=r.mlvr", "--", "ssh", "-"]), "command\t4\n");
    }

    /// The command line of a process can hold anything, and be as long as a book.
    #[test]
    fn a_process_is_described_in_one_line_that_a_terminal_can_show() {
        let process = |pid, command: &str| Proc { pid, rss: 3 << 20, command: command.into(), ..Proc::default() };
        let hostile = process(12, "sh -c a\tb\nc\x1b[31m\u{202e}");
        let long = process(13, &"x".repeat(100_000));
        let one = |p| about_name(&Named { name: "sh", processes: vec![p] });
        for about in [about(&hostile), one(&hostile), about(&long), one(&long)] {
            assert!(!about.contains(is_unsafe) && about.chars().count() < 300, "{about}");
        }
        assert_eq!(about(&process(14, "sleep 9")), "3M in RAM: sleep 9");
        assert_eq!(one(&process(14, "sleep 9")), "process 14, 3M in RAM: sleep 9");
        let both = Named { name: "sh", processes: vec![&hostile, &long] };
        assert_eq!(about_name(&both), "2 processes: 12, 13");
        // A word that would break the line is left out.
        assert_eq!(Answer::Word { word: "a\nb".into(), about: String::new() }.line(), "");
    }

    #[test]
    fn the_first_sentence_of_a_help_text_describes_a_word() {
        let of = |help: &str| first_sentence(&help.to_string().into());
        assert_eq!(of("Watch a process.\n\nMore of it."), "Watch a process");
        assert_eq!(of("Only read /proc: works without\nroot. More."), "Only read /proc: works without root");
        assert_eq!(of("A report (.html)."), "A report (.html)");
        assert_eq!(of("Print help"), "Print help");
    }
}
