//! What can stand at the cursor in a command line of memlive's.
//!
//! The commands, their options and arguments all come from clap's description of the
//! command line ([`crate::cli::Cli`]). So a new one is completed as soon as it is there.
//!
//! # What completes a value
//!
//! The name that the help has for a value also says what completes it ([`Kind::of`]):
//!
//! - `PID`: the number of a process;
//! - `PID|NAME`: the number or the name of a process;
//! - `RECORDING`: a recording;
//! - `DIR`: a directory.
//!
//! A value with a fixed set of words has those. An argument that takes the rest of the
//! line is a program to start, with its own arguments. Of the other values, those that are
//! paths are any files, and nothing is known of the rest.

use clap::builder::PossibleValue;
use clap::{Arg, ArgAction, Command, ValueHint};

/// What can stand at the cursor.
#[derive(Debug)]
pub(super) enum Place<'a> {
    /// One of the commands of this one.
    Command(&'a Command),
    /// One of these options.
    Option(Vec<&'a Arg>),
    /// A value of this option or argument. It begins at this byte of the typed word: after
    /// the `=` of `--format=html`, or at the start.
    Value(&'a Arg, usize),
    /// A word of another command line, which begins at the word with this number: a program
    /// to start, and what it is given.
    Program(usize),
}

/// What can stand in a command line of `memlive` after the words `before`, memlive itself
/// among them, where `typed` is there already. None if nothing can.
pub(super) fn at<'a>(memlive: &'a Command, before: &[String], typed: &str) -> Option<Place<'a>> {
    let mut command = memlive;
    let mut given: Vec<&Arg> = Vec::new();
    // The option whose value the next word is.
    let mut open: Option<&Arg> = None;
    // After `--` there are no options any more.
    let mut dashes = false;
    for (n, word) in before.iter().enumerate().skip(1) {
        if open.take().is_some() && !is_option(word) {
            continue;
        }
        if !dashes && word == "--" {
            dashes = true;
        } else if !dashes && is_option(word) {
            let (options, value) = options_in(command, word);
            open = options.last().copied().filter(|option| wants_a_value(option) && value.is_none());
            given.extend(options);
        } else if let Some(chosen) = command.find_subcommand(word) {
            command = chosen;
        } else {
            let argument = next_argument(command, &given, dashes)?;
            if starts_a_program(argument) {
                return Some(Place::Program(n));
            }
            given.push(argument);
        }
    }
    if let Some(option) = open
        && !is_option(typed)
    {
        return Some(Place::Value(option, 0));
    }
    if !dashes && typed.starts_with('-') {
        return match options_in(command, typed) {
            (options, Some(value)) => options.last().map(|option| Place::Value(option, value)),
            _ => Some(Place::Option(options_after(command, &given))),
        };
    }
    if command.has_subcommands() {
        return Some(Place::Command(command));
    }
    match next_argument(command, &given, dashes) {
        Some(argument) if starts_a_program(argument) && !is_number_of(argument, typed) => {
            Some(Place::Program(before.len()))
        }
        Some(argument) => Some(Place::Value(argument, 0)),
        None if dashes => None,
        None => Some(Place::Option(options_after(command, &given))),
    }
}

/// Whether `word` is an option, if it stands where one can. A lone `-` is a value: the
/// standard output, for `export`.
fn is_option(word: &str) -> bool {
    word.starts_with('-') && word != "-"
}

/// The options in `word`, which can be several as in `-fp1234`, and where in it the value of
/// the last one begins, if it is there.
fn options_in<'a>(command: &'a Command, word: &str) -> (Vec<&'a Arg>, Option<usize>) {
    let find = |is_it: &dyn Fn(&Arg) -> bool| command.get_arguments().find(|arg| is_it(arg));
    if let Some(long) = word.strip_prefix("--") {
        let (name, value) = long.split_once('=').map_or((long, None), |(name, _)| (name, Some(name.len() + 3)));
        let option = find(&|arg| arg.get_long_and_visible_aliases().is_some_and(|names| names.contains(&name)));
        return (option.into_iter().collect(), value);
    }
    let mut options = Vec::new();
    for (at, short) in word.char_indices().skip(1) {
        let Some(option) = find(&|arg| arg.get_short_and_visible_aliases().is_some_and(|names| names.contains(&short)))
        else {
            break;
        };
        options.push(option);
        if takes_a_value(option) {
            let value = at + short.len_utf8();
            return (options, (value < word.len()).then_some(value));
        }
    }
    (options, None)
}

/// The options that can still be given to `command`: all but those that are there already,
/// and those that contradict them.
fn options_after<'a>(command: &'a Command, given: &[&Arg]) -> Vec<&'a Arg> {
    let options = command.get_arguments().filter(|arg| !arg.is_positional() && !arg.is_hide_set());
    options.filter(|option| can_follow(command, option, given)).collect()
}

/// The argument of `command` that comes next, after `--` or before it.
fn next_argument<'a>(command: &'a Command, given: &[&Arg], dashes: bool) -> Option<&'a Arg> {
    let mut arguments: Vec<&Arg> = command.get_positionals().filter(|arg| !arg.is_hide_set()).collect();
    arguments.sort_by_key(|arg| arg.get_index());
    // One that only stands after `--` is the only one there.
    let after_dashes = dashes && arguments.iter().any(|arg| arg.is_last_set());
    let mut here = arguments.into_iter().filter(|arg| arg.is_last_set() == after_dashes);
    here.find(|argument| can_follow(command, argument, given))
}

/// Whether `arg` can be given to `command` beside those of `given`.
fn can_follow(command: &Command, arg: &Arg, given: &[&Arg]) -> bool {
    let contradicts = |a: &Arg, b: &Arg| command.get_arg_conflicts_with(a).contains(&b);
    let mut others = given.iter().filter(|other| other.get_id() != arg.get_id());
    let is_there = given.iter().any(|other| other.get_id() == arg.get_id());
    (!is_there || is_repeated(arg)) && !others.any(|other| contradicts(arg, other) || contradicts(other, arg))
}

/// Whether `arg` can be given several times, or takes several values.
fn is_repeated(arg: &Arg) -> bool {
    matches!(arg.get_action(), ArgAction::Append | ArgAction::Count)
}

/// Whether `arg` is the program that memlive starts, or the command that it runs: it takes
/// all the words that follow.
fn starts_a_program(arg: &Arg) -> bool {
    arg.is_trailing_var_arg_set() || arg.is_last_set()
}

/// Whether `typed` is the start of a process ID, where `argument` takes one or a program.
fn is_number_of(argument: &Arg, typed: &str) -> bool {
    Kind::of(argument) == Kind::Process { names: false } && is_number(typed)
}

/// Whether `typed` can only be a number.
pub(super) fn is_number(typed: &str) -> bool {
    !typed.is_empty() && typed.bytes().all(|b| b.is_ascii_digit())
}

fn takes_a_value(option: &Arg) -> bool {
    option.get_action().takes_values()
}

/// Whether the value of `option` is the next word, where none is in its own.
fn wants_a_value(option: &Arg) -> bool {
    takes_a_value(option) && !option.is_require_equals_set()
}

/// What completes a value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    /// One of a few words.
    Fixed(Vec<PossibleValue>),
    /// The ID of a process, or its name too.
    Process {
        names: bool,
    },
    Recording,
    Directory,
    File,
    /// Something that memlive cannot know, such as a size.
    Unknown,
}

impl Kind {
    pub(super) fn of(arg: &Arg) -> Kind {
        let fixed = arg.get_possible_values();
        if takes_a_value(arg) && !fixed.is_empty() {
            return Kind::Fixed(fixed);
        }
        let name = arg.get_value_names().and_then(|names| names.first()).map_or("", |name| name.as_str());
        let any_of: Vec<&str> = name.split('|').map(str::trim).collect();
        match any_of[..] {
            [.., "PID"] | ["PID", ..] => Kind::Process { names: any_of.contains(&"NAME") },
            ["RECORDING"] => Kind::Recording,
            ["DIR"] => Kind::Directory,
            _ if arg.get_value_hint() == ValueHint::AnyPath => Kind::File,
            _ => Kind::Unknown,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use clap::{Parser, Subcommand};

    use super::*;

    /// A command line with one argument of each kind.
    #[derive(Parser)]
    struct Example {
        #[command(subcommand)]
        _command: Commands,
    }

    #[derive(Subcommand)]
    enum Commands {
        /// All that a value can be.
        Kinds {
            #[arg(value_name = "PID|NAME")]
            process: String,
            #[arg(long, value_name = "PID")]
            pid: u32,
            #[arg(long, value_name = "RECORDING")]
            recording: PathBuf,
            #[arg(long, value_name = "DIR")]
            directory: PathBuf,
            #[arg(long, value_name = "WHATEVER")]
            path: PathBuf,
            #[arg(long, value_parser = ["red", "green"])]
            fixed: String,
            #[arg(long, value_name = "SIZE")]
            size: String,
            #[arg(long)]
            switch: bool,
        },
        /// Options that go together or not.
        Options {
            #[arg(long, short)]
            follow: bool,
            #[arg(long, short)]
            output: Option<PathBuf>,
            #[arg(long, conflicts_with = "output")]
            in_place: bool,
            #[arg(long)]
            site: Vec<String>,
            #[arg(long, num_args = 0..=1, require_equals = true)]
            servers: Option<String>,
            #[arg(long, hide = true)]
            secret: bool,
            one: Option<String>,
            two: Option<String>,
        },
        /// A program to start, or a process.
        Start {
            #[arg(long, short, value_name = "PID")]
            pid: Option<u32>,
            #[arg(value_name = "PID | PROGRAM", conflicts_with = "pid", trailing_var_arg = true)]
            command: Vec<String>,
        },
        /// A program behind `--` alone.
        View {
            #[arg(conflicts_with = "command")]
            socket: Option<PathBuf>,
            #[arg(long)]
            record: Option<PathBuf>,
            #[arg(last = true)]
            command: Vec<String>,
        },
        #[command(hide = true)]
        Hidden,
    }

    /// What can stand at the end of `line`, whose words have single spaces between them.
    fn place(line: &str) -> String {
        let mut example = <Example as clap::CommandFactory>::command();
        example.build();
        let mut before: Vec<String> = line.split(' ').map(String::from).collect();
        let typed = before.pop().unwrap_or_default();
        match at(&example, &before, &typed) {
            None => "nothing".into(),
            Some(Place::Command(command)) => format!("a command of {}", command.get_name()),
            Some(Place::Option(options)) => {
                options.iter().filter_map(|option| option.get_long()).collect::<Vec<_>>().join(" ")
            }
            Some(Place::Value(arg, from)) => format!("{} {}", arg.get_id(), &typed[from..]),
            Some(Place::Program(from)) => format!("a program from {from}"),
        }
    }

    #[test]
    fn the_name_of_a_value_says_what_completes_it() {
        let example = <Example as clap::CommandFactory>::command();
        let kinds = example.find_subcommand("kinds").unwrap();
        let of = |id: &str| Kind::of(kinds.get_arguments().find(|arg| arg.get_id() == id).unwrap());
        assert_eq!(of("process"), Kind::Process { names: true });
        assert_eq!(of("pid"), Kind::Process { names: false });
        assert_eq!(of("recording"), Kind::Recording);
        assert_eq!(of("directory"), Kind::Directory);
        assert_eq!(of("path"), Kind::File);
        assert!(matches!(of("fixed"), Kind::Fixed(values) if values.len() == 2));
        assert_eq!(of("size"), Kind::Unknown);
    }

    #[test]
    fn commands_come_first_and_then_what_each_takes() {
        assert_eq!(place("memlive "), "a command of memlive");
        assert_eq!(place("memlive sta"), "a command of memlive");
        assert_eq!(place("memlive help sta"), "a command of help");
        assert_eq!(place("memlive kinds fi"), "process fi");
        assert_eq!(place("memlive kinds firefox "), place("memlive kinds firefox -"));
        assert_eq!(place("memlive options 1 "), "two ");
        assert_eq!(place("memlive -"), "help");
    }

    #[test]
    fn a_value_follows_its_option_or_is_in_the_same_word() {
        assert_eq!(place("memlive kinds --fixed re"), "fixed re");
        assert_eq!(place("memlive kinds --fixed=re"), "fixed re");
        assert_eq!(place("memlive kinds --fixed= "), "process ");
        assert_eq!(place("memlive kinds --switch re"), "process re");
        assert_eq!(place("memlive options -o x"), "output x");
        assert_eq!(place("memlive options -ox"), "output x");
        assert_eq!(place("memlive options -fo x"), "output x");
        assert_eq!(place("memlive options -fox"), "output x");
        assert_eq!(place("memlive options -o - "), "one ");
        // This one takes a value only in its own word.
        assert_eq!(place("memlive options --servers x"), "one x");
        assert_eq!(place("memlive options --servers=x"), "servers x");
        // An option that nobody knows is passed over.
        assert_eq!(place("memlive options --whatever x"), "one x");
        assert_eq!(place("memlive options --whatever=x"), "nothing");
    }

    #[test]
    fn an_option_is_offered_while_it_can_be_given() {
        assert_eq!(place("memlive options -"), "follow output in-place site servers help");
        assert_eq!(place("memlive options --out"), place("memlive options -"));
        assert_eq!(place("memlive options -f --site a -"), "output in-place site servers help");
        assert_eq!(place("memlive options -o x -"), "follow site servers help");
        assert_eq!(place("memlive options --in-place -"), "follow site servers help");
        // With no argument left, options are all that is.
        assert_eq!(place("memlive options 1 2 "), place("memlive options -"));
        assert_eq!(place("memlive options -- -"), "one -");
        assert_eq!(place("memlive options -- 1 2 "), "nothing");
    }

    #[test]
    fn a_program_and_its_arguments_are_another_command_line() {
        assert_eq!(place("memlive start "), "a program from 2");
        assert_eq!(place("memlive start ./se"), "a program from 2");
        assert_eq!(place("memlive start -- ./se"), "a program from 3");
        assert_eq!(place("memlive start ls -"), "a program from 2");
        assert_eq!(place("memlive start -- start -p "), "a program from 3");
        assert_eq!(place("memlive start -"), "pid help");
        assert_eq!(place("memlive start 12"), "command 12");
        assert_eq!(place("memlive start -p 12"), "pid 12");
        assert_eq!(place("memlive start -p 12 "), "help");
        assert_eq!(place("memlive view "), "socket ");
        assert_eq!(place("memlive view --record x -- ss"), "a program from 5");
        assert_eq!(place("memlive view -- ssh -"), "a program from 3");
        assert_eq!(place("memlive view x -- "), "nothing");
    }
}
