//! `memlive attach NAME`: the process with that name, or a choice among several.

use std::fs;
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::time::Duration;

use mlv_testkit::terminal::Terminal;

const MEMLIVE: &str = env!("CARGO_BIN_EXE_memlive");

/// A directory of the test's own, removed when dropped.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!("memlive-attach-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        Dir(dir)
    }

    /// A shell with the name `name`, which is that of the link that starts it. It waits,
    /// and `argument` is one of its arguments.
    fn run(&self, name: &str, argument: &str) -> Running {
        let file = self.0.join(name);
        if !file.exists() {
            symlink("/bin/sh", &file).unwrap();
        }
        let mut cmd = Command::new(&file);
        let shell = cmd.args(["-c", "echo runs; read line", argument]).stdin(Stdio::piped()).stdout(Stdio::piped());
        let mut shell = shell.spawn().expect("starting a shell");
        let mut line = [0; 5];
        std::io::Read::read_exact(shell.stdout.as_mut().unwrap(), &mut line).expect("the shell runs");
        Running(shell)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A process, killed when dropped.
struct Running(Child);

impl Running {
    fn pid(&self) -> String {
        self.0.id().to_string()
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A name that no other process on this machine has.
fn unique(name: &str) -> String {
    format!("{name}{}", std::process::id())
}

fn attach(to: &str) -> Command {
    let mut cmd = Command::new(MEMLIVE);
    cmd.args(["attach", to]);
    cmd
}

fn in_terminal(to: &str) -> Terminal {
    Terminal::start(&mut attach(to), (120, 30), Duration::from_secs(60))
}

fn without_terminal(to: &str) -> (Output, String) {
    let out = attach(to).stdin(Stdio::null()).output().expect("starting memlive");
    let said = String::from_utf8(out.stderr.clone()).unwrap();
    (out, said)
}

/// memlive attaches to the one process with the name, and says which one that is. One
/// that has the name as an argument does not count beside it, but does alone.
#[test]
fn one_process_of_that_name_is_attached_to() {
    let dir = Dir::new("one");
    let (name, script) = (unique("one"), unique("script"));
    let (named, _same) = (dir.run(&name, "x"), dir.run(&unique("same"), &name));
    let other = dir.run(&unique("other"), &format!("/srv/{script}"));
    for (what, process) in [(&name, &named), (&script, &other)] {
        let mut memlive = in_terminal(what);
        memlive.until_text(&format!("memlive · pid {} · attach", process.pid()));
        memlive.write(b"q");
        memlive.ends();
        let said = String::from_utf8_lossy(&memlive.written).into_owned();
        assert!(said.contains(&format!("watching process {} (", process.pid())), "{said}");
    }
}

/// A word that is only a part of a command line can be there by chance, as in a script
/// that a shell runs. memlive shows whom it would watch, and waits for the user's yes.
#[test]
fn a_process_that_may_have_the_name_by_chance_is_only_offered() {
    let dir = Dir::new("chance");
    let word = unique("word");
    let other = dir.run(&unique("other"), &format!("sleep 1; ./{word} 5"));
    let mut memlive = in_terminal(&word);
    memlive.until_text(&format!("memlive attach · 1 process with {word} in the command line · by memory"));
    memlive.write(b"\r");
    memlive.until_text(&format!("memlive · pid {} · attach", other.pid()));
    memlive.write(b"q");
    memlive.ends();

    let (out, said) = without_terminal(&word);
    assert_eq!(out.status.code(), Some(1), "{said}");
    assert!(said.contains(&format!("run: memlive attach {}\n", other.pid())), "{said}");
}

/// Several processes with the name are listed, and no others, until the user looks for
/// something else. The one that they choose is attached to.
#[test]
fn several_processes_of_that_name_are_offered() {
    let dir = Dir::new("several");
    let name = unique("some");
    let named = [dir.run(&name, "first"), dir.run(&name, "second")];
    let other = dir.run(&unique("other"), &name);
    let mut memlive = in_terminal(&name);
    memlive.until_text(&format!("memlive attach · 2 processes named {name} · by memory"));
    let list = memlive.screen.text();
    assert!(named.iter().all(|p| list.contains(&p.pid())) && !list.contains(&other.pid()), "{list}");
    memlive.write(b"/");
    memlive.until_text("memlive attach · 3 processes · by memory");
    memlive.write(b" -c echo runs; read line second\r\r");
    memlive.until_text(&format!("memlive · pid {} · attach", named[1].pid()));
    memlive.write(b"q");
    memlive.ends();
}

/// Without a terminal nobody can choose: memlive attaches to none of them, and ends with
/// an error that names them.
#[test]
fn several_are_listed_with_their_pids_without_a_terminal() {
    let dir = Dir::new("pids");
    let name = unique("many");
    let named = [dir.run(&name, "first"), dir.run(&name, "second")];
    let (out, said) = without_terminal(&name);
    assert_eq!(out.status.code(), Some(1), "{said}");
    assert!(
        said.contains(&format!("2 processes have the name {name}. Choose one of them by its process ID")),
        "{said}"
    );
    for (process, argument) in named.iter().zip(["first", "second"]) {
        let is_it = |l: &str| {
            l.trim_start().starts_with(&process.pid())
                && l.ends_with(&format!("{name} -c echo runs; read line {argument}"))
        };
        assert!(said.lines().any(is_it), "{said}");
    }
}

/// No process is meant: not memlive either, nor what started it, whose command lines have
/// the name.
#[test]
fn nothing_of_that_name_is_an_error() {
    let name = unique("nobody");
    let mut shell = Command::new("sh");
    shell.args(["-c", &format!("{MEMLIVE} attach {name}; exit $?")]).stdin(Stdio::null());
    let out = shell.output().expect("starting a shell");
    let said = String::from_utf8(out.stderr).unwrap();
    assert_eq!(out.status.code(), Some(1), "{said}");
    assert!(said.contains(&format!("has the name {name}, and no")), "{said}");
}

/// A number is a process ID, also if a program has it as its name.
#[test]
fn a_number_is_always_a_process_id() {
    let dir = Dir::new("number");
    // Past the highest ID that Linux gives.
    let _named = dir.run("4194305", "x");
    let (out, said) = without_terminal("4194305");
    assert!(!out.status.success() && !said.contains("watching"), "{said}");
    let (out, said) = without_terminal("99999999999");
    assert!(!out.status.success() && said.contains("99999999999"), "{said}");
}
