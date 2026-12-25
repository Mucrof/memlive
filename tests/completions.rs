//! Completion with the Tab key: what a script gets when it asks memlive, and what the real
//! bash, zsh and fish make of it.
#![cfg(feature = "collect")]

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use mlv_testkit::terminal::Terminal;
use mlv_testkit::{Need, skip, skip_part};

const MEMLIVE: &str = env!("CARGO_BIN_EXE_memlive");
const PATIENCE: Duration = Duration::from_secs(60);
const BASH_COMPLETION: &str = "/usr/share/bash-completion/bash_completion";
/// What the tests call a bash that has not read this package.
const PLAIN_BASH: &str = "plain bash";

/// A directory of the test's own, removed when dropped.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!("memlive-tab-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        for part in ["names", "home", "bin", "work/some dir"] {
            fs::create_dir_all(dir.join(part)).unwrap();
        }
        Dir(dir)
    }

    /// A process whose program is called `name`, with `argument` in its command line. It
    /// waits.
    fn run(&self, name: &str, argument: &str) -> Running {
        let file = self.0.join("names").join(name);
        symlink("/bin/sh", &file).unwrap();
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

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A shell that has read memlive's script, in a terminal of its own.
struct Shell {
    name: String,
    terminal: Terminal,
    completes_after_sudo: bool,
    /// Where `memlive` and `sudo` write their arguments. In this shell both are functions
    /// that do no more.
    arguments: PathBuf,
}

/// What a shell reads when it starts: the script that `memlive completions` prints for it,
/// and the functions. `$OUT` is [`Shell::arguments`].
const BASHRC: &str = r#"
source <(memlive completions bash)
memlive() { printf '%s\n' "$@" > "$OUT.new"; mv "$OUT.new" "$OUT"; }
sudo() { memlive "$@"; }
PS1='ready> '
"#;
const ZSHRC: &str = r#"
autoload -Uz compinit && compinit -u
source <(memlive completions zsh)
memlive() { printf '%s\n' "$@" > "$OUT.new"; mv "$OUT.new" "$OUT"; }
sudo() { memlive "$@"; }
bindkey -e
PS1='ready> '
"#;
const FISH_CONFIG: &str = r#"
memlive completions fish | source
function memlive; printf '%s\n' $argv > $OUT.new; mv $OUT.new $OUT; end
function sudo; memlive $argv; end
function fish_prompt; echo -n 'ready> '; end
function fish_greeting; end
"#;

impl Shell {
    /// `name`, with the home directory and the working directory in `dir`. None if it is not
    /// installed.
    fn start(name: &str, dir: &Dir) -> Option<Shell> {
        let is_plain = name == PLAIN_BASH;
        let name = if is_plain { "bash" } else { name };
        if Command::new(name).arg("--version").output().is_err() {
            skip(Need::Shells, format!("{name} is not installed"));
            return None;
        }
        let (home, work, bin) = (dir.0.join("home"), dir.0.join("work"), dir.0.join("bin"));
        let arguments = home.join("arguments");
        // fish only completes the arguments of programs that are installed.
        fs::write(bin.join("sudo"), "").unwrap();
        fs::set_permissions(bin.join("sudo"), fs::Permissions::from_mode(0o755)).unwrap();
        let _ = symlink(MEMLIVE, bin.join("memlive"));

        let completes_after_sudo = name != "bash" || !is_plain && Path::new(BASH_COMPLETION).exists();
        if !completes_after_sudo && !is_plain {
            skip_part(Need::Shells, "bash-completion is not installed, which completes what follows sudo");
        }

        let mut cmd = Command::new(name);
        match name {
            "bash" => {
                let read_first = if completes_after_sudo { BASH_COMPLETION } else { "/dev/null" };
                fs::write(home.join("bashrc"), format!("source {read_first}\n{BASHRC}")).unwrap();
                cmd.args(["--noprofile", "--rcfile"]).arg(home.join("bashrc"));
            }
            "zsh" => {
                fs::write(home.join(".zshenv"), "skip_global_compinit=1\n").unwrap();
                fs::write(home.join(".zshrc"), ZSHRC).unwrap();
            }
            _ => {
                fs::create_dir_all(home.join(".config/fish")).unwrap();
                fs::write(home.join(".config/fish/config.fish"), FISH_CONFIG).unwrap();
            }
        }
        let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap_or_default());
        cmd.arg("-i").current_dir(&work).env_clear();
        cmd.envs([("PATH", path.as_str()), ("TERM", "xterm"), ("LC_ALL", "C.UTF-8"), ("INPUTRC", "/dev/null")]);
        cmd.env("HOME", &home).env("OUT", &arguments);
        // SAFETY: only system calls between fork and exec.
        unsafe {
            cmd.pre_exec(|| match libc::setsid() != -1 && libc::ioctl(0, libc::TIOCSCTTY, 0) != -1 {
                true => Ok(()),
                false => Err(std::io::Error::last_os_error()),
            });
        }
        let terminal = Terminal::start(&mut cmd, (200, 40), PATIENCE);
        let mut shell = Shell { name: name.into(), terminal, completes_after_sudo, arguments };
        shell.until("ready> ");
        Some(shell)
    }

    /// Waits until the shell has written `text`.
    fn until(&mut self, text: &str) {
        let deadline = Instant::now() + PATIENCE;
        let mut answered = false;
        while !self.written().contains(text) {
            assert!(Instant::now() < deadline, "never saw {text}:\n{}", self.written());
            std::thread::sleep(Duration::from_millis(5));
            self.terminal.read();
            // fish asks what kind of terminal this is, and waits for the answer.
            if !answered && self.written().contains("\x1b[c") {
                self.terminal.write(b"\x1b[?62;22c");
                answered = true;
            }
        }
    }

    /// All that the shell has written since the last line was begun.
    fn written(&self) -> String {
        String::from_utf8_lossy(&self.terminal.written).into_owned()
    }

    /// The arguments that memlive or sudo gets when `keys` are typed, and then Enter.
    fn arguments_of(&mut self, keys: &str) -> Vec<String> {
        self.terminal.written.clear();
        self.enter(keys)
    }

    fn enter(&mut self, keys: &str) -> Vec<String> {
        let _ = fs::remove_file(&self.arguments);
        self.terminal.write(format!("{keys}\r").as_bytes());
        let deadline = Instant::now() + PATIENCE;
        while !self.arguments.exists() {
            assert!(Instant::now() < deadline, "{keys:?} did nothing:\n{}", self.written());
            std::thread::sleep(Duration::from_millis(5));
            self.terminal.read();
        }
        self.terminal.read();
        self.until("ready> ");
        fs::read_to_string(&self.arguments).unwrap().lines().map(String::from).collect()
    }

    /// All that the shell writes when `keys` are typed, `texts` among it.
    fn list(&mut self, keys: &str, texts: &[String]) -> String {
        self.terminal.written.clear();
        self.terminal.write(keys.as_bytes());
        for text in texts {
            self.until(text);
        }
        // Ctrl+U empties the line. Once a command has run, nothing of the list is to come.
        self.enter("\x15memlive");
        self.written()
    }
}

/// The ends of names that programs can have, with all that shells act on. The kernel cuts one
/// of the last two in the middle of a letter.
const HOSTILE: [&str; 11] = [
    "$(touch ran)",
    "`touch ran`",
    ";touch ran&",
    " a  b",
    "e  ",
    "'q\"r",
    "!x*?[a]",
    "ż{b,c}~#",
    "%F{red}=x:y=z",
    "żżżżżżżż",
    "zżżżżżżżż",
];

/// Tab completes the name of a process to this very name, whichever quote is open, also
/// behind sudo. Nothing in the name is run.
fn names_are_completed(shell: &str) {
    let dir = Dir::new(&format!("{shell}-names"));
    // A start that no other process has.
    let start = |letter: char| format!("{shell}{letter}{}", std::process::id());
    let names: Vec<(String, String)> =
        ('a'..).zip(HOSTILE).map(|(letter, end)| (start(letter), format!("{}{end}", start(letter)))).collect();
    let _programs: Vec<Running> = names.iter().map(|(_, name)| dir.run(name, "x")).collect();
    let Some(mut shell) = Shell::start(shell, &dir) else { return };
    for (start, name) in &names {
        let half = &name[..name.len() - 2];
        let quoted = if name.contains('\'') { start.clone() } else { half.to_string() };
        for typed in [start.clone(), format!("\"{start}"), format!("'{start}"), format!("'{quoted}")] {
            assert_eq!(shell.arguments_of(&format!("memlive attach {typed}\t")), ["attach", name], "{typed}");
        }
        if shell.completes_after_sudo {
            assert_eq!(shell.arguments_of(&format!("sudo memlive attach {start}\t")), ["memlive", "attach", name]);
        }
    }
    let there: Vec<_> = fs::read_dir(dir.0.join("work")).unwrap().map(|file| file.unwrap().file_name()).collect();
    assert_eq!(there, ["some dir"], "a part of a name was run");
}

#[test]
fn bash_completes_names() {
    names_are_completed("bash");
}

#[test]
fn zsh_completes_names() {
    names_are_completed("zsh");
}

#[test]
fn fish_completes_names() {
    names_are_completed("fish");
}

/// Tab completes commands, options, their values, recordings, directories and programs.
fn the_rest_is_completed(shell: &str) {
    let dir = Dir::new(&format!("{shell}-files"));
    let work = dir.0.join("work");
    for file in ["my rec.mlvr", "my rest.txt", "some dir/inner.mlvr", "some file"] {
        fs::write(work.join(file), "").unwrap();
    }
    symlink("/bin/true", work.join("prog ram")).unwrap();
    let Some(mut shell) = Shell::start(shell, &dir) else { return };
    let mut gives = |keys: &str, arguments: &[&str]| {
        // A shell can take off the last slash of a directory.
        let given: Vec<String> = shell.arguments_of(keys).iter().map(|a| a.trim_end_matches('/').into()).collect();
        assert_eq!(given, arguments, "{keys:?}");
    };
    gives("memlive att\t", &["attach"]);
    gives("memlive attach --no-d\t1", &["attach", "--no-dvr", "1"]);
    gives("memlive demo lea\t", &["demo", "leak"]);
    gives("memlive export x --format ht\t", &["export", "x", "--format", "html"]);
    gives("memlive export x --format=ht\t", &["export", "x", "--format=html"]);
    gives("memlive export x --format=\"ht\t", &["export", "x", "--format=html"]);
    // Only a recording for `replay`, and any file for `core`.
    gives("memlive replay my\t", &["replay", "my rec.mlvr"]);
    gives("memlive replay \"my r\t", &["replay", "my rec.mlvr"]);
    gives("memlive replay some\tin\t", &["replay", "some dir/inner.mlvr"]);
    gives("memlive attach --log=\"some f\t", &["attach", "--log=some file"]);
    gives("memlive core 'my res\t", &["core", "my rest.txt"]);
    gives("memlive core x --files so\t", &["core", "x", "--files", "some dir"]);
    // What follows is the shell's: a program, and what it is given.
    gives("memlive run -- ./pr\t", &["run", "--", "./prog ram"]);
    gives("memlive run -- './prog ram' 'my res\t", &["run", "--", "./prog ram", "my rest.txt"]);
    gives("memlive serve touc\t", &["serve", "touch"]);
    if shell.completes_after_sudo {
        assert_eq!(shell.arguments_of("sudo memlive replay my\t"), ["memlive", "replay", "my rec.mlvr"]);
        assert_eq!(shell.arguments_of("sudo memlive run -- ./pr\t"), ["memlive", "run", "--", "./prog ram"]);
    }
    // Without memlive, Tab does nothing, and says nothing.
    fs::remove_file(dir.0.join("bin/memlive")).unwrap();
    assert_eq!(shell.arguments_of("memlive att\t"), ["att"]);
    let written = shell.written().to_lowercase();
    assert!(!written.contains("not found") && !written.contains("unknown"), "{written}");
}

#[test]
fn bash_completes_the_rest() {
    the_rest_is_completed("bash");
}

/// Without the package, memlive's script has bash complete the program and its arguments.
#[test]
fn plain_bash_completes_the_rest() {
    the_rest_is_completed(PLAIN_BASH);
}

#[test]
fn zsh_completes_the_rest() {
    the_rest_is_completed("zsh");
}

#[test]
fn fish_completes_the_rest() {
    the_rest_is_completed("fish");
}

/// Where several names match, the shell lists them, zsh and fish with the memory and the
/// command line. A terminal gets no character of these that it would act on.
fn names_are_listed(shell: &str) {
    let dir = Dir::new(&format!("{shell}-list"));
    let start = format!("{shell}list{}", std::process::id());
    let names =
        [format!("{start}one"), format!("{start}two"), format!("{start}\x1b[35mthree"), format!("{start}\nfour")];
    let programs: Vec<Running> = names.iter().map(|name| dir.run(name, "\x1b[35mevil\nline")).collect();
    let Some(mut shell) = Shell::start(shell, &dir) else { return };
    let is_bash = shell.name == "bash";
    // bash lists them at the second Tab.
    let keys = format!("memlive attach {start}{}", if is_bash { "\t\t" } else { "\t" });
    let list = shell.list(&keys, &names[..2]);
    assert!(!list.contains("three") && !list.contains("four") && !list.contains("\x1b[35m"), "{list}");
    if !is_bash {
        for program in &programs[..2] {
            assert!(list.contains(&format!("process {}, ", program.0.id())), "{list}");
        }
        assert!(list.contains(" in RAM: ") && list.contains(r"\u{1b}[35mevil"), "{list}");
    }
    // By number, the others are there too.
    let id = programs[2].0.id().to_string();
    let keys = format!("memlive attach {id}\t");
    assert_eq!(shell.arguments_of(&keys), ["attach", &id]);
}

#[test]
fn bash_lists_names() {
    names_are_listed("bash");
}

#[test]
fn zsh_lists_names() {
    names_are_listed("zsh");
}

#[test]
fn fish_lists_names() {
    names_are_listed("fish");
}

/// What `memlive completions` prints for the arguments `question`.
fn answer(question: &[&str]) -> String {
    let out = Command::new(MEMLIVE).arg("completions").args(question).output().expect("starting memlive");
    assert!(out.status.success() && out.stderr.is_empty(), "{out:?}");
    String::from_utf8(out.stdout).unwrap()
}

/// A shell keeps the script that it once read, and the script can be in a file for years.
/// So the questions here must have these answers as long as there is a memlive.
#[test]
fn an_old_script_understands_a_new_memlive() {
    let has = |question: &[&str], line: &str| {
        let answer = answer(question);
        let is_it = |l: &str| l == line || l.starts_with(&format!("{line}\t"));
        assert!(answer.lines().any(is_it), "{question:?}: {answer}");
    };
    has(&["zsh", "--", "memlive", ""], "word\tattach");
    has(&["fish", "--", "/a/memlive", "attach", "--"], "word\t--record");
    has(&["zsh", "--", "memlive", "export", "--format=ht"], "word\thtml");
    has(&["fish", "--", "memlive", "export", "--format=ht"], "word\t--format=html");
    has(&["bash", "--", "memlive export --format=ht", "ht", "memlive", "export", "--format", "="], "word\thtml");
    has(&["bash", "--", " memlive  att", "att", "memlive"], "word\tattach");
    has(&["fish", "--", "memlive", "replay", ""], "files\tmlvr");
    has(&["fish", "--", "memlive", "core", ""], "files");
    has(&["fish", "--", "memlive", "core", "--files", ""], "directories");
    has(&["fish", "--", "memlive", "run", "--", "ls", "-"], "command\t3");
    has(&["bash", "--", "memlive run --hz=5 ls ", "", "memlive", "run", "--hz", "=", "5", "ls"], "command\t5");
    // Every process has a line for root, and init is not this user's.
    has(&["zsh", "--for-root", "--", "memlive", "doctor", ""], &format!("word\t{}", std::process::id()));
    if fs::read_to_string("/proc/1/status").is_ok_and(|status| status.contains("VmRSS")) {
        has(&["zsh", "--for-root", "--", "memlive", "doctor", ""], "word\t1");
    }
    for shell in ["bash", "zsh", "fish"] {
        assert!(answer(&[shell]).contains("completions "), "the script of {shell} asks memlive");
    }
}

/// Other commands remove what a memlive that was killed has left behind. This one, which
/// runs at each press of Tab, changes nothing.
#[test]
fn a_press_of_tab_removes_no_file() {
    let dir = Dir::new("left");
    let left = dir.0.join("memlive-rewind-1-4194304.mlvr");
    fs::write(&left, "").unwrap();
    let memlive = |arguments: &[&str]| {
        let out = Command::new(MEMLIVE).args(arguments).env("XDG_RUNTIME_DIR", &dir.0).env_remove("SUDO_UID").output();
        out.expect("starting memlive");
        left.exists()
    };
    assert!(memlive(&["completions", "zsh", "--", "memlive", "attach", ""]));
    assert!(!memlive(&["repair", "no such file"]), "another command removes it");
}
