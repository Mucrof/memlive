//! The command that carries a viewer's connection: `memlive view -- ssh HOST
//! memlive serve --stdio PID`. Its standard input and output are the
//! connection. ssh, `podman exec -i`, sudo and the like pass them on as they
//! are.
//!
//! # Its messages
//!
//! What it writes to standard error, ssh's messages and those of the memlive
//! it starts, goes to the terminal as it comes, until the interface takes
//! that. From then on it is kept, and printed once the terminal is given
//! back. All of it may be another machine's text, so it is made printable.
//!
//! What ssh or sudo ask, a password or whether to trust a host, they ask on
//! the terminal itself (`/dev/tty`), not on these streams. So they work as
//! always, as long as the command stays in memlive's process group: a
//! background one may not read the terminal.
//!
//! # Its end
//!
//! Closing the connection ends serve on the other side, and with it the
//! command. One that goes on is told to end, and then killed.

use std::ffi::OsString;
use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Child, ChildStderr, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use mlv_core::text::{printable, printable_lines};

use crate::remote::lock;

/// How long the command may take to end once its connection is closed. The
/// other side stops its collectors meanwhile, and a slow link first delivers
/// what is under way.
const PATIENCE: Duration = Duration::from_secs(10);

/// The most of the command's messages kept for after the interface: the
/// latest.
const KEPT: usize = 64 << 10;

/// A command that carries a connection; ended when dropped.
pub(super) struct Carrier(Arc<Running>);

/// The command, as [`Carrier`] and whoever reads the connection know it.
pub(super) struct Running {
    /// Its first word without directories, for messages.
    name: String,
    child: Mutex<Child>,
    /// This end of the connection.
    connection: UnixStream,
    said: Mutex<Said>,
}

/// What the command wrote to standard error.
#[derive(Default)]
struct Said {
    /// The interface has the terminal: nothing is printed.
    quiet: bool,
    /// What was kept meanwhile, and how many lines before it were not.
    kept: String,
    left_out: usize,
    /// The end of all it said, to tell why it ended.
    latest: String,
    /// Nothing more comes.
    ended: bool,
}

impl Carrier {
    /// Starts `command` and gives this end of its connection.
    pub(super) fn start(command: &[OsString]) -> Result<(Carrier, UnixStream)> {
        let (program, args) = command.split_first().context("no command given")?;
        if listens(command) {
            bail!(
                "without --stdio, `memlive serve` would wait for a viewer at its own socket. Add --stdio after serve \
                 in the command"
            );
        }
        let name = Path::new(program).file_name().unwrap_or(program).to_string_lossy().into_owned();
        let name = printable(&name).into_owned();
        let (ours, theirs) = UnixStream::pair().context("cannot create a connection for the command")?;
        let mut cmd = plain(program, args);
        cmd.stdin(Stdio::from(OwnedFd::from(theirs.try_clone()?)));
        cmd.stdout(Stdio::from(OwnedFd::from(theirs)));
        cmd.stderr(Stdio::piped());
        let mut child = match cmd.spawn() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => bail!("{name}: command not found"),
            child => child.with_context(|| format!("cannot start {name}"))?,
        };
        // It holds the other end, whose closing tells that the command ended.
        drop(cmd);
        let messages = child.stderr.take();
        let running =
            Arc::new(Running { name, child: Mutex::new(child), connection: ours.try_clone()?, said: Mutex::default() });
        let carrier = Carrier(running.clone());
        if let Some(messages) = messages {
            std::thread::Builder::new().name("mlv-view-stderr".into()).spawn(move || running.listen(messages))?;
        }
        Ok((carrier, ours))
    }

    /// The command, for whoever reads the connection, to ask why it ended.
    pub(super) fn running(&self) -> Arc<Running> {
        self.0.clone()
    }

    /// The command's name, for messages.
    pub(super) fn name(&self) -> &str {
        &self.0.name
    }

    /// The interface takes the terminal: what the command says is kept from
    /// now on.
    pub(super) fn quiet(&self) {
        lock(&self.0.said).quiet = true;
    }

    /// The interface gave the terminal back: prints what was kept, and what
    /// comes from now on.
    pub(super) fn speak(&self) {
        let mut said = lock(&self.0.said);
        said.quiet = false;
        if said.left_out > 0 {
            say!("({} printed {} more lines before these)", self.0.name, said.left_out);
            said.left_out = 0;
        }
        print(&std::mem::take(&mut said.kept));
    }

    /// Closes the connection and waits for the command to end, which takes as
    /// long as the other side needs to stop. One that goes on after that is
    /// ended.
    pub(super) fn finish(&self) {
        let _ = self.0.connection.shutdown(Shutdown::Both);
        let name = &self.0.name;
        if self.0.ends_within(Duration::from_secs(2)).is_some() {
            return;
        }
        say!("waiting for {name} to end (press Ctrl-C to stop it)");
        if self.0.ends_within(PATIENCE).is_some() {
            return;
        }
        say!("{name} is still running after its connection was closed, so memlive stops it");
        let pid = lock(&self.0.child).id();
        // SAFETY: plain signal delivery to our own child, not waited for yet,
        // so that the pid is still its.
        unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) };
        if self.0.ends_within(Duration::from_secs(2)).is_none() {
            let _ = lock(&self.0.child).kill();
            if self.0.ends_within(Duration::from_secs(1)).is_none() {
                say!("memlive could not stop {name} (pid {pid})");
            }
        }
    }

    /// Why nothing is served: how the command ended, which closed the
    /// connection before that, and what may help. What it said has been
    /// printed.
    pub(super) fn ended_early(&self) -> anyhow::Error {
        self.finish();
        let status = self.0.ends_within(Duration::ZERO);
        let advice = advice(status, &lock(&self.0.said).latest);
        let advice = advice.map(|a| format!("\n\n{a}")).unwrap_or_default();
        anyhow!("{} before memlive could collect anything there{advice}", self.0.described(status))
    }
}

impl Drop for Carrier {
    fn drop(&mut self) {
        if !matches!(lock(&self.0.child).try_wait(), Ok(Some(_))) {
            self.finish();
        }
        self.speak();
    }
}

impl Running {
    /// How the command ended and what it said last, as "ssh ended with exit
    /// status 255: Connection reset by peer"; or that it has closed the
    /// connection, if it goes on.
    pub(super) fn how_it_ended(&self) -> String {
        let how = self.described(self.ends_within(Duration::from_secs(1)));
        match lock(&self.said).latest.lines().rfind(|line| !line.trim().is_empty()) {
            Some(last) => format!("{how}: {}", last.trim()),
            None => how,
        }
    }

    /// `status`, with which the command ended unless it goes on, in words.
    fn described(&self, status: Option<ExitStatus>) -> String {
        let name = &self.name;
        let Some(status) = status else { return format!("{name} closed the connection") };
        match (status.code(), status.signal()) {
            (Some(0), _) | (None, None) => format!("{name} ended"),
            (Some(code), _) => format!("{name} ended with exit status {code}"),
            (None, Some(signal)) => format!("{name} was ended by signal {signal}"),
        }
    }

    /// How the command ended, all it said read, if it ends within `time`.
    fn ends_within(&self, time: Duration) -> Option<ExitStatus> {
        let deadline = Instant::now() + time;
        let status = loop {
            match lock(&self.child).try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if Instant::now() < deadline => {}
                _ => return None,
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        // Its messages end with it, unless a program it left running holds
        // their pipe, as ssh's master process of a shared connection may.
        let deadline = Instant::now() + Duration::from_millis(200);
        while !lock(&self.said).ended && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        Some(status)
    }

    /// Reads what the command says until it ends.
    fn listen(&self, mut messages: ChildStderr) {
        let (mut buf, mut rest) = ([0u8; 4096], Vec::new());
        loop {
            match messages.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => rest.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
            let text = shown(&whole(&mut rest));
            lock(&self.said).add(&text);
        }
        let mut said = lock(&self.said);
        said.add(&shown(&String::from_utf8_lossy(&rest)));
        said.ended = true;
    }
}

/// Whether `command` starts a `memlive serve` that listens at a socket: no word
/// of it says --stdio. A word may hold several, quoted for the shell there.
fn listens(command: &[OsString]) -> bool {
    let words: Vec<String> = command
        .iter()
        .flat_map(|w| w.to_string_lossy().split_whitespace().map(str::to_owned).collect::<Vec<_>>())
        .collect();
    let serve =
        words.windows(2).any(|w| Path::new(&w[0]).file_name().is_some_and(|n| n == "memlive") && w[1] == "serve");
    serve && !words.iter().any(|w| w == "--stdio")
}

/// What may help with a command that ended with `status` before it served
/// anything, going by what it said last; None where that says enough.
fn advice(status: Option<ExitStatus>, said: &str) -> Option<&'static str> {
    let says = |what: &[&str]| what.iter().any(|w| said.contains(w));
    // Memlive's own word on a process it may not read names sudo too.
    if says(&["belongs to another user"]) {
        return Some(
            "memlive needs root to watch the processes of other users. Put `sudo -n` before memlive in the command. \
             sudo can't ask for a password there: see \"Root on the other machine\" in MANUAL.md.",
        );
    }
    if said.contains("sudo") && says(&["password", "authentication", "terminal"]) {
        return Some(
            "sudo can't ask for a password there, because it has no terminal (and `ssh -t` would break the \
             connection). See \"Root on the other machine\" in MANUAL.md for a sudo rule that needs no password.",
        );
    }
    if says(&["unexpected argument '--stdio'"]) {
        return Some(
            "The memlive on the other side is too old and does not have --stdio. Install the same version on \
                     both sides.",
        );
    }
    let missing = said.lines().any(|line| line.contains("memlive") && line.contains("not found"));
    if missing || status.and_then(|s| s.code()) == Some(127) {
        return Some(
            "memlive must be installed on the other side too. If it is, use its full path in the command, for \
             example /usr/local/bin/memlive: ssh and sudo often look in fewer directories than your shell.",
        );
    }
    None
}

impl Said {
    fn add(&mut self, text: &str) {
        if self.quiet {
            self.kept.push_str(text);
            self.left_out += keep_the_end(&mut self.kept, KEPT);
        } else {
            print(text);
        }
        self.latest.push_str(text);
        keep_the_end(&mut self.latest, 4 << 10);
    }
}

/// Drops lines at the start of `text` until it is at most `most` bytes long,
/// and the start of the last one if that alone is longer; gives how many
/// lines.
fn keep_the_end(text: &mut String, most: usize) -> usize {
    let over = text.len().saturating_sub(most);
    if over == 0 {
        return 0;
    }
    let cut = match text.as_bytes()[over..].iter().position(|&b| b == b'\n') {
        Some(at) => over + at + 1,
        None => (over..=text.len()).find(|&at| text.is_char_boundary(at)).unwrap_or(text.len()),
    };
    text.drain(..cut).filter(|&c| c == '\n').count()
}

/// Takes the whole characters out of `bytes`. One whose last bytes are still to
/// come stays, and so does a carriage return, which may begin a line's end.
fn whole(bytes: &mut Vec<u8>) -> String {
    let len = bytes.len();
    let unfinished = (1..=3.min(len)).find(|&back| {
        let end = &bytes[len - back..];
        end == b"\r" || std::str::from_utf8(end).is_err_and(|e| e.valid_up_to() == 0 && e.error_len().is_none())
    });
    let taken: Vec<u8> = bytes.drain(..len - unfinished.unwrap_or(0)).collect();
    String::from_utf8_lossy(&taken).into_owned()
}

/// `text`, from the other side, as it may be printed here: ssh ends its lines
/// with a carriage return too.
fn shown(text: &str) -> String {
    printable_lines(&text.replace("\r\n", "\n").replace('\t', "    ")).into_owned()
}

/// Prints `text` on standard error as it is, whatever becomes of that.
fn print(text: &str) {
    let _ = std::io::stderr().write_all(text.as_bytes());
}

/// The command that runs `program` as the user would: it gets the limit on
/// open files back that memlive started with.
#[cfg(feature = "collect")]
fn plain(program: &OsString, args: &[OsString]) -> Command {
    mlv_proc::launch::command_on_terminal(program, args)
}

#[cfg(not(feature = "collect"))]
fn plain(program: &OsString, args: &[OsString]) -> Command {
    let mut cmd = Command::new(program);
    cmd.args(args);
    cmd
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A character or a line's end whose bytes come in two pieces is printed
    /// whole, and what no terminal should act on is escaped.
    #[test]
    fn messages_are_passed_on_in_whole_characters() {
        let said = "caf\u{e9} \u{1f980}\r\nConnection closed.\r\n\tby \u{1b}]0;x\u{7}";
        let want = "caf\u{e9} \u{1f980}\nConnection closed.\n    by \\u{1b}]0;x\\u{7}";
        for cut in 0..=said.len() {
            let mut rest = said.as_bytes()[..cut].to_vec();
            let mut passed = shown(&whole(&mut rest));
            assert!(rest.len() < 4, "{cut}: {rest:?} held back");
            rest.extend_from_slice(&said.as_bytes()[cut..]);
            passed.push_str(&shown(&whole(&mut rest)));
            assert_eq!(passed, want, "cut at {cut}");
            assert!(rest.is_empty());
        }
        // A prompt without an end of line is not held back, nor what is no
        // text.
        assert_eq!(whole(&mut b"Password: ".to_vec()), "Password: ");
        assert_eq!(whole(&mut b"\xff\xffok".to_vec()), "\u{fffd}\u{fffd}ok");
    }

    /// What a command says while the interface has the terminal is bounded: the
    /// latest lines are kept, and one line alone does not grow without end.
    #[test]
    fn the_latest_messages_are_kept() {
        let mut said = Said { quiet: true, ..Said::default() };
        for i in 0..10_000 {
            said.add(&format!("message {i}\n"));
        }
        assert!(said.kept.len() <= KEPT && said.kept.ends_with("message 9999\n"));
        let lines = said.kept.lines().count();
        assert!(said.kept.starts_with("message ") && lines > 1000);
        assert_eq!(lines + said.left_out, 10_000);
        for _ in 0..100 {
            said.add(&"\u{e9}".repeat(1000));
        }
        assert!(said.kept.len() <= KEPT && said.latest.len() <= 4 << 10);
        assert_eq!(said.left_out, 10_000);
    }

    /// `memlive serve` without --stdio would wait at its socket for ever, and
    /// the viewer with it.
    #[test]
    fn a_serve_that_listens_is_told_from_one_that_answers() {
        let listens = |command: &str| super::listens(&command.split('|').map(OsString::from).collect::<Vec<_>>());
        assert!(listens("ssh|box|memlive|serve|1234"));
        assert!(listens("ssh|box|cd /srv && sudo -n /opt/memlive serve -f 1234"));
        assert!(!listens("ssh|box|memlive|serve|--stdio|1234"));
        assert!(!listens("ssh|box|cd /srv && memlive serve -f --stdio -- ./prog"));
        assert!(!listens("ssh|box|./watch-it|serve"));
    }

    /// The usual failures get a word on what to do; ssh's own say enough.
    #[test]
    fn the_usual_failures_are_explained() {
        let ended = |code: i32, said: &str| advice(Some(ExitStatus::from_raw(code << 8)), said).unwrap_or_default();
        for said in [
            "sudo: a password is required\n",
            "sudo: a terminal is required to read the password; either use ssh's -t option or configure an askpass \
             helper\nsudo: a password is required\n",
            "sudo: interactive authentication is required\n",
            "sudo: A terminal is required to authenticate\n",
        ] {
            assert!(ended(1, said).contains("can't ask for a password"), "{said}");
        }
        let refused = "Error: permission denied for /proc/1/maps: the process belongs to another user. Run memlive as \
                       that user, or with sudo\n";
        assert!(ended(1, refused).contains("Put `sudo -n` before memlive"));
        assert!(ended(127, "bash: line 1: memlive: command not found\n").contains("full path"));
        assert!(ended(1, "sudo: memlive: command not found\n").contains("full path"));
        assert!(ended(1, "sudo: 'memlive': command not found\n").contains("full path"));
        assert!(ended(127, "sh: 1: memlive: not found\n").contains("full path"));
        assert!(ended(2, "error: unexpected argument '--stdio' found\n").contains("too old"));
        assert_eq!(ended(255, "ssh: connect to host box port 22: Connection refused\n"), "");
        assert_eq!(ended(1, "Error: there is no process with ID 1234\n"), "");
        assert_eq!(ended(1, "Error: the-program: command not found\n"), "");
    }
}
