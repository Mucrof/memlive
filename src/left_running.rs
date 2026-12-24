//! Which processes go on once memlive has ended the program that started them.
//! memlive ends only what it started itself: a process that a program puts in
//! the background may be meant to go on. It names them, so that they can be
//! ended by hand.

use std::sync::Arc;

use mlv_proc::exit::start_time;
use mlv_proc::target::{Pin, is_alive, read_children, read_thread_ids};

/// Most processes looked at.
const MOST: usize = 1000;

/// Most processes named.
const NAMED: usize = 5;

/// The processes that a program has started, and those that these have started.
/// Made before memlive ends the program: its children have another parent then.
#[derive(Clone, Default)]
pub(super) struct Descendants(Vec<Descendant>);

#[derive(Clone)]
struct Descendant {
    pid: u32,
    name: Arc<str>,
    /// When it started: another process can have its pid later.
    started: Option<u64>,
}

impl Descendants {
    pub(super) fn of(program: &Pin) -> Descendants {
        let mut found: Vec<Descendant> = Vec::new();
        let mut parents = vec![program.pid()];
        while let Some(parent) = parents.pop()
            && found.len() < MOST
        {
            let threads = read_thread_ids(parent).unwrap_or_default();
            for (pid, name) in read_children(parent, threads) {
                found.push(Descendant { pid, name, started: start_time(pid) });
                parents.push(pid);
            }
        }
        // Its pid may have been another process's by then.
        if program.ended() { Descendants::default() } else { Descendants(found) }
    }

    /// Adds those of `others`, of the next run of the program, that still run.
    pub(super) fn add(&mut self, others: Descendants) {
        self.0.extend(others.0);
        self.0.retain(Descendant::runs);
    }

    /// Names those that still run now that memlive has ended the program, which
    /// is called `name`. None if none does.
    pub(super) fn still_running(&self, name: &str) -> Option<String> {
        let run = self.0.iter().filter(|d| d.runs());
        let run: Vec<String> = run.map(|d| format!("{} ({})", d.pid, d.name)).collect();
        let (named, more) = run.split_at(run.len().min(NAMED));
        let more = if more.is_empty() { String::new() } else { format!(" and {} more", more.len()) };
        let (processes, them) = match run.len() {
            0 => return None,
            1 => ("1 process that it started still runs".to_string(), "it"),
            n => (format!("{n} processes that it started still run"), "them"),
        };
        let list = named.join(", ");
        let text = format!("memlive ended {name}, but {processes}: {list}{more}. memlive does not end {them}");
        Some(mlv_core::text::printable(&text).into_owned())
    }

    /// The same as a line of a report, or nothing.
    pub(super) fn line(&self, name: &str) -> String {
        self.still_running(name).map(|text| text + "\n").unwrap_or_default()
    }
}

impl Descendant {
    fn runs(&self) -> bool {
        self.started.is_some() && start_time(self.pid) == self.started && is_alive(self.pid)
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead as _, BufReader};
    use std::process::{Command, Stdio};
    use std::time::Duration;

    use super::*;

    /// The processes that go on are named, and those that ended as well are not.
    #[test]
    fn the_processes_that_go_on_are_named() {
        let script = "sleep 1000 >&- & sleep 1000 >&- & echo started; wait";
        let mut shell = Command::new("sh").args(["-c", script]).stdout(Stdio::piped()).spawn().expect("starting sh");
        BufReader::new(shell.stdout.take().unwrap()).read_line(&mut String::new()).unwrap();
        let pin = Pin::new(shell.id()).unwrap();
        // The shell's copies execute sleep a moment later.
        let started = loop {
            let found = Descendants::of(&pin);
            if found.0.iter().all(|d| &*d.name == "sleep") {
                break found;
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        shell.kill().unwrap();
        shell.wait().unwrap();
        let end = |pid: u32| {
            // SAFETY: a signal to a process that this test started.
            assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) }, 0);
            while is_alive(pid) {
                std::thread::sleep(Duration::from_millis(5));
            }
        };
        let pids: Vec<u32> = started.0.iter().map(|d| d.pid).collect();
        let mut of_all_runs = Descendants::default();
        of_all_runs.add(started.clone());
        let two = started.still_running("sh");
        end(pids[0]);
        let one = started.still_running("sh");
        of_all_runs.add(Descendants::default());
        let left = of_all_runs.0.iter().map(|d| d.pid).collect::<Vec<u32>>();
        end(pids[1]);
        assert_eq!(pids.len(), 2);
        let (a, b) = (pids[0], pids[1]);
        let said =
            format!("2 processes that it started still run: {a} (sleep), {b} (sleep). memlive does not end them");
        assert_eq!(two.unwrap(), format!("memlive ended sh, but {said}"));
        let said = format!("1 process that it started still runs: {b} (sleep). memlive does not end it");
        assert_eq!(one.unwrap(), format!("memlive ended sh, but {said}"));
        assert_eq!(started.still_running("sh"), None);
        assert_eq!((left, of_all_runs.line("sh")), (vec![b], String::new()), "over several runs of the program");
        assert!(Descendants::of(&pin).0.is_empty(), "the pid of a program that ended is looked at");
    }
}
