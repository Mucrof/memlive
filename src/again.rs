//! `memlive run`, whose program `Ctrl+R` starts again. The run before ends as with
//! `q`, and the next one goes on in the same terminal and the same view
//! ([`mlv_tui::Between`]).
//!
//! Nothing of the old run is left by then: both may want the same port or file. What
//! would keep the program from starting is looked for before the old one is ended
//! ([`WhyNot`]). A compiler can still take the file away after that. memlive then says
//! so, and the user says when to try again.

use std::ffi::OsString;
use std::io::ErrorKind;
use std::path::PathBuf;

use anyhow::Result;
use mlv_core::text::{printable, without_error_numbers};
use mlv_format::output;
use mlv_proc::launch::{self, NotExecuted};
use mlv_proc::trial;
use mlv_tui::Between;

use crate::cli::{LaunchArgs, PollArgs, SessionArgs};
use crate::collectors::{
    Launch, ProgramIo, Turn, Watched, cancel_launch, launched_summary, prepare_launch, watch_with,
};
use crate::left_running::Descendants;
use crate::run_as::{self, Person};
use crate::signals;

/// What `memlive run` was asked for.
pub(super) struct Run {
    pub(super) command: Vec<OsString>,
    pub(super) output: Option<PathBuf>,
    pub(super) poll: PollArgs,
    pub(super) session: SessionArgs,
    pub(super) launch: LaunchArgs,
}

impl Run {
    /// Runs the program, and again as often as the user asks for it. At the end, memlive
    /// says all there is to say of the last run, and of those before it what stays.
    pub(super) fn run(self) -> Result<()> {
        let launch = self.prepare()?;
        // Told to leave meanwhile: the program never runs.
        if signals::asked_to_leave() {
            return cancel_launch(launch, &self.command, self.session.log.as_deref());
        }
        // The line is still in the terminal once the interface has closed.
        if let Some(person) = &launch.person {
            say!("{}", person.runs_it());
        }
        let mut run = self.watch(launch, &self.session, Turn { again: Some(self.can_start()), ..Turn::default() })?;
        let (mut files, mut left) = (String::new(), Descendants::default());
        let result = loop {
            let Some(terminal) = run.terminal.take() else { break run.result };
            match self.next(terminal, &run) {
                Ok(Some(next)) => {
                    files.push_str(&run.files);
                    left.add(run.left);
                    run = next;
                }
                Ok(None) => break Ok(()),
                Err(e) => break Err(e),
            }
        };
        left.add(run.left);
        signals::end_at_once(&[libc::SIGTERM, libc::SIGHUP, libc::SIGINT]);
        crate::wrapped::report(&[run.said, files, run.files, left.line(&self.name())].concat());
        result
    }

    /// The run after `last`, on the terminal that it left. None if the user or a signal has
    /// memlive leave before the program runs.
    fn next(&self, terminal: Between, last: &Watched) -> Result<Option<Watched>> {
        give_memory_back();
        let mut terminal = Some(terminal);
        let mut session = self.session.clone();
        loop {
            // Beside the recordings of the runs before.
            session.record = self.session.record.as_ref().map(|path| output::free_path(path, 2));
            let started = self.prepare().and_then(|launch| {
                if signals::asked_to_leave() {
                    return Ok(None);
                }
                let mut says = format!("started {} again, as process {}", self.name(), launch.held.pid());
                if let Some(left) = last.left.still_running(&self.name()) {
                    says = format!("{says}. {left}");
                }
                let turn = Turn { again: Some(self.can_start()), on: Some((&mut terminal, says)), ..Turn::default() };
                self.watch(launch, &session, turn).map(Some)
            });
            let e = match started {
                Ok(ran) => return Ok(ran),
                Err(e) => e,
            };
            // Without it, the interface has been there, and the program with it.
            let Some(terminal) = &mut terminal else { return Err(e) };
            let WhyNot { why, .. } = WhyNot::of(&e, &self.command[0]);
            if !terminal.ask(&format!("{why}. Ctrl+R: try again, q: quit"))? {
                return Ok(None);
            }
        }
    }

    fn prepare(&self) -> Result<Launch> {
        prepare_launch(&self.command, ProgramIo::Away(self.output.as_deref()), &self.poll, &self.launch)
    }

    fn watch(&self, launch: Launch, session: &SessionArgs, turn: Turn) -> Result<Watched> {
        let pid = launch.held.pid();
        watch_with(pid, &self.poll, session, launched_summary(pid, &self.command), Some(launch), turn)
    }

    /// The program's name, as the header has it.
    fn name(&self) -> String {
        launched_summary(0, &self.command).name
    }

    /// Finds out for the interface whether the program could be started now.
    fn can_start(&self) -> mlv_tui::CanStart {
        let (command, as_root) = (self.command.clone(), self.launch.as_root);
        Box::new(move || {
            try_to_start(&command, as_root).map_err(|e| {
                let WhyNot { why, until } = WhyNot::of(&e, &command[0]);
                format!("{why}. Press Ctrl+R again once {until}")
            })
        })
    }
}

/// Gives most of what the last run has freed back to the system. malloc keeps it, in a
/// part for each thread. The threads of the next run get these parts in another order. So
/// over many runs, each part would grow to what the most demanding thread needs. Only what
/// is free at the end of each part still does.
fn give_memory_back() {
    // SAFETY: it has no preconditions.
    unsafe { libc::malloc_trim(0) };
}

/// Has the kernel execute the program as [`prepare_launch`] would start it, but not run
/// it.
fn try_to_start(command: &[OsString], as_root: bool) -> Result<()> {
    let Some((program, rest)) = command.split_first() else { return Ok(()) };
    let person = Person::for_a_program(as_root)?;
    run_as::resolve(program, person.as_ref())?;
    let mut cmd = launch::command(program, rest, None)?;
    if let Some(person) = &person {
        person.dress(&mut cmd);
    }
    trial::can_execute(&program.to_string_lossy(), cmd, person.map(|person| person.identity))?;
    Ok(())
}

/// Why the program cannot be started again now.
struct WhyNot {
    why: String,
    /// What the user can wait for.
    until: &'static str,
}

impl WhyNot {
    fn of(e: &anyhow::Error, program: &OsString) -> WhyNot {
        let cannot = |because: &str| {
            let program = program.to_string_lossy();
            format!("memlive cannot start {} again now, because {because}", printable(&program))
        };
        // A script can be there, and the program that it names not.
        let is_gone = launch::resolve(program).is_err_and(|e| e.is_missing());
        match e.chain().find_map(|e| e.downcast_ref::<NotExecuted>()).map(|e| e.kind) {
            Some(ErrorKind::NotFound) if is_gone => WhyNot { why: cannot("its file is missing"), until: "it is there" },
            Some(ErrorKind::ExecutableFileBusy) => {
                WhyNot { why: cannot("its file is still being written"), until: "that is done" }
            }
            _ => {
                WhyNot { why: without_error_numbers(&printable(&format!("{e:#}"))).into(), until: "it can be started" }
            }
        }
    }
}
