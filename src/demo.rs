//! `memlive demo`: a list of scenarios, each a program of memlive's own that is
//! started as `memlive run` starts one, with a tour that leads through what its
//! memory shows (see [`mlv_demo`]).

use std::ffi::{CString, OsString};
use std::fs::{DirBuilder, OpenOptions, Permissions};
use std::io::{PipeWriter, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

use anyhow::{Context, Result, bail};
use clap::Parser as _;
use mlv_core::site::SiteRule;
use mlv_tui::TargetSummary;
use mlv_tui::tour::list::List;
use mlv_tui::tour::{Scenario, Tour};

use crate::cli::{Cli, Command};
use crate::collectors::{ProgramIo, Turn, cancel_launch, launched_summary, prepare_launch, watch_with};
use crate::rewind::is_gone;
use crate::signals;

/// Directories with the program start with this, and end in the pid of the
/// memlive that made them.
const PREFIX: &str = "memlive-demo-";

/// Runs the scenario `name`, then those chosen from the list, until the user
/// leaves it.
pub(super) fn demo(name: Option<&str>) -> Result<()> {
    if mlv_demo::PROGRAM.is_empty() || !mlv_trace::agent::built_in() {
        bail!(
            "this memlive was built without the demo program or the preload agent (see the warnings printed during \
               the build)"
        );
    }
    // The list leaves on a signal as a session's interface does.
    signals::leave_on(&mlv_tui::LEAVE, &[libc::SIGTERM, libc::SIGHUP, libc::SIGINT]);
    let mut program = Program::write()?;
    let mut list = List::new(mlv_demo::SCENARIOS);
    let mut next = name.and_then(mlv_demo::scenario);
    loop {
        let Some(scenario) = next.take().map_or_else(|| list.choose(), |s| Ok(Some(s)))? else { return Ok(()) };
        let (finished, report) = run(scenario, &mut program)?;
        // Nobody is there to read the list, or wants to.
        if signals::asked_to_leave() || mlv_tui::HUNG_UP.load(Ordering::Relaxed) {
            mlv_tui::quiet_if_hung_up();
            signals::end_at_once(&[libc::SIGTERM, libc::SIGHUP, libc::SIGINT]);
            crate::wrapped::report(&report);
            return Ok(());
        }
        list.ended(scenario.name, finished, report);
    }
}

/// Runs `scenario` as `memlive run` would its program. Returns whether the user
/// came to its last step, and what memlive has to say at the end.
fn run(scenario: &'static Scenario, program: &mut Program) -> Result<(bool, String)> {
    // The last one may have told sites apart by line (`L`).
    SiteRule::split_by_line(false);
    let path = program.named(scenario.name)?;
    let mut args: Vec<OsString> = vec!["memlive".into(), "run".into()];
    args.extend(scenario.follows_forks.then(|| "-f".into()));
    args.extend(["--".into(), path.into()]);
    let Command::Run { poll, session, launch, command, .. } = Cli::try_parse_from(args)?.command else {
        unreachable!("parsed from a command line of `run`")
    };
    let (input, acts) = std::io::pipe().context("cannot create a pipe")?;
    let held = prepare_launch(&command, ProgramIo::Asked(&input), &poll, &launch)?;
    drop(input);
    if let Some(why) = held.without_agent() {
        bail!("the demo needs the preload agent to trace its program, and the agent cannot be used here: {why}");
    }
    if signals::asked_to_leave() {
        cancel_launch(held, &command, None)?;
        return Ok((false, String::new()));
    }
    let tour = Tour::new(scenario, Box::new(move || ask(&acts)));
    let finished = tour.finished();
    let pid = held.held.pid();
    // The header and the report name the scenario, not the directory that its
    // program happens to be in.
    let target = TargetSummary { cmdline: scenario.name.into(), ..launched_summary(pid, &command) };
    let name = target.name.clone();
    let ended = watch_with(pid, &poll, &session, target, Some(held), Turn { tour: Some(tour), ..Turn::default() })?;
    let report = ended.report(&name);
    ended.result?;
    Ok((finished.load(Ordering::Relaxed), report))
}

/// Asks the program at the other end for its next act. One that has ended is
/// not told, and the tour says that it has.
fn ask(mut acts: &PipeWriter) {
    let _ = acts.write_all(b"\n");
}

/// The program's file, in a directory of its own that only this user may enter.
/// With sudo, the file is root's, and anyone may run it but nobody can put another in
/// its place: the program runs as the person who ran sudo. It is removed when memlive
/// is done with it.
///
/// A file rather than one in memory, which a program can run from as well:
/// memlive reads a program's functions from its file, by the path that
/// `/proc/PID/maps` gives.
struct Program {
    dir: PathBuf,
    /// Its name now: that of the scenario it runs, or ran last.
    path: PathBuf,
}

impl Program {
    fn write() -> Result<Program> {
        let mut refused = Vec::new();
        for parent in parents() {
            remove_stale(&parent);
            match Program::write_under(&parent) {
                Ok(program) => return Ok(program),
                Err(e) => refused.push(format!("{}: {e:#}", parent.display())),
            }
        }
        bail!("found no directory from which the demo program can run:\n  {}", refused.join("\n  "))
    }

    fn write_under(parent: &Path) -> Result<Program> {
        if !may_execute(parent) {
            bail!("programs cannot run from there (it is mounted noexec)");
        }
        let mode = if is_root() { 0o755 } else { 0o700 };
        let dir = parent.join(format!("{PREFIX}{}", std::process::id()));
        DirBuilder::new().mode(mode).create(&dir).context("cannot create a directory")?;
        // Removed again if writing the file fails.
        let program = Program { path: dir.join("demo"), dir };
        let mut file = OpenOptions::new().write(true).create_new(true).mode(mode).open(&program.path)?;
        file.write_all(mlv_demo::PROGRAM).context("cannot write the program")?;
        // Whatever the umask took away.
        for path in [&program.dir, &program.path] {
            std::fs::set_permissions(path, Permissions::from_mode(mode)).context("cannot let the program run")?;
        }
        Ok(program)
    }

    /// Its path, with `name` for the file's: what the header shows.
    fn named(&mut self, name: &str) -> Result<PathBuf> {
        let path = self.dir.join(name);
        std::fs::rename(&self.path, &path).context("cannot rename the demo's program")?;
        self.path.clone_from(&path);
        Ok(path)
    }
}

impl Drop for Program {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Where the program may go, best first: the user's runtime directory, the
/// temporary one, and for systems that run nothing from either, the user's own.
/// As root only the temporary one, in which no other user can put a program in
/// place of this one.
fn parents() -> Vec<PathBuf> {
    let temporary = std::env::temp_dir();
    if is_root() {
        return vec![temporary];
    }
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let runtime = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
    runtime.into_iter().chain([temporary]).chain(home).collect()
}

fn is_root() -> bool {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() == 0 }
}

/// Whether the file system that holds `dir` lets programs be run.
fn may_execute(dir: &Path) -> bool {
    let Ok(dir) = CString::new(dir.as_os_str().as_encoded_bytes()) else { return false };
    // SAFETY: statvfs is plain data, which the call fills.
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: a valid path and an out-parameter of the right type.
    let read = unsafe { libc::statvfs(dir.as_ptr(), &mut st) } == 0;
    read && st.f_flag & libc::ST_NOEXEC == 0
}

/// Removes what a memlive that was killed left under `parent`.
fn remove_stale(parent: &Path) {
    let Ok(entries) = std::fs::read_dir(parent) else { return };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let owner = name.to_str().and_then(|n| n.strip_prefix(PREFIX)).and_then(|pid| pid.parse().ok());
        if owner.is_some_and(is_gone) {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}
