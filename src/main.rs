//! memlive: a live, zoomable memory-layout viewer for Linux processes.
//!
//! This binary only parses the command line and connects the pieces: a
//! collector from `mlv-proc` feeds events through a channel into the
//! interface from `mlv-tui`.

// Without the collectors, what only they use is left unused.
#![cfg_attr(not(feature = "collect"), allow(dead_code, unused_imports))]

use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use clap::Parser as _;
#[cfg(feature = "collect")]
use mlv_proc::{launch, target};

use crate::cli::{Cli, Command, Level, ServeTarget, serve_target};
#[cfg(feature = "collect")]
use crate::collectors::{ProgramIo, cancel_launch, launched_summary, prepare_launch, summary, watch};
#[cfg(feature = "collect")]
use crate::doctor::{agent_checks, ebpf_checks};
#[cfg(feature = "collect")]
use crate::record::record;
use crate::record::{FlightArgs, RecordArgs};
use crate::replay::{export, replay};
use crate::rewind::remove_stale_rewind_files;

/// Prints a line on standard error, as `eprintln!` does, but a write that
/// fails is no panic. `record` prints to a terminal that can hang up
/// without a word to it, when the shell that leads its session ignores
/// SIGHUP, and it goes on recording then; `serve` has to stop the program it
/// started although the ssh connection its messages went through is gone;
/// `main` prints its error. The numbers of the system's errors are left out.
macro_rules! say {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let text = format!($($arg)*);
        let _ = writeln!(std::io::stderr(), "{}", mlv_core::text::without_error_numbers(&text));
    }};
}

mod cli;
#[cfg(feature = "collect")]
mod collectors;
#[cfg(feature = "collect")]
mod corefile;
#[cfg(feature = "collect")]
mod debuginfod;
#[cfg(feature = "collect")]
mod demo;
#[cfg(feature = "collect")]
mod doctor;
#[cfg(feature = "collect")]
mod family;
#[cfg(feature = "collect")]
mod follow;
#[cfg(feature = "collect")]
mod left_running;
mod record;
mod remote;
mod repair;
mod replay;
mod rewind;
#[cfg(feature = "collect")]
mod signals;

/// CLOCK_MONOTONIC, the clock of every event (mlv-proc's, without needing
/// mlv-proc).
fn monotonic_ns() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: `ts` is a valid, writable timespec.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

/// Fails where memlive cannot show its interface, before the command starts or
/// attaches to a program. The error names the command that needs no terminal.
fn needs_terminal(instead: &str) -> Result<()> {
    mlv_tui::check_terminal().map_err(|e| anyhow!("{e}, or use {instead}"))
}

/// What does without a terminal what `attach`, `top` and `run` do.
const RECORD: &str = "`memlive record`, which saves everything to a file";

/// The process the user picks from a list of those memlive may watch (all
/// of them as root), or None if they leave.
#[cfg(feature = "collect")]
fn pick_process() -> Result<Option<u32>> {
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    mlv_tui::picker::pick(uid)
}

/// Runs the command, and prints its error as Rust prints one returned by
/// `main`, through [`mlv_core::text::printable_lines`]: an error's context
/// may hold the program's text, such as its name or a file it maps, whose
/// escape sequences the terminal would act on.
fn main() -> std::process::ExitCode {
    // A collector's panic is its guard's to report, as a fault of the
    // session; others are told as Rust tells them, or, while the interface owns
    // the terminal, kept for after it.
    mlv_core::fault::install_hook();
    fail_writes_past_the_file_size_limit();
    let result = run_command();
    #[cfg(feature = "collect")]
    debuginfod::stop();
    for kept in mlv_core::fault::kept() {
        say!("memlive: {}", mlv_core::text::printable_lines(&kept));
    }
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            say!("Error: {}", mlv_core::text::printable_lines(&format!("{e:#}")));
            std::process::ExitCode::FAILURE
        }
    }
}

/// Makes a write past the file size limit (`RLIMIT_FSIZE`, as `ulimit -f`
/// sets it) fail with EFBIG, as other write errors do, instead of ending
/// memlive with SIGXFSZ. The agent's rings, files in memory larger than a
/// small limit, are then refused with a message, and a recording ends
/// properly. A handler that does nothing rather than SIG_IGN, which the
/// programs memlive starts would inherit: exec gives them the default back.
/// A SIGXFSZ ignored when memlive started stays ignored.
fn fail_writes_past_the_file_size_limit() {
    extern "C" fn nothing(_: libc::c_int) {}
    // SAFETY: sigaction with valid structures; the handler does nothing.
    unsafe {
        let mut old: libc::sigaction = std::mem::zeroed();
        if libc::sigaction(libc::SIGXFSZ, std::ptr::null(), &mut old) != 0 || old.sa_sigaction == libc::SIG_IGN {
            return;
        }
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = nothing as *const () as libc::sighandler_t;
        action.sa_flags = libc::SA_RESTART;
        libc::sigemptyset(&mut action.sa_mask);
        libc::sigaction(libc::SIGXFSZ, &action, std::ptr::null_mut());
    }
}

fn run_command() -> Result<()> {
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    let cli = Cli::try_parse_from(&args).unwrap_or_else(|e| cli::with_tip(e, &args).exit());
    #[cfg(feature = "collect")]
    launch::raise_open_files_limit();
    remove_stale_rewind_files();
    // Every model this process makes or reads tells sites by this rule,
    // set before the first.
    let _ = mlv_core::site::SiteRule::set_for_process(mlv_core::site::SiteRule::skipping(cli.command.site_skip()));
    #[cfg(feature = "collect")]
    {
        let servers = cli.command.names().map(|n| debuginfod::servers(n.debuginfod.as_deref())).transpose()?;
        let awaited = matches!(cli.command, Command::Record { .. }).then(record::awaited);
        debuginfod::set_up(servers.unwrap_or_default(), awaited)?;
    }
    match cli.command {
        #[cfg(feature = "collect")]
        Command::Attach { pid, poll, session, site_rule: _ } => {
            poll.config()?;
            needs_terminal(RECORD)?;
            let Some(pid) = pid.map_or_else(pick_process, |pid| Ok(Some(pid)))? else { return Ok(()) };
            let info = target::inspect(pid)?;
            watch(pid, &poll, &session, summary(&info, false), None)
        }
        #[cfg(feature = "collect")]
        Command::Top { poll, session, site_rule: _ } => {
            poll.config()?;
            needs_terminal(RECORD)?;
            let Some(pid) = pick_process()? else { return Ok(()) };
            let info = target::inspect(pid)?;
            watch(pid, &poll, &session, summary(&info, false), None)
        }
        #[cfg(feature = "collect")]
        Command::Run { program_output, output: _, poll, session, site_rule: _, launch, command } => {
            poll.config()?;
            needs_terminal(RECORD)?;
            signals::from_the_start();
            let held = prepare_launch(&command, ProgramIo::Away(program_output.as_deref()), &poll, &launch)?;
            // Told to leave meanwhile: the program never runs.
            if signals::asked_to_leave() {
                return cancel_launch(held, &command, session.log.as_deref());
            }
            let pid = held.held.pid();
            watch(pid, &poll, &session, launched_summary(pid, &command), Some(held))
        }
        #[cfg(feature = "collect")]
        Command::Record {
            pid,
            output,
            duration,
            program_output,
            level,
            every,
            threads,
            sites,
            keep_last,
            save_on,
            after,
            log,
            poll,
            site_rule: _,
            launch,
            command,
        } => {
            poll.config()?;
            let flight = match keep_last {
                Some(keep) => {
                    let mut triggers =
                        save_on.iter().map(|s| mlv_format::flight::Trigger::parse(s)).collect::<Result<Vec<_>>>()?;
                    if triggers.is_empty() {
                        triggers = vec![mlv_format::flight::Trigger::Crash, mlv_format::flight::Trigger::Signal];
                    }
                    Some(FlightArgs { keep, after: after.unwrap_or(Duration::from_secs(5)), triggers })
                }
                None => None,
            };
            let snapshots = (level == Level::Snapshots).then_some(every);
            let filter = mlv_core::filter::Filter { threads, sites, min_size: poll.min_alloc.unwrap_or(0) };
            let filter = match level {
                Level::Filtered if filter.keeps_all() => {
                    bail!("--level filtered needs --thread, --site or --min-alloc to choose the blocks")
                }
                Level::Filtered => Some(filter),
                _ if !filter.threads.is_empty() || !filter.sites.is_empty() => {
                    bail!("--thread and --site only work with --level filtered")
                }
                _ => None,
            };
            let args = RecordArgs { path: &output, duration, snapshots, filter, flight, log: log.as_deref() };
            match pid {
                Some(pid) => {
                    let info = target::inspect(pid)?;
                    record(pid, &poll, summary(&info, false), None, args)
                }
                None => {
                    signals::from_the_start();
                    let held = prepare_launch(&command, ProgramIo::Away(program_output.as_deref()), &poll, &launch)?;
                    // Told to leave meanwhile: the program never runs.
                    if signals::asked_to_leave() {
                        return cancel_launch(held, &command, args.log);
                    }
                    let pid = held.held.pid();
                    record(pid, &poll, launched_summary(pid, &command), Some(held), args)
                }
            }
        }
        #[cfg(feature = "collect")]
        Command::Serve { pid, serve, poll, launch, command } => {
            poll.config()?;
            match serve_target(pid, command)? {
                ServeTarget::Pid(pid) => {
                    if serve.program_output.is_some() {
                        bail!(
                            "--program-output only works if memlive serve starts the program, but process {pid} is \
                               already running"
                        )
                    }
                    let info = target::inspect(pid)?;
                    remote::serve(remote::Served::Running(pid, summary(&info, false)), &poll, serve)
                }
                ServeTarget::Program(command) => {
                    remote::serve(remote::Served::Started(&command, &launch), &poll, serve)
                }
            }
        }
        Command::View { socket, record, no_dvr, rewind_limit, site_rule: _, command } => {
            let serve = socket.as_deref().map_or(remote::Reached::By(&command), remote::Reached::At);
            remote::view(serve, record, no_dvr, rewind_limit)
        }
        #[cfg(feature = "collect")]
        Command::Core { file, files, names: _ } => corefile::open(&file, &files),
        #[cfg(feature = "collect")]
        Command::Demo { scenario } => {
            mlv_tui::check_terminal()?;
            demo::demo(scenario.as_deref())
        }
        Command::Replay { files, site_rule: _ } => {
            needs_terminal("`memlive export`, which writes the data of a recording to a file")?;
            replay(&files)
        }
        Command::Repair { file, output, in_place } => repair::repair(&file, output, in_place),
        Command::Export { file, format, at, range, redact, cast, output, site_rule: _ } => {
            export(&file, format, at, range, redact, &cast, output)
        }
        #[cfg(feature = "collect")]
        Command::Doctor { pid } => {
            // Of no process there is nothing to check, as there is none to
            // attach to.
            pid.map(target::read_status).transpose()?;
            let mut report = mlv_proc::doctor::run(pid);
            // The target's own section, last, takes how attaching traces it.
            if let (Some(pid), Some((title, checks))) = (pid, report.sections.last_mut())
                && title.starts_with("Target")
            {
                checks.extend(doctor::target_checks(pid));
            }
            if let Some((pid, names)) = pid.map(|pid| (pid, doctor::names_checks(pid)))
                && !names.is_empty()
            {
                report.sections.push((format!("Names of the functions in {pid}"), names));
            }
            if let Some((_, settings)) = report.sections.get_mut(1) {
                settings.push(doctor::debuginfod_check());
            }
            // After "Kernel features", before the target's own section.
            let at = report.sections.len().min(3);
            report.sections.insert(at, ebpf_checks());
            report.sections.insert(at, agent_checks());
            print!("{report}");
            Ok(())
        }
    }
}
