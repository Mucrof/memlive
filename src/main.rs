//! mviewer: a live, zoomable memory-layout viewer for Linux processes.
//!
//! This binary only parses the command line and connects the pieces: a
//! collector from `mv-proc` feeds events through a channel into the
//! interface from `mv-tui`.

use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::{Arc, mpsc};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};
use mv_core::Message;
use mv_core::focus::Focus;
use mv_proc::{
    PollConfig, Poller, ProcessMemory, ResidencyConfig, ResidencyWatcher, SharedMaps, doctor, launch, target,
};
use mv_tui::{App, TargetSummary};

#[derive(Parser)]
#[command(name = "mviewer", version, about = "Live, zoomable memory-layout viewer for Linux processes")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Watch a running process.
    ///
    /// Works without root for processes of the same user: the address-space
    /// map comes from /proc/<pid>/maps, which needs only read access.
    Attach {
        /// Process id to watch.
        pid: u32,
        #[command(flatten)]
        poll: PollArgs,
    },
    /// Start a program and watch it from its first instruction, like strace.
    ///
    /// The program's stdin is /dev/null and its output is discarded unless
    /// --output is given, because the interface owns the terminal. Quitting
    /// mviewer terminates the program.
    Run {
        /// Append the program's stdout and stderr to this file.
        #[arg(long, short)]
        output: Option<PathBuf>,
        #[command(flatten)]
        poll: PollArgs,
        /// The program and its arguments (put them after `--`).
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<OsString>,
    },
    /// Report which kernel features and privileges are available, and
    /// optionally whether a given process can be observed.
    Doctor {
        /// Also check this process.
        pid: Option<u32>,
    },
}

#[derive(Args)]
struct PollArgs {
    /// Snapshots of the mapping list per second (1-100).
    #[arg(long, default_value_t = 10)]
    hz: u32,
    /// Seconds between smaps samples (per-mapping RSS, PSS and swap).
    /// smaps makes the kernel walk the target's page tables, so it is
    /// sampled less often than the mapping list.
    #[arg(long, default_value_t = 2.0)]
    smaps_every: f64,
    /// Never read smaps (no per-mapping RSS).
    #[arg(long)]
    no_smaps: bool,
    /// Do not scan page tables (no residency shading or page states).
    #[arg(long)]
    no_pages: bool,
}

impl PollArgs {
    fn config(&self) -> Result<PollConfig> {
        if !(1..=100).contains(&self.hz) {
            bail!("--hz must be between 1 and 100");
        }
        if !self.smaps_every.is_finite() || self.smaps_every < 0.1 {
            bail!("--smaps-every must be at least 0.1 seconds");
        }
        Ok(PollConfig {
            interval: Duration::from_millis(1000 / self.hz as u64),
            smaps_interval: (!self.no_smaps).then(|| Duration::from_secs_f64(self.smaps_every)),
            publish_maps: None,
        })
    }
}

fn summary(info: &target::TargetInfo, launched: bool) -> TargetSummary {
    TargetSummary {
        pid: info.pid,
        name: info.name.clone(),
        cmdline: info.cmdline.clone(),
        launched,
        residency: String::new(),
    }
}

/// Starts the collectors for `pid`, runs the interface and stops everything
/// when the user quits. `child` is the launched program in `run` mode.
fn watch(pid: u32, poll: &PollArgs, mut target: TargetSummary, child: Option<std::process::Child>) -> Result<()> {
    let mut cfg = poll.config()?;
    let (tx, rx) = mpsc::channel::<Message>();
    let focus = Arc::new(Focus::default());
    let maps = Arc::new(SharedMaps::default());
    // Residency first: it opens pagemap now, so a permission problem is
    // reported in the header rather than failing silently later.
    let residency = if poll.no_pages {
        target.residency = "off (--no-pages)".into();
        None
    } else {
        match ResidencyWatcher::spawn(pid, ResidencyConfig::default(), maps.clone(), focus.clone(), tx.clone()) {
            Ok(w) => {
                target.residency = w.method().label().into();
                cfg.publish_maps = Some(maps);
                Some(w)
            }
            Err(e) => {
                target.residency = format!("unavailable ({e:#})");
                None
            }
        }
    };
    // The poller owns a launched child: it collects the exit status and
    // terminates the program when dropped.
    let poller = Poller::spawn(pid, cfg, child, tx);
    let app = App::new(target).with_focus(focus).with_memory(Box::new(ProcessMemory::new(pid)));
    let result = mv_tui::run(app, rx);
    drop(residency);
    drop(poller);
    result
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Attach { pid, poll } => {
            poll.config()?;
            let info = target::inspect(pid)?;
            watch(pid, &poll, summary(&info, false), None)
        }
        Command::Run { output, poll, command } => {
            poll.config()?;
            let (program, args) = command.split_first().context("no program given")?;
            let child = launch::launch(program, args, output.as_deref())?;
            let pid = child.id();
            let info = match target::inspect(pid) {
                Ok(info) => info,
                // The program may already have exited (for example `true`).
                Err(_) => target::TargetInfo {
                    pid,
                    name: program.to_string_lossy().into_owned(),
                    cmdline: command.iter().map(|a| a.to_string_lossy()).collect::<Vec<_>>().join(" "),
                    exe: None,
                },
            };
            // We know exactly what we started; /proc/<pid>/cmdline can still
            // show the pre-exec state for a moment after the launch.
            let mut target = summary(&info, true);
            target.cmdline = command.iter().map(|a| a.to_string_lossy()).collect::<Vec<_>>().join(" ");
            watch(pid, &poll, target, Some(child))
        }
        Command::Doctor { pid } => {
            print!("{}", doctor::run(pid));
            Ok(())
        }
    }
}
