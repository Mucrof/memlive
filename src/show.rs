//! `memlive show`: prints the map of a process once, and ends. It looks at the
//! process through /proc (see [`mlv_proc::look`]), draws the map off the screen as the
//! interface would (see [`mlv_tui::ui::show`]) and writes it to standard output in one
//! go. It asks the terminal nothing and changes nothing there.

use std::io::{ErrorKind, IsTerminal, Write};

use anyhow::{Context, Result, anyhow};
use mlv_core::text::printable;
use mlv_proc::look::{Look, Pages, Refused, look};
use mlv_tui::App;
use mlv_tui::share::cast::SIZES;
use mlv_tui::share::print::Colors;
use mlv_tui::ui::show::{self, Facts};

use crate::as_root::as_root;
use crate::attach::{self, Given};
use crate::cli::InColor;
use crate::collectors::summary;

/// The size that a terminal has of old. A pipe and a file have none.
const USUAL: (u16, u16) = (80, 24);

pub(super) fn show(process: Given, size: Option<(u16, u16)>, color: InColor) -> Result<()> {
    let pid = match process {
        Given::Id(pid) => pid,
        Given::Name(name) => attach::only_one("show", &name)?,
    };
    let look = look(pid).map_err(|refused| why(pid, refused))?;
    let on_terminal = std::io::stdout().is_terminal();
    let color = match color {
        InColor::Auto => on_terminal && !show::color_unwanted(),
        InColor::Always => true,
        InColor::Never => false,
    };
    // What reads a pipe may be `watch`, which knows only the basic colors.
    let colors = color.then_some(if on_terminal { Colors::Own } else { Colors::AfterBasic });
    let size = size.or_else(terminal_size).unwrap_or_else(size_from_variables);
    let mut out = std::io::stdout().lock();
    match out.write_all(picture(look, size, colors).as_bytes()).and_then(|()| out.flush()) {
        // The program that reads has closed the pipe, as `head` does: it has what it
        // wanted.
        Err(e) if e.kind() == ErrorKind::BrokenPipe => Ok(()),
        written => written.context("cannot print the map"),
    }
}

fn picture(look: Look, size: (u16, u16), colors: Option<Colors>) -> String {
    let mut app = App::new(summary(&look.info, false));
    if let Err(why) = show::start_size(&mut app) {
        say!("{why}");
    }
    look.events.into_iter().for_each(|event| app.apply_live(event));
    let counters = app.view().counters();
    let counted = counters.rss + look.hugetlb;
    let (in_ram, unknown) = match look.pages {
        Pages::Known => (None, None),
        Pages::Roughly => (Some(counted), None),
        Pages::Part(why) => (Some(counted), Some(format!("{why:#}"))),
    };
    // The kernel's figure for the most in RAM leaves out the huge pages too.
    let peak = (look.hugetlb == 0).then_some(counters.rss_peak);
    show::show(&mut app, &Facts { runs_for: look.runs_for, in_ram, peak, unknown }, size, colors)
}

/// Why process `pid` cannot be shown, and what the user can do about it.
fn why(pid: u32, refused: Refused) -> anyhow::Error {
    // SAFETY: geteuid has no preconditions.
    let root = unsafe { libc::geteuid() } == 0;
    let process = |name: &str| format!("process {pid} ({})", printable(name));
    match refused {
        Refused::Nobody => anyhow!("there is no process with ID {pid}"),
        Refused::ThreadOf(process) => anyhow!(
            "{pid} is a thread of process {process}. To see the memory of the process, run: memlive show {process}"
        ),
        Refused::KernelThread(name) => {
            anyhow!("{} runs in the kernel, so it has no memory of its own to show", process(&name))
        }
        Refused::NotAllowed { name, .. } if root => {
            anyhow!("the kernel doesn't let memlive look at the memory of {}, not even as root", process(&name))
        }
        Refused::NotAllowed { name, of_another } => {
            let reason = match of_another {
                true => "belongs to another user, so you may not look at its memory",
                false => "keeps its memory from your other programs",
            };
            let command = as_root(&format!("show {pid}"));
            anyhow!("{} {reason}. To look at it as root, run: {command}", process(&name))
        }
        Refused::Ended(name) => anyhow!("{} has ended, so it has no memory to show", process(&name)),
        Refused::Failed(e) => e,
    }
}

/// The size of the terminal that standard output is, if it is one and knows its size.
fn terminal_size() -> Option<(u16, u16)> {
    let mut size = libc::winsize { ws_row: 0, ws_col: 0, ws_xpixel: 0, ws_ypixel: 0 };
    // SAFETY: the kernel fills in the structure, if this is a terminal at all.
    let known = unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut size) } == 0;
    (known && size.ws_col > 0 && size.ws_row > 0).then_some((size.ws_col, size.ws_row))
}

/// The size that `COLUMNS` and `LINES` give, each if it is set. `watch` sets them for the
/// programs whose output it shows.
fn size_from_variables() -> (u16, u16) {
    let side = |name: &str, usual: u16, most: u16| {
        let given = std::env::var(name).ok().and_then(|value| value.trim().parse::<u16>().ok());
        given.filter(|&side| side > 0).map_or(usual, |side| side.min(most))
    };
    (side("COLUMNS", USUAL.0, SIZES.1.0), side("LINES", USUAL.1, SIZES.1.1))
}
