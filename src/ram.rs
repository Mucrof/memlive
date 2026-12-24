//! `memlive ram`: the RAM of the computer with the programs that use it, and the process
//! that the user picks in it.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, bail};
use mlv_core::computer::Board;
use mlv_core::text::printable;
use mlv_proc::computer::{ComputerReader, Whose, most_of};
use mlv_proc::target;

use crate::as_root::as_root;

/// How long memlive looks for the process of a program that has the most of a square.
const LOOK: Duration = Duration::from_secs(1);

/// Shows the RAM until the user picks a program in it or leaves. Gives the process to watch.
pub(super) fn process() -> Result<Option<u32>> {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        bail!(
            "to show what is in the RAM of this computer, memlive needs root: the kernel tells nobody else. Run: {}",
            as_root("ram")
        );
    }
    mlv_tui::check_terminal()?;
    target::check_page_size()?;
    let board = Arc::new(Board::default());
    let _reader = ComputerReader::spawn(Whose::All, board.clone());
    let most_of = |processes: &[u32], first, end| most_of(processes, first, end, LOOK);
    let picked = mlv_tui::computer::show(&board, &most_of, !target::in_a_container())?;
    if let Some(info) = picked.map(target::inspect).transpose()? {
        say!("watching process {} ({})", info.pid, printable(&info.name));
    }
    Ok(picked)
}
