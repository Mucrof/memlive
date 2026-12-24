//! What memlive writes to a terminal, with its lines broken between words. A terminal
//! breaks a line that is too long anywhere, also inside a word.

use std::borrow::Cow;
use std::io::Write as _;
use std::os::fd::{AsFd, AsRawFd as _};

/// A terminal narrower than this has no room for words beside a margin.
const FEWEST_COLUMNS: u16 = 40;

/// The commands that a message names after a colon, for the user to copy: "To replay it:
/// memlive replay FILE". They stay on one line.
const NAMED: [&str; 9] = ["attach", "doctor", "record", "repair", "replay", "run", "serve", "show", "view"];

/// `text` as it goes to `out`. A file or a pipe gets it as it is, so that a script finds
/// a message on one line.
pub(super) fn for_output(text: &str, out: impl AsFd) -> Cow<'_, str> {
    match columns(out) {
        Some(columns) if columns >= FEWEST_COLUMNS => mlv_core::text::wrapped(text, columns.into(), &NAMED).into(),
        _ => text.into(),
    }
}

/// Writes `report`, whose lines have their ends, to standard error. A write that fails is
/// no panic: the terminal can hang up after it was looked at, while the collectors stop.
pub(super) fn report(report: &str) {
    let _ = std::io::stderr().write_all(for_output(report, std::io::stderr()).as_bytes());
}

/// How many columns the terminal has that `out` writes to. None if it is no terminal, or
/// one that does not know.
fn columns(out: impl AsFd) -> Option<u16> {
    // SAFETY: an all-zero winsize is valid, and TIOCGWINSZ fills it.
    let mut size: libc::winsize = unsafe { std::mem::zeroed() };
    let is_known = unsafe { libc::ioctl(out.as_fd().as_raw_fd(), libc::TIOCGWINSZ, &mut size) } == 0;
    (is_known && size.ws_col > 0).then_some(size.ws_col)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::{FromRawFd as _, OwnedFd};

    /// A terminal with this many columns, and its other end, which keeps it open.
    fn terminal(columns: u16) -> (OwnedFd, OwnedFd) {
        let size = libc::winsize { ws_row: 24, ws_col: columns, ws_xpixel: 0, ws_ypixel: 0 };
        let (mut other, mut terminal) = (-1, -1);
        // SAFETY: openpty fills the two descriptors, which are owned here alone.
        unsafe {
            let done = libc::openpty(
                &mut other,
                &mut terminal,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &raw const size as _,
            );
            assert_eq!(done, 0);
            (OwnedFd::from_raw_fd(terminal), OwnedFd::from_raw_fd(other))
        }
    }

    #[test]
    fn a_terminal_gets_lines_that_fit_and_a_file_gets_them_whole() {
        let said = "the program was killed by SIGTERM (15), and here is what is left of its heap";
        let (narrow, _other) = terminal(50);
        assert_eq!(
            for_output(said, &narrow),
            "the program was killed by SIGTERM (15), and here\n  is what is left of its heap"
        );
        for columns in [0, FEWEST_COLUMNS - 1, 200] {
            let (terminal, _other) = terminal(columns);
            assert_eq!(for_output(said, &terminal), said, "{columns} columns");
        }
        let (_reader, pipe) = std::io::pipe().expect("a pipe");
        assert_eq!(for_output(said, &pipe), said);
    }
}
