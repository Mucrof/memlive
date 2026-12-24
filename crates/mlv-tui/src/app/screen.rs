//! `S`: saves the screen as a picture, to show to someone who has no
//! memlive at hand.
//!
//! The screen is taken as the key is pressed, and its file's name is asked
//! for then: a busy program's screen is another one by the time a name is
//! typed. It is drawn again for that, off the terminal, as
//! `Processes::draw` draws it, with the process bar and a tour's hint if
//! there are any.
//!
//! # Memory contents
//!
//! The hex view shows bytes of the program's memory, and the list of the
//! blocks that leaked the text in them. Both can hold what nobody means to
//! send around. The question for the file's name says so while there is
//! still a choice. Bytes a recording kept with `X` are left out: the one who
//! looks at a recording may not be the one whose program it was.

use std::io::Write as _;
use std::path::Path;

use anyhow::{Context, Result};
use mlv_core::text::printable;
use mlv_core::units::format_size;
use mlv_format::output::{self, Existing};
use ratatui::buffer::Buffer;

use crate::app::save::{free_name, home_expanded};
use crate::app::{App, FindingsView, HexSource, Prompt, PromptKind, Tab};
use crate::share::screen::Screen;

/// A screen taken with `S`, until its file has a name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TakenScreen {
    screen: Screen,
    contents: Contents,
    /// The moment it shows, for the line that says where it is: " at +3.2s",
    /// or nothing for a core file, which has one moment.
    at: String,
}

/// What a screen shows of the program's memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Contents {
    None,
    /// The bytes the hex view shows, or the text in the blocks that leaked.
    Shown,
    /// The hex view showed bytes a recording kept, which were left out.
    LeftOut,
}

/// The columns a name takes as it is offered: a program's, its pid, the
/// extension, and the cursor.
const NAME: usize = 26;

impl TakenScreen {
    /// What the prompt for the file's name says on a line of `width` columns:
    /// the most that leaves room for the name. What the file holds of the
    /// program's memory is said on any.
    pub(crate) fn question(&self, width: usize) -> String {
        let (what, short) = match self.contents {
            Contents::None => ("this screen", "screen"),
            Contents::Shown => ("this screen and the memory contents on it", "screen with memory contents"),
            Contents::LeftOut => {
                ("this screen without the memory contents saved with X", "screen without saved contents")
            }
        };
        let whole = format!("save {what} as (.svg or .html, Esc: cancel): ");
        let plain = format!("save {what} as: ");
        let fits = |said: &String| said.chars().count() + NAME <= width;
        [whole, plain].into_iter().find(fits).unwrap_or_else(|| format!("save {short} as: "))
    }
}

impl App {
    /// While `yes`, the hex view leaves out the bytes a recording kept of the
    /// program's memory: a frame is drawn for a file.
    pub fn leave_out_kept(&mut self, yes: bool) {
        self.leaving_out_kept = yes;
    }

    /// `S`: asks for the name of a file for the screen `cells`, offering one
    /// that is free.
    pub(crate) fn ask_where_to_save_screen(&mut self, cells: Buffer) {
        let covered = self.time_view.is_some() || self.ram_view.is_some();
        let hex = self.hex.is_some() && self.tab == Tab::Map && !covered;
        let texts = self.tab == Tab::Events && !covered && self.findings.as_ref().is_some_and(FindingsView::has_texts);
        let contents = match self.hex_source() {
            HexSource::Present if hex => Contents::Shown,
            HexSource::Captured { .. } if hex => Contents::LeftOut,
            _ if texts => Contents::Shown,
            _ => Contents::None,
        };
        let t = &self.target;
        let input = free_name(Path::new(""), &t.name, t.pid, "svg").display().to_string();
        let seconds = self.timeline.rel(self.playhead());
        let at = if self.core.is_some() { String::new() } else { format!(" at +{seconds:.1}s") };
        let title = format!("memlive: {}{at}", t.titled());
        let taken = TakenScreen { screen: Screen { cells, title }, contents, at };
        self.prompt = Some(Prompt { kind: PromptKind::Screen(Box::new(taken)), input });
    }

    /// The name given at the prompt: writes the file.
    pub(super) fn save_screen(&mut self, input: &str, taken: &TakenScreen) {
        let name = input.trim();
        if name.is_empty() {
            return self.set_status("not saved: you did not enter a file name");
        }
        let mut path = home_expanded(name);
        let extension = path.extension().map(|e| e.to_string_lossy().to_lowercase());
        let file = match extension.as_deref() {
            None => {
                path.set_extension("svg");
                taken.screen.svg()
            }
            Some("svg") => taken.screen.svg(),
            Some("html" | "htm") => taken.screen.html(),
            Some(other) => {
                return self.set_status(format!(
                    "not saved: memlive can save a screen as .svg or .html, but not as \
                                                .{other}"
                ));
            }
        };
        if let Err(e) = write_new(&path, &file) {
            return self.set_status(format!("saving this screen failed: {e:#}"));
        }
        let (path, size) = (path.display(), format_size(file.len() as u64));
        self.saved.push(format!(
            "saved the screen of pid {} ({}){} ({size}) to {path}",
            self.target.pid,
            printable(&self.target.name),
            taken.at
        ));
        self.set_status(format!("saved this screen ({size}) to {path}. You can open it in any browser"));
    }
}

/// Writes `text` to a new file at `path`, for the user memlive works for.
/// The part written goes if not all of it could be: it would pass for the
/// whole.
fn write_new(path: &Path, text: &str) -> Result<()> {
    let owner = output::invoking_user();
    let mut file = output::open(path, Existing::Refuse, owner)?;
    file.write_all(text.as_bytes()).or_else(|e| {
        let _ = output::as_owner(owner, || std::fs::remove_file(path));
        Err(e).with_context(|| format!("cannot write {}", path.display()))
    })
}
