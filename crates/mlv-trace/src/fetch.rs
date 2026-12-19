//! Debug files from elsewhere: what the naming of functions asks for, and gets
//! later.
//!
//! The files are fetched by the program around this crate, and only where the
//! user said so: whoever is asked learns which programs run here.

use std::path::PathBuf;
use std::sync::OnceLock;

/// What came of asking for a debug file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// It is among the files fetched (see [`DebugFiles::fetched`]).
    Here,
    /// Nobody asked has one.
    None,
    /// It could not be fetched, and why. Not who was asked: a recording keeps
    /// the words, and may be shown to others.
    Failed(String),
}

/// Who fetches debug files.
pub trait Fetch: Sync {
    /// Asks for the debug file of build ID `id`, unless it was asked for before.
    fn ask(&'static self, id: &[u8]);

    /// What came of asking for it; nothing while it is on its way.
    fn outcome(&self, id: &[u8]) -> Option<Outcome>;

    /// Whether names are still to come from what is on its way, once there is
    /// nothing more to name: asked again and again until it says no. The session's
    /// events end only then.
    fn goes_on(&self) -> bool;
}

/// Where this process has debug files from besides the directories of the
/// system's own.
#[derive(Clone, Default)]
pub struct DebugFiles {
    /// Where debuginfod's clients keep what they fetched: gdb, and memlive.
    pub fetched: Option<PathBuf>,
    /// Who fetches more.
    pub fetch: Option<&'static dyn Fetch>,
}

static PROCESS: OnceLock<DebugFiles> = OnceLock::new();

impl DebugFiles {
    /// Sets where this process has debug files from, once, before the first
    /// function is named.
    pub fn set_for_process(self) {
        let _ = PROCESS.set(self);
    }

    pub(crate) fn of_process() -> &'static DebugFiles {
        static NONE: DebugFiles = DebugFiles { fetched: None, fetch: None };
        PROCESS.get().unwrap_or(&NONE)
    }
}
