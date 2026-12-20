//! Ctrl+S: saves what a live session's recording keeps as a recording of
//! its own, under a name asked for. That is the rewind buffer, which is
//! deleted when memlive exits, or, with `--record`, what the recording
//! holds so far. The recorder writes the copy in a thread of its own while
//! the session goes on (see `mlv_format::Writer::start_save_copy`); the
//! interface polls for the outcome and says it, on the status line and in
//! the report at exit.

use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, RecvTimeoutError, TryRecvError, channel};
use std::time::Duration;

use mlv_core::Message;
use mlv_core::text::printable;
use mlv_core::units::format_size;
use mlv_format::{SaveRequest, SavedCopy};

use crate::app::{App, Prompt, PromptKind};

/// A copy being written: where, and where its outcome comes.
pub(crate) struct Saving {
    path: PathBuf,
    outcome: Receiver<anyhow::Result<SavedCopy>>,
}

impl App {
    /// Ctrl+S: asks for the file's name, offering one that is free.
    pub(super) fn ask_where_to_save(&mut self) {
        if let Some(s) = &self.saving {
            return self
                .set_status(format!("memlive is still saving to {}. Wait until this is done", s.path.display()));
        }
        if self.core.is_some() {
            return self.set_status("there is nothing to save: everything you see is in the core file");
        }
        if self.saver.is_none() {
            return self.set_status(match (self.replay, &self.recording) {
                (true, _) => "there is nothing to save: this recording is already a file",
                (false, None) => "there is nothing to save: this session has no rewind buffer (--no-dvr)",
                (false, Some(_)) => "memlive cannot copy the recording of this session",
            });
        }
        let input = free_name(Path::new(""), &self.target.name, self.target.pid, "mlvr").display().to_string();
        self.prompt = Some(Prompt { kind: PromptKind::Save, input });
    }

    /// What Ctrl+S saves, for the prompt and the status line.
    pub fn what_is_saved(&self) -> &'static str {
        if self.recording.as_ref().is_some_and(|r| r.kept) { "the recording so far" } else { "the rewind buffer" }
    }

    /// The name given at the prompt: asks the recorder for the copy.
    pub(super) fn save_to(&mut self, input: &str) {
        let name = input.trim();
        if name.is_empty() {
            return self.set_status("not saved: you did not enter a file name");
        }
        let path = home_expanded(name);
        let Some(saver) = &self.saver else { return };
        let (reply, outcome) = channel();
        if saver.send(SaveRequest { path: path.clone(), reply }).is_err() {
            return self.set_status("not saved: the recording has stopped");
        }
        self.set_status(format!("saving {} to {}…", self.what_is_saved(), path.display()));
        self.saving = Some(Saving { path, outcome });
    }

    /// Says how a copy in flight ended, once it has. True if it did.
    pub(super) fn poll_save(&mut self) -> bool {
        let Some(saving) = self.saving.take() else { return false };
        let text = match saving.outcome.try_recv() {
            Err(TryRecvError::Empty) => {
                self.saving = Some(saving);
                return false;
            }
            Ok(Ok(copy)) => {
                self.saved.push(self.saved_line(&saving.path, &copy, true));
                self.saved_line(&saving.path, &copy, false)
            }
            Ok(Err(e)) => format!("saving to {} failed: {e:#}", saving.path.display()),
            Err(TryRecvError::Disconnected) => {
                format!("saving to {} failed: the recording stopped", saving.path.display())
            }
        };
        self.set_status(text);
        true
    }

    /// Whether a copy is being written: the loop then polls for its end.
    pub(super) fn saving(&self) -> bool {
        self.saving.is_some()
    }

    /// The session ends: waits for a copy in flight, applying what
    /// `stream` brings meanwhile. The recorder serves a request between the
    /// batches it passes on, and a stream nobody reads would hold it up
    /// before it served one asked for just before the end. memlive does not
    /// exit before the copy is written anyway (see
    /// `mlv_format::Writer::finish`).
    pub fn finish_saving(&mut self, stream: &Receiver<Message>) {
        while self.saving.is_some() {
            match stream.recv_timeout(Duration::from_millis(50)) {
                Ok(msg) => self.ingest(msg),
                Err(RecvTimeoutError::Timeout) => {}
                // A recording that is kept goes on without passing anything on.
                Err(RecvTimeoutError::Disconnected) => std::thread::sleep(Duration::from_millis(50)),
            }
            self.poll_save();
        }
    }

    /// The copies this session saved, for the report at exit.
    pub(super) fn saves_at_end(&self) -> Vec<String> {
        let mut saved = self.saved.clone();
        if let Some(s) = &self.saving {
            saved.push(format!("the copy to {} was not finished when the session ended", s.path.display()));
        }
        saved
    }

    /// What a copy holds: its events, its size and its moments, counted from
    /// the session's start. For the report at exit, `whose` names the
    /// process too.
    fn saved_line(&self, path: &Path, copy: &SavedCopy, whose: bool) -> String {
        let start = self.timeline.start.unwrap_or(copy.from_ns);
        let at = |ts: u64| ts.saturating_sub(start) as f64 / 1e9;
        let of = if whose {
            format!(" of pid {} ({})", self.target.pid, printable(&self.target.name))
        } else {
            String::new()
        };
        format!(
            "saved {} events ({}){of}, +{:.1}s to +{:.1}s, to {}. To replay them: memlive replay {}",
            copy.events,
            format_size(copy.bytes),
            at(copy.from_ns),
            at(copy.to_ns),
            path.display(),
            path.display()
        )
    }
}

/// The name offered for a copy or for a screen, in `dir` (empty: the
/// directory memlive started in): the program's name and its pid, numbered
/// past the names taken (`NAME-PID-2.mlvr` and on). Characters a shell
/// would treat specially become `_`, and the name never starts with `-` or
/// `.`.
pub(super) fn free_name(dir: &Path, program: &str, pid: u32, extension: &str) -> PathBuf {
    let safe: String =
        program.chars().map(|c| if c.is_ascii_alphanumeric() || "._+-".contains(c) { c } else { '_' }).collect();
    let safe = safe.trim_start_matches(['-', '.']);
    let first = dir.join(format!("{}-{pid}.{extension}", if safe.is_empty() { "memlive" } else { safe }));
    (1..1000).map(|n| mlv_format::flight::save_path(&first, n)).find(|p| !p.exists()).unwrap_or(first)
}

/// `name`, with `~/` at its start standing for the home directory.
pub(super) fn home_expanded(name: &str) -> PathBuf {
    match (name.strip_prefix("~/"), std::env::var_os("HOME")) {
        (Some(rest), Some(home)) => Path::new(&home).join(rest),
        _ => PathBuf::from(name),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_name_offered_is_free_and_plain() {
        let dir = std::env::temp_dir().join(format!("memlive-free-name-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let free = |program: &str| free_name(&dir, program, 7, "mlvr");
        assert_eq!(free("heap-workers"), dir.join("heap-workers-7.mlvr"));
        std::fs::write(dir.join("heap-workers-7.mlvr"), b"").unwrap();
        assert_eq!(free("heap-workers"), dir.join("heap-workers-7-2.mlvr"));
        std::fs::write(dir.join("heap-workers-7-2.mlvr"), b"").unwrap();
        assert_eq!(free("heap-workers"), dir.join("heap-workers-7-3.mlvr"));
        assert_eq!(free("-a b/c$"), dir.join("a_b_c_-7.mlvr"));
        assert_eq!(free("."), dir.join("memlive-7.mlvr"));
        assert_eq!(free_name(Path::new(""), "x", 7, "svg"), PathBuf::from("x-7.svg"), "where memlive started");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_tilde_stands_for_the_home_directory() {
        let home = std::env::var_os("HOME").expect("HOME is set");
        assert_eq!(home_expanded("~/a/b.mlvr"), Path::new(&home).join("a/b.mlvr"));
        assert_eq!(home_expanded("a~/b.mlvr"), PathBuf::from("a~/b.mlvr"));
        assert_eq!(home_expanded("~b.mlvr"), PathBuf::from("~b.mlvr"));
    }
}
