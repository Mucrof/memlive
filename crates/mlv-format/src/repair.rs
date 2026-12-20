//! Making a whole recording of what a damaged one still holds.
//!
//! The damaged one is read as a replay reads it (see [`crate::damage`]): its
//! whole chunks, with an event where others are missing. It is written anew as
//! an export writes one, in the newest version of the format, so the snapshots,
//! the timeline's summary, what each chunk touched and the index are all made
//! again, and a repaired recording opens as fast as any.
//!
//! What is lost stays lost, and the new recording says what: the events that
//! stand for the missing ones are in it, and in its ledger from then on. What
//! no event tells is a warning of the recorder's at the end (see
//! `last_words`).

use std::path::Path;

use anyhow::{Result, bail};

use crate::file::{ChunkKind, Header, Reader, WriterConfig};

/// Writes a recording to `path` of what `reader`, opened with
/// [`Reader::open_to_repair`], found, and returns how many events it holds, or
/// snapshots if it holds nothing else. `header` says what it is of and who
/// writes it.
pub fn repair(reader: &mut Reader, header: &Header, path: &Path, cfg: WriterConfig) -> Result<u64> {
    if !reader.chunks().iter().any(|c| matches!(c.kind, ChunkKind::Events | ChunkKind::Keyframe)) {
        bail!("memlive can read nothing in it that says anything about the program");
    }
    let last = last_words(reader);
    crate::export::recording_with(reader, header, path, cfg, last)
}

/// What a recording made of the one `reader` found says at its end of what is
/// lost and no event tells: what came after the end, if the recorder did not
/// come to it, and memory contents.
fn last_words(reader: &Reader) -> Option<String> {
    let mut words = Vec::new();
    if !reader.was_closed() {
        words.push("the recording was cut short here, so everything after this is lost".to_string());
    }
    match reader.holes().iter().filter(|h| h.kind == Some(ChunkKind::Contents)).count() {
        0 => {}
        1 => words.push("the memory contents saved at a mark were damaged and are lost".to_string()),
        n => words.push(format!("the memory contents saved at {n} marks were damaged and are lost")),
    }
    (!words.is_empty()).then(|| words.join("; "))
}
