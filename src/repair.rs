//! `memlive repair`: a whole recording of what a damaged one still holds.

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use mlv_core::Gap;
use mlv_core::units::format_size;
use mlv_format::damage::Hole;
use mlv_format::output;
use mlv_format::{ChunkKind, Player, Reader, WriterConfig};
use mlv_tui::messages::DOUBTFUL;

use crate::record::written_anew;
use crate::replay::{kept_older, same_file};
use crate::rewind::invoking_user;

/// The places named one by one in what `repair` prints.
const MOST_PLACES: usize = 20;

/// Writes what is left of the recording `file` to `output`, or beside it, or
/// `in_place` of it, and says what is missing. A whole one is left as it is.
pub(super) fn repair(file: &Path, output: Option<PathBuf>, in_place: bool) -> Result<()> {
    let mut reader = Reader::open_to_repair(file)?;
    if !reader.was_recovered() && reader.holes().is_empty() && !reader.opening_is_damaged() {
        eprintln!("{} is not damaged, so there is nothing to repair", file.display());
        return Ok(());
    }
    found(file, &reader).iter().for_each(|line| eprintln!("{line}"));
    let written_still = written_still(file);
    if in_place && written_still {
        bail!("memlive is still recording to {}. Stop that recording first", file.display());
    }
    if written_still {
        eprintln!("memlive is still recording to it, so this is only the part so far");
    }
    // The file behind a link, so that the link goes on leading to it.
    let target = if in_place { std::fs::canonicalize(file)? } else { PathBuf::new() };
    // Only a file that the user named is replaced.
    let exclusive = output.is_none();
    let wanted = match output {
        Some(out) => out,
        None if in_place => {
            let name = target.file_name().unwrap_or_default().to_string_lossy();
            target.with_file_name(format!(".{name}.repair-{}", std::process::id()))
        }
        None => {
            let stem = file.file_stem().unwrap_or_default().to_string_lossy();
            file.with_file_name(format!("{stem}-repaired.mlvr"))
        }
    };
    let out = if exclusive && !in_place { output::free_path(&wanted, 1) } else { wanted.clone() };
    if same_file(file, &out) {
        bail!(
            "{} is the recording that you want to repair. Give another file with -o, or use --in-place",
            out.display()
        );
    }
    // In place of the file, the new one is its owner's too, and made with
    // their rights, when root does it for itself.
    let damaged = reader.metadata()?;
    // SAFETY: geteuid has no preconditions.
    let root = unsafe { libc::geteuid() } == 0;
    let owner = invoking_user().or((in_place && root).then(|| (damaged.uid(), damaged.gid())));
    let summarizer = Some(mlv_tui::history::summarizer as mlv_format::SummarizerFactory);
    let cfg = WriterConfig { owner, summarizer, exclusive, ..WriterConfig::default() };
    let header = written_anew(reader.header());
    let kept = mlv_format::repair::repair(&mut reader, &header, &out, cfg)
        .with_context(|| format!("cannot write {}", out.display()))?;
    let what = if Player::new(reader).snapshots_only() { "snapshots" } else { "events" };
    let size = format_size(std::fs::metadata(&out)?.len());
    let path = if in_place {
        let put = || -> std::io::Result<()> {
            std::fs::File::open(&out)?.sync_all()?;
            std::fs::set_permissions(&out, std::fs::Permissions::from_mode(damaged.mode() & 0o777))?;
            std::fs::rename(&out, &target)
        };
        if let Err(e) = output::as_owner(owner, put) {
            let _ = output::as_owner(owner, || std::fs::remove_file(&out));
            return Err(e).with_context(|| format!("cannot replace {} with the repaired recording", file.display()));
        }
        file
    } else {
        &out
    };
    eprintln!("wrote {} ({size}, {kept} {what}). To replay it: memlive replay {}", path.display(), path.display());
    kept_older(&wanted, &out).iter().for_each(|said| eprintln!("{said}"));
    Ok(())
}

/// What is wrong with the recording `file`, and what is missing for it, in
/// lines.
fn found(file: &Path, reader: &Reader) -> Vec<String> {
    let mut lines = Vec::new();
    let (holes, unread) = (reader.holes(), format_size(reader.unread_bytes()));
    if reader.opening_is_damaged() {
        lines.push(format!("{} is damaged: {DOUBTFUL}", file.display()));
    }
    lines.extend(match (reader.was_recovered(), holes.len()) {
        (true, 0) => Some(format!("{} was not closed properly, but memlive can read everything in it", file.display())),
        (true, n) => Some(format!(
            "{} was not closed properly, and memlive cannot read {unread} in {}:",
            file.display(),
            places(n)
        )),
        (false, 0) => None,
        (false, n) => Some(format!("{} is damaged. memlive cannot read {unread} in {}:", file.display(), places(n))),
    });
    let hole = |h: &Hole| {
        let what = h.kind.map_or("", |k| match k {
            ChunkKind::Events => "events: ",
            ChunkKind::Keyframe => "a snapshot: ",
            ChunkKind::Index => "the index: ",
            ChunkKind::Contents => "memory contents: ",
            ChunkKind::Summary => "the timeline's summary: ",
            ChunkKind::Touches => "what each chunk touched: ",
        });
        format!("  {} at byte {}: {what}{}", format_size(h.len()), h.bytes.start, h.why)
    };
    lines.extend(some(holes.iter().map(hole), "places"));
    // As the interface counts time, from the first moment held.
    let start = reader.reopen().ok().and_then(|r| Player::new(r).time_range()).map_or(0, |(first, _)| first);
    let at = |ts: u64| format!("+{:.3}s", ts.saturating_sub(start) as f64 / 1e9);
    let gap = |g: &Gap| format!("missing: {} from {} to {}", Gap::count_of(g.events), at(g.from_ns), at(g.until_ns));
    lines.extend(some(reader.gaps().map(gap), "gaps"));
    lines
}

/// The first [`MOST_PLACES`] of `lines`, and how many more there are.
fn some(lines: impl Iterator<Item = String>, what: &str) -> Vec<String> {
    let mut lines: Vec<String> = lines.collect();
    let more = lines.len().saturating_sub(MOST_PLACES);
    if more > 0 {
        lines.truncate(MOST_PLACES);
        lines.push(format!("  and {more} more {what}"));
    }
    lines
}

fn places(n: usize) -> String {
    if n == 1 { "1 place".into() } else { format!("{n} places") }
}

/// Whether a program has `file` open to write it, as the memlive that records
/// it does. Not known where the system or the file system does not tell, or of
/// another user's file.
#[cfg(target_os = "linux")]
pub(super) fn written_still(file: &Path) -> bool {
    use std::os::fd::AsRawFd;
    let Ok(file) = std::fs::File::open(file) else { return false };
    // A lease to read it is refused while anyone has it open to write.
    // SAFETY: fcntl on our own open descriptor, which takes a number.
    let leased = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETLEASE, libc::F_RDLCK) };
    leased != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EAGAIN)
}

#[cfg(not(target_os = "linux"))]
pub(super) fn written_still(_file: &Path) -> bool {
    false
}
