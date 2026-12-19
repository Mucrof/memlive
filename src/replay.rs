//! Replaying and exporting recordings, which need no collectors.

use std::io::IsTerminal as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, mpsc};

use anyhow::{Context, Result, bail};
use mlv_core::Message;
use mlv_format::{Header, Player, Reader};
use mlv_tui::{App, TargetSummary};

use crate::cli::ExportFormat;
use crate::rewind::invoking_user;

pub(super) fn export(
    file: &Path,
    format: ExportFormat,
    at: Option<f64>,
    range: Option<(Option<f64>, Option<f64>)>,
    output: Option<PathBuf>,
) -> Result<()> {
    use std::io::Write as _;
    let mut player = Player::new(Reader::open(file)?);
    let (first, last) = player.time_range().context("the recording is empty")?;
    let moment = |s: f64| (first + (s.max(0.0) * 1e9) as u64).min(last);
    let t = at.map_or(last, moment);
    // A window is (from, to]: from the first event on when it starts at the
    // start of the recording.
    let window = range.map(|(a, b)| (a.map_or(first.saturating_sub(1), moment), b.map_or(last, moment)));
    if window.is_some() && matches!(format, ExportFormat::Chrome | ExportFormat::Csv) {
        bail!("--range applies to pprof and jsonl: chrome exports the whole session, csv one moment (--at)");
    }
    let ext = match format {
        ExportFormat::Pprof => "pb.gz",
        ExportFormat::Chrome => "json",
        ExportFormat::Csv => "csv",
        ExportFormat::Jsonl => "jsonl",
    };
    // `-o -`: standard output, for another program to read.
    let to_stdout = output.as_deref() == Some(Path::new("-"));
    let out = output.unwrap_or_else(|| file.with_extension(ext));
    if to_stdout {
        if format == ExportFormat::Pprof && std::io::stdout().is_terminal() {
            bail!("pprof is gzipped binary data: redirect standard output to a file, or name one with -o");
        }
        // Appended to (`>>`), the recording would grow as it is read.
        if same_file(file, Path::new("/dev/stdout")) {
            bail!("standard output is the recording exported: name another file with -o");
        }
    } else if same_file(file, &out) {
        bail!("{} is the recording exported: name another file with -o", out.display());
    }
    // The recording's times count from the machine's boot; pprof wants
    // the Unix time.
    let boot = boot_time_ns(player.reader().header());
    let unix_ns = |t: u64| (boot + t as i128).max(0) as u64;
    let no_heap = "this recording has no allocations (traced with eBPF as root, or by `memlive run`)";
    // A profile is small and made first; the other formats grow with the
    // recording or the heap, and are written as they are made, once nothing can
    // refuse them any more.
    let profile = match (format, window) {
        (ExportFormat::Pprof, None) => {
            player.seek_time(t)?;
            if player.model().heap().since_ns.is_none() {
                bail!(no_heap);
            }
            Some(mlv_format::export::pprof(player.model(), unix_ns(t))?)
        }
        (ExportFormat::Pprof, Some((from, to))) => {
            let w = mlv_format::export::window(&mut player, from, to)?;
            if player.model().heap().since_ns.is_none() {
                bail!(no_heap);
            }
            Some(mlv_format::export::pprof_window(player.model(), &w, unix_ns(w.from_ns))?)
        }
        (ExportFormat::Csv, _) => {
            player.seek_time(t)?;
            None
        }
        _ => None,
    };
    // Replaced if it is a file of the user's; under sudo, written as them.
    let owner = invoking_user();
    let sink: Box<dyn std::io::Write> = if to_stdout {
        Box::new(std::io::stdout().lock())
    } else {
        Box::new(mlv_format::output::open(&out, mlv_format::output::Existing::Replace, owner)?)
    };
    let mut writer = std::io::BufWriter::with_capacity(1 << 20, Counted { inner: sink, bytes: 0 });
    let mut events = None;
    let written = (|| -> Result<()> {
        match (format, window) {
            (ExportFormat::Pprof, _) => writer.write_all(profile.as_deref().unwrap_or_default())?,
            (ExportFormat::Csv, _) => mlv_format::export::csv(player.model(), &mut writer)?,
            (ExportFormat::Chrome, _) => mlv_format::export::chrome_trace(&mut player, 100_000_000, &mut writer)?,
            (ExportFormat::Jsonl, w) => {
                let (from, to) = w.unwrap_or((first.saturating_sub(1), last));
                events = Some(mlv_format::export::jsonl(&mut player, from, to, &mut writer)?);
            }
        }
        writer.flush()?;
        Ok(())
    })();
    let name = if to_stdout { "standard output".to_string() } else { out.display().to_string() };
    match written {
        Ok(()) => {}
        // The program reading closed the pipe (`| head`): it has what it
        // wanted, as when SIGPIPE ends a program that writes to it.
        Err(e) if to_stdout && broken_pipe(&e) => return Ok(()),
        Err(e) if to_stdout => return Err(e).with_context(|| format!("writing {name}")),
        Err(e) => {
            // Part of an export would pass for all of it.
            let _ = mlv_format::output::as_owner(owner, || std::fs::remove_file(&out));
            return Err(e).with_context(|| format!("writing {name} (removed)"));
        }
    }
    let bytes = writer.get_ref().bytes;
    let rel = |t: u64| t.saturating_sub(first) as f64 / 1e9;
    let when = match (format, window) {
        (ExportFormat::Chrome, _) => String::new(),
        (_, Some((from, to))) => format!(" for the window after +{:.3}s up to +{:.3}s", rel(from), rel(to)),
        (ExportFormat::Jsonl, None) => " for the whole recording".to_string(),
        _ => format!(" at +{:.1}s", rel(t)),
    };
    let size = mlv_core::units::format_size(bytes);
    match events {
        Some(n) => eprintln!("wrote {name} ({size}, {n} events){when}"),
        None => eprintln!("wrote {name} ({size}){when}"),
    }
    Ok(())
}

/// A writer that counts the bytes written through it: what an export
/// wrote, to a file or to standard output.
struct Counted<W> {
    inner: W,
    bytes: u64,
}

impl<W: std::io::Write> std::io::Write for Counted<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.bytes += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Whether `e` comes of writing to a pipe whose reader has gone.
fn broken_pipe(e: &anyhow::Error) -> bool {
    e.chain().any(|c| c.downcast_ref::<std::io::Error>().is_some_and(|e| e.kind() == std::io::ErrorKind::BrokenPipe))
}

/// Whether `a` and `b` name the same file (both exist, and are one).
fn same_file(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (std::fs::metadata(a), std::fs::metadata(b)) {
        (Ok(a), Ok(b)) => (a.dev(), a.ino()) == (b.dev(), b.ino()),
        _ => false,
    }
}

/// Replays recordings, each shown as a process of its own (`P` switches):
/// a program's and those of the children it was followed with, on one
/// clock when they were made on the same boot of the machine.
pub(super) fn replay(files: &[PathBuf]) -> Result<()> {
    let mut sessions = Vec::new();
    let mut boots = Vec::new();
    for file in files {
        let reader = Reader::open(file).with_context(|| format!("opening {}", file.display()))?;
        let (recovered, unread) = (reader.was_recovered(), reader.unread_bytes());
        let h = reader.header().clone();
        boots.push(boot_time_ns(&h));
        // How changes were collected, from the header.
        let recorded = match h.origin.collection.as_str() {
            "" => "recorded".to_string(),
            how => format!("recorded with {how}"),
        };
        let target = TargetSummary {
            pid: h.target_pid,
            name: h.target_name.clone(),
            cmdline: h.target_cmdline.clone(),
            launched: h.launched,
            residency: format!("recorded with {}", h.residency),
            events: match &h.filter {
                Some(kept) => format!("{recorded}, filtered: heap {kept} only"),
                None => recorded,
            },
            parent: h.parent_pid,
            arch: h.origin.arch.clone(),
            page_size: h.origin.page_size,
        };
        // The program's files are read where the recording says they were.
        let app = App::new(target);
        // `g` finds functions by name in the program's files, read where
        // the recording says they were: only where they were recorded.
        #[cfg(feature = "collect")]
        let app = app.with_symbols(Arc::new(mlv_trace::inspect::ElfSymbols::new(None)));
        let mut app = app.replaying(Player::new(reader));
        if recovered {
            let status = match unread {
                0 => format!("{} was not closed properly; every chunk was recovered", file.display()),
                n => format!(
                    "{} was not closed properly; recovered up to its last {} (a chunk cut short or damaged, and \
                     what follows it), which could not be read",
                    file.display(),
                    mlv_core::units::format_size(n)
                ),
            };
            app.set_status(status);
        }
        // Nothing is collected while replaying: the channel has no sender.
        let (_, rx) = mpsc::channel::<Message>();
        sessions.push((app, rx));
    }
    let n = sessions.len();
    let mut procs = mlv_tui::Processes::new(sessions);
    procs.shared_clock = same_boot(&boots);
    if n > 1 {
        let text = if procs.shared_clock {
            format!("{n} recordings on one clock: P shows the next at the same moment, and time moves for all")
        } else {
            format!(
                "{n} recordings made on different boots of the machine: their clocks have nothing in common, so each \
                 keeps a timeline of its own (P switches)"
            )
        };
        procs.shown().set_status(text);
    }
    let mut stopping = mlv_tui::run_holding(procs, None)?;
    let (result, ends) = (stopping.result.take().unwrap_or(Ok(())), std::mem::take(&mut stopping.ends));
    drop(stopping);
    // What the programs left in their heaps, as after the run itself. What
    // collection said then is in Help.
    eprint!("{}", mlv_tui::messages::heap_reports(&ends));
    // The screens saved with `S`.
    for line in ends.iter().flat_map(|e| &e.saved) {
        eprintln!("{line}");
    }
    result
}

/// When the machine that made a recording booted, in nanoseconds since
/// 1970: the wall-clock time at its start less the monotonic clock's,
/// which counts from the boot. Event times are monotonic, so they compare
/// only between recordings of one boot.
fn boot_time_ns(h: &Header) -> i128 {
    h.created_unix_ms as i128 * 1_000_000 - h.monotonic_at_creation_ns as i128
}

/// Whether recordings were all made on one boot. The two clocks were read
/// one after the other, and the wall clock can be stepped by a few seconds
/// while the machine runs; another boot is at least the minute a reboot
/// takes away.
fn same_boot(boots: &[i128]) -> bool {
    const SLACK_NS: i128 = 5_000_000_000;
    boots.iter().all(|b| (b - boots[0]).abs() <= SLACK_NS)
}
