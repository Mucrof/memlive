//! Replaying and exporting recordings, which need no collectors.

use std::io::IsTerminal as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, mpsc};

use anyhow::{Context, Result, anyhow, bail};
use mlv_core::Message;
use mlv_core::heap::Tally;
use mlv_format::output::{self, Existing};
use mlv_format::{Header, Player, Reader, WriterConfig};
use mlv_tui::messages::DOUBTFUL;
use mlv_tui::share::cast::{self, CastOptions, CastSummary};
use mlv_tui::share::report::{self, About};
use mlv_tui::{App, TargetSummary};

use crate::cli::{CastArgs, ExportFormat};
use crate::record::written_anew;
use crate::repair::written_still;
use crate::rewind::invoking_user;

pub(super) fn export(
    file: &Path,
    format: ExportFormat,
    at: Option<f64>,
    range: Option<(Option<f64>, Option<f64>)>,
    redact: bool,
    drawn: &CastArgs,
    named: Option<PathBuf>,
) -> Result<()> {
    use std::io::Write as _;
    let reader = Reader::open(file)?;
    let damage = damage(file, &reader);
    // All that is read from here on is: no format has to leave anything out.
    let mut player = Player::new(if redact { reader.redacted() } else { reader });
    let (first, last) = player.time_range().context("the recording is empty")?;
    let rel = |t: u64| t.saturating_sub(first) as f64 / 1e9;
    let moment = |s: f64| first.saturating_add((s.max(0.0) * 1e9) as u64).min(last);
    let mut t = at.map_or(last, moment);
    // A window is (from, to]: from the first event on when it starts at the
    // start of the recording.
    let from = |a: Option<f64>| a.filter(|&s| s > 0.0).map_or(first.saturating_sub(1), moment);
    let window = range.map(|(a, b)| (from(a), b.map_or(last, moment)));
    if window.is_some() && !matches!(format, ExportFormat::Pprof | ExportFormat::Jsonl | ExportFormat::Cast) {
        bail!(
            "--range only works with pprof, jsonl and cast. chrome, html and recording always export the whole \
             session, and csv a single moment (--at)"
        );
    }
    if format == ExportFormat::Recording && !redact {
        bail!("--format recording only works with --redact. To share the recording as it is, just copy the file");
    }
    if drawn.any() && format != ExportFormat::Cast {
        bail!("--size, --speed, --tab and --color only work with --format cast");
    }
    if at.is_some() && format == ExportFormat::Cast {
        bail!("--at does not work with a cast. To choose a part of the session, use --range T1..T2");
    }
    if window.is_some_and(|(from, _)| from >= last) {
        bail!("the recording ends at +{:.3}s, before this range starts", rel(last));
    }
    let snapshots = player.snapshots_only();
    if snapshots && format == ExportFormat::Jsonl {
        bail!(
            "this recording consists of snapshots, so it has no events to export. To export one snapshot, use \
             --format csv or --format pprof, and choose its moment with --at"
        );
    }
    if snapshots && format == ExportFormat::Pprof && window.is_some() {
        bail!(
            "this recording consists of snapshots, so it does not say what the program allocated in a time range. \
             To export one snapshot, choose its moment with --at instead of --range"
        );
    }
    let ext = match format {
        ExportFormat::Html => "html",
        ExportFormat::Cast => "cast",
        ExportFormat::Pprof => "pb.gz",
        ExportFormat::Chrome => "json",
        ExportFormat::Csv => "csv",
        ExportFormat::Jsonl => "jsonl",
        ExportFormat::Recording => "mlvr",
    };
    // `-o -`: standard output, for another program to read.
    let to_stdout = named.as_deref() == Some(Path::new("-"));
    // Without a name for it, beside the recording.
    let wanted = named.clone().unwrap_or_else(|| match format {
        ExportFormat::Recording => {
            let stem = file.file_stem().unwrap_or_default().to_string_lossy();
            file.with_file_name(format!("{stem}-redacted.{ext}"))
        }
        _ => file.with_extension(ext),
    });
    if to_stdout && format == ExportFormat::Recording {
        bail!("memlive cannot write a recording to standard output. Give a file with -o");
    }
    if to_stdout {
        if format == ExportFormat::Pprof && std::io::stdout().is_terminal() {
            bail!(
                "a pprof file is binary data, so memlive does not write it to a terminal. Redirect the output to a \
                   file, or give a file with -o"
            );
        }
        // Appended to (`>>`), the recording would grow as it is read.
        if same_file(file, Path::new("/dev/stdout")) {
            bail!("standard output is the recording that you are exporting. Give another file with -o");
        }
    } else if named.is_some() && same_file(file, &wanted) {
        bail!("{} is the recording that you are exporting. Give another file with -o", wanted.display());
    }
    // At the moment asked for, or at the end of the range, memlive may not have
    // looked up the names of the newest call stacks yet: the recording has them
    // a little later. If its end cannot be read, the moment still can.
    if matches!(format, ExportFormat::Pprof | ExportFormat::Csv | ExportFormat::Jsonl) {
        let _ = player.go_to_named_end();
    }
    if snapshots {
        // What is exported is the last snapshot before.
        player.seek_time(t)?;
        t = player.model().last_ts_ns();
    }
    // The recording's times count from the machine's boot; pprof wants
    // the Unix time.
    let boot = boot_time_ns(player.reader().header());
    let unix_ns = |t: u64| (boot + t as i128).max(0) as u64;
    let no_heap = |model: &mlv_core::Model| match model.ledger().why_untraced() {
        Some(why) => anyhow!("this recording has no allocations, because memlive did not trace them: {why}"),
        None => anyhow!(
            "this recording has no allocations. To trace them, start the program with `memlive run`, or attach as root"
        ),
    };
    // A profile and a report are small and made first; the other formats grow
    // with the recording or the heap, and are written as they are made, once
    // nothing can refuse them any more.
    let mut empty = None;
    let made = match (format, window) {
        (ExportFormat::Pprof, None) => {
            player.seek_time(t)?;
            let heap = player.model().heap();
            if heap.since_ns.is_none() {
                return Err(no_heap(player.model()));
            }
            empty = nothing_live(heap.total(), snapshots);
            Some(mlv_format::export::pprof(player.model(), unix_ns(t))?)
        }
        (ExportFormat::Pprof, Some((from, to))) => {
            let w = mlv_format::export::window(&mut player, from, to)?;
            if player.model().heap().since_ns.is_none() {
                return Err(no_heap(player.model()));
            }
            empty = w
                .stacks
                .is_empty()
                .then_some("the profile is empty, because the program allocated nothing in this time");
            Some(mlv_format::export::pprof_window(player.model(), &w, unix_ns(w.from_ns))?)
        }
        (ExportFormat::Html, _) => {
            let reader = player.reader();
            let unread = reader.was_recovered().then(|| reader.unread_bytes());
            let about = About { header: reader.header(), unread, redacted: reader.is_redacted() };
            Some(report::html(&mut replaying(reader.reopen()?), &about, at.map(|_| t))?.into_bytes())
        }
        (ExportFormat::Csv, _) => {
            player.seek_time(t)?;
            let model = player.model();
            if model.vmas().next().is_none() && model.heap().total().live_count == 0 {
                empty = Some("the table is empty, because memlive knows no mappings and no blocks at this moment");
            }
            None
        }
        _ => None,
    };
    // A file of the user's is replaced only if they named it; under sudo, the
    // export is written as them.
    let owner = invoking_user();
    if format == ExportFormat::Recording {
        let out = if named.is_some() { wanted.clone() } else { output::free_path(&wanted, 1) };
        write_recording(
            player.reader(),
            &out,
            WriterConfig { exclusive: named.is_none(), owner, ..Default::default() },
        )?;
        kept_older(&wanted, &out).iter().chain(&damage).for_each(|said| say!("{said}"));
        return Ok(());
    }
    let (sink, out): (Box<dyn std::io::Write>, PathBuf) = if to_stdout {
        (Box::new(std::io::stdout().lock()), wanted.clone())
    } else if named.is_some() {
        (Box::new(output::open(&wanted, Existing::Replace, owner)?), wanted.clone())
    } else {
        let (file, out) = output::create_free(&wanted, 1, owner)?;
        (Box::new(file), out)
    };
    let mut writer = std::io::BufWriter::with_capacity(1 << 20, Counted { inner: sink, bytes: 0 });
    let mut events = None;
    let mut played: Option<CastSummary> = None;
    let written = (|| -> Result<()> {
        match (format, window) {
            (ExportFormat::Pprof | ExportFormat::Html, _) => writer.write_all(made.as_deref().unwrap_or_default())?,
            (ExportFormat::Cast, w) => {
                let reader = player.reader();
                let mut app = replaying(reader.reopen()?);
                app.tab = drawn.tab.map_or(app.tab, |t| t.tab());
                app.color_mode = drawn.color.map_or(app.color_mode, |c| c.mode());
                let (from_ns, to_ns) = w.unwrap_or((first, last));
                let size = drawn.size.unwrap_or(cast::DEFAULT_SIZE);
                let options = CastOptions { size, from_ns: from_ns.max(first), to_ns, speed: drawn.speed };
                let recorded_at = unix_ns(options.from_ns) / 1_000_000_000;
                played = Some(cast::write(&mut app, &options, recorded_at, &mut writer)?);
            }
            (ExportFormat::Csv, _) => mlv_format::export::csv(player.model(), &mut writer)?,
            (ExportFormat::Chrome, _) => mlv_format::export::chrome_trace(&mut player, 100_000_000, &mut writer)?,
            (ExportFormat::Jsonl, w) => {
                let (from, to) = w.unwrap_or((first.saturating_sub(1), last));
                events = Some(mlv_format::export::jsonl(&mut player, from, to, &mut writer)?);
            }
            (ExportFormat::Recording, _) => unreachable!("written by the recording's own writer"),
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
        Err(e) if to_stdout => return Err(e).with_context(|| format!("cannot write {name}")),
        Err(e) => {
            // Part of an export would pass for all of it.
            let _ = output::as_owner(owner, || std::fs::remove_file(&out));
            return Err(e).with_context(|| format!("cannot write {name} (memlive removed it)"));
        }
    }
    let bytes = writer.get_ref().bytes;
    let when = match (format, window) {
        (ExportFormat::Chrome, _) => String::new(),
        (ExportFormat::Html, _) if at.is_none() => String::new(),
        (ExportFormat::Cast, _) => played.map_or(String::new(), |p| {
            format!(", {:.1} s at ×{} (play it with asciinema, or make a GIF with agg)", p.seconds, p.speed)
        }),
        (_, Some((from, to))) => format!(" from +{:.3}s to +{:.3}s", rel(from), rel(to)),
        (ExportFormat::Jsonl, None) => " for the whole recording".to_string(),
        _ if snapshots => format!(" at the snapshot of +{:.1}s", rel(t)),
        _ => format!(" at +{:.1}s", rel(t)),
    };
    let size = mlv_core::units::format_size(bytes);
    match events {
        Some(n) => say!("wrote {name} ({size}, {n} events){when}"),
        None => say!("wrote {name} ({size}){when}"),
    }
    empty.iter().for_each(|why| say!("{why}"));
    kept_older(&wanted, &out).iter().chain(&damage).for_each(|said| say!("{said}"));
    Ok(())
}

/// Why a profile of the live blocks is empty, and what to ask for instead. Without a
/// word it would look like a fault: at the end of many programs no block is live.
fn nothing_live(heap: &Tally, snapshots: bool) -> Option<&'static str> {
    match (heap.live_count, heap.allocs) {
        (1.., _) => None,
        (0, 0) => Some("the profile is empty, because memlive had not seen any allocation by then"),
        _ if snapshots => {
            Some("the profile is empty, because no block was live at this moment. To choose another one, use --at")
        }
        _ => Some(
            "the profile is empty, because no block was live at this moment. To export what the program allocated \
             during the whole recording, use --range 0..",
        ),
    }
}

/// Why a file was written to `out` and not to `wanted`, the name memlive made
/// up for it: the user did not name the file that is there.
pub(super) fn kept_older(wanted: &Path, out: &Path) -> Option<String> {
    let name = wanted.display();
    (wanted != out).then(|| format!("{name} exists already, and memlive kept it. To replace it: -o {name}"))
}

/// Writes a recording to `out` from what `reader` reads of another.
fn write_recording(reader: &Reader, out: &Path, cfg: WriterConfig) -> Result<()> {
    let summarizer = Some(mlv_tui::history::summarizer as mlv_format::SummarizerFactory);
    let cfg = WriterConfig { summarizer, ..cfg };
    let kept = mlv_format::export::recording(&mut reader.reopen()?, &written_anew(reader.header()), out, cfg)
        .with_context(|| format!("cannot write {}", out.display()))?;
    let size = mlv_core::units::format_size(std::fs::metadata(out)?.len());
    let what = if Player::new(reader.reopen()?).snapshots_only() { "snapshots" } else { "events" };
    say!("wrote {} ({size}, {kept} {what}). To replay it: memlive replay {}", out.display(), out.display());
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
pub(super) fn same_file(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (std::fs::metadata(a), std::fs::metadata(b)) {
        (Ok(a), Ok(b)) => (a.dev(), a.ino()) == (b.dev(), b.ino()),
        _ => false,
    }
}

/// A replay of the recording `reader` opened, standing at its end.
fn replaying(reader: Reader) -> App {
    let h = reader.header();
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
        boot: h.origin.boot.clone(),
    };
    App::new(target).replaying(Player::new(reader))
}

/// Replays recordings, each shown as a process of its own (`P` switches):
/// a program's and those of the children it was followed with, on one
/// clock when they were made on the same boot of the machine.
pub(super) fn replay(files: &[PathBuf]) -> Result<()> {
    let mut sessions = Vec::new();
    let mut headers = Vec::new();
    for file in files {
        let reader = Reader::open(file)?;
        let damage = damage(file, &reader);
        let header = reader.header().clone();
        let app = replaying(reader);
        // `g` finds functions by name in the program's files, and the panel tells
        // the name of what is under the cursor. They are read where the recording
        // says they were: only where they were recorded.
        #[cfg(feature = "collect")]
        let app = app.with_symbols(Arc::new(mlv_trace::inspect::ElfSymbols::of_recording(
            header.created_unix_ms,
            header.monotonic_at_creation_ns,
        )));
        headers.push(header);
        let mut app = app;
        if let Some(status) = damage {
            app.set_status(status);
        }
        // Nothing is collected while replaying: the channel has no sender.
        let (_, rx) = mpsc::channel::<Message>();
        sessions.push((app, rx));
    }
    let n = sessions.len();
    let mut procs = mlv_tui::Processes::new(sessions);
    let same = same_boot(&headers);
    procs.shared_clock = same == Some(true);
    if n > 1 {
        let text = match same {
            Some(true) => format!(
                "{n} recordings with the same clock, so you move through time in all of them at once (P: next \
                 recording)"
            ),
            Some(false) => format!(
                "{n} recordings from different machines or boots: their clocks do not match, so each has its own \
                 timeline (P: next recording)"
            ),
            None => format!(
                "{n} recordings, and memlive cannot tell whether their clocks match, so each has its own timeline \
                 (P: next recording)"
            ),
        };
        procs.shown().set_status(text);
    }
    let mut stopping = mlv_tui::run_holding(procs, None)?;
    let (result, ends) = (stopping.result.take().unwrap_or(Ok(())), std::mem::take(&mut stopping.ends));
    drop(stopping);
    // What the programs left in their heaps, as after the run itself. What
    // collection said then is in Help.
    crate::wrapped::report(&mlv_tui::messages::heap_reports(&ends));
    for line in ends.iter().flat_map(|e| &e.saved) {
        say!("{line}");
    }
    result
}

/// What is wrong with the recording `file`, if anything is: what is missing
/// first, for the status line of a narrow terminal.
fn damage(file: &Path, reader: &Reader) -> Option<String> {
    let doubtful = reader.header().origin.doubtful.then(|| DOUBTFUL.to_string());
    if !reader.was_recovered() {
        return doubtful;
    }
    if written_still(file) {
        return Some("memlive is still recording to this file, so you only see the part so far".into());
    }
    let gaps = reader.gaps().filter(|g| g.events > 0);
    let (places, events) = gaps.fold((0, 0u64), |(n, events), g| (n + 1, events.saturating_add(g.events)));
    let (unread, events) = (mlv_core::units::format_size(reader.unread_bytes()), mlv_core::Gap::count_of(events));
    let what = match (places, reader.unread_bytes()) {
        (0, 0) => "the recording was not closed properly, but memlive could read everything in it".to_string(),
        (0, _) => format!("the recording was not closed properly, and memlive could not read {unread} of it"),
        (1, _) => format!("the recording is damaged: {events} missing in one place"),
        (n, _) => format!("the recording is damaged: {events} missing in {n} places"),
    };
    let repair = format!("{what}. To repair it: memlive repair {}", file.display());
    Some([Some(repair), doubtful].into_iter().flatten().collect::<Vec<_>>().join("; "))
}

/// When the machine that made a recording booted, in nanoseconds since
/// 1970: the wall-clock time at its start less the monotonic clock's,
/// which counts from the boot. Event times are monotonic, so they compare
/// only between recordings of one boot.
fn boot_time_ns(h: &Header) -> i128 {
    h.created_unix_ms as i128 * 1_000_000 - h.monotonic_at_creation_ns as i128
}

/// Whether recordings were all made during one boot of one machine, as far as
/// their headers tell. The kernel's name of the boot tells for sure. Where one
/// does not have it, the clocks do: they were read one after the other, and the
/// wall clock can be stepped by a few seconds while the machine runs; another
/// boot is at least the minute a reboot takes away. But the monotonic clock
/// stands still while the machine is suspended, so clocks that differ can be of
/// one boot, and nothing is known then.
fn same_boot(headers: &[Header]) -> Option<bool> {
    const SLACK_NS: i128 = 5_000_000_000;
    // One that may be wrong says nothing.
    fn boot(h: &Header) -> &str {
        if h.origin.doubtful { "" } else { &h.origin.boot }
    }
    let same = |a: &Header, b: &Header| match (boot(a), boot(b)) {
        ("", _) | (_, "") => ((boot_time_ns(a) - boot_time_ns(b)).abs() <= SLACK_NS).then_some(true),
        (a, b) => Some(a == b),
    };
    let pairs = || headers.iter().enumerate().flat_map(|(i, a)| headers[..i].iter().map(move |b| same(a, b)));
    if pairs().any(|p| p == Some(false)) { Some(false) } else { pairs().all(|p| p.is_some()).then_some(true) }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A header made `after_s` seconds later than another by the wall clock,
    /// `awake_s` of which the machine ran, during the boot named `boot`.
    fn header(after_s: u64, awake_s: u64, boot: &str) -> Header {
        Header {
            created_unix_ms: 1_700_000_000_000 + after_s * 1000,
            monotonic_at_creation_ns: 5_000_000_000 + awake_s * 1_000_000_000,
            origin: mlv_format::Origin { boot: boot.into(), ..Default::default() },
            ..Header::default()
        }
    }

    /// A child's recording can begin after the machine was suspended: its boot
    /// is still that of its parent's. Another machine that booted at the same
    /// moment is another.
    #[test]
    fn recordings_of_one_boot_share_a_clock() {
        let told = |headers: &[Header]| same_boot(headers);
        assert_eq!(told(&[header(0, 0, "a")]), Some(true));
        assert_eq!(told(&[header(0, 0, "a"), header(3600, 60, "a"), header(3700, 160, "a")]), Some(true));
        assert_eq!(told(&[header(0, 0, "a"), header(60, 60, "b")]), Some(false));
        // One that does not say which boot it was.
        assert_eq!(told(&[header(0, 0, ""), header(60, 58, "a")]), Some(true));
        assert_eq!(told(&[header(0, 0, "a"), header(3600, 60, "")]), None);
        assert_eq!(told(&[header(0, 0, ""), header(60, 60, "a"), header(60, 60, "b")]), Some(false));
        // One whose beginning was damaged may name another.
        let mut damaged = header(3600, 60, "b");
        damaged.origin.doubtful = true;
        assert_eq!(told(&[header(0, 0, "a"), damaged]), None);
    }
}
