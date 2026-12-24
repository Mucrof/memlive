//! Recording: `memlive record`, the rolling files of the flight recorder and the signal that
//! saves them, and the recording or rewind buffer of a live session.

use std::path::{Path, PathBuf};
use std::sync::{Arc, mpsc};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use mlv_core::Message;
use mlv_format::{Header, Player, Reader, Recorder, WriterConfig, output};
use mlv_tui::history::RecordingInfo;
use mlv_tui::{App, TargetSummary};

use crate::cli::{PollArgs, SessionArgs};
#[cfg(feature = "collect")]
use crate::collectors::{Collectors, Launch, NeverRan, say_it_never_ran};
#[cfg(feature = "collect")]
use crate::debuginfod::Awaited;
#[cfg(feature = "collect")]
use crate::ending::Ending;
#[cfg(feature = "collect")]
use crate::foreground::{self, Asked, Foreground};
#[cfg(feature = "collect")]
use crate::left_running::Descendants;
use crate::monotonic_ns;
use crate::rewind::{RewindSize, in_ram, invoking_user, is_stale, rewind_limit, rewind_path};
#[cfg(feature = "collect")]
use crate::signals;

/// Set by SIGINT, SIGTERM or SIGHUP while recording without the interface.
static STOP_RECORDING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Set by a signal that comes once the recording has stopped: what its end
/// still waits for is not waited for.
static ENOUGH: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Takes Ctrl-C, and SIGINT from elsewhere.
#[cfg(feature = "collect")]
extern "C" fn stop_recording(signal: libc::c_int, info: *mut libc::siginfo_t, _: *mut libc::c_void) {
    if foreground::is_the_programs(signal, info) {
        return;
    }
    signals::stop_waiting_to_print();
    if STOP_RECORDING.swap(true, std::sync::atomic::Ordering::Relaxed) {
        ENOUGH.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Takes SIGQUIT, which ends memlive at once unless it was typed for the program.
#[cfg(feature = "collect")]
extern "C" fn quit(signal: libc::c_int, info: *mut libc::siginfo_t, _: *mut libc::c_void) {
    if !foreground::is_the_programs(signal, info) {
        // SAFETY: async-signal-safe calls. The signal comes again, with its default
        // action, once this handler has returned.
        unsafe {
            libc::signal(signal, libc::SIG_DFL);
            libc::raise(signal);
        }
    }
}

/// Has `handler` take `signal`. A SIGQUIT that memlive was started to ignore stays
/// ignored: its default action would end memlive.
#[cfg(feature = "collect")]
fn take(signal: libc::c_int, handler: extern "C" fn(libc::c_int, *mut libc::siginfo_t, *mut libc::c_void)) {
    // SAFETY: sigaction with valid structures. The handlers above only store into
    // atomics and make async-signal-safe calls.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        libc::sigaction(signal, std::ptr::null(), &mut action);
        if signal == libc::SIGQUIT && action.sa_sigaction == libc::SIG_IGN {
            return;
        }
        action.sa_sigaction = handler as *const () as libc::sighandler_t;
        action.sa_flags = libc::SA_SIGINFO | libc::SA_RESTART;
        libc::sigemptyset(&mut action.sa_mask);
        libc::sigaction(signal, &action, std::ptr::null_mut());
    }
}

/// How the end of a recording waits for debug files that are fetched: nobody
/// can name its functions later.
#[cfg(feature = "collect")]
pub(super) fn awaited() -> Awaited {
    Awaited { at_most: Duration::from_secs(60), enough: &ENOUGH }
}

/// What `memlive record` was asked for.
pub(super) struct RecordArgs<'a> {
    pub(super) path: &'a Path,
    pub(super) duration: Option<Duration>,
    /// At the snapshots level, how often.
    pub(super) snapshots: Option<Duration>,
    /// At the filtered level, which blocks to keep.
    pub(super) filter: Option<mlv_core::filter::Filter>,
    /// The flight recorder.
    pub(super) flight: Option<FlightArgs>,
    /// `--log`: where to append each message as it comes.
    pub(super) log: Option<&'a Path>,
    /// The program that memlive starts prints where memlive does. memlive says
    /// nothing then that can wait for the end.
    pub(super) program_prints: bool,
}

/// What `--keep-last`, `--save-on` and `--after` asked for.
pub(super) struct FlightArgs {
    pub(super) keep: Duration,
    pub(super) after: Duration,
    pub(super) triggers: Vec<mlv_format::flight::Trigger>,
}

/// Set by SIGUSR1, which saves the flight recorder's window.
static FLIGHT_SIGNAL: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

extern "C" fn flight_signal(_: libc::c_int) {
    FLIGHT_SIGNAL.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// The flight recorder's rolling file: hidden, next to the first save, so
/// that saves are copies within one file system.
fn rolling_path(output: &Path) -> PathBuf {
    let name = output.file_name().map_or_else(|| "recording".into(), |n| n.to_string_lossy().into_owned());
    output.with_file_name(format!(".{name}.rolling-{}", std::process::id()))
}

/// Takes care of the rolling files that flight recorders left next to `output`
/// because they were killed, or the machine went down. The minutes before that
/// are saved nowhere else: a file that can be read gets the name of a save, and
/// the user is told. One that holds nothing is deleted. One that is closed
/// properly was kept on purpose (see [`keep_rolling_file`]), and one that is
/// another user's is not touched.
#[cfg(feature = "collect")]
fn take_over_rolling_files(output: &Path) {
    use std::os::unix::fs::MetadataExt;
    let name = output.file_name().map_or_else(|| "recording".into(), |n| n.to_string_lossy().into_owned());
    let prefix = format!(".{name}.rolling-");
    let dir = output.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
    // SAFETY: geteuid has no preconditions.
    let user = invoking_user().map_or_else(|| unsafe { libc::geteuid() }, |(uid, _)| uid);
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let (file, path) = (entry.file_name().to_string_lossy().into_owned(), entry.path());
        let Some(Ok(owner)) = file.strip_prefix(&prefix).map(str::parse::<u32>) else { continue };
        let own = entry.metadata().is_ok_and(|m| m.is_file() && m.uid() == user);
        if !own || !is_stale(&path, owner) || mlv_format::file::is_closed(&path) {
            continue;
        }
        if Reader::open(&path).is_ok_and(|r| !r.chunks().is_empty()) {
            say!("an earlier flight recorder was killed, but {}", keep_rolling_file(&path, output));
        } else {
            let _ = output::as_owner(invoking_user(), || std::fs::remove_file(&path));
        }
    }
}

/// Gives the flight recorder's rolling file the name of a save, the first
/// that is free, and says where it is: it holds the end of the session, which
/// is saved nowhere else once a save failed, once recording stopped, or once
/// memlive was killed. A second name for the file takes no room, which a copy
/// may not have had.
#[cfg(feature = "collect")]
fn keep_rolling_file(rolling: &Path, output: &Path) -> String {
    let closed = mlv_format::file::is_closed(rolling);
    let renamed = output::as_owner(invoking_user(), || {
        let mut n = 1;
        loop {
            let to = output::numbered(output, n);
            match std::fs::hard_link(rolling, &to) {
                Ok(()) => return std::fs::remove_file(rolling).map(|()| to),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => n += 1,
                Err(e) => return Err(e),
            }
        }
    });
    let (path, whole) = match &renamed {
        Ok(to) => (to.as_path(), format!("the last part that it recorded is in {}", to.display())),
        Err(e) => {
            let hidden = rolling.display();
            (rolling, format!("the last part that it recorded is still in {hidden}, which could not be renamed: {e}"))
        }
    };
    let path = path.display();
    if closed {
        format!("{whole}. To replay it: memlive replay {path}")
    } else {
        format!("{whole}. Its index is missing. To repair it: memlive repair {path}")
    }
}

/// Refuses a flight recorder whose rolling file cannot be written beside
/// `output`, or cannot give back its oldest part, before a program is started
/// or anything is traced. Under sudo the file is the invoking user's, who may
/// not write wherever root may.
#[cfg(feature = "collect")]
fn check_rolling_file(output: &Path) -> Result<()> {
    let dir = output.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let can = output::as_owner(invoking_user(), || mlv_format::file::can_punch_holes(dir))
        .with_context(|| format!("cannot start the recording at {}", output.display()))?;
    if !can {
        bail!(
            "--keep-last does not work on this file system, because it cannot free the oldest part of a file (ext4, \
             XFS, Btrfs and tmpfs can)"
        );
    }
    Ok(())
}

/// Refuses a recording that the user named if nothing can be written there,
/// or if another memlive is writing it, before a program is started or
/// anything is traced.
pub(super) fn check_recording_path(path: &Path) -> Result<()> {
    output::check_writable(path, invoking_user())
        .with_context(|| format!("cannot start the recording at {}", path.display()))
}

/// Records `pid` into `path` without the interface (`memlive record`), until
/// the program exits, `duration` is over, or the user interrupts; with
/// `--keep-last`, as a flight recorder. A program that memlive starts has
/// memlive's terminal (see [`foreground`]). Returns how memlive is to end.
#[cfg(feature = "collect")]
pub(super) fn record(
    pid: u32,
    poll: &PollArgs,
    mut target: TargetSummary,
    mut launch: Option<Launch>,
    args: RecordArgs,
) -> Result<Ending> {
    let RecordArgs { path, duration, snapshots, filter, flight, log: log_path, program_prints } = args;
    // The flight recorder rolls in a file next to where it saves.
    let rolling = flight.as_ref().map(|_| rolling_path(path));
    if rolling.is_some() {
        take_over_rolling_files(path);
        check_rolling_file(path)?;
    } else {
        check_recording_path(path)?;
    }
    let log = crate::cli::message_log(log_path)?;
    if flight.is_some() {
        // SAFETY: the handler only stores into an atomic, which is async-signal-safe.
        unsafe { libc::signal(libc::SIGUSR1, flight_signal as *const () as libc::sighandler_t) };
    }
    // A closed terminal stops the recording too.
    signals::printing();
    signals::leave_on(&STOP_RECORDING, &[libc::SIGTERM, libc::SIGHUP]);
    let mut foreground = launch.is_some().then(|| Foreground::beside(pid));
    // What collection says, printed as it comes: each message once, the
    // losses at the end.
    let mut said = mlv_core::Ledger::default();
    let mut lines = Vec::new();
    let filtered = filter.as_ref().map(|f| f.describe());
    // The program's own text, which may hold escape sequences.
    let what = mlv_core::text::printable(if target.cmdline.is_empty() { &target.name } else { &target.cmdline });
    let what = what.into_owned();
    let mut opening = Opening {
        recording: opening(pid, &what, path, flight.as_ref()),
        kept: filtered.clone(),
        notes: Vec::new(),
        how: match snapshots {
            Some(every) => format!("takes a snapshot every {every:.0?}"),
            None => "records".to_string(),
        },
        until: duration.map_or("until the program exits".to_string(), |d| format!("for {d:.0?}")),
    };
    let opening = match &mut launch {
        // Before the program prints anything, or reads anything that is typed.
        Some(launch) => {
            opening.recording.extend(launch.person.as_ref().map(|person| person.runs_it()));
            for note in &launch.notes {
                let note = Message::warning(monotonic_ns(), mlv_core::Collector::Setup, note.clone());
                record_message(&mut said, note, log.as_ref(), pid, &target.name, &mut opening.notes);
            }
            launch.before_it_runs = Some(Box::new(move |events| {
                opening.say(events, "Press Ctrl-C to interrupt the program");
                Foreground::begins();
                take(libc::SIGINT, stop_recording);
                take(libc::SIGQUIT, quit);
                !signals::asked_to_leave()
            }));
            None
        }
        None => {
            take(libc::SIGINT, stop_recording);
            Some(opening)
        }
    };
    let mut c = match Collectors::start(pid, poll, &mut target, launch, false, None, None) {
        Err(e) if e.is::<NeverRan>() => {
            say_it_never_ran(pid, &target.name, log_path)?;
            return Ok(Ending::BySignal(signals::received()));
        }
        started => started?,
    };
    let collected = c.collected.take().expect("not taken yet");
    // At the filtered level, a thread between the sequencer and the
    // recorder leaves out the blocks not asked for.
    let mut header = recording_header(&target);
    header.filter = filtered;
    let (collected, filtering) = match filter {
        Some(filter) => {
            let finder = Arc::new(mlv_trace::inspect::ElfSymbols::of_process(pid));
            let mut filtering = mlv_core::filter::Filtering::new(filter, Some(finder));
            let (tx, rx) = mlv_core::pipeline();
            let thread = std::thread::Builder::new().name("mlv-filter".into()).spawn(move || {
                for msg in collected {
                    let msg = match msg {
                        Message::Events(events) => Message::Events(filtering.apply(events)),
                        other => other,
                    };
                    if tx.send(msg).is_err() {
                        return filtering;
                    }
                }
                let _ = tx.send(Message::Events(filtering.finish()));
                filtering
            })?;
            (rx, Some(thread))
        }
        None => (collected, None),
    };
    // What the recorder forwards, which the interface would show: read
    // here only to see the program exit.
    let (forward, rx) = mlv_core::pipeline();
    let cfg = WriterConfig {
        // The flight recorder's rolling file has a name memlive made up:
        // nothing that exists there is opened.
        exclusive: rolling.is_some(),
        owner: invoking_user(),
        snapshots_every: snapshots,
        forward_exit_only: true,
        // A flight recorder's saves hold a window: a summary of the whole
        // session would begin before it, and a replay makes its own.
        summarizer: flight.is_none().then_some(mlv_tui::history::summarizer as mlv_format::SummarizerFactory),
        ..WriterConfig::default()
    };
    let recorder = match (&flight, &rolling) {
        (Some(f), Some(rolling)) => {
            let config = mlv_format::flight::FlightConfig {
                keep: f.keep,
                after: f.after,
                triggers: f.triggers.clone(),
                output: path.to_path_buf(),
                signal: &FLIGHT_SIGNAL,
            };
            Recorder::spawn_flight(rolling, &header, cfg, collected, forward, config)
        }
        _ => Recorder::spawn(path, &header, cfg, collected, forward, None, None),
    }
    .with_context(|| format!("cannot start the recording at {}", path.display()))?;
    let stats = recorder.stats();
    if let Some(opening) = opening {
        opening.say(&target.events, "Press Ctrl-C to stop");
    }
    let started = std::time::Instant::now();
    let mut last_report = started;
    let mut exit = None;
    let load = |a: &std::sync::atomic::AtomicU64| a.load(std::sync::atomic::Ordering::Relaxed);
    let notes = || stats.take_notes().into_iter().map(|note| mlv_core::text::printable_lines(&note).into_owned());
    loop {
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(msg) => {
                exit = exit.or(record_message(&mut said, msg, log.as_ref(), pid, &target.name, &mut lines));
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
        lines.extend(notes());
        print_unless_drawn_over(&mut lines, foreground.as_ref());
        let mut stop = STOP_RECORDING.load(std::sync::atomic::Ordering::Relaxed);
        if let Some(foreground) = &mut foreground {
            match foreground.look() {
                Asked::Nothing => {}
                Asked::Offer => say!("{}", Asked::OFFER),
                Asked::Stop => STOP_RECORDING.store(true, std::sync::atomic::Ordering::Relaxed),
            }
            stop = STOP_RECORDING.load(std::sync::atomic::Ordering::Relaxed)
                && !foreground.may_end_by_itself(signals::received() == libc::SIGHUP, c.pin.as_deref());
        }
        if exit.is_some() || stop || duration.is_some_and(|d| started.elapsed() >= d) {
            break;
        }
        if !program_prints && last_report.elapsed() >= Duration::from_secs(10) {
            last_report = std::time::Instant::now();
            say!(
                "  {:.0} s: {} events, {}",
                started.elapsed().as_secs_f64(),
                load(&stats.events),
                mlv_core::units::format_size(load(&stats.bytes))
            );
        }
    }
    // Without the time that it takes to stop: a last walk of the heap, and names
    // from debug files.
    let recorded = started.elapsed();
    if let Some(foreground) = &mut foreground {
        foreground.ends();
    }
    if let Some(why) = signals::stopped_by(false) {
        stopped_by(why, &c.sender(), log.as_ref(), pid, &target.name);
        // Printed and logged here: the ledger holds it before it comes back
        // from the recorder below.
        said.warning(monotonic_ns(), mlv_core::Collector::Interface, why.into());
        lines.push(why.to_string());
        print_unless_drawn_over(&mut lines, foreground.as_ref());
    }
    // From here on a signal ends the waiting for debug files, and one that asks
    // memlive to leave has none of it.
    let stopped = STOP_RECORDING.swap(true, std::sync::atomic::Ordering::Relaxed);
    // A program that memlive started ends with the collectors.
    let ended_with = c.pin.as_ref().filter(|_| target.launched).map(|pin| Descendants::of(pin));
    signals::leave_on(&ENOUGH, &[]);
    // What collection says as it stops is printed and logged too: the
    // readers of the agent's rings and of eBPF count what they lost in
    // their last round then, after the program's end. The collectors stop
    // in a thread of their own while this one reads what the recorder
    // passes on, until the recorder ends, so that the recorder never waits
    // for room.
    let mut c = Some(c);
    std::thread::scope(|s| {
        let stop = || {
            if let Some(c) = c.take() {
                c.stop();
            }
        };
        if std::thread::Builder::new().name("mlv-stop".into()).spawn_scoped(s, stop).is_ok() {
            for msg in &rx {
                record_message(&mut said, msg, log.as_ref(), pid, &target.name, &mut lines);
                lines.extend(notes());
                print_unless_drawn_over(&mut lines, foreground.as_ref());
            }
        }
    });
    if let Some(c) = c {
        // No thread could stop them: nobody reads what the recorder passes
        // on, which it then records without passing on, instead of waiting
        // for room while the collectors stop.
        drop(rx);
        c.stop();
    }
    // A shell does that for a program that a signal ended by itself, but only once
    // memlive has printed what follows.
    if let Some(foreground) = &foreground
        && exit.is_none_or(|exit| exit.signal.is_some())
    {
        foreground.give_back();
    }
    lines.drain(..).for_each(|line| say!("{line}"));
    let mut all_saved = true;
    let (kept, mut at_end) = match &rolling {
        // The flight recorder's saves are made, and its rolling file goes,
        // unless it holds what could not be saved.
        Some(rolling) => {
            let (finished, at_end) = recorder.finish_and_model();
            for note in stats.take_notes() {
                say!("{}", mlv_core::text::printable_lines(&note));
            }
            if let Err(e) = &finished {
                say!("the flight recorder stopped: {e:#}");
            }
            all_saved = finished.is_ok() && load(&stats.saves_failed) == 0;
            if finished.is_err() || stats.unsaved.load(std::sync::atomic::Ordering::Relaxed) {
                say!("flight recorder: {}", keep_rolling_file(rolling, path));
            } else {
                let _ = output::as_owner(invoking_user(), || std::fs::remove_file(rolling));
            }
            (None, at_end)
        }
        None => finish_recording_and_model(recorder, path.to_path_buf(), true),
    };
    let lost = said.summary();
    if !lost.is_empty() {
        say!("lost: {lost}");
    }
    // Times count from where a replay's do, so that the summary, the report and
    // an export tell one moment alike.
    let start = Some(load(&stats.first_ns)).filter(|&t| t > 0).unwrap_or(header.monotonic_at_creation_ns);
    if let (Some(model), Some(kept)) = (&mut at_end, &header.filter) {
        model.keep_only(kept.as_str().into());
    }
    if let Some(mut heap) = at_end.as_ref().and_then(|m| mlv_tui::heap_end::HeapEnd::of(m, start)) {
        // The recorder kept how much each site had over time in the file.
        let recorded = kept.as_ref().filter(|k| k.complete);
        if let Some(timeline) = recorded.and_then(|k| mlv_tui::history::Timeline::of_recording(&k.path)) {
            heap.growing(&timeline);
        }
        let report = mlv_tui::messages::heap_report([(pid, &*what, &heap)]);
        say!("{}", report.trim_end());
        if heap.started_others {
            let command = match target.launched {
                true => "memlive run -f --record FILE -- PROGRAM".to_string(),
                false => format!("memlive attach -f --record FILE {pid}"),
            };
            say!(
                "memlive record only records one process. To record the processes that it starts as well, use: \
                 {command}"
            );
        }
    }
    match exit {
        Some(info) => say!("the program {}", info.sentence()),
        None if stopped => say!("stopped"),
        None => say!("recorded for {:.1} s", recorded.as_secs_f64()),
    }
    if let Some(still) = ended_with.and_then(|d| d.still_running(&target.name)) {
        say!("{still}");
    }
    let complete = kept.as_ref().is_none_or(|k| k.complete);
    match (kept, snapshots) {
        (Some(k), Some(every)) if k.complete => say!(
            "saved a snapshot every {every:.0?} of the {} events seen ({}) to {}. To replay them: memlive replay {}",
            load(&stats.events),
            mlv_core::units::format_size(load(&stats.bytes)),
            k.path.display(),
            k.path.display()
        ),
        (Some(k), _) => say!("{}", k.report),
        (None, _) => {}
    }
    if let Some(f) = filtering.and_then(|t| t.join().ok()) {
        let d = f.dropped;
        say!(
            "filtered: recorded {} allocations; left out {} allocations, {} frees of blocks that are not in the \
             recording, and {} heap walks",
            f.kept_allocs,
            d.allocs,
            d.frees,
            d.walks
        );
        if f.unannounced > 0 {
            say!(
                "warning: {} allocations were left out, because memlive did not get their call stack within a second",
                f.unannounced
            );
        }
        if f.unmapped > 0 {
            say!(
                "warning: {} allocations came before memlive had read the program's mappings from /proc, which took \
                 more than a second. memlive left out those whose functions it did not know yet",
                f.unmapped
            );
        }
        let missing = f.sites_not_found();
        if !missing.is_empty() {
            say!(
                "warning: memlive did not find a function named {} in the program's files, so it recorded no blocks \
                 for it",
                missing.join(" or ")
            );
        }
    }
    // Scripts and CI jobs see a recording that could not be finished, and
    // one that a fault stopped whole, as the sequencer's does: every layer
    // stopped, nothing after it was recorded.
    if !complete {
        bail!("the recording is incomplete");
    }
    if !all_saved {
        bail!("the flight recorder could not save everything");
    }
    if mlv_core::Layer::ALL.into_iter().all(|l| said.layer(l).is_some_and(|st| st.stopped.is_some())) {
        bail!("every collector failed, so memlive could not collect any data");
    }
    // A program that memlive ended says nothing by the way in which it ended.
    Ok(match exit {
        Some(info) if foreground.is_some() => Ending::AsProgram(info),
        _ => Ending::Done,
    })
}

/// What `record` says before anything else.
#[cfg(feature = "collect")]
struct Opening {
    /// What is recorded, and where to.
    recording: Vec<String>,
    /// At the filtered level, which blocks are kept.
    kept: Option<String>,
    /// What there is to know about how the program is traced.
    notes: Vec<String>,
    /// What memlive does, and for how long.
    how: String,
    until: String,
}

#[cfg(feature = "collect")]
impl Opening {
    /// Says it, with `events`, how memlive collects from the program, and what
    /// Ctrl-C does.
    fn say(&self, events: &str, ctrl_c: &str) {
        for line in &self.recording {
            say!("{line}");
        }
        say!("data from: {events}");
        if let Some(kept) = &self.kept {
            say!("heap blocks: memlive only records {kept}");
        }
        for note in &self.notes {
            say!("{note}");
        }
        say!("memlive {} {}. {ctrl_c}", self.how, self.until);
    }
}

/// Prints `lines`, unless they would land in the middle of what the program draws:
/// then they wait until it has ended, or lets the terminal write whole lines again.
#[cfg(feature = "collect")]
fn print_unless_drawn_over(lines: &mut Vec<String>, foreground: Option<&Foreground>) {
    if !lines.is_empty() && !foreground.is_some_and(Foreground::program_draws) {
        lines.drain(..).for_each(|line| say!("{line}"));
    }
}

/// What `record` says of the recording of process `pid`, which runs `what`, to
/// `path`.
#[cfg(feature = "collect")]
fn opening(pid: u32, what: &str, path: &Path, flight: Option<&FlightArgs>) -> Vec<String> {
    let replaces = path.exists();
    let Some(f) = flight else {
        let older = if replaces { ". This replaces the older file" } else { "" };
        return vec![format!("recording pid {pid} ({what}) to {}{older}", path.display())];
    };
    let triggers: Vec<String> = f.triggers.iter().map(|t| t.describe()).collect();
    let next = match replaces {
        false => "the next time to a file with -2 in its name, and so on".to_string(),
        true => format!("{} exists already; the next time to a file with the next number", path.display()),
    };
    let mut lines = vec![format!(
        "flight recorder for pid {pid} ({what}): memlive keeps the last {:.0?} and saves them to {} ({next}) when one \
         of these happens: {}",
        f.keep,
        output::free_path(path, 1).display(),
        triggers.join(", ")
    )];
    if f.triggers.contains(&mlv_format::flight::Trigger::Signal) {
        lines.push(format!("to save now: kill -USR1 {}", std::process::id()));
    }
    lines
}

/// What `record` prints of `e` as it comes: the messages the ledger `said` did
/// not hold yet, which it now holds, with what a heap walk left out. A kind of
/// loss is said once, as it starts; `record` prints the totals at the end.
#[cfg(feature = "collect")]
fn record_says(said: &mut mlv_core::Ledger, e: &mlv_core::Event) -> Vec<String> {
    use mlv_core::Body;
    use mlv_core::ledger::NoteKind;
    let before = said.notes().len();
    match &e.body {
        Body::Lost { loss, count } => said.lost(e.ts_ns, *loss, *count),
        Body::Warning { from, text } => said.warning(e.ts_ns, *from, text.clone()),
        Body::Fault { from, stops, text } => said.fault(e.ts_ns, *from, *stops, text.clone()),
        Body::Collection { method } => said.collection(e.ts_ns, method.clone()),
        Body::HeapWalk(walk) => {
            walk.left_out().for_each(|t| said.warning(e.ts_ns, mlv_core::Collector::Walker, t.into()));
        }
        _ => return Vec::new(),
    }
    let said = said.notes().get(before..).unwrap_or_default();
    said.iter()
        .map(|n| match n.kind {
            NoteKind::Warning(c) => format!("warning: {}: {}", c.describe(), n.text),
            NoteKind::Fault(c) => format!("{} failed: {}", c.describe(), n.text),
            NoteKind::Loss(_) => format!("lost: {}", n.text),
            NoteKind::Collection | NoteKind::Gap => n.text.to_string(),
        })
        .collect()
}

/// Adds to `lines`, and logs, what collection says in `msg` that the ledger
/// `said` did not hold yet (see [`record_says`]); returns the program's end, if
/// `msg` holds it.
#[cfg(feature = "collect")]
fn record_message(
    said: &mut mlv_core::Ledger,
    msg: Message,
    log: Option<&mlv_tui::messages::MessageLog>,
    pid: u32,
    name: &str,
    lines: &mut Vec<String>,
) -> Option<mlv_core::ExitInfo> {
    match msg {
        Message::Events(events) => {
            for e in &events {
                for text in record_says(said, e) {
                    lines.push(mlv_core::text::printable_lines(&text).into_owned());
                    if let Some(log) = log {
                        log.write(e, pid, name, &text);
                    }
                }
            }
            events.iter().find_map(|e| match e.body {
                mlv_core::Body::Exit(info) => Some(info),
                _ => None,
            })
        }
        Message::Warning(w) => {
            lines.push(format!("warning: {}", mlv_core::text::printable_lines(&w)));
            None
        }
        // Only a recorder without a model asks it, which this one has.
        Message::KeyframeWanted(_) => None,
    }
}

/// Keeps `why` memlive stopped (see [`signals::stopped_by`]) as a warning
/// of the interface: in the session's stream, which the recording keeps,
/// and in the log of `--log`.
#[cfg(feature = "collect")]
pub(super) fn stopped_by(
    why: &str,
    stream: &mpsc::SyncSender<Message>,
    log: Option<&mlv_tui::messages::MessageLog>,
    pid: u32,
    name: &str,
) {
    let note = mlv_core::Event::warning(monotonic_ns(), mlv_core::Collector::Interface, why);
    if let Some(log) = log {
        log.write(&note, pid, name, &format!("warning: {}: {why}", mlv_core::Collector::Interface.describe()));
    }
    let _ = stream.send(Message::Events(vec![note]));
}

/// The header of a recording this build writes of another, which has
/// `header`: this build wrote it, and the rest is as it was.
pub(super) fn written_anew(header: &Header) -> Header {
    let this = this_build();
    let origin = mlv_format::Origin { tool: this.tool, commit: this.commit, ..header.origin.clone() };
    Header { origin, ..header.clone() }
}

/// Who writes a recording: this build, with the commit build.rs found.
fn this_build() -> mlv_format::Origin {
    mlv_format::Origin {
        tool: format!("memlive {}", env!("CARGO_PKG_VERSION")),
        commit: env!("MEMLIVE_COMMIT").into(),
        ..Default::default()
    }
}

fn recording_header(target: &TargetSummary) -> Header {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    Header {
        version: mlv_format::file::VERSION,
        // Who wrote it, which every build reads: this build, the machine of
        // the target, and how its changes were collected.
        origin: mlv_format::Origin {
            arch: target.arch.clone(),
            page_size: target.page_size,
            collection: target.events.clone(),
            boot: target.boot.clone(),
            ..this_build()
        },
        created_unix_ms: now.as_millis() as u64,
        monotonic_at_creation_ns: monotonic_ns(),
        host: format!("Linux {} {}", release.trim(), std::env::consts::ARCH),
        target_pid: target.pid,
        target_name: target.name.clone(),
        target_cmdline: target.cmdline.clone(),
        launched: target.launched,
        residency: target.residency.clone(),
        parent_pid: target.parent,
        filter: None,
    }
}

/// Where the session of `pid` is recorded, and whether the file is kept:
/// the file given with --record (for a child, `parent`, named after it with
/// the child's pid, and numbered if there is one of that name already), else a
/// temporary rewind buffer, unless --no-dvr.
pub(super) fn record_path(session: &SessionArgs, pid: u32, parent: Option<u32>) -> Option<(PathBuf, bool)> {
    record_path_for(session.record.as_ref(), session.no_dvr, pid, parent)
}

/// [`record_path`] for `record` and `no_dvr` given apart (`memlive view`).
pub(super) fn record_path_for(
    record: Option<&PathBuf>,
    no_dvr: bool,
    pid: u32,
    parent: Option<u32>,
) -> Option<(PathBuf, bool)> {
    match (record, no_dvr) {
        (Some(path), _) if parent.is_none() => Some((path.clone(), true)),
        (Some(path), _) => {
            let stem = path.file_stem().unwrap_or(path.as_os_str()).to_string_lossy();
            let name = match path.extension() {
                Some(ext) => format!("{stem}-{pid}.{}", ext.to_string_lossy()),
                None => format!("{stem}-{pid}"),
            };
            Some((output::free_path(&path.with_file_name(name), 1), true))
        }
        (None, false) => Some((rewind_path(pid), false)),
        (None, true) => None,
    }
}

/// What memlive says at its end of `late` child processes that started shortly before.
pub(super) fn without_recording(late: usize) -> String {
    match late {
        1 => "1 child process has no recording: it had just started when memlive ended".into(),
        n => format!("{n} child processes have no recording: they had just started when memlive ended"),
    }
}

/// What the interface reads, the recorder, and the size limit of a rewind
/// buffer.
type Recording = (mpsc::Receiver<Message>, Option<Recorder>, Option<u64>);

/// Records the stream `collected` into `record`, `(path, kept)`, if any,
/// and gives the interface what it needs to move through time and set
/// marks. A temporary rewind buffer is limited in size by `size`.
pub(super) fn start_recording(
    target: &TargetSummary,
    record: Option<&(PathBuf, bool)>,
    size: RewindSize,
    collected: mpsc::Receiver<Message>,
    app: &mut App,
    marks: mpsc::SyncSender<Message>,
    initial: Option<mlv_core::Model>,
) -> Result<Recording> {
    let Some((path, kept)) = record else {
        *app = std::mem::replace(app, App::new(target.clone())).with_marks(marks);
        return Ok((collected, None, None));
    };
    let (to_ui, rx) = mlv_core::pipeline();
    // The recording belongs to the user memlive works for. The temporary
    // rewind buffer, whose name memlive chose, may be in a directory that
    // user can write while memlive runs as root: nothing that already
    // exists there is opened. Nor is it for a child's recording or a later
    // run's, whose names memlive chose too, nor where nothing was a moment
    // ago. The buffer is capped; a recording asked for with --record is not.
    let owner = invoking_user();
    // The recording of a live session takes its keyframes from the
    // interface's model rather than keep a model of its own: the interface
    // applies every event anyway. When the session ends, the interface hands
    // its model over to a recording that is kept, which goes on until the
    // collectors stop. A forked child's recording, which starts from its
    // parent's model, keeps one.
    let outside = initial.is_none();
    // A recording that is kept ends with the summary of its timeline, so
    // that replaying it later need not read all of it: the interface's
    // timeline, handed over with its model, or the writer's.
    let summarizer = (*kept && !outside).then_some(mlv_tui::history::summarizer as mlv_format::SummarizerFactory);
    let exclusive = !*kept || target.parent.is_some() || std::fs::symlink_metadata(path).is_err();
    let cfg = WriterConfig { exclusive, owner, summarizer, ..WriterConfig::default() };
    // SAFETY: geteuid has no preconditions.
    let uid = owner.map_or_else(|| unsafe { libc::geteuid() }, |(uid, _)| uid);
    let limit = (!*kept).then(|| rewind_limit(path, uid, size));
    let bytes = limit.map(|l| l.bytes);
    let (keyframes, outside_keyframes) = mpsc::channel();
    let mut header = recording_header(target);
    // Events are stamped with the clock of the machine they come from.
    header.monotonic_at_creation_ns = app.now_ns().unwrap_or(header.monotonic_at_creation_ns);
    let recorder = if outside {
        Recorder::spawn_live(path, &header, cfg, collected, to_ui, bytes, outside_keyframes)
    } else {
        Recorder::spawn(path, &header, cfg, collected, to_ui, bytes, initial)
    }
    .with_context(|| format!("cannot start the recording at {}", path.display()))?;
    let player = Player::new(Reader::open_live(path, recorder.index())?);
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let info = RecordingInfo { path: path.clone(), stats: recorder.stats(), kept: *kept, limit, in_ram: in_ram(dir) };
    let mut started = std::mem::replace(app, App::new(target.clone()))
        .with_recording(player, info, marks)
        .with_saver(recorder.saver());
    if outside {
        started = started.with_keyframes(keyframes);
    }
    *app = started;
    Ok((rx, Some(recorder), bytes))
}

/// A recording that is kept, and what to tell the user about it once the
/// interface has given the terminal back.
pub(super) struct Kept {
    pub(super) path: PathBuf,
    pub(super) report: String,
    /// Whether the file was finished: written to its end, with its index.
    complete: bool,
}

/// Finishes a recording once the stream has ended: returns a kept one, or
/// deletes a temporary rewind buffer.
pub(super) fn finish_recording(recorder: Option<Recorder>, record: Option<(PathBuf, bool)>) -> Option<Kept> {
    let (Some(recorder), Some((path, kept))) = (recorder, record) else { return None };
    finish_recording_and_model(recorder, path, kept).0
}

/// As [`finish_recording`], and the program's end, if the recorder kept a
/// model (see [`Recorder::finish_and_model`]).
fn finish_recording_and_model(
    recorder: Recorder,
    path: PathBuf,
    kept: bool,
) -> (Option<Kept>, Option<mlv_core::Model>) {
    let stats = recorder.stats();
    let (finished, model) = recorder.finish_and_model();
    if !kept {
        let _ = std::fs::remove_file(&path);
        return (None, model);
    }
    let bytes = stats.bytes.load(std::sync::atomic::Ordering::Relaxed);
    let events = stats.events.load(std::sync::atomic::Ordering::Relaxed);
    // Memory contents are recorded only when asked for, and a file that holds
    // some says so.
    let captures = stats.captures.load(std::sync::atomic::Ordering::Relaxed);
    let contents = match captures {
        0 => String::new(),
        n => format!(
            ", with the memory contents saved at {n} mark{} ({}), which can include passwords and other secrets",
            if n == 1 { "" } else { "s" },
            mlv_core::units::format_size(stats.captured_bytes.load(std::sync::atomic::Ordering::Relaxed))
        ),
    };
    let mut report = match &finished {
        Ok(()) => format!(
            "recorded {events} events ({}) to {}{contents}. To replay them: memlive replay {}",
            mlv_core::units::format_size(bytes),
            path.display(),
            path.display()
        ),
        Err(e) => {
            // What the file holds when writing it failed.
            let holds = match e.chain().find_map(|c| c.downcast_ref::<mlv_format::Stopped>()) {
                Some(s) if s.ended => match s.after {
                    0 => format!(
                        ". The file has all events and is closed properly. To replay it: memlive replay {}",
                        path.display()
                    ),
                    n => format!(
                        ". The file is closed properly, but it only has the first {} events, not the last {n}. To \
                         replay it: memlive replay {}",
                        s.events,
                        path.display()
                    ),
                },
                Some(s) => format!(
                    ". The file only has the first {} events, not the last {}, and its index is missing. To repair \
                     it: memlive repair {}",
                    s.events,
                    s.after,
                    path.display()
                ),
                None => String::new(),
            };
            format!("the recording at {} is incomplete: {e:#}{holds}", path.display())
        }
    };
    // What the recorder said once nobody watched any more.
    for note in stats.take_notes() {
        report.push_str(&format!("\n{}: {note}", path.display()));
    }
    (Some(Kept { path, report, complete: finished.is_ok() }), model)
}

#[cfg(all(test, feature = "collect"))]
mod tests {
    use super::*;

    /// What no copy could be made of, as on a full disk, gets the name of a
    /// save itself: the first that is free, which takes no room.
    #[test]
    fn what_could_not_be_saved_is_kept_under_the_name_of_a_save() {
        let dir = std::env::temp_dir().join(format!("memlive-keep-rolling-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (rolling, output) = (dir.join(".c.mlvr.rolling-7"), dir.join("c.mlvr"));
        std::fs::write(&output, b"an earlier crash").unwrap();
        let window = mlv_format::Writer::create(&rolling, &Header::default(), WriterConfig::default()).unwrap();
        window.finish().unwrap();
        let window = std::fs::read(&rolling).unwrap();
        let said = keep_rolling_file(&rolling, &output);
        let kept = dir.join("c-2.mlvr");
        let expected =
            format!("the last part that it recorded is in {0}. To replay it: memlive replay {0}", kept.display());
        assert_eq!(said, expected);
        assert_eq!(std::fs::read(&kept).unwrap(), window);
        assert_eq!(std::fs::read(&output).unwrap(), b"an earlier crash");
        assert!(!rolling.exists());
        // The end of the file could not be written either.
        std::fs::write(&rolling, &window[..window.len() - 1]).unwrap();
        let said = keep_rolling_file(&rolling, &output);
        let kept = dir.join("c-3.mlvr").display().to_string();
        assert!(said.ends_with(&format!(". Its index is missing. To repair it: memlive repair {kept}")), "{said}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// `memlive view` records what another machine sends, whose clock the events
    /// are stamped with: the recording's header has the time by that clock.
    #[test]
    fn a_recording_begins_by_the_clock_of_its_events() {
        let path = std::env::temp_dir().join(format!("memlive-clock-{}.mlvr", std::process::id()));
        let target = TargetSummary { pid: 7, name: "far".into(), ..TargetSummary::default() };
        let mut app = App::new(target.clone()).with_clock(|| 42);
        let (_, collected) = mpsc::channel();
        let (marks, _marks) = mpsc::sync_channel(1);
        let record = (path.clone(), true);
        let recording =
            start_recording(&target, Some(&record), RewindSize::default(), collected, &mut app, marks, None).unwrap();
        assert_eq!(Reader::open(&path).unwrap().header().monotonic_at_creation_ns, 42);
        drop((app, recording));
        std::fs::remove_file(&path).unwrap();
    }
}
