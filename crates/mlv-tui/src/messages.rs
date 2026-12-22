//! What collection said, outside the interface: `--log FILE`, which gets each
//! message as it comes, and the report printed after exit, once the collectors
//! have stopped.

use std::cmp::Reverse;
use std::io::Write;
use std::sync::{Arc, Mutex};

use mlv_core::leaks::Held;
use mlv_core::text::printable;
use mlv_core::{Event, Gap, Ledger};

use crate::heap_end::{HeapEnd, LEAKED_MEANS};

/// What a recording whose opening was damaged is said to be (see
/// `mlv_format::Origin::doubtful`).
pub const DOUBTFUL: &str = "the program's name, its command, its process ID or the start time may be wrong, because \
                            the beginning of the file was damaged";

/// `--log FILE`: each message as it comes, a line with the time (UTC), the
/// process and the message's source. Shared by every session of a run.
#[derive(Clone)]
pub struct MessageLog {
    file: Arc<Mutex<std::fs::File>>,
    /// The wall-clock time, in ns since the epoch, minus the events' clock.
    offset_ns: i128,
}

impl MessageLog {
    /// Logs into `file`, which is opened to append; `clock` is the events'.
    pub fn new(file: std::fs::File, clock: fn() -> u64) -> MessageLog {
        let wall = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
        MessageLog { file: Arc::new(Mutex::new(file)), offset_ns: wall.as_nanos() as i128 - clock() as i128 }
    }

    /// Appends `text`, said by `e`'s source about process `pid` (`name`).
    pub fn write(&self, e: &Event, pid: u32, name: &str, text: &str) {
        let wall = (e.ts_ns as i128 + self.offset_ns).max(0) as u64;
        let line = format!("{} pid {pid} ({}): {}\n", utc(wall / 1_000_000), printable(name), printable(text));
        if let Ok(mut f) = self.file.lock() {
            let _ = f.write_all(line.as_bytes());
        }
    }
}

/// `ms` since the epoch as an ISO 8601 time in UTC, to the millisecond.
pub fn utc(ms: u64) -> String {
    let (days, ms_of_day) = ((ms / 86_400_000) as i64, ms % 86_400_000);
    // Days since 1970-01-01 to a civil date (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + (month <= 2) as i64;
    let (h, m, s, milli) = (ms_of_day / 3_600_000, ms_of_day / 60_000 % 60, ms_of_day / 1000 % 60, ms_of_day % 1000);
    format!("{year:04}-{month:02}-{day:02}T{h:02}:{m:02}:{s:02}.{milli:03}Z")
}

/// A session at its end: what its ledger said (see [`exit_report`]).
#[derive(Clone, Debug)]
pub struct SessionEnd {
    pub pid: u32,
    /// The program, as the header names it.
    pub name: String,
    pub ledger: Ledger,
    /// When the session started, on the events' clock, for the times of
    /// its messages.
    pub start_ns: u64,
    /// What each copy of its recording saved with Ctrl+S holds, and where
    /// it is, or why saving it failed, and where each screen saved with `S`
    /// is: one line each.
    pub saved: Vec<String>,
    /// What the program's heap held as it ended, if it has ended and its
    /// allocations were traced.
    pub heap: Option<HeapEnd>,
}

/// Programs whose heaps are reported in full, those with the most leaked
/// first: a run that follows children can end with thousands.
const MOST_HEAPS: usize = 5;

/// The order of the report: the heap that leaked most first, and those without
/// leaks as they come.
fn most_leaked(heap: &HeapEnd) -> Reverse<Option<Held>> {
    Reverse(heap.leaks.map(|(leaked, _)| leaked))
}

/// Keeps in `ends` what the heap held of a program whose session is dropped
/// before the end. Its messages go with the session, which showed them. A run
/// can drop thousands of sessions, so the lines of a heap go too once
/// [`MOST_HEAPS`] others leaked more: the report counts such a heap alone.
pub(crate) fn keep_heap(ends: &mut Vec<SessionEnd>, end: SessionEnd) {
    let order = |e: &SessionEnd| e.heap.as_ref().map(most_leaked);
    if end.heap.is_none() {
        return;
    }
    let at = ends.partition_point(|e| order(e) <= order(&end));
    ends.insert(at, SessionEnd { ledger: Ledger::default(), ..end });
    if let Some(heap) = ends.get_mut(MOST_HEAPS).and_then(|e| e.heap.as_mut()) {
        heap.lines = Vec::new();
    }
}

/// What the heap of each program in `ends` (its pid, its name and the heap)
/// held at the end of a run, as `memlive record` prints it and the interface
/// as it ends. The program's text is escaped.
pub fn heap_report<'a>(ends: impl IntoIterator<Item = (u32, &'a str, &'a HeapEnd)>) -> String {
    let mut ends: Vec<(u32, &str, &HeapEnd)> = ends.into_iter().collect();
    ends.sort_by_key(|(_, _, h)| most_leaked(h));
    let mut out = String::new();
    for (pid, name, heap) in ends.iter().take(MOST_HEAPS) {
        out.push_str(&format!("memlive: the heap of pid {pid} ({}), which {}:\n", printable(name), heap.ended));
        heap.lines.iter().for_each(|l| out.push_str(&format!("  {l}\n")));
    }
    if let Some(rest) = ends.get(MOST_HEAPS..).filter(|r| !r.is_empty()) {
        let leaked: Vec<_> = rest.iter().filter_map(|(_, _, h)| h.leaks).filter(|(l, _)| l.blocks > 0).collect();
        let bytes = leaked.iter().map(|(l, _)| l.bytes).sum();
        let n = rest.len();
        out.push_str(&format!("memlive: {n} more program{} ended", if n == 1 { "" } else { "s" }));
        out.push_str(&match leaked.len() {
            0 => ", with no known leaks\n".to_string(),
            l => format!(", {l} of them with leaks, {} in total\n", mlv_core::units::format_size(bytes)),
        });
    }
    if ends.iter().any(|(_, _, h)| h.leaks.is_some()) {
        out.push_str(&format!("  {LEAKED_MEANS}\n"));
    }
    out
}

/// What memlive prints after exit: for each session that lost something or had
/// something to say, its messages with their time since the start, their source
/// and how often they came, and its losses; then what the heaps of the
/// programs that ended held (see [`heap_report`]). Empty when every session was
/// whole and quiet, and no program ended. The program's text is escaped.
pub fn exit_report(ends: &[SessionEnd]) -> String {
    let mut out = String::new();
    for end in ends.iter().filter(|e| !e.ledger.is_empty()) {
        let l = &end.ledger;
        out.push_str(&format!("memlive: messages about pid {} ({}):\n", end.pid, printable(&end.name)));
        let at = |ts: u64| format!("+{:.1}s", ts.saturating_sub(end.start_ns) as f64 / 1e9);
        for n in l.notes() {
            let times =
                if n.count > 1 { format!(" (×{}, last at {})", n.count, at(n.last_ns)) } else { String::new() };
            out.push_str(&format!("  {} {}: {}{times}\n", at(n.first_ns), n.kind.source(), printable(&n.text)));
        }
        let (more, _) = l.more();
        if more > 0 {
            out.push_str(&format!("  and {more} more messages\n"));
        }
        loss_lines(l, end.start_ns).iter().for_each(|line| out.push_str(&format!("  {line}\n")));
    }
    out.push_str(&heap_reports(ends));
    out
}

/// What `l` says was lost, a line for each kind, for the events a damaged
/// recording lacks, and for each layer that may be wrong at the end; times count
/// from `start_ns`.
pub(crate) fn loss_lines(l: &Ledger, start_ns: u64) -> Vec<String> {
    let at = |ts: u64| format!("+{:.1}s", ts.saturating_sub(start_ns) as f64 / 1e9);
    let lost = l.losses().iter().map(|(loss, t)| format!("lost: {}", loss.told(t.count)));
    let marked = l.marked().map(|(layer, st)| {
        let state = match st.stopped {
            Some((_, by)) => format!("stopped: {} failed", by.describe()),
            None => format!("degraded since {}, {} lost", at(st.degraded_since.unwrap_or(0)), l.lost_since(layer)),
        };
        format!("at the end, {}: {state}", layer.name())
    });
    let missing = missing_events(l).zip(l.gaps().first().zip(l.gaps().last())).map(|(events, (first, last))| {
        let (from, to) = (at(first.from_ns), at(last.until_ns));
        format!("missing: {events}, from {from} to {to}: the recording is damaged there")
    });
    let wrong =
        l.in_gap().map(|_| "at the end, everything: memlive does not know what the missing events did".to_string());
    lost.chain(missing).chain(wrong).chain(marked).collect()
}

/// How many events the recording lacks where it is damaged, as `l` says: "300
/// events", or "1200 events in 3 places". `None` if it lacks none.
pub(crate) fn missing_events(l: &Ledger) -> Option<String> {
    let events = Gap::count_of(l.gaps().iter().fold(0, |n, g| n.saturating_add(g.events)));
    match l.gaps().len() {
        0 => None,
        1 => Some(events),
        places => Some(format!("{events} in {places} places")),
    }
}

/// What the heaps of the programs of `ends` held, of those that have ended
/// (see [`heap_report`]).
pub fn heap_reports(ends: &[SessionEnd]) -> String {
    heap_report(ends.iter().filter_map(|e| Some((e.pid, e.name.as_str(), e.heap.as_ref()?))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use mlv_core::{Collector, Loss};

    #[test]
    fn times_are_written_in_utc() {
        assert_eq!(utc(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(utc(951_782_400_000), "2000-02-29T00:00:00.000Z");
        assert_eq!(utc(1_796_337_065_123), "2026-12-03T22:31:05.123Z");
    }

    /// Two warnings given at start are both in the report, with the losses
    /// and the layers marked at the end; a quiet session prints nothing.
    #[test]
    fn the_report_lists_every_message_and_loss() {
        let mut ledger = Ledger::default();
        ledger.warning(1_000_000_000, Collector::Setup, "--alloc state needs eBPF (root)".into());
        ledger.warning(1_000_000_000, Collector::Setup, "the agent reports every call: --min-alloc \u{1b}[31m".into());
        ledger.lost(3_500_000_000, Loss::AgentRing, 12);
        ledger.lost(4_000_000_000, Loss::AgentRing, 3);
        let ends = [
            SessionEnd { pid: 7, name: "demo".into(), ledger, start_ns: 500_000_000, saved: Vec::new(), heap: None },
            SessionEnd {
                pid: 8,
                name: "quiet".into(),
                ledger: Ledger::default(),
                start_ns: 0,
                saved: Vec::new(),
                heap: None,
            },
        ];
        let report = exit_report(&ends);
        let lines: Vec<&str> = report.lines().collect();
        assert_eq!(lines[0], "memlive: messages about pid 7 (demo):");
        assert_eq!(lines[1], "  +0.5s setting up: --alloc state needs eBPF (root)");
        assert_eq!(lines[2], "  +0.5s setting up: the agent reports every call: --min-alloc \\u{1b}[31m");
        assert!(lines[3].starts_with("  +3.0s the agent: allocator calls were dropped, because "), "{report}");
        assert!(lines[4].starts_with("  lost: 15 allocator calls were dropped, because "), "{report}");
        assert_eq!(lines[5], "  at the end, heap: degraded since +3.0s, 15 records lost");
        assert_eq!(lines.len(), 6, "{report}");
        assert!(exit_report(&ends[1..]).is_empty());
    }

    /// The report of many heaps has those that leaked most in full and counts
    /// the others. Kept one at a time, as sessions are dropped, the others
    /// have no lines, and the report is the same.
    #[test]
    fn the_heaps_that_leaked_most_are_reported_in_full() {
        let end = |pid: u32, leaked: u64| {
            let held = |bytes| Held { bytes, blocks: u64::from(bytes > 0) };
            let heap = HeapEnd {
                ended: "exited with code 0".into(),
                lines: vec![format!("{leaked} B leaked")],
                leaks: Some((held(leaked), held(100))),
                all_known: true,
                started_others: false,
            };
            let ledger = Ledger::default();
            SessionEnd { pid, name: "demo".into(), ledger, start_ns: 0, saved: Vec::new(), heap: Some(heap) }
        };
        let ends: Vec<SessionEnd> = [3, 0, 9, 4, 7, 0, 8, 2].iter().zip(1..).map(|(&l, pid)| end(pid, l)).collect();
        let report = heap_reports(&ends);
        let said: Vec<&str> = report.lines().collect();
        assert_eq!(said[..2], ["memlive: the heap of pid 3 (demo), which exited with code 0:", "  9 B leaked"]);
        assert_eq!(said[8..10], ["memlive: the heap of pid 1 (demo), which exited with code 0:", "  3 B leaked"]);
        assert_eq!(said[10], "memlive: 3 more programs ended, 1 of them with leaks, 2 B in total");
        assert_eq!(said.len(), 12, "and what leaked means: {report}");
        let mut kept = Vec::new();
        ends.into_iter().for_each(|e| keep_heap(&mut kept, e));
        assert_eq!(kept.iter().filter(|e| e.heap.as_ref().is_some_and(|h| !h.lines.is_empty())).count(), MOST_HEAPS);
        assert_eq!(heap_reports(&kept), report);
    }

    /// A count of one is said in the singular: "1 record", not "1 records",
    /// and "1 child", not "1 children".
    #[test]
    fn a_count_of_one_is_said_in_the_singular() {
        let mut ledger = Ledger::default();
        ledger.lost(1_000_000_000, Loss::AgentRing, 1);
        ledger.lost(2_000_000_000, Loss::ChildNotFollowed, 1);
        let ends = [SessionEnd { pid: 7, name: "demo".into(), ledger, start_ns: 0, saved: Vec::new(), heap: None }];
        let report = exit_report(&ends);
        assert!(report.contains("\n  lost: 1 allocator call was dropped, "), "{report}");
        assert!(report.contains("\n  lost: 1 child process was not followed, "), "{report}");
        assert!(report.contains("\n  at the end, heap: degraded since +1.0s, 1 record lost\n"), "{report}");
    }
}
