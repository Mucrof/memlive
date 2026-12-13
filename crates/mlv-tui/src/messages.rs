//! What collection said, outside the interface: `--log FILE`, which gets each
//! message as it comes, and the report printed after exit, once the collectors
//! have stopped.

use std::io::Write;
use std::sync::{Arc, Mutex};

use mlv_core::text::printable;
use mlv_core::{Event, Ledger};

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
    /// it is, or why saving it failed: one line each.
    pub saved: Vec<String>,
}

/// What memlive prints after exit: for each session that lost something or had
/// something to say, its messages with their time since the start, their source
/// and how often they came, and its losses. Empty when every session was whole
/// and quiet. The program's text is escaped.
pub fn exit_report(ends: &[SessionEnd]) -> String {
    let mut out = String::new();
    for end in ends.iter().filter(|e| !e.ledger.is_empty()) {
        let l = &end.ledger;
        out.push_str(&format!("memlive: what collection said, pid {} ({}):\n", end.pid, printable(&end.name)));
        let at = |ts: u64| format!("+{:.1}s", ts.saturating_sub(end.start_ns) as f64 / 1e9);
        for n in l.notes() {
            let times =
                if n.count > 1 { format!(" (×{}, last at {})", n.count, at(n.last_ns)) } else { String::new() };
            out.push_str(&format!("  {} {}: {}{times}\n", at(n.first_ns), n.kind.source(), printable(&n.text)));
        }
        let (more, _) = l.more();
        if more > 0 {
            out.push_str(&format!("  and {more} more messages, not kept\n"));
        }
        for (loss, t) in l.losses() {
            out.push_str(&format!("  lost: {}: {}\n", loss.count_of(t.count), loss.describe()));
        }
        for (layer, st) in l.marked() {
            let state = match st.stopped {
                Some((_, by)) => format!("stopped: {} failed", by.describe()),
                None => format!("degraded, {} lost since {}", l.lost_since(layer), at(st.degraded_since.unwrap_or(0))),
            };
            out.push_str(&format!("  at the end, {}: {state}\n", layer.name()));
        }
    }
    out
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
            SessionEnd { pid: 7, name: "demo".into(), ledger, start_ns: 500_000_000, saved: Vec::new() },
            SessionEnd { pid: 8, name: "quiet".into(), ledger: Ledger::default(), start_ns: 0, saved: Vec::new() },
        ];
        let report = exit_report(&ends);
        let lines: Vec<&str> = report.lines().collect();
        assert_eq!(lines[0], "memlive: what collection said, pid 7 (demo):");
        assert_eq!(lines[1], "  +0.5s setting up: --alloc state needs eBPF (root)");
        assert_eq!(lines[2], "  +0.5s setting up: the agent reports every call: --min-alloc \\u{1b}[31m");
        assert!(lines[3].starts_with("  +3.0s the agent: allocator calls dropped by the agent"), "{report}");
        assert!(lines[4].starts_with("  lost: 15 records: allocator calls dropped by the agent"), "{report}");
        assert_eq!(lines[5], "  at the end, heap: degraded, 15 records lost since +3.0s");
        assert_eq!(lines.len(), 6, "{report}");
        assert!(exit_report(&ends[1..]).is_empty());
    }

    /// A count of one is said in the singular: "1 record", not "1 records",
    /// and "1 child", not "1 children".
    #[test]
    fn a_count_of_one_is_said_in_the_singular() {
        let mut ledger = Ledger::default();
        ledger.lost(1_000_000_000, Loss::AgentRing, 1);
        ledger.lost(2_000_000_000, Loss::ChildNotFollowed, 1);
        let ends = [SessionEnd { pid: 7, name: "demo".into(), ledger, start_ns: 0, saved: Vec::new() }];
        let report = exit_report(&ends);
        assert!(report.contains("\n  lost: 1 record: "), "{report}");
        assert!(report.contains("\n  lost: 1 child: "), "{report}");
        assert!(report.contains("\n  at the end, heap: degraded, 1 record lost since +1.0s\n"), "{report}");
    }
}
