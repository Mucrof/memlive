//! memlive's own footprint: the CPU all its threads take, as a share of one
//! core over the last second, and the memory it holds in RAM. The header shows
//! it, and so does Help, beside the rewind buffer that the timeline names.
//!
//! It is memlive's process that is measured: under `memlive view`, the
//! viewer's, while the collectors run in `memlive serve`; in a replay, the
//! replay's.

use std::time::{Duration, Instant};

use mlv_core::units::format_size_short;

/// How often the footprint is measured.
pub const EVERY: Duration = Duration::from_secs(1);

/// How early or late a measure may come, so that it shares the loop's
/// wake-up with a clock that ticks each second rather than wake it again.
const SLACK: Duration = Duration::from_millis(100);

/// memlive's own CPU and memory, as last measured.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Footprint {
    /// The CPU all of memlive's threads took since the measure before, in
    /// cores.
    pub cpu: Option<f64>,
    /// memlive's resident memory, in bytes.
    pub rss: Option<u64>,
}

impl Footprint {
    /// The CPU as a share of one core: "1.2%", or "12%" from ten on.
    pub fn cpu_text(&self) -> Option<String> {
        let p = self.cpu? * 100.0;
        Some(if p < 10.0 { format!("{p:.1}%") } else { format!("{p:.0}%") })
    }

    /// The resident memory: "52.1M".
    pub fn rss_text(&self) -> Option<String> {
        self.rss.map(format_size_short)
    }

    /// What is shown of it, to tell whether a measure changed the screen.
    fn shown(&self) -> (Option<String>, Option<String>) {
        (self.cpu_text(), self.rss_text())
    }
}

/// Measures the footprint about once a second.
#[derive(Debug, Default)]
pub(crate) struct Sampler {
    /// When the last measure was taken, and memlive's CPU time then.
    last: Option<(Instant, Duration)>,
    pub(crate) now: Footprint,
}

impl Sampler {
    /// When the next measure is due at the latest.
    pub(crate) fn due(&self) -> Instant {
        self.last.map_or_else(Instant::now, |(at, _)| at + EVERY + SLACK)
    }

    /// Measures again if a second has about passed; true if what is shown
    /// of the footprint changed.
    pub(crate) fn sample(&mut self, now: Instant) -> bool {
        if self.last.is_some_and(|(at, _)| now < at + EVERY - SLACK) {
            return false;
        }
        let before = self.now.shown();
        let cpu = cpu_time();
        self.now.cpu = match (self.last, cpu) {
            (Some((at, then)), Some(cpu)) if now > at => {
                Some(cpu.saturating_sub(then).as_secs_f64() / now.duration_since(at).as_secs_f64())
            }
            _ => None,
        };
        self.now.rss = resident();
        self.last = cpu.map(|cpu| (now, cpu));
        self.now.shown() != before
    }
}

/// The CPU time all of memlive's threads have taken.
fn cpu_time() -> Option<Duration> {
    time_of(libc::CLOCK_PROCESS_CPUTIME_ID)
}

/// The CPU time that the thread calling this has taken.
pub(crate) fn thread_time() -> Duration {
    time_of(libc::CLOCK_THREAD_CPUTIME_ID).unwrap_or_default()
}

fn time_of(clock: libc::clockid_t) -> Option<Duration> {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: clock_gettime writes into the timespec it is given.
    let ok = unsafe { libc::clock_gettime(clock, &mut ts) } == 0;
    ok.then(|| Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32))
}

/// memlive's resident memory, from the second number of
/// `/proc/self/statm`, in pages.
#[cfg(target_os = "linux")]
fn resident() -> Option<u64> {
    let statm = std::fs::read_to_string("/proc/self/statm").ok()?;
    let pages: u64 = statm.split_whitespace().nth(1)?.parse().ok()?;
    // SAFETY: sysconf has no preconditions.
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    Some(pages * u64::try_from(page).ok()?)
}

/// Read from /proc on Linux only.
#[cfg(not(target_os = "linux"))]
fn resident() -> Option<u64> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The first measure gives the memory, the second the CPU taken in
    /// between too, as a share of a core; a measure asked for before its
    /// time is not taken.
    #[test]
    fn measures_cpu_and_memory_once_a_second() {
        let mut s = Sampler::default();
        let t0 = Instant::now();
        s.sample(t0);
        assert!(s.now.cpu.is_none(), "no CPU share without a measure before");
        assert!(s.now.rss.is_some_and(|r| r > 0), "no resident memory");
        // Busy for a while, so that the share is not nothing.
        let busy = Instant::now();
        let mut x = 0u64;
        while busy.elapsed() < Duration::from_millis(30) {
            x = std::hint::black_box(x.wrapping_mul(31).wrapping_add(7));
        }
        assert!(!s.sample(t0 + Duration::from_millis(500)), "measured again before its time");
        assert!(s.now.cpu.is_none());
        s.sample(t0 + EVERY);
        let cpu = s.now.cpu.expect("a CPU share after a second");
        assert!(cpu > 0.0 && cpu < 64.0, "{cpu}");
        assert!(s.due() > t0 + EVERY);
    }

    #[test]
    fn says_a_share_of_a_core_as_the_header_does() {
        let f = Footprint { cpu: Some(0.012), rss: Some(52 << 20) };
        assert_eq!(f.cpu_text().as_deref(), Some("1.2%"));
        assert_eq!(Footprint { cpu: Some(1.5), ..f }.cpu_text().as_deref(), Some("150%"));
        assert_eq!(f.rss_text().as_deref(), Some("52M"));
        assert_eq!(Footprint { rss: Some((52 << 20) + (100 << 10)), ..f }.rss_text().as_deref(), Some("52.1M"));
    }
}
