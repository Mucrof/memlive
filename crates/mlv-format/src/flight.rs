//! The flight recorder: a recording that keeps only its latest part, and is
//! saved when something worth keeping happens. The recorder's thread asks
//! [`Flight`] after every batch of events whether a trigger fired, gives back
//! what is older than the window (`Writer::forget_before`), and has the
//! window saved when a save is due (`Writer::start_save_since`), while it goes
//! on recording.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use mlv_core::units::format_size;
use mlv_core::{Body, Event, Model};

/// What makes the flight recorder save what it keeps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Trigger {
    /// The program's resident memory, as polled, rises above this many
    /// bytes.
    Rss(u64),
    /// The heap's live bytes rise above this.
    Heap(u64),
    /// The live bytes of the sites of this name rise above this.
    Site(String, u64),
    /// The program sets a mark through the annotation API: any, or one with
    /// this label.
    Mark(Option<String>),
    /// memlive receives SIGUSR1.
    Signal,
    /// The program ends by a signal, or in a way that could not be known.
    Crash,
    /// The program ends, in any way.
    Exit,
}

impl Trigger {
    /// Reads one `--save-on` value: `rss>SIZE`, `heap>SIZE`,
    /// `site:NAME>SIZE`, `mark`, `mark:LABEL`, `signal`, `crash`, `exit`.
    /// Sizes take the suffixes K, M, G, T (powers of 1024).
    pub fn parse(s: &str) -> Result<Trigger> {
        let size = |v: &str| parse_size(v).with_context(|| format!("in --save-on {s}"));
        Ok(match s {
            "signal" => Trigger::Signal,
            "crash" => Trigger::Crash,
            "exit" => Trigger::Exit,
            "mark" => Trigger::Mark(None),
            _ if s.starts_with("mark:") => Trigger::Mark(Some(s["mark:".len()..].to_string())),
            _ if s.starts_with("rss>") => Trigger::Rss(size(&s["rss>".len()..])?),
            _ if s.starts_with("heap>") => Trigger::Heap(size(&s["heap>".len()..])?),
            _ if s.starts_with("site:") => {
                let Some((name, limit)) = s["site:".len()..].rsplit_once('>') else {
                    bail!("--save-on {s}: write the limit of a site as site:NAME>SIZE");
                };
                if name.is_empty() {
                    bail!("--save-on {s}: the name of the site is missing");
                }
                Trigger::Site(name.to_string(), size(limit)?)
            }
            _ => bail!(
                "--save-on {s}: this is not a trigger (use rss>SIZE, heap>SIZE, site:NAME>SIZE, mark, mark:LABEL, \
                 signal, crash or exit)"
            ),
        })
    }

    /// The trigger in words.
    pub fn describe(&self) -> String {
        match self {
            Trigger::Rss(n) => format!("more than {} in RAM", format_size(*n)),
            Trigger::Heap(n) => format!("more than {} in the live heap", format_size(*n)),
            Trigger::Site(name, n) => format!("more than {} from site {name}", format_size(*n)),
            Trigger::Mark(None) => "a mark from the program".into(),
            Trigger::Mark(Some(label)) => format!("the mark \"{label}\" from the program"),
            Trigger::Signal => "SIGUSR1 to memlive".into(),
            Trigger::Crash => "a crash".into(),
            Trigger::Exit => "the end of the program".into(),
        }
    }
}

/// A size such as `512M`, `2G` or `65536` (bytes; K, M, G and T are powers
/// of 1024, with or without a trailing B or iB).
pub fn parse_size(s: &str) -> Result<u64> {
    let t = s.trim().trim_end_matches("iB").trim_end_matches(['B', 'b']);
    let (digits, shift) = match t.chars().last() {
        Some('K' | 'k') => (&t[..t.len() - 1], 10),
        Some('M' | 'm') => (&t[..t.len() - 1], 20),
        Some('G' | 'g') => (&t[..t.len() - 1], 30),
        Some('T' | 't') => (&t[..t.len() - 1], 40),
        _ => (t, 0),
    };
    let value: f64 = digits.trim().parse().with_context(|| format!("{s} is not a size"))?;
    if !value.is_finite() || value < 0.0 {
        bail!("{s} is not a size");
    }
    Ok((value * (1u64 << shift) as f64) as u64)
}

/// How the flight recorder works.
#[derive(Clone, Debug)]
pub struct FlightConfig {
    /// How much it keeps: at least this much before the moment a trigger
    /// fires (from the keyframe before).
    pub keep: Duration,
    /// How long it goes on recording after a trigger before it saves.
    pub after: Duration,
    pub triggers: Vec<Trigger>,
    /// Where the first save goes; later ones get -2, -3 and so on before
    /// the extension (see [`save_path`]).
    pub output: PathBuf,
    /// Set when memlive received SIGUSR1 (by its signal handler: a static).
    pub signal: &'static AtomicBool,
}

/// The path of the `n`th save (from 1): `output` itself, then `NAME-2.EXT`,
/// `NAME-3.EXT`...
pub fn save_path(output: &Path, n: u32) -> PathBuf {
    if n <= 1 {
        return output.to_path_buf();
    }
    let stem = output.file_stem().map_or_else(|| "recording".into(), |s| s.to_string_lossy().into_owned());
    let name = match output.extension() {
        Some(ext) => format!("{stem}-{n}.{}", ext.to_string_lossy()),
        None => format!("{stem}-{n}"),
    };
    output.with_file_name(name)
}

/// The sites' bytes are compared with their limits this often (event time),
/// since grouping the stacks by site name costs more than the other checks.
const SITES_EVERY_NS: u64 = 250_000_000;

/// The flight recorder while it records.
pub struct Flight {
    cfg: FlightConfig,
    /// Per trigger, whether a threshold may fire: it fires when the value
    /// crosses its limit upwards, and again only after it fell back.
    armed: Vec<bool>,
    /// A save waiting for `after` to pass: when it is due, the time (event
    /// time) of the trigger that started it, and why.
    pending: Option<(Instant, u64, Vec<String>)>,
    saves: u32,
    /// The first event's time, for times said relative to the start.
    start_ns: Option<u64>,
    newest_ns: u64,
    sites_checked_ns: u64,
    /// The program ended: a save is made at once, with the recording's end.
    ended: bool,
}

impl Flight {
    pub fn new(cfg: FlightConfig) -> Flight {
        let armed = vec![true; cfg.triggers.len()];
        Flight { cfg, armed, pending: None, saves: 0, start_ns: None, newest_ns: 0, sites_checked_ns: 0, ended: false }
    }

    pub fn config(&self) -> &FlightConfig {
        &self.cfg
    }

    /// Saves made so far.
    pub fn saves(&self) -> u32 {
        self.saves
    }

    /// Seconds from the recording's start to `ts`.
    fn rel(&self, ts: u64) -> f64 {
        ts.saturating_sub(self.start_ns.unwrap_or(ts)) as f64 / 1e9
    }

    /// Looks at a batch of events, applied to `model` already: the marks and
    /// the program's end in it, and the thresholds against the model.
    /// Returns what fired, in words.
    pub fn observe(&mut self, events: &[Event], model: &Model) -> Vec<String> {
        let mut fired = self.scan(events);
        fired.extend(self.check(model));
        fired
    }

    /// The marks and the program's end in a batch of events, before it is
    /// recorded.
    pub fn scan(&mut self, events: &[Event]) -> Vec<String> {
        let mut fired = Vec::new();
        for e in events {
            self.start_ns.get_or_insert(e.ts_ns);
            self.newest_ns = self.newest_ns.max(e.ts_ns);
            self.ended |= matches!(e.body, Body::Exit(_));
            for t in &self.cfg.triggers {
                let hit = match (t, &e.body) {
                    (Trigger::Mark(None), Body::Mark { label }) => Some(format!("mark \"{label}\"")),
                    (Trigger::Mark(Some(want)), Body::Mark { label }) if **label == **want => {
                        Some(format!("mark \"{label}\""))
                    }
                    // A process whose status is unknown may have crashed.
                    (Trigger::Crash, Body::Exit(info)) if info.signal.is_some() || !info.known() => {
                        Some(format!("the program {}", info.sentence()))
                    }
                    (Trigger::Exit, Body::Exit(info)) => Some(format!("the program {}", info.sentence())),
                    _ => None,
                };
                if let Some(hit) = hit {
                    fired.push(format!("{hit} at +{:.1}s", self.rel(e.ts_ns)));
                }
            }
        }
        fired
    }

    /// The thresholds against `model`, which has applied every event so
    /// far.
    pub fn check(&mut self, model: &Model) -> Vec<String> {
        let mut fired = Vec::new();
        let sites_due = self.newest_ns >= self.sites_checked_ns + SITES_EVERY_NS;
        if sites_due {
            self.sites_checked_ns = self.newest_ns;
        }
        for (i, t) in self.cfg.triggers.iter().enumerate() {
            let (value, limit, what) = match t {
                Trigger::Rss(limit) => (model.counters().rss, *limit, "the memory in RAM".to_string()),
                Trigger::Heap(limit) => (model.heap().total().live_bytes, *limit, "the heap".to_string()),
                Trigger::Site(name, limit) if sites_due => (site_bytes(model, name), *limit, format!("site {name}")),
                _ => continue,
            };
            if value > limit && self.armed[i] {
                self.armed[i] = false;
                fired.push(format!(
                    "{what} reached {} (the limit is {}) at +{:.1}s",
                    format_size(value),
                    format_size(limit),
                    self.rel(self.newest_ns)
                ));
            } else if value <= limit {
                self.armed[i] = true;
            }
        }
        fired
    }

    /// Whether memlive received SIGUSR1 since asked last, as a trigger.
    pub fn signalled(&mut self) -> Option<String> {
        (self.cfg.triggers.contains(&Trigger::Signal) && self.cfg.signal.swap(false, Ordering::AcqRel))
            .then(|| format!("SIGUSR1 at +{:.1}s", self.rel(self.newest_ns)))
    }

    /// Notes that triggers fired: a save becomes due after `after`, or, if
    /// one waits already, they join it. Returns what to tell the user.
    pub fn fire(&mut self, why: Vec<String>, now: Instant) -> Option<String> {
        if why.is_empty() {
            return None;
        }
        match &mut self.pending {
            Some((_, _, reasons)) => {
                reasons.extend(why);
                None
            }
            None => {
                let when = if self.cfg.after.is_zero() || self.ended {
                    "saving it now".to_string()
                } else {
                    format!("saving it {:.0?} from now", self.cfg.after)
                };
                let text = format!("flight recorder: {}; {when}", why.join("; "));
                self.pending = Some((now + self.cfg.after, self.newest_ns, why));
                Some(text)
            }
        }
    }

    /// The time before which what is recorded may be given back: the window
    /// before the newest event, or, while a save waits, before its trigger.
    pub fn keep_from(&self) -> u64 {
        let anchor = self.pending.as_ref().map_or(self.newest_ns, |p| p.1);
        anchor.saturating_sub(self.cfg.keep.as_nanos() as u64)
    }

    /// If a save is due at `now` (or `now` is `None`: the recording ends),
    /// what to save: from the keyframe at or before the first time it must
    /// hold (the window before the trigger), to `path`, and why. The save
    /// is then counted as made.
    pub fn due(&mut self, now: Option<Instant>) -> Option<Save> {
        let ready = self.pending.as_ref().is_some_and(|p| now.is_none_or(|now| now >= p.0));
        if !ready {
            return None;
        }
        let (_, trigger_ns, why) = self.pending.take()?;
        self.saves += 1;
        Some(Save {
            path: save_path(&self.cfg.output, self.saves),
            from_ns: trigger_ns.saturating_sub(self.cfg.keep.as_nanos() as u64),
            why,
        })
    }
}

/// A save the flight recorder is to make.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Save {
    pub path: PathBuf,
    /// The first time it holds (it starts at the keyframe at or before).
    pub from_ns: u64,
    pub why: Vec<String>,
}

/// The live bytes of the sites whose name is `want`: exactly, or as the end
/// of a qualified name; else, if no site has such a name, those whose name
/// holds it.
fn site_bytes(model: &Model, want: &str) -> u64 {
    let heap = model.heap();
    let named = |exact: bool| -> u64 {
        heap.sites()
            .iter()
            .filter(|(id, _)| {
                heap.stack(**id).and_then(|s| s.site()).is_some_and(|name| {
                    let bare = match name.find('(') {
                        Some(i) if i > 0 => &name[..i],
                        _ => name,
                    };
                    if exact {
                        bare == want || name == want || bare.ends_with(&format!("::{want}"))
                    } else {
                        name.contains(want)
                    }
                })
            })
            .map(|(_, t)| t.live_bytes)
            .sum()
    };
    match named(true) {
        0 => named(false),
        n => n,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn triggers_are_read_from_their_words() {
        assert_eq!(Trigger::parse("rss>2G").unwrap(), Trigger::Rss(2 << 30));
        assert_eq!(Trigger::parse("heap>512M").unwrap(), Trigger::Heap(512 << 20));
        assert_eq!(Trigger::parse("site:Cache::grow>1.5M").unwrap(), Trigger::Site("Cache::grow".into(), 1572864));
        assert_eq!(Trigger::parse("mark").unwrap(), Trigger::Mark(None));
        assert_eq!(Trigger::parse("mark:phase 2").unwrap(), Trigger::Mark(Some("phase 2".into())));
        assert_eq!(Trigger::parse("crash").unwrap(), Trigger::Crash);
        assert!(Trigger::parse("rss>lots").is_err());
        assert!(Trigger::parse("site:>1M").is_err());
        assert!(Trigger::parse("cpu>90").is_err());
        assert_eq!(parse_size("64KiB").unwrap(), 64 << 10);
        assert_eq!(parse_size("100").unwrap(), 100);
    }

    #[test]
    fn saves_are_numbered_before_the_extension() {
        assert_eq!(save_path(Path::new("/x/leak.mlvr"), 1), PathBuf::from("/x/leak.mlvr"));
        assert_eq!(save_path(Path::new("/x/leak.mlvr"), 3), PathBuf::from("/x/leak-3.mlvr"));
        assert_eq!(save_path(Path::new("leak"), 2), PathBuf::from("leak-2"));
    }

    /// The program's crash: a signal, the out-of-memory killer's named, or
    /// an end whose status could not be known; an exit with a code is none.
    #[test]
    fn a_crash_is_a_signal_or_an_end_not_known() {
        let cfg = FlightConfig {
            keep: Duration::from_secs(5),
            after: Duration::ZERO,
            triggers: vec![Trigger::Crash],
            output: PathBuf::from("/x/c.mlvr"),
            signal: Box::leak(Box::new(AtomicBool::new(false))),
        };
        let exit = |info| Event::new(1, mlv_core::Source::ProcPoll, Body::Exit(info));
        let oom = mlv_core::ExitInfo { oom_killed: true, ..mlv_core::ExitInfo::from_wait_status(9) };
        let fired = Flight::new(cfg.clone()).scan(&[exit(oom)]);
        assert_eq!(fired, vec!["the program was killed by the out-of-memory killer (SIGKILL) at +0.0s".to_string()]);
        let fired = Flight::new(cfg.clone()).scan(&[exit(mlv_core::ExitInfo::default())]);
        assert_eq!(fired, vec!["the program ended (memlive does not know how) at +0.0s".to_string()]);
        assert!(Flight::new(cfg).scan(&[exit(mlv_core::ExitInfo::from_wait_status(0))]).is_empty());
    }

    fn counters(ts: u64, rss: u64) -> Event {
        Event::new(
            ts,
            mlv_core::Source::ProcPoll,
            Body::Counters(Box::new(mlv_core::Counters { rss, ..Default::default() })),
        )
    }

    /// A threshold fires when crossed upwards, and again only after the
    /// value fell back; a save waits `after`, and later triggers join it.
    #[test]
    fn a_threshold_fires_on_crossing_and_saves_after_a_while() {
        let cfg = FlightConfig {
            keep: Duration::from_secs(5),
            after: Duration::from_secs(2),
            triggers: vec![Trigger::Rss(100), Trigger::Signal],
            output: PathBuf::from("/x/f.mlvr"),
            signal: Box::leak(Box::new(AtomicBool::new(false))),
        };
        let mut f = Flight::new(cfg.clone());
        let mut model = Model::default();
        let mut feed = |f: &mut Flight, e: Event| {
            model.apply_ref(&e);
            f.observe(std::slice::from_ref(&e), &model)
        };
        let s = 1_000_000_000u64;
        assert!(feed(&mut f, counters(10 * s, 50)).is_empty());
        let fired = feed(&mut f, counters(11 * s, 150));
        assert_eq!(fired.len(), 1, "{fired:?}");
        let t0 = Instant::now();
        assert!(f.fire(fired, t0).is_some());
        assert!(feed(&mut f, counters(12 * s, 160)).is_empty(), "above already: no new crossing");
        assert_eq!(f.keep_from(), 6 * s, "the window before the trigger, not before the newest event");
        assert!(f.due(Some(t0 + Duration::from_secs(1))).is_none(), "waits for `after`");
        cfg.signal.store(true, Ordering::Release);
        let joined = f.signalled().expect("SIGUSR1");
        assert!(f.fire(vec![joined], t0).is_none(), "joins the save that waits");
        let save = f.due(Some(t0 + Duration::from_secs(2))).expect("due");
        assert_eq!((save.path, save.why.len()), (PathBuf::from("/x/f.mlvr"), 2));
        assert_eq!(save.from_ns, 6 * s, "from the window before the trigger, not before the newest event");
        // Falls back, crosses again: a second save, numbered.
        assert!(feed(&mut f, counters(20 * s, 90)).is_empty());
        let fired = feed(&mut f, counters(21 * s, 200));
        f.fire(fired, t0);
        assert_eq!(f.due(None).map(|save| save.path), Some(PathBuf::from("/x/f-2.mlvr")), "at the end, at once");
    }
}
