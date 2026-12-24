//! What the Events tab shows: its list, the log of the address space or the
//! biography of a range, narrowed by kind, by thread and by address range, or
//! to the cursor's cell.

use mlv_core::units::{parse_addr, parse_size};
use mlv_core::{Body, Event};
use mlv_format::biography::touches;

/// The kinds of event a filter tells apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Map,
    Unmap,
    Protect,
    Remap,
    Discard,
    Thread,
    Stack,
    Process,
    Mark,
    Lost,
    Tracing,
    Alloc,
    Free,
    Realloc,
    Pool,
    Walk,
    Contents,
    /// Collectors' warnings and failures, and changes of the collection
    /// method.
    Message,
}

/// The words that name kinds, alone or in groups.
const WORDS: &[(&str, &[Kind])] = &[
    ("map", &[Kind::Map]),
    ("mmap", &[Kind::Map]),
    ("unmap", &[Kind::Unmap]),
    ("munmap", &[Kind::Unmap]),
    ("prot", &[Kind::Protect]),
    ("mprotect", &[Kind::Protect]),
    ("remap", &[Kind::Remap]),
    ("mremap", &[Kind::Remap]),
    ("discard", &[Kind::Discard]),
    ("madvise", &[Kind::Discard]),
    ("thread", &[Kind::Thread]),
    ("threads", &[Kind::Thread]),
    ("stack", &[Kind::Stack]),
    ("stacks", &[Kind::Stack]),
    ("process", &[Kind::Process]),
    ("fork", &[Kind::Process]),
    ("exec", &[Kind::Process]),
    ("exit", &[Kind::Process]),
    ("mark", &[Kind::Mark]),
    ("marks", &[Kind::Mark]),
    ("lost", &[Kind::Lost]),
    ("losses", &[Kind::Lost]),
    ("warning", &[Kind::Message]),
    ("warnings", &[Kind::Message]),
    ("messages", &[Kind::Message]),
    ("fault", &[Kind::Message]),
    ("faults", &[Kind::Message]),
    ("tracing", &[Kind::Tracing]),
    ("alloc", &[Kind::Alloc]),
    ("allocs", &[Kind::Alloc]),
    ("malloc", &[Kind::Alloc]),
    ("free", &[Kind::Free]),
    ("frees", &[Kind::Free]),
    ("realloc", &[Kind::Realloc]),
    ("pool", &[Kind::Pool]),
    ("walk", &[Kind::Walk]),
    ("walks", &[Kind::Walk]),
    ("contents", &[Kind::Contents]),
    ("captures", &[Kind::Contents]),
    ("vm", &[Kind::Map, Kind::Unmap, Kind::Protect, Kind::Remap, Kind::Discard]),
    ("heap", &[Kind::Alloc, Kind::Free, Kind::Realloc, Kind::Pool, Kind::Walk, Kind::Tracing]),
];

impl Kind {
    fn bit(self) -> u32 {
        1 << self as u32
    }

    /// The kind of an event the Events tab can list.
    pub fn of(body: &Body) -> Option<Kind> {
        Some(match body {
            Body::Map { .. } => Kind::Map,
            Body::Unmap { .. } => Kind::Unmap,
            Body::Protect { .. } => Kind::Protect,
            Body::Remap { .. } => Kind::Remap,
            Body::Discard { .. } => Kind::Discard,
            Body::ThreadStart { .. } | Body::ThreadExit { .. } | Body::ThreadRename { .. } => Kind::Thread,
            Body::ThreadStack { .. } => Kind::Stack,
            Body::Fork { .. } | Body::Exec { .. } | Body::Exit(_) => Kind::Process,
            Body::Mark { .. } => Kind::Mark,
            Body::Lost { .. } | Body::Gap { .. } => Kind::Lost,
            Body::Warning { .. } | Body::Fault { .. } | Body::Collection { .. } => Kind::Message,
            Body::HeapTraced { .. } | Body::SmallBlocksLeftOut { .. } | Body::ExitScan(_) => Kind::Tracing,
            Body::Alloc { .. } => Kind::Alloc,
            Body::Free { .. } => Kind::Free,
            Body::Realloc { .. } => Kind::Realloc,
            Body::PoolAlloc { .. } | Body::PoolFree { .. } => Kind::Pool,
            Body::HeapWalk(_) => Kind::Walk,
            Body::Contents(_) => Kind::Contents,
            _ => return None,
        })
    }
}

/// Which addresses a filter keeps.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Range {
    #[default]
    Any,
    /// Events that change something in `[start, end)`.
    Fixed(u64, u64),
    /// Events that change something in the cursor's cell, wherever it is.
    Cell,
}

/// A filter of the Events tab. The empty filter keeps everything.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EventFilter {
    /// The kinds kept, as a set of bits; 0 keeps every kind.
    kinds: u32,
    /// Events of this thread: made by it, or about it.
    pub tid: Option<u32>,
    pub range: Range,
    /// What the user typed, for the tab's title.
    pub text: String,
}

/// What the filter prompt says it takes.
pub const SYNTAX: &str = "kinds (map unmap prot remap discard thread stack process mark lost alloc free realloc pool \
                          walk contents; vm, heap), t TID, 0xA-0xB or 0xA+16K, cell; leave it empty to show everything";

impl EventFilter {
    /// Words separated by spaces or commas: kinds, `t 1234` (or `tid`,
    /// `thread` and a number), an address range (`0x1000-0x2000`,
    /// `0x1000+4K`, or one address), and `cell` for the cursor's cell.
    pub fn parse(input: &str) -> Result<EventFilter, String> {
        let mut f = EventFilter { text: input.trim().to_string(), ..EventFilter::default() };
        let words: Vec<String> =
            input.split([' ', ',']).filter(|w| !w.is_empty()).map(|w| w.to_ascii_lowercase()).collect();
        let mut i = 0;
        while i < words.len() {
            let w = words[i].as_str();
            let number = words.get(i + 1).and_then(|n| n.parse::<u32>().ok());
            if matches!(w, "t" | "tid" | "thread") && number.is_some() {
                f.tid = number;
                i += 2;
                continue;
            }
            if let Some(n) = w.strip_prefix("tid").or_else(|| w.strip_prefix('t')).and_then(|n| n.parse().ok()) {
                f.tid = Some(n);
            } else if let Some((_, kinds)) = WORDS.iter().find(|(name, _)| *name == w) {
                f.kinds |= kinds.iter().fold(0, |bits, k| bits | k.bit());
            } else if w == "all" {
                f.kinds = 0;
            } else if matches!(w, "cell" | "here") {
                f.range = Range::Cell;
            } else if let Some(r) = parse_range(w) {
                f.range = r;
            } else {
                return Err(format!("{w} is not a kind of event, a thread, a range or `cell`"));
            }
            i += 1;
        }
        Ok(f)
    }

    /// A filter that keeps the events touching the cursor's cell.
    pub fn cell() -> EventFilter {
        EventFilter { range: Range::Cell, text: "cell".into(), ..EventFilter::default() }
    }

    pub fn is_empty(&self) -> bool {
        self.kinds == 0 && self.tid.is_none() && self.range == Range::Any
    }

    /// Whether `e` passes; `cell` is the cursor's cell, for [`Range::Cell`].
    pub fn matches(&self, e: &Event, cell: Option<(u64, u64)>) -> bool {
        if self.kinds != 0 && !Kind::of(&e.body).is_some_and(|k| self.kinds & k.bit() != 0) {
            return false;
        }
        if let Some(tid) = self.tid
            && !about_thread(e, tid)
        {
            return false;
        }
        match self.range {
            Range::Any => true,
            Range::Fixed(start, end) => touches(e, start, end),
            Range::Cell => cell.is_some_and(|(start, end)| touches(e, start, end)),
        }
    }

    /// The range kept, with the cursor's cell standing for [`Range::Cell`].
    pub fn range_with(&self, cell: Option<(u64, u64)>) -> Option<(u64, u64)> {
        match self.range {
            Range::Any => None,
            Range::Fixed(start, end) => Some((start, end)),
            Range::Cell => cell,
        }
    }
}

/// Whether `e` was made by thread `tid` or is about it (a thread's start,
/// exit, name or stack, which /proc reports without a thread of its own).
fn about_thread(e: &Event, tid: u32) -> bool {
    e.tid == tid
        || match &e.body {
            Body::ThreadStart { tid: t, .. }
            | Body::ThreadExit { tid: t }
            | Body::ThreadRename { tid: t, .. }
            | Body::ThreadStack { tid: t, .. } => *t == tid,
            _ => false,
        }
}

/// `0x1000-0x2000`, `0x1000+4K` or `0x1000`; addresses need their `0x`, so
/// that no word is taken for one.
fn parse_range(w: &str) -> Option<Range> {
    let addr = |s: &str| s.starts_with("0x").then(|| parse_addr(s)).flatten();
    if let Some((a, b)) = w.split_once('-') {
        let (start, end) = (addr(a)?, addr(b)?);
        return (start < end).then_some(Range::Fixed(start, end));
    }
    if let Some((a, len)) = w.split_once('+') {
        let start = addr(a)?;
        return Some(Range::Fixed(start, start.checked_add(parse_size(len)?.max(1))?));
    }
    let start = addr(w)?;
    Some(Range::Fixed(start, start.saturating_add(1)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use mlv_core::Source;
    use mlv_core::vma::{Perms, Vma, classify};

    fn at(tid: u32, body: Body) -> Event {
        Event { ts_ns: 1, tid, src: Source::Ebpf, body }
    }

    fn mapping(start: u64, end: u64) -> Body {
        let perms = Perms::parse("rw-p").unwrap();
        Body::map(Vma {
            start,
            end,
            perms,
            offset: 0,
            dev: (0, 0),
            inode: 0,
            name: None,
            kind: classify(perms, 0, None),
        })
    }

    #[test]
    fn filters_read_kinds_threads_and_ranges() {
        let f = EventFilter::parse("unmap, prot t 42 0x1000+4K").unwrap();
        assert_eq!(f.tid, Some(42));
        assert_eq!(f.range, Range::Fixed(0x1000, 0x2000));
        assert!(f.matches(&at(42, Body::unmap(0x1800, 0x100)), None));
        assert!(!f.matches(&at(42, Body::unmap(0x2000, 0x100)), None), "outside the range");
        assert!(!f.matches(&at(7, Body::unmap(0x1800, 0x100)), None), "another thread");
        assert!(!f.matches(&at(42, mapping(0x1000, 0x2000)), None), "another kind");
        assert_eq!(EventFilter::parse("0x10-0x20").unwrap().range, Range::Fixed(0x10, 0x20));
        assert_eq!(EventFilter::parse("tid42").unwrap().tid, Some(42));
        assert_eq!(EventFilter::parse("thread").unwrap().tid, None, "the kind, without a number");
        assert!(EventFilter::parse("").unwrap().is_empty());
        assert!(EventFilter::parse("fred").is_err());
        assert!(EventFilter::parse("abc").is_err(), "an address needs its 0x");
    }

    #[test]
    fn a_thread_filter_keeps_what_proc_reports_about_the_thread() {
        let f = EventFilter::parse("t 9").unwrap();
        assert!(f.matches(&at(0, Body::ThreadStart { tid: 9, name: "w".into() }), None));
        assert!(!f.matches(&at(0, Body::ThreadStart { tid: 8, name: "w".into() }), None));
    }

    #[test]
    fn the_cell_filter_follows_the_cursor() {
        let f = EventFilter::parse("heap cell").unwrap();
        let alloc = at(1, Body::Alloc { addr: 0x5010, size: 32, stack: 1 });
        assert!(f.matches(&alloc, Some((0x5000, 0x6000))));
        assert!(!f.matches(&alloc, Some((0x6000, 0x7000))));
        assert!(!f.matches(&alloc, None), "no cursor, nothing kept");
        assert!(!f.matches(&at(1, mapping(0x5000, 0x6000)), Some((0x5000, 0x6000))), "not a heap event");
    }
}
