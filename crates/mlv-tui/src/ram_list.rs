//! The list that says what a program's memory in RAM consists of (see
//! [`mlv_core::ram`]), in words. It has a line for each part with its size and
//! its share, and under it the code or the files that most of it belongs to.
//! Above it stands what the figures mean, if they clearly mean something, and
//! below it what memlive does not know.
//!
//! The words are for someone who does not know how malloc works. The interface
//! and the report after a run show the same lines.

use std::cmp::Reverse;
use std::collections::HashMap;

use mlv_core::heap::{NO_STACK, StackId, TCACHE_STRUCT, WALKED};
use mlv_core::ledger::STORED_POINTERS;
use mlv_core::ram::{Mapper, Part, Ram};
use mlv_core::text::printable;
use mlv_core::units::counted;
use mlv_core::{Collector, Layer, Model};
use ratatui::text::{Line, Span};

use crate::heap_end::{site_in_words, unknown_from_before};
use crate::heapview::{call_site_name, location, site_name};
use crate::ui::fit::indented;
use crate::ui::names::short;

/// A part, or a function or file under it, is small if it has less than one in
/// this many bytes. It gets no line for itself.
const SMALL: u64 = 100;

/// The most functions or files listed under a part.
const MOST_DETAILS: usize = 3;

/// What a program's memory in RAM consists of, in words.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RamList {
    /// Sentences that say what the figures mean. None if they do not clearly say
    /// anything.
    pub meaning: Vec<String>,
    /// The parts, the largest first, and last the small ones in one row.
    pub rows: Vec<Row>,
    /// What the parts add up to.
    pub total: u64,
    /// The program's RSS as the kernel gives it.
    pub kernel: Option<u64>,
    /// Sentences about what is not in the list, or not known.
    pub notes: Vec<String>,
}

/// A row of the list: a part of the memory, or several small ones.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub parts: Vec<Part>,
    pub bytes: u64,
    /// Its name, and a shorter one.
    pub name: String,
    pub short: String,
    /// What most of it consists of, in bytes and words.
    pub details: Vec<(u64, Words)>,
}

/// Words with the name of a function or a file in them, which can stand there
/// shorter.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Words {
    before: String,
    name: String,
    /// Where the function is, after a space.
    place: String,
}

impl Words {
    fn plain(text: impl Into<String>) -> Words {
        Words { before: text.into(), ..Words::default() }
    }

    /// The function that `text` names. It ends with `at`, its file and line, if
    /// they are known. That the compiler inlined it says nothing here.
    fn code(text: &str, at: Option<String>) -> Words {
        let at = at.map(|at| format!(" {at}")).unwrap_or_default();
        let (name, place) = text.strip_suffix(at.as_str()).map_or((text, ""), |name| (name, at.as_str()));
        let name = name.strip_suffix(" (inlined)").unwrap_or(name);
        Words { name: printable(name).into_owned(), place: printable(place).into_owned(), ..Words::default() }
    }

    fn led_by(self, before: &str) -> Words {
        Words { before: format!("{before}{}", self.before), ..self }
    }

    /// All of it.
    pub fn text(&self) -> String {
        self.in_width(usize::MAX)
    }

    /// With the name as short as `width` columns need it, if that leaves enough
    /// of it to read.
    fn in_width(&self, width: usize) -> String {
        const READABLE: usize = 12;
        let around = Span::raw(&self.before).width() + Span::raw(&self.place).width();
        let name = match width.saturating_sub(around) {
            room if room >= READABLE => short(&self.name, room),
            _ => self.name.clone(),
        };
        format!("{}{name}{}", self.before, self.place)
    }
}

/// What a line of the list is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LineKind {
    Meaning,
    Row,
    Detail,
    Total,
    Note,
    /// Nothing: it sets the list apart.
    Empty,
}

/// A line of the list as text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListLine {
    pub kind: LineKind,
    /// The parts that a row or a detail tells of: [`Ram::bytes_in`] says where on
    /// the map they are.
    pub parts: Vec<Part>,
    pub text: String,
}

impl RamList {
    /// `ram`, counted from `model`. `kept` says in words which blocks the
    /// recording keeps, unless it keeps all (see `mlv_format::Header::filter`).
    pub fn of(ram: &Ram, model: &Model, kept: Option<&str>) -> RamList {
        let kernel = Some(model.counters().rss).filter(|&rss| rss > 0);
        let total = ram.total();
        if total == 0 {
            let nothing = "memlive has not looked at the program's pages, so it does not know what is in RAM.";
            return RamList { kernel, notes: vec![nothing.into()], ..RamList::default() };
        }
        let mut notes = Vec::new();
        notes.extend(unknown(ram, model, kept));
        notes.extend(left_out(ram, model, kernel));
        RamList { meaning: meaning(ram, model, kept), rows: rows(ram, model), total, kernel, notes }
    }

    /// The list in `width` columns. Text that is longer goes on in the next line.
    pub fn lines(&self, width: usize) -> Vec<ListLine> {
        let mut out = Lines { width, lines: Vec::new() };
        let unit = Unit::of(self.total);
        if !self.meaning.is_empty() {
            out.push(LineKind::Meaning, &[], String::new(), &self.meaning.join(" "));
            out.push(LineKind::Empty, &[], String::new(), "");
        }
        // As wide as the total, the largest figure there is.
        let wide = unit.write(self.total).len();
        for row in &self.rows {
            let lead = format!("  {:>wide$}  {:>4}  ", unit.write(row.bytes), percent(row.bytes, self.total));
            let name = if Span::raw(&row.name).width() + lead.len() <= width { &row.name } else { &row.short };
            out.push(LineKind::Row, &row.parts, lead, name);
            for (bytes, words) in &row.details {
                let lead = format!("    {:>wide$}        ", unit.write(*bytes));
                let text = words.in_width(width.saturating_sub(lead.len()));
                out.push(LineKind::Detail, &row.parts, lead, &text);
            }
        }
        if !self.rows.is_empty() {
            let kernel = self.kernel.map(|rss| format!("; the kernel says {}", unit.write(rss))).unwrap_or_default();
            let lead = format!("  {}        ", unit.write(self.total));
            out.push(LineKind::Total, &[], lead, &format!("in all{kernel}"));
            if !self.notes.is_empty() {
                out.push(LineKind::Empty, &[], String::new(), "");
            }
        }
        for note in &self.notes {
            out.push(LineKind::Note, &[], String::new(), note);
        }
        out.lines
    }
}

/// The lines of a list as they are written.
struct Lines {
    width: usize,
    lines: Vec<ListLine>,
}

impl Lines {
    /// Adds `lead` and `text`, which goes on under its start if it is long.
    fn push(&mut self, kind: LineKind, parts: &[Part], lead: String, text: &str) {
        let line = Line::from(vec![Span::raw(lead), Span::raw(text.to_string())]);
        let width = self.width.try_into().unwrap_or(u16::MAX);
        for line in indented(vec![line], width) {
            self.lines.push(ListLine { kind, parts: parts.to_vec(), text: line.to_string() });
        }
    }
}

/// The unit of all sizes in a list, so that they compare and add up at a glance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Unit {
    K,
    M,
    G,
}

impl Unit {
    /// The largest unit in which a hundredth of `total` is not 0.
    fn of(total: u64) -> Unit {
        match total {
            t if t < 10 << 20 => Unit::K,
            t if t < 10 << 30 => Unit::M,
            _ => Unit::G,
        }
    }

    /// A little that would be written as 0 is said to be less than the smallest
    /// figure.
    fn write(self, bytes: u64) -> String {
        let (letter, size, digits) = match self {
            Unit::K => ('K', 1u64 << 10, 0),
            Unit::M => ('M', 1 << 20, 1),
            Unit::G => ('G', 1 << 30, 1),
        };
        let least = 0.1f64.powi(digits);
        match bytes as f64 / size as f64 {
            n if bytes > 0 && n < least / 2.0 => format!("<{least:.*}{letter}", digits as usize),
            n => format!("{n:.*}{letter}", digits as usize),
        }
    }
}

fn percent(bytes: u64, total: u64) -> String {
    match bytes as f64 * 100.0 / total.max(1) as f64 {
        p if p < 1.0 => "<1%".into(),
        p => format!("{p:.0}%"),
    }
}

/// `part` of `whole` in words that begin a sentence, if it is about half of it or
/// more.
fn how_much(part: u64, whole: u64) -> Option<&'static str> {
    match part as f64 / whole.max(1) as f64 {
        p if p >= 0.90 => Some("Nearly all"),
        p if p > 0.55 => Some("Most"),
        p if p >= 0.45 => Some("About half"),
        _ => None,
    }
}

/// What the figures mean, if one part makes up about half of them or more. That
/// most of the memory is in use needs no words.
fn meaning(ram: &Ram, model: &Model, kept: Option<&str>) -> Vec<String> {
    let bytes = |part| match part {
        Part::Mapped => ram.bytes(part) - perhaps_malloc(ram, model, kept),
        _ => ram.bytes(part),
    };
    let parts = [Part::Free, Part::Mapped, Part::Shared, Part::Program, Part::Memlive];
    let Some(part) = parts.into_iter().max_by_key(|&part| bytes(part)) else { return Vec::new() };
    let Some(most) = how_much(bytes(part), ram.total()) else { return Vec::new() };
    let mut said = Vec::new();
    match part {
        Part::Free => {
            let free = ram.bytes(part);
            said.push(format!("{most} of this memory is free, but malloc keeps it."));
            if (free - ram.free_pages) * 3 >= free * 2 {
                said.push("malloc can only give back whole pages, and blocks in use lie on most of them.".into());
                if let Some((bytes, site)) = keepers(ram, model).into_iter().next()
                    && bytes * 2 > free
                {
                    said.push(format!("Blocks from {} keep most of it in RAM.", site.text()));
                }
            } else if ram.free_pages * 3 >= free * 2 {
                said.push("Most of its pages hold no block in use.".into());
                if (ram.free_pages - ram.free_tails) * 3 >= free * 2 && model.heap().in_glibc_chunks() {
                    said.push("The program can give them back to the system with malloc_trim(0).".into());
                }
            }
        }
        Part::Mapped => {
            said.push(format!("{most} of this memory does not come from malloc. The program mapped it itself."));
            if let Some((bytes, by)) = mappers(ram, model).into_iter().next()
                && bytes * 2 > ram.bytes(part)
            {
                match by {
                    By::Code(site) => said.push(format!("Most of that was mapped by {}.", site.text())),
                    By::File(file) => said.push(format!("Most of that is the file {file}.")),
                    By::Named(name) => said.push(format!("Most of that has the name {name}.")),
                    By::Unknown => {}
                }
            }
        }
        Part::Shared => said.push(format!("{most} of this memory is shared memory, which other programs can use too.")),
        Part::Program => {
            said.push(format!("{most} of this memory holds the program's file and its libraries, not its data."))
        }
        _ => {
            said.push(format!("{most} of this memory is memlive's own."));
            said.push(without_memlive(ram));
        }
    }
    said
}

/// How much of [`Part::Mapped`] can be large blocks, which malloc maps on their
/// own: what unknown code mapped, unless memlive knows all blocks.
fn perhaps_malloc(ram: &Ram, model: &Model, kept: Option<&str>) -> u64 {
    let traced = model.heap().since_ns.is_some() && model.untraced_program().is_none();
    if kept.is_none() && traced && unknown_from_before(model).is_none() {
        return 0;
    }
    ram.mapped.iter().filter(|(by, _)| *by == Mapper::Unknown).map(|(_, bytes)| bytes).sum()
}

fn without_memlive(ram: &Ram) -> String {
    let rest = ram.total() - ram.bytes(Part::Memlive);
    format!("Without memlive, the program would have about {} in RAM.", Unit::of(ram.total()).write(rest))
}

/// The name of `part` in the list, and a shorter one.
fn names_of(part: Part) -> (&'static str, &'static str) {
    match part {
        Part::Blocks => ("blocks in use, which malloc gave to the program", "blocks in use"),
        Part::Free => ("free, but kept by malloc for new blocks", "free, but kept by malloc"),
        Part::Unknown => ("heap memory that may be in use or free", "unknown heap memory"),
        Part::Program => ("the program's file and its libraries", "program and libraries"),
        Part::Stacks => ("stacks of its threads", "stacks"),
        Part::Shared => ("shared memory", "shared memory"),
        Part::Mapped => ("other memory that the program mapped", "other mapped memory"),
        Part::Memlive => ("memlive's own buffers and code", "memlive's own"),
    }
}

fn rows(ram: &Ram, model: &Model) -> Vec<Row> {
    let mut parts: Vec<Part> = Part::ALL.into_iter().filter(|&part| ram.bytes(part) > 0).collect();
    parts.sort_by_key(|&part| Reverse(ram.bytes(part)));
    // How much is in use and how much is free is worth a row, also if it is little.
    let small = |part: &Part| is_small(ram.bytes(*part), ram) && !matches!(part, Part::Blocks | Part::Free);
    let mut rest: Vec<Part> = parts.iter().copied().filter(small).collect();
    if rest.len() < 2 {
        rest.clear();
    }
    let own = parts.into_iter().filter(|part| !rest.contains(part)).map(|part| Row {
        parts: vec![part],
        bytes: ram.bytes(part),
        name: names_of(part).0.into(),
        short: names_of(part).1.into(),
        details: details_of(part, ram, model),
    });
    let mut rows: Vec<Row> = own.collect();
    let names: Vec<&str> = rest.iter().map(|&part| names_of(part).1).collect();
    if let Some((last, others)) = names.split_last() {
        rows.push(Row {
            bytes: rest.iter().map(|&part| ram.bytes(part)).sum(),
            name: format!("the rest: {} and {last}", others.join(", ")),
            short: "the rest".into(),
            details: Vec::new(),
            parts: rest,
        });
    }
    rows
}

fn is_small(bytes: u64, ram: &Ram) -> bool {
    bytes < ram.total() / SMALL
}

/// What most of `part` consists of.
fn details_of(part: Part, ram: &Ram, model: &Model) -> Vec<(u64, Words)> {
    let mut details = match part {
        Part::Blocks => {
            let added = ram.bytes(part) - ram.asked;
            // Without the second line, the first one says nothing.
            if is_small(added, ram) {
                return Vec::new();
            }
            let asked = (ram.asked, Words::plain("asked for by the program"));
            vec![asked, (added, Words::plain("added by malloc for its own use"))]
        }
        Part::Free => {
            let other = |n| Words::plain(counted(n, "other function"));
            let mut kept: Vec<(u64, Words)> = largest(keepers(ram, model), ram, other);
            kept.iter_mut().for_each(|(_, by)| *by = std::mem::take(by).led_by("on pages with blocks from "));
            kept.push((ram.kept_by_other, Words::plain("on pages with memory that memlive does not know")));
            // First what most of it is.
            let at = if ram.free_pages * 2 > ram.bytes(part) { 0 } else { kept.len() };
            kept.insert(at, (ram.free_pages, Words::plain("on pages without a block in use")));
            kept
        }
        Part::Program => {
            let name = |name: &str| Words { name: file_name(name), ..Words::default() };
            let files = ram.files.iter().map(|f| (f.total(), name(&f.name))).collect();
            largest(files, ram, |n| Words::plain(counted(n, "other file")))
        }
        Part::Mapped => {
            let by = mappers(ram, model).into_iter().map(|(bytes, by)| (bytes, by.in_words())).collect();
            largest(by, ram, |n| Words::plain(format!("{} of memory", counted(n, "other piece"))))
        }
        _ => Vec::new(),
    };
    details.retain(|&(bytes, _)| !is_small(bytes, ram));
    details
}

/// The first of `all`, which come in order: at most [`MOST_DETAILS`] that are not
/// small. The others are one more, which `others` names.
fn largest(mut all: Vec<(u64, Words)>, ram: &Ram, others: impl Fn(u64) -> Words) -> Vec<(u64, Words)> {
    let own = all.iter().take(MOST_DETAILS).take_while(|&&(bytes, _)| !is_small(bytes, ram)).count();
    if own > 0 && all.len() > own + 1 {
        let rest = all.split_off(own);
        all.push((rest.iter().map(|(bytes, _)| bytes).sum(), others(rest.len() as u64)));
    }
    all
}

/// The functions whose blocks keep free memory in RAM, the most first.
fn keepers(ram: &Ram, model: &Model) -> Vec<(u64, Words)> {
    let heap = model.heap();
    // By site, with the call stack that keeps the most of it.
    let mut sites: HashMap<String, (u64, StackId)> = HashMap::new();
    for &(stack, bytes) in &ram.kept_by {
        sites.entry(site_name(heap, stack)).or_insert((0, stack)).0 += bytes;
    }
    let words = |stack| {
        // As words that follow "blocks from".
        let known = match stack {
            WALKED => "before tracing started",
            TCACHE_STRUCT => "malloc itself, for its threads' caches",
            NO_STACK => "code that memlive did not see",
            _ => "",
        };
        if !known.is_empty() {
            return Words::plain(known);
        }
        let at = heap.stack(stack).and_then(|st| st.site_line()).and_then(location);
        Words::code(&site_in_words(model, stack), at)
    };
    let mut sites: Vec<(u64, Words)> = sites.into_values().map(|(bytes, stack)| (bytes, words(stack))).collect();
    sites.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    sites
}

/// Who mapped memory.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum By {
    Code(Words),
    File(String),
    Named(String),
    Unknown,
}

impl By {
    fn in_words(self) -> Words {
        match self {
            By::Code(site) => site.led_by("mapped by "),
            By::File(name) => Words { before: "the file ".into(), name, ..Words::default() },
            By::Named(name) => Words { before: "with the name ".into(), name, ..Words::default() },
            By::Unknown => Words::plain("mapped by code that memlive did not see"),
        }
    }
}

/// Who mapped the memory of [`Part::Mapped`], the most first.
fn mappers(ram: &Ram, model: &Model) -> Vec<(u64, By)> {
    let mut by: HashMap<By, u64> = HashMap::new();
    for (mapper, bytes) in &ram.mapped {
        let who = match mapper {
            Mapper::Code(stack) => {
                By::Code(Words::code(&call_site_name(model, *stack), model.call_site(*stack).and_then(location)))
            }
            Mapper::File(name) => By::File(file_name(name)),
            Mapper::Named(name) => By::Named(printable(name).into_owned()),
            Mapper::Unknown => By::Unknown,
        };
        *by.entry(who).or_default() += bytes;
    }
    let mut by: Vec<(u64, By)> = by.into_iter().map(|(who, bytes)| (bytes, who)).collect();
    by.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    by
}

/// The last part of the path `name`.
fn file_name(name: &str) -> String {
    let path = name.strip_suffix(" (deleted)").unwrap_or(name);
    printable(path.rsplit('/').next().unwrap_or(path)).into_owned()
}

/// What memlive does not know of the memory in the list, and why.
fn unknown(ram: &Ram, model: &Model, kept: Option<&str>) -> Option<String> {
    let much = |bytes: u64| Some(bytes).filter(|&bytes| bytes > 0 && !is_small(bytes, ram));
    let heap = much(ram.bytes(Part::Unknown)).map(|bytes| {
        let size = Unit::of(ram.total()).write(bytes);
        format!("whether {size} of the heap is in use or free")
    });
    let mapped = much(perhaps_malloc(ram, model, kept)).map(|_| "which code mapped the other memory".to_string());
    let what: Vec<String> = heap.into_iter().chain(mapped).collect();
    if what.is_empty() {
        return None;
    }
    Some(format!("memlive does not know {}. {}", what.join(", nor "), sentence(&why_unknown(model, kept))))
}

/// Why memlive does not know every block of the program.
fn why_unknown(model: &Model, kept: Option<&str>) -> String {
    let heap = model.heap();
    if let Some(kept) = kept {
        return format!("the recording only keeps {kept}");
    }
    if let Some((_, name)) = model.untraced_program() {
        return format!("it does not trace the allocations of {}", printable(name));
    }
    if heap.since_ns.is_none() {
        return match model.ledger().warned(Collector::Setup, "not traced") {
            Some(note) => printable(&note.text).into_owned(),
            None => {
                "allocations are not traced. To trace them, start the program with `memlive run`, or attach as root"
                    .into()
            }
        };
    }
    if !heap.in_glibc_chunks() {
        return "the program does not use the C library's malloc, and memlive cannot read the records of another \
                allocator"
            .into();
    }
    match unknown_from_before(model) {
        Some(why) => format!("there are blocks from before tracing started that it may not know: {}", printable(&why)),
        None => "no call that it traced tells what the memory is used for".into(),
    }
}

/// `text` as a sentence that stands for itself.
fn sentence(text: &str) -> String {
    let mut chars = text.chars();
    let first = chars.next().map(|c| if text.starts_with("memlive") { c } else { c.to_ascii_uppercase() });
    format!("{}{}.", first.map(String::from).unwrap_or_default(), chars.as_str().trim_end_matches('.'))
}

/// What the list leaves out, and why its figures can be wrong.
fn left_out(ram: &Ram, model: &Model, kernel: Option<u64>) -> Vec<String> {
    let total = ram.total();
    let unit = Unit::of(total);
    let mut notes = Vec::new();
    let ledger = model.ledger();
    if ledger.in_gap().is_some()
        || ledger.layer(Layer::Heap).is_some_and(|state| state.is_marked())
        || ledger.warned(Collector::Agent, STORED_POINTERS).is_some()
    {
        notes.push("memlive missed some of the program's allocations, so these numbers may be wrong.".into());
    }
    if ram.unread > 0 && !is_small(ram.unread, ram) {
        notes.push(format!(
            "memlive has not looked at {} of the program's address space. What is in RAM there is missing here.",
            unit.write(ram.unread)
        ));
    }
    if ram.huge_pool > 0 {
        notes.push(format!(
            "The program also uses {} of the huge pages that the administrator has reserved. The kernel does not count \
             them as the program's memory.",
            unit.write(ram.huge_pool)
        ));
    }
    let own = ram.bytes(Part::Memlive);
    if own * 10 >= total && how_much(own, total).is_none() {
        notes.push(without_memlive(ram));
    }
    if kernel.is_some_and(|rss| rss.abs_diff(total) > total / 50) {
        notes.push("memlive reads the pages and the kernel's figure at different times, so the two can differ.".into());
    }
    notes
}

#[cfg(test)]
mod tests;
