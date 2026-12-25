//! The Heap tab: what malloc has from the system, and what that memory is used
//! for. From top to bottom, it answers in more and more detail:
//!
//! - a sentence for all of it: how much is in use, how much is free but still in
//!   RAM, and how much `malloc_trim(0)` would give back;
//! - a table of the arenas;
//! - where the free chunks of the chosen arena are: at its end, in its bins and
//!   in the caches of its threads;
//! - malloc's own settings.
//!
//! The last two, and what `malloc_trim(0)` would give back, are as the latest
//! heap walk found them. The rest is as it is now.

use mlv_core::arena::ArenaId;
use mlv_core::heap::Omitted;
use mlv_core::units::{counted, format_size_short};
use mlv_core::walk::{BinTally, MallocReport, WalkedArena, WalkedCache};
use mlv_core::{Collector, Layer};
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

use crate::app::App;
use crate::arenas::{ArenaRow, Arenas, InRam, left_out};
use crate::heapview::{malloc_report, sees_calls, untraced_program};
use crate::lists::List;
use crate::ram_list::sentence;
use crate::ui::fit::{flowed, indented, joined};
use crate::ui::sites::HOW_TO_TRACE;
use crate::ui::table::{Column, ListRow, Listing, draw_listing};
use crate::ui::{MIN_WIDTH_FOR_INSPECTOR, count_text, dim, table_block, thread_label};

/// The rows that the table of free chunks keeps on a low terminal, its border
/// included.
const LEAST_CHUNKS: u16 = 4;

/// Those it has before the columns are explained.
const ROOMY_CHUNKS: u16 = 10;

/// How far malloc raises its mmap threshold by itself.
const MOST_THRESHOLD: u64 = 32 << 20;

pub(super) fn draw_heap(f: &mut Frame, area: Rect, app: &mut App) {
    let arenas = app.arenas();
    // A walk reads glibc's records also where another allocator has the blocks, and
    // where there are none.
    let report = malloc_report(app.view()).filter(|_| arenas.chunks && !arenas.rows.is_empty()).cloned();
    let report = report.as_deref();
    let narrow = area.width < MIN_WIDTH_FOR_INSPECTOR;

    let said = flowed(summary(app, &arenas, report), area.width.into(), 1);
    let settings = report.map(|report| settings(report, area.width));
    let told = columns(app, &arenas, narrow);
    let whose = if arenas.chunks { "malloc" } else { "the allocator" };

    // From the top down, each part gets its rows while those below keep a few.
    let said_height = (said.len() as u16).min((area.height / 2).max(1)).min(area.height);
    let mut left = area.height - said_height;
    let least = settings.as_ref().map_or(0, |settings| LEAST_CHUNKS + settings.len().min(1) as u16);
    let table_height = match arenas.rows.len() as u16 {
        0 => 0,
        rows => (rows + 3).min(left.saturating_sub(least).max(4)).min(left),
    };
    left -= table_height;
    let settings = match settings {
        Some(settings) => settings,
        None if arenas.rows.is_empty() => Vec::new(),
        None => whole_sentences(&without_a_walk(app, &arenas), area.width, left),
    };
    let chunks = if report.is_some() { LEAST_CHUNKS } else { 0 };
    let settings_height = (settings.len() as u16).min(left.saturating_sub(chunks));
    left -= settings_height;
    let chunks = if report.is_some() { ROOMY_CHUNKS } else { 0 };
    let notes = match arenas.rows.is_empty() {
        true => Vec::new(),
        false => whole_notes(notes(app, &told, whose, report.is_some()), area.width, left.saturating_sub(chunks)),
    };
    let notes_height = notes.len() as u16;
    left -= notes_height;
    let chunks_height = if report.is_some() { left } else { 0 };
    let [said_area, table_area, chunks_area, settings_area, notes_area] = Layout::vertical([
        Constraint::Length(said_height),
        Constraint::Length(table_height),
        Constraint::Length(chunks_height),
        Constraint::Length(settings_height),
        Constraint::Length(notes_height),
    ])
    .areas(area);

    f.render_widget(Paragraph::new(said), said_area);
    let selected = draw_arenas(f, table_area, app, &arenas, told);
    if let (Some(report), Some(row)) = (report, arenas.rows.get(selected)) {
        draw_free_chunks(f, chunks_area, app, report, row);
    }
    f.render_widget(Paragraph::new(settings), settings_area);
    f.render_widget(Paragraph::new(notes), notes_area);
}

fn size(bytes: u64) -> String {
    format_size_short(bytes)
}

/// As many sentences of `text`, from the first one on, as have room in `rows`
/// rows. One that is cut can say something else than it means.
fn whole_sentences(text: &str, width: u16, rows: u16) -> Vec<Line<'static>> {
    let sentences: Vec<&str> = text.split_inclusive(". ").collect();
    let kept = (1..=sentences.len()).rev().map(|n| format!(" {}", sentences[..n].concat().trim_end()));
    let mut fitting =
        kept.map(|text| indented(vec![Line::raw(text)], width)).filter(|lines| lines.len() <= rows.into());
    fitting.next().unwrap_or_default()
}

/// As many of `notes`, from the first one on, as have room in `rows` rows.
fn whole_notes(notes: Vec<Line<'static>>, width: u16, rows: u16) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    for note in notes {
        let note = indented(vec![note], width);
        if lines.len() + note.len() > rows.into() {
            break;
        }
        lines.extend(note);
    }
    lines
}

/// A paragraph in which the figures stand out.
struct Said(Vec<Span<'static>>);

impl Said {
    fn new() -> Said {
        Said(vec![Span::raw(" ")])
    }

    fn text(&mut self, text: impl Into<String>) -> &mut Said {
        self.0.push(Span::raw(text.into()));
        self
    }

    fn size(&mut self, bytes: u64) -> &mut Said {
        self.0.push(Span::styled(size(bytes), Style::new().fg(Color::White).bold()));
        self
    }

    /// "3.0M in use, 26.1K free, and 1M not known".
    fn list(&mut self, parts: &[(u64, &'static str)]) -> &mut Said {
        for (i, &(bytes, what)) in parts.iter().enumerate() {
            let between = match i {
                0 => "",
                _ if i + 1 == parts.len() => ", and ",
                _ => ", ",
            };
            self.text(between).size(bytes).text(what);
        }
        self
    }

    fn line(self) -> Line<'static> {
        Line::from(self.0)
    }
}

/// Whether memlive knows any of the blocks. A walk only finds those of glibc's
/// malloc.
fn knows_blocks(app: &App, arenas: &Arenas) -> bool {
    app.knows_blocks() && (arenas.chunks || sees_calls(app.view()))
}

/// Whether this is a filtered recording. It has no heap walks.
fn is_filtered(app: &App) -> bool {
    matches!(app.view().heap().omitted(), Some(Omitted::AllBut(_)))
}

/// Whether `W` walks the heap now.
pub(super) fn can_walk(app: &App) -> bool {
    app.walker.is_some() && app.following() && app.view().exited().is_none() && app.arenas().chunks
}

/// "+22.0s", the moment of the walk that `report` is of.
fn walked_at(app: &App, report: &MallocReport) -> String {
    format!("+{:.1}s", app.timeline.rel(report.ts_ns))
}

/// What malloc has from the system, and what of it is in use, free and in RAM.
fn summary(app: &App, arenas: &Arenas, report: Option<&MallocReport>) -> Line<'static> {
    let mut said = Said::new();
    let sum = &arenas.sum;
    if arenas.rows.is_empty() {
        said.text(no_heap(app));
        return said.line();
    }
    if !knows_blocks(app, arenas) {
        said.text(match arenas.chunks {
            true => "malloc",
            false => "The program does not use glibc's malloc. Its allocator",
        });
        // Blocks mapped on their own look like any other memory.
        said.text(" has at least ").size(sum.used.usable).text(" from the system");
        if let Some(ram) = sum.in_ram {
            said.text(", and ").size(ram.total()).text(" of that is in RAM");
        }
        said.text(". memlive does not know how much of it is in use").text(why_not_known(app, arenas));
        return said.line();
    }
    if !arenas.chunks {
        said.text("The program does not use glibc's malloc. Its allocator has ").size(sum.used.usable);
        said.text(" from the system, and ").size(sum.used.live).text(" of that is in use.");
        said.text(match app.view().heap().omitted() {
            None => " The rest is free, or holds the allocator's own records, which memlive cannot read.".into(),
            Some(left_out) => format!(" The rest may be in use as well, because {left_out}."),
        });
        return said.line();
    }
    let unsure = why_unsure(app, arenas);
    if sum.partly_unknown && sum.used.live == 0 {
        said.text("malloc has ").size(sum.used.usable).text(" from the system");
        if let Some(ram) = sum.in_ram {
            said.text(", and ").size(ram.total()).text(" of that is in RAM");
        }
        said.text(". memlive does not know how much of it is in use");
        said.text(match (report, unsure) {
            (None, _) if app.view().heap().omitted().is_none() => {
                let walk = if can_walk(app) { " A heap walk (W) finds the blocks from before." } else { "" };
                format!(", because tracing started after the program did.{walk}")
            }
            (_, Some(why)) => format!(". {why}"),
            (_, None) => ".".into(),
        });
        return said.line();
    }
    let small = |bytes: u64| bytes < sum.used.usable / 20;
    let mut parts = vec![(sum.used.live, " in use")];
    if !sum.partly_unknown && !small(sum.used.overhead()) {
        parts.push((sum.used.overhead(), " that malloc adds to the blocks"));
    }
    match sum.in_ram {
        Some(ram) => {
            if knows_free(&ram) {
                parts.push((ram.free, " free but still in RAM"));
            }
            if ram.unknown > 0 && (sum.partly_unknown || !small(ram.unknown)) {
                parts.push((ram.unknown, " that may be in use or free"));
            }
            if !sum.partly_unknown && !small(sum.free_elsewhere()) {
                parts.push((sum.free_elsewhere(), " free and not in RAM"));
            }
        }
        None if sum.partly_unknown => parts.push((sum.used.free, " that may be in use or free")),
        None => parts.push((sum.used.free, " free")),
    }
    said.text("malloc has ").size(sum.used.usable).text(" from the system: ").list(&parts).text(".");
    if app.core.is_some() {
        said.text(" A core file does not say how much of that was in RAM.");
    } else {
        match (report, sum.trim) {
            (Some(report), Some(trim)) => {
                match trim {
                    0 => said.text(" malloc_trim(0) would have given nothing back"),
                    _ => said.text(" malloc_trim(0) would have given back ").size(trim),
                };
                said.text(format!(" at the heap walk ({}).", walked_at(app, report)));
            }
            (Some(_), None) if unsure.is_none() => {
                said.text(" memlive could not tell how much of that malloc_trim(0) would give back.");
            }
            (None, _) if !is_filtered(app) => {
                said.text(" Only a heap walk tells how much of that malloc_trim(0) would give back.");
            }
            _ => {}
        }
    }
    if let Some(why) = unsure {
        said.text(" ").text(why);
    }
    said.line()
}

/// What there is to say where malloc has no memory.
fn no_heap(app: &App) -> String {
    if app.core.is_some() {
        return match app.knows_blocks() {
            true => "malloc has no memory in this core file.".into(),
            false => not_read(app),
        };
    }
    if app.view().heap().traced_from_start() && app.knows_blocks() {
        return "The program has not allocated any memory with malloc yet.".into();
    }
    "memlive found no memory that belongs to malloc in this program. It may not have called malloc yet, or it manages \
     its memory itself, as programs written in Go do."
        .into()
}

/// Why memlive knows nothing of the heap in a core file: it is not done with
/// reading it, or it cannot.
fn not_read(app: &App) -> String {
    match app.view().ledger().warned(Collector::Walker, "") {
        Some(why) => format!("{}.", why.text),
        None => "memlive is still reading the heap in this core file.".into(),
    }
}

/// The end of a sentence that says why memlive does not know which memory of the
/// program is in use, and what to do.
fn why_not_known(app: &App, arenas: &Arenas) -> String {
    if app.core.is_some() {
        return match arenas.chunks {
            true => format!(". {}", not_read(app)),
            false => ", because it can only read the records of glibc's malloc.".into(),
        };
    }
    let mut why = match (untraced_program(app.view()), app.view().ledger().why_untraced()) {
        (Some((at, name)), _) => format!(
            ", because the program executed {name} at +{:.1}s, and memlive is not tracing the allocations of that one.",
            app.timeline.rel(*at)
        ),
        (None, Some(why)) => format!(", because it is not tracing allocations. The reason: {why}."),
        (None, None) => format!(", because it is not tracing allocations. {HOW_TO_TRACE}"),
    };
    if can_walk(app) {
        why.push_str(" A heap walk (W) finds the blocks that are in use now.");
    }
    why
}

/// Why the figures may be wrong, or do not say of all memory what it is used for.
fn why_unsure(app: &App, arenas: &Arenas) -> Option<String> {
    let left_out = app.view().heap().omitted().map(|left_out| sentence(&left_out.to_string()));
    let whys: Vec<String> = left_out.into_iter().chain(why_else_unsure(app, arenas)).collect();
    (!whys.is_empty()).then(|| whys.join(" "))
}

/// Why they may be, besides the blocks that memlive leaves out.
fn why_else_unsure(app: &App, arenas: &Arenas) -> Option<String> {
    let ledger = app.view().ledger();
    let can_walk = can_walk(app);
    if ledger.in_gap().is_some() || ledger.layer(Layer::Heap).is_some_and(|state| state.is_marked()) {
        let walk = if can_walk { " Press W to walk the heap, which repairs them." } else { "" };
        return Some(format!(
            "memlive missed some of the program's calls, so these figures may be wrong (see Help).{walk}"
        ));
    }
    if !sees_calls(app.view()) && app.core.is_none() {
        let walk = if can_walk { " Press W to bring them up to date." } else { "" };
        return Some(format!(
            "memlive has not seen the program's calls of malloc, so it only knows the blocks from the latest heap \
             walk.{walk}"
        ));
    }
    if !arenas.sum.partly_unknown || is_filtered(app) {
        return None;
    }
    if app.core.is_some() {
        return Some("memlive could not read all of the heap (see Help), so more of it may be in use.".into());
    }
    let Some(report) = malloc_report(app.view()) else {
        if app.view().heap().traced_from_start() {
            return None;
        }
        let walk = if can_walk { " Press W to walk the heap and find them." } else { "" };
        return Some(format!("memlive does not know all blocks from before tracing started.{walk}"));
    };
    let walk = match can_walk {
        false => "",
        true if app.walk_whole => " Press W to walk the heap again, for 1 second at most, or A to walk all of it.",
        true => " Press W to walk the heap again, for 1 second at most.",
    };
    let unguarded = app.view().heap().last_walk.map_or(0, |walk| walk.unguarded);
    match &report.skipped[..] {
        [] if unguarded > 0 => Some(format!(
            "The program may have freed {} during the heap walk, so memlive does not know whether that memory is in \
             use.{walk}",
            counted(unguarded, "block")
        )),
        // What is unknown then is not malloc's.
        [] => None,
        // Why comes after its name, and is long.
        [part] => {
            let name = part.split(": ").next().unwrap_or(part);
            Some(format!("The heap walk left out {name} (see Help).{walk}"))
        }
        parts => Some(format!("The heap walk left out {} parts of the heap (see Help).{walk}", parts.len())),
    }
}

/// In place of what a heap walk tells, why there is none, and how to get one.
fn without_a_walk(app: &App, arenas: &Arenas) -> String {
    const UNKNOWN: &str = "memlive does not know the free chunks of each arena, nor malloc's settings.";
    if app.core.is_some() {
        return String::new();
    }
    if can_walk(app) {
        let whole = if app.walk_whole { " If the heap is too large for that, press A to read all of it." } else { "" };
        return format!(
            "Press W to walk the heap. memlive then stops the program for 1 second at most, and reads malloc's own \
             records. They say where the free chunks of each arena are, and how malloc is set.{whole}"
        );
    }
    if !arenas.chunks {
        return "memlive can only read the records of glibc's malloc. It knows no arenas or free chunks of another \
                allocator."
            .into();
    }
    if is_filtered(app) {
        return format!("The recording has no heap walks, because it leaves blocks out. {UNKNOWN}");
    }
    if app.replay || !app.following() {
        return format!("There was no heap walk before this moment. {UNKNOWN}");
    }
    if app.view().exited().is_some() {
        return format!("The program has ended, and there was no heap walk. {UNKNOWN}");
    }
    format!(
        "memlive cannot walk the heap in this session. That needs a 64-bit program that uses glibc, and root or \
         `memlive run`. {UNKNOWN}"
    )
}

/// Whether memlive knows how much is free. Nothing is known to be free where all
/// that is not in use may be in use.
fn knows_free(ram: &InRam) -> bool {
    ram.free > 0 || ram.unknown == 0
}

/// The name of an arena in the table. `walked` is what the latest walk read of
/// it.
fn name_of(id: ArenaId, walked: Option<&WalkedArena>) -> String {
    match (id, walked) {
        (ArenaId::Main, Some(arena)) if arena.heaps.len() > 1 => format!("main, {} parts", arena.heaps.len()),
        (ArenaId::Main, _) => "main ([heap])".into(),
        (ArenaId::At(base), _) => format!("{base:#x}"),
        (ArenaId::OnTheirOwn, _) => "mapped separately".into(),
    }
}

/// The name of memory of another allocator than glibc's, which has no arenas that
/// memlive knows of.
fn name_of_others(id: ArenaId) -> String {
    match id {
        ArenaId::Main => "[heap]".into(),
        ArenaId::At(base) => format!("{base:#x}"),
        ArenaId::OnTheirOwn => "mapped memory".into(),
    }
}

/// A column, and what it says of each arena, or `None` for what is not known: the
/// table then has a "?".
type Told = (Column, Vec<Option<String>>);

/// What a column says of the blocks mapped on their own, if it is about arenas.
const NO_ARENA: &str = "-";

/// Draws the table of the arenas, and returns the row selected.
fn draw_arenas(f: &mut Frame, area: Rect, app: &mut App, arenas: &Arenas, told: Vec<Told>) -> usize {
    let ids: Vec<ArenaId> = arenas.rows.iter().map(|arena| arena.id).collect();
    let was = app.heap.selected;
    let selected = app.heap.chosen.row_now(was, |chosen| ids.iter().position(|id| id == chosen));
    let selected = selected.min(ids.len().saturating_sub(1));
    if arenas.rows.is_empty() {
        app.heap.chosen = Default::default();
        return selected;
    }
    let rows = (0..arenas.rows.len()).map(|i| {
        let cells = told.iter().map(|(_, cells)| Line::from(cells[i].clone().unwrap_or_else(|| "?".into())));
        ListRow { cells: cells.collect(), style: Style::new() }
    });
    let rows = rows.collect();
    let count = arenas.rows.iter().filter(|arena| !arena.standalone()).count();
    let often = app.arenas_counted_every().map(|every| format!(" · counted every {} s", every.as_secs_f64().ceil()));
    let often = often.unwrap_or_default();
    let title = match arenas.chunks {
        true => format!(" arenas: {count}{often} · ↑ ↓: choose one · Enter: show it on the map "),
        false => format!(" memory of the allocator{often} · ↑ ↓: choose · Enter: show it on the map "),
    };
    let columns = told.into_iter().map(|(column, _)| column).collect();
    let listing = Listing { title, list: Some(List::Arenas), columns, rows, selected: Some(selected) };
    let places = draw_listing(f, area, app, listing);
    app.heap.chosen.note(was, selected, places.first, places.drawn(&ids).to_vec());
    app.heap.selected = selected;
    selected
}

/// The columns of the arenas' table, but for those that say nothing of any arena:
/// the text above the table says why. The first ones have room at 80 columns.
fn columns(app: &App, arenas: &Arenas, narrow: bool) -> Vec<Told> {
    let known = knows_blocks(app, arenas);
    let report = malloc_report(app.view());
    let none = || Some(NO_ARENA.to_string());
    let told = |rank: u8, title: &'static str, width: u16, cell: &dyn Fn(&ArenaRow) -> Option<String>| {
        (Column::new(rank, title, width, width), arenas.rows.iter().map(cell).collect())
    };
    // Each with what it needs to be known.
    let of_blocks = |row: &ArenaRow| known && (row.figures.used.blocks > 0 || !row.figures.partly_unknown);
    let of_free = |row: &ArenaRow, of: u64| (known && arenas.chunks && !row.figures.partly_unknown).then(|| size(of));
    let ram = |row: &ArenaRow| row.figures.in_ram.filter(|_| app.core.is_none());
    let walked = |row: &ArenaRow| report.zip(row.walked).map(|(report, i)| &report.arenas[i]);
    let users = |row: &ArenaRow| {
        row.threads.as_deref().map(|threads| match threads {
            [] => "no thread".to_string(),
            [tid] => thread_label(app, *tid),
            _ => format!("{} threads", threads.len()),
        })
    };
    let (threads, users): (Column, Vec<_>) = told(3, "used by", if narrow { 16 } else { 23 }, &users);
    // Not known of an arena, it is no question.
    let users = match users.iter().any(Option::is_some) {
        true => users.into_iter().map(|user| user.or(Some(String::new()))).collect(),
        false => users,
    };
    let any_unknown = known && arenas.rows.iter().any(|row| ram(row).is_some_and(|ram| ram.unknown > 0));
    let mut columns = vec![
        told(0, if arenas.chunks { "arena" } else { "memory" }, 17, &|row| {
            Some(if arenas.chunks { name_of(row.id, walked(row)) } else { name_of_others(row.id) })
        }),
        (threads.marked(), users),
        told(1, "from system", 12, &|row| Some(size(row.figures.used.usable))),
        told(1, "in use", 8, &|row| of_blocks(row).then(|| size(row.figures.used.live))),
        told(5, "blocks", 8, &|row| of_blocks(row).then(|| count_text(row.figures.used.blocks, 8))),
        told(1, "free in RAM", 12, &|row| {
            ram(row).filter(|ram| known && arenas.chunks && knows_free(ram)).map(|ram| size(ram.free))
        }),
        told(2, "unknown", 8, &|row| ram(row).filter(|_| any_unknown).map(|ram| size(ram.unknown))),
        told(4, "trim", 8, &|row| if row.standalone() { none() } else { row.figures.trim.map(size) }),
        told(6, "in RAM", 8, &|row| ram(row).map(|ram| size(ram.total()))),
        // A core file does not say what was in RAM: there, it is what counts.
        told(if app.core.is_some() { 1 } else { 9 }, "free", 8, &|row| of_free(row, row.figures.used.free)),
        told(8, "overhead", 9, &|row| of_free(row, row.figures.used.overhead())),
        told(7, "frag", 5, &|row| match row.standalone() {
            true => none(),
            false => of_free(row, 0).map(|_| format!("{:.0}%", 100.0 * row.figures.fragmentation())),
        }),
        told(10, "largest free", 13, &|row| match row.standalone() {
            true => none(),
            false => of_free(row, row.figures.used.largest_free),
        }),
        told(11, "peak", 8, &|row| if row.standalone() { none() } else { walked(row).map(|a| size(a.max_system_mem)) }),
    ];
    columns.retain(|(_, cells)| cells.iter().flatten().any(|cell| cell != NO_ARENA));
    columns
}

/// Free chunks that are in one place.
struct FreeChunks {
    place: String,
    /// They are in the cache of a thread. It keeps what the thread freed, also
    /// chunks of other arenas.
    cached: bool,
    count: u64,
    /// `None` if malloc's record of it is damaged.
    bytes: Option<u64>,
    /// Their sizes: from the smallest to the largest, or each with how many
    /// there are.
    sizes: Vec<String>,
}

/// "48B", or "1.0K–1.5K" if they are not all of one size.
fn sizes_of(bin: &BinTally) -> String {
    if bin.min == bin.max { size(bin.min) } else { format!("{}–{}", size(bin.min), size(bin.max)) }
}

/// The name of an arena's bin: which chunks it holds.
fn bin_name(index: u16) -> String {
    let (low, high) = mlv_core::walk::bin_sizes(index);
    match index {
        1 => "unsorted bin".to_string(),
        2..=63 => format!("bin of {} chunks", size(low)),
        _ if high == u64::MAX => format!("bin of chunks from {}", size(low)),
        // Exact while the sizes are short enough to tell bins apart.
        _ if high <= 10 << 10 => format!("bin of {low}–{}B chunks", high - 16),
        _ => format!("bin of {}–{} chunks", size(low), size(high - 16)),
    }
}

/// The caches of the threads that use `arena`. One whose thread the walk could not
/// tell belongs to the arena that holds its records.
fn caches_of<'a>(report: &'a MallocReport, arena: &'a WalkedArena) -> impl Iterator<Item = &'a WalkedCache> {
    let holds = |arena: &WalkedArena, at: u64| arena.heaps.iter().any(|&(start, end)| (start..end).contains(&at));
    let user = |cache: &WalkedCache| report.arenas.iter().find(|a| a.threads.contains(&cache.tid));
    let of = move |cache: &WalkedCache| user(cache).or_else(|| report.arenas.iter().find(|a| holds(a, cache.addr)));
    report.caches.iter().filter(move |cache| of(cache).is_some_and(|a| std::ptr::eq(a, arena)))
}

/// Where the free chunks of `arena` and of its threads are: what is damaged, and
/// then the most first.
fn free_chunks(app: &App, report: &MallocReport, arena: &WalkedArena) -> Vec<FreeChunks> {
    let mut all = Vec::new();
    if arena.top_size > 0 {
        // A block that runs past its end can write over this size. malloc checks it
        // in the same way ("corrupted top size").
        let bytes = Some(arena.top_size).filter(|&bytes| bytes <= arena.system_mem);
        let sizes = vec![bytes.map_or("its size is damaged".into(), size)];
        all.push(FreeChunks { place: "end of the arena (top)".into(), cached: false, count: 1, bytes, sizes });
    }
    let bin = |place, bin: &BinTally| FreeChunks {
        place,
        cached: false,
        count: bin.count.into(),
        bytes: Some(bin.bytes),
        sizes: vec![sizes_of(bin)],
    };
    all.extend(arena.bins.iter().map(|t| bin(bin_name(t.index), t)));
    all.extend(arena.fast.iter().map(|t| bin(format!("fast bin of {} chunks", size((t.index as u64 + 2) * 16)), t)));
    all.extend(caches_of(report, arena).filter(|cache| !cache.bins.is_empty()).map(|cache| FreeChunks {
        place: match cache.tid {
            0 => "cache of a thread".into(),
            tid => format!("cache of {}", thread_label(app, tid)),
        },
        cached: true,
        count: cache.bins.iter().map(|t| u64::from(t.count)).sum(),
        bytes: Some(cache.bins.iter().map(|t| t.bytes).sum()),
        sizes: cache.bins.iter().map(|t| format!("{}×{}", size(t.max), t.count)).collect(),
    }));
    all.sort_by_key(|chunks| (chunks.bytes.is_some(), std::cmp::Reverse(chunks.bytes)));
    all
}

/// The first of `items` that fit in `width` columns, with spaces between
/// them, and an ellipsis if there are more: one cut short, 48B×16, would
/// read as 48B×1.
fn whole_items(items: &[String], width: usize) -> String {
    let mut text = items.join(" ");
    let mut kept = items.len();
    while text.chars().count() > width && kept > 0 {
        kept -= 1;
        text = format!("{} …", items[..kept].join(" "));
    }
    text
}

/// A bar of `share` (0 to 1) in `width` cells, in eighths.
fn share_bar(share: f64, width: usize) -> String {
    const PARTS: [&str; 8] = ["", "▏", "▎", "▍", "▌", "▋", "▊", "▉"];
    let eighths = (share.clamp(0.0, 1.0) * width as f64 * 8.0).round() as usize;
    let mut s = "█".repeat(eighths / 8);
    s.push_str(PARTS[eighths % 8]);
    s
}

/// Draws where the free chunks of the arena `row` were at the latest heap walk.
fn draw_free_chunks(f: &mut Frame, area: Rect, app: &App, report: &MallocReport, row: &ArenaRow) {
    let what = match row.id {
        ArenaId::Main => "the main arena".into(),
        ArenaId::At(base) => format!("the arena at {base:#x}"),
        ArenaId::OnTheirOwn => "the blocks mapped separately".into(),
    };
    let when = match app.core {
        Some(_) => format!(" · glibc {}", report.glibc),
        None => format!(
            " · heap walk at {} · program stopped for {:.1} ms{}",
            walked_at(app, report),
            report.stopped_ns as f64 / 1e6,
            if can_walk(app) { " · W: walk again" } else { "" }
        ),
    };
    let arena = row.walked.and_then(|i| report.arenas.get(i)).filter(|arena| !left_out(arena));
    let why = match arena {
        Some(_) => None,
        None if row.standalone() => Some(
            "There are none. malloc mapped each of these blocks on its own, and gives the memory back to the system as \
             soon as the program frees the block."
                .to_string(),
        ),
        None => {
            let why = match (row.walked, &app.core) {
                (Some(_), Some(_)) => "memlive does not know them, because it could not read this arena (see Help).",
                (Some(_), None) => "memlive does not know them, because the heap walk left this arena out (see Help).",
                (None, Some(_)) => "memlive does not know them, because it did not find this arena in malloc's records.",
                (None, None) => {
                    "memlive does not know them. The heap walk did not find this arena in malloc's records. malloc may \
                     have made it later."
                }
            };
            Some(format!("{why}{}", if can_walk(app) { " Press W to walk the heap again." } else { "" }))
        }
    };
    if let Some(why) = why {
        let block = table_block(format!(" free chunks of {what}{when} "), area.width);
        let text = indented(vec![Line::raw(format!(" {why}"))], area.width.saturating_sub(2));
        return f.render_widget(Paragraph::new(text).block(block), area);
    }
    const PLACE: u16 = 27;
    const COUNT: u16 = 7;
    const BYTES: u16 = 8;
    const SHARE: u16 = 12;
    let chunks = arena.map(|arena| free_chunks(app, report, arena)).unwrap_or_default();
    let sum = |cached: bool| chunks.iter().filter(|c| c.cached == cached).filter_map(|c| c.bytes).sum::<u64>();
    let (own, cached) = (sum(false), sum(true));
    let room = area.width.saturating_sub(2 + PLACE + COUNT + BYTES + SHARE + 4);
    let rows = chunks.into_iter().map(|c| {
        let share = share_bar(c.bytes.unwrap_or(0) as f64 / (own + cached).max(1) as f64, SHARE.into());
        let cells = vec![
            Line::from(c.place),
            Line::from(count_text(c.count, COUNT.into())),
            Line::from(c.bytes.map_or("?".into(), size)),
            Line::from(Span::styled(share, Style::new().fg(Color::Indexed(110)))),
            Line::from(whole_items(&c.sizes, room.into())),
        ];
        ListRow { cells, style: Style::new() }
    });
    let columns = vec![
        Column::new(0, "free chunks in", PLACE, PLACE).marked(),
        Column::new(1, "chunks", COUNT, COUNT),
        Column::new(0, "bytes", BYTES, BYTES),
        Column::new(3, "share", SHARE, SHARE),
        Column::rest(2, "sizes", 11),
    ];
    // Of an arena that the walk did not read to its end, there can be more.
    let whole = arena.is_some_and(|arena| arena.trim_known) || report.skipped.is_empty();
    let own = match (whole, own) {
        (true, _) => Some(size(own)),
        (false, 0) => None,
        (false, _) => Some(format!("at least {}", size(own))),
    };
    let cached = (cached > 0).then(|| format!("{} in caches", size(cached)));
    let sums: Vec<String> = own.into_iter().chain(cached).collect();
    let sums = if sums.is_empty() { String::new() } else { format!(" · {}", sums.join(", and ")) };
    let title = format!(" free chunks of {what}{sums}{when} ");
    draw_listing(f, area, app, Listing { title, list: None, columns, rows: rows.collect(), selected: None });
}

/// malloc's settings, the ones that decide most first.
fn settings(report: &MallocReport, width: u16) -> Vec<Line<'static>> {
    let part = |rank: u8, text: String| (rank, vec![Span::raw(text)]);
    let mapped = |n: u64, bytes| format!("mapped separately: {}, {}", counted(n, "block"), size(bytes));
    let glibc = format!("glibc {}", report.glibc);
    let Some(p) = &report.params else {
        let unknown = " memlive did not find malloc's settings (mp_) in this program, so its thresholds are not known.";
        let mut lines = indented(vec![Line::raw(unknown)], width);
        let known = vec![part(0, mapped(report.mapped, report.mapped_bytes)), part(1, glibc)];
        lines.extend(joined(" ", known, width.into()));
        return lines;
    };
    let threshold = size(p.mmap_threshold);
    let arenas = format!("arenas: {}", report.arenas.len());
    // Without a limit of the program's, glibc goes by the processor cores, and 2.44 has a
    // new rule. A static program with one of the last two does not say which it is.
    let of = |version| report.glibc.contains(version);
    let (arenas, limit) = match p.arena_max {
        0 if of("2.44") && of("2.43") => (arenas, None),
        0 if of("2.44") => (arenas, Some(format!("limit {}, or 1 per core if that is more", p.arena_test))),
        0 => (format!("{arenas} of up to 8 per core"), None),
        n => (format!("{arenas} of up to {n}"), None),
    };
    let lines = [
        vec![
            part(
                0,
                match p.dynamic_threshold {
                    true => format!("mmap threshold {threshold}, can grow to {}", size(MOST_THRESHOLD)),
                    false => format!("mmap threshold {threshold}, set by the program"),
                },
            ),
            part(1, format!("trim threshold {}", size(p.trim_threshold))),
            part(2, format!("top pad {}", size(p.top_pad))),
        ],
        [
            vec![part(0, arenas)],
            limit.map(|limit| part(3, limit)).into_iter().collect(),
            vec![
                part(1, format!("thread caches: {} chunks each of {} sizes", p.tcache_count, p.tcache_bins)),
                part(2, format!("up to {}", size(p.tcache_max_bytes))),
            ],
        ]
        .concat(),
        vec![
            part(0, mapped(p.mapped.into(), p.mapped_bytes)),
            part(1, format!("peak {}, {}", p.mapped_peak, size(p.mapped_bytes_peak))),
            part(2, format!("limit {}", p.mapped_limit)),
            part(3, glibc),
        ],
    ];
    lines.into_iter().filter_map(|parts| joined(" ", parts, width.into())).collect()
}

/// What the columns of the arenas' table mean, and after a walk the words below it.
fn notes(app: &App, told: &[Told], whose: &str, walked: bool) -> Vec<Line<'static>> {
    let (in_ram_or_not, until) = match app.core {
        Some(_) => ("", ""),
        None => (", in RAM or not", " until the heap walk"),
    };
    let columns = [
        ("from system", format!("memory that {whose} got with brk or mmap")),
        ("in use", "the blocks that the program has not freed, in the size it asked for".into()),
        ("free in RAM", format!("memory that {whose} could give out again, and that still takes up RAM")),
        ("free", format!("all that {whose} could give out again{in_ram_or_not}")),
        ("unknown", "memory in RAM that may be in use or free".into()),
        ("trim", "how much malloc_trim(0) would have given back to the system at the heap walk".into()),
        ("peak", format!("the most that the arena had from the system{until}")),
        ("overhead", "what malloc adds to the blocks, and its own records".into()),
        ("frag", "how much of the free memory is outside its longest piece (0% = it is all in one piece)".into()),
    ];
    let columns = columns.into_iter().filter(|(title, _)| told.iter().any(|(column, _)| column.title == *title));
    let columns: Vec<String> = columns.map(|(title, meaning)| format!("{title}: {meaning}")).collect();
    let mut notes: Vec<String> = columns.chunks(2).map(|two| format!(" {}", two.join(" · "))).collect();
    if walked {
        notes.extend([
            " bins: malloc's lists of free chunks, sorted by size · unsorted bin: chunks that were freed lately".into(),
            " cache: chunks that a thread freed, from any arena, and can use again without a lock".into(),
            " end of the arena (top): malloc cuts new chunks from it if no other free chunk fits".into(),
            " mmap threshold: malloc maps larger blocks separately, and gives them back as soon as they are freed"
                .into(),
            " trim threshold: once more than this is free at the end of an arena, malloc gives it back · top pad: how \
             much more than it needs malloc asks the system for"
                .into(),
        ]);
    }
    notes.into_iter().map(|note| Line::styled(note, dim())).collect()
}
