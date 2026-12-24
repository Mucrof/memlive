//! What `memlive show` prints: a line that says which process it is, the map as
//! the interface opens on it, what its colors stand for, and a few figures in
//! words. The map gets the most room. The rest stands beside it where that
//! costs the map no cells, and under it otherwise.
//!
//! # How high the map is
//!
//! Nobody can scroll in it, and nothing of it may be missing. Finer cells show more of
//! the memory, and take more rows. [`fit`] weighs the two: the text under the map gives
//! up some of its rows for much finer cells, and the picture fits the terminal, if the
//! map can be that low and still show something. Programs keep their mappings in a few
//! places far apart, and each takes a row of squares. On a low terminal, or with larger
//! squares, these are more rows than there are. The terminal scrolls then.
//!
//! # Without color
//!
//! In color, a cell is a bar, whose color, shade and height say what the memory is,
//! how much of it is in RAM and how much of the cell is mapped. Without color, two
//! letters say the same (see [`letters`]). They fill the square, whatever its size.

use std::rc::Rc;
use std::time::Duration;

use mlv_core::VmaKind;
use mlv_core::cells::summarize_row;
use mlv_core::layout::{Layout, Line as GridLine};
use mlv_core::text::printable;
use mlv_core::units::{counted, format_size};
use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Style, Stylize};
use ratatui::text::{Line, Span};

use crate::app::{App, FIT_MIN_BYTES_PER_CELL, screen_rows};
use crate::elevated::variable;
use crate::legend::swatch;
use crate::paint::{FillLevel, Look, Painter, Seen, residency_shown};
use crate::palette::{Hue, InRam, ShadeSet, kind_rgb, to_color};
use crate::share::print::{Colors, lines};
use crate::share::screen::off_screen;
use crate::squares::SquareSize;
use crate::ui::fit::{drop_until, flowed};
use crate::ui::map::{OUTLINE_GRAY, draw_grid, gutter_and_columns};
use crate::ui::{dim, put, scrub};

/// The rows of the terminal that the picture leaves free: for the command above
/// it and the prompt under it, or for what `watch` writes above it.
const SPARED: u16 = 2;

/// For a smaller terminal, the picture is as large as for one of this size.
const SMALLEST: (u16, u16) = (40, 12);

/// The columns beside the map: a gap, and the text.
const GAP: u16 = 3;
const SIDE: u16 = 40;

/// The largest cell: eight of them, the shortest row, hold the 256 TiB that programs
/// usually have for their mappings at most. Some strew them over all of it. The
/// interface has the user scroll such a map, and its cells stay smaller.
const LARGEST_CELL: u64 = 1 << 45;

/// More rows than any map takes with cells that large.
const HIGHEST: u16 = 8192;

/// The space between a figure and its unit, at which no row ends. It is printed as any
/// other, for `grep` to find.
const BOUND: &str = "\u{a0}";

/// What the model of a process's memory does not say of it.
#[derive(Clone, Debug, Default)]
pub struct Facts {
    /// How long the process has been running, if known.
    pub runs_for: Option<Duration>,
    /// Its memory in RAM as the kernel counts it, where the pages known do not add
    /// up to that.
    pub in_ram: Option<u64>,
    /// The most it ever had in RAM, if known.
    pub peak: Option<u64>,
    /// Why memlive could not find out of all of its memory whether it is in RAM, if
    /// so.
    pub unknown: Option<String>,
}

/// Whether the user wants no color from any program (`NO_COLOR`, see no-color.org),
/// or the terminal has none.
pub fn color_unwanted() -> bool {
    variable("NO_COLOR").is_some_and(|value| !value.is_empty()) || variable("TERM").is_some_and(|term| term == "dumb")
}

/// Draws the squares as large as the user wants them (`MEMLIVE_CELL_SCALE`). An error,
/// as a sentence, if the variable names no size: they have the normal one then.
pub fn start_size(app: &mut App) -> Result<(), String> {
    app.grid.size = SquareSize::at_start()?;
    Ok(())
}

/// The picture of `app`'s process for a terminal of `size`, columns and rows, as
/// lines to print, in `colors` or with letters in their place. It is as wide as the
/// terminal at most, and as high as its rows but two if the map can be that low.
pub fn show(app: &mut App, facts: &Facts, size: (u16, u16), colors: Option<Colors>) -> String {
    lines(&picture(app, facts, size, colors.is_some()), colors)
}

fn picture(app: &mut App, facts: &Facts, size: (u16, u16), color: bool) -> Buffer {
    let (width, height) = (size.0.max(SMALLEST.0), size.1.max(SMALLEST.1) - SPARED);
    let head = head(app, facts, width);
    let below = Below::new(app, facts, (width, height - 2), color);
    // Under the first line, and an empty one if there is a row for it.
    let top = if below.height() <= height - 2 { 2 } else { 1 };
    let mut out = Buffer::empty(Rect::new(0, 0, width, top + below.height()));
    out.set_line(0, 0, &head, width);
    for at in below.map.area.positions() {
        out[(at.x, top + at.y)] = below.map[at].clone();
    }
    let (x, y) = if below.beside { (below.map.area.width + GAP, top) } else { (0, top + below.map.area.height) };
    for (line, y) in below.text.iter().zip(y..) {
        out.set_line(x, y, line, width - x);
    }
    for cell in &mut out.content {
        if cell.symbol() == BOUND {
            cell.set_symbol(" ");
        }
    }
    scrub(&mut out);
    out
}

/// What comes below the first line: the map, and the text beside or under it.
struct Below {
    map: Buffer,
    text: Vec<Line<'static>>,
    beside: bool,
}

impl Below {
    /// Both in `room`, columns and rows, or on one row more, if that is enough.
    fn new(app: &mut App, facts: &Facts, room: (u16, u16), color: bool) -> Below {
        let (width, rows) = room;
        // The addresses of the map are shorter where that leaves room for the text.
        let (all, narrower) =
            (gutter_and_columns(app, width), gutter_and_columns(app, width.saturating_sub(GAP + SIDE)));
        let beside = narrower.1 == all.1;
        let (gutter, columns) = if beside { narrower } else { all };
        let map_width = gutter + columns;
        let width = if beside { width - map_width - GAP } else { width };
        let kinds = Kind::all(app);
        // What the map shows decides what the text under it explains, and the rows that
        // the text takes decide how much the map can show.
        let (mut whole, mut least) = (0, 0);
        loop {
            // If need be, the map takes the empty row above it.
            let (enough, most) = (rows.saturating_sub(whole), (rows + 1).saturating_sub(least));
            let (map, seen) = map(app, map_width, enough, most, color);
            let outline = to_color(OUTLINE_GRAY, app.truecolor);
            let outlined = map.content.iter().any(|cell| cell.fg == outline || cell.bg == outline);
            let text = Text { app, facts, kinds: &kinds, seen: &seen, outlined, color, width, beside };
            if beside {
                return Below { text: text.lines(rows.max(map.area.height)), map, beside };
            }
            let least_now = text.least();
            let whole_now = least_now.max(text.lines(rows / 2).len() as u16);
            if whole_now <= whole && least_now <= least {
                // The text gives way as long as that keeps the map in sight.
                let left = rows.checked_sub(map.area.height);
                let text = text.lines(left.map_or(whole, |left| left.max(least_now)));
                return Below { map, text, beside };
            }
            (whole, least) = (whole.max(whole_now), least.max(least_now));
        }
    }

    fn height(&self) -> u16 {
        let (map, text) = (self.map.area.height, self.text.len() as u16);
        if self.beside { map.max(text) } else { map + text }
    }
}

/// The first line: the program with its arguments, as much of them as there is
/// room for, and its main figures.
fn head(app: &App, facts: &Facts, width: u16) -> Line<'static> {
    let in_ram = format!("{} in RAM", size(in_ram(app, facts)));
    let mut figures = vec![(1, format!("pid {}", app.target.pid)), (0, in_ram)];
    figures.extend(facts.runs_for.map(|time| (2, runs_for(time))));
    let command = if app.target.cmdline.is_empty() { &app.target.name } else { &app.target.cmdline };
    let command = printable(command);
    let (program, arguments) = command.split_once(' ').unwrap_or((&command, ""));
    // Its directories say less than its arguments.
    let program = program.rsplit('/').next().filter(|name| !name.is_empty()).unwrap_or(program);
    let width = usize::from(width);
    // The name of a program is seldom longer.
    let named = Span::raw(program).width().min(20);
    let wide = |figures: &[(u8, String)]| figures.iter().map(|(_, text)| 3 + Span::raw(text).width()).sum::<usize>();
    drop_until(&mut figures, |figures| named + wide(figures) <= width);
    let room = width.saturating_sub(wide(&figures));
    let mut line = Line::from(cut(program, room).bold());
    if !arguments.is_empty() && line.width() + 2 < room {
        let arguments = cut(arguments, room - line.width() - 1);
        line.extend([Span::raw(" "), Span::raw(arguments)]);
    }
    for (_, figure) in figures {
        line.push_span(Span::styled(" · ", dim()));
        line.extend(told(&figure));
    }
    line
}

/// What the process has in RAM.
fn in_ram(app: &App, facts: &Facts) -> u64 {
    let known = || app.view().vmas().map(|vma| app.view().residency().resident_bytes(vma.start, vma.end)).sum();
    facts.in_ram.unwrap_or_else(known)
}

/// `text` in `width` columns, with an ellipsis at its end if it is cut.
fn cut(text: &str, width: usize) -> String {
    let wide = |text: &str| Span::raw(text).width();
    if wide(text) <= width {
        return text.to_string();
    }
    let ends = text.char_indices().map(|(at, _)| at);
    let end = ends.take_while(|&end| wide(&text[..end]) < width).last().unwrap_or(0);
    format!("{}…", &text[..end])
}

/// How long a process has been running, in the two largest units of `time`.
fn runs_for(time: Duration) -> String {
    let seconds = time.as_secs();
    let (large, small) = match seconds {
        0 => return "just started".into(),
        1..60 => return format!("running for {seconds} s"),
        60..3600 => (format!("{} min", seconds / 60), format!("{} s", seconds % 60)),
        3600..86400 => (format!("{} h", seconds / 3600), format!("{} min", seconds / 60 % 60)),
        _ => (counted(seconds / 86400, "day"), format!("{} h", seconds / 3600 % 24)),
    };
    if small.starts_with("0 ") { format!("running for {large}") } else { format!("running for {large} {small}") }
}

/// `bytes` in a sentence.
fn size(bytes: u64) -> String {
    format_size(bytes).replace(' ', BOUND)
}

/// `text` with its figures standing out.
fn told(text: &str) -> Vec<Span<'static>> {
    let style = |word: &str| if word.starts_with(|c: char| c.is_ascii_digit()) { Style::new() } else { dim() };
    text.split_inclusive(' ').map(|word| Span::styled(word.to_string(), style(word))).collect()
}

/// The map in `width` columns, and what is seen on it. With `enough` rows for it, all of
/// the text has room under it, and the terminal has `most` rows for it (see [`fit`]).
fn map(app: &mut App, width: u16, enough: u16, most: u16, color: bool) -> (Buffer, Seen) {
    // The ruler takes a row.
    let high = 1 + fit(app, width, enough.saturating_sub(1), most.saturating_sub(1));
    // Among letters, the outlines of mappings would be characters without a meaning.
    app.grid.borders = color;
    let mut seen = Seen::default();
    // The interface draws it inside a border, which stays behind.
    let mut drawn = off_screen((width + 2, high + 2), |f| seen = draw_grid(f, f.area(), app));
    if !color {
        write_letters(app, &mut drawn);
    }
    let mut map = Buffer::empty(Rect::new(0, 0, width, high));
    for at in map.area.positions() {
        map[at] = drawn[(at.x + 1, at.y + 1)].clone();
    }
    (map, seen)
}

/// Chooses how much memory a cell stands for, and tells how many rows all lines of the
/// map take then.
///
/// The finer the cells, the more there is to see, and the more rows the map takes. So
/// each granularity has a price, in rows, and the lowest wins: a row of squares each
/// time that the cells get twice as large, a row for each one above `enough`, which the
/// text gives up, and four for each one above `most`, which the terminal does not have.
fn fit(app: &mut App, width: u16, enough: u16, most: u16) -> u16 {
    let (_, columns) = gutter_and_columns(app, width);
    (app.grid.printed, app.grid.fit, app.grid.room) = (true, false, Some((columns, most)));
    let size = app.grid.squares();
    app.grid.columns = (columns / size.columns()).into();
    let price = |power: u32, high: u16| {
        let (given_up, above) = (high.min(most).saturating_sub(enough), high.saturating_sub(most));
        power * u32::from(size.rows()) + u32::from(given_up) + 4 * u32::from(above)
    };
    let mut best = (u32::MAX, LARGEST_CELL, HIGHEST);
    for power in (FIT_MIN_BYTES_PER_CELL.ilog2()..=LARGEST_CELL.ilog2()).rev() {
        let bytes = 1 << power;
        let Some(high) = height(&with_cells_of(app, bytes), size, HIGHEST) else { break };
        let price = price(power, high);
        if price < best.0 {
            best = (price, bytes, high);
        }
    }
    app.grid.bytes_per_cell = best.1;
    best.2
}

/// Lets a cell stand for `bytes`. How the map is laid out then.
fn with_cells_of(app: &mut App, bytes: u64) -> Rc<Layout> {
    app.grid.bytes_per_cell = bytes;
    app.layout()
}

/// The rows of the terminal that all lines of `layout` take, if they are `most` at most.
fn height(layout: &Layout, size: SquareSize, most: u16) -> Option<u16> {
    let rows = screen_rows(layout, 0, most.into(), size);
    let (lines, high) = rows.last().map_or((0, 0), |last| (last.second.unwrap_or(last.first) + 1, last.y + last.rows));
    (lines == layout.total_lines()).then_some(high as u16)
}

/// Puts letters where the map was just drawn into `buf`, in place of its squares.
fn write_letters(app: &App, buf: &mut Buffer) {
    let Some(hits) = &app.grid_hits else { return };
    let (geom, large) = (hits.geom, app.grid.squares().is_large());
    let mut painter = Painter::new(app);
    let (mut cells, mut summarized) = (Vec::new(), None);
    for (line, y) in hits.rows.iter().zip(hits.y..) {
        let Some(GridLine::Row { base, sub }) = *line else { continue };
        if summarized != Some(base) {
            summarize_row(app.view(), base, geom, |v| painter.class_of(v), |v| painter.is_allocator(v), &mut cells);
            summarized = Some(base);
        }
        for column in 0..geom.columns {
            let index = geom.index_at(column, sub);
            let cell = &cells[index as usize];
            let Some(look) = painter.look(base + index * geom.bytes_per_cell, cell) else { continue };
            let letters = letters(&look);
            for at in 0..hits.cell_w {
                // A larger square has a gap at its right, as in color.
                let letter = if large && at + 1 == hits.cell_w { ' ' } else { letters[usize::from(at % 2)] };
                let x = hits.x + column as u16 * hits.cell_w + at;
                put(buf, x, y, letter.encode_utf8(&mut [0; 4]), Style::new());
            }
        }
    }
}

/// What stands for a cell without color. The letter is that of the kind of
/// memory: two capitals if all of the cell is in RAM, one if some of it is, none
/// if nothing is. A dot in place of the second says that less than half of the
/// cell is mapped.
fn letters(look: &Look) -> [char; 2] {
    if look.unscanned() {
        return ['?', '?'];
    }
    let Hue::Kind(kind) = look.hue else { return ['#', '#'] };
    let [first, second] = letters_of(kind, look.in_ram.unwrap_or(InRam::All));
    let low = look.fill.is_some_and(|fill| fill.level() <= FillLevel::Less);
    [first, if low { '·' } else { second }]
}

fn letters_of(kind: VmaKind, in_ram: InRam) -> [char; 2] {
    let letter = letter(kind);
    let small = letter.to_ascii_lowercase();
    match in_ram {
        InRam::All => [letter, letter],
        InRam::Some => [letter, small],
        InRam::None | InRam::Unscanned => [small, small],
    }
}

fn letter(kind: VmaKind) -> char {
    match kind {
        VmaKind::Code => 'C',
        VmaKind::ReadOnly => 'R',
        VmaKind::Data => 'D',
        VmaKind::Heap => 'H',
        VmaKind::Stack => 'S',
        VmaKind::Anon => 'A',
        VmaKind::Shared => 'E',
        VmaKind::Jit => 'J',
        VmaKind::Guard => 'G',
        VmaKind::Kernel => 'K',
        VmaKind::Malloc => 'M',
    }
}

/// A kind of memory that the process has.
#[derive(Clone, Copy, Debug)]
struct Kind {
    kind: VmaKind,
    mapped: u64,
    in_ram: u64,
}

impl Kind {
    /// All that it has, in the palette's order.
    fn all(app: &App) -> Vec<Kind> {
        let view = app.view();
        let arenas = view.arenas();
        let mut kinds = VmaKind::ALL.map(|kind| Kind { kind, mapped: 0, in_ram: 0 });
        for vma in view.vmas() {
            let kind = &mut kinds[arenas.kind_of(vma) as usize];
            kind.mapped += vma.len();
            kind.in_ram += view.residency().resident_bytes(vma.start, vma.end);
        }
        kinds.into_iter().filter(|kind| kind.mapped > 0).collect()
    }
}

/// What the map's colors stand for, and the figures in words.
struct Text<'a> {
    app: &'a App,
    facts: &'a Facts,
    kinds: &'a [Kind],
    seen: &'a Seen,
    /// The map has lines between mappings, which it draws only between larger squares.
    outlined: bool,
    color: bool,
    width: u16,
    /// Beside the map rather than under it.
    beside: bool,
}

impl Text<'_> {
    /// The text on `most` rows if that is enough for what cannot be left out.
    fn lines(&self, most: u16) -> Vec<Line<'static>> {
        let (entries, shades) = (self.entries(), self.shades());
        let words = self.words(usize::from(most).saturating_sub(1 + entries.len() + shades.len()));
        let empty_if = |wanted: bool| (3, Vec::from_iter(wanted.then(Line::default)));
        // Each part with its rank: the highest is left out first, and of several the last.
        let mut parts = vec![
            empty_if(!self.beside),
            (1, vec![self.heading()]),
            (0, entries),
            empty_if(self.beside),
            (2, shades),
            empty_if(!words.is_empty()),
            (0, words),
        ];
        drop_until(&mut parts, |parts| parts.iter().map(|(_, lines)| lines.len()).sum::<usize>() <= most.into());
        parts.into_iter().flat_map(|(_, lines)| lines).collect()
    }

    /// The rows of what the map and the figures cannot be read without.
    fn least(&self) -> u16 {
        (1 + self.entries().len() + self.shades().len()) as u16
    }

    /// Whether the map shows what is in RAM.
    fn pages(&self) -> bool {
        residency_shown(self.app)
    }

    fn heading(&self) -> Line<'static> {
        let what = if self.pages() { "In RAM" } else { "Mapped" };
        Line::styled(format!("{what}, by kind of memory:"), dim())
    }

    fn is_drawn(&self, kind: &Kind) -> bool {
        self.seen.hues.contains_key(&Hue::Kind(kind.kind))
    }

    fn bytes(&self, kind: &Kind) -> u64 {
        if self.pages() { kind.in_ram } else { kind.mapped }
    }

    /// The kinds of memory on the map, each with its color or its letter and with
    /// how much of it is in RAM, in as many columns as fit.
    fn entries(&self) -> Vec<Line<'static>> {
        let shown: Vec<&Kind> = self.kinds.iter().filter(|kind| self.is_drawn(kind)).collect();
        let sizes: Vec<String> = shown.iter().map(|kind| format_size(self.bytes(kind))).collect();
        let mark = |kind: VmaKind| match self.color {
            true => swatch(&Hue::Kind(kind), self.pages(), self.app.truecolor),
            false => vec![Span::raw(String::from_iter(letters_of(kind, InRam::All)))],
        };
        let mark_width = if self.color { 3 } else { 2 };
        // The first and the last entry of each column, with the widths of the labels
        // and the sizes in it.
        let columns = |rows: usize| -> Vec<(std::ops::Range<usize>, usize, usize)> {
            let starts = (0..shown.len()).step_by(rows);
            let column = |start: usize| {
                let of = start..shown.len().min(start + rows);
                let label = shown[of.clone()].iter().map(|kind| kind.kind.label().len()).max().unwrap_or(0);
                let size = sizes[of.clone()].iter().map(String::len).max().unwrap_or(0);
                (of, label, size)
            };
            starts.map(column).collect()
        };
        const BETWEEN: usize = 3;
        let wide = |rows: usize| {
            let columns = columns(rows);
            columns.iter().map(|(_, label, size)| mark_width + label + size + 2 + BETWEEN).sum::<usize>() - BETWEEN
        };
        let rows = (1..shown.len()).find(|&rows| wide(rows) <= self.width.into()).unwrap_or(shown.len().max(1));
        let columns = columns(rows);
        let row = |row: usize| {
            let mut line = Line::default();
            for (of, label, size) in &columns {
                let Some(at) = of.clone().nth(row) else { continue };
                if !line.spans.is_empty() {
                    line.push_span(Span::raw(" ".repeat(BETWEEN)));
                }
                line.extend(mark(shown[at].kind));
                line.push_span(Span::styled(format!(" {:label$}", shown[at].kind.label()), dim()));
                line.push_span(Span::raw(format!(" {:>size$}", sizes[at])));
            }
            line
        };
        (0..rows).map(row).collect()
    }

    /// What shades and bars, or letters, mean.
    fn shades(&self) -> Vec<Line<'static>> {
        let kind = self.kinds.iter().find(|kind| self.is_drawn(kind)).map_or(VmaKind::Anon, |kind| kind.kind);
        let mut in_ram = vec![Span::styled("in RAM", dim())];
        let mut mapped = vec![Span::styled("mapped", dim())];
        let explain = |of: &mut Vec<Span<'static>>, mark: String, style: Style, what: &str| {
            of.extend([Span::styled(format!(" {mark}"), style), Span::styled(format!(" {what}"), dim())]);
        };
        if self.color {
            let shades = ShadeSet::new(kind_rgb(kind), self.app.truecolor);
            for step in InRam::STEPS {
                explain(&mut in_ram, "█".into(), Style::new().fg(shades.color(step)), step.label());
            }
            let bar = Style::new().fg(shades.color(InRam::All));
            for level in FillLevel::BARS {
                explain(&mut mapped, level.glyph().into(), bar, level.label());
            }
        } else {
            for step in InRam::STEPS {
                explain(&mut in_ram, String::from_iter(letters_of(kind, step)), Style::new(), step.label());
            }
            explain(&mut mapped, format!("{}·", letter(kind)), Style::new(), "less than half");
        }
        if self.seen.unscanned {
            explain(&mut in_ram, "??".into(), Style::new(), "unknown");
        }
        let nothing = if self.app.grid.squares().is_large() { "·" } else { "··" };
        explain(&mut mapped, nothing.into(), dim(), "none");
        let mut lines = vec![Line::from(mapped)];
        if self.pages() {
            lines.insert(0, Line::from(in_ram));
        }
        let together = lines.iter().map(Line::width).sum::<usize>() + 5;
        if lines.len() == 2 && together <= self.width.into() {
            let mapped = lines.remove(1);
            lines[0].push_span(Span::raw("     "));
            lines[0].extend(mapped.spans);
        }
        lines
    }

    /// The figures in words, in as many sentences as `most` rows have room for.
    fn words(&self, most: usize) -> Vec<Line<'static>> {
        let view = self.app.view();
        let counters = view.counters();
        // Each sentence with its rank. The last to go are those without which the
        // figures above them would not add up.
        let mut said = vec![(3, format!("One cell is {} of memory.", size(self.app.grid.bytes_per_cell)))];
        if self.outlined {
            said.push((4, "Gray lines are the boundaries of mappings.".into()));
        }
        let hidden: Vec<String> = self
            .kinds
            .iter()
            .filter(|kind| !self.is_drawn(kind) && self.bytes(kind) > 0)
            .map(|kind| format!("{} ({})", kind.kind.label(), size(self.bytes(kind))))
            .collect();
        if !hidden.is_empty() {
            said.push((2, format!("Too small for a cell of its own: {}.", hidden.join(", "))));
        }
        said.extend(self.facts.unknown.as_ref().map(|why| match self.pages() {
            true => (1, format!("memlive could not find out for all of its memory whether it is in RAM (??): {why}.")),
            false => (1, format!("memlive could not find out how much of it is in RAM: {why}.")),
        }));
        // It is news only if it differs from the figure in the first line.
        let (peak, now) = (self.facts.peak.unwrap_or(0), in_ram(self.app, self.facts));
        if peak > now && size(peak) != size(now) {
            said.push((6, format!("The most it has had in RAM is {}.", size(peak))));
        }
        if counters.swap > 0 {
            said.push((5, format!("{} of its memory is in swap.", size(counters.swap))));
        }
        let threads = counted(counters.threads.into(), "thread");
        let mappings = counted(view.vma_count() as u64, "mapping");
        said.push((7, format!("It has {threads} and {mappings}, {} in all.", size(view.mapped_bytes()))));
        let on_rows = |said: &[(u8, String)]| {
            let said: Vec<&str> = said.iter().map(|(_, sentence)| sentence.as_str()).collect();
            if said.is_empty() { vec![] } else { flowed(Line::from(told(&said.join(" "))), self.width.into(), 0) }
        };
        drop_until(&mut said, |said| on_rows(said).len() <= most);
        on_rows(&said)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    /// Two kinds with one letter would be one kind to the reader, and so would a letter
    /// that says something else in another case.
    #[test]
    fn every_kind_has_a_letter_of_its_own() {
        let letters: HashSet<char> = VmaKind::ALL.into_iter().map(letter).collect();
        assert_eq!(letters.len(), VmaKind::ALL.len());
        assert!(letters.iter().all(char::is_ascii_uppercase));
    }

    #[test]
    fn letters_say_how_much_is_in_ram() {
        let of = |in_ram| String::from_iter(letters_of(VmaKind::Heap, in_ram));
        assert_eq!([InRam::All, InRam::Some, InRam::None].map(of), ["HH", "Hh", "hh"]);
    }

    #[test]
    fn a_time_is_told_in_its_two_largest_units() {
        assert_eq!(runs_for(Duration::from_millis(999)), "just started");
        let told = |seconds| runs_for(Duration::from_secs(seconds)).replace("running for ", "");
        assert_eq!([1, 59, 60, 61].map(told), ["1 s", "59 s", "1 min", "1 min 1 s"]);
        assert_eq!([3599, 3600, 11_545].map(told), ["59 min 59 s", "1 h", "3 h 12 min"]);
        assert_eq!([86_399, 86_400, 180_000].map(told), ["23 h 59 min", "1 day", "2 days 2 h"]);
    }
}
