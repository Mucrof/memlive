//! The legend by the inspector: what every color and glyph on screen means.
//!
//! It is built from what the frame drew, so it neither explains colors that
//! are not there nor leaves out one that is. Each entry shows its color in
//! the shades the map draws it in (all, some, none of it in RAM), and the
//! two lines under the entries explain shades and bars, each with the key
//! that turns it off. The entry of the cursor's cell is highlighted.
//!
//! The legend holds still while the view does: entries keep their places
//! (the generated colors in the order they were first drawn, the fixed
//! palettes in their own order), and a color stays listed for a few seconds
//! after it was last drawn. A busy program frees and allocates all the
//! time, and an order by how much of the screen each color covers, as
//! earlier versions had, swapped entries back and forth between frames.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use mlv_core::VmaKind;
use mlv_core::cells::BLOCK_EDGE_MAX_BYTES;
use ratatui::crossterm::event::KeyCode;
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};

use crate::app::{App, ContentSearch, HexSource};
use crate::heapview::{Solo, short_name};
use crate::paint::{FillLevel, Seen, bars_shown, residency_shown};
use crate::palette::{
    ColorMode, HeatAge, Hue, InRam, PageState, ShadeSet, Sharing, SizeClass, kind_rgb, perms_label, perms_letters,
    to_color,
};
use crate::ripple::{Ripple, can_be_lit};
use crate::spots::Spot;
use crate::squares::SquareSize;
use crate::ui::{GHOST, HIT, clip, dim, hit_style, names, thread_label};

/// How long a color stays listed after it was last drawn, while the view
/// stays where it is. The C++ testbed's phases each free and allocate
/// thousands of blocks every second or two, and some sites have live blocks
/// on screen only in some phases: at three seconds, their entries still
/// came and went.
pub const LINGER: Duration = Duration::from_secs(10);

/// Where the view stands and what it colors by: while these stay the same,
/// the legend holds still.
#[derive(Clone, Debug, PartialEq)]
struct ViewKey {
    mode: ColorMode,
    bytes_per_cell: u64,
    top_addr: Option<u64>,
    columns: u64,
    term_rows: u64,
    size: SquareSize,
    hilbert: bool,
    packed: bool,
    solo: Option<Solo>,
    ripple: Option<u64>,
    diff: Option<u64>,
    hex: Option<u64>,
}

impl ViewKey {
    fn of(app: &App) -> ViewKey {
        let g = &app.grid;
        ViewKey {
            mode: app.color_mode,
            bytes_per_cell: g.bytes_per_cell,
            top_addr: g.top_addr,
            columns: g.columns,
            term_rows: g.term_rows,
            size: g.squares(),
            hilbert: g.hilbert,
            packed: g.packed,
            solo: app.solo.clone(),
            ripple: app.ripple_shown().map(|ripple| ripple.start.start),
            diff: app.diff.as_ref().map(|b| b.ts_ns),
            hex: app.hex.as_ref().map(|h| h.top),
        }
    }
}

/// What the legend listed lately.
#[derive(Debug, Default)]
pub struct LegendMemory {
    view: Option<ViewKey>,
    /// Every hue listed, with when it was last on screen.
    recent: HashMap<Hue, Instant>,
    /// The hues listed in the last frame, when there was no room for all:
    /// they keep their place unless another covers much more of the screen.
    shown: HashSet<Hue>,
    /// The hues the last frame drew. A frame is drawn only when something
    /// changes, so they stayed on screen until the next one.
    drawn: HashSet<Hue>,
    /// The most cells each hue listed covered while the view held still, and
    /// the hues the legend of one line named when it had no room for all.
    most: HashMap<Hue, u64>,
    named: HashSet<Hue>,
}

impl LegendMemory {
    /// The hues to list, with the number of cells drawn in each this frame:
    /// those drawn, and while the view stays where it is, those on screen
    /// in the last [`LINGER`].
    fn listed(&mut self, view: ViewKey, seen: &Seen, now: Instant) -> Vec<(Hue, u64)> {
        if self.view.as_ref() != Some(&view) {
            self.view = Some(view);
            self.recent.clear();
            self.shown.clear();
            self.drawn.clear();
            self.most.clear();
            self.named.clear();
        }
        for hue in self.drawn.drain() {
            self.recent.insert(hue, now);
        }
        for (hue, &cells) in &seen.hues {
            self.recent.insert(hue.clone(), now);
            self.drawn.insert(hue.clone());
            let most = self.most.entry(hue.clone()).or_default();
            *most = cells.max(*most);
        }
        self.recent.retain(|_, drawn| now.saturating_duration_since(*drawn) <= LINGER);
        self.most.retain(|hue, _| self.recent.contains_key(hue));
        self.recent.keys().map(|h| (h.clone(), seen.hues.get(h).copied().unwrap_or(0))).collect()
    }

    /// When the first hue listed though no longer drawn stops being listed:
    /// the frame then lists one fewer.
    fn expires(&self) -> Option<Instant> {
        let lingering = self.recent.iter().filter(|(h, _)| !self.drawn.contains(*h));
        // Just past the moment: one exactly [`LINGER`] old is still listed.
        lingering.map(|(_, at)| *at + LINGER + std::time::Duration::from_millis(1)).min()
    }
}

/// What solo mode keeps, in words: a site by its short name, a thread by its
/// number, or what keeps the blocks alive by its name.
pub fn solo_name(solo: &Solo) -> String {
    match solo {
        Solo::Site(name) => short_name(name).to_string(),
        Solo::Thread(tid) => format!("thread {tid}"),
        Solo::Kept(kept) => format!("kept by {}", kept.name),
    }
}

/// The blocks that solo mode keeps, in words.
pub fn solo_blocks(solo: &Solo) -> String {
    let of = if matches!(solo, Solo::Kept(_)) { "" } else { "of " };
    format!("blocks {of}{}", solo_name(solo))
}

/// The legend's order: the generated colors first, in the order they were
/// first drawn, then the fixed palettes in their own order.
fn order(hue: &Hue) -> (bool, u32, &Hue) {
    (hue.slot().is_none(), hue.slot().unwrap_or(0), hue)
}

/// What a hue stands for, in words.
pub fn hue_label(app: &App, hue: &Hue) -> String {
    match hue {
        Hue::Kind(k) => k.label().to_string(),
        Hue::Perms(key) => perms_label(*key),
        Hue::Anonymous => "anonymous memory".to_string(),
        Hue::Object { name, .. } if name.starts_with('/') => name.rsplit('/').next().unwrap_or(name).to_string(),
        Hue::Object { name, .. } => name.to_string(),
        Hue::Page(p) => p.label().to_string(),
        Hue::Site { name, .. } => short_name(name).to_string(),
        Hue::Thread { tid, .. } => {
            format!("{}{}", thread_label(app, *tid), if *tid == app.target.pid { " (main)" } else { "" })
        }
        Hue::Arena { id, .. } => id.label(),
        Hue::Bloat => "free but in RAM (bloat)".to_string(),
        Hue::UnknownHeap if app.core.is_some() => "heap not walked".to_string(),
        Hue::UnknownHeap if app.view().heap().omitted().is_some() => "heap that may be in use".to_string(),
        Hue::UnknownHeap => "heap from before tracing".to_string(),
        Hue::Untraced => "blocks from before tracing (heap walk)".to_string(),
        // The mode was chosen while memlive traced the program before.
        Hue::NoBlock if !app.knows_blocks() => "blocks not known".to_string(),
        Hue::NoBlock => "no live block".to_string(),
        Hue::SoloOther if app.ripple_shown().is_some() => "other blocks".to_string(),
        Hue::SoloOther => "other blocks (solo)".to_string(),
        Hue::Grew => "grew".to_string(),
        Hue::Shrank => "shrank".to_string(),
        Hue::Same => "unchanged".to_string(),
        Hue::Written(age) => age.label("written"),
        Hue::Accessed(age) => age.label("accessed"),
        Hue::NotTracked if app.color_mode == ColorMode::Sharing => "not in RAM, or not scanned yet".to_string(),
        Hue::NotTracked => "not tracked: not in RAM, or shared".to_string(),
        Hue::Shared(s) => s.label().to_string(),
        Hue::Born(age) => age.age_label().to_string(),
        Hue::Sized(class) => class.label().to_string(),
    }
}

/// Width of a swatch.
const SWATCH: usize = 3;

/// The characters that stand for a hue in the legend, as [`swatch`] draws them, and
/// while ripples spread, from what the first step reached to what the latest did.
fn swatch_of(app: &App, hue: &Hue, shading: bool) -> Vec<Span<'static>> {
    match app.ripple_shown() {
        Some(_) if can_be_lit(hue) => {
            Ripple::scale::<SWATCH>(hue.rgb()).map(|rgb| lit_swatch(app, rgb)).into_iter().collect()
        }
        _ => swatch(hue, shading, app.truecolor),
    }
}

fn lit_swatch(app: &App, rgb: (u8, u8, u8)) -> Span<'static> {
    Span::styled("█", Style::new().fg(to_color(rgb, app.truecolor)))
}

/// What the brightness of a cell says while ripples spread: which step reached it.
/// The latest one glows until all have come. The color is that of the most cells.
fn steps_note(app: &App, ripple: &Ripple, seen: &Seen, hues: &[&Hue]) -> Line<'static> {
    let lit = hues.iter().rev().filter(|hue| can_be_lit(hue));
    let most = lit.max_by_key(|hue| seen.hues.get(*hue));
    let rgb = most.map_or(kind_rgb(VmaKind::Heap), |hue| hue.rgb());
    let mut spans = vec![Span::styled("first step ", dim())];
    spans.extend(Ripple::scale::<8>(rgb).map(|rgb| lit_swatch(app, rgb)));
    if ripple.moves() {
        spans.push(lit_swatch(app, Ripple::glowing(rgb)));
    }
    spans.push(Span::styled(" newest step", dim()));
    Line::from(spans)
}

/// The characters that stand for a hue in the legend, drawn as the map
/// draws it. Where shades show residency, its three shades side by side:
/// all of it in RAM, some, none, so that a dark cell is matched to its
/// entry as easily as a bright one.
pub fn swatch(hue: &Hue, shading: bool, truecolor: bool) -> Vec<Span<'static>> {
    let shades = ShadeSet::new(hue.rgb(), truecolor);
    let style = |step| Style::new().fg(shades.color(step));
    match hue {
        Hue::UnknownHeap => vec![Span::styled("╱".repeat(SWATCH), style(InRam::All))],
        Hue::Page(PageState::Unknown) => vec![Span::styled("?".repeat(SWATCH), style(InRam::All))],
        _ if shading && hue.shows_residency() => InRam::STEPS.iter().map(|s| Span::styled("█", style(*s))).collect(),
        _ => vec![Span::styled("█".repeat(SWATCH), style(InRam::All))],
    }
}

/// What the colors stand for, with the key that changes it.
fn title(app: &App) -> String {
    match (&app.diff, app.color_mode) {
        (Some(b), ColorMode::Diff) => format!("live bytes since +{:.1}s (d)", app.timeline.rel(b.ts_ns)),
        _ => format!("{} (c)", app.color_mode.label()),
    }
}

/// The hues to list in their order, as [`LegendMemory::listed`] gives them,
/// with a frame asked for when the first of them goes.
fn listed(app: &App, memory: &mut LegendMemory, seen: &Seen, now: Instant) -> Vec<(Hue, u64)> {
    let mut listed = memory.listed(ViewKey::of(app), seen, now);
    if let Some(at) = memory.expires() {
        app.chrome_by(at);
    }
    listed.sort_by(|a, b| order(&a.0).cmp(&order(&b.0)));
    listed
}

/// What a hue stands for in the legend of one line, in fewer words than
/// [`hue_label`] takes: the line's title says what the colors tell.
fn short_label(app: &App, hue: &Hue) -> String {
    let age = |age: &HeatAge, older: &'static str| match age {
        HeatAge::Second => "last second",
        HeatAge::TenSeconds => "last 10 s",
        HeatAge::Minute => "last minute",
        HeatAge::Older => older,
    };
    let short = match hue {
        Hue::Perms(key) => return perms_letters(*key),
        Hue::Anonymous => "anonymous",
        Hue::Bloat => "bloat",
        Hue::UnknownHeap if app.core.is_some() => "not walked",
        Hue::UnknownHeap if app.view().heap().omitted().is_some() => "may be in use",
        Hue::UnknownHeap => "before tracing",
        Hue::Untraced => "found by a walk",
        Hue::SoloOther => "other blocks",
        Hue::Written(written) => age(written, "not in the last minute"),
        Hue::Accessed(accessed) => age(accessed, "not in the last minute"),
        Hue::Born(born) => age(born, "longer ago"),
        Hue::NotTracked if app.color_mode == ColorMode::Sharing => "not in RAM",
        Hue::NotTracked => "not tracked",
        Hue::Shared(Sharing::Private) => "private",
        Hue::Shared(Sharing::WithOne) => "with one other",
        Hue::Shared(Sharing::WithMore) => "with more",
        Hue::Shared(Sharing::Shared) => "shared",
        Hue::Sized(SizeClass::Tiny) => "to 64 B",
        Hue::Sized(SizeClass::Small) => "to 1 KiB",
        Hue::Sized(SizeClass::Medium) => "to 128 KiB",
        Hue::Sized(SizeClass::Large) => "larger",
        _ => return names::short(&hue_label(app, hue), 24),
    };
    short.to_string()
}

/// What the mark of a hit, or the look of its bytes in the hex view, stands
/// for: the contents looked for. Nothing where no hit is in view.
fn short_hits(app: &App, seen: &Seen) -> Vec<Span<'static>> {
    const TEXT: usize = 16;
    let Some(found) = app.marked_contents().filter(|_| seen.hits) else { return Vec::new() };
    let text = clip(found.text(), TEXT);
    match seen.hex {
        true => vec![Span::styled(text, hit_style()), Span::raw("  ")],
        false => vec![Span::raw(format!("{HIT} ")), Span::styled(format!("{text}  "), dim())],
    }
}

/// The legend in one line of `width` characters, where there is no room for
/// more: the colors that cover the most of the map, as many as fit, in their
/// usual order, and how many others there are. What `/` found is named
/// before any color: it is marked for as long as the user wants it.
///
/// Which colors it names holds still as well. From one frame to the next, a
/// busy program's colors swap places by the cells they cover, so each counts
/// with the most it covered since the view moved, and those named already
/// count double. While ripples spread, the colors of what they reached come first.
pub fn line(app: &App, seen: &Seen, width: usize, now: Instant) -> Line<'static> {
    let shading = !seen.hex && residency_shown(app);
    let mut memory = app.legend.borrow_mut();
    let hues: Vec<Hue> = listed(app, &mut memory, seen, now).into_iter().map(|(hue, _)| hue).collect();
    let title = match app.color_mode {
        ColorMode::Object => " file (c)  ".to_string(),
        ColorMode::Sharing => " sharing (c)  ".to_string(),
        ColorMode::Site => " site (c)  ".to_string(),
        ColorMode::Thread => " thread (c)  ".to_string(),
        _ => format!(" {}  ", title(app)),
    };
    let labels: Vec<String> = hues.iter().map(|hue| format!(" {}  ", short_label(app, hue))).collect();
    // Part of a core file's map stays `??`, while a live program's pages are
    // scanned within moments.
    let lacking = app.core.is_some() && seen.unscanned && !seen.hex;
    let note = match app.ripple_shown() {
        Some(_) => "darker: earlier step  ",
        None if lacking => "?? not known  ",
        None => "",
    };
    let hits = short_hits(app, seen);
    let always = title.chars().count() + note.len() + hits.iter().map(Span::width).sum::<usize>();
    let others = |hidden: usize| if hidden > 0 { format!("+{hidden} (e) ") } else { String::new() };
    let fits = |named: &[usize]| {
        let entries: usize = named.iter().map(|&i| SWATCH + Span::raw(&labels[i]).width()).sum();
        always + entries + others(hues.len() - named.len()).len() <= width
    };
    let weight = |hue: &Hue| {
        let most = memory.most.get(hue).copied().unwrap_or(0);
        let lit = app.ripple_shown().is_some() && can_be_lit(hue);
        (lit, if memory.named.contains(hue) { most.saturating_mul(2) } else { most })
    };
    let mut named: Vec<usize> = (0..hues.len()).collect();
    if !fits(&named) {
        let by_weight = std::mem::take(&mut named);
        let mut by_weight: Vec<_> = by_weight.into_iter().map(|i| (weight(&hues[i]), i)).collect();
        by_weight.sort_by_key(|&(weight, i)| (std::cmp::Reverse(weight), i));
        for (_, i) in by_weight {
            named.push(i);
            if !fits(&named) {
                named.pop();
            }
        }
        named.sort_unstable();
    }
    let cursor = seen.cursor.as_ref().map(|look| &look.hue);
    let mut line = Line::styled(title, Style::new().fg(Color::White).bold());
    for &i in &named {
        let here = cursor == Some(&hues[i]);
        line.extend(swatch_of(app, &hues[i], shading));
        let style = if here { Style::new().fg(Color::White).bold() } else { dim() };
        line.push_span(Span::styled(labels[i].clone(), style));
    }
    line.extend(hits);
    let hidden = hues.len() - named.len();
    line.push_span(Span::styled(format!("{note}{}", others(hidden)), dim()));
    memory.named = if hidden > 0 { named.iter().map(|&i| hues[i].clone()).collect() } else { HashSet::new() };
    line
}

/// The legend's lines, and what a click on some of them finds, by their number.
pub(crate) struct Legend {
    pub lines: Vec<Line<'static>>,
    pub spots: Vec<(usize, Spot)>,
}

/// What a click on the entry of `hue` keeps on the map alone.
fn solo_of(hue: &Hue) -> Option<Solo> {
    match hue {
        Hue::Site { name, .. } => Some(Solo::Site(name.to_string())),
        Hue::Thread { tid, .. } => Some(Solo::Thread(*tid)),
        _ => None,
    }
}

/// The legend: at most `budget` lines of `width` characters.
pub(crate) fn lines(app: &App, seen: &Seen, width: usize, budget: usize, now: Instant) -> Legend {
    let shading = !seen.hex && residency_shown(app);
    let size = if seen.hex { SquareSize::Normal } else { app.grid.squares() };
    let title = format!("color: {}", title(app));
    let header = vec![Line::styled(clip(&title, width), Style::new().fg(Color::White).bold())];

    let mut memory = app.legend.borrow_mut();
    let listed = listed(app, &mut memory, seen, now);
    let hues: Vec<&Hue> = listed.iter().map(|(h, _)| h).collect();

    // The entry of the cursor's cell stands out.
    let cursor = seen.cursor.as_ref().map(|look| &look.hue);
    let entry = |hue: &Hue, room: usize| {
        let mut spans = swatch_of(app, hue, shading);
        let style = if cursor == Some(hue) { Style::new().fg(Color::White).bold() } else { dim() };
        let label = names::short(&hue_label(app, hue), room.saturating_sub(SWATCH + 1));
        spans.push(Span::styled(format!(" {label}"), style));
        spans
    };
    // The generated colors one per line; the fixed palettes two per line
    // when every label fits in half the width.
    let half = width / 2;
    let layout = |hues: &[&Hue]| -> Vec<Line<'static>> {
        let (keyed, fixed): (Vec<&Hue>, Vec<&Hue>) = hues.iter().partition(|h| h.slot().is_some());
        let mut out: Vec<Line<'static>> = keyed.iter().map(|h| Line::from(entry(h, width))).collect();
        if fixed.iter().all(|h| hue_label(app, h).chars().count() + SWATCH + 2 <= half) {
            for pair in fixed.chunks(2) {
                let mut spans = Vec::new();
                for h in pair {
                    let mut e = entry(h, half);
                    let used: usize = e.iter().map(|s| s.width()).sum();
                    e.push(Span::raw(" ".repeat(half.saturating_sub(used))));
                    spans.extend(e);
                }
                out.push(Line::from(spans));
            }
        } else {
            out.extend(fixed.iter().map(|h| Line::from(entry(h, width))));
        }
        out
    };

    let footer = footer(app, seen, &hues, width, shading, size);
    let mut footer = footer;
    // Too long: keep at least a few entries, dropping the last notes first,
    // then shorten the list of entries.
    let mut entries = layout(&hues);
    let min_entries = entries.len().min(3);
    while header.len() + min_entries + footer.len() > budget && !footer.is_empty() {
        footer.pop();
    }
    let room = budget.saturating_sub(header.len() + footer.len());
    let mut hidden = 0;
    let mut shown: Vec<&Hue> = hues.clone();
    if entries.len() > room {
        // Keep the hues that cover the most cells, favoring those listed in
        // the last frame so that the cut does not flicker, and list them in
        // their usual order.
        let mut by_weight: Vec<(&Hue, u64)> =
            listed.iter().map(|(h, n)| (h, if memory.shown.contains(h) { n.saturating_mul(2) } else { *n })).collect();
        by_weight.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| order(a.0).cmp(&order(b.0))));
        let mut keep = by_weight.len();
        while keep > 0 {
            keep -= 1;
            let kept: HashSet<&Hue> = by_weight[..keep].iter().map(|(h, _)| *h).collect();
            shown = hues.iter().copied().filter(|h| kept.contains(h)).collect();
            entries = layout(&shown);
            if entries.len() < room {
                break;
            }
        }
        hidden = hues.len() - shown.len();
    }
    memory.shown = if hidden > 0 { shown.iter().map(|h| (*h).clone()).collect() } else { HashSet::new() };

    // The sites and threads come first, a line each.
    let mut spots = vec![(0, Spot::Key(KeyCode::Char('c')))];
    let solos = shown.iter().filter(|hue| hue.slot().is_some()).enumerate();
    spots.extend(solos.filter_map(|(i, hue)| Some((header.len() + i, Spot::Solo(solo_of(hue)?)))));
    let mut lines = header;
    lines.extend(entries);
    if hidden > 0 {
        lines.push(Line::styled(clip(&format!("… and {hidden} more colors"), width), dim()));
    }
    lines.extend(footer);
    Legend { lines, spots }
}

/// The notes under the entries: what shades and bars mean, and the glyphs
/// on screen.
fn footer(app: &App, seen: &Seen, hues: &[&Hue], width: usize, shading: bool, size: SquareSize) -> Vec<Line<'static>> {
    let dense = size.is_dense();
    let truecolor = app.truecolor;
    let note = |text: &str| Line::styled(clip(text, width), dim());
    let mut footer = Vec::new();
    if seen.hex {
        // In the past, the bytes of a capture taken before the moment
        // shown, and the blocks of that moment, as everywhere on screen.
        if let HexSource::Captured { ts, capture } = app.hex_source() {
            let before = app.playhead().saturating_sub(ts) as f64 / 1e9;
            if before >= 0.001 {
                footer.push(note(&format!("bytes: saved at {}, {before:.1}s earlier", capture.label)));
                footer.push(note("colors: the blocks at this moment"));
            }
        }
        footer.push(note("byte background: its block's color"));
        footer.push(note("underlined: a pointer, in the color of"));
        footer.push(note("  what it points to (f: follow)"));
        if seen.chunk_headers {
            footer.push(note("dim: glibc's chunk headers"));
        }
        if let Some(found) = app.marked_contents().filter(|_| seen.hits) {
            footer.push(note(&format!("black on gray: {}", found.text())));
        }
        return footer;
    }
    // First, as it is there for as long as the user wants it.
    if let Some(found) = app.marked_contents().filter(|_| seen.hits) {
        footer.push(note(&hits_note(app, found, width)));
    }
    // Shades and bars are shown in a color on screen, the first listed
    // that has shades.
    let sample = hues.iter().find(|h| h.shows_residency()).map_or(kind_rgb(VmaKind::Anon), |h| h.rgb());
    let shades = ShadeSet::new(sample, truecolor);
    if let Some(ripple) = app.ripple_shown() {
        footer.push(steps_note(app, ripple, seen, hues));
        if seen.started {
            footer.push(note(match size.is_large() {
                false => "() where the ripples started (O: end)",
                true => "white frame: where ripples started",
            }));
        }
    } else if app.color_mode != ColorMode::Pages {
        if shading {
            let mut spans = vec![Span::styled("in RAM", dim())];
            for step in InRam::STEPS {
                spans.push(Span::styled(" █", Style::new().fg(shades.color(step))));
                spans.push(Span::styled(format!(" {}", step.label()), dim()));
            }
            spans.push(Span::styled(" (o)", dim()));
            footer.push(Line::from(spans));
        } else if app.core.is_some() {
            footer.push(note("in RAM: a core file does not say"));
        } else if !app.grid.shading {
            footer.push(note("in RAM: hidden (o: show)"));
        } else {
            footer.push(note("in RAM: not known yet"));
        }
    }
    if dense {
        footer.push(note("dense: no bars or outlines (D: end)"));
        if seen.steps.contains(&InRam::Unscanned) {
            footer.push(note("darkest: also pages not scanned yet"));
        }
    } else if bars_shown(app) {
        let mut spans = vec![Span::styled("mapped", dim())];
        let bar = Style::new().fg(shades.color(InRam::All));
        for level in FillLevel::BARS {
            spans.push(Span::styled(format!(" {}", level.glyph()), bar));
            spans.push(Span::styled(format!(" {}", level.label()), dim()));
        }
        spans.push(Span::styled(" · none (f)", dim()));
        footer.push(Line::from(spans));
        if seen.heap_glyphs {
            footer.push(note("  in the heap: share in live blocks"));
        }
        if let Some(solo) = app.solo.as_ref().filter(|_| seen.solo_glyphs) {
            footer.push(note(&format!("  solo: share in {}", solo_blocks(solo))));
        }
        if seen.lit {
            footer.push(note("  lit cells are always full"));
        }
    } else {
        footer.push(note("mapped: hidden (f: show)"));
    }
    if let Some(solo) = &app.solo {
        footer.push(note(&format!("solo: {} (s: end)", solo_name(solo))));
    }
    if !dense {
        if seen.hatched && !seen.hues.contains_key(&Hue::UnknownHeap) {
            footer.push(note(&format!("╱╱ {}", hue_label(app, &Hue::UnknownHeap))));
        }
        if seen.unscanned && app.core.is_some() {
            footer.push(note("?? contents not in the core file"));
        } else if seen.unscanned {
            footer.push(note("?? pages not scanned yet"));
        }
        if app.grid.borders {
            let blocks = app.grid.bytes_per_cell <= BLOCK_EDGE_MAX_BYTES && app.knows_blocks();
            footer.push(note(match (size.is_large(), blocks) {
                (false, true) => "thin dark line: mapping/block edge (b)",
                (false, false) => "thin dark line: mapping boundary (b)",
                (true, true) => "gray line: mapping/block edge (b)",
                (true, false) => "gray line: mapping boundary (b)",
            }));
        }
    }
    if seen.stack_pointers {
        footer.push(note("▸◂ where a thread's stack pointer is"));
    }
    if seen.watched {
        footer.push(note(if size.is_large() {
            "yellow frame: the watched cell (w)"
        } else {
            "<> the watched cell (w)"
        }));
    }
    if app.flashes_shown() {
        if dense {
            footer.push(note("brighter: changed in last second (F)"));
        } else {
            footer.push(note("brighter: changed in the last second"));
            footer.push(note(&match size.is_large() {
                true => "empty frame: just freed (F)".to_string(),
                false => format!("{}{} just freed (F)", GHOST.0, GHOST.1),
            }));
        }
    }
    footer
}

/// What the mark of a hit means, in `width` characters: that the cell held the
/// contents looked for, and when, where the program has gone on since.
fn hits_note(app: &App, found: &ContentSearch, width: usize) -> String {
    let (holds, when) = match found.asked_at() {
        Some(ts) => ("held", format!(" at +{:.1}s", app.timeline.rel(ts))),
        None => ("holds", String::new()),
    };
    let room = width.saturating_sub(HIT.chars().count() + holds.len() + when.len() + " ".len() * 2 + " (Esc)".len());
    format!("{HIT} {holds} {}{when} (Esc)", clip(found.text(), room))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TargetSummary;
    use std::sync::Arc;

    fn site(name: &str, slot: u32) -> Hue {
        Hue::Site { name: Arc::from(name), slot }
    }

    fn lines(app: &App, seen: &Seen, width: usize, budget: usize, now: Instant) -> Vec<Line<'static>> {
        super::lines(app, seen, width, budget, now).lines
    }

    fn text(lines: &[Line]) -> Vec<String> {
        lines.iter().map(|l| l.spans.iter().map(|s| s.content.as_ref()).collect()).collect()
    }

    fn seen(hues: &[(Hue, u64)]) -> Seen {
        Seen { hues: hues.iter().cloned().collect(), ..Seen::default() }
    }

    #[test]
    fn entries_keep_their_places_while_the_counts_change() {
        let app = App::new(TargetSummary::default());
        let (buffer, vector) = (site("make_buffer", 0), site("make_vector", 1));
        let now = Instant::now();
        let first = lines(&app, &seen(&[(buffer.clone(), 10), (vector.clone(), 90)]), 40, 20, now);
        let second = lines(&app, &seen(&[(buffer.clone(), 90), (vector.clone(), 10)]), 40, 20, now);
        assert_eq!(text(&first)[1..3], text(&second)[1..3]);
        assert!(text(&first)[1].ends_with("make_buffer"), "{:?}", text(&first));
    }

    #[test]
    fn a_color_lingers_while_the_view_holds_still() {
        let mut app = App::new(TargetSummary::default());
        let (buffer, vector) = (site("make_buffer", 0), site("make_vector", 1));
        let now = Instant::now();
        lines(&app, &seen(&[(buffer.clone(), 10), (vector.clone(), 10)]), 40, 20, now);
        assert_eq!(app.legend.borrow().expires(), None, "nothing lingers while everything is drawn");
        // A frame comes only when something changes: what the frame before
        // drew stayed on screen until this one, and lingers from here.
        let then = now + Duration::from_secs(5);
        let later = lines(&app, &seen(&[(vector.clone(), 10)]), 40, 20, then);
        assert!(text(&later).iter().any(|l| l.ends_with("make_buffer")), "still listed: {:?}", text(&later));
        let goes = then + LINGER + Duration::from_millis(1);
        assert_eq!(app.legend.borrow().expires(), Some(goes));
        assert_eq!(app.chrome_at(), Some(goes), "the frame that drops it is not asked for");
        let kept = lines(&app, &seen(&[(vector.clone(), 10)]), 40, 20, then + LINGER);
        assert!(text(&kept).iter().any(|l| l.ends_with("make_buffer")), "dropped early: {:?}", text(&kept));
        let gone = lines(&app, &seen(&[(vector.clone(), 10)]), 40, 20, goes);
        assert!(!text(&gone).iter().any(|l| l.ends_with("make_buffer")), "expired: {:?}", text(&gone));
        // Moving the view lists what is on screen at once.
        lines(&app, &seen(&[(buffer.clone(), 10), (vector.clone(), 10)]), 40, 20, now);
        app.grid.top_addr = Some(0x10000);
        let moved = lines(&app, &seen(&[(vector.clone(), 10)]), 40, 20, now);
        assert!(!text(&moved).iter().any(|l| l.ends_with("make_buffer")), "{:?}", text(&moved));
    }

    #[test]
    fn when_not_all_fit_the_largest_are_listed_in_their_order() {
        let app = App::new(TargetSummary::default());
        let hues: Vec<(Hue, u64)> =
            (0..10).map(|i| (site(&format!("site{i}"), i), if i == 7 { 500 } else { i as u64 })).collect();
        let out = text(&lines(&app, &seen(&hues), 40, 8, Instant::now()));
        assert!(out.iter().any(|l| l.ends_with("site7")), "the largest is kept: {out:?}");
        assert!(out.iter().any(|l| l.contains("more colors")), "{out:?}");
        let listed: Vec<&String> = out.iter().filter(|l| l.contains("site")).collect();
        let mut sorted = listed.clone();
        sorted.sort();
        assert_eq!(listed, sorted, "in slot order");
    }

    /// The legend of one line names the colors that cover the most, fills its
    /// width, and says how many others there are. While the view holds still
    /// it names the same ones, though the cells they cover change with every
    /// frame and their order by size with them.
    #[test]
    fn one_line_names_the_largest_and_holds_still() {
        let mut app = App::new(TargetSummary::default());
        app.color_mode = ColorMode::Site;
        let now = Instant::now();
        let frame = |n: u64| -> Seen {
            // Ten sites of 60 to 119 cells, another order in each frame, and
            // two that are much larger than the rest.
            let count = |i: u64| if i % 5 == 2 { 400 } else { 60 + (i * 37 + n * 23) % 60 };
            seen(&(0..10).map(|i| (site(&format!("site_{i}"), i as u32), count(i))).collect::<Vec<_>>())
        };
        let line = |app: &App, n: u64, width| text(&[line(app, &frame(n), width, now)]).remove(0);
        let first = line(&app, 0, 78);
        assert!(first.starts_with(" site (c)  ") && first.ends_with("+5 (e) "), "{first:?}");
        assert!(first.contains("site_2") && first.contains("site_7"), "the largest: {first:?}");
        assert!((66..=78).contains(&first.chars().count()), "{first:?}");
        for n in 1..200 {
            assert_eq!(line(&app, n, 78), first, "frame {n}");
        }
        // With room for all of them, none is left out, at any width.
        assert!(line(&app, 0, 200).ends_with("site_9  "), "{:?}", line(&app, 0, 200));
        for width in 0..120 {
            let named = line(&app, 0, width);
            assert!(named.chars().count() <= width.max(" site (c)  +10 (e) ".len()), "{width}: {named:?}");
        }
        // The view moved: what counts is what is on screen now.
        app.grid.top_addr = Some(0x10000);
        let moved = text(&[super::line(&app, &seen(&[(site("other", 11), 3)]), 78, now)]).remove(0);
        assert_eq!(moved, " site (c)  ███ other  ");
    }

    #[test]
    fn both_channels_are_explained_with_their_keys() {
        use mlv_core::pages::{PageFlags, PageRun};
        use mlv_core::{Body, Event, Perms, Source, Vma};
        let mut app = App::new(TargetSummary::default());
        let perms = Perms::parse("rw-p").unwrap();
        let vma = Vma {
            start: 0x10000,
            end: 0x20000,
            perms,
            offset: 0,
            dev: (0, 0),
            inode: 0,
            name: None,
            kind: VmaKind::Anon,
        };
        app.apply_live(Event::new(0, Source::ProcPoll, Body::map(vma)));
        let anon = [(Hue::Kind(VmaKind::Anon), 4)];
        let text = |lines: &[Line]| -> Vec<String> { text(lines).iter().map(|l| l.trim_end().to_string()).collect() };
        let out = text(&lines(&app, &seen(&anon), 40, 20, Instant::now()));
        assert!(out.contains(&"in RAM: not known yet".to_string()), "{out:?}");
        assert!(out.contains(&"mapped █ all ▆ ¾ ▄ ½ ▂ less · none (f)".to_string()), "{out:?}");
        let runs = vec![PageRun { start: 0x10000, end: 0x11000, flags: PageFlags(PageFlags::PRESENT) }];
        app.apply_live(Event::new(1, Source::PageScan, Body::PageRuns { start: 0x10000, end: 0x20000, runs }));
        let out = text(&lines(&app, &seen(&anon), 40, 20, Instant::now()));
        assert!(out.contains(&"in RAM █ all █ some █ none (o)".to_string()), "{out:?}");
        assert!(out.contains(&"███ anonymous".to_string()), "three shades per entry: {out:?}");
        app.grid.shading = false;
        app.grid.bars = false;
        let out = text(&lines(&app, &seen(&anon), 40, 20, Instant::now()));
        assert!(out.contains(&"in RAM: hidden (o: show)".to_string()), "{out:?}");
        assert!(out.contains(&"mapped: hidden (f: show)".to_string()), "{out:?}");
    }
}
