//! The minimap of the whole address space, under the inspector: braille
//! in every terminal, an image where the terminal shows images.

use mlv_core::pages::PAGE_SIZE;
use mlv_core::units::format_size_short;
use mlv_core::{Model, Vma};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

use crate::app::App;
use crate::palette::{kind_rgb, to_color};
use crate::spots::Spot;

/// Rows of braille the minimap takes.
pub(super) const MINIMAP_ROWS: u16 = 8;

/// What a lit dot stands for: memory in RAM, or only mapped memory while no
/// page was scanned, as none ever is in a core file.
fn lit_by(app: &App) -> &'static str {
    match (app.view().residency().is_empty(), app.core.is_some()) {
        (false, _) => "in RAM",
        (true, true) => "mapped",
        (true, false) => "mapped (no page scanned)",
    }
}

/// The minimap: every accessible mapping of the address space, one after the
/// other without the gaps between them, in braille characters of 2 by 4 dots.
/// Each dot stands for an equal share of the mapped bytes and is lit where a
/// page of it is in RAM; each character has the color of the kind of memory
/// that covers most of it (the colors of the kind mode), and the part the map
/// shows has a lighter background. Where the terminal shows images, the minimap
/// is one instead (`draw_minimap_image`); braille works in every terminal and
/// through tmux.
pub(super) fn draw_minimap_braille(f: &mut Frame, area: Rect, app: &App) {
    let view = app.view();
    let (width, rows) = (area.width as usize, MINIMAP_ROWS as usize);
    let vmas = end_to_end(view);
    let total: u64 = vmas.iter().map(|v| v.len()).sum();
    let (pw, ph) = (width * 2, rows * 4);
    if total == 0 || pw == 0 {
        return;
    }
    let per_dot = total.div_ceil((pw * ph) as u64).next_multiple_of(PAGE_SIZE);
    app.note(below_title(area), Spot::Minimap(per_dot * 4 * pw as u64, per_dot * 2));
    let scanned = !view.residency().is_empty();
    let mut lit = vec![false; pw * ph];
    let mut kinds = vec![[0u64; mlv_core::VmaKind::ALL.len()]; width * rows];
    let mut in_view = vec![false; width * rows];
    let shown = app.shown.get();
    let arenas = view.arenas();
    let (mut d, mut left) = (0usize, per_dot);
    for v in vmas {
        let kind = arenas.kind_of(v);
        let mut pos = v.start;
        while pos < v.end && d < pw * ph {
            let take = (v.end - pos).min(left);
            let (s, e) = (pos, pos + take);
            let c = (d / pw / 4) * width + (d % pw) / 2;
            lit[d] |= !scanned || view.residency().counts(s, e).resident() > 0;
            kinds[c][kind as usize] += take;
            in_view[c] |= shown.is_some_and(|(vs, ve)| s < ve && e > vs);
            pos = e;
            left -= take;
            if left == 0 {
                (d, left) = (d + 1, per_dot);
            }
        }
    }
    const BITS: [[u32; 2]; 4] = [[0x01, 0x08], [0x02, 0x10], [0x04, 0x20], [0x40, 0x80]];
    let mut lines = vec![Line::styled(
        format!("minimap · 1 dot = {} · lit: {} (M)", format_size_short(per_dot), lit_by(app)),
        Style::new().fg(Color::White),
    )];
    for cy in 0..rows {
        let spans: Vec<Span> = (0..width)
            .map(|cx| {
                let mut bits = 0;
                for (dy, row) in BITS.iter().enumerate() {
                    for (dx, bit) in row.iter().enumerate() {
                        if lit[(cy * 4 + dy) * pw + cx * 2 + dx] {
                            bits |= bit;
                        }
                    }
                }
                let c = cy * width + cx;
                let kind = (0..kinds[c].len()).max_by_key(|&k| kinds[c][k]).map(|k| mlv_core::VmaKind::ALL[k]);
                let mut style = Style::new();
                if let Some(k) = kind.filter(|_| kinds[c].iter().any(|&b| b > 0)) {
                    style = style.fg(to_color(kind_rgb(k), app.truecolor));
                }
                if in_view[c] {
                    style = style.bg(to_color((60, 60, 72), app.truecolor));
                }
                Span::styled(char::from_u32(0x2800 + bits).unwrap_or(' ').to_string(), style)
            })
            .collect();
        lines.push(Line::from(spans));
    }
    f.render_widget(Paragraph::new(lines), area);
}

/// The minimap's rows, below its title.
fn below_title(area: Rect) -> Rect {
    Rect { y: area.y + 1, height: area.height.saturating_sub(1), ..area }
}

/// The mappings that the minimap shows, one after the other.
///
/// Reservations without access hold no memory (glibc's arenas reserve 64 MiB
/// each), and the rings of memlive's own agent are not the program's: both
/// would only crowd out its memory.
fn end_to_end(view: &Model) -> Vec<&Vma> {
    view.vmas().filter(|v| v.start < 1 << 63 && !v.perms.is_none() && !v.is_the_agents()).collect()
}

/// The address of the byte `at` of those mappings laid end to end, if they are
/// that long.
pub(crate) fn address_at(view: &Model, mut at: u64) -> Option<u64> {
    for v in end_to_end(view) {
        if at < v.len() {
            return Some(v.start + at);
        }
        at -= v.len();
    }
    None
}

/// The minimap as an image, where the terminal shows images: a pixel per equal
/// share of the mapped bytes, as braille's dots, in the color of the kind of
/// memory there (the kind mode's), dimmed where nothing of it is in RAM,
/// lighter where the map looks. A title line, then the image.
pub(super) fn draw_minimap_image(f: &mut Frame, area: Rect, app: &App, g: crate::graphics::Graphics) {
    if area.height < 2 {
        return;
    }
    let view = app.view();
    let vmas = end_to_end(view);
    let total: u64 = vmas.iter().map(|v| v.len()).sum();
    let image_area = below_title(area);
    let (cell, w, h) = crate::graphics::image_size(g, image_area);
    let per_pixel = total.div_ceil((w as u64 * h as u64).max(1)).next_multiple_of(PAGE_SIZE);
    app.note(image_area, Spot::Minimap(per_pixel * w as u64 * cell.1 as u64, per_pixel * cell.0 as u64));
    let scanned = !view.residency().is_empty();
    f.render_widget(
        Line::styled(
            format!("minimap · 1 pixel = {} · bright: {} (M)", format_size_short(per_pixel), lit_by(app)),
            Style::new().fg(Color::White),
        ),
        Rect { height: 1, ..area },
    );
    if total == 0 {
        return;
    }
    let shown = app.shown.get();
    let make = |w: u32, h: u32| {
        use crate::graphics::{dim, lighten, pixel};
        let mut img = image::RgbImage::new(w, h);
        let (mut d, mut left, last) = (0u64, per_pixel, w as u64 * h as u64);
        // The pixel's kind: the mapping that gave it the most bytes.
        let (mut best, mut best_bytes, mut lit, mut looked) = (None, 0u64, false, false);
        let mut put = |d: u64, best: Option<mlv_core::VmaKind>, lit: bool, looked: bool| {
            let rgb = best.map_or((0, 0, 0), kind_rgb);
            let c = match (lit, looked) {
                (true, true) => lighten(rgb, 0.35),
                (true, false) => rgb,
                (false, true) => lighten(dim(rgb, 0.3), 0.25),
                (false, false) => dim(rgb, 0.3),
            };
            img.put_pixel((d % w as u64) as u32, (d / w as u64) as u32, pixel(c));
        };
        let arenas = view.arenas();
        for v in &vmas {
            let kind = arenas.kind_of(v);
            let mut pos = v.start;
            while pos < v.end && d < last {
                let take = (v.end - pos).min(left);
                let (s, e) = (pos, pos + take);
                if take > best_bytes {
                    (best, best_bytes) = (Some(kind), take);
                }
                lit |= !scanned || view.residency().counts(s, e).resident() > 0;
                looked |= shown.is_some_and(|(vs, ve)| s < ve && e > vs);
                pos = e;
                left -= take;
                if left == 0 {
                    put(d, best, lit, looked);
                    (d, left, best, best_bytes, lit, looked) = (d + 1, per_pixel, None, 0, false, false);
                }
            }
        }
        // The last pixel, which the mappings may not fill.
        if best.is_some() && d < last {
            put(d, best, lit, looked);
        }
        img
    };
    let stale = app.minimap_image.with(g, image_area, (view.generation(), view.last_ts_ns()), make, |protocol| {
        f.render_widget(ratatui_image::Image::new(protocol), image_area)
    });
    if let Some(at) = stale {
        app.chrome_by(at);
    }
}
