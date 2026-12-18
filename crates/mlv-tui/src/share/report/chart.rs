//! The report's charts: quantities over time, each in a band of its own with
//! its own scale, and the small curve of a site in a table.
//!
//! They are drawn as SVG and need no script: what the pointer is over is
//! shown by the style sheet, from a group for each part of the time that
//! holds the line, the points and the figures to show there. Every figure is
//! in a table below the chart too.

use mlv_core::units::format_size;

use crate::history::{Extremes, SiteSeries};
use crate::share::report::page::{Page, Shape};

/// The chart's width, and what its scales take on the left.
const WIDTH: f64 = 960.0;
const LEFT: f64 = 76.0;
const RIGHT: f64 = 12.0;

/// Above the bands, for the numbers of the moments marked; above each
/// band, for its name; a band; and below them, for the time.
const TOP: f64 = 18.0;
const NAME: f64 = 34.0;
const BAND: f64 = 140.0;
const BOTTOM: f64 = 26.0;

/// The parts of time a curve is drawn in.
pub const PARTS: usize = 288;

/// The parts the pointer tells apart: each a few pixels wide.
const POINTED: usize = 96;

/// Closer than this, two moments' numbers would lie on each other.
const NUMBER_WIDTH: f64 = 16.0;

/// A quantity over time.
pub struct Curve {
    pub name: &'static str,
    /// What the style sheet colors it by.
    pub class: Class,
    /// Its lowest and highest value in each of [`PARTS`] equal parts of the
    /// time; `None` where it is not known.
    pub parts: Vec<Option<Extremes>>,
    /// What to say beside its name.
    pub note: String,
}

/// The quantities drawn, each in the color that stands for it everywhere in
/// the report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    Rss,
    Heap,
}

/// The time drawn, in seconds from the start, and the moments marked in it,
/// in order. Each is numbered from 1, as in the list below the chart.
pub struct Time {
    pub seconds: f64,
    pub marked: Vec<f64>,
}

impl Time {
    fn x(&self, seconds: f64) -> f64 {
        LEFT + (WIDTH - LEFT - RIGHT) * (seconds / self.seconds.max(1e-9)).clamp(0.0, 1.0)
    }

    /// The moment a share of the time in, to the millisecond where all of it
    /// is short.
    pub fn moment(&self, share: f64) -> String {
        let digits = if self.seconds < 10.0 { 3 } else { 1 };
        format!("+{:.digits$}s", self.seconds * share)
    }
}

/// Draws `curves` one above the other over the same time.
pub fn over_time(page: &mut Page, time: &Time, curves: &[Curve]) {
    let height = TOP + curves.len() as f64 * (NAME + BAND) + BOTTOM;
    let bottom = height - BOTTOM;
    // Without moments, no room for their numbers.
    let above = if time.marked.is_empty() { TOP } else { 0.0 };
    page.numbers(
        "<div class=\"wide\"><svg class=\"chart\" viewBox=\"0 {} {} {}\" role=\"img\" aria-label=\"",
        &[above, WIDTH, height - above],
    );
    let names: Vec<&str> = curves.iter().map(|c| c.name).collect();
    page.text(format!("{} over time", names.join(" and "))).raw("\">\n");
    for t in time_ticks(time.seconds) {
        let x = time.x(t);
        page.numbers("<line class=\"grid\" x1=\"{}\" y1=\"{}\" x2=\"{}\" y2=\"{}\"/>", &[x, TOP + NAME, x, bottom]);
        page.numbers("<text class=\"tick\" x=\"{}\" y=\"{}\" text-anchor=\"middle\">", &[x, bottom + 18.0]);
        page.text(time_label(t, time.seconds)).raw("</text>\n");
    }
    // Behind the bands, whose names they would cross.
    let mut numbered = f64::MIN;
    for (i, &t) in time.marked.iter().enumerate() {
        let x = time.x(t);
        page.numbers("<line class=\"moment\" x1=\"{}\" y1=\"{}\" x2=\"{}\" y2=\"{}\"/>", &[x, TOP, x, bottom]);
        if x - numbered >= NUMBER_WIDTH {
            numbered = x;
            page.numbers("<text class=\"tick\" x=\"{}\" y=\"{}\" text-anchor=\"middle\">", &[x, TOP - 6.0]);
            page.text(i + 1).raw("</text>\n");
        }
    }
    let scales: Vec<Scale> = curves.iter().enumerate().map(|(i, c)| Scale::of(i, c)).collect();
    for (curve, scale) in curves.iter().zip(&scales) {
        band(page, curve, scale);
    }
    pointed_at(page, time, curves, &scales, bottom);
    page.raw("</svg></div>\n");
}

/// Where a band lies and what its height stands for.
struct Scale {
    top: f64,
    bottom: f64,
    /// The sizes its lines stand for, from 0 to the one at its top.
    lines: Vec<u64>,
}

impl Scale {
    fn of(i: usize, curve: &Curve) -> Scale {
        let top = TOP + NAME + i as f64 * (NAME + BAND);
        let highest = curve.parts.iter().flatten().map(|e| e.max).max().unwrap_or(0);
        Scale { top, bottom: top + BAND, lines: size_ticks(highest) }
    }

    fn y(&self, bytes: u64) -> f64 {
        let full = self.lines.last().copied().unwrap_or(1).max(1);
        self.bottom - (self.bottom - self.top) * bytes as f64 / full as f64
    }
}

/// The middle of part `i` of `n` across the chart.
fn middle(i: usize, n: usize) -> f64 {
    LEFT + (WIDTH - LEFT - RIGHT) * (i as f64 + 0.5) / n as f64
}

/// One curve: its scale, the range it took in each part of the time, and
/// the highest values as a line, so that no peak is missed.
fn band(page: &mut Page, curve: &Curve, scale: &Scale) {
    page.numbers("<text class=\"name\" x=\"{}\" y=\"{}\">", &[LEFT, scale.top - 12.0]);
    page.text(curve.name).raw(" <tspan class=\"soft\">").text(&curve.note).raw("</tspan></text>\n");
    for (i, &bytes) in scale.lines.iter().enumerate() {
        let y = scale.y(bytes);
        let line = if i == 0 {
            "<line class=\"axis\" x1=\"{}\" y1=\"{}\" x2=\"{}\" y2=\"{}\"/>"
        } else {
            "<line class=\"grid\" x1=\"{}\" y1=\"{}\" x2=\"{}\" y2=\"{}\"/>"
        };
        page.numbers(line, &[LEFT, y, WIDTH - RIGHT, y]);
        page.numbers("<text class=\"tick\" x=\"{}\" y=\"{}\" text-anchor=\"end\">", &[LEFT - 8.0, y + 4.0]);
        page.text(format_size(bytes)).raw("</text>\n");
    }
    let (mut area, mut range, mut line) = (Shape::default(), Shape::default(), Shape::default());
    let n = curve.parts.len();
    let mut i = 0;
    while i < n {
        // A stretch of time in which the value is known.
        let known = curve.parts[i..].iter().map_while(|p| *p).count();
        if known == 0 {
            i += 1;
            continue;
        }
        let points: Vec<(f64, f64, f64)> = (i..i + known)
            .filter_map(|p| curve.parts[p].map(|e| (middle(p, n), scale.y(e.max), scale.y(e.min))))
            .collect();
        let (first, last) = (points[0].0, points[points.len() - 1].0);
        for (k, &(x, high, _)) in points.iter().enumerate() {
            for shape in [&mut area, &mut range, &mut line] {
                if k == 0 { shape.start(x, high) } else { shape.to(x, high) }
            }
        }
        area.to(last, scale.bottom);
        area.to(first, scale.bottom);
        area.close();
        points.iter().rev().for_each(|&(x, _, low)| range.to(x, low));
        range.close();
        i += known;
    }
    if line.is_empty() {
        return;
    }
    let (open, next) = match curve.class {
        Class::Rss => ("<g class=\"rss\"><path class=\"area\" d=\"", "\"/><path class=\"range\" d=\""),
        Class::Heap => ("<g class=\"heap\"><path class=\"area\" d=\"", "\"/><path class=\"range\" d=\""),
    };
    page.shape(open, &area, next).shape("", &range, "\"/><path class=\"line\" d=\"").shape("", &line, "\"/></g>\n");
}

/// What is shown where the pointer is: a line through the bands, a point on
/// each curve, and their figures.
fn pointed_at(page: &mut Page, time: &Time, curves: &[Curve], scales: &[Scale], bottom: f64) {
    const BOX: f64 = 176.0;
    let width = (WIDTH - LEFT - RIGHT) / POINTED as f64;
    for i in 0..POINTED {
        // The highest of the parts under the pointer, as the line draws
        // them.
        let values: Vec<Option<Extremes>> = curves.iter().map(|c| folded(&c.parts, i, POINTED)).collect();
        if values.iter().all(Option::is_none) {
            continue;
        }
        let x = middle(i, POINTED);
        page.numbers(
            "<g class=\"at\"><rect class=\"hit\" x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\"/>",
            &[x - width / 2.0, TOP, width, bottom - TOP],
        );
        page.numbers(
            "<g class=\"shown\"><line class=\"cross\" x1=\"{}\" y1=\"{}\" x2=\"{}\" y2=\"{}\"/>",
            &[x, TOP, x, bottom],
        );
        for ((curve, scale), value) in curves.iter().zip(scales).zip(&values) {
            if let Some(v) = value {
                let point = match curve.class {
                    Class::Rss => "<circle class=\"rss\" cx=\"{}\" cy=\"{}\" r=\"4\"/>",
                    Class::Heap => "<circle class=\"heap\" cx=\"{}\" cy=\"{}\" r=\"4\"/>",
                };
                page.numbers(point, &[x, scale.y(v.max)]);
            }
        }
        // Beside the line, on the side with more room.
        let left = if x < WIDTH / 2.0 { x + 10.0 } else { x - 10.0 - BOX };
        let high = 26.0 + 18.0 * curves.len() as f64;
        page.numbers(
            "<rect class=\"box\" x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" rx=\"4\"/>",
            &[left, TOP + 4.0, BOX, high],
        );
        page.numbers("<text class=\"soft\" x=\"{}\" y=\"{}\">", &[left + 10.0, TOP + 21.0]);
        page.text(time.moment((i as f64 + 0.5) / POINTED as f64)).raw("</text>");
        for (k, (curve, value)) in curves.iter().zip(&values).enumerate() {
            let y = TOP + 39.0 + 18.0 * k as f64;
            page.numbers("<text x=\"{}\" y=\"{}\">", &[left + 10.0, y]);
            page.text(curve.name).raw("</text>");
            page.numbers("<text class=\"value\" x=\"{}\" y=\"{}\" text-anchor=\"end\">", &[left + BOX - 10.0, y]);
            page.text(value.map_or("not known".into(), |v| format_size(v.max))).raw("</text>");
        }
        page.raw("</g></g>\n");
    }
}

/// The lowest and highest values of `parts` in part `i` of `n` of the time.
pub fn folded(parts: &[Option<Extremes>], i: usize, n: usize) -> Option<Extremes> {
    let (from, to) = (i * parts.len() / n, ((i + 1) * parts.len() / n).min(parts.len()));
    let mut all = Extremes::EMPTY;
    parts[from..to].iter().flatten().for_each(|e| all.merge(e));
    (!all.is_empty()).then_some(all)
}

/// A site's live bytes from `from` to `to`, as a small curve without a
/// scale: the table gives its figures.
pub fn small_curve(page: &mut Page, series: &SiteSeries, from: u64, to: u64) {
    const POINTS: u64 = 56;
    const SIZE: (f64, f64) = (112.0, 22.0);
    let span = to.saturating_sub(from);
    let values: Vec<u64> = (0..=POINTS)
        .map(|i| series.at(from + (span as u128 * i as u128 / POINTS as u128) as u64).unwrap_or(0))
        .collect();
    let highest = values.iter().copied().max().unwrap_or(0).max(1);
    let (mut area, mut line) = (Shape::default(), Shape::default());
    for (i, &v) in values.iter().enumerate() {
        let x = 1.0 + (SIZE.0 - 2.0) * i as f64 / POINTS as f64;
        let y = SIZE.1 - 1.0 - (SIZE.1 - 3.0) * v as f64 / highest as f64;
        if i == 0 {
            area.start(x, SIZE.1 - 1.0);
            line.start(x, y);
        } else {
            line.to(x, y);
        }
        area.to(x, y);
    }
    area.to(SIZE.0 - 1.0, SIZE.1 - 1.0);
    area.close();
    page.raw("<svg class=\"small heap\" viewBox=\"0 0 112 22\" aria-hidden=\"true\"><path class=\"area\" d=\"")
        .shape("", &area, "\"/><path class=\"line\" d=\"")
        .shape("", &line, "\"/></svg>");
}

/// The moments to name along `seconds` of time: eight at most, round, from
/// 0.
fn time_ticks(seconds: f64) -> Vec<f64> {
    const STEPS: [f64; 16] = [
        10.0, 15.0, 30.0, 60.0, 120.0, 300.0, 600.0, 900.0, 1800.0, 3600.0, 7200.0, 10800.0, 21600.0, 43200.0, 86400.0,
        172800.0,
    ];
    let most = seconds / 8.0;
    let step = match STEPS.iter().find(|&&s| s >= most) {
        // Below ten seconds, a 1, a 2 or a 5 of any size.
        Some(_) if most <= 5.0 => {
            let power = 10f64.powf(most.max(1e-9).log10().floor());
            [1.0, 2.0, 5.0, 10.0].map(|m| m * power).into_iter().find(|&s| s >= most).unwrap_or(power * 10.0)
        }
        Some(&s) => s,
        None => (most / 86400.0).ceil() * 86400.0,
    };
    (0..).map(|i| i as f64 * step).take_while(|&t| t <= seconds * 1.000_001).take(9).collect()
}

/// The moment `t` of `total` seconds, in the units that fit the total.
fn time_label(t: f64, total: f64) -> String {
    let whole = t.round() as u64;
    let (hours, minutes, seconds) = (whole / 3600, whole / 60 % 60, whole % 60);
    match () {
        _ if t == 0.0 => "0 s".into(),
        _ if total <= 120.0 => {
            let text = format!("{t:.3}");
            format!("{} s", text.trim_end_matches('0').trim_end_matches('.'))
        }
        _ if hours == 0 && seconds == 0 => format!("{minutes} min"),
        _ if hours == 0 => format!("{minutes} min {seconds} s"),
        _ if minutes == 0 => format!("{hours} h"),
        _ => format!("{hours} h {minutes} min"),
    }
}

/// The sizes to name up to `highest`: 0 and up to four more, as far apart
/// as a power of two, so that each is a round size.
fn size_ticks(highest: u64) -> Vec<u64> {
    let step = highest.div_ceil(4).max(1).checked_next_power_of_two().unwrap_or(1 << 63);
    (0..=highest.div_ceil(step).max(1)).map(|i| i.saturating_mul(step)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_and_sizes_are_named_round() {
        let labels = |s: f64| time_ticks(s).into_iter().map(|t| time_label(t, s)).collect::<Vec<_>>();
        assert_eq!(labels(62.0), ["0 s", "10 s", "20 s", "30 s", "40 s", "50 s", "60 s"]);
        assert_eq!(labels(0.35), ["0 s", "0.05 s", "0.1 s", "0.15 s", "0.2 s", "0.25 s", "0.3 s", "0.35 s"]);
        assert_eq!(labels(5400.0), ["0 s", "15 min", "30 min", "45 min", "1 h", "1 h 15 min", "1 h 30 min"]);
        assert!(time_ticks(1e7).len() <= 9);
        let moment = |seconds| Time { seconds, marked: Vec::new() }.moment(0.5);
        assert_eq!((moment(0.35), moment(62.0)), ("+0.175s".into(), "+31.0s".into()));
        assert_eq!(size_ticks(100 << 20), [0, 32 << 20, 64 << 20, 96 << 20, 128 << 20]);
        assert_eq!(size_ticks(0), [0, 1]);
        assert!(size_ticks(u64::MAX).len() >= 2);
    }

    /// A peak that lasts an instant is as high in the line as it was, and
    /// what the pointer shows there says so.
    #[test]
    fn a_short_peak_is_drawn_whole() {
        let mut parts = vec![Some(Extremes::point(1 << 20)); PARTS];
        parts[100] = Some(Extremes { min: 1 << 20, max: 4 << 20, last: 1 << 20 });
        let curve = Curve { name: "Live heap", class: Class::Heap, parts, note: String::new() };
        let mut page = Page::default();
        over_time(&mut page, &Time { seconds: 10.0, marked: vec![2.0] }, &[curve]);
        let html = page.into_string();
        let top = TOP + NAME;
        assert!(html.contains(&format!("L{} {top}L", ((middle(100, PARTS) * 10.0).round() / 10.0))), "{html}");
        assert!(html.contains("text-anchor=\"end\">4 MiB</text></g></g>"), "{html}");
        assert_eq!(html.matches("class=\"at\"").count(), POINTED);
    }

    /// Where a value is not known there is a gap, not a line through
    /// nothing.
    #[test]
    fn what_is_not_known_is_a_gap() {
        let mut parts = vec![Some(Extremes::point(5)); 10];
        parts[4] = None;
        let curve = Curve { name: "x", class: Class::Rss, parts, note: String::new() };
        let mut page = Page::default();
        band(&mut page, &curve, &Scale::of(0, &curve));
        let html = page.into_string();
        let line = html.split("class=\"line\" d=\"").nth(1).unwrap();
        assert_eq!(line.matches('M').count(), 2, "{html}");
    }
}
