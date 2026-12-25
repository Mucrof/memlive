//! The report of a recording: a page in one file, which any browser opens
//! without a network, for someone who has no memlive at hand.
//!
//! It is made from a replay ([`App::replaying`]) and by the functions that
//! draw one, so that its figures are a replay's. It answers in the order a
//! reader asks:
//!
//! 1. what program it was, how it ended, and the figures that matter;
//! 2. what was not seen, at the top if anything was, since it makes the
//!    rest doubtful;
//! 3. what the heap held at the end, and what of it leaked;
//! 4. the wrong frees;
//! 5. memory over time;
//! 6. the allocation sites with their call paths: live at the end, growing,
//!    and at the peak;
//! 7. what the collectors said, and how the recording was made.
//!
//! Call paths and the charts' figures are folded, and open without a
//! script.

use std::collections::HashMap;

use anyhow::Result;
use mlv_core::Model;
use mlv_core::heap::{Heap, HeapError, HeapErrorKind, Omitted, StackId};
use mlv_core::leaks::{Held, Outcome};
use mlv_core::units::{about_size, counted, format_size};
use mlv_format::{ChunkKind, Header};

use crate::app::App;
use crate::heap_end::{
    HeapEnd, LEAKED_MEANS, from_start, leaked_with_others, lost_by_site, place_in_file, site_in_words,
};
use crate::heapview::{
    SiteRow, SiteSort, callers, error_summary, lifetime_range, location, short_name, site_name, site_paths,
    site_rows_with, temporary_percent,
};
use crate::history::{Extremes, Moment, TREND_MIN_NS};
use crate::messages::{DOUBTFUL, loss_lines, utc};
use crate::share::page_head;
use crate::share::report::chart::{Class, Curve, PARTS, Time, folded, over_time, small_curve};
use crate::share::report::page::Page;

mod chart;
mod page;

/// Sites in a table, and call paths under each: those with the most.
const MOST_SITES: usize = 25;
const MOST_GROWING: usize = 10;
const MOST_PATHS: usize = 8;

/// Kinds of wrong frees shown, each with its call stacks.
const MOST_ERRORS: usize = 30;

/// Moments numbered in the chart.
const MOST_MOMENTS: usize = 40;

/// Rows of the chart's figures as a table.
const FIGURES: usize = 24;

/// What the report says of the recording itself.
pub struct About<'a> {
    pub header: &'a Header,
    /// The file was not closed properly: how many bytes of it could not be
    /// read.
    pub unread: Option<u64>,
    /// It was read without what tells of the person who recorded it (see
    /// `mlv_format::Reader::redacted`).
    pub redacted: bool,
}

/// What stands for the heap's sections in a recording without allocations, and
/// why it has none.
fn untraced(page: &mut Page, why: Option<&str>) {
    page.raw("<section><h2>The heap</h2><p>memlive did not trace allocations in this recording. ");
    match why {
        Some(why) => page.around("The reason: ", why, "."),
        None => page.raw("To trace them, start the program with <code>memlive run</code>, or attach as root."),
    };
    page.raw("</p></section>\n");
}

/// The report of the recording that `app` replays, whose sites are those
/// live at `at`: at its end, if none is given. An error if what it tells of
/// could not all be read.
pub fn html(app: &mut App, about: &About, at: Option<u64>) -> Result<String> {
    app.finish_samples();
    let start = app.timeline.start.unwrap_or(0);
    let mut page = Page::default();
    page.raw("<main>\n");
    // A replay starts at the recording's end, which says how it all went.
    let mut end = HeapEnd::of(app.view(), start);
    if let Some(end) = &mut end {
        end.growing(&app.timeline);
    }
    heading(&mut page, app, about, end.as_ref());
    missing(&mut page, app, about);
    if let Some(end) = &end {
        at_the_end(&mut page, app.view(), end);
        wrong_frees(&mut page, app);
    }
    over_the_recording(&mut page, app);
    let traced_from = app.view().heap().since_ns;
    if let Some(end) = &end {
        // Goes to other moments, so it comes after all that tells of the end.
        sites(&mut page, app, at, end.all_known);
    } else {
        untraced(&mut page, app.view().ledger().why_untraced());
    }
    said(&mut page, app);
    how(&mut page, app, about, traced_from);
    page.around("<footer>Created from a recording by memlive ", env!("CARGO_PKG_VERSION"), ". ");
    page.raw("1 KiB is 1024 bytes. Times count from the start of the recording.</footer>\n</main>\n");
    let title = format!("{}: memlive report", app.target.titled());
    let mut out = page_head(&title, include_str!("report.css"));
    out.push_str(&page.into_string());
    out.push_str("</body>\n</html>\n");
    app.read_whole()?;
    Ok(out)
}

/// `ts` as a replay tells it, from the start of the recording.
fn at(app: &App, ts: u64) -> String {
    from_start(ts, app.timeline.start.unwrap_or(ts))
}

/// What program it was, how it ended, and its main figures.
fn heading(page: &mut Page, app: &App, about: &About, end: Option<&HeapEnd>) {
    let (h, model) = (about.header, app.view());
    page.around("<h1>", &h.target_name, "</h1>\n");
    if !h.target_cmdline.is_empty() {
        page.around("<code class=\"command\">", &h.target_cmdline, "</code>\n");
    }
    let seconds = app.timeline.rel(app.timeline.end);
    // Its first moment, not the recorder's: a recording may hold the latest
    // minutes of days alone.
    let start = app.timeline.start.unwrap_or(h.monotonic_at_creation_ns);
    let made = utc(h.created_unix_ms + start.saturating_sub(h.monotonic_at_creation_ns) / 1_000_000);
    let made = made.get(..19).unwrap_or(&made).replace('T', " ");
    let other = model.execs().last().filter(|(_, name)| **name != *h.target_name);
    let ran = other.map(|(_, name)| format!(", which later executed {name}")).unwrap_or_default();
    let how = match (h.launched, h.parent_pid) {
        (_, Some(parent)) => format!("a child of process {parent}"),
        (true, None) => "started by memlive".into(),
        (false, None) => "which was already running".into(),
    };
    let of = match h.created_unix_ms {
        // The beginning of the file could not be read.
        0 => {
            format!(
                "The file does not say which process this is or when it was recorded. The recording is {seconds:.1} s \
                 long."
            )
        }
        _ => {
            format!("Process {}{ran}, {how}; recorded from {made} UTC for {seconds:.1} s on {}.", h.target_pid, h.host)
        }
    };
    page.around("<p class=\"soft\">", of, "</p>\n");
    let ended = match (end, model.exited()) {
        (Some(end), _) => end.ended.clone(),
        (None, Some(exit)) => exit.sentence(),
        (None, None) => "was still running when the recording stopped".into(),
    };
    page.around("<p>The program <strong>", ended, "</strong>.</p>\n<div class=\"tiles\">\n");
    if let Some(end) = end {
        match end.leaks {
            Some((leaked, _)) if leaked.blocks > 0 => tile(
                page,
                "Leaked",
                Mark::Bad,
                format_size(leaked.bytes),
                format!("in {}", counted(leaked.blocks, "block")),
            ),
            Some(_) if end.all_known => {
                tile(page, "Leaked", Mark::Good, "Nothing".into(), "in the scan at its exit".into())
            }
            Some(_) => tile(page, "Leaked", Mark::None, "Not known".into(), "memlive did not see every block".into()),
            None => tile(page, "Leaked", Mark::None, "Not known".into(), "there was no leak scan".into()),
        }
        let heap = model.heap();
        let (own, peak) = (heap.own_total(), heap.peak());
        tile(
            page,
            "Live heap at the end",
            Mark::None,
            format_size(own.live_bytes),
            format!("in {}", counted(own.live_count, "block")),
        );
        let when = match peak {
            _ if peak.bytes == 0 => "memlive traced no allocations".into(),
            _ if peak.ts_ns < start => "before the recording starts".into(),
            _ => format!("at {}", at(app, peak.ts_ns)),
        };
        tile(page, "Largest live heap", Mark::None, format_size(peak.bytes), when);
        tile(page, "Allocations", Mark::None, own.allocs.to_string(), counted(own.frees, "free"));
        match (heap.own_errors(), heap.checks_frees()) {
            (0, true) => tile(page, "Bad frees", Mark::Good, "None".into(), "memlive checked every free".into()),
            (0, false) => {
                tile(page, "Bad frees", Mark::None, "Not known".into(), "memlive did not see every block".into())
            }
            (n, _) => tile(page, "Bad frees", Mark::Bad, n.to_string(), "double or invalid".into()),
        }
    }
    // The peak, or the highest that was read: an exec starts the peak anew.
    let c = model.counters();
    let highest = app.timeline.rss.iter().map(|e| e.max).fold(c.rss_peak, u64::max);
    // Of the process's whole life, which the recording may hold a part of. The
    // line may break, but not within the size.
    let end = format!("since it started; {} at the end", format_size(c.rss).replace(' ', "\u{a0}"));
    tile(page, "Most memory in RAM (RSS)", Mark::None, format_size(highest), end);
    page.raw("</div>\n");
}

/// What a figure's mark says beside it.
enum Mark {
    None,
    Good,
    Bad,
}

fn tile(page: &mut Page, name: &'static str, mark: Mark, figure: String, note: String) {
    page.around("<div class=\"tile\"><div>", name, "</div>");
    page.raw(match mark {
        Mark::None => "<strong>",
        Mark::Good => "<strong class=\"good\">",
        Mark::Bad => "<strong class=\"bad\">",
    });
    page.text(figure).raw("</strong>").around("<div>", note, "</div></div>\n");
}

/// What was not seen, before anything that it makes doubtful. Without
/// losses, that there were none.
fn missing(page: &mut Page, app: &App, about: &About) {
    let mut lines = loss_lines(app.session_ledger(), app.timeline.start.unwrap_or(0));
    if let Some(bytes) = about.unread {
        lines.insert(
            0,
            match bytes {
                0 => "the recording was not closed properly, so its end is missing".into(),
                n => format!(
                    "the recording was not closed properly, and memlive could not read {} of it",
                    format_size(n)
                ),
            },
        );
    }
    if about.header.origin.doubtful {
        lines.insert(0, DOUBTFUL.into());
    }
    match app.view().heap().omitted() {
        Some(Omitted::AllBut(kept)) => {
            lines.push(format!("the recording only has some of the heap's blocks: {kept}"));
        }
        Some(Omitted::FromNew) => lines.push(
            "the recording has no heap blocks that the program allocated with `new`, because memlive did not trace \
             them"
                .into(),
        ),
        Some(Omitted::SmallerThan(size)) => {
            lines.push(format!(
                "the recording has no heap blocks smaller than {}, because of --min-alloc",
                format_size(size)
            ));
        }
        None => {}
    }
    if let Some(p) = app.player.as_ref().filter(|p| p.snapshots_only()) {
        let n = p.reader().chunks().iter().filter(|c| c.kind == ChunkKind::Keyframe).count() as u64;
        lines
            .push(format!("the recording only has {}, so changes between them may be missing", counted(n, "snapshot")));
    }
    if lines.is_empty() {
        page.raw("<p class=\"good\">memlive did not lose any data.</p>\n");
        return;
    }
    page.raw(
        "<section class=\"notice\"><h2>Some data is missing</h2><p>Some of the numbers below may be wrong \
              because of this.</p><ul>\n",
    );
    lines.iter().for_each(|l| {
        page.around("<li>", l, "</li>\n");
    });
    page.raw("</ul></section>\n");
}

/// What the heap held at the end, and what of it leaked, by site.
fn at_the_end(page: &mut Page, model: &Model, end: &HeapEnd) {
    page.raw("<section><h2>The heap at the end</h2>\n");
    for sentence in end.sentences() {
        page.around("<p>", capital(sentence), ".</p>\n");
    }
    let found = model.exit_scan().map(|s| &s.outcome);
    if let (Some(Outcome::Found(leaks)), Some(_)) = (found, end.leaks)
        && leaks.leaked.blocks > 0
    {
        if let Some(lost) = leaked_with_others(leaks) {
            page.raw("<h3>Lost, by allocation site</h3>\n<div class=\"wide\"><table><tr><th class=\"name\">Site and its call paths</th><th>Lost</th><th>Blocks</th><th>Leaked with them</th></tr>\n");
            let stacks: Vec<(StackId, Held)> = lost.stacks.iter().map(|from| (from.stack, from.blocks)).collect();
            let mut paths: HashMap<String, Vec<Path>> =
                by_site(model, &stacks).into_iter().map(|s| (s.name, s.paths)).collect();
            let sites = lost_by_site(model, lost);
            for site in sites.iter().take(MOST_SITES) {
                page.raw("<tr>");
                site_cell(page, model, &site.name, &paths.remove(&site.name).unwrap_or_default());
                page.around("<td>", format_size(site.blocks.bytes), "</td>");
                page.around("<td>", site.blocks.blocks, "</td>");
                page.around("<td>", format_size(site.with_them.bytes), "</td></tr>\n");
            }
            page.raw("</table></div>\n");
            more(page, sites.get(MOST_SITES..).unwrap_or_default().iter().map(|s| s.blocks));
        }
        page.raw("<h3>Leaked, by allocation site</h3>\n<div class=\"wide\"><table><tr><th class=\"name\">Site and its call paths</th><th>Leaked</th><th>Share</th><th>Blocks</th></tr>\n");
        let sites = by_site(model, &leaks.stacks);
        for site in sites.iter().take(MOST_SITES) {
            page.raw("<tr>");
            site_cell(page, model, &site.name, &site.paths);
            page.around("<td>", format_size(site.held.bytes), "</td>");
            page.around("<td>", share(site.held.bytes, leaks.leaked.bytes), "</td>");
            page.around("<td>", site.held.blocks, "</td></tr>\n");
        }
        page.raw("</table></div>\n");
        more(page, sites.get(MOST_SITES..).unwrap_or_default().iter().map(|s| s.held));
        page.around("<p class=\"soft\">", LEAKED_MEANS.trim_matches(['(', ')']), "</p>\n");
    }
    page.raw("</section>\n");
}

/// Says how many sites a table leaves out, and what they hold.
fn more(page: &mut Page, rest: impl ExactSizeIterator<Item = Held>) {
    let n = rest.len();
    if n == 0 {
        return;
    }
    let all = rest.fold(Held::default(), |t, h| Held { bytes: t.bytes + h.bytes, blocks: t.blocks + h.blocks });
    let sites = if n == 1 { "One more site holds" } else { "more sites hold" };
    let count = if n == 1 { String::new() } else { format!("{n} ") };
    page.around("<p class=\"soft\">", format!("{count}{sites} {}.", all.words()), "</p>\n");
}

/// Memory over time, with the moments marked.
fn over_the_recording(page: &mut Page, app: &App) {
    let timeline = &app.timeline;
    let Some(start) = timeline.start else { return };
    // Beyond the last event, which is in it.
    let end = timeline.end.max(start) + 1;
    let curve = |name, class, series: &[Extremes]| {
        let parts = timeline.extremes(series, start, end, PARTS);
        let highest = parts.iter().flatten().map(|e| e.max).max();
        let note = highest.map(|b| format!("at most {}", format_size(b))).unwrap_or_default();
        Curve { name, class, parts, note }
    };
    let mut curves = vec![curve("In RAM (RSS)", Class::Rss, &timeline.rss)];
    if timeline.heap_traced() {
        curves.push(curve("Live heap", Class::Heap, &timeline.heap));
    }
    curves.retain(|c| c.parts.iter().any(Option::is_some));
    if curves.is_empty() {
        return;
    }
    // The user's marks and the programs executed first: a program can set
    // thousands of its own.
    let execs = timeline.execs.iter().map(|(t, name)| (false, *t, format!("executes {name}")));
    let mut moments: Vec<(bool, u64, String)> =
        timeline.marks.iter().map(|m| (!m.own, m.t, m.label.to_string())).chain(execs).collect();
    moments.sort();
    let left_out = moments.len().saturating_sub(MOST_MOMENTS);
    moments.truncate(MOST_MOMENTS);
    moments.sort_by_key(|(_, t, _)| *t);
    let time = Time {
        seconds: (end - start) as f64 / 1e9,
        marked: moments.iter().map(|(_, t, _)| t.saturating_sub(start) as f64 / 1e9).collect(),
    };
    page.raw(
        "<section><h2>Memory over time</h2><p class=\"soft\">Each line shows the highest value at that time, \
              and the shade below it shows the lowest. Move the mouse over the chart to see the numbers.</p>\n",
    );
    over_time(page, &time, &curves);
    if !moments.is_empty() {
        page.raw("<ol class=\"moments\">\n");
        for (_, t, what) in &moments {
            page.around("<li>", what, " ").around("<span class=\"soft\">", at(app, *t), "</span></li>\n");
        }
        page.raw("</ol>\n");
        if left_out > 0 {
            page.around("<p class=\"soft\">", format!("{left_out} more marks are not shown."), "</p>\n");
        }
    }
    page.raw(
        "<details><summary>Show the numbers as a table</summary><div class=\"wide\"><table><tr><th \
              class=\"name\">Up to</th>",
    );
    for c in &curves {
        page.around("<th>", c.name, ", lowest</th>").around("<th>", c.name, ", highest</th>");
    }
    page.raw("</tr>\n");
    for i in 0..FIGURES {
        page.around("<tr><td class=\"name\">", time.moment((i + 1) as f64 / FIGURES as f64), "</td>");
        for c in &curves {
            let value = folded(&c.parts, i, FIGURES);
            let size = |f: fn(&Extremes) -> u64| value.as_ref().map(|v| format_size(f(v)));
            page.around("<td>", size(|v| v.min).unwrap_or_default(), "</td>");
            page.around("<td>", size(|v| v.max).unwrap_or_default(), "</td>");
        }
        page.raw("</tr>\n");
    }
    page.raw("</table></div></details></section>\n");
}

/// The allocation sites: those live at the moment asked for, those that
/// only grew up to it, and those live at the peak. `all_known` tells whether
/// memlive knew every block of the program.
fn sites(page: &mut Page, app: &mut App, moment: Option<u64>, all_known: bool) {
    if let Some(t) = moment {
        app.follow_moment(Moment::At(t));
    }
    // A recording of snapshots alone knows no other state.
    let snapshots = app.player.as_ref().is_some_and(|p| p.snapshots_only());
    let when = match moment {
        Some(_) if snapshots => format!("at the snapshot of {}", at(app, app.view().last_ts_ns())),
        Some(t) => format!("at {}", at(app, t)),
        None => "at the end".into(),
    };
    let heap = app.view().heap();
    let trends = app.timeline.site_trends(app.playhead());
    let rows = site_rows_with(heap, None, SiteSort::Live, Some(&trends));
    let total = *heap.total();
    page.raw(
        "<section><h2>Allocation sites</h2><p class=\"soft\">A site is the function that asked for the memory. \
              Click a site to see which functions called it.</p>\n",
    );
    page.around("<h3>Sites with the most memory ", &when, "</h3>\n");
    if rows.iter().all(|r| r.live_count == 0) {
        page.raw(match all_known {
            true => "<p>None: every block had been freed.</p>\n",
            false => "<p>None: memlive knew of no live block.</p>\n",
        });
    } else {
        site_table(page, app, rows.iter().filter(|r| r.live_count > 0), total.live_bytes);
    }
    let growing = site_rows_with(heap, None, SiteSort::GrowthRate, Some(&trends));
    let growing: Vec<&SiteRow> =
        growing.iter().filter(|r| r.trend.is_some_and(|t| t.only_grows)).take(MOST_GROWING).collect();
    page.raw("<h3>Sites that keep growing</h3>\n");
    if growing.is_empty() {
        let seconds = TREND_MIN_NS / 1_000_000_000;
        page.around("<p>None. memlive needs ", seconds, " seconds of data to tell whether a site keeps growing.</p>\n");
    } else {
        page.raw(
            "<p class=\"soft\">The memory of these sites never really went down, and it was still growing at \
                  the end. This can be a leak.",
        );
        if growing.iter().any(|r| r.trend.is_some_and(|t| t.per_minute().is_none())) {
            page.raw(" To say how fast a site grows, memlive needs a minute of data.");
        }
        page.raw(
            "</p>\n<div class=\"wide\"><table><tr><th class=\"name\">Site and its call paths</th>\
                  <th>Grows by</th><th>Live</th><th>Over time</th></tr>\n",
        );
        for r in growing {
            page.raw("<tr>");
            site_cell(page, app.view(), &r.name, &paths(heap, r));
            match r.trend.and_then(|t| t.per_minute()) {
                Some(bytes) => page.around("<td>", about_size(bytes), " per minute</td>"),
                None => page.raw("<td>not known yet</td>"),
            };
            page.around("<td>", format_size(r.live_bytes), "</td><td>");
            curve_of(page, app, r);
            page.raw("</td></tr>\n");
        }
        page.raw("</table></div>\n");
    }
    // What was live when the heap was largest: at the end most of it may
    // have been freed. That moment may lie between two snapshots, or before
    // the recording.
    let peak = heap.peak();
    let recorded = !snapshots && app.timeline.start.is_some_and(|start| start <= peak.ts_ns);
    if moment.is_none() && recorded && peak.bytes > total.live_bytes {
        app.follow_moment(Moment::At(peak.ts_ns));
        let heap = app.view().heap();
        let total = heap.total().live_bytes;
        let rows = site_rows_with(heap, None, SiteSort::Live, None);
        page.around("<h3>Sites with the most memory at the peak, ", at(app, peak.ts_ns), "</h3>\n");
        page.raw("<div class=\"wide\"><table><tr><th class=\"name\">Site and its call paths</th><th>Live</th><th>Share</th><th>Blocks</th></tr>\n");
        let live: Vec<&SiteRow> = rows.iter().filter(|r| r.live_count > 0).collect();
        for r in live.iter().take(MOST_SITES) {
            page.raw("<tr>");
            site_cell(page, app.view(), &r.name, &paths(heap, r));
            page.around("<td>", format_size(r.live_bytes), "</td>").around("<td>", share(r.live_bytes, total), "</td>");
            page.around("<td>", r.live_count, "</td></tr>\n");
        }
        page.raw("</table></div>\n");
        more(page, live.get(MOST_SITES..).unwrap_or_default().iter().map(|r| held(r)));
    }
    page.raw("</section>\n");
}

/// The table of sites with all that a replay's Sites tab says of each.
fn site_table<'a>(page: &mut Page, app: &App, rows: impl Iterator<Item = &'a SiteRow>, total: u64) {
    page.raw("<div class=\"wide\"><table><tr><th class=\"name\">Site and its call paths</th><th>Live</th><th>Share</th><th>Over time</th><th>Blocks</th><th>Allocations</th><th>Frees</th><th>Allocated</th><th>Temporary</th><th>Median life</th></tr>\n");
    let rows: Vec<&SiteRow> = rows.collect();
    for r in rows.iter().take(MOST_SITES) {
        page.raw("<tr>");
        site_cell(page, app.view(), &r.name, &paths(app.view().heap(), r));
        page.around("<td>", format_size(r.live_bytes), "</td>");
        page.around("<td>", share(r.live_bytes, total), "</td><td>");
        curve_of(page, app, r);
        page.around("</td><td>", r.live_count, "</td>").around("<td>", r.allocs, "</td>");
        page.around("<td>", r.frees, "</td>").around("<td>", format_size(r.allocated_bytes), "</td>");
        let temporary = temporary_percent(&r.lifetimes, r.allocs).map(|p| format!("{p}%")).unwrap_or_default();
        page.around("<td>", temporary, "</td>");
        let life = r.lifetimes.median_bucket().map(lifetime_range).unwrap_or_default();
        page.around("<td>", life, "</td></tr>\n");
    }
    page.raw("</table></div>\n");
    more(page, rows.get(MOST_SITES..).unwrap_or_default().iter().map(|r| held(r)));
    page.raw(
        "<p class=\"soft\">Temporary: blocks that a thread freed before it allocated anything else. Median \
              life: how long a typical block lived before it was freed.</p>\n",
    );
}

fn held(r: &SiteRow) -> Held {
    Held { bytes: r.live_bytes, blocks: r.live_count }
}

/// The small curve of a site's live bytes over the whole recording.
fn curve_of(page: &mut Page, app: &App, r: &SiteRow) {
    if let (Some(series), Some(start)) = (app.timeline.sites.get(&r.name), app.timeline.start) {
        small_curve(page, series, start, app.timeline.end);
    }
}

/// `part` of `all` in percent.
fn share(part: u64, all: u64) -> String {
    if all == 0 { String::new() } else { format!("{:.0}%", 100.0 * part as f64 / all as f64) }
}

/// A call path to a site: what it holds, and one of its call stacks.
struct Path {
    held: Held,
    /// Allocations made through it, where that is known.
    allocs: Option<u64>,
    stack: StackId,
}

/// The call paths of the site `r`, those that hold the most first.
fn paths(heap: &Heap, r: &SiteRow) -> Vec<Path> {
    if r.stacks == 0 {
        return Vec::new();
    }
    let live = |s: &StackId| heap.sites().get(s).map_or(0, |t| t.live_bytes);
    site_paths(heap, None, &r.name, SiteSort::Live)
        .into_iter()
        .filter_map(|p| {
            let stack = p.stacks.iter().copied().max_by_key(live)?;
            Some(Path { held: Held { bytes: p.live_bytes, blocks: p.live_count }, allocs: Some(p.allocs), stack })
        })
        .collect()
}

/// What the call stacks of a site hold, together and by call path.
struct SiteHeld {
    name: String,
    held: Held,
    paths: Vec<Path>,
}

/// `stacks` by their sites and their call paths, those that hold the most
/// first.
fn by_site(model: &Model, stacks: &[(StackId, Held)]) -> Vec<SiteHeld> {
    let heap = model.heap();
    let mut sites: HashMap<String, (Held, HashMap<Vec<String>, Path>)> = HashMap::new();
    for &(stack, held) in stacks {
        let (all, paths) = sites.entry(site_name(heap, stack)).or_default();
        (all.bytes, all.blocks) = (all.bytes + held.bytes, all.blocks + held.blocks);
        let path = paths.entry(callers(heap, stack)).or_insert(Path { held: Held::default(), allocs: None, stack });
        path.held = Held { bytes: path.held.bytes + held.bytes, blocks: path.held.blocks + held.blocks };
    }
    let most_first = |a: &Held, b: &Held| b.cmp(a);
    let mut out: Vec<SiteHeld> = sites
        .into_iter()
        .map(|(name, (held, paths))| {
            let mut paths: Vec<Path> = paths.into_values().collect();
            paths.sort_by(|a, b| most_first(&a.held, &b.held).then(a.stack.cmp(&b.stack)));
            SiteHeld { name, held, paths }
        })
        .collect();
    out.sort_by(|a, b| most_first(&a.held, &b.held).then_with(|| a.name.cmp(&b.name)));
    out
}

/// The cell that names a site, which opens to its call paths.
fn site_cell(page: &mut Page, model: &Model, name: &str, paths: &[Path]) {
    page.raw("<td class=\"name\">");
    let Some(first) = paths.first() else {
        page.around("<code>", short_name(name), "</code></td>");
        return;
    };
    page.raw("<details><summary>");
    match model.heap().stack(first.stack).and_then(|st| st.site_line()) {
        Some(site) if !site.function.starts_with("0x") => {
            page.around("<code>", short_name(site.function), "</code>");
            if let Some(at) = location(site) {
                page.around(" <span class=\"soft\">", at, "</span>");
            }
        }
        // Without a name, where it lies in its file.
        _ => {
            page.around("<code>", site_in_words(model, first.stack), "</code>");
        }
    }
    page.raw("</summary><ul class=\"paths\">\n");
    for p in paths.iter().take(MOST_PATHS) {
        let held = match (p.held.blocks, p.allocs) {
            (_, None) => p.held.words(),
            (0, Some(n)) => format!("none live, of {n} allocated"),
            (_, Some(n)) => format!("{}, of {n} allocated", p.held.words()),
        };
        page.around("<li>", held, "\n");
        let from = model.heap().stack(p.stack).and_then(|st| st.site_line).unwrap_or(0);
        call_stack(page, model, p.stack, from);
        page.raw("</li>\n");
    }
    if paths.len() > MOST_PATHS {
        page.around("<li class=\"soft\">", format!("{} more paths", paths.len() - MOST_PATHS), "</li>\n");
    }
    page.raw("</ul></details></td>");
}

/// The functions of call stack `id`, innermost first, without the first
/// `skipped`.
fn call_stack(page: &mut Page, model: &Model, id: StackId, skipped: usize) {
    let Some(st) = model.heap().stack(id) else {
        page.raw("<p class=\"soft\">There is no call stack.</p>");
        return;
    };
    let place = |pc: u64| place_in_file(model, pc).unwrap_or_else(|| format!("{pc:#x}"));
    page.raw("<ol class=\"stack\">");
    if st.is_named() {
        for l in st.lines().skip(skipped) {
            let pc = st.frames.get(l.frame).copied().filter(|_| l.function.starts_with("0x"));
            page.around("<li>", pc.map_or_else(|| short_name(l.function).to_string(), place), "");
            if l.inlined {
                page.raw(" <span class=\"soft\">(inlined)</span>");
            }
            if let Some(at) = location(l) {
                page.around(" <span class=\"soft\">", at, "</span>");
            }
            page.raw("</li>");
        }
    } else {
        st.frames.iter().for_each(|&pc| {
            page.around("<li>", place(pc), "</li>");
        });
    }
    if st.cut {
        page.raw("<li class=\"soft\">… more callers, which memlive did not keep</li>");
    }
    page.raw("</ol>");
}

/// The wrong frees: those of one kind from one place once, with how often.
fn wrong_frees(page: &mut Page, app: &App) {
    let (model, heap) = (app.view(), app.view().heap());
    let wrong = heap.own_errors();
    if wrong == 0 {
        return;
    }
    // The latest the heap keeps; a forked child's parent made the others.
    let kept = heap.errors().len();
    let errors = heap.errors().iter().skip(kept.saturating_sub(wrong.min(kept as u64) as usize));
    let mut groups: Vec<(&HeapError, u64, u64)> = Vec::new();
    for e in errors {
        let alike = |of: &HeapError| {
            (of.stack, of.realloc, before(of).map(|b| b.0)) == (e.stack, e.realloc, before(e).map(|b| b.0))
                && std::mem::discriminant(&of.kind) == std::mem::discriminant(&e.kind)
        };
        match groups.iter_mut().find(|(of, ..)| alike(of)) {
            Some((_, n, last)) => (*n, *last) = (*n + 1, e.ts_ns),
            None => groups.push((e, 1, e.ts_ns)),
        }
    }
    page.around("<section><h2>Bad frees</h2><p>", wrong, " in total");
    if wrong > kept as u64 {
        page.around(". The report shows the latest ", kept, "");
    }
    page.raw(".</p>\n");
    let thread = |tid: u32| match model.threads().get(&tid) {
        Some(t) if !t.name.is_empty() => format!("thread {tid} ({})", t.name),
        _ => format!("thread {tid}"),
    };
    for (e, n, last) in groups.iter().take(MOST_ERRORS) {
        page.around("<div class=\"error\"><p class=\"bad\">", capital(&error_summary(e)), "</p><p>");
        page.text(format!("By {} at {}", thread(e.tid), at(app, e.ts_ns)));
        if *n > 1 {
            page.text(format!(", and {} more like it until {}", n - 1, at(app, *last)));
        }
        page.raw(":</p>\n");
        call_stack(page, model, e.stack, 0);
        if let Some((stack, tid, ts)) = before(e) {
            let what = if matches!(e.kind, HeapErrorKind::DoubleFree { .. }) { "already freed" } else { "allocated" };
            page.around("<p>The block was ", format!("{what} by {} at {}", thread(tid), at(app, ts)), ":</p>\n");
            call_stack(page, model, stack, 0);
        }
        page.raw("</div>\n");
    }
    if groups.len() > MOST_ERRORS {
        page.around("<p class=\"soft\">", groups.len() - MOST_ERRORS, " more kinds are not shown.</p>\n");
    }
    page.raw("</section>\n");
}

/// What happened to the block of a wrong free before: its first free, or
/// the allocation of the block it points into, with the call stack, the
/// thread and the time. Nobody saw who allocated a block that a heap walk found.
fn before(e: &HeapError) -> Option<(StackId, u32, u64)> {
    match &e.kind {
        HeapErrorKind::DoubleFree { first } => first.as_ref().map(|f| (f.stack, f.tid, f.ts_ns)),
        HeapErrorKind::Inside { stack, .. } if crate::heapview::untraced(*stack) => None,
        HeapErrorKind::Inside { stack, tid, born_ns, .. } => Some((*stack, *tid, *born_ns)),
        HeapErrorKind::NotABlock => None,
    }
}

/// What the collectors said while they recorded.
fn said(page: &mut Page, app: &App) {
    let ledger = app.session_ledger();
    if ledger.notes().is_empty() {
        return;
    }
    page.raw(
        "<section><h2>Messages</h2><div class=\"wide\"><table><tr><th \
              class=\"name\">Message</th><th>From</th><th>At</th><th>Times</th></tr>\n",
    );
    for n in ledger.notes() {
        page.around("<tr><td class=\"name\">", &n.text, "</td>").around("<td>", n.kind.source(), "</td>");
        page.around("<td>", at(app, n.first_ns), "</td>").around("<td>", n.count, "</td></tr>\n");
    }
    page.raw("</table></div>\n");
    let (more, _) = ledger.more();
    if more > 0 {
        page.around("<p class=\"soft\">", more, " more messages are not shown.</p>\n");
    }
    page.raw("</section>\n");
}

/// How the recording was made.
fn how(page: &mut Page, app: &App, about: &About, traced_from: Option<u64>) {
    let h = about.header;
    page.raw("<section><h2>How it was recorded</h2><div class=\"wide\"><table class=\"facts\">\n");
    let mut row = |name: &'static str, value: String| {
        if !value.is_empty() {
            page.around("<tr><th class=\"name\">", name, "</th>").around("<td class=\"name\">", value, "</td></tr>\n");
        }
    };
    row("Recorded by", h.origin.build());
    row("Mappings and threads", h.origin.collection.clone());
    row("Pages in RAM", h.residency.clone());
    row("Allocations", traced_from.map_or("not traced".into(), |t| format!("traced from {}", at(app, t))));
    row("Machine", format!("{}, pages of {}", h.host, format_size(h.origin.page_size)));
    if about.redacted {
        row(
            "Left out",
            "the program's arguments, the names of home directories (~), labels and memory contents".into(),
        );
    }
    page.raw("</table></div></section>\n");
}

/// `text` with its first letter in upper case.
fn capital(text: &str) -> String {
    let mut chars = text.chars();
    chars.next().map(|c| c.to_uppercase().chain(chars).collect()).unwrap_or_default()
}
