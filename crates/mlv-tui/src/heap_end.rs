//! What a program's heap held as it ended, in the words memlive prints after a
//! run: what leaked and what was still live, by allocation site, the most
//! that was live at once, the calls, the wrong frees and the losses.
//!
//! Where no leak scan was made, the live blocks are given with the reason:
//! most programs end with blocks they still point at, and a figure of live
//! blocks alone is not one of leaks.

use std::cmp::Reverse;
use std::collections::HashMap;
use std::sync::Arc;

use mlv_core::event::signal_name;
use mlv_core::heap::{StackId, Tally};
use mlv_core::leaks::{ExitScan, Held, Leaks, Lost, LostFrom, Outcome};
use mlv_core::text::printable;
use mlv_core::units::{counted, format_size};
use mlv_core::{Gap, Layer, Model};

use crate::heapview::{error_summary, site_name, site_text, stack_line};

/// Sites listed, those with the most leaked first.
const MOST_SITES: usize = 10;

/// Programs listed that the process ran before its last one.
const MOST_REPLACED: usize = 3;

/// Said once after the reports that give a figure of leaks: what it counts,
/// and how it can be wrong.
pub const LEAKED_MEANS: &str = "(\"Leaked\" means that the program cannot reach the block any more: nothing points to \
                                it, or only other leaked blocks do. This is not always exact. A number that looks \
                                like an address can hide a leak. A pointer that is stored in another form, or only \
                                in the kernel, can make a block look leaked.)";

/// What a program's heap held at the end of a run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HeapEnd {
    /// How the program ended, as words that follow its name: "exited with
    /// code 0".
    pub ended: String,
    /// The lines of the report.
    pub lines: Vec<String>,
    /// What leaked and what was still live, if the leak scan was made.
    pub leaks: Option<(Held, Held)>,
}

impl HeapEnd {
    /// What `model`, as a run left it, says of the program's heap; times
    /// count from `start_ns`. `None` if its allocations were not traced.
    pub fn of(model: &Model, start_ns: u64) -> Option<HeapEnd> {
        HeapEnd::with_scan(model, model.exit_scan().map(Arc::as_ref), start_ns)
    }

    /// As [`HeapEnd::of`], with `scan` for the leak scan at the exit, which
    /// the model may not have applied.
    pub fn with_scan(model: &Model, scan: Option<&ExitScan>, start_ns: u64) -> Option<HeapEnd> {
        let heap = model.heap();
        let since = heap.since_ns?;
        let at = |ts: u64| from_start(ts, start_ns);
        let ended = match (model.exited(), scan.map(|s| &s.outcome)) {
            (Some(e), _) => e.sentence(),
            (None, Some(Outcome::Copied | Outcome::Found(_))) => "was exiting when the recording stopped".into(),
            (None, _) => "was still running when the recording stopped".into(),
        };
        let mut end = HeapEnd { ended, ..HeapEnd::default() };
        // The program the process ran last, if the agent is not in it: the
        // program before it is the one the figures are of.
        let untraced = model
            .execs()
            .last()
            .filter(|(ts, _)| *ts > since && !model.vmas().any(mlv_core::Vma::is_the_agents))
            .map(|(ts, name)| (*ts, name.clone()));
        let total = if untraced.is_some() { heap.total_before_unmaps() } else { *heap.total() };
        match (&untraced, leaks(model, scan)) {
            (None, Ok(found)) => {
                let live = Held { bytes: total.live_bytes, blocks: total.live_count };
                end.leaks = Some((found.leaked, live));
                let lost = leaked_with_others(found);
                end.lines.push(match (found.leaked.blocks, live.blocks) {
                    (0, 0) if total.allocs == 0 => "no allocations were traced".into(),
                    (0, 0) => "nothing leaked: every block was freed".into(),
                    (0, _) if found.inherited.blocks > 0 => format!("nothing leaked: {} still live", live.words()),
                    (0, _) => {
                        format!("nothing leaked: {} still live, but the program still points to them", live.words())
                    }
                    _ => format!(
                        "leaked: {}{}, out of {} still live",
                        found.leaked.words(),
                        if lost.is_none() { " that nothing points to any more" } else { "" },
                        live.words()
                    ),
                });
                if found.inherited.blocks > 0 {
                    let words = found.inherited.words();
                    end.lines.push(format!("not counted: {words} that its parent had already leaked before the fork"));
                }
                if !found.complete {
                    end.lines.push(
                        "more blocks may have leaked: memlive does not know all blocks from before \
                                    tracing started"
                            .into(),
                    );
                }
                if let Some(lost) = lost {
                    end.lost(model, lost, found.leaked.blocks);
                }
                end.sites(model, &found.stacks);
            }
            (None, Err(why)) => {
                end.lines.push(format!("{}; no leak scan: {why}", still_live(&total)));
                end.sites(model, &[]);
            }
            (Some((ts, name)), _) => end.lines.push(format!(
                "{} when it executed {} at {}; memlive does not trace the allocations of that program, and after an \
                 exec there is no old memory left to search for leaks",
                still_live(&total),
                printable(name),
                at(*ts)
            )),
        }
        let peak = heap.peak();
        let own = heap.own_total();
        if peak.bytes > 0 {
            end.lines.push(format!(
                "peak: {} live at {}; {}, {}{}",
                format_size(peak.bytes),
                at(peak.ts_ns),
                counted(own.allocs, "allocation"),
                counted(own.frees, "free"),
                if heap.checks_frees() { "" } else { "; memlive could not check for bad frees" }
            ));
        }
        let wrong = heap.own_errors();
        let first = heap.errors().len().saturating_sub(wrong as usize);
        if let Some(e) = heap.errors().get(first) {
            let which = match wrong {
                1 => "",
                n if n as usize <= heap.errors().len() => "the first ",
                _ => "one ",
            };
            let stack = stack_line(heap, e.stack, 3);
            end.lines.push(format!("bad frees: {wrong}, {which}at {}: {}, in {stack}", at(e.ts_ns), error_summary(e)));
        }
        if let Some(gap) = model.ledger().in_gap() {
            end.lines.push(format!(
                "{} missing from the recording after {}, so these numbers may be wrong",
                Gap::count_of(gap.events),
                at(gap.from_ns)
            ));
        }
        if let Some(st) = model.ledger().layer(Layer::Heap)
            && st.is_marked()
        {
            end.lines.push(match st.stopped {
                Some((ts, by)) => {
                    format!(
                        "{} failed at {}, so these numbers do not include anything after that",
                        by.describe(),
                        at(ts)
                    )
                }
                None => format!("{} of the heap were lost, so these numbers may be wrong", {
                    model.ledger().lost_since(Layer::Heap)
                }),
            });
        }
        end.replaced(model, at);
        // The program's names, and what another says of it.
        end.lines.iter_mut().for_each(|l| *l = printable(l).into_owned());
        Some(end)
    }

    /// As [`HeapEnd::with_scan`], once the program has ended: `None` while it
    /// runs, when a session with the interface has nothing to report.
    pub fn once_ended(model: &Model, scan: Option<&ExitScan>, start_ns: u64) -> Option<HeapEnd> {
        let found = scan.is_some_and(|s| matches!(s.outcome, Outcome::Found(_)));
        (model.exited().is_some() || found).then(|| HeapEnd::with_scan(model, scan, start_ns))?
    }

    /// The lines of the report that are sentences: without the rows of its
    /// table of sites, which are indented.
    pub fn sentences(&self) -> impl Iterator<Item = &str> {
        self.lines.iter().map(String::as_str).filter(|l| !l.starts_with(' '))
    }

    /// What the program `lost` of the blocks that `leaked`, by site: the sites
    /// that lost the most first, with what leaked with their blocks counted.
    fn lost(&mut self, model: &Model, lost: &Lost, leaked: u64) {
        let others = counted(leaked - lost.blocks.blocks, "other block");
        let lead = if lost.blocks.blocks == 1 { "only this block still leads" } else { "only they still lead" };
        self.lines.push(format!(
            "the program lost {} of these blocks ({}); {lead} to the {others}",
            lost.blocks.blocks,
            format_size(lost.blocks.bytes)
        ));
        let mut sites = lost_by_site(model, lost);
        let row = |lost: &str, with_it: &str, site: &str| format!("  {lost:>10}  {with_it:>10}  {site}");
        self.lines.push(row("lost", "with it", "site"));
        let rest = sites.split_off(sites.len().min(MOST_SITES));
        for s in &sites {
            let site = site_in_words(model, s.most.stack);
            self.lines.push(row(&format_size(s.blocks.bytes), &column(s.with_them), &site));
        }
        if !rest.is_empty() {
            let (blocks, with_them) = (sum(rest.iter().map(|s| s.blocks)), sum(rest.iter().map(|s| s.with_them)));
            self.lines.push(row(&column(blocks), &column(with_them), &counted(rest.len() as u64, "more site")));
        }
    }

    /// The table of sites: those of the `leaked` stacks first, then those
    /// with the most live bytes.
    fn sites(&mut self, model: &Model, leaked: &[(StackId, Held)]) {
        let heap = model.heap();
        #[derive(Default)]
        struct Site {
            leaked: Held,
            live: Held,
            /// The stack with the most of it, whose line is shown.
            most: (Held, Held, StackId),
        }
        let leaked: HashMap<StackId, Held> = leaked.iter().copied().collect();
        let mut sites: HashMap<String, Site> = HashMap::new();
        for (&stack, t) in heap.sites().iter().filter(|(_, t)| t.live_count > 0) {
            let live = Held { bytes: t.live_bytes, blocks: t.live_count };
            let leaked = leaked.get(&stack).copied().unwrap_or_default();
            let site = sites.entry(site_name(heap, stack)).or_default();
            (site.leaked.bytes, site.leaked.blocks) =
                (site.leaked.bytes + leaked.bytes, site.leaked.blocks + leaked.blocks);
            (site.live.bytes, site.live.blocks) = (site.live.bytes + live.bytes, site.live.blocks + live.blocks);
            if (leaked, live) >= (site.most.0, site.most.1) {
                site.most = (leaked, live, stack);
            }
        }
        if sites.is_empty() {
            return;
        }
        let mut sites: Vec<(String, Site)> = sites.into_iter().collect();
        sites.sort_by(|(a, x), (b, y)| (Reverse((x.leaked, x.live)), a).cmp(&(Reverse((y.leaked, y.live)), b)));
        let scanned = self.leaks.is_some();
        let row = |leaked: &str, live: &str, blocks: &str, site: &str| match scanned {
            true => format!("  {leaked:>10}  {live:>10}  {blocks:>7}  {site}"),
            false => format!("  {live:>10}  {blocks:>7}  {site}"),
        };
        self.lines.push(row("leaked", "live", "blocks", "site"));
        let rest = sites.split_off(sites.len().min(MOST_SITES));
        for (_, s) in &sites {
            self.lines.push(row(
                &column(s.leaked),
                &column(s.live),
                &s.live.blocks.to_string(),
                &site_in_words(model, s.most.2),
            ));
        }
        if !rest.is_empty() {
            let (leaked, live) = (sum(rest.iter().map(|(_, s)| s.leaked)), sum(rest.iter().map(|(_, s)| s.live)));
            let more = counted(rest.len() as u64, "more site");
            self.lines.push(row(&column(leaked), &column(live), &live.blocks.to_string(), &more));
        }
    }

    /// The programs the process ran before this one.
    fn replaced(&mut self, model: &Model, at: impl Fn(u64) -> String) {
        let replaced = model.heap().replaced();
        let skipped = replaced.len().saturating_sub(MOST_REPLACED);
        for r in replaced.skip(skipped) {
            let name = model.execs().iter().min_by_key(|(ts, _)| ts.abs_diff(r.ts_ns)).map(|(_, n)| n.to_string());
            self.lines.push(format!(
                "before that: {} when it executed {} at {}, which leaves no memory to search for leaks",
                still_live(&r.total),
                name.as_deref().unwrap_or("another program"),
                at(r.ts_ns)
            ));
        }
    }
}

/// What the program lost of what `found` says leaked, if other blocks leaked
/// with it: otherwise it lost all of them.
pub(crate) fn leaked_with_others(found: &Leaks) -> Option<&Lost> {
    found.lost.as_ref().filter(|lost| lost.blocks.blocks < found.leaked.blocks)
}

/// The blocks of a site that the program lost.
pub(crate) struct LostAt {
    pub(crate) name: String,
    pub(crate) blocks: Held,
    pub(crate) with_them: Held,
    /// Of its call stacks the one that lost the most.
    pub(crate) most: LostFrom,
}

/// What the program lost by site, the sites that lost the most first, what
/// leaked with their blocks counted.
pub(crate) fn lost_by_site(model: &Model, lost: &Lost) -> Vec<LostAt> {
    let mut sites: HashMap<String, LostAt> = HashMap::new();
    // The call stacks that lost the most come first.
    for &from in &lost.stacks {
        let name = site_name(model.heap(), from.stack);
        let none = || LostAt { name: name.clone(), blocks: Held::default(), with_them: Held::default(), most: from };
        let site = sites.entry(name.clone()).or_insert_with(none);
        site.blocks += from.blocks;
        site.with_them += from.with_them;
    }
    let mut sites: Vec<LostAt> = sites.into_values().collect();
    let in_all = |s: &LostAt| sum([s.blocks, s.with_them].into_iter());
    sites.sort_by(|a, b| (Reverse(in_all(a)), &a.name).cmp(&(Reverse(in_all(b)), &b.name)));
    sites
}

fn sum(held: impl Iterator<Item = Held>) -> Held {
    held.fold(Held::default(), |mut all, h| {
        all += h;
        all
    })
}

/// A size in a table of the report.
fn column(h: Held) -> String {
    if h.blocks == 0 { "-".to_string() } else { format_size(h.bytes) }
}

/// `ts` counted from `start`: to the millisecond in the first seconds, since
/// many programs run no longer. What came before it is below zero: a
/// recording of a program's latest minutes starts from a model that knows
/// what was before them.
pub(crate) fn from_start(ts: u64, start: u64) -> String {
    let sign = if ts < start { '-' } else { '+' };
    match ts.abs_diff(start) as f64 / 1e9 {
        s if s < 10.0 => format!("{sign}{s:.3}s"),
        s => format!("{sign}{s:.1}s"),
    }
}

/// The site of `stack` in words. One in a file without symbols has no name:
/// where it lies in the file says more than its address in a run that is over.
pub(crate) fn site_in_words(model: &Model, stack: StackId) -> String {
    let text = site_text(model.heap(), stack);
    let at = model.heap().stack(stack).and_then(|st| st.frames.get(st.site_frame()?).copied());
    if text.starts_with("0x")
        && let Some(place) = at.and_then(|pc| place_in_file(model, pc))
    {
        return place;
    }
    text
}

/// Where the code that returns to `pc` lies in its file: "libfoo.so+0x1234".
pub(crate) fn place_in_file(model: &Model, pc: u64) -> Option<String> {
    let v = model.vma_at(pc.saturating_sub(1))?;
    let file = v.name.as_deref().filter(|_| v.is_file_backed())?;
    Some(format!("{}+{:#x}", file.rsplit('/').next().unwrap_or(file), v.offset.wrapping_add(pc - v.start)))
}

/// "1.5 MiB in 12 blocks still live".
fn still_live(t: &Tally) -> String {
    match t.live_count {
        0 => "every block was freed".into(),
        _ => format!("{} still live", Held { bytes: t.live_bytes, blocks: t.live_count }.words()),
    }
}

/// What the leak scan at the program's exit found, or why there is none, as
/// words that follow "no leak scan: ".
fn leaks<'a>(model: &Model, scan: Option<&'a ExitScan>) -> Result<&'a Leaks, String> {
    if let Some(scan) = scan {
        return match &scan.outcome {
            Outcome::Found(leaks) => Ok(leaks),
            Outcome::Nothing(why) => Err(why.to_string()),
            Outcome::Copied => Err("the recording ended before memlive had searched the copy of its memory".into()),
        };
    }
    if let Some((_, by)) = model.ledger().layer(Layer::Heap).and_then(|st| st.stopped) {
        return Err(format!("{} had failed", by.describe()));
    }
    Err(match model.exited() {
        None => "it was still running".into(),
        Some(e) => match (e.signal, e.code) {
            (Some(sig), _) => format!("{} ended it", signal_name(sig)),
            (None, Some(_)) => "it ended with _exit or quick_exit, which skip the exit handlers".into(),
            (None, None) => "it did not end with exit or by returning from main".into(),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use mlv_core::{Body, Event, ExitInfo, FrameName, Source};

    const S: u64 = 1_000_000_000;

    /// A model after `bodies`, a tenth of a second apart from the first
    /// second on.
    fn model(bodies: Vec<Body>) -> Model {
        let mut m = Model::default();
        for (i, body) in bodies.into_iter().enumerate() {
            m.apply(Event { ts_ns: S + i as u64 * S / 10, tid: 7, src: Source::Agent, body });
        }
        m
    }

    /// A call stack through `function`, announced and named.
    fn stack(id: StackId, function: &str) -> [Body; 2] {
        let names = vec![FrameName::from("malloc"), FrameName::from(function)];
        [Body::Stack { id, frames: vec![0x10, 0x1000 * u64::from(id)], cut: false }, Body::StackNames { id, names }]
    }

    fn alloc(addr: u64, size: u64, stack: StackId) -> Body {
        Body::Alloc { addr, size, stack }
    }

    fn found(leaked: &[(StackId, u64, u64)]) -> Body {
        let mut leaks = Leaks { complete: true, ..Leaks::default() };
        for &(stack, bytes, blocks) in leaked {
            leaks.stacks.push((stack, Held { bytes, blocks }));
            leaks.leaked = Held { bytes: leaks.leaked.bytes + bytes, blocks: leaks.leaked.blocks + blocks };
        }
        Body::ExitScan(Arc::new(ExitScan::copied(Default::default(), 1).with(leaks)))
    }

    fn exit(code: i32) -> Body {
        Body::Exit(ExitInfo { code: Some(code), ..ExitInfo::default() })
    }

    /// The sites that leaked come first, those with the most bytes before the
    /// others, then those with the most live; what is left is added up.
    #[test]
    fn the_sites_that_leaked_come_first() {
        let mut bodies = vec![Body::HeapTraced { from_start: true }];
        for id in 1..=12 {
            bodies.extend(stack(id, &format!("site_{id}")));
            bodies.push(alloc(0x10_0000 * u64::from(id), 1000 * u64::from(id), id));
        }
        bodies.extend([alloc(0x1000, 24, 3), found(&[(3, 24, 1), (5, 5000, 1)]), exit(0)]);
        let end = HeapEnd::of(&model(bodies), S).expect("the heap was traced");
        assert_eq!(end.ended, "exited with code 0");
        assert_eq!(end.leaks, Some((Held { bytes: 5024, blocks: 2 }, Held { bytes: 78_024, blocks: 13 })));
        let expected = "\
leaked: 4.9 KiB in 2 blocks that nothing points to any more, out of 76.2 KiB in 13 blocks still live
      leaked        live   blocks  site
     4.9 KiB     4.9 KiB        1  site_5
        24 B     3.0 KiB        2  site_3
           -    11.7 KiB        1  site_12
           -    10.7 KiB        1  site_11
           -     9.8 KiB        1  site_10
           -     8.8 KiB        1  site_9
           -     7.8 KiB        1  site_8
           -     6.8 KiB        1  site_7
           -     5.9 KiB        1  site_6
           -     3.9 KiB        1  site_4
           -     2.9 KiB        2  2 more sites
peak: 76.2 KiB live at +3.700s; 13 allocations, 0 frees";
        assert_eq!(end.lines.join("\n"), expected);
    }

    #[test]
    fn what_came_before_the_start_is_below_zero() {
        assert_eq!([from_start(S, S), from_start(S + 9_999_000_000, S)], ["+0.000s", "+9.999s"]);
        assert_eq!([from_start(13 * S, S), from_start(S, 3 * S + S / 2)], ["+12.0s", "-2.500s"]);
        let m = model(vec![Body::HeapTraced { from_start: true }, alloc(0x1000, 10, 1), exit(0)]);
        let end = HeapEnd::of(&m, 3 * S).expect("the heap was traced");
        assert!(end.lines.iter().any(|l| l.starts_with("peak: 10 B live at -1.900s;")), "{end:?}");
    }

    /// What ended the program without a leak scan is said in place of a
    /// figure, and the live blocks are given all the same.
    #[test]
    fn without_a_scan_the_reason_is_given() {
        let live = |end: Body| {
            let [s, n] = stack(1, "keep");
            let m = model(vec![Body::HeapTraced { from_start: true }, s, n, alloc(0x1000, 10, 1), end]);
            HeapEnd::of(&m, S).expect("the heap was traced")
        };
        let killed = live(Body::Exit(ExitInfo { signal: Some(11), ..ExitInfo::default() }));
        assert_eq!(killed.ended, "was killed by SIGSEGV (11)");
        assert_eq!(killed.leaks, None);
        assert_eq!(killed.lines[0], "10 B in 1 block still live; no leak scan: SIGSEGV ended it");
        assert_eq!(killed.lines[1..3], ["        live   blocks  site", "        10 B        1  keep"]);
        let left = live(exit(3));
        assert!(
            left.lines[0].ends_with("; no leak scan: it ended with _exit or quick_exit, which skip the exit handlers")
        );
        let unknown = live(Body::Exit(ExitInfo::default()));
        assert!(unknown.lines[0].ends_with("; no leak scan: it did not end with exit or by returning from main"));
        let refused = live(Body::ExitScan(Arc::new(ExitScan::nothing("its threads \u{1b}[31m could not be stopped"))));
        assert!(
            refused.lines[0].ends_with("no leak scan: its threads \\u{1b}[31m could not be stopped"),
            "{refused:?}"
        );
        assert_eq!(refused.ended, "was still running when the recording stopped");
        // Nothing to report where allocations were not traced, and little
        // where none was made that tracing sees.
        assert_eq!(HeapEnd::of(&model(vec![exit(0)]), S), None);
        let none = model(vec![Body::HeapTraced { from_start: true }, found(&[]), exit(0)]);
        assert_eq!(HeapEnd::of(&none, S).expect("the heap was traced").lines, ["no allocations were traced"]);
    }

    /// Where leaked blocks lead to others, the ones the program lost are named
    /// before those that leaked with them, the sites that lost the most first.
    #[test]
    fn what_was_lost_is_named_before_what_leaked_with_it() {
        let mut bodies = vec![Body::HeapTraced { from_start: true }];
        for (id, function) in [(1, "open_table"), (2, "make_node"), (3, "load_text"), (4, "parse")] {
            bodies.extend(stack(id, function));
        }
        let blocks = [(16, 1), (32, 2), (500, 3), (32, 2), (500, 3), (100, 4), (100, 4)];
        bodies.extend(blocks.into_iter().zip(1..).map(|((size, stack), i)| alloc(i * 0x1000, size, stack)));
        let held = |bytes, blocks| Held { bytes, blocks };
        let mut leaks = Leaks { leaked: held(1180, 6), live: held(1280, 7), complete: true, ..Leaks::default() };
        leaks.stacks = vec![(3, held(1000, 2)), (4, held(100, 1)), (2, held(64, 2)), (1, held(16, 1))];
        let from = |stack, blocks, with_them| LostFrom { stack, blocks, with_them };
        let stacks = vec![from(1, held(16, 1), held(1064, 4)), from(4, held(100, 1), held(0, 0))];
        leaks.lost = Some(Lost { blocks: held(116, 2), stacks });
        let report = |leaks: &Leaks| {
            let scan = Arc::new(ExitScan::copied(Default::default(), 1).with(leaks.clone()));
            let bodies = bodies.iter().cloned().chain([Body::ExitScan(scan), exit(0)]);
            HeapEnd::of(&model(bodies.collect()), S).expect("the heap was traced").lines
        };
        let expected = "\
leaked: 1.2 KiB in 6 blocks, out of 1.2 KiB in 7 blocks still live
the program lost 2 of these blocks (116 B); only they still lead to the 4 other blocks
        lost     with it  site
        16 B     1.0 KiB  open_table
       100 B           -  parse
      leaked        live   blocks  site
      1000 B      1000 B        2  load_text
       100 B       200 B        2  parse
        64 B        64 B        2  make_node
        16 B        16 B        1  open_table";
        assert_eq!(report(&leaks)[..10].join("\n"), expected);
        // Where nothing leaked with another block, and in a recording that does
        // not tell, there is only what leaked.
        let alone =
            "leaked: 1.2 KiB in 6 blocks that nothing points to any more, out of 1.2 KiB in 7 blocks still live";
        for lost in [None, Some(Lost { blocks: leaks.leaked, stacks: Vec::new() })] {
            let lines = report(&Leaks { lost, ..leaks.clone() });
            assert_eq!(lines[0], alone);
            assert!(lines[1].ends_with("  site") && lines[2].ends_with("  load_text"), "{lines:?}");
        }
    }

    /// What a forked process got leaked from its parent is said apart.
    #[test]
    fn what_the_parent_leaked_is_said_apart() {
        let m = model(vec![Body::HeapTraced { from_start: true }, alloc(0x1000, 10, 1), alloc(0x2000, 20, 1)]);
        let mut child = m.inherit(8, 7, 2 * S);
        let leaks = Leaks { inherited: Held { bytes: 10, blocks: 1 }, complete: true, ..Leaks::default() };
        let scan = Arc::new(ExitScan::copied(Default::default(), 1).with(leaks));
        for body in [Body::ExitScan(scan), exit(0)] {
            child.apply(Event { ts_ns: 3 * S, tid: 8, src: Source::Agent, body });
        }
        let end = HeapEnd::of(&child, S).expect("the heap was traced");
        assert_eq!(end.lines[0], "nothing leaked: 30 B in 2 blocks still live");
        assert_eq!(end.lines[1], "not counted: 10 B in 1 block that its parent had already leaked before the fork");
        assert!(end.lines.iter().any(|l| l.ends_with("live at +1.000s; 0 allocations, 0 frees")), "{end:?}");
    }

    /// The wrong frees, what was lost, and the programs the process ran before
    /// are told too.
    #[test]
    fn wrong_frees_losses_and_earlier_programs_are_told() {
        let [s, n] = stack(1, "keep");
        let free = |addr| Body::Free { addr, size: None, stack: 1 };
        let m = model(vec![
            Body::HeapTraced { from_start: true },
            s,
            n,
            alloc(0x1000, 10, 1),
            Body::Exec { name: "second".into() },
            Body::HeapTraced { from_start: true },
            alloc(0x2000, 20, 1),
            free(0x2000),
            free(0x2000),
            Body::Lost { loss: mlv_core::Loss::AgentRing, count: 12 },
            found(&[]),
            exit(0),
        ]);
        let end = HeapEnd::of(&m, S).expect("the heap was traced");
        let expected = [
            "nothing leaked: every block was freed",
            "peak: 20 B live at +0.600s; 1 allocation, 1 free; memlive could not check for bad frees",
            "bad frees: 1, at +0.800s: double free: free(0x2000), but this block was already freed, in malloc ← keep",
            "12 records of the heap were lost, so these numbers may be wrong",
            "before that: 10 B in 1 block still live when it executed second at +0.500s, which leaves no memory to search for leaks",
        ];
        assert_eq!(end.lines, expected);
    }
}
