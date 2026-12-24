//! The files that show what memlive shows to others: a report of a
//! recording, a cast of its replay and a saved screen. Each is made of a
//! session in which every text the program chooses tries to get out of the
//! place it is put in, and says what the replay shows.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use mlv_core::contents::Capture;
use mlv_core::leaks::ExitScan;
use mlv_core::walk::{Chunk, ChunkState, HeapWalk};
use mlv_core::{
    Body, Collector, Counters, Event, ExitInfo, FrameName, Layers, Loss, Model, Perms, Source, SourceLine, Vma, VmaKind,
};
use mlv_format::{ChunkKind, Header, Origin, Player, Reader, Writer, WriterConfig};
use mlv_tui::app::Tab;
use mlv_tui::heapview::{SiteSort, site_rows};
use mlv_tui::history::{Mode, Moment};
use mlv_tui::share::cast::{self, CastOptions};
use mlv_tui::share::report::{self, About};
use mlv_tui::share::screen::{Screen, off_screen};
use mlv_tui::{App, Processes, TargetSummary, ui};
use ratatui::buffer::Buffer;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier};

const S: u64 = 1_000_000_000;
const ARENA: u64 = 0x7f00_0000_0000;

/// Ends an element and an attribute, starts a script in each, and has a
/// terminal retitle itself, set its clipboard and write backwards.
const HOSTILE: &str = "x\"'></title></text><script>alert(1)</script><img src=x onerror=alert(2)>&lt;\u{1b}]0;t\u{7}\u{1b}]52;c;eA==\u{7}\u{9b}2J\u{202e}z";

/// The bytes of the program's memory that the session keeps.
const KEPT: &[u8; 16] = b"kept-with-X-0123";

/// A directory of a test's own, removed when dropped.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!("memlive-share-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        Dir(dir)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn vma(start: u64, len: u64, name: &str, inode: u64) -> Vma {
    Vma {
        start,
        end: start + len,
        perms: Perms { read: true, write: true, exec: false, shared: false },
        offset: 0,
        dev: (8, 1),
        inode,
        name: Some(name.into()),
        kind: if inode == 0 { VmaKind::Heap } else { VmaKind::ReadOnly },
    }
}

/// Twenty seconds of a program that calls everything `text`: 200 blocks of
/// 1 KiB from a site that only grows, as many of 64 bytes from one that
/// frees them, a large mapping half way, a double free, marks, and losses at
/// the end.
fn session(text: &str) -> Vec<Event> {
    let text: Arc<str> = text.into();
    let source = |function: String| {
        let file = Some(format!("/src/{text}.c").into());
        FrameName::new(vec![SourceLine { function: function.into(), file, line: 12 }]).unwrap()
    };
    let name_stack = |id, function: &str| {
        let names =
            vec![FrameName::from("malloc"), source(format!("{function} {text}")), source(format!("main {text}"))];
        [
            Body::Stack { id, frames: vec![0x1010, 0x1020 + u64::from(id) * 16, 0x1030], cut: id == 2 },
            Body::StackNames { id, names },
        ]
    };
    let mut kept = Capture::new(ARENA, ARENA + 4096, text.clone());
    kept.push_copied(ARENA, &KEPT.repeat(256));
    let mut out = vec![
        Event::new(S, Source::ProcPoll, Body::map(vma(0x1000, 0x1000, &format!("/lib/{text}.so"), 9))),
        Event::new(S, Source::ProcPoll, Body::map(vma(ARENA, 1 << 20, "[heap]", 0))),
        Event::new(S, Source::ProcPoll, Body::ThreadStart { tid: 7, name: text.clone() }),
        Event::new(S, Source::Agent, Body::HeapTraced { from_start: true }),
    ];
    for (id, function) in [(1, "grows"), (2, "frees"), (3, "twice")] {
        out.extend(name_stack(id, function).map(|b| Event::new(S, Source::Agent, b)));
    }
    let agent = |ts, body| Event { tid: 7, ..Event::new(ts, Source::Agent, body) };
    for i in 0..200u64 {
        let t = S + (i + 1) * S / 10;
        out.push(agent(t, Body::Alloc { addr: ARENA + 0x1000 + i * 2048, size: 1024, stack: 1 }));
        out.push(agent(t + 1, Body::Alloc { addr: ARENA + 0x9_0000, size: 64, stack: 2 }));
        out.push(agent(t + 2, Body::Free { addr: ARENA + 0x9_0000, size: None, stack: 3 }));
        // Much is given back at the end, and the kernel forgets the peak.
        let rss = (2 << 20) + if i < 190 { i * 4096 } else { 0 };
        let counters = Counters { rss, rss_peak: rss, threads: 1, ..Default::default() };
        out.push(Event::new(t + 3, Source::ProcPoll, Body::Counters(Box::new(counters))));
    }
    let end = S + 20 * S + 10;
    let half_way = out.partition_point(|e| e.ts_ns < 11 * S);
    out.insert(half_way, Event::new(11 * S, Source::ProcPoll, Body::map(vma(ARENA + (1 << 30), 1 << 28, "[heap]", 0))));
    out.extend([
        agent(end, Body::Free { addr: ARENA + 0x9_0000, size: None, stack: 3 }),
        agent(end + 1, Body::PoolAlloc { pool: text.clone(), addr: ARENA + 0x8_0000, size: 32, stack: 1 }),
        Event::new(end + 2, Source::Agent, Body::Mark { label: text.clone() }),
        Event::new(end + 3, Source::Launcher, Body::Mark { label: text.clone() }),
        Event::new(end + 4, Source::ProcPoll, Body::Contents(Arc::new(kept))),
        Event::new(end + 5, Source::ProcPoll, Body::Fork { child: 8, name: text.clone() }),
        Event::new(end + 6, Source::ProcPoll, Body::ThreadRename { tid: 7, name: text.clone() }),
        Event::new(
            end + 7,
            Source::Agent,
            Body::HeapWalk(Arc::new(HeapWalk {
                skipped: vec![text.to_string()],
                glibc: text.to_string(),
                ..Default::default()
            })),
        ),
        Event::warning(end + 8, Collector::Agent, text.clone()),
        Event::new(end + 9, Source::ProcPoll, Body::Collection { method: text.clone() }),
        Event::new(end + 10, Source::ProcPoll, Body::Collection { method: format!("{text} 2").into() }),
        Event::new(end + 11, Source::Agent, Body::Lost { loss: Loss::AgentRing, count: 12 }),
        Event::new(
            end + 12,
            Source::ProcPoll,
            Body::Fault { from: Collector::Walker, stops: Layers::NONE, text: text.clone() },
        ),
        Event::new(end + 13, Source::ProcPoll, Body::ExitScan(Arc::new(ExitScan::nothing(text.clone())))),
        Event::new(end + S, Source::ProcPoll, Body::Exit(ExitInfo { code: Some(3), ..Default::default() })),
    ]);
    out
}

/// The session of [`session`] as a recording.
fn recording(dir: &Dir, text: &str) -> PathBuf {
    recorded(dir, text, WriterConfig { keyframe_every_events: 100, ..WriterConfig::default() })
}

fn recorded(dir: &Dir, text: &str, cfg: WriterConfig) -> PathBuf {
    written(dir, text, cfg, None, session(text))
}

/// A recording of `events`, which starts from `model`, if there is one.
fn written(dir: &Dir, text: &str, cfg: WriterConfig, model: Option<Model>, events: Vec<Event>) -> PathBuf {
    let path = dir.0.join("s.mlvr");
    let origin = Origin { tool: "memlive 0".into(), collection: text.into(), page_size: 4096, ..Default::default() };
    let header = Header {
        version: mlv_format::file::VERSION,
        origin,
        created_unix_ms: 1_000_000_000_000,
        host: text.into(),
        target_pid: 7,
        target_name: text.into(),
        target_cmdline: format!("./{text} --level {text}"),
        launched: true,
        residency: text.into(),
        ..Default::default()
    };
    let cfg = WriterConfig { summarizer: Some(mlv_tui::history::summarizer), ..cfg };
    let mut writer = Writer::create(&path, &header, cfg).unwrap();
    model.map_or(Ok(()), |m| writer.start_from(m)).unwrap();
    events.into_iter().try_for_each(|e| writer.push(e)).unwrap();
    writer.finish().unwrap();
    path
}

/// Damages the events in the middle of the recording at `path`, which opens
/// as before: its summary and its end are whole. Returns their first moment,
/// which cannot be shown any more; a snapshot has the one after their last.
fn damage(path: &Path) -> u64 {
    let mut events = Reader::open(path).unwrap().chunks();
    events.retain(|c| c.kind == ChunkKind::Events);
    let middle = events[events.len() / 2];
    let mut bytes = std::fs::read(path).unwrap();
    bytes[middle.end() as usize - 1] ^= 1;
    std::fs::write(path, bytes).unwrap();
    middle.t_first
}

/// A replay of it, as `memlive replay` opens one.
fn replay(reader: Reader) -> App {
    let h = reader.header();
    let target = TargetSummary {
        pid: h.target_pid,
        name: h.target_name.clone(),
        cmdline: h.target_cmdline.clone(),
        launched: h.launched,
        ..TargetSummary::default()
    };
    let mut app = App::new(target);
    app.truecolor = true;
    app.replaying(Player::new(reader))
}

/// The report of the recording at `path`.
fn report(path: &Path) -> String {
    report_at(path, None).unwrap()
}

fn report_at(path: &Path, at: Option<u64>) -> anyhow::Result<String> {
    let reader = Reader::open(path).unwrap();
    let about = About { header: reader.header(), unread: None, redacted: false };
    report::html(&mut replay(reader.reopen().unwrap()), &about, at)
}

/// The names of the elements `markup` starts, each once.
fn elements(markup: &str) -> Vec<String> {
    let name = |s: &str| s.chars().take_while(|c| c.is_ascii_alphanumeric()).collect::<String>();
    let mut names: Vec<String> = markup.split('<').skip(1).map(name).filter(|n| !n.is_empty()).collect();
    names.sort();
    names.dedup();
    names
}

/// Holds `markup` to the elements memlive writes, with the hostile text in
/// it as text.
fn only_has(markup: &str, allowed: &[&str]) {
    let strange: Vec<String> = elements(markup).into_iter().filter(|e| !allowed.contains(&e.as_str())).collect();
    assert!(strange.is_empty(), "elements of nobody's: {strange:?}");
    assert!(!markup.contains("onerror=alert(2)>"), "a tag ends with the program's text");
    assert!(markup.contains("&lt;script&gt;alert(1)&lt;/script&gt;"), "the text is shown as it is");
    let acted_on: Vec<char> = markup.chars().filter(|&c| c != '\n' && mlv_core::text::is_unsafe(c)).collect();
    assert!(acted_on.is_empty(), "{acted_on:?}");
}

const REPORT: &[&str] = &[
    "a", "body", "circle", "code", "details", "div", "footer", "g", "h1", "h2", "h3", "head", "html", "li", "line",
    "main", "meta", "ol", "p", "path", "rect", "section", "span", "strong", "style", "summary", "svg", "table", "td",
    "text", "th", "title", "tr", "tspan", "ul",
];

/// Whatever a program calls itself, its threads, its functions, files,
/// pools and marks, a report holds it as text: no element, no attribute,
/// nothing a browser runs.
#[test]
fn a_report_shows_the_programs_text_and_no_more() {
    let dir = Dir::new("report");
    let html = report(&recording(&dir, HOSTILE));
    only_has(&html, REPORT);
    assert!(html.contains("default-src 'none'"));
    assert!(!html.contains(std::str::from_utf8(KEPT).unwrap()), "memory contents saved with X");
}

/// The figures of a report are those a replay shows: the report's at the
/// end, the sites with theirs, the wrong frees and the losses.
#[test]
fn a_report_says_what_the_replay_shows() {
    let dir = Dir::new("figures");
    let path = recording(&dir, "demo");
    let html = report(&path);
    let app = replay(Reader::open(&path).unwrap());
    let end = app.end().heap.expect("its allocations were traced");
    for said in end.sentences() {
        // Its first letter is a capital there.
        assert!(html.contains(&mlv_tui::share::escaped(&said[1..])), "{said:?} in {html}");
    }
    let size = mlv_core::units::format_size;
    let heap = app.view().heap();
    for row in site_rows(heap, None, SiteSort::Live).iter().filter(|r| r.live_count > 0) {
        let at = html.find(&format!("<code>{}</code>", row.name)).unwrap_or_else(|| panic!("{} in {html}", row.name));
        let cells = &html[at..at + html[at..].find("</tr>").unwrap()];
        for figure in [size(row.live_bytes), row.live_count.to_string(), row.allocs.to_string(), row.frees.to_string()]
        {
            assert!(cells.contains(&format!("<td>{figure}</td>")), "{figure} of {}: {cells}", row.name);
        }
    }
    assert!(html.contains(&format!("<div>Allocations</div><strong>{}</strong>", heap.own_total().allocs)), "{html}");
    let in_ram = "<strong>2.7 MiB</strong><div>since it started; 2\u{a0}MiB at the end</div>";
    assert!(html.contains(&format!("<div>Most memory in RAM (RSS)</div>{in_ram}")), "{html}");
    assert!(html.contains("<strong class=\"bad\">1</strong><div>double or invalid</div>"), "{html}");
    assert!(html.contains("double free: free(0x7f0000090000), but this block was already freed"), "{html}");
    assert!(html.contains("The program <strong>exited with code 3</strong>"), "{html}");
    let loss = html.find("lost: 12 allocator calls were dropped").expect("the loss is said");
    assert!(loss < html.find("The heap at the end").unwrap(), "before the figures it makes doubtful");
    let growing = &html[html.find("Sites that keep growing").expect("the list")..];
    assert!(growing.contains("<code>grows demo</code>") && growing.contains("<td>not known yet</td>"), "{growing}");
    assert!(growing.contains("To say how fast a site grows, memlive needs a minute of data."), "{growing}");
}

/// Of a wrong free, a report says who allocated the block that it is in, unless nobody
/// saw that: glibc allocates the cache of a thread, which a heap walk finds, by itself.
#[test]
fn a_report_names_no_allocation_that_nobody_saw() {
    let dir = Dir::new("walked");
    let agent = |t, body| Event { tid: 7, ..Event::new(t * S, Source::Agent, body) };
    let chunk = Chunk { addr: ARENA, size: 0x290, state: ChunkState::TcacheStruct { tid: 7 } };
    let walk = HeapWalk { regions: vec![(ARENA, ARENA + 0x290)], chunks: vec![chunk], ..HeapWalk::default() };
    let free = |addr| Body::Free { addr, size: None, stack: 3 };
    let events = vec![
        agent(1, Body::HeapTraced { from_start: true }),
        agent(2, Body::HeapWalk(Arc::new(walk))),
        agent(3, Body::Alloc { addr: ARENA + 0x1000, size: 64, stack: 1 }),
        agent(4, free(ARENA + 0x20)),
        agent(5, free(ARENA + 0x1008)),
        Event::new(7 * S, Source::ProcPoll, Body::Exit(ExitInfo { code: Some(0), ..Default::default() })),
    ];
    let html = report(&written(&dir, "demo", WriterConfig::default(), None, events));
    let told = |block: &str| {
        // The report's first sentences name the first of them too.
        let error = html.split("<div class=\"error\">").skip(1).find(|part| part.contains(block));
        error.unwrap_or_else(|| panic!("{block} in {html}")).contains("The block was allocated by")
    };
    assert_eq!(["inside the block at 0x7f0000000010", "inside the block at 0x7f0000001000"].map(told), [false, true]);
}

/// A report says how fast a site grew that still grew at the end, in the list of such
/// sites and among the first sentences.
#[test]
fn a_report_says_how_fast_a_site_grows() {
    let dir = Dir::new("speed");
    let agent = |t, body| Event { tid: 7, ..Event::new(t * S, Source::Agent, body) };
    let mut events = vec![
        agent(1, Body::HeapTraced { from_start: true }),
        agent(1, Body::Stack { id: 1, frames: vec![0x1010, 0x1020], cut: false }),
        agent(1, Body::StackNames { id: 1, names: vec!["malloc".into(), "note".into()] }),
    ];
    events.extend((1..100).map(|t| agent(t, Body::Alloc { addr: ARENA + t * 0x10_0000, size: 1 << 17, stack: 1 })));
    events.push(Event::new(100 * S, Source::ProcPoll, Body::Exit(ExitInfo { code: Some(0), ..Default::default() })));
    let html = report(&written(&dir, "demo", WriterConfig::default(), None, events));
    let growing = &html[html.find("Sites that keep growing").expect("the list")..];
    assert!(growing.contains("<td>7.5 MiB per minute</td>") && !growing.contains("needs a minute"), "{growing}");
    assert!(html.contains("till growing at the end: note, by about 7.5 MiB per minute"), "{html}");
}

/// A report of another moment has the sites live then.
#[test]
fn a_report_lists_the_sites_of_the_moment_asked_for() {
    let dir = Dir::new("moment");
    let reader = Reader::open(&recording(&dir, "demo")).unwrap();
    let about = About { header: reader.header(), unread: Some(5), redacted: false };
    let html = report::html(&mut replay(reader.reopen().unwrap()), &about, Some(S + 10 * S)).unwrap();
    assert!(html.contains("Sites with the most memory at +10.0s"), "{html}");
    assert!(html.contains("<td>100 KiB</td>"), "a hundred of its blocks by then: {html}");
    assert!(html.contains("was not closed properly, and memlive could not read 5 B of it"), "{html}");
}

/// The most memory was in use right after a new call path made it, when
/// memlive had not looked up its names yet: the report has them, because the
/// recording does. Of a call path that nothing named, it says that, and not
/// that somebody still looks.
#[test]
fn a_report_names_the_sites_of_a_peak_right_after_they_appeared() {
    let dir = Dir::new("late-names");
    let mut events = session("demo");
    let at = S + 15 * S + 5;
    let place = events.partition_point(|e| e.ts_ns < at);
    let names = ["malloc", "load_everything", "main"].map(FrameName::from).to_vec();
    let burst = [
        (0, Body::Stack { id: 9, frames: vec![0x1010, 0x1500, 0x1030], cut: false }),
        (0, Body::Stack { id: 11, frames: vec![0x1010, 0x1600, 0x1030], cut: false }),
        (0, Body::Alloc { addr: ARENA + (1 << 30), size: 64 << 20, stack: 9 }),
        (0, Body::Alloc { addr: ARENA + (1 << 30) + (64 << 20), size: 1 << 20, stack: 11 }),
        (1_000_000, Body::Free { addr: ARENA + (1 << 30), size: None, stack: 3 }),
        (40_000_000, Body::StackNames { id: 9, names }),
    ];
    let burst = burst.map(|(after, body)| Event { tid: 7, ..Event::new(at + after, Source::Agent, body) });
    events.splice(place..place, burst);
    let html = report(&written(&dir, "demo", WriterConfig::default(), None, events));
    let peak = html.split("Sites with the most memory at the peak, ").nth(1).expect("the table of the peak");
    let table = &peak[..peak.find("</table>").unwrap()];
    assert!(table.contains("load_everything") && table.contains("<td>64 MiB</td>"), "{table}");
    assert!(table.contains("(stack #11, names not recorded)"), "{table}");
    assert!(!html.contains("looking up"), "{html}");
}

/// A recording of snapshots alone does not know what came between them: its
/// report says so, where losses are, and lists sites only as a snapshot has
/// them, with that one's moment.
#[test]
fn a_report_of_snapshots_tells_of_no_other_moment() {
    let dir = Dir::new("snapshots");
    let of_the_peak = "Sites with the most memory at the peak, ";
    assert!(report(&recording(&dir, "demo")).contains(of_the_peak));
    let every = Some(std::time::Duration::from_secs(5));
    let path = recorded(&dir, "demo", WriterConfig { snapshots_every: every, ..WriterConfig::default() });
    let html = report(&path);
    assert!(html.contains("the recording only has 6 snapshots, so changes between them may be missing"), "{html}");
    assert!(html.contains("<code>grows demo</code>") && html.contains("<td>200 KiB</td>"), "{html}");
    assert!(!html.contains(of_the_peak), "the peak fell between two snapshots: {html}");
    let moment = S + 13 * S;
    let taken = Reader::open(&path).unwrap().chunks().iter().map(|c| c.t_last).filter(|&t| t <= moment).max().unwrap();
    assert!(taken < moment - S, "a snapshot right before it would tell nothing");
    let html = report_at(&path, Some(moment)).unwrap();
    let said = format!("Sites with the most memory at the snapshot of +{:.1}s", (taken - S) as f64 / 1e9);
    assert!(html.contains(&said), "{said}: {html}");
}

/// A recording of the latest part of a run starts from a model that knows
/// what was before: that comes with no moment of the recording, nor with
/// the sites of one.
#[test]
fn a_report_of_the_latest_part_tells_what_came_before() {
    let dir = Dir::new("latest");
    let mut events = session("demo");
    let early = |ts, body| Event { tid: 7, ..Event::new(ts, Source::Agent, body) };
    let at = events.partition_point(|e| e.ts_ns < 3 * S);
    events.splice(
        at..at,
        [
            early(3 * S, Body::Alloc { addr: ARENA + 0xa_0000, size: 1 << 18, stack: 2 }),
            early(3 * S, Body::Free { addr: ARENA + 0xa_0000, size: None, stack: 2 }),
        ],
    );
    let latest = events.split_off(events.partition_point(|e| e.ts_ns < 11 * S));
    let start = latest[0].ts_ns;
    let mut model = Model::default();
    events.into_iter().for_each(|e| model.apply(e));
    model.restart_count();
    let html = report(&written(&dir, "demo", WriterConfig::default(), Some(model), latest));
    assert!(html.contains("<div>before the recording starts</div>"), "{html}");
    let peak = format!("live at -{:.3}s;", (start - 3 * S) as f64 / 1e9);
    assert!(html.contains(&peak), "{peak}: {html}");
    assert!(!html.contains("Sites with the most memory at the peak"), "{html}");
    let began = mlv_tui::messages::utc(1_000_000_000_000 + start / 1_000_000).replace('T', " ");
    assert!(html.contains(&format!("recorded from {} UTC", &began[..19])), "{began}: {html}");
}

/// What cannot be read is not passed over: a report without it would look
/// like any other.
#[test]
fn a_report_of_a_moment_that_cannot_be_read_is_not_made() {
    let dir = Dir::new("report-damaged");
    let path = recording(&dir, "demo");
    let lost = damage(&path);
    let refused = format!("{:#}", report_at(&path, Some(lost)).unwrap_err());
    assert!(refused.contains("is damaged"), "{refused}");
    // The end, and all that its summary has, can still be told of.
    report_at(&path, Some(S + 21 * S)).unwrap();
}

/// What a terminal shows after the frames of a cast: its cells, as far as a
/// terminal's parser sees only the sequences a cast may hold.
struct Shown {
    cells: Buffer,
    at: (u16, u16),
    ink: Color,
    behind: Color,
    modifier: Modifier,
    hidden: bool,
}

impl Shown {
    fn new(width: u16, height: u16) -> Shown {
        let cells = Buffer::empty(Rect::new(0, 0, width, height));
        Shown { cells, at: (0, 0), ink: Color::Reset, behind: Color::Reset, modifier: Modifier::empty(), hidden: false }
    }

    fn play(&mut self, data: &str) {
        let mut rest = data;
        while let Some(c) = rest.chars().next() {
            if let Some(sequence) = rest.strip_prefix("\u{1b}[") {
                let end = sequence.find(|c: char| c.is_ascii_alphabetic()).expect("a whole sequence");
                self.act(&sequence[..end], sequence.as_bytes()[end]);
                rest = &sequence[end + 1..];
                continue;
            }
            assert!(!mlv_core::text::is_unsafe(c), "{c:?} in {data:?}");
            let (x, y) = self.at;
            let wide = ratatui::text::Span::raw(c.to_string()).width() as u16;
            if wide == 0 {
                // Part of the character before it.
                let before = &mut self.cells[(x - 1, y)];
                let whole = format!("{}{c}", before.symbol());
                before.set_symbol(&whole);
            } else {
                let cell = &mut self.cells[(x, y)];
                cell.reset();
                cell.set_char(c).set_fg(self.ink).set_bg(self.behind);
                cell.modifier = self.modifier;
                self.at = (x + wide, y);
            }
            rest = &rest[c.len_utf8()..];
        }
    }

    /// One sequence: of those a cast may hold, or the test fails.
    fn act(&mut self, parameters: &str, what: u8) {
        let numbers = || parameters.split(';').map(|n| n.parse().unwrap_or(0)).collect::<Vec<u16>>();
        match (parameters, what) {
            ("2", b'J') => self.cells.reset(),
            ("?25", b'l') => self.hidden = true,
            ("?25", b'h') => self.hidden = false,
            (_, b'H') => self.at = (numbers()[1] - 1, numbers()[0] - 1),
            (_, b'C') => self.at.0 += numbers()[0].max(1),
            (_, b'm') => self.style(&numbers()),
            other => panic!("a sequence of nobody's: {other:?}"),
        }
    }

    fn style(&mut self, mut codes: &[u16]) {
        let named = |n: u16| mlv_tui::share::theme::NAMED[n as usize].0;
        while let Some((&code, rest)) = codes.split_first() {
            codes = rest;
            match code {
                0 => (self.ink, self.behind, self.modifier) = (Color::Reset, Color::Reset, Modifier::empty()),
                1 => self.modifier |= Modifier::BOLD,
                2 => self.modifier |= Modifier::DIM,
                3 => self.modifier |= Modifier::ITALIC,
                4 => self.modifier |= Modifier::UNDERLINED,
                7 => self.modifier |= Modifier::REVERSED,
                9 => self.modifier |= Modifier::CROSSED_OUT,
                30..=37 => self.ink = named(code - 30),
                90..=97 => self.ink = named(code - 90 + 8),
                40..=47 => self.behind = named(code - 40),
                100..=107 => self.behind = named(code - 100 + 8),
                39 => self.ink = Color::Reset,
                49 => self.behind = Color::Reset,
                38 | 48 => {
                    let (color, used) = match rest {
                        [5, n, ..] => (Color::Indexed(*n as u8), 2),
                        [2, r, g, b, ..] => (Color::Rgb(*r as u8, *g as u8, *b as u8), 4),
                        _ => panic!("a color of nobody's: {codes:?}"),
                    };
                    if code == 38 {
                        self.ink = color
                    } else {
                        self.behind = color
                    }
                    codes = &rest[used..];
                }
                _ => panic!("a style of nobody's: {code}"),
            }
        }
    }
}

/// The frames of a cast: when each comes, and what it has a terminal do.
fn frames(cast: &str) -> Vec<(f64, String)> {
    let frame = |line: &str| {
        let (at, _, data): (f64, String, String) = serde_json::from_str(line).unwrap_or_else(|e| panic!("{e}: {line}"));
        (at, data)
    };
    cast.lines().skip(1).map(frame).collect()
}

fn cast_of(path: &Path, tab: Tab, options: &CastOptions) -> (String, cast::CastSummary) {
    let mut app = replay(Reader::open(path).unwrap());
    app.tab = tab;
    let mut out = Vec::new();
    let summary = cast::write(&mut app, options, 1_000_000_000, &mut out).unwrap();
    (String::from_utf8(out).unwrap(), summary)
}

/// Played into a terminal, a cast of each tab, and of the map on a small and
/// on a large one, ends with the screen the interface shows there at the
/// recording's end, cell by cell, and holds nothing on the way that a
/// terminal would act on but colors and places, though the program has
/// sequences for a name.
#[test]
fn a_cast_ends_with_what_the_interface_shows() {
    let dir = Dir::new("cast");
    let path = recording(&dir, HOSTILE);
    let (from_ns, to_ns) = Player::new(Reader::open(&path).unwrap()).time_range().unwrap();
    let tabs = [Tab::Map, Tab::Mappings, Tab::Sites, Tab::Threads, Tab::Events, Tab::Heap];
    let sizes = tabs.map(|tab| (tab, (120, 40))).into_iter().chain([(Tab::Map, (80, 24)), (Tab::Map, (250, 70))]);
    for (tab, size) in sizes {
        let (width, height) = size;
        let options = CastOptions { size, from_ns, to_ns, speed: Some(4.0) };
        let (cast, summary) = cast_of(&path, tab, &options);
        let header: serde_json::Value = serde_json::from_str(cast.lines().next().unwrap()).unwrap();
        assert_eq!(
            (&header["version"], &header["width"], &header["height"]),
            (&2.into(), &width.into(), &height.into())
        );
        let title = header["title"].as_str().unwrap();
        assert!(!title.chars().any(mlv_core::text::is_unsafe), "{title:?}");
        let frames = frames(&cast);
        assert!(frames.windows(2).all(|w| w[0].0 < w[1].0), "{tab:?}: one after the other");
        assert!((summary.seconds - (to_ns - from_ns) as f64 / 4e9).abs() < 1e-6, "{summary:?}");
        assert!((frames.last().unwrap().0 - summary.seconds).abs() < 1e-3, "{tab:?}");
        let mut shown = Shown::new(width, height);
        frames.iter().for_each(|(_, data)| shown.play(data));
        assert!(!shown.hidden && shown.at == (0, height - 1), "{tab:?}: the cursor is left below");
        // It opens on the map, at the end.
        let mut app = replay(Reader::open(&path).unwrap());
        off_screen(size, |f| ui::draw(f, &mut app));
        app.tab = tab;
        app.mode = Mode::History { playing: false, speed: 4.0 };
        app.clear_status();
        let expected = off_screen(size, |f| ui::draw(f, &mut app));
        for y in 0..height {
            for x in 0..width {
                let (a, b) = (&shown.cells[(x, y)], &expected[(x, y)]);
                assert_eq!((a.symbol(), a.bg), (b.symbol(), b.bg), "{tab:?} at {x},{y}");
                assert!(
                    a.symbol() == " " || (a.fg, a.modifier) == (b.fg, b.modifier),
                    "{tab:?} at {x},{y}: {a:?} {b:?}"
                );
            }
        }
    }
}

/// The legend goes on listing a color for some seconds once it is gone, so
/// that it holds still: seconds of the cast, however fast a machine draws it.
/// And it lists none that comes only later, though the end is drawn first.
#[test]
fn a_casts_legend_is_of_the_casts_own_time() {
    let dir = Dir::new("legend");
    // Beside the heap, shared memory for two seconds and generated code for
    // the last six. Both are small: where the size of a cell changes, the
    // legend starts anew.
    let beside = ARENA + (1 << 19);
    let events = [
        (0, Body::map(vma(ARENA, 1 << 19, "[heap]", 0))),
        (0, Body::map(Vma { kind: VmaKind::Shared, ..vma(beside, 1 << 16, "/dev/shm/early", 10) })),
        (2, Body::unmap(beside, 1 << 16)),
        (14, Body::map(Vma { kind: VmaKind::Jit, ..vma(beside, 1 << 16, "", 0) })),
        (20, Body::Exit(ExitInfo { code: Some(0), ..Default::default() })),
    ];
    let events = events.map(|(at, body)| Event::new(S + at * S, Source::ProcPoll, body)).to_vec();
    let path = written(&dir, "demo", WriterConfig::default(), None, events);
    for size in [(80, 24), (120, 40), (250, 70)] {
        let options = CastOptions { size, from_ns: S, to_ns: S + 20 * S, speed: Some(1.0) };
        let (cast, _) = cast_of(&path, Tab::Map, &options);
        let mut shown = Shown::new(size.0, size.1);
        let mut listed = Vec::new();
        for (at, data) in frames(&cast) {
            shown.play(&data);
            let text = Screen { cells: shown.cells.clone(), title: String::new() }.text();
            listed.push((at, ["█ shared", "█ jit"].map(|entry| text.contains(entry))));
        }
        let then = |at: f64| listed.iter().rfind(|(t, _)| *t <= at).unwrap().1;
        assert_eq!([then(1.0), then(9.0)], [[true, false]; 2], "{size:?}: there, and gone for seven seconds");
        assert_eq!([then(13.0), then(15.0)], [[false, false], [false, true]], "{size:?}: gone for eleven");
    }
}

/// A window of the recording is played alone, at its own pace, and a long
/// one takes a minute.
#[test]
fn a_cast_plays_a_window() {
    let dir = Dir::new("window");
    let path = recording(&dir, "demo");
    let options = CastOptions { size: (100, 30), from_ns: S + 5 * S, to_ns: S + 7 * S, speed: None };
    let (cast, summary) = cast_of(&path, Tab::Sites, &options);
    assert_eq!((summary.seconds, summary.speed), (2.0, 1.0));
    let mut shown = Shown::new(100, 30);
    let frames = frames(&cast);
    shown.play(&frames[0].1);
    let text = |s: &Shown| Screen { cells: s.cells.clone(), title: String::new() }.text();
    assert!(text(&shown).contains("REPLAY ×1 +5.0s"), "{}", text(&shown));
    assert!(text(&shown).contains("50K live in 50 blocks"), "{}", text(&shown));
    frames[1..].iter().for_each(|(_, data)| shown.play(data));
    assert!(text(&shown).contains("70K live in 70 blocks"), "{}", text(&shown));
}

/// A cast ends where the recording cannot be read, with an error: without
/// one it would pass for the whole, whose screen it goes on showing.
#[test]
fn a_cast_of_what_cannot_be_read_is_not_made() {
    let dir = Dir::new("cast-damaged");
    let path = recording(&dir, "demo");
    let lost = damage(&path);
    let play = |from_ns, to_ns| {
        let options = CastOptions { size: (100, 30), from_ns, to_ns, speed: Some(4.0) };
        cast::write(&mut replay(Reader::open(&path).unwrap()), &options, 0, &mut std::io::sink())
    };
    let refused = format!("{:#}", play(S, S + 21 * S).unwrap_err());
    assert!(refused.contains("is damaged"), "{refused}");
    play(lost + 5 * S, S + 21 * S).unwrap();
}

fn press(procs: &mut Processes, code: KeyCode) {
    procs.handle_key(KeyEvent::from(code));
}

/// Draws the screen as the terminal does, and gives its text.
fn draw(procs: &mut Processes) -> String {
    let cells = off_screen((150, 44), |f| procs.draw(f));
    Screen { cells, title: String::new() }.text()
}

/// Answers the prompt with `name`.
fn type_name(procs: &mut Processes, name: &str) {
    let offered = procs.list[0].app.prompt.as_ref().expect("a name is asked for").input.chars().count();
    (0..offered).for_each(|_| press(procs, KeyCode::Backspace));
    name.chars().for_each(|c| press(procs, KeyCode::Char(c)));
    press(procs, KeyCode::Enter);
}

/// `S` saves the screen as it was when it was pressed, on any tab, in either
/// format, under a name asked for, and never over a file that is there.
/// Whatever the program is called, the file holds it as text.
#[test]
fn a_screen_is_saved_as_it_is() {
    let dir = Dir::new("screen");
    let app = replay(Reader::open(&recording(&dir, HOSTILE)).unwrap());
    let mut procs = Processes::new(vec![(app, std::sync::mpsc::channel().1)]);
    const PICTURE: &[&str] = &["xml", "svg", "title", "rect", "path", "g", "text"];
    for (i, tab) in Tab::ALL.into_iter().enumerate() {
        press(&mut procs, KeyCode::Char(char::from(b'1' + i as u8)));
        assert_eq!(procs.list[0].app.tab, tab);
        let before = draw(&mut procs);
        press(&mut procs, KeyCode::Char('S'));
        assert!(draw(&mut procs).contains("save this screen as (.svg or .html"), "{tab:?}");
        let path = dir.0.join(format!("{tab:?}.html"));
        type_name(&mut procs, path.to_str().unwrap());
        assert!(draw(&mut procs).contains("saved this screen ("), "{tab:?}: {}", draw(&mut procs));
        let html = std::fs::read_to_string(&path).unwrap();
        only_has(&html, &[PICTURE, &["html", "head", "meta", "style", "body", "details", "summary", "pre"]].concat());
        let text = html.split("<pre>\n").nth(1).unwrap().split("\n</pre>").next().unwrap();
        assert_eq!(text, mlv_tui::share::escaped(before.trim_end_matches('\n')).replace("\\u{a}", "\n"), "{tab:?}");
        // The same name again: the file stays.
        press(&mut procs, KeyCode::Char('S'));
        type_name(&mut procs, path.to_str().unwrap());
        assert!(draw(&mut procs).contains("exists already"), "{}", draw(&mut procs));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), html);
    }
    // A picture alone, which a name without an extension gives too.
    press(&mut procs, KeyCode::Char('S'));
    type_name(&mut procs, dir.0.join("picture").to_str().unwrap());
    let svg = std::fs::read_to_string(dir.0.join("picture.svg")).unwrap();
    assert!(svg.starts_with("<?xml"), "{svg}");
    only_has(&svg, PICTURE);
    press(&mut procs, KeyCode::Char('S'));
    type_name(&mut procs, "picture.png");
    assert!(draw(&mut procs).contains("but not as .png"), "{}", draw(&mut procs));
    // What was saved is said again after the session, with the moment it
    // shows, though another is shown by the time it has a name.
    procs.list[0].app.follow_moment(Moment::At(S + 5 * S));
    draw(&mut procs);
    press(&mut procs, KeyCode::Char('S'));
    procs.list[0].app.follow_moment(Moment::At(S + 7 * S));
    type_name(&mut procs, dir.0.join("fifth.svg").to_str().unwrap());
    let saved = procs.ends().remove(0).saved;
    assert_eq!(saved.len(), Tab::ALL.len() + 2, "{saved:?}");
    assert!(saved.last().unwrap().contains(") at +5.0s ("), "{saved:?}");
    assert!(std::fs::read_to_string(dir.0.join("fifth.svg")).unwrap().contains("(pid 7) at +5.0s</title>"));
}

/// At every width the question for the file's name is whole, with the name
/// offered, and says it if bytes of the program's memory were left out.
#[test]
fn the_question_for_a_name_leaves_room_for_it() {
    let dir = Dir::new("question");
    let mut app = replay(Reader::open(&recording(&dir, "demo")).unwrap());
    app.follow_moment(Moment::At(S + 20 * S + 20));
    app.jump_to(ARENA);
    let mut procs = Processes::new(vec![(app, std::sync::mpsc::channel().1)]);
    let asked = |procs: &mut Processes, width: u16| {
        let draw = |procs: &mut Processes| off_screen((width, 24), |f| procs.draw(f));
        draw(procs);
        press(procs, KeyCode::Char('S'));
        let text = Screen { cells: draw(procs), title: String::new() }.text();
        press(procs, KeyCode::Esc);
        text.lines().last().unwrap().to_string()
    };
    for left_out in [false, true] {
        if left_out {
            press(&mut procs, KeyCode::Char('x'));
        }
        for width in 60..=200 {
            let line = asked(&mut procs, width);
            assert!(line.starts_with("save ") && line.ends_with(": demo-7.svg█"), "at {width}: {line}");
            assert_eq!(line.contains("without"), left_out, "at {width}: {line}");
        }
        let at_80 = match left_out {
            false => "save this screen as (.svg or .html, Esc: cancel): demo-7.svg█",
            true => "save screen without saved contents as: demo-7.svg█",
        };
        assert_eq!(asked(&mut procs, 80), at_80);
    }
}

/// The bytes of memory a recording kept with `X` show in the hex view, and
/// are left out of the screen saved from it, which says so.
#[test]
fn a_saved_screen_leaves_out_memory_kept_in_a_recording() {
    let dir = Dir::new("kept");
    let mut app = replay(Reader::open(&recording(&dir, "demo")).unwrap());
    app.follow_moment(Moment::At(S + 20 * S + 20));
    app.jump_to(ARENA);
    let mut procs = Processes::new(vec![(app, std::sync::mpsc::channel().1)]);
    draw(&mut procs);
    press(&mut procs, KeyCode::Char('x'));
    let kept = std::str::from_utf8(KEPT).unwrap();
    // The inspector reads them as numbers.
    let number = format!("{:016x}", u64::from_le_bytes(KEPT[..8].try_into().unwrap()));
    let shown = draw(&mut procs);
    assert!(shown.contains(kept) && shown.contains(&number), "{shown}");
    press(&mut procs, KeyCode::Char('S'));
    assert!(draw(&mut procs).contains("without the memory contents saved with X"), "{}", draw(&mut procs));
    let path = dir.0.join("hex.html");
    type_name(&mut procs, path.to_str().unwrap());
    let html = std::fs::read_to_string(&path).unwrap();
    let hex: String = KEPT.iter().map(|b| format!("{b:02x} ")).collect();
    assert!(!html.contains(kept) && !html.contains(hex.trim()) && !html.contains("6b 65 70"), "{html}");
    assert!(!html.contains(&number), "{html}");
    assert!(html.contains("memory saved at demo"), "the hex view itself is there: {html}");
    assert!(draw(&mut procs).contains(kept), "the terminal shows them on");
}
