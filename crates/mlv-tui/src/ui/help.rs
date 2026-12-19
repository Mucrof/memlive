//! The Help tab: this session (what is collected, each layer's state, the
//! losses and the messages), how to read the map, then the keys.

use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::Paragraph;

use crate::app::{App, Tab};
use crate::messages::missing_events;
use crate::ui::fit::wrapped;
use crate::ui::{corefile, table_block};

/// Help's first section: how each layer is collected, or why it is not; each
/// layer's state; the losses; and the messages, with their time and source.
/// Live, the present's; in a replay, the recording's as of its end.
fn session_lines(app: &App) -> Vec<Line<'static>> {
    let ledger = app.session_ledger();
    let rel = |ts: u64| format!("+{:.1}s", app.timeline.rel(ts));
    let field = |name: &str, value: String| {
        Line::from(vec![Span::styled(format!("  {name:<15}"), Style::new().fg(Color::Cyan)), Span::raw(value)])
    };
    let title = if app.replay { "This session (the recording, as of its end)" } else { "This session" };
    let mut lines = vec![Line::styled(title.to_string(), Style::new().fg(Color::White).bold())];
    let method = match ledger.method() {
        Some((since, m)) if m != app.target.events && !app.target.events.is_empty() => {
            format!("{m} (since {}; at the start: {})", rel(since), app.target.events)
        }
        Some((_, m)) => m.to_string(),
        None if app.target.events.is_empty() => "unknown".to_string(),
        None => app.target.events.clone(),
    };
    lines.push(field("collection", method));
    if !app.target.residency.is_empty() {
        lines.push(field("page residency", app.target.residency.clone()));
    }
    let heap = app.view().heap();
    lines.push(field(
        "allocations",
        match heap.since_ns {
            Some(since) => format!("traced since {}", rel(since)),
            None => "not traced (see the messages)".to_string(),
        },
    ));
    let skip = app.view().site_rule().added();
    if !skip.is_empty() {
        let names: Vec<String> = skip.iter().map(|p| format!("{p}…")).collect();
        lines.push(field(
            "sites",
            format!("the first caller outside the allocator and outside {} (--site-skip)", names.join(", ")),
        ));
    }
    let mut states: Vec<String> = Vec::new();
    if let Some(gap) = ledger.in_gap() {
        let from = rel(gap.from_ns);
        states.push(format!("INCOMPLETE since {from}: events are missing there"));
    }
    for (layer, st) in ledger.layers() {
        states.push(match (st.stopped, st.degraded_since, st.healed) {
            (Some((at, by)), _, _) => format!("{}: stopped at {} ({} failed)", layer.name(), rel(at), by.describe()),
            (None, Some(since), _) => {
                format!("{}: DEGRADED since {}, {} lost", layer.name(), rel(since), ledger.lost_since(layer))
            }
            (None, None, Some((at, _))) => format!("{}: healed at {}", layer.name(), rel(at)),
            (None, None, None) => format!("{}: whole", layer.name()),
        });
    }
    lines.push(field("layers", if states.is_empty() { "all whole".to_string() } else { states.join(" · ") }));
    let lost = ledger.losses().iter().map(|(loss, t)| format!("{}: {}", loss.count_of(t.count), loss.describe()));
    let missing =
        missing_events(ledger).map(|events| format!("{events}: missing from the recording, which is damaged"));
    let mut lost: Vec<String> = lost.chain(missing).collect();
    if lost.is_empty() {
        lost.push("none".to_string());
    }
    for (i, what) in lost.into_iter().enumerate() {
        lines.push(field(if i == 0 { "losses" } else { "" }, what));
    }
    if ledger.notes().is_empty() {
        lines.push(field("messages", "none".to_string()));
    }
    for (i, n) in ledger.notes().iter().enumerate() {
        let times = if n.count > 1 { format!(" (×{}, last at {})", n.count, rel(n.last_ns)) } else { String::new() };
        let what = format!("{} {}: {}{times}", rel(n.first_ns), n.kind.source(), n.text);
        lines.push(field(if i == 0 { "messages" } else { "" }, what));
    }
    let (more, last) = ledger.more();
    if more > 0 {
        lines.push(field("", format!("and {more} more, not kept (the last at {})", rel(last))));
    }
    lines.push(Line::raw(""));
    lines
}

/// The lines of Help with those that go on with the one before joined to it,
/// for a screen too narrow for some of them. Such a line has nothing where a
/// key stands, and the one before it was full. A line that starts something
/// new there is marked by an alignment, which leaves its look as it is.
fn joined_lines(lines: Vec<Line<'static>>) -> Vec<Line<'static>> {
    /// A line this long was broken where its words did not fit.
    const FULL: usize = 75;
    // The blank columns before a line's text, and the text.
    let parts = |line: &Line<'static>| -> Option<(usize, String)> {
        let text = line.spans.last()?.content.trim_start().to_string();
        Some((line.width() - Span::raw(&text).width(), text))
    };
    let blank =
        |line: &Line| line.spans.split_last().is_some_and(|(_, lead)| lead.iter().all(|s| s.content.trim().is_empty()));
    let mut out: Vec<Line<'static>> = Vec::new();
    // How long the line last joined was.
    let mut before = 0;
    for line in lines {
        let here = parts(&line).filter(|(lead, _)| *lead > 0 && blank(&line));
        let length = parts(&line).map_or(0, |(_, text)| text.chars().count());
        let goes_on = here.as_ref().is_some_and(|(lead, _)| {
            let new = line.alignment.is_some();
            before >= FULL && !new && out.last().and_then(parts).is_some_and(|(above, _)| above == *lead)
        });
        match (goes_on, here, out.last_mut().and_then(|line| line.spans.last_mut())) {
            (true, Some((_, text)), Some(above)) => above.content = format!("{} {text}", above.content).into(),
            _ => out.push(line),
        }
        before = length;
    }
    out
}

/// The help tab: how to read the map first, then the keys. It scrolls, since
/// it is taller than most terminals.
pub(super) fn draw_help(f: &mut Frame, area: Rect, app: &mut App) {
    // Opening Help reads the session's messages.
    app.messages_read = app.session_ledger().message_count();
    let session = match &app.core {
        Some(core) => corefile::help_lines(app, core, area.width.saturating_sub(2)),
        None => session_lines(app),
    };
    let section = |s: &str| Line::styled(s.to_string(), Style::new().fg(Color::White).bold());
    // At least one space after a key: the longest fill the column.
    let key = |k: &str, what: &str| {
        Line::from(vec![Span::styled(format!("  {k:<21} "), Style::new().fg(Color::Cyan)), Span::raw(what.to_string())])
    };
    // Under a key, but something new: a narrow screen does not join it to
    // the line above.
    let also = |what: &str| key("", what).left_aligned();
    let channel = |name: &str, what: &str| {
        Line::from(vec![
            Span::styled(format!("    {name:<7}"), Style::new().fg(Color::Cyan)),
            Span::raw(what.to_string()),
        ])
    };
    // Every tab with its number, as the tab line shows them.
    let tabs: Vec<String> = Tab::ALL.iter().enumerate().map(|(i, t)| format!("{} {}", i + 1, t.title())).collect();
    let tabs = format!("switch tabs: {}", tabs.join(", "));
    let mut lines = vec![
        section("Reading the map (the legend explains every color on screen)"),
        Line::raw("  Each row starts at the address in the gutter; a cell's address is that base plus"),
        Line::raw("  column × cell size. Long stretches that hold nothing of the program's fold into one ┄ line"),
        Line::raw("  each: unmapped ones, those reserved without access, and memlive's own. A cell says three things:"),
        channel("color", "what the memory is, by the mode c selects (kind, permissions, file, site, ...)"),
        channel("shade", "how much of it is in RAM: the color itself = all of it, darker = some, darkest = none."),
        channel("", "Swapped-out pages and the zero page are not in RAM; the page-state mode tells them apart."),
        channel("bar", "how much of it is mapped: █ all ▆ ¾ ▄ ½ ▂ less. In the allocator's memory, while"),
        channel("", "allocations are traced: how much of it is in live blocks."),
        Line::raw("  o turns shades off and on, f bars. Each legend entry shows its color in its three shades;"),
        Line::raw("  the entry of the cursor's cell is highlighted, and the inspector's 'looks' line spells out"),
        Line::raw("  what that cell shows (the cursor hides it). ?? marks pages not scanned yet, ╱╱ allocator"),
        Line::raw("  memory from before tracing started, whose contents are unknown."),
        Line::raw("  In the heap modes only live blocks and bloat (free but in RAM, magenta) are colored;"),
        Line::raw("  gray is memory without a live block. Red is always the cursor."),
        Line::raw("  The hex view reads only resident pages: reading any other page would fault it in. Memory"),
        Line::raw("  contents are never recorded unless X asks for a range's at a mark."),
        Line::raw(""),
        section("Map"),
        key("h j k l / arrows", "move the cursor one cell / row"),
        key("Shift+arrows, H J K L", "move 8 cells / rows"),
        key("PgUp PgDn Home End", "page, first row, last row"),
        key("+  Enter", "zoom in ×4 around the cursor, stopping at 2 MiB (a huge page), 4 KiB (a page) and 16 B"),
        key("", "(malloc's granule: glibc aligns blocks to 16 bytes, so there a cell holds at most one block)"),
        key("-", "zoom out ×4, stopping at the same sizes"),
        key("Backspace", "back to the previous zoom level"),
        key("z", "where zooming in puts the cursor in its cell, one after the other: on the first data (a live"),
        key("", "block in the allocator's memory, a soloed one in solo mode, mapped memory elsewhere), on the"),
        key("", "first mapped byte, or on the cell's start; the header names the last two. An address g went"),
        key("", "to comes first in each"),
        key("0", "fit the whole address space on screen (at 4 KiB a cell or more)"),
        key("Z", "fit the mapping under the cursor, or the selection (v), at whatever size of cell it takes"),
        key("= <size>", "set the size of a cell: a power of two from 1 (a byte a cell) to 64G, e.g. 16, 4K, 2M"),
        key("[  ]", "previous / next mapping"),
        key("g <addr|name>", "go to a hex address, or the next mapping whose name contains the text, or else a"),
        key("", "function or variable of that name in the program's files (main, malloc, Cache::grow, environ);"),
        key("", "several: n N go through them. Names are read from the files on disk (symbol tables)"),
        key("c  C", "color by kind / permissions / object / page state / recent writes / recent accesses /"),
        key("", "sharing / site / thread / arena / block age / block size: c the next, C the previous"),
        also("site: each heap block by the code that allocated it, and memory outside the allocator by the"),
        key(
            "",
            "code that mapped it (mmap, mremap, brk, shmat), when that call was traced; the inspector's \"made by\"",
        ),
        key("", "and the Mappings tab name it, the Events tab follows each change with it (←)"),
        also("block age and size: each cell takes its largest block's, from orange to blue: allocated in the"),
        key("", "last second, 10 s, minute, or longer ago; up to 64 B, 1 KiB, 128 KiB, or larger"),
        also("recent writes: while shown live, the program's soft-dirty bits are cleared each second (it then"),
        key("", "takes a page fault per page it writes per second, about 1% of a core for the C++ testbed)"),
        also("recent accesses (root): each second the pages in view are marked idle, and those read or"),
        key("", "written since are found (idle page tracking); pages shared with other processes, or not in"),
        key("", "RAM, are not tracked. It costs memlive about 1 µs of kernel time per page in RAM in view"),
        also("sharing (copy-on-write view): pages in RAM that share their frame with other mappings; after"),
        key("", "a fork, the parent's pages are shared with the child until one of them writes and copies"),
        key("", "them. As root, how many mappings share each frame (one other: the forked child)"),
        key("o", "shades on/off: a cell's color is darker the less of it is in RAM"),
        key("f", "bars on/off: a cell's bar is as high as its mapped share (in heaps: live blocks)"),
        key("b", "contours between mappings on/off; at 16 B a cell or less, between blocks too"),
        key("F", "flashes on/off: cells changed in the last second, ghosts ▏▕ of freed memory"),
        key("D", "dense mode: half blocks, four times as many cells, color only"),
        key("u", "true scale: unmapped and reserved memory drawn at its size instead of folded into ┄ lines"),
        key("#", "Hilbert layout: 8×8 tiles keep nearby addresses together"),
        key("e", "the whole inspector, over the map and the timeline: whole call stacks, and more of a cell's"),
        key("", "blocks and mappings. j k scroll it, h l go to the previous and next cell, i to the cell's next"),
        key("", "block; e or Esc closes it. Below 90 columns, two lines under the map stand in for the inspector"),
        key("", "beside it, and a short legend on the map's bottom border for the whole one"),
        key("x", "hex view of the memory at the cursor (needs `memlive run` or root)"),
        key("X", "keep the memory contents of the selection (v), else of the lines of the hex view, else of the"),
        key("", "cursor's cell, in the recording, at a new mark: the program's threads stop for the copy, so it is"),
        key("", "one moment; pages not in RAM are not read. Up to 64 MiB in RAM. In a replay, or while paused, x"),
        key("", "then shows them. The recording then holds that memory as it was: passwords and keys too"),
        Line::raw(""),
        section("Heap (allocations are traced in a program memlive starts, or as root)"),
        key("{  }", "previous / next traced block, each block of the cursor's cell in turn (cells of 64 KiB or less)"),
        key("i  I", "next / previous block of the cursor's cell: the inspector shows its call stack, innermost"),
        key("", "frame first; \"cut at N\": it went deeper than the N frames kept, its outer callers missing"),
        key("", "(16 by default; --frames up to 64 keeps more through the preload agent)"),
        key("v", "select a range, to ask about several cells at once (an array, a run of blocks, part of a mapping):"),
        key("", "from the cell where v was pressed to the cursor's. The inspector totals what it holds (mapped, in"),
        key("", "RAM, heap blocks); Z fits it on screen, B lists what changed it over time (its biography), p finds"),
        key("", "pointers into it. v or Esc ends it"),
        key("s", "solo: only the blocks of the site holding most of the cursor's cell (coloring by thread, its"),
        key("", "thread): every cell holding any of them keeps its color, and its bar shows their share (f)"),
        key(
            "W",
            "walk the heap: glibc's records show every block, also from before tracing, and where free memory is kept.",
        ),
        key("", "The program's threads stand still while it walks: 1 s at most (100 ms for the walk when attaching);"),
        key("", "a heap too large to walk in that time is left out, named, its blocks from before tracing unknown"),
        key("A", "walk the whole heap, however long the program then stands still: the status says how long"),
        key(
            "B",
            "biography of the cursor's cell: every recorded event that changed it (Events tab, Enter: that moment)",
        ),
        key(
            "p",
            "who points here: pointers into the block under the hex cursor (or the cell), in memory and registers",
        ),
        key("R", "leak scan: live blocks no pointer reaches from data, stacks and registers (conservative)"),
    ];
    // The program of a core file has ended already.
    if app.core.is_none() {
        lines.extend([
            also("One is made by itself as the program exits, unless --no-leak-scan: the Sites tab then"),
            key("", "shows what each site leaked, and memlive prints a report after you quit"),
        ]);
    }
    lines.extend([
        key("E", "the latest wrong free (double or invalid), with the stacks of the frees: launch mode, nothing lost"),
        key(
            "/  n  N",
            "find blocks by size (size 1K-4K, >1M), thread (tid N) or site, pool or mapping name; next, previous",
        ),
        key(
            "/ for contents",
            "find what memory holds: \"text\" (the closing quote may be left out), x:de ad be ef bytes,",
        ),
        key("", "=42 =-1 =0x7f00 a number, as an aligned word of 4 or 8 bytes, =2.5 (with a point) a double or a"),
        key("", "float. The status names each match by the block or mapping that holds it; a • marks its cell on"),
        key("", "the map, and the hex view shows its bytes black on gray. Esc stops a search, then ends the marks."),
        key("", "Only what is in RAM is read. The program runs on meanwhile: what it moves can be missed. In the"),
        key("", "past, the contents kept with X up to the moment shown are searched"),
        key(
            "M",
            "minimap of the whole address space under the inspector: an image where the terminal shows them (kitty, sixel), braille dots elsewhere; bright where pages are in RAM",
        ),
        key("d", "take a baseline and color what grew (green) or shrank (orange) since; d again ends it"),
        key(
            "Sites tab: s, Enter",
            "sort by live bytes, blocks, allocations, temporary ones, growth, growth rate; show",
        ),
        key("", "a site on the map"),
        key("Sites tab: l  h", "open a site into its call paths (callers innermost first) / close it; a path"),
        key("", "marked (cut) went deeper than the frames kept, its outer callers missing"),
        key("Sites tab: L", "split sites by line: each line of a function that allocates is a site of its own, its"),
        key("", "callers at their lines too, where the program has debug information (-g); L again joins"),
        key("", "them. The map's colors and solo follow; the growth curves stay by function"),
        key("names", "a function shown as an address is in a file that was stripped of its names. They are in a"),
        key("", "debug file: `memlive doctor PID` says which files lack theirs, and --debuginfod fetches them"),
        key("Stats tab", "per arena: live, free, in RAM, bloat (free but in RAM), fragmentation, and trim:"),
        key("", "what malloc_trim(0) would give back of it at the latest heap walk (W); above the table,"),
        key("", "what watching costs: memlive's own CPU and memory (also at the header's right end, when"),
        key("", "there is room), its rewind buffer, its limit and where it is (in RAM, memory too)"),
        key("Malloc tab: ↑ ↓", "what glibc's own records said at the latest heap walk (W), to learn how malloc"),
        key("", "works and to debug it: its thresholds, each arena's memory and free lists (bins), each"),
        key("", "thread's cache, and what malloc_trim(0) would give back; ↑ ↓ choose the arena shown"),
        Line::raw(""),
        section("Time (live sessions record a rewind buffer; `memlive replay FILE` plays recordings)"),
        key("space", "pause (look at the past) / play / pause"),
        key(",  .", "step one event back / forward"),
        key("<  >", "one second back / forward"),
        key("(  )", "playback speed ÷2 / ×2"),
        key("^  $", "start of the recording / end (back to live)"),
        key("m  '", "set a mark / jump to the next mark (yours, the program's, or an exec)"),
        key("T", "while paused, hold the timeline still too: it stops growing to the present and stops counting"),
        key("", "the seconds behind live (collection and recording go on); T again lets it grow"),
        key("t", "the timeline full screen: a band per curve with its scale, the marks named as far as they fit"),
        key("  h l  H L  Home End", "move its cursor (it starts at the moment shown) by a column, eight, to an end"),
        key("  + -  0", "zoom in and out around the cursor, down to 100 ms; the whole session"),
        key("  '  \"", "the cursor to the next / previous mark"),
        key("  Enter", "show the cursor's moment (pauses a live session; needs a recording)"),
        key("  a", "scale each curve from zero, or from its lowest value in view; t or Esc closes"),
        key("w", "watch the cell under the cursor: playback stops when it changes"),
        key("", "the rewind buffer takes at most half the free space where it is kept, and where that is RAM,"),
        key("", "an eighth of the memory available, 1 GiB at most; the processes of -f share those bounds;"),
        key("", "once full, it keeps the latest part (the timeline title says from when; Stats, what bounds it)"),
        key("Ctrl+S", "save the rewind buffer as a recording of its own, to replay later: it asks for a new file's"),
        key("", "name (the program's name and pid are offered) and copies the buffer while the session goes on;"),
        key("", "with --record, a copy of what the recording holds so far; memlive lists the copies as it exits"),
        Line::raw(""),
        section("Hex view"),
        key("h j k l / arrows", "move by a byte / a line"),
        key("Shift+arrows, H J K L", "move by a word of 8 bytes / 8 lines"),
        key("f  Enter", "follow the pointer the cursor is on, to the byte it names: an underlined word, which"),
        key("", "points into a mapping, drawn in the color of what it points to"),
        key("Backspace", "return from a followed pointer"),
        key("g <addr|name>", "go to an address, a function or a variable"),
        key(
            "/  n  N",
            "find contents (\"text\", x:de ad, =42), whose bytes are then black on gray, or a block; next, previous",
        ),
        key("X", "keep the lines on screen in the recording, at a new mark (see X above)"),
        key("x  Esc", "close the hex view"),
        key("", "each byte of a live block has the block's color behind it, darker, as the map colors it (c);"),
        key("", "glibc's chunk headers, the size words between blocks, are dimmed"),
        key("", "the inspector reads the bytes from the cursor on as integers of 1 to 8 bytes, a double and a"),
        key("", "C string; for a pointer, it and the line under the view name the block it points into"),
        also("in the past (a replay, or paused) it shows the latest contents kept with X, at or before the"),
        key("", "moment shown, that cover the cursor; the title names their mark and how long before that"),
        key("", "moment they were kept"),
        Line::raw(""),
        section("Mappings / Threads / Events / Help"),
        key("j k PgUp PgDn Home End", "move / scroll"),
        key("", "where the screen has no room for every column of a table, the border under it gives what the"),
        key("", "columns left out say of the selected row"),
        key("f (Events)", "filter the log or the biography shown: kinds (map unmap prot remap discard thread stack"),
        key("", "process mark lost alloc free realloc pool walk contents; vm, heap), t TID, a range (0xA-0xB,"),
        key("", "0xA+16K), cell (the cursor's, wherever it moves); Esc clears it. The log keeps changes to"),
        key("", "mappings and threads; B then reads the range's whole history, allocations included, from the"),
        key("", "recording"),
        key("s (Mappings)", "cycle the sort order: address, size, RSS, swap"),
        key("Enter (Mappings)", "show the selected mapping on the map"),
        Line::raw(""),
        section("Processes (start memlive with -f to follow the child processes the program starts)"),
        key("P", "show the next process at the same moment; the bar above the header lists them (● live,"),
        key("", "❚❚ at a moment of the past, ■ exited by then, ○ not started yet then)"),
        key("", "one clock for all: times count from the first process's start, every timeline spans them all,"),
        key("", "and pausing, moving in time or playing moves every process with the one shown"),
        also("each child has its own rewind buffer; a forked child opens on its parent's view (the"),
        key("", "copy-on-write view compares them); `memlive replay A.mlvr B.mlvr` shows recordings the same way"),
        Line::raw(""),
        section("Mouse"),
        key("click", "a tab's title or a process in the bar: show it"),
        also("the map, the minimap, a byte of the hex view: move the cursor there"),
        also("a row of a list: select it; a column's title: sort by it, if s can"),
        also("a site or a thread in the legend: solo it; the ▸ by a site: its call paths"),
        also("a key named on the last line, on the timeline's border or in a tour's hint: press it"),
        key("", "(but not the last line's q)"),
        also("the timeline: show that moment or that mark, paused; its right end is the present"),
        key("double click", "a row, the map, a byte, the full-screen timeline: what Enter does there"),
        key("drag", "the map: select from where it began (as v); a timeline: go through time"),
        key("wheel", "the map: zoom in or out at the cell under the pointer, and at that cell again while the"),
        key("", "pointer stays still, as Enter and - do at the cursor"),
        also("lists: scroll; the full-screen timeline: zoom at the moment under the pointer"),
        key("Shift+wheel", "scroll by a page, the map too; the full-screen timeline: go through time. Alt does the"),
        key("", "same, where the terminal keeps Shift for itself"),
        also("Shift selects text in most terminals; with MEMLIVE_NO_MOUSE=1 the mouse stays the"),
        key("", "terminal's (in tmux, mouse events need `mouse on`)"),
        Line::raw(""),
        section("Everywhere"),
        key("1-8, Tab, Shift+Tab", &tabs),
        key("?", "this help; on it, ? or Esc goes back to the tab it was opened from"),
        key("space", "pause the display (data keeps being collected)"),
        key("S", "save the screen as it is as a picture, .svg or .html, which any browser shows; memory"),
        key("", "contents kept with X are left out of it"),
        key("y", "copy what the cursor is on, or the selected row: an address, a block, a call stack, or the"),
        key("", "command that has gdb stop when the block changes; the last line asks which"),
        also("it goes to the terminal's clipboard (OSC 52), as one line. No terminal says whether it took it:"),
        key("", "if a paste brings nothing, it may need a setting to; a tmux before 3.2, or one that memlive"),
        key("", "writes to over ssh, needs `set -s set-clipboard on`"),
        key("Esc", "cancel a prompt, stop a search, clear the message"),
        key("q, Ctrl+C", "quit (a launched program is terminated)"),
        key("; :", "in `memlive demo`, a guided tour with programs of its own: go on, and the hint before"),
    ]);
    let width = area.width.saturating_sub(2) as usize;
    let lines = if lines.iter().all(|line| line.width() <= width) { lines } else { joined_lines(lines) };
    let lines = session.into_iter().chain(lines);
    let text = Text::from(match area.width {
        // Narrower than the column of keys, it shows nothing to read, and
        // would only cost thousands of rows.
        0..30 => lines.collect::<Vec<_>>(),
        _ => lines.flat_map(|line| wrapped(line, width)).collect(),
    });
    let total = text.lines.len() as u16;
    let last = total.saturating_sub(area.height.saturating_sub(2));
    app.help.scroll = app.help.scroll.min(last);
    let title = if last > 0 {
        format!(
            " help · lines {}–{} of {total} · j/k PgUp/PgDn scroll · ? Esc back ",
            app.help.scroll + 1,
            (app.help.scroll + area.height.saturating_sub(2)).min(total)
        )
    } else {
        " help · ? Esc back ".to_string()
    };
    f.render_widget(Paragraph::new(text).block(table_block(title, area.width)).scroll((app.help.scroll, 0)), area);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sentence_over_several_lines_becomes_one() {
        let under =
            |key: &str, text: &str| Line::from(vec![Span::raw(format!("  {key:<3} ")), Span::raw(text.to_string())]);
        let full = "a line as long as the columns it was broken for let it become, which goes on in the";
        let lines = vec![
            under("k", full),
            under("", full),
            under("", "next. A short line ends it."),
            under("", "what follows a short line: not joined"),
            under("l", full),
            under("m", "another key"),
            under("n", full),
            under("", "something new under the same key").left_aligned(),
        ];
        let text: Vec<String> = joined_lines(lines).iter().map(|l| l.to_string()).collect();
        let wanted = [
            format!("  k   {full} {full} next. A short line ends it."),
            "      what follows a short line: not joined".to_string(),
            format!("  l   {full}"),
            "  m   another key".to_string(),
            format!("  n   {full}"),
            "      something new under the same key".to_string(),
        ];
        assert_eq!(text, wanted);
    }
}
