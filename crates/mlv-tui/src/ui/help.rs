//! The Help tab: this session (what is collected, each layer's state, the
//! losses and the messages), how to read the map, then the keys.

use mlv_core::units::format_size_short;
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::Paragraph;

use crate::app::{App, Tab};
use crate::heapview::untraced_program;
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
    let title = if app.replay { "This session (at the end of the recording)" } else { "This session" };
    let mut lines = vec![Line::styled(title.to_string(), Style::new().fg(Color::White).bold())];
    let method = match ledger.method() {
        Some((since, m)) if m != app.target.events && !app.target.events.is_empty() => {
            format!("{m} (since {}; at the start: {})", rel(since), app.target.events)
        }
        Some((_, m)) => m.to_string(),
        None if app.target.events.is_empty() => "unknown".to_string(),
        None => app.target.events.clone(),
    };
    lines.push(field("data from", method));
    if !app.target.residency.is_empty() {
        let pages = match app.target.residency.as_str() {
            // The names of the two methods say little alone.
            "PAGEMAP_SCAN" => "read with PAGEMAP_SCAN",
            "pagemap read (slow fallback)" => "read from the pagemap file, which is slower than PAGEMAP_SCAN",
            other => other,
        };
        lines.push(field("pages in RAM", pages.to_string()));
    }
    let heap = app.view().heap();
    lines.push(field(
        "allocations",
        // A heap walk alone also gives the heap a time.
        match (heap.since_ns.filter(|_| heap.is_traced()), untraced_program(app.view())) {
            (_, Some((at, name))) => {
                format!("not traced since the program executed {name} at {} (see the messages below)", rel(*at))
            }
            (Some(since), None) => format!("traced since {}", rel(since)),
            (None, None) if ledger.notes().is_empty() => {
                "not traced. memlive can trace them only if it starts the program, or as root".to_string()
            }
            (None, None) => "not traced (see the messages below)".to_string(),
        },
    ));
    if app.view().is_traced() && app.view().syncs() > 0 {
        lines.push(field(
            "drift",
            format!(
                "{}. Every two seconds, memlive compares its map with /proc. The drift is how many bytes it had to \
                 correct so far. It stays at 0 unless memlive missed a change",
                format_size_short(app.view().drift_bytes())
            ),
        ));
    }
    let skip = app.view().site_rule().added();
    if !skip.is_empty() {
        let names: Vec<String> = skip.iter().map(|p| format!("{p}…")).collect();
        lines.push(field(
            "sites",
            format!("the first caller that is not part of malloc or of {} (--site-skip)", names.join(", ")),
        ));
    }
    let mut states: Vec<String> = Vec::new();
    if let Some(gap) = ledger.in_gap() {
        let from = rel(gap.from_ns);
        states.push(format!("INCOMPLETE since {from}: events are missing"));
    }
    for (layer, st) in ledger.layers() {
        states.push(match (st.stopped, st.degraded_since, st.healed) {
            (Some((at, by)), _, _) => format!("{}: stopped at {} ({} failed)", layer.name(), rel(at), by.describe()),
            (None, Some(since), _) => {
                format!("{}: DEGRADED since {}, {} lost", layer.name(), rel(since), ledger.lost_since(layer))
            }
            (None, None, Some((at, _))) => format!("{}: recovered at {}", layer.name(), rel(at)),
            (None, None, None) => format!("{}: complete", layer.name()),
        });
    }
    if !states.is_empty() {
        lines.push(field("affected", states.join(" · ")));
    }
    let lost = ledger.told();
    let missing = missing_events(ledger).map(|events| format!("{events} missing, because the recording is damaged"));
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
        lines.push(field("", format!("and {more} more (the last one at {})", rel(last))));
    }
    lines.push(Line::raw(""));
    lines
}

/// The widest that help is written: a longer line is hard to read.
const WIDEST: usize = 118;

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
    // More about the key above.
    let also = |what: &str| key("", what);
    let text = |what: &str| Line::from(vec![Span::raw("  "), Span::raw(what.to_string())]);
    let channel = |name: &str, what: &str| {
        Line::from(vec![
            Span::styled(format!("    {name:<7}"), Style::new().fg(Color::Cyan)),
            Span::raw(what.to_string()),
        ])
    };
    // Every tab with its number, as the tab line shows them.
    let tabs: Vec<String> = Tab::ALL.iter().enumerate().map(|(i, t)| format!("{} {}", i + 1, t.title())).collect();
    let tabs = format!("Switch tabs: {}.", tabs.join(", "));
    let mut lines = vec![
        section("Reading the map"),
        text(
            "Each row of the map starts at the address on the left. Each cell stands for a small piece of memory; the \
             map's title says how big. Long stretches with nothing to show are folded into one ┄ line: unmapped \
             memory, reserved memory, and memory that belongs to memlive. A cell tells you three things:",
        ),
        channel(
            "color",
            "What kind of memory it is. Press c to color the map by something else, such as permissions, file or \
             allocation site.",
        ),
        channel(
            "shade",
            "How much of it is in RAM. Full color: all of it. Darker: a part of it. Darkest: nothing. Pages that were \
             swapped out, and the zero page, don't count as in RAM. Color the map by page state to tell them apart.",
        ),
        channel(
            "bar",
            "How much of it is mapped: █ all ▆ ¾ ▄ ½ ▂ less. In the heap, the bar shows how much of it is in live \
             blocks, if memlive traces allocations. That includes the few bytes that malloc adds to each block.",
        ),
        text(
            "The legend explains every color on the screen and highlights the one under the cursor. The line 'looks' \
             in the inspector describes the cell under the cursor in words.",
        ),
        text(
            "?? means that memlive has not scanned these pages yet. ╱╱ is heap memory from before tracing started: \
             memlive does not know what is in it.",
        ),
        text(
            "When you color by site, thread, arena, age or size, only live blocks have a color. Gray memory has no \
             live blocks. Magenta is bloat: memory that was freed but is still in RAM. Red is always the cursor.",
        ),
        text(
            "The hex view only reads pages that are in RAM, because reading any other page would load it into RAM. \
             memlive never records the contents of memory, unless you press X.",
        ),
        Line::raw(""),
        section("Map"),
        key("h j k l / arrows", "Move the cursor by one cell or row."),
        key("Shift+arrows, H J K L", "Move by 8 cells or rows."),
        key("PgUp PgDn Home End", "Move by a page, or to the first or last row."),
        key(
            "+  Enter",
            "Zoom in ×4 at the cursor. On the way, zooming stops at 2 MiB per cell (a huge page), at 4 KiB (a page) \
             and at 16 B. malloc places blocks at multiples of 16 bytes, so a cell of 16 B holds one block at most.",
        ),
        key("-", "Zoom out ×4, with the same stops."),
        key("Backspace", "Go back to the previous zoom level."),
        key(
            "z",
            "Choose where the cursor goes when you zoom in: to the first data in the cell (a live block in the heap, \
             mapped memory elsewhere), to the first mapped byte, or nowhere. The header shows the last two. After \
             you go to an address with g, zooming in always goes to that address.",
        ),
        key("0", "Fit the whole address space on the screen, with cells of at least 4 KiB."),
        key("Z", "Fit the mapping under the cursor to the screen, or the selection (v)."),
        key("= <size>", "Set the size of a cell: a power of two from 1 byte to 64G, for example 16, 4K or 2M."),
        key("*  _", "Make the cells larger or smaller on the screen. Each stands for as much memory as before."),
        key("[  ]", "Go to the previous or next mapping."),
        key(
            "g <addr|name>",
            "Go to a hex address, to a mapping, or to a function or variable of the program, for example main, malloc \
             or Cache::grow. If several match, n and N go through them. memlive reads the names from the program's \
             files on disk.",
        ),
        key(
            "c  C",
            "Color the map by something else; C goes the other way. You can choose between kind, permissions, \
             mapped file, page state, recent writes, recent accesses, sharing, site, thread, arena, block age and block size.",
        ),
        also(
            "Site: the code that allocated each heap block. Memory outside the heap is colored by the code that \
             mapped it (with mmap, mremap, brk or shmat), if memlive saw that call. The inspector and the Mappings \
             tab show this code as \"made by\", and the Events tab shows it behind ←.",
        ),
        also(
            "Block age and block size: a cell has the color of its largest block, from orange (new, or small) to blue \
             (old, or large). The steps are 1 second, 10 seconds and 1 minute, and 64 B, 1 KiB and 128 KiB.",
        ),
        also(
            "Recent writes: memlive resets the program's soft-dirty bits every second to see which pages are written \
             to. This costs the program one page fault for each page that it writes to in that second, about 1% of a \
             core for a busy C++ program.",
        ),
        also(
            "Recent accesses (needs root): every second, memlive marks the pages in view as idle and then checks \
             which of them were used. It cannot track pages that are shared with other processes or not in RAM. This \
             costs memlive about 1 µs for each page.",
        ),
        also(
            "Sharing: shows which pages are shared with other mappings. After a fork, a process shares its pages \
             with its child until one of them writes to a page and gets a copy. As root, memlive also knows how many \
             mappings share a page.",
        ),
        key("o", "Turn shades on or off. The darker a cell, the less of it is in RAM."),
        key(
            "f",
            "Turn bars on or off. The height of a bar shows how much of the cell is mapped (in the heap: how much of \
             it is in live blocks).",
        ),
        key("b", "Turn the outlines of mappings on or off. At 16 B per cell or less, blocks are outlined too."),
        key(
            "F",
            "Turn flashes on or off. Cells that changed in the last second are brighter, and ▏▕ (or an empty frame) \
             marks memory that was just freed.",
        ),
        key("D", "Dense mode: four times as many cells, but with colors only."),
        key("u", "True scale: draw unmapped and reserved memory at its real size, instead of folding it into ┄ lines."),
        key("#", "Hilbert layout: arrange the cells in tiles of 8×8, so that nearby addresses stay close together."),
        key(
            "e",
            "Open the full inspector. It shows whole call stacks, and more of the blocks and mappings in the cell. \
             j k scroll it, h l go to the previous and next cell, and i goes to the next block. e or Esc closes it. On \
             a screen with fewer than 90 columns, two lines under the map replace the inspector beside it.",
        ),
        key(
            "x",
            "Open the hex view, which shows the contents of memory at the cursor. This needs root, or a program that \
             you started with `memlive run`.",
        ),
        key(
            "X",
            "Save the contents of memory to the recording, at a new mark. memlive saves the selection (v), or the \
             lines in the hex view, or the cell under the cursor. It stops the program for a moment while it makes \
             the copy, and leaves out pages that are not in RAM. The limit is 64 MiB. To see the contents later, \
             press x in a replay or while paused. Be careful: they can include passwords and keys.",
        ),
        key(
            "r",
            "Show the RAM of the whole computer (needs root). Every cell is a piece of it, and the program's memory has \
             the colors of the map. The bar shows how much of a cell the program has. Behind it, a darker color says \
             what the rest is used for: files, other programs, the kernel, or nothing. The legend adds up all of the RAM.",
        ),
        also(
            "• marks the pages of the cell that the cursor was on, and × marks RAM that is broken. You can move and zoom \
             as on the map, down to a single page per cell. Enter then shows this page on the map. On a small terminal, \
             e shows the whole legend. r or Esc closes the view. In a virtual machine, you see the RAM that the machine \
             was given.",
        ),
        Line::raw(""),
        section("Heap (memlive traces allocations if it started the program, or as root)"),
        key(
            "{  }",
            "Go to the previous or next traced block. If a cell holds several blocks, this goes through each of them \
             (in cells of 64 KiB or less).",
        ),
        key(
            "i  I",
            "Go to the next or previous block in the cell under the cursor. The inspector shows the call stack that \
             allocated it, with the innermost function first. \"cut at N\" means that the stack is deeper than the N \
             frames that memlive keeps: 16 by default, up to 64 with --frames.",
        ),
        key(
            "v",
            "Select a range of memory: press v, then move the cursor to the other end. The inspector adds up what is \
             in the range. Z fits it to the screen, B shows its history and p finds pointers into it. v or Esc ends \
             the selection.",
        ),
        key(
            "s",
            "Solo: show only the blocks of one site, the one with the most memory in the cell under the cursor. If you \
             color the map by thread, show only the blocks of that thread. Bars then show how much of a cell these \
             blocks take. Press s again to end it.",
        ),
        key(
            "W",
            "Walk the heap: read malloc's own records to find every block, also those from before tracing started, \
             and to see where free memory is kept. The program is stopped for 1 second at most, or 100 ms when \
             memlive attaches. If the heap is too large for that, memlive leaves a part of it out and tells you which.",
        ),
        key(
            "A",
            "Walk the whole heap, no matter how long the program is stopped. The status line shows how long it took.",
        ),
        key(
            "B",
            "Show the history of the memory under the cursor: every recorded event that changed it. The list opens in \
             the Events tab. Press Enter there to go to the moment of an event.",
        ),
        key(
            "p",
            "Find out what points here: search the program's memory and registers for pointers to the block under the \
             cursor.",
        ),
        key(
            "R",
            "See what keeps the program's memory alive: its variables by name, and the stacks of its threads. The \
             list also has the blocks that leaked, because nothing points to them any more. A number that looks like \
             an address counts as a pointer, so a few leaks can stay hidden.",
        ),
        also(
            "\"keeps alive\" is all that the program can reach from a variable, and \"only it\" is the part that \
             nothing else leads to. Press Enter to go to the variable, or to list the blocks that leaked. Press s to \
             show only the blocks of a row on the map. After the scan, the inspector says of each block what keeps it \
             alive.",
        ),
    ];
    // The program of a core file has ended already.
    if app.core.is_none() {
        lines.push(also(
            "memlive also looks for leaks when the program exits, unless you use --no-leak-scan. The Sites tab then \
             shows how much each site leaked, and memlive prints a report after you quit.",
        ));
        lines.push(also(
            "p and R stop the program for 1 second at most. They only read memory that is in RAM. If some memory is \
             swapped out, a line above or below the list says how much.",
        ));
    }
    lines.extend([
        key(
            "E",
            "Go to the latest bad free (a double free, or a free of an address that is not a block), with the call \
             stacks of both frees. This works for programs that memlive started, as long as no events were lost.",
        ),
        key(
            "/  n  N",
            "Search for blocks by size (size 1K-4K, >1M), by thread (tid N), or by the name of a site, pool or \
             mapping. n and N go to the next and previous match.",
        ),
        key(
            "/ for contents",
            "Search the contents of memory for a text (\"text\"), for bytes (x:de ad be ef) or for a number (=42 =-1 \
             =0x7f00 =2.5). A whole number matches aligned words of 4 and 8 bytes, a number with a point matches a \
             float or a double. The status line says which block or mapping holds the match. A • marks its cell on \
             the map, and the hex view shows it in black on gray. Esc stops the search; press it again to remove the \
             marks.",
        ),
        also(
            "memlive only searches memory that is in RAM. The program keeps running, so memlive can miss data that it \
             moves in the meantime. In the past, memlive searches the contents that were saved with X.",
        ),
        key(
            "M",
            "Show the minimap, a small map of the whole address space, under the inspector. Bright parts are in RAM. \
             Terminals that can show images (kitty, sixel) get a picture, all others get dots.",
        ),
        key(
            "d",
            "Set a baseline. Memory that has grown since then turns green, memory that has shrunk turns orange. Press \
             d again to end it.",
        ),
        key(
            "Sites tab: s, Enter",
            "s sorts by live bytes, blocks, allocations, temporary allocations, growth or growth rate. Enter shows \
             the site on the map. ↗ marks a site whose memory keeps growing, which can be a leak.",
        ),
        also(
            "\"temp\" is how many of the allocations were temporary: the thread freed the block again before it \
             allocated another one. Reusing one block instead can make the program faster.",
        ),
        key(
            "Sites tab: l  h",
            "Open a site to see its call paths (who called it, starting with the innermost function), or close it. \
             \"cut\" means that memlive did not keep the callers further up.",
        ),
        key(
            "Sites tab: L",
            "Split the sites by line, so that every line that allocates is a site of its own. This needs a program \
             with debug information (-g). Press L again to join them. Growth is always shown per function.",
        ),
        key(
            "Threads tab",
            "\"x-free\" is how many of a thread's blocks another thread freed. \"sp depth\" is how much of its stack \
             a thread uses now, and \"deepest\" is the most that memlive has seen.",
        ),
        key(
            "names",
            "If you see an address instead of a function's name, the names were stripped from that file. \
             `memlive doctor PID` lists such files, and --debuginfod downloads the names.",
        ),
        key(
            "Stats tab",
            "Shows the memory of each arena: live, overhead (what malloc adds to the blocks), free, in RAM, bloat \
             (free but still in RAM), fragmentation, and trim, which is how much malloc_trim(0) would have given \
             back at the latest heap walk (W). The lines above the table show what memlive itself costs: its CPU \
             time, its memory and its rewind buffer.",
        ),
        key(
            "Malloc tab: ↑ ↓",
            "Shows how malloc works inside, from the latest heap walk (W): its thresholds, the memory and the free \
             lists (bins) of each arena, the cache of each thread, and what malloc_trim(0) would give back. ↑ ↓ choose \
             an arena.",
        ),
        Line::raw(""),
        section("Time (memlive records a rewind buffer as it runs; `memlive replay FILE` opens a recording)"),
        key("space", "Pause, to look at the past. Press it again to play from there."),
        key(",  .", "Step back or forward to the last or next thing that the program did, and say what it was."),
        key("<  >", "Step back or forward by one second."),
        key("(  )", "Play at half or double the speed."),
        key("^  $", "Go to the start of the recording, or to its end. In a live session, $ returns to live."),
        key(
            "m  '",
            "Set a mark, or jump to the next one. The program can set marks too. Every exec gets one, and so does the \
             end of the program.",
        ),
        key(
            "T",
            "While paused, stop the timeline from growing, and stop counting how far you are behind live. memlive \
             keeps recording. Press T again to let it grow.",
        ),
        key("t", "Open the timeline in full screen, with a larger graph for each curve and the names of the marks:"),
        key("  h l  H L  Home End", "Move the cursor by one column, by eight columns, or to an end."),
        key("  + -  0", "Zoom in or out at the cursor, down to 100 ms, or show the whole session."),
        key("  '  \"", "Go to the next or previous mark."),
        key("  Enter", "Go to the moment under the cursor. This pauses a live session."),
        key("  a", "Scale each curve from zero, or from its lowest value in view. t or Esc closes the timeline."),
        key("w", "Watch the cell under the cursor: playback stops when it changes."),
        also(
            "The rewind buffer takes 1 GiB at most. It also takes no more than half of the free disk space or, if it \
             is kept in RAM, an eighth of the available memory. With -f, all processes share this limit. When the \
             buffer is full, its oldest part is dropped. The title of the timeline says where it starts.",
        ),
        key(
            "Ctrl+S",
            "Save the rewind buffer as a recording, to replay it later. memlive asks for a file name, and the session \
             goes on while it saves. With --record, this saves a copy of the recording so far.",
        ),
        Line::raw(""),
        section("Hex view"),
        key("h j k l / arrows", "Move by one byte or line."),
        key("Shift+arrows, H J K L", "Move by 8 bytes or 8 lines."),
        key(
            "f  Enter",
            "Follow the pointer under the cursor. Pointers are underlined, in the color of what they point to.",
        ),
        key("Backspace", "Go back to the pointer that you followed."),
        key("g <addr|name>", "Go to an address, a function or a variable."),
        key("/  n  N", "Search for contents (\"text\", x:de ad, =42) or for a block. Matches are black on gray."),
        key(
            "B  p  w",
            "Show the history of the block under the cursor, find what points into it, or watch it. If there is no \
             block, they act on the line.",
        ),
        key("X", "Save the contents on the screen to the recording, at a new mark (see X above)."),
        key("x  Esc", "Close the hex view."),
        also(
            "Behind each byte is the color of its block, as on the map (c). The headers that glibc writes between the \
             blocks are dimmed.",
        ),
        also(
            "The inspector shows the bytes at the cursor as whole numbers of 1 to 8 bytes, as a double and as text. If \
             they are a pointer, it names the block that the pointer points to.",
        ),
        also(
            "In the past, the hex view shows the latest contents that were saved with X. Its title says when they \
             were saved.",
        ),
        Line::raw(""),
        section("Mappings, Threads, Events and Help"),
        key("j k PgUp PgDn Home End", "Move or scroll."),
        key(
            "B  p  w  X",
            "Do what they do on the map, for the selected row: a mapping, the stack of a thread, an arena, a result of \
             a scan, or the block of a site that has only one.",
        ),
        also("If some columns don't fit on the screen, the border below the table shows them for the selected row."),
        key(
            "f (Events)",
            "Show only some events. Type one or more kinds (map unmap prot remap discard thread stack process mark \
             lost alloc free realloc pool walk contents; vm, heap), a thread (t TID), a range (0xA-0xB, 0xA+16K), or \
             cell for the memory under the cursor. Esc removes the filter. The list only holds changes to mappings \
             and threads. To see the allocations in a range as well, press B.",
        ),
        key("s (Mappings)", "Sort by address, size, RSS or swap."),
        key("Enter (Mappings)", "Show the selected mapping on the map."),
        Line::raw(""),
        section("Processes (start memlive with -f to follow child processes)"),
        key(
            "P",
            "Switch to the next process, at the same moment. The top line lists all processes: ● live, ❚❚ in the past, \
             ■ already exited, ○ not started yet.",
        ),
        also(
            "All processes share one clock, which starts with the first process. When you pause, play or move in \
             time, you do it for all of them.",
        ),
        also(
            "Each child has its own rewind buffer. A forked child opens with the same view as its parent, so that you \
             can compare the two. `memlive replay A.mlvr B.mlvr` shows several recordings in the same way.",
        ),
        Line::raw(""),
        section("Mouse"),
        key("click", "A tab, or a process in the top line: show it."),
        also("The map, the minimap, or a byte in the hex view: move the cursor there."),
        also("A row in a list: select it. The title of a column: sort by it."),
        also("A site or thread in the legend: solo it. The ▸ next to a site: show its call paths."),
        also(
            "A key on the last line, on the border of the timeline or in a hint of the demo: press it. Only q on the \
             last line does nothing.",
        ),
        also("The timeline: go to that moment or mark. The right end is the present, or the end of the program."),
        key("double click", "The same as Enter at that place."),
        key("drag", "On the map: select a range, as with v. On a timeline: move through time."),
        key("wheel", "On the map: zoom in or out under the pointer. In a list: scroll."),
        also("In the full-screen timeline: zoom in or out under the pointer."),
        key(
            "Shift+wheel",
            "Scroll by a page, on the map too. In the full-screen timeline: move through time. If your terminal uses \
             Shift for itself, use Alt.",
        ),
        also(
            "In most terminals, hold Shift to select text. MEMLIVE_NO_MOUSE=1 turns the mouse off in memlive. In \
             tmux, the mouse only works with `mouse on`.",
        ),
        Line::raw(""),
        section("Everywhere"),
        key("1-8, Tab, Shift+Tab", &tabs),
        key("?", "Show this help. Press ? or Esc to go back."),
        key("space", "Pause the display. memlive keeps collecting data."),
        key(
            "S",
            "Save the screen as a picture (.svg or .html), which any browser can open. Contents that were saved with X \
             are left out.",
        ),
        key(
            "y",
            "Copy something: an address, a block, a call stack, or a gdb command that stops when the block changes. \
             memlive asks which one you want.",
        ),
        also(
            "The text goes to the clipboard of your terminal (OSC 52). If you can't paste it, the terminal may need a \
             setting that allows this. tmux needs `set -s set-clipboard on` if it is older than 3.2 or if memlive runs \
             over ssh.",
        ),
        key("Ctrl+L", "Draw the whole screen again, for example after another program wrote on it."),
        key("Ctrl+U, Ctrl+W", "In a prompt: delete everything, or the last word."),
        key("Esc", "Cancel a prompt, stop a search, or clear the message."),
        key(
            "q, Ctrl+C",
            "Quit. If memlive started the program, the program ends too, but not the processes that it started. In a \
             prompt, Ctrl+C only cancels the prompt.",
        ),
        key("; :", "In the demo: go to the next step, or back to the previous one."),
    ]);
    let width = usize::from(area.width.saturating_sub(2)).min(WIDEST);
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
