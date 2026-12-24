//! The Help tab: its texts, as one reads them from its top, and how it is drawn.
//! They say what is collected in this session, with each layer's state, the losses
//! and the messages; how to read the map; and what the keys do.
//!
//! A new line is one call of [`key`] at its place in [`pieces`], with its keys and
//! its text. `on` says where the keys work, if that is not what the title says, and
//! `words` has other words that a search finds it by.

use mlv_core::units::{counted, format_size_short};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

use crate::app::{App, Tab};
use crate::heapview::untraced_program;
use crate::help::{Help, HelpLine, Kind, Nth, On, Piece, Where, also, channel, field, key, marks, section, text};
use crate::spots::Spot;
use crate::ui::fit::{flowed, wrapped};
use crate::ui::{corefile, hit_style, python, session, table_block};

/// What the lines about the session's messages are called.
pub(crate) const MESSAGES: &str = "messages";
/// What else one looks for them by. The header counts them behind this sign.
pub(super) const WARNINGS: &str = "⚠ warnings errors problems wrong";

const MAP: On = On::Only(&[Where::Map]);
const HEX: On = On::Only(&[Where::Hex]);
const MAP_AND_HEX: On = On::Only(&[Where::Map, Where::Hex]);
/// The keys that work on every tab, most of which the full-screen timeline and the
/// RAM of the computer leave out.
const TABS: On = On::Except(&[Where::Timeline, Where::Ram]);
/// What the RAM of the computer leaves out: it is known only as it is now.
const NOT_IN_RAM: On = On::Except(&[Where::Ram]);
const EVERYWHERE: On = On::Except(&[]);
/// Those that act on the memory at the cursor, or in the selected row.
const MEMORY: On = On::Except(&[Where::Timeline, Where::Ram, Where::Help]);
/// `w` does so too, and in the timeline it ends what it began.
const WATCHED: On = On::Except(&[Where::Ram, Where::Help]);
/// The views with rows to choose, or to scroll.
const LISTS: On = On::Only(&[
    Where::Mappings,
    Where::Sites,
    Where::Threads,
    Where::CoreThreads,
    Where::Events,
    Where::Keepers,
    Where::Found,
    Where::History,
    Where::Heap,
]);

/// Help's first section: what is wrong; how each layer is collected, or why it is
/// not; and what [`session`] adds. Live, the present's; in a replay, the
/// recording's as of its end.
fn session_lines(app: &App) -> Vec<Piece> {
    let ledger = app.session_ledger();
    let rel = |ts: u64| format!("+{:.1}s", app.timeline.rel(ts));
    let title = if app.replay { "This session (at the end of the recording)" } else { "This session" };
    let mut lines = vec![section(title)];
    let mut collected = Vec::new();
    // The session's own words add to the method that it was recorded, or how it gets
    // here from `memlive serve`.
    let at_first = app.target.events.as_str();
    let method = match ledger.method() {
        Some((since, m)) if !at_first.is_empty() && !at_first.contains(m) => {
            format!("{m} (since {}; at the start: {at_first})", rel(since))
        }
        _ if !at_first.is_empty() => at_first.to_string(),
        Some((_, m)) => m.to_string(),
        None => "unknown".to_string(),
    };
    collected.push(field("data from", method));
    if !app.target.residency.is_empty() {
        let pages = match app.target.residency.as_str() {
            // The names of the two methods say little alone.
            "PAGEMAP_SCAN" => "read with PAGEMAP_SCAN",
            "pagemap read (slow fallback)" => "read from the pagemap file, which is slower than PAGEMAP_SCAN",
            other => other,
        };
        collected.push(field("pages in RAM", pages.to_string()));
    }
    let heap = app.view().heap();
    // Where memlive could trace them and names no reason, it was told not to.
    let could = app.target.launched || app.view().is_traced();
    collected.push(field(
        "allocations",
        // A heap walk alone also gives the heap a time.
        match (heap.since_ns.filter(|_| heap.is_traced()), untraced_program(app.view())) {
            (_, Some((at, name))) => {
                format!("not traced since the program executed {name} at {} (see the messages above)", rel(*at))
            }
            (Some(since), None) => match heap.omitted() {
                Some(left_out) => format!("traced since {}, but not all of them: {left_out}", rel(since)),
                None => format!("traced since {}", rel(since)),
            },
            (None, None) if ledger.why_untraced().is_some() => "not traced (see the messages above)".to_string(),
            (None, None) if could => "not traced, because memlive was started with --alloc off".to_string(),
            (None, None) => "not traced. memlive can trace them only if it starts the program, or as root".to_string(),
        },
    ));
    if app.view().is_traced() && app.view().syncs() > 0 {
        collected.push(field(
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
        collected.push(field(
            "sites",
            format!("the first caller that is not part of malloc or of {} (--site-skip)", names.join(", ")),
        ));
    }
    collected.extend(python::facts(app.view()));
    lines.extend(session::lines(app, collected));
    lines
}

/// The rest of the help: how to read the map, then the keys.
fn pieces(app: &App) -> Vec<Piece> {
    // Every tab with its number, as the tab line shows them.
    let tabs: Vec<String> = Tab::ALL.iter().enumerate().map(|(i, t)| format!("{} {}", i + 1, t.title())).collect();
    let tabs = format!("Switch tabs: {}.", tabs.join(", "));
    let mut lines = vec![
        section("Reading the map"),
        text(
            "Each row of the map starts at the address on the left. Each cell stands for a small piece of memory; the \
             map's title says how big. Long stretches with nothing to show are folded into one ┄ line: unmapped \
             memory, reserved memory, and memory that belongs to memlive. A cell tells you three things:",
        )
        .words("squares blocks how to read what do I see start here"),
        channel(
            "color",
            "What kind of memory it is. Press c to color the map by something else, such as permissions, file or \
             allocation site.",
        )
        .words("colour hue"),
        channel(
            "shade",
            "How much of it is in RAM. Full color: all of it. Darker: a part of it. Darkest: nothing. Pages that were \
             swapped out, and the zero page, don't count as in RAM. Color the map by page state to tell them apart.",
        )
        .words("dark bright resident"),
        channel(
            "bar",
            "How much of it is mapped: █ all ▆ ¾ ▄ ½ ▂ less. In the heap, the bar shows how much of it is in live \
             blocks, if memlive traces allocations. That includes the few bytes that malloc adds to each block.",
        )
        .words("height full half"),
        text(
            "The legend explains every color on the screen and highlights the one under the cursor. The line 'looks' \
             in the inspector describes the cell under the cursor in words.",
        )
        .words("meaning of a color"),
        text(
            "?? means that memlive has not scanned these pages yet. ╱╱ is heap memory that may be in use. memlive \
             does not know: the memory is from before tracing started, or some blocks are left out (--min-alloc).",
        )
        .words("question marks slashes unknown"),
        text(
            "When you color by site, thread, arena, age or size, only live blocks have a color. Gray memory has no \
             live blocks. Magenta is bloat: memory that was freed but is still in RAM. Red is always the cursor.",
        )
        .words("grey pink purple"),
        text("Three figures say how much memory the program uses. Other programs, such as top, show them too:")
            .words("header line at the top size"),
        channel("RSS", "The memory that the program has in RAM now, with all the memory that it shares with others.")
            .words("resident set size usage used"),
        channel("PSS", "The same, but of the memory that it shares with other programs only its own share.")
            .words("proportional set size"),
        channel("VSZ", "All its mapped memory, in RAM or not. Most programs never use a large part of it.")
            .words("virtual size vsize"),
        text(
            "The hex view only reads pages that are in RAM, because reading any other page would load it into RAM. \
             memlive never records the contents of memory, unless you press X.",
        )
        .words("safe harmless privacy passwords secret"),
        section("Map").on(MAP),
        key("h j k l / arrows", "Move the cursor by one cell or row.").moves().words("go left right up down"),
        key("Shift+arrows, H J K L", "Move by 8 cells or rows.").moves().words("faster"),
        key("PgUp PgDn Home End", "Move by a page, or to the first or last row.")
            .moves()
            .words("scroll beginning top bottom"),
        key(
            "+  Enter",
            "Zoom in ×4 at the cursor. On the way, zooming stops at 2 MiB per cell (a huge page), at 4 KiB (a page) \
             and at 16 B. malloc places blocks at multiples of 16 bytes, so a cell of 16 B holds one block at most.",
        )
        .words("closer bigger larger magnify detail"),
        key("-", "Zoom out ×4, with the same stops.").words("farther smaller wider"),
        key("Backspace", "Go back to the previous zoom level.").words("undo"),
        key(
            "z",
            "Choose where the cursor goes when you zoom in: to the first data in the cell (a live block in the heap, \
             mapped memory elsewhere), to the first mapped byte, or nowhere. The header shows the last two. After \
             you go to an address with g, zooming in always goes to that address.",
        )
        .words("landing"),
        key("0", "Fit the whole address space on the screen, with cells of at least 4 KiB.")
            .words("everything all overview reset"),
        key("Z", "Fit the mapping under the cursor to the screen, or the selection (v).").words("fill region"),
        key("= <size>", "Set the size of a cell: a power of two from 1 byte to 64G, for example 16, 4K or 2M.")
            .on(TABS)
            .words("granularity scale zoom square"),
        key("*  _", "Make the cells larger or smaller on the screen. Each stands for as much memory as before.")
            .words("bigger squares zoom magnify hard to see eyes"),
        key("[  ]", "Go to the previous or next mapping.").on(MAP_AND_HEX).words("region segment library"),
        key(
            "g <addr|name>",
            "Go to a hex address, to a mapping, or to a function or variable of the program, for example main, malloc \
             or Cache::grow. If several match, n and N go through them. memlive reads the names from the program's \
             files on disk.",
        )
        .on(TABS)
        .words("jump find symbol"),
        key(
            "c  C",
            "Color the map by something else; C goes the other way. You can choose between kind, permissions, \
             mapped file, page state, recent writes, recent accesses (as root), sharing, site, thread, arena, block \
             age and block size.",
        )
        .on(TABS)
        .words("colour paint mode heat"),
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
        key("o", "Turn shades on or off. The darker a cell, the less of it is in RAM.").words("dark bright resident"),
        key(
            "f",
            "Turn bars on or off. The height of a bar shows how much of the cell is mapped (in the heap: how much of \
             it is in live blocks).",
        )
        .words("fill level"),
        key("b", "Turn the outlines of mappings on or off. At 16 B per cell or less, blocks are outlined too.")
            .words("borders frames edges"),
        key(
            "F",
            "Turn flashes on or off. Cells that changed in the last second are brighter, and ▏▕ (or an empty frame) \
             marks memory that was just freed.",
        )
        .words("blink highlight"),
        key("D", "Dense mode: four times as many cells, but with colors only.").words("small tiny"),
        key("u", "True scale: draw unmapped and reserved memory at its real size, instead of folding it into ┄ lines.")
            .words("gaps holes empty unfold"),
        key(
            "U",
            "Show only the memory that is in RAM, by what it is used for and without the gaps between. U again shows \
             the whole address space.",
        )
        .words("resident present compact packed physical holes"),
        key("#", "Hilbert layout: arrange the cells in tiles of 8×8, so that nearby addresses stay close together.")
            .words("curve"),
        key(
            "e",
            "Open the full inspector. It shows whole call stacks, and more of the blocks and mappings in the cell. \
             j k scroll it, h l go to the previous and next cell, and i goes to the next block. e or Esc closes it. On \
             a screen with fewer than 90 columns, two lines under the map replace the inspector beside it.",
        )
        .on(On::Only(&[Where::Map, Where::Hex, Where::Inspector]))
        .words("details more information panel"),
        key(
            "x",
            "Open the hex view, which shows the contents of memory at the cursor. This needs root, or a program that \
             you started with `memlive run`.",
        )
        .words("bytes hexdump dump raw values"),
        key(
            "X",
            "Save the contents of memory to the recording, at a new mark. memlive saves the selection (v), or the \
             lines in the hex view, or the cell under the cursor. It stops the program for a moment while it makes \
             the copy, and leaves out pages that are not in RAM. The limit is 64 MiB. To see the contents later, \
             press x in a replay or while paused. Be careful: they can include passwords and keys.",
        )
        .on(MEMORY)
        .words("dump capture keep store snapshot bytes"),
        key(
            "r",
            "Show the RAM of the whole computer (needs root). Every cell is a piece of it, and the program's memory has \
             the colors of the map. The bar shows how much of a cell the program has. Behind it, a darker color says \
             what the rest is used for: files, other programs, the kernel, or nothing. The legend adds up all of the RAM.",
        )
        .on(On::Except(&[Where::Timeline, Where::Ram, Where::CoreThreads]))
        .words("physical memory machine system frames swap"),
        also(
            "• marks the pages of the cell that the cursor was on, and × marks RAM that is broken. In a virtual \
             machine, you see the RAM that the machine was given.",
        ),
        section("Heap (memlive traces allocations if it started the program, or as root)").on(TABS),
        key(
            "{  }",
            "Go to the previous or next traced block. If a cell holds several blocks, this goes through each of them \
             (in cells of 64 KiB or less).",
        )
        .on(MAP_AND_HEX)
        .words("allocation malloc"),
        key(
            "i  I",
            "Go to the next or previous block in the cell under the cursor. The inspector shows the call stack that \
             allocated it, with the innermost function first. \"cut at N\" means that there are more callers than \
             these N. memlive keeps 16 by default, up to 64 with --frames or in a Python program, and fewer where it \
             cannot find the next one.",
        )
        .on(MAP)
        .words("allocation malloc who allocated backtrace trace"),
        key(
            "v",
            "Select a range of memory: press v, then move the cursor to the other end. The inspector adds up what is \
             in the range. Z fits it to the screen, B shows its history and p finds pointers into it. v or Esc ends \
             the selection.",
        )
        .on(MAP)
        .words("mark sum total region"),
        key(
            "s",
            "Solo: show only the blocks of one site, the one with the most memory in the cell under the cursor. If you \
             color the map by thread, show only the blocks of that thread. Bars then show how much of a cell these \
             blocks take. Press s again to end it.",
        )
        .on(MAP)
        .words("filter isolate one function hide"),
        key(
            "W",
            "Walk the heap: read malloc's own records to find every block, also those from before tracing started, \
             and to see where free memory is kept. The program is stopped for 1 second at most, or 100 ms when \
             memlive attaches. If the heap is too large for that, memlive leaves a part of it out and tells you which.",
        )
        .words("refresh update fragmentation"),
        key(
            "A",
            "Walk the whole heap, no matter how long the program is stopped. The status line shows how long it took.",
        )
        .words("refresh update complete"),
        key(
            "B",
            "Show the history of the memory under the cursor: every recorded event that changed it. The list opens in \
             the Events tab. Press Enter there to go to the moment of an event.",
        )
        .on(MEMORY)
        .words("what happened here past log who freed"),
        key(
            "O",
            "Ripples: the block under the cursor lights up, then the blocks that it points to, then the blocks that \
             those point to, and so on. This shows how a list or a tree lies in memory. Space holds them, . and , go \
             one step on or back, Z fits everything on the screen, and O or Esc ends them.",
        )
        .on(MAP)
        .words("follow pointers list tree graph structure points to"),
        also(
            "The ripples can also start from a selection, from a variable that you went to with g, or from a stack. \
             The program keeps running. If it stores pointers in another form, such as packed pointers or handles, \
             memlive does not see them.",
        ),
        key(
            "p",
            "Find out what points here: search the program's memory and registers for pointers to the block under the \
             cursor.",
        )
        .on(MEMORY)
        .words("references refers who uses"),
        key(
            "R",
            "See what keeps the program's memory alive: its variables by name, and the stacks of its threads. The \
             list also has the blocks that leaked, because nothing points to them any more. A number that looks like \
             an address counts as a pointer, so a few leaks can stay hidden.",
        )
        .words("leak lost growing references retained garbage held"),
        also("After the scan, the inspector says of each block what keeps it alive."),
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
        )
        .words("error crash corruption invalid bug"),
        key(
            "/  n  N",
            "Search for blocks by size (size 1K-4K, >1M), by thread (tid N), or by the name of a site, pool or \
             mapping. n and N go to the next and previous match.",
        )
        .words("find look for"),
        key(
            "/ for contents",
            "Search the contents of memory for a text (\"text\"), for bytes (x:de ad be ef) or for a number (=42 =-1 \
             =0x7f00 =2.5). A whole number matches aligned words of 4 and 8 bytes, a number with a point matches a \
             float or a double. The status line says which block or mapping holds the match. A • marks its cell on \
             the map, and the hex view shows it in black on gray. Esc stops the search; press it again to go back \
             and remove the marks.",
        )
        .words("find look for grep string value password"),
        also(
            "memlive only searches memory that is in RAM. The program keeps running, so memlive can miss data that it \
             moves in the meantime. In the past, memlive searches the contents that were saved with X.",
        ),
        key(
            "M",
            "Show the minimap, a small map of the whole address space, under the inspector. Bright parts are in RAM. \
             Terminals that can show images (kitty, sixel) get a picture, all others get dots.",
        )
        .words("overview"),
        key(
            "d",
            "Set a baseline. Memory that has grown since then turns green, memory that has shrunk turns orange. Press \
             d again to end it.",
        )
        .words("compare difference growth before after since"),
        key(
            "names",
            "The inspector says which function or variable of the program the cursor is on. If you see an address \
             instead of a function's name, the names were stripped from that file. `memlive doctor PID` lists such \
             files, and --debuginfod downloads the names.",
        )
        .words("symbols debug stripped addresses called"),
        section("Time (memlive records a rewind buffer as it runs; `memlive replay FILE` opens a recording)")
            .on(NOT_IN_RAM),
        key("space", "Pause, to look at the past. Press it again to play from there.")
            .words("stop freeze hold resume continue go back in time"),
        key(",  .", "Step back or forward to the last or next thing that the program did, and say what it was.")
            .words("go back in time undo rewind previous event"),
        key("<  >", "Step back or forward by one second.").words("go back in time rewind past earlier later"),
        key("(  )", "Play at half or double the speed.").words("faster slower playback"),
        key("^  $", "Go to the start of the recording, or to its end. In a live session, $ returns to live.")
            .words("go back in time beginning now present"),
        key(
            "m  '",
            "Set a mark, or jump to the next one. The program can set marks too. Every exec gets one, and so does the \
             end of the program.",
        )
        .words("bookmark note label"),
        key(
            "T",
            "While paused, stop the timeline from growing, and stop counting how far you are behind live. memlive \
             keeps recording. Press T again to let it grow.",
        )
        .words("freeze hold still"),
        key("t", "Open the timeline in full screen, with a larger graph for each curve and the names of the marks.")
            .on(EVERYWHERE)
            .words("history curves go back in time"),
        key("w", "Watch the cell under the cursor: playback stops when it changes.")
            .on(WATCHED)
            .words("breakpoint alert notify"),
        also(
            "The rewind buffer takes 1 GiB at most. It also takes no more than half of the free disk space or, if it \
             is kept in RAM, an eighth of the available memory. With -f, all processes share this limit. When the \
             buffer is full, its oldest part is dropped. The title of the timeline says where it starts.",
        ),
        key(
            "Ctrl+S",
            "Save the rewind buffer as a recording, to replay it later. memlive asks for a file name, and the session \
             goes on while it saves. With --record, this saves a copy of the recording so far.",
        )
        .on(EVERYWHERE)
        .words("export record keep file share"),
        section("Full-screen timeline (t)").on(On::Only(&[Where::Timeline])),
        key("h l ← →  H L Home End", "Move the cursor by one column, by eight columns, or to an end.").moves(),
        key("+ =  -  0", "Zoom in or out at the cursor, down to 100 ms, or show the whole session.")
            .words("closer farther"),
        key("'  \"", "Go to the next or previous mark."),
        key("Enter", "Go to the moment under the cursor. This pauses a live session."),
        key("a", "Scale each curve from zero, or from its lowest value in view. t or Esc closes the timeline."),
        section("RAM of the computer (r)").on(On::Only(&[Where::Ram])),
        key("h j k l / arrows", "Move the cursor by one cell or row.").moves(),
        key("Shift+arrows, H J K L", "Move by 8 cells or rows.").moves(),
        key("PgUp PgDn Home End", "Move by a page, or to the first or last row.").moves(),
        key("+ =  Enter", "Zoom in at the cursor, down to one page per cell. Enter then shows this page on the map.")
            .words("closer"),
        key("-  0", "Zoom out, or show all of the RAM again.").words("farther everything overview"),
        key("*  _", "Make the cells larger or smaller on the screen, as on the map."),
        key("e", "Show the whole legend, where there is no room for it under the cells.").words("colors meaning"),
        key("r  Esc", "Close this view."),
        section("Hex view (x)").on(HEX),
        key("h j k l / arrows", "Move by one byte or line.").moves(),
        key("Shift+arrows, H J K L", "Move by 8 bytes or 8 lines.").moves(),
        key("PgUp PgDn", "Move by a page.").moves(),
        key(
            "f  Enter",
            "Follow the pointer under the cursor. Pointers are underlined, in the color of what they point to.",
        )
        .words("dereference jump"),
        key("Backspace", "Go back to the pointer that you followed.").words("undo"),
        key("g <addr|name>", "Go to an address, a function or a variable.").on(TABS),
        key("/  n  N", "Search for contents (\"text\", x:de ad, =42) or for a block. Matches are black on gray.")
            .on(TABS),
        key(
            "B  p  w",
            "Show the history of the block under the cursor, find what points into it, or watch it. If there is no \
             block, they act on the line.",
        )
        .on(MEMORY),
        key("X", "Save the contents on the screen to the recording, at a new mark (see X above).").on(MEMORY),
        key("x  Esc", "Close the hex view. If a list led you to these bytes, Esc goes back to the list."),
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
        section("Mappings tab").on(On::Only(&[Where::Mappings])),
        key("Enter", "Show the selected mapping on the map.").words("find where"),
        key("s", "Sort by address, size, RSS or swap.").words("order largest biggest"),
        section("Sites tab").on(On::Only(&[Where::Sites])),
        key(
            "Enter",
            "Show the site on the map. ↗ marks a site whose memory keeps growing, which can be a leak. After a \
             minute, the list also says how much it grows by per minute.",
        )
        .words("find where fast speed rate"),
        key("s", "Sort by live bytes, blocks, allocations, temporary allocations, growth or growth rate.")
            .words("order most largest biggest leak"),
        also(
            "\"temp\" is how many of the allocations were temporary: the thread freed the block again before it \
             allocated another one. Reusing one block instead can make the program faster.",
        ),
        key(
            "l h  → ←",
            "Open a site to see its call paths (who called it, starting with the innermost function), or close it. \
             \"cut\" means that memlive did not keep the callers further up.",
        )
        .words("callers who called backtrace tree"),
        key(
            "L",
            "Split the sites by line, so that every line that allocates is a site of its own. This needs a program \
             with debug information (-g). Press L again to join them. Growth is always shown per function.",
        )
        .words("source file"),
        section("Threads tab").on(On::Only(&[Where::Threads, Where::CoreThreads])),
        key("Enter", "Show the stack of the selected thread on the map, at the place where the thread is now."),
        text(
            "\"x-free\" is how many of a thread's blocks another thread freed. \"sp depth\" is how much of its stack \
             a thread uses now, and \"deepest\" is the most that memlive has seen.",
        ),
    ]);
    if app.core.is_some() {
        lines.push(
            key(
                "l h  → ←",
                "Go into the call stack of the selected thread, or leave it. There, Enter shows the frame of a \
                 function on the map.",
            )
            .on(On::Only(&[Where::CoreThreads])),
        );
        lines.push(
            key("r", "Switch between the stack and the registers, if there is no room for both.")
                .on(On::Only(&[Where::CoreThreads])),
        );
    }
    lines.extend([
        section("Events tab").on(On::Only(&[Where::Events])),
        key(
            "f",
            "Show only some events. Type one or more kinds (map unmap prot remap discard thread stack process mark \
             lost alloc free realloc pool walk contents; vm, heap), a thread (t TID), a range (0xA-0xB, 0xA+16K), or \
             cell for the memory under the cursor. Esc removes the filter. The list only holds changes to mappings \
             and threads. To see the allocations in a range as well, press B.",
        )
        .words("search find only hide"),
        section("Results of a scan (R or p)").on(On::Only(&[Where::Keepers, Where::Found])),
        key("Enter", "Go to the variable or the pointer. On the row of the blocks that leaked, list them."),
        key("s", "Show only the blocks of a row on the map.").on(On::Only(&[Where::Keepers])),
        text(
            "The text in quotes is what a leaked block starts with. +0x8 in front of it means that the text begins 8 \
             bytes into the block. If the program never wrote to the block, the text can be left over from an earlier \
             block.",
        )
        .on(On::Only(&[Where::Found])),
        text(
            "\"keeps alive\" is all that the program can reach from a variable, and \"only it\" is the part that \
             nothing else leads to.",
        ),
        section("History of a piece of memory (B)").on(On::Only(&[Where::History])),
        key("Enter", "Go to the moment of an event."),
        key("f", "Show only some events, as in the Events tab."),
        key("B", "Close the history."),
        section("Heap tab").on(On::Only(&[Where::Heap])),
        key(
            "↑ ↓",
            "Choose an arena, one of the separate heaps that malloc has for the program's threads. The tab says how \
             much memory malloc has from the system, how much of it is in use, how much is free but still in RAM, and \
             how much malloc_trim(0) would give back.",
        )
        .moves()
        .words("stats statistics malloc bloat overhead fragmentation trim"),
        also(
            "For the arena that you choose, it also shows where the free chunks are: in malloc's free lists (bins), in \
             the caches of the threads, and at the end of the arena. These, malloc's settings and what \
             malloc_trim(0) would give back come from the latest heap walk (W).",
        ),
        key("Enter", "Show the arena on the map."),
        section("Lists").on(LISTS),
        key("j k ↑ ↓", "Select the next or previous row, or scroll.").moves(),
        key("PgUp PgDn Home End", "Move by a page, or to the first or last row.").moves(),
        key(
            "B  p  w  X",
            "Do what they do on the map, for the selected row: a mapping, the stack of a thread, an arena, a result of \
             a scan, or the block of a site that has only one.",
        )
        .on(MEMORY),
        text("If some columns don't fit on the screen, the border below the table shows them for the selected row."),
        section("Help").on(On::Only(&[Where::Help])),
        key(
            "/",
            "Search the help. While you type, only the lines that fit stay on the screen. Other words work too, such \
             as screenshot or undo. Press Enter when you have typed enough, and Esc to see the whole help again.",
        )
        .words("find look for"),
        key("n  N", "Go to the next or previous line that fits."),
        key(
            "Enter",
            "Do what the selected line says, as if you had pressed its key where you came from. If a line has several \
             keys, Enter presses the first one.",
        )
        .says("select the line of another key first, then press Enter"),
        key("j k ↑ ↓", "Select the next or previous line."),
        key("PgUp PgDn Home End", "Move by a page, or to the beginning or the end."),
        section("Processes (start memlive with -f to follow child processes)"),
        key(
            "P",
            "Switch to the next process, at the same moment. The top line lists all processes: ● live, ❚❚ in the past, \
             ■ already exited, ○ not started yet.",
        )
        .words("child children fork other"),
        also(
            "All processes share one clock, which starts with the first process. When you pause, play or move in \
             time, you do it for all of them.",
        ),
        also(
            "Each child has its own rewind buffer. A forked child opens with the same view as its parent, so that you \
             can compare the two. `memlive replay A.mlvr B.mlvr` shows several recordings in the same way.",
        ),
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
        section("Commands (type them in a shell)"),
        key(
            "memlive show PID|NAME",
            "Print the map of a running program once, without opening the screen. You can also save it in a file: \
             memlive show PID > map.txt",
        )
        .words("text export output"),
        key(
            "memlive ram",
            "Show the RAM of the whole computer, with a color for each of the programs that use the most of it. Enter \
             watches the program under the cursor. This needs root: sudo memlive ram",
        )
        .words("system machine total free memory processes"),
        section("Everywhere"),
        key("1-7, Tab, Shift+Tab", tabs).says("press the number of the tab that you want to see").words("page view"),
        key("?", "Show this help, at the part for the view you are in. Press ? or Esc to go back.")
            .says("this is the help")
            .words("manual documentation"),
        key("space", "Pause the display. memlive keeps collecting data.").on(NOT_IN_RAM).words("stop freeze hold"),
        key(
            "S",
            "Save the screen as a picture (.svg or .html), which any browser can open. Contents that were saved with X \
             are left out.",
        )
        .words("screenshot image print export"),
        key(
            "y",
            "Copy something: an address, a block, a call stack, or a gdb command that stops when the block changes. \
             memlive asks which one you want.",
        )
        .on(TABS)
        .words("clipboard paste yank"),
        also(
            "The text goes to the clipboard of your terminal (OSC 52). If you can't paste it, the terminal may need a \
             setting that allows this. tmux needs `set -s set-clipboard on` if it is older than 3.2 or if memlive runs \
             over ssh.",
        ),
        key(
            "Ctrl+R",
            "Start the program again, for example once you have changed and compiled it. The view stays the same. If \
             the program is still running, memlive asks you before it ends it. This only works with a program that \
             you started with `memlive run`.",
        )
        .on(EVERYWHERE)
        .words("restart rerun relaunch reload rebuild recompile"),
        key("Ctrl+L", "Draw the whole screen again, for example after another program wrote on it.")
            .words("refresh repaint"),
        key("Ctrl+U, Ctrl+W", "In a prompt: delete everything, or the last word.")
            .on(On::Only(&[]))
            .says("these keys work while you type on the last line, for example after g or /")
            .words("erase clear"),
        key(
            "Esc",
            "Close what is open: a prompt, a search, the hex view, the inspector, a selection or a filter. If nothing \
             is open, go back to where you were before a key brought you here: the same tab, the same row and the same \
             place on the map. Each press goes back one step. The last line says what Esc does next.",
        )
        .words("return leave undo previous cancel"),
        key(
            "q, Ctrl+C",
            "Quit. If memlive started the program, the program ends too, but not the processes that it started. In a \
             prompt, Ctrl+C only cancels the prompt.",
        )
        .says("to quit, press q")
        .words("exit leave close end"),
        key("; :", "In the demo: go to the next step, or back to the previous one.").words("tutorial tour lesson"),
    ]);
    lines
}

/// The whole help, as it is for this session now.
pub(crate) fn help(app: &App) -> Help {
    let session = match &app.core {
        Some(core) => corefile::help_pieces(app, core),
        None => session_lines(app),
    };
    Help::new(session, pieces(app))
}

/// The widest that help is written: a longer line is hard to read.
const WIDEST: u16 = 118;

/// Lines of the help on rows.
pub(crate) struct Page {
    rows: Vec<Line<'static>>,
    pub(crate) lines: Vec<OnPage>,
}

/// Where a line of the help is on a page.
#[derive(Clone, Copy, Debug)]
pub(crate) struct OnPage {
    pub(crate) nth: Nth,
    /// The row of the title above it, or its own first one if there is none.
    pub(crate) top: usize,
    pub(crate) first: usize,
    /// The row after its last one.
    pub(crate) end: usize,
}

impl Page {
    /// `lines` on rows of `width` columns, with an empty row between two of them and
    /// two above a title. What `query` finds is marked.
    pub(crate) fn of<'a>(lines: impl Iterator<Item = &'a HelpLine>, query: &str, width: usize) -> Page {
        let mut page = Page { rows: Vec::new(), lines: Vec::new() };
        let mut title = "";
        for line in lines {
            if !page.rows.is_empty() {
                page.rows.push(Line::default());
            }
            let mut top = page.rows.len();
            if line.title.name != title {
                title = &line.title.name;
                if top > 0 {
                    page.rows.push(Line::default());
                    top += 1;
                }
                let bold = Style::new().fg(Color::White).bold();
                page.rows.extend(wrapped(Line::styled(title.to_string(), bold), width));
                page.rows.push(Line::default());
            }
            let first = page.rows.len();
            page.rows.extend(line.pieces.iter().flat_map(|piece| on_rows(line, piece, query, width)));
            page.lines.push(OnPage { nth: line.nth, top, first, end: page.rows.len() });
        }
        page
    }

    pub(crate) fn rows(&self) -> usize {
        self.rows.len()
    }

    /// Whether `row` separates two lines.
    pub(crate) fn is_empty_at(&self, row: usize) -> bool {
        self.rows.get(row).is_none_or(|row| row.spans.is_empty())
    }
}

/// A `piece` of `line`, on as many rows of `width` columns as it takes.
fn on_rows(line: &HelpLine, piece: &Piece, query: &str, width: usize) -> Vec<Line<'static>> {
    let (name, text) = (&piece.name, &piece.text);
    let name = match line.pieces[0].kind {
        // At least one space after a key: the longest fill the column.
        Kind::Keys => format!("  {name:<21} "),
        Kind::Channel => format!("    {name:<7}"),
        Kind::Field => format!("  {name:<15}"),
        Kind::Text | Kind::Title | Kind::Also => "  ".into(),
    };
    let (lead, name) = (name.chars().count(), Span::styled(name, Style::new().fg(Color::Cyan)));
    let plain = piece.color.map_or(Style::new(), |color| Style::new().fg(color));
    let found = marks(text, query);
    // Narrower than the column of keys, a screen shows nothing to read, and
    // wrapping would only cost thousands of rows.
    if width < 28 || found.is_empty() {
        let line = Line::from(vec![name, Span::styled(text.to_string(), plain)]);
        return if width < 28 { vec![line] } else { wrapped(line, width) };
    }
    let (mut line, mut from) = (Line::from(name), 0);
    for mark in found {
        line.push_span(Span::styled(text[from..mark.start].to_string(), plain));
        line.push_span(Span::styled(text[mark.clone()].to_string(), hit_style()));
        from = mark.end;
    }
    line.push_span(Span::styled(text[from..].to_string(), plain));
    flowed(line, width, lead)
}

/// The help. It scrolls, since it is taller than any terminal.
pub(super) fn draw_help(f: &mut Frame, area: Rect, app: &mut App) {
    let inner = table_block(String::new(), area.width).inner(area);
    let (help, page, top) = app.help_to_draw((inner.width.min(WIDEST), inner.height));
    let bottom = (top + usize::from(inner.height)).min(page.rows());
    let shown = || page.lines.iter().filter(|line| line.first < bottom && line.end > top);
    // Once they are on the screen, the header no longer counts them.
    let messages = help.field(MESSAGES);
    if shown().any(|line| Some(line.nth) == messages) {
        app.messages_read = app.session_ledger().message_count();
    }
    let title = match app.help.search() {
        Some(query) => format!(" help · {} for \"{}\" ", counted(page.lines.len() as u64, "place"), query.trim()),
        None => {
            let part = page.lines.iter().rfind(|line| line.top <= top).and_then(|line| help.line(line.nth));
            let part = part.map_or("", HelpLine::title);
            format!(" help · {part} · lines {}–{bottom} of {} ", top + 1, page.rows())
        }
    };
    f.render_widget(table_block(title, area.width), area);
    if let (Some(query), true) = (app.help.search(), page.lines.is_empty()) {
        let nothing = format!(
            " Nothing in the help fits \"{}\". Try another word, or press Esc to see the whole help.",
            query.trim()
        );
        return f.render_widget(Paragraph::new(wrapped(Line::raw(nothing), inner.width.into())), inner);
    }
    let text = Paragraph::new(page.rows[top..bottom].to_vec());
    let on_screen = |line: &OnPage| {
        let (from, to) = (line.first.max(top), line.end.min(bottom));
        Rect { y: inner.y + (from - top) as u16, height: (to - from) as u16, ..inner }
    };
    shown().for_each(|line| app.note(on_screen(line), Spot::Help(line.nth)));
    let selected = shown().find(|line| line.nth == app.help.selected()).map(on_screen);
    // The text comes over it: what was found is marked there too.
    f.buffer_mut().set_style(selected.unwrap_or_default(), Style::new().bg(Color::Indexed(237)));
    f.render_widget(text, inner);
    if let Some(rows) = selected {
        let edge = vec![Line::styled("▌", Style::new().fg(Color::White)); rows.height.into()];
        f.render_widget(Paragraph::new(edge), Rect { width: rows.width.min(1), ..rows });
    }
}
