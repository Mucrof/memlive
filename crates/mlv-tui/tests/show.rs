//! What `memlive show` prints of a process, at several sizes, with and without color.
//!
//! The snapshots are the characters alone, as a pipe gets them: they can be read as the
//! pictures that they are. After an intended change, `INSTA_UPDATE=always cargo test
//! --release -p mlv-tui --test show` writes them anew.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use mlv_core::pages::{PageFlags, PageRun};
use mlv_core::vma::classify;
use mlv_core::{Body, Counters, Event, Perms, Source, Vma};
use mlv_tui::share::print::Colors;
use mlv_tui::squares::SquareSize;
use mlv_tui::ui::show::{Facts, show};
use mlv_tui::{App, TargetSummary};

const K: u64 = 1024;
const EXE: u64 = 0x5555_5555_4000;
const HEAP: u64 = 0x5555_5557_0000;
const ANON: u64 = 0x7f00_0800_0000;
const LIBC: u64 = 0x7f00_1000_0000;
const STACK: u64 = 0x7ffc_0000_0000;
const VVAR: u64 = 0x7ffc_1000_0000;
const VSYSCALL: u64 = 0xffff_ffff_ff60_0000;

fn event(body: Body) -> Event {
    Event { ts_ns: 1, tid: 4242, src: Source::ProcPoll, body }
}

/// Adds a mapping of `len` bytes to the process, with as much of it `in_ram`, from its
/// start on. `None`: nothing is known of its pages.
fn map(app: &mut App, start: u64, len: u64, perms: &str, name: Option<&str>, in_ram: Option<u64>) {
    let (perms, end) = (Perms::parse(perms).unwrap(), start + len);
    let inode = name.filter(|name| name.starts_with('/')).map_or(0, |name| name.len() as u64);
    let name: Option<Arc<str>> = name.map(Arc::from);
    let kind = classify(perms, inode, name.as_deref());
    app.apply_live(event(Body::map(Vma { start, end, perms, offset: 0, dev: (8, 1), inode, kind, name })));
    if let Some(in_ram) = in_ram {
        let run = PageRun { start, end: start + in_ram, flags: PageFlags(PageFlags::PRESENT) };
        app.apply_live(event(Body::PageRuns { start, end, runs: Vec::from_iter((in_ram > 0).then_some(run)) }));
    }
}

/// A small program as it is after its start: itself, a heap, a larger mapping of which
/// a quarter is in RAM, the C library, the stack, and what the kernel gives it. As for
/// a real program, nothing is known of the last page.
fn app(cmdline: &str) -> App {
    let (name, cmdline) = ("demo".into(), cmdline.into());
    let mut app = App::new(TargetSummary { pid: 4242, name, cmdline, ..TargetSummary::default() });
    let (demo, libc) = (Some("/usr/bin/demo"), Some("/usr/lib/libc.so.6"));
    map(&mut app, EXE, 8 * K, "r--p", demo, Some(8 * K));
    map(&mut app, EXE + 8 * K, 32 * K, "r-xp", demo, Some(20 * K));
    map(&mut app, EXE + 40 * K, 8 * K, "rw-p", demo, Some(8 * K));
    map(&mut app, HEAP, 132 * K, "rw-p", Some("[heap]"), Some(64 * K));
    map(&mut app, ANON, 1024 * K, "rw-p", None, Some(256 * K));
    map(&mut app, LIBC, 160 * K, "r--p", libc, Some(160 * K));
    map(&mut app, LIBC + 160 * K, 1568 * K, "r-xp", libc, Some(896 * K));
    map(&mut app, LIBC + 1728 * K, 16 * K, "rw-p", libc, Some(16 * K));
    map(&mut app, STACK, 132 * K, "rw-p", Some("[stack]"), Some(12 * K));
    map(&mut app, VVAR, 16 * K, "r--p", Some("[vvar]"), Some(0));
    map(&mut app, VVAR + 16 * K, 8 * K, "r-xp", Some("[vdso]"), Some(4 * K));
    map(&mut app, VSYSCALL, 4 * K, "--xp", Some("[vsyscall]"), None);
    app.apply_live(event(Body::Counters(Box::new(Counters { threads: 3, ..Counters::default() }))));
    app
}

fn facts() -> Facts {
    Facts { runs_for: Some(Duration::from_secs(11_545)), peak: Some(9 << 20), ..Facts::default() }
}

/// `text` without its colors.
fn plain(text: &str) -> String {
    let mut parts = text.split('\x1b');
    let first = parts.next().unwrap_or_default().to_string();
    parts.fold(first, |all, part| all + part.split_once('m').map_or(part, |(_, rest)| rest))
}

/// What the rows of the map that have an address show, if the text is under the map.
fn rows_of(map: &str) -> impl Iterator<Item = &str> {
    let is_address = |word: &str| word.starts_with('…') || word.len() >= 12 && u64::from_str_radix(word, 16).is_ok();
    map.lines().filter_map(move |line| line.split_once(' ').filter(|(word, _)| is_address(word))).map(|(_, row)| row)
}

#[test]
fn the_picture_in_characters() {
    for (size, squares, name) in [
        ((80, 24), SquareSize::Normal, "80x24"),
        ((120, 40), SquareSize::Normal, "120x40"),
        ((80, 24), SquareSize::Double, "80x24_larger_squares"),
    ] {
        let mut app = app("/usr/bin/demo --level 3");
        app.grid.size = squares;
        insta::assert_snapshot!(name, show(&mut app, &facts(), size, None));
    }
}

/// The command stays on the screen above the picture, and the prompt under it.
#[test]
fn it_fits_the_terminal() {
    let sizes = [(50, 17), (60, 20), (80, 24), (100, 30), (120, 40), (132, 43), (200, 50), (250, 70), (500, 200)];
    for (columns, rows) in sizes {
        for colors in [None, Some(Colors::Own)] {
            let map = plain(&show(&mut app("demo --level 3"), &facts(), (columns, rows), colors));
            let wide = map.lines().map(|line| line.chars().count()).max().unwrap();
            let high = map.lines().count();
            assert!(wide <= columns.into() && high <= usize::from(rows) - 2, "{columns}x{rows}: {wide}x{high}\n{map}");
            let first = map.lines().next().unwrap();
            let all = first == "demo --level 3 · pid 4242 · 1.4 MiB in RAM · running for 3 h 12 min";
            assert!(all || columns < 80 && first.contains(" · 1.4 MiB in RAM"), "{columns}: {first}");
            // Nothing is cut at the right: the last sentence is there to its end, where
            // there is room for sentences.
            assert!(map.lines().any(|line| line.ends_with("in all.")) || rows < 24, "{columns}x{rows}\n{map}");
            assert!(map.chars().all(|c| c == '\n' || c == ' ' || !c.is_whitespace()), "{columns}x{rows}");
        }
    }
    // For a smaller terminal, it is as large as for the smallest that memlive draws on.
    let of = |size| show(&mut app("demo"), &facts(), size, None);
    let small = of((20, 5));
    assert!(small == of((40, 12)) && small.contains("HH heap"), "{small}");
}

/// A program that keeps its mappings in eight places far apart needs a row for each, and
/// a line for what lies between. The text has fewer rows then, rather than the map cells
/// that hold several of these places.
#[test]
fn the_text_gives_way_to_a_map_with_something_to_see() {
    let mut app = app("demo");
    (1..=4).for_each(|i| map(&mut app, i * 0x1000_0000_0000, 64 * K, "rw-p", None, Some(4 * K)));
    let map = show(&mut app, &facts(), (80, 24), None);
    let ruler = map.lines().find(|line| line.contains("+0 ")).unwrap();
    assert!(!ruler.contains(['G', 'T']) && map.matches(" unmapped ").count() == 7, "{map}");
    assert!(map.lines().count() <= 22, "{map}");
    assert!(map.contains("In RAM, by kind of memory:") && map.contains("in RAM CC all"), "{map}");
}

/// The sentences go one by one, those that only add to the picture first. As long as
/// there is any, each kind of memory is named, and the figures add up.
#[test]
fn the_sentences_give_way_one_by_one() {
    let sentences = ["One cell is", "The most it has had in RAM is", "It has 3 threads"];
    let kinds = ["code", "read-only", "data", "heap", "stack", "anonymous", "vdso/kernel"];
    let mut seen = BTreeSet::new();
    for squares in [SquareSize::Normal, SquareSize::Double] {
        for rows in 12..36 {
            let mut app = app("demo");
            app.grid.size = squares;
            let map = show(&mut app, &facts(), (80, rows), None);
            let said = map.split_whitespace().collect::<Vec<_>>().join(" ");
            let told = sentences.map(|sentence| said.contains(sentence));
            assert!(told.is_sorted_by(|before, after| before >= after), "{squares:?} {rows}\n{map}");
            assert!(!told[0] || kinds.iter().all(|kind| said.contains(kind)), "{squares:?} {rows}\n{map}");
            assert!(said.contains("In RAM, by kind of memory: "), "{squares:?} {rows}\n{map}");
            seen.insert(told);
        }
    }
    assert!(seen.len() >= 3, "all of the sentences or none: {seen:?}");
}

/// The interface has the user scroll a map of mappings that are strewn over the whole
/// address space. Printed, its cells are as large as it takes.
#[test]
fn a_map_of_strewn_mappings_fits_too() {
    let mut app = app("demo");
    (1..40).for_each(|i| map(&mut app, i * 0x0200_0000_0000 + 0x5000, 64 * K, "rw-p", None, Some(4 * K)));
    for (columns, rows) in [(60, 20), (80, 24), (120, 40), (200, 50)] {
        let map = show(&mut app, &facts(), (columns, rows), None);
        let high = map.lines().count();
        assert!(high <= usize::from(rows) - 2, "{columns}x{rows}: {high} rows\n{map}");
    }
}

/// With larger squares, all of the map and of what explains it is there. The picture is
/// a third higher than the terminal at most, and the terminal scrolls.
#[test]
fn larger_squares_show_the_whole_map() {
    use SquareSize::{Double, Eightfold, Fourfold};
    for (size, (columns, rows)) in
        [(Double, (80, 24)), (Double, (120, 40)), (Fourfold, (80, 24)), (Fourfold, (120, 40)), (Eightfold, (200, 50))]
    {
        let mut app = app("demo");
        app.grid.size = size;
        let map = show(&mut app, &facts(), (columns, rows), None);
        let high = map.lines().count();
        assert!(high <= usize::from(rows) * 4 / 3, "{size:?} {columns}x{rows}: {high} rows\n{map}");
        // The program, its libraries and its stack, or two of these in one row, and the
        // kernel's page.
        assert!(rows_of(&map).count() >= 3 && map.contains("TiB unmapped"), "{size:?} {columns}x{rows}\n{map}");
        assert!(map.contains("CC code") && map.contains("in RAM CC all"), "{size:?} {columns}x{rows}\n{map}");
        // The square of the kernel's page, of which nobody knows whether it is in RAM.
        let wide = "?".repeat(usize::from(size.columns()) - 1);
        let square: Vec<&str> = map.lines().filter(|line| line.contains(&wide)).collect();
        assert_eq!(square.len(), usize::from(size.rows()), "{size:?} {columns}x{rows}\n{map}");
        assert!(!map.contains(&format!("{wide}?")), "{size:?} {columns}x{rows}\n{map}");
    }
    // In color, there are lines between the mappings of the library.
    let mut app = app("demo");
    app.grid.size = Double;
    let explained = |map: &str| map.contains("Gray lines are");
    let map = plain(&show(&mut app, &facts(), (200, 60), Some(Colors::Own)));
    assert!(explained(&map), "{map}");
    let map = show(&mut app, &facts(), (200, 60), None);
    assert!(!explained(&map), "{map}");
}

/// Whatever the map shows is named under it, however low the terminal is: for nine kinds
/// of memory, the names alone can take more rows than there are.
#[test]
fn every_letter_is_named_at_every_size() {
    const LARGE: u64 = 64 << 30;
    let data = Some("/usr/share/data");
    let others = [("---p", None), ("rw-s", data), ("r-xp", None), ("r--p", data), ("rw-p", data), ("rw-p", None)];
    for (columns, rows) in [(20, 5), (40, 12), (40, 60), (60, 20), (80, 24), (100, 60)] {
        for squares in SquareSize::ALL.into_iter().filter(|size| !size.is_dense()) {
            let mut app = app("demo");
            for ((perms, name), i) in others.into_iter().zip(0..) {
                map(&mut app, 0x6000_0000_0000 + i * LARGE, LARGE, perms, name, Some(0));
            }
            app.grid.size = squares;
            let map = show(&mut app, &facts(), (columns, rows), None);
            let letters = rows_of(&map).flat_map(|row| row.chars()).filter(char::is_ascii_alphabetic);
            let letters: BTreeSet<char> = letters.map(|letter| letter.to_ascii_uppercase()).collect();
            assert!(letters.len() >= 3, "{squares:?} {columns}x{rows}\n{map}");
            for letter in letters {
                let named = format!("{letter}{letter} ");
                assert!(map.contains(&named), "{named}{squares:?} {columns}x{rows}\n{map}");
            }
        }
    }
}

/// The map that is printed is nobody's place to move about in.
#[test]
fn it_has_no_cursor() {
    let map = plain(&show(&mut app("demo"), &facts(), (120, 40), Some(Colors::Own)));
    assert!(!map.contains(['[', ']']), "{map}");
}

/// The arguments give way to the figures, and a name that a program made up is text.
#[test]
fn the_first_line_is_one_line() {
    let long = format!("/opt/a/very/long/way/server --config {}", "x".repeat(500));
    let first = |cmdline: &str, columns: u16| {
        let map = show(&mut app(cmdline), &facts(), (columns, 24), None);
        map.lines().next().unwrap().to_string()
    };
    let line = first(&long, 80);
    assert!(line.starts_with("server --config xxx") && line.chars().count() == 80, "{line}");
    assert!(line.ends_with("xx… · pid 4242 · 1.4 MiB in RAM · running for 3 h 12 min"), "{line}");
    // The figure that matters most stays longest.
    let line = first(&long, 40);
    assert!(line.contains("1.4 MiB in RAM") && line.chars().count() <= 40, "{line}");
    let line = first("a\x1b[2J\nb\u{202e}c", 120);
    assert!(line.starts_with("a\\u{1b}[2J\\u{a}b\\u{202e}c · pid 4242 · "), "{line}");
}

/// What memlive could not find out is said, and the kernel's figure stands in the first
/// line then. The most ever in RAM is told only where it says more than that figure.
#[test]
fn what_is_known_only_in_part_is_said() {
    let unknown = Some("this kernel is slow".to_string());
    let part = Facts { in_ram: Some(5 << 20), peak: Some(5 << 20), unknown, ..Facts::default() };
    let map = show(&mut app("demo"), &part, (200, 50), None);
    assert!(map.starts_with("demo · pid 4242 · 5 MiB in RAM\n"), "{map}");
    assert!(map.contains("?? unknown") && !map.contains("most it has had"), "{map}");
    let said = map.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(said.contains("whether it is in RAM (??)") && said.contains("this kernel is slow."), "{map}");
}
