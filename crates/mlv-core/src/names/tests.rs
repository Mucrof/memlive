use std::collections::BTreeSet;

use proptest::prelude::*;

use super::*;
use crate::event::{Body, Event, Source};
use crate::vma::{Perms, classify};

/// The parts of a small program: what it only reads, its code, and its data, of
/// which the file has the first 0x230 bytes. The page of the file where the data
/// starts holds the end of the code too.
const LOADS: [Load; 3] = [
    Load { offset: 0, size: 0x600, address: 0, memory: 0x600, write: false },
    Load { offset: 0x1000, size: 0x1d00, address: 0x1000, memory: 0x1d00, write: false },
    Load { offset: 0x2d10, size: 0x230, address: 0x3d10, memory: 0x3000, write: true },
];

/// Where the program is loaded, and where its data ends in whole pages.
const BASE: u64 = 0x5500_0000_0000;
const END: u64 = BASE + 0x7000;

fn vma(start: u64, end: u64, perms: &str, offset: u64, inode: u64, name: Option<&str>) -> Vma {
    let perms = Perms::parse(perms).unwrap();
    let dev = if inode == 0 { (0, 0) } else { (8, 1) };
    Vma { start, end, perms, offset, dev, inode, name: name.map(Into::into), kind: classify(perms, inode, name) }
}

fn model(vmas: impl IntoIterator<Item = Vma>) -> Model {
    let mut model = Model::default();
    vmas.into_iter().for_each(|v| model.apply(Event::new(1, Source::ProcPoll, Body::map(v))));
    model
}

/// The program's mappings where it is loaded at `base`, those of its file and the
/// one for what starts as zeros, which ends at `end`.
fn mapped(base: u64, end: u64) -> Vec<Vma> {
    let of_file = |start, end, perms, offset| vma(base + start, base + end, perms, offset, 7, Some("/bin/shop"));
    vec![
        of_file(0, 0x1000, "r--p", 0),
        of_file(0x1000, 0x3000, "r-xp", 0x1000),
        of_file(0x3000, 0x4000, "rw-p", 0x2000),
        vma(base + 0x4000, end, "rw-p", 0, 0, None),
    ]
}

fn found(symbols: &[(u64, u64, &str)]) -> Found {
    let mut found = Found::default();
    symbols.iter().for_each(|&(at, size, name)| found.add(at, size, name));
    found
}

fn names(functions: &[(u64, u64, &str)], variables: &[(u64, u64, &str)]) -> FileNames {
    FileNames::new(LOADS.to_vec(), found(functions), found(variables), str::to_owned, false)
}

/// Those of a shop: two functions, and variables with a gap between them.
fn shop() -> FileNames {
    let variables = [(0x3d40, 0x100, "settings"), (0x3f40, 0x1c00, "orders"), (0x5b40, 8, "count")];
    names(&[(0x1040, 0x200, "main"), (0x1240, 0x40, "work")], &variables)
}

/// What is said of the byte at `at`: the name there, and how far it is from its start.
fn said(names: &FileNames, model: &Model, at: u64) -> Option<(String, u64)> {
    let loaded = names.loaded_at(model, at)?;
    let thing = names.thing_around(&loaded, at, at + 1)?;
    Some((names.name(&thing), at - thing.start))
}

fn named(name: &str, by: u64) -> Option<(String, u64)> {
    Some((name.to_string(), by))
}

/// Each byte of a variable or a function has its name, and the bytes between two
/// have none, though they are known to be data of the file.
#[test]
fn a_byte_has_the_name_of_what_it_lies_in() {
    let (shop, model) = (shop(), model(mapped(BASE, END)));
    let said = |at| said(&shop, &model, BASE + at);
    assert_eq!([said(0x1040), said(0x123f)], [named("main", 0), named("main", 0x1ff)]);
    assert_eq!([said(0x1240), said(0x1280)], [named("work", 0), None]);
    assert_eq!([said(0x3d40), said(0x3e3f), said(0x3e40)], [named("settings", 0), named("settings", 0xff), None]);
    // It starts in the part that the file has, and goes on in the one of zeros.
    assert_eq!([said(0x3f40), said(0x5b3f)], [named("orders", 0), named("orders", 0x1bff)]);
    assert_eq!([said(0x5b47), said(0x5b48), said(0x6fff)], [named("count", 7), None, None]);
    let in_data = |at| shop.loaded_at(&model, BASE + at).map(|loaded| loaded.in_data);
    assert_eq!([0x10, 0x1280, 0x3e40, 0x5b48, 0x6fff].map(in_data), [false, false, true, true, true].map(Some));
}

/// A cell names what it holds: how many, and the largest first.
#[test]
fn a_range_has_all_that_reaches_into_it() {
    let (shop, model) = (shop(), model(mapped(BASE, END)));
    let within = |start, end, most| {
        let loaded = shop.loaded_at(&model, BASE + start).unwrap();
        let things = shop.things(&loaded, BASE + start, BASE + end, most);
        let largest: Vec<String> = things.largest.iter().map(|t| shop.name(t)).collect();
        (things.functions, things.variables, largest.join(" "))
    };
    assert_eq!(within(0x4000, 0x4010, 5), (0, 1, "orders".into()));
    assert_eq!(within(0x3000, 0x4000, 5), (0, 2, "orders settings".into()));
    assert_eq!(within(0x3000, 0x7000, 2), (0, 3, "orders settings".into()));
    assert_eq!(within(0x5b40, 0x5b41, 5), (0, 1, "count".into()));
    assert_eq!(within(0x5b48, 0x7000, 5), (0, 0, String::new()));
    // A large cell has other memory before it and after it.
    assert_eq!(within(0, 1 << 40, 9), (2, 3, "orders main settings work count".into()));
    let loaded = shop.loaded_at(&model, BASE).unwrap();
    assert_eq!(shop.things(&loaded, 0, u64::MAX, 9).largest.len(), 5);
    let orders = shop.things(&loaded, BASE, END, 1).largest[0];
    assert!(orders.holds(BASE + 0x3f40, BASE + 0x5b40) && !orders.holds(BASE + 0x3f40, BASE + 0x5b41));
}

/// One variable in another is the one that a byte is said to lie in. Several names of
/// one place are one thing, called by the plainest.
#[test]
fn the_innermost_counts_and_other_names_do_not() {
    let model = model(mapped(BASE, END));
    let functions = [
        (0x1100, 0x40, "__libc_malloc"),
        (0x1100, 0x40, "malloc"),
        (0x1100, 0x40, "__malloc"),
        (0x1100, 0x40, "malloc"),
        (0x1140, 0x10, "_ZN4Shop4openEv"),
        (0x1140, 0x10, "__open_the_shop"),
    ];
    let variables = [(0x4000, 0x1000, "table"), (0x4100, 0x100, "row"), (0x4100, 0x10, "head"), (0x4800, 8, "last")];
    let names = names(&functions, &variables);
    let said = |at| said(&names, &model, BASE + at).map(|(name, _)| name).unwrap_or_default();
    assert_eq!(
        [0x4000, 0x4100, 0x4110, 0x4200, 0x4807, 0x4808].map(said),
        ["table", "head", "row", "table", "last", "table"]
    );
    assert_eq!([said(0x1100), said(0x1140)], ["malloc", "_ZN4Shop4openEv"]);
    let loaded = names.loaded_at(&model, BASE + 0x1000).unwrap();
    // The innermost that has all of the range, if one has.
    let around = |start, end| names.thing_around(&loaded, BASE + start, BASE + end).map(|t| names.name(&t));
    let ranges = [(0x4100, 0x4110), (0x4100, 0x4111), (0x4100, 0x4201), (0x4100, 0x5001)];
    assert_eq!(ranges.map(|(start, end)| around(start, end).unwrap_or_default()), ["head", "row", "table", ""]);
    assert_eq!(names.things(&loaded, BASE + 0x1000, BASE + 0x1120, 9).functions, 1);
    assert_eq!(names.things(&loaded, BASE + 0x1000, BASE + 0x2000, 9).functions, 2);
    let malloc = names.thing_around(&loaded, BASE + 0x1100, BASE + 0x1101).unwrap();
    assert_eq!(names.names(&malloc), ["__libc_malloc", "__malloc", "malloc"]);
}

/// What starts as zeros is named up to where the file's headers say, though the
/// mapping goes on: with memory of the program's own, or with the heap, which the
/// kernel then names both after.
#[test]
fn zeros_end_where_the_headers_say() {
    let shop = shop();
    let far = END + 0x20_0000;
    for heap in [None, Some("[heap]")] {
        let mut vmas = mapped(BASE, far);
        vmas[3].name = heap.map(Into::into);
        let model = model(vmas);
        assert_eq!(said(&shop, &model, BASE + 0x5b40), named("count", 0));
        assert!(shop.loaded_at(&model, END - 1).is_some_and(|loaded| loaded.in_data));
        assert_eq!([END, far - 1].map(|at| shop.loaded_at(&model, at)), [None, None], "{heap:?}");
    }
    // The program protects a page of its zeros, which cuts the mapping up.
    let mut vmas = mapped(BASE, BASE + 0x5000);
    vmas.push(vma(BASE + 0x5000, BASE + 0x6000, "---p", 0, 0, None));
    vmas.push(vma(BASE + 0x6000, END, "rw-p", 0, 0, None));
    assert_eq!(said(&shop, &model(vmas), BASE + 0x5b40), named("count", 0));
}

/// The names count for each place where the program has loaded the file, and only
/// where all of it is as the headers say.
#[test]
fn names_count_only_where_the_file_is_loaded_as_it_says() {
    let (shop, there) = (shop(), 0x7f00_0000_0000);
    let twice = model([mapped(BASE, END), mapped(there, there + 0x7000)].concat());
    assert_eq!(
        [BASE, there].map(|base| said(&shop, &twice, base + 0x4000)),
        [named("orders", 0xc0), named("orders", 0xc0)]
    );
    // The loader protects the first page of the data after it has filled it in.
    let mut vmas = mapped(BASE, END);
    vmas[2].perms = Perms::parse("r--p").unwrap();
    assert_eq!(said(&shop, &model(vmas), BASE + 0x3d40), named("settings", 0));
    // Another build has its data elsewhere in the file.
    let mut vmas = mapped(BASE, END);
    vmas[2].offset += 0x1000;
    assert_eq!([0x1040, 0x3d40, 0x5b40].map(|at| said(&shop, &model(vmas.clone()), BASE + at)), [None, None, None]);
    // Another file in the place of its data.
    let mut vmas = mapped(BASE, END);
    vmas[2].inode += 1;
    assert_eq!([0x1040, 0x5b40].map(|at| said(&shop, &model(vmas.clone()), BASE + at)), [None, None]);
    // A copy of the code in memory of its own, as for huge pages, is no longer the
    // file's. The data still is.
    let mut vmas = mapped(BASE, END);
    vmas[1] = vma(BASE + 0x1000, BASE + 0x3000, "r-xp", 0, 0, None);
    let model = model(vmas);
    assert_eq!([0x1040, 0x3d40].map(|at| said(&shop, &model, BASE + at)), [None, named("settings", 0)]);
}

/// The mapping of no file that comes first after a library is the library's, others
/// are not, and nothing is asked of a file that the program shares with others.
#[test]
fn memory_belongs_to_the_file_right_before_it() {
    let far = 0x7f00_0000_0000;
    let mut vmas = mapped(BASE, END);
    vmas.push(vma(END + 0x1000, END + 0x9000, "rw-p", 0, 0, Some("[heap]")));
    vmas.push(vma(far, far + 0x1000, "rw-s", 0, 9, Some("/tmp/shared")));
    vmas.push(vma(far + 0x1000, far + 0x2000, "rw-p", 0, 0, None));
    vmas.push(vma(far + 0x2000, far + 0x3000, "rw-p", 0, 0, Some("[stack]")));
    let model = model(vmas);
    let file = |at: u64| file_at(&model, model.vma_at(at).unwrap()).map(|v| v.start);
    assert_eq!([file(BASE + 0x1000), file(BASE + 0x4000)], [Some(BASE + 0x1000), Some(BASE + 0x3000)]);
    assert_eq!([END + 0x1000, far, far + 0x1000, far + 0x2000].map(file), [None; 4]);
    let first = first_of(&model, model.vma_at(BASE + 0x3000).unwrap());
    assert_eq!(first.start, BASE);
}

/// What a damaged file says of places that it does not have is left out, and so is
/// what has no size.
#[test]
fn symbols_outside_the_file_are_left_out() {
    let model = model(mapped(BASE, END));
    let odd = [
        (0x3f40, 0, "label"),
        (0x3f40, 0x10_0000, "beyond"),
        (u64::MAX - 4, 100, "around the end"),
        (0x800, 8, "between the parts"),
        (0x4000, 8, ""),
        (0x4000, 8, "whole"),
    ];
    let names = names(&[], &odd);
    let loaded = names.loaded_at(&model, BASE + 0x4000).unwrap();
    let things = names.things(&loaded, 0, u64::MAX, 9);
    assert_eq!((things.variables, names.name(&things.largest[0])), (1, "whole".into()));
    let load = |address, memory| Load { offset: 0, size: 0x10, address, memory, write: true };
    for loads in [vec![], vec![load(0, u64::MAX)], vec![load(u64::MAX - 8, 0x20)]] {
        let names = FileNames::new(loads, Found::default(), found(&odd), str::to_owned, false);
        for at in [BASE, BASE + 0x3010, BASE + 0x4000, END - 1] {
            if let Some(loaded) = names.loaded_at(&model, at) {
                names.things(&loaded, 0, u64::MAX, 9);
                names.thing_around(&loaded, at, at + 1);
            }
        }
    }
}

proptest! {
    /// However symbols lie in and across each other, a range has all that have a byte
    /// in it, and a byte the innermost.
    #[test]
    fn every_symbol_is_found_wherever_it_reaches(
        symbols in prop::collection::vec((0u64..200, 1u64..80), 0..40),
        start in 0u64..260,
        len in 1u64..60,
    ) {
        let texts: Vec<String> = (0..symbols.len()).map(|i| format!("v{i}")).collect();
        let symbols: Vec<(u64, u64, &str)> =
            symbols.iter().zip(&texts).map(|(&(at, size), name)| (0x4000 + at, size, name.as_str())).collect();
        let names = names(&[], &symbols);
        let model = model(mapped(BASE, END));
        let loaded = names.loaded_at(&model, BASE + 0x4000).unwrap();
        let (start, end) = (0x4000 + start, 0x4000 + start + len);
        let things = names.things(&loaded, BASE + start, BASE + end, usize::MAX);
        let places: BTreeSet<(u64, u64)> = symbols.iter().map(|s| (s.0, s.1)).collect();
        let there: BTreeSet<(u64, u64)> = places.iter().copied().filter(|p| p.0 < end && p.0 + p.1 > start).collect();
        prop_assert_eq!(things.variables, there.len());
        prop_assert_eq!(things.largest.iter().map(|t| (t.start - BASE, t.size)).collect::<BTreeSet<_>>(), there);
        prop_assert!(things.largest.is_sorted_by_key(|t| (Reverse(t.size), t.start)));
        for (start, end) in [(start, end), (start, start + 1)] {
            let around = places.iter().filter(|p| p.0 <= start && end <= p.0 + p.1);
            let innermost = around.max_by_key(|p| (p.0, Reverse(p.1)));
            let said = names.thing_around(&loaded, BASE + start, BASE + end).map(|t| (t.start - BASE, t.size));
            prop_assert_eq!(said, innermost.copied());
        }
    }
}
