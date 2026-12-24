//! What the user sees of one run of a program goes on in the next one (`Ctrl+R`):
//! the same tab at the same scale, in the same colors and order, with the cursor in
//! the same place.
//!
//! Every run has its memory at other addresses. So a place is kept as what does not
//! change: the name of its mapping, and how far into that it is ([`Landmark`]). A
//! program maps its memory little by little. The cursor goes there once there is such
//! a mapping, and along with a heap that has yet to grow as large as it was. It stops
//! looking when the user moves it ([`App::seek_place`]).
//!
//! What names something of the run that ended ends with it: a block, a thread, a
//! moment, what a scan found, and the way back of `Esc`.

use mlv_core::vma::file_path;
use mlv_core::{Model, Perms, Vma, VmaKind};

use crate::app::{App, GridState, HelpTab, Query, Search, SitesThing, SortKey, Tab};
use crate::eventfilter::{EventFilter, Range};
use crate::heapview::SiteSort;
use crate::lists::Chosen;
use crate::palette::{ColorMode, KeyedHues};
use crate::ramview::RamView;
use crate::timeview::TimeView;

/// How far from memory without a name one with a name is looked for, in mappings.
const NEAR: usize = 1000;

/// How the user looked at a run of the program.
pub struct Look {
    tab: Tab,
    help: HelpTab,
    grid: GridState,
    sought: Option<Sought>,
    color_mode: ColorMode,
    keyed: KeyedHues,
    minimap: bool,
    inspector: bool,
    hold_timeline: bool,
    timeline: bool,
    ram: bool,
    mappings: SortKey,
    sites: SiteSort,
    open_site: Option<String>,
    site: Option<SitesThing>,
    filter: EventFilter,
    search: Option<Search>,
}

/// Where the cursor was in the last run, for it to go there in this one.
#[derive(Clone, Debug)]
pub(super) struct Sought {
    place: Landmark,
    /// The hex view was open there.
    hex: bool,
    /// How many rows of the screen were above it.
    above: Option<u64>,
    /// The address that this is now, or the nearest to it that there is yet.
    target: Option<u64>,
    /// Where the cursor was put for that.
    put: Option<u64>,
    /// The very place was found, in the program that was executed then.
    found: Option<Option<u64>>,
}

/// A place in a program's memory that another run of it has at another address.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Landmark {
    /// The name of its mapping. Memory without a name has that of the nearest mapping
    /// with one.
    name: String,
    perms: Perms,
    /// Which of the mappings with this name and these permissions that is.
    nth: usize,
    at: At,
}

/// Where a place is, seen from the mapping that has the name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum At {
    /// So far into its file.
    InFile(u64),
    /// So far above its start.
    FromStart(u64),
    /// So far below its end: the stack grows downwards.
    FromEnd(u64),
    /// In memory without a name above its end, all three so far from there.
    Above { addr: u64, start: u64, end: u64 },
    /// The same below its start.
    Below { addr: u64, start: u64, end: u64 },
}

impl Landmark {
    /// What stays the same of `addr`, if anything is mapped there.
    fn of(model: &Model, addr: u64) -> Option<Landmark> {
        let vma = model.vma_at(addr)?;
        let (named, at) = match &vma.name {
            None => beside(model, vma, addr)?,
            Some(_) if vma.is_file_backed() => (vma, At::InFile(vma.offset.wrapping_add(addr - vma.start))),
            Some(_) if vma.kind == VmaKind::Stack => (vma, At::FromEnd(vma.end - addr)),
            Some(_) => (vma, At::FromStart(addr - vma.start)),
        };
        let mut place = Landmark { name: name_of(named)?.to_string(), perms: named.perms, nth: 0, at };
        place.nth = place.mappings(model).take_while(|v| v.start < named.start).count();
        Some(place)
    }

    /// The mappings with its name and permissions.
    fn mappings<'a>(&'a self, model: &'a Model) -> impl Iterator<Item = &'a Vma> {
        model.vmas().filter(|v| v.perms == self.perms && name_of(v) == Some(&self.name))
    }

    /// Its address in `model`, and whether this is the very place. Where the mapping
    /// does not reach that far, it is the nearest address in it.
    fn find(&self, model: &Model) -> Option<(u64, bool)> {
        let named = || self.mappings(model).nth(self.nth);
        let nameless = |addr: Option<u64>, start: Option<u64>, end: Option<u64>| {
            // The same memory as before begins or ends where that did.
            let same = |v: &&Vma| v.name.is_none() && (Some(v.start) == start || Some(v.end) == end);
            addr.filter(|&addr| model.vma_at(addr).as_ref().is_some_and(same)).map(|addr| (addr, true))
        };
        match self.at {
            At::InFile(offset) => {
                let from_there = |v: &Vma| offset.abs_diff(offset.clamp(v.offset, v.offset.saturating_add(last(v))));
                let of_file = model.vmas().filter(|v| v.is_file_backed() && name_of(v) == Some(&self.name));
                // A page can be mapped twice, as the end of one part of the file and as
                // the start of the next.
                let nearest = of_file.min_by_key(|v| (from_there(v) > 0, v.perms != self.perms, from_there(v)))?;
                let into = offset.saturating_sub(nearest.offset).min(last(nearest));
                Some((nearest.start + into, from_there(nearest) == 0))
            }
            At::FromStart(far) => named().map(|v| (v.start + far.min(last(v)), far <= last(v))),
            At::FromEnd(far) => named().map(|v| (v.end - far.min(v.len()), far <= v.len())),
            At::Above { addr, start, end } => {
                let from = named()?.end;
                nameless(from.checked_add(addr), from.checked_add(start), from.checked_add(end))
            }
            At::Below { addr, start, end } => {
                let from = named()?.start;
                nameless(from.checked_sub(addr), from.checked_sub(start), from.checked_sub(end))
            }
        }
    }
}

/// The name of `vma` as the next run has it, for which the program's file can have been
/// replaced since.
fn name_of(vma: &Vma) -> Option<&str> {
    vma.name.as_deref().map(file_path)
}

/// How far its last byte is from its start.
fn last(vma: &Vma) -> u64 {
    vma.len().saturating_sub(1)
}

/// Where `addr` in the nameless `vma` is, seen from the nearest mapping with a name. The
/// libraries and what a program maps after them are as far apart in every run, and the
/// program's variables follow its file. What memlive's agent has there is no landmark.
fn beside<'a>(model: &'a Model, vma: &Vma, addr: u64) -> Option<(&'a Vma, At)> {
    let named = |v: &&Vma| v.name.is_some() && !v.is_the_agents();
    let lower = std::iter::successors(model.prev_vma(vma.start), |v| model.prev_vma(v.start)).take(NEAR).find(named);
    let upper = std::iter::successors(model.next_vma(vma.start), |v| model.next_vma(v.start)).take(NEAR).find(named);
    let above = lower.map(|v| {
        let far = |at: u64| at.saturating_sub(v.end);
        (far(vma.start), (v, At::Above { addr: far(addr), start: far(vma.start), end: far(vma.end) }))
    });
    let below = upper.map(|v| {
        let far = |at: u64| v.start.saturating_sub(at);
        (far(vma.end), (v, At::Below { addr: far(addr), start: far(vma.start), end: far(vma.end) }))
    });
    above.into_iter().chain(below).min_by_key(|&(far, _)| far).map(|(_, place)| place)
}

impl Look {
    /// How `app` looks at its program.
    pub fn of(app: &App) -> Look {
        // It names a thread or addresses of this run.
        let filter = &app.events.filter;
        let names_none = filter.tid.is_none() && !matches!(filter.range, Range::Fixed(..));
        let goes_on = |search: &&Search| !matches!(search.query, Query::Thread(_) | Query::Places(_));
        Look {
            tab: app.tab,
            help: app.help.clone(),
            grid: app.grid.clone().for_the_next_run(),
            sought: app.sought_next(),
            color_mode: match app.color_mode {
                // The baseline ends.
                ColorMode::Diff => ColorMode::Site,
                mode => mode,
            },
            keyed: app.keyed.borrow().of_names(),
            minimap: app.minimap,
            inspector: app.inspector.open,
            hold_timeline: app.hold_timeline,
            timeline: app.time_view.is_some(),
            ram: app.ram_view.is_some(),
            mappings: app.mappings.sort,
            sites: app.sites.sort,
            open_site: app.sites.open.clone(),
            site: app.sites.chosen.kept(app.sites.selected).cloned(),
            filter: if names_none { filter.clone() } else { EventFilter::default() },
            search: app.search.as_ref().filter(goes_on).map(|search| Search::new(search.query.clone(), &search.text)),
        }
    }
}

impl App {
    /// Shows a run of the program that begins as the user looked at the last one.
    pub fn look_as(&mut self, look: Look) {
        (self.tab, self.help, self.grid, self.sought) = (look.tab, look.help, look.grid, look.sought);
        (self.color_mode, self.keyed) = (look.color_mode, look.keyed.into());
        (self.minimap, self.inspector.open) = (look.minimap, look.inspector);
        self.hold_timeline = look.hold_timeline;
        self.time_view = look.timeline.then(TimeView::default);
        self.ram_view = (look.ram && self.computer.is_some()).then(|| RamView::new(None));
        (self.mappings.sort, self.sites.sort, self.sites.open) = (look.mappings, look.sites, look.open_site);
        self.sites.chosen = Chosen::awaiting(look.site);
        (self.events.filter, self.search) = (look.filter, look.search);
    }

    /// Where the cursor is to go in the next run, if the user put it anywhere.
    fn sought_next(&self) -> Option<Sought> {
        if let Some(sought) = self.sought.as_ref().filter(|sought| !self.has_moved(sought)) {
            // This run may have ended before there was such a place.
            return Some(Sought { target: None, put: None, found: None, ..sought.clone() });
        }
        let addr = match (&self.hex, self.cursor_cell()?) {
            (Some(hex), _) => hex.cursor,
            (None, _) if self.grid.is_where_it_was_put() => return None,
            (None, (start, end)) => {
                let aim = self.grid.aim.filter(|aim| (start..end).contains(aim) && self.view().vma_at(*aim).is_some());
                let first = || self.view().overlapping(start, end).next().map(|v| v.start.max(start));
                aim.or_else(first)?
            }
        };
        let place = Landmark::of(self.view(), addr)?;
        let above = self.rows_above_cursor();
        Some(Sought { place, hex: self.hex.is_some(), above, target: None, put: None, found: None })
    }

    /// Whether the user has moved the cursor from where it was put for `sought`, or done
    /// something there.
    fn has_moved(&self, sought: &Sought) -> bool {
        let used = self.picked.is_some() || self.selection.is_some() || self.hex.is_some();
        used || self.grid.cursor != sought.put && !self.grid.is_where_it_was_put()
    }

    /// Has the cursor go to its place of the last run, or as near to it as the program
    /// has memory yet. For each frame of the map, before the cursor is placed at its
    /// start.
    pub(super) fn seek_place(&mut self) {
        let Some(mut sought) = self.sought.take() else { return };
        if self.has_moved(&sought) {
            return;
        }
        let executed = self.view().execs().last().map(|&(at, _)| at);
        if sought.found != Some(executed) {
            let place = sought.place.find(self.view());
            sought.target = place.map(|(addr, _)| addr);
            sought.found = place.filter(|&(_, whole)| whole).map(|_| executed);
            if place.is_none() && sought.put.take().is_some() {
                // Another program was executed, which has yet to map it.
                self.grid.forget_cursor();
            }
        }
        if let Some(target) = sought.target {
            sought.put = Some(self.geometry().cell_base(target));
            let goes = self.grid.cursor != sought.put;
            (self.grid.cursor, self.grid.aim) = (sought.put, Some(target));
            if goes {
                self.put_cursor_below(sought.above);
            }
        }
        self.sought = Some(sought);
    }

    /// Whether the hex view opens again: it was open in the last run, and the cursor is
    /// at the same place now.
    pub(super) fn is_back_at_bytes(&self) -> bool {
        let is_there = |sought: &Sought| sought.hex && sought.found.is_some() && !self.has_moved(sought);
        self.tab == Tab::Map && self.sought.as_ref().is_some_and(is_there)
    }

    /// Opens it if so. Returns whether it did.
    pub(super) fn open_bytes_again(&mut self) -> bool {
        let opens = self.is_back_at_bytes();
        if opens {
            self.sought = None;
            self.open_hex();
        }
        opens
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;
    use crate::app::TargetSummary;
    use mlv_core::memory::MemoryReader;
    use mlv_core::vma::classify;
    use mlv_core::{Body, Event, Source};
    use ratatui::crossterm::event::{KeyCode, KeyEvent};

    const PAGE: u64 = 4096;

    /// A mapping: its start and end, permissions, the place in its file, and name. One
    /// with a path is of a file.
    type Map = (u64, u64, &'static str, u64, &'static str);

    fn vma((start, end, perms, offset, name): Map) -> Vma {
        let perms = Perms::parse(perms).unwrap();
        let inode = name.starts_with('/').into();
        let name = Some(name).filter(|name| !name.is_empty());
        let kind = classify(perms, inode, name);
        Vma { start, end, perms, offset, dev: (0, 0), inode, name: name.map(Into::into), kind }
    }

    /// The memory of a program whose file is mapped from `program` on, its heap from
    /// `heap`, its libraries from `libraries` and its stack below `stack`.
    fn memory(program: u64, heap: u64, libraries: u64, stack: u64) -> [Map; 9] {
        [
            (program, program + 0x4000, "r--p", 0, "/srv/server"),
            (program + 0x4000, program + 0x9000, "r-xp", 0x4000, "/srv/server"),
            (program + 0xa000, program + 0xc000, "rw-p", 0x9000, "/srv/server"),
            (program + 0xc000, program + 0x20000, "rw-p", 0, ""),
            (heap, heap + 0x40000, "rw-p", 0, "[heap]"),
            // A large block, and the variables of a library.
            (libraries - 0x100000, libraries, "rw-p", 0, ""),
            (libraries, libraries + 0x20000, "r-xp", 0, "/usr/lib/libc.so.6"),
            (libraries + 0x20000, libraries + 0x24000, "rw-p", 0, ""),
            (stack - 0x21000, stack, "rw-p", 0, "[stack]"),
        ]
    }

    const OLD: [u64; 4] = [0x5555_5555_0000, 0x5555_5560_0000, 0x7fff_f7a0_0000, 0x7fff_ffff_f000];
    const NEW: [u64; 4] = [0x5614_2233_0000, 0x5614_3a00_0000, 0x7f12_3450_0000, 0x7ffc_1234_5000];

    fn of([program, heap, libraries, stack]: [u64; 4]) -> [Map; 9] {
        memory(program, heap, libraries, stack)
    }

    fn model(maps: &[Map]) -> Model {
        let mut model = Model::default();
        maps.iter().for_each(|&map| model.apply(Event::new(1, Source::ProcPoll, Body::map(vma(map)))));
        model
    }

    /// Where `addr` of the old run is in one with `maps`.
    fn goes_to(addr: u64, maps: &[Map]) -> Option<(u64, bool)> {
        Landmark::of(&model(&of(OLD)), addr).unwrap().find(&model(maps))
    }

    #[test]
    fn a_place_is_found_at_other_addresses() {
        let new = of(NEW);
        let places = [
            ("the program's code", OLD[0] + 0x5123, NEW[0] + 0x5123),
            ("its data, whose file goes on where the code ends", OLD[0] + 0xb010, NEW[0] + 0xb010),
            ("its variables, which have no name", OLD[0] + 0x1_1238, NEW[0] + 0x1_1238),
            ("the heap", OLD[1] + 0x2_3450, NEW[1] + 0x2_3450),
            ("a large block below the libraries", OLD[2] - 0x5000, NEW[2] - 0x5000),
            ("a library", OLD[2] + 0x1_0000, NEW[2] + 0x1_0000),
            ("its variables", OLD[2] + 0x2_1000, NEW[2] + 0x2_1000),
            ("the stack, from its end", OLD[3] - 0x1238, NEW[3] - 0x1238),
        ];
        for (what, old, expected) in places {
            assert_eq!(goes_to(old, &new), Some((expected, true)), "{what}");
        }
    }

    /// Of a heap that has yet to grow and a stack that has, the nearest address there is.
    /// Other memory than before is no place at all.
    #[test]
    fn a_place_that_is_not_there_yet_is_the_nearest_or_none() {
        let [mut new, mut none] = [of(NEW); 2];
        new[4].1 = NEW[1] + 0x1_0000;
        assert_eq!(goes_to(OLD[1] + 0x2_3450, &new), Some((NEW[1] + 0xffff, false)));
        new[8].0 = NEW[3] - 0x4000;
        assert_eq!(goes_to(OLD[3] - 0x2_0000, &new), Some((NEW[3] - 0x4000, false)));
        assert_eq!(goes_to(OLD[1] + 0x2_3450, &new[..4]), None, "no heap yet");
        // The large block is another one: it neither begins nor ends where that did.
        (none[5].0, none[5].1) = (NEW[2] - 0x9000, NEW[2] - 0x1000);
        assert_eq!(goes_to(OLD[2] - 0x5000, &none), None, "another block");
    }

    /// The program was compiled anew while it ran: its file has another inode, and the
    /// kernel says of the old one that it was deleted.
    #[test]
    fn a_program_compiled_anew_has_the_same_name() {
        let old = of(OLD).map(|(start, end, perms, offset, name)| {
            let name = if name == "/srv/server" { "/srv/server (deleted)" } else { name };
            (start, end, perms, offset, name)
        });
        let place = Landmark::of(&model(&old), OLD[0] + 0x5123).unwrap();
        assert_eq!(place.find(&model(&of(NEW))), Some((NEW[0] + 0x5123, true)));
    }

    /// The second mapping of a name is found as the second one.
    #[test]
    fn mappings_of_one_name_are_told_apart() {
        let pools = |at: u64| -> [Map; 2] {
            let pool = |at| (at, at + 0x8000, "rw-p", 0, "[anon:pool]");
            [pool(at), pool(at + 0x1_0000)]
        };
        let place = Landmark::of(&model(&pools(0x10_0000)), 0x11_2345).unwrap();
        assert_eq!(place.find(&model(&pools(0x70_0000))), Some((0x71_2345, true)));
        assert_eq!(place.find(&model(&pools(0x70_0000)[..1])), None, "only the first is there");
    }

    /// A session of a program with this memory, on a map of 16 by 10 cells of a page.
    fn session(maps: &[Map]) -> App {
        let mut app = App::new(TargetSummary::default());
        (app.grid.fit, app.grid.bytes_per_cell) = (false, PAGE);
        show(&mut app, maps);
        app
    }

    /// Maps `maps` in the program of `app` and has the map drawn.
    fn show(app: &mut App, maps: &[Map]) {
        maps.iter().for_each(|&map| app.apply_live(Event::new(1, Source::ProcPoll, Body::map(vma(map)))));
        app.prepare_grid(16, 10);
    }

    fn press(app: &mut App, code: KeyCode) {
        app.handle_key(KeyEvent::from(code));
        app.prepare_grid(16, 10);
    }

    /// What the next run shows first, of a session whose cursor went to `addr`.
    fn next_run(addr: u64) -> (App, Option<u64>) {
        let mut last = session(&of(OLD));
        last.jump_to(addr);
        last.prepare_grid(16, 10);
        let above = last.rows_above_cursor();
        let mut app = App::new(TargetSummary::default());
        app.look_as(Look::of(&last));
        app.prepare_grid(16, 10);
        (app, above)
    }

    #[test]
    fn the_cursor_goes_where_it_was_as_soon_as_that_is_there() {
        let (mut app, above) = next_run(OLD[1] + 0x2_3450);
        assert_eq!(app.grid.bytes_per_cell, PAGE, "the scale stays");
        let new = of(NEW);
        show(&mut app, &new[..4]);
        assert_eq!(app.grid.cursor, Some(NEW[0]), "without a heap, at the start of the memory");
        let (start, _, perms, offset, name) = new[4];
        show(&mut app, &[(start, start + 0x1_0000, perms, offset, name)]);
        assert_eq!(app.grid.cursor, Some(NEW[1] + 0xf000), "at the end of a heap that has yet to grow");
        show(&mut app, &new[4..]);
        assert_eq!(app.grid.cursor, Some(NEW[1] + 0x2_3000));
        assert_eq!(app.grid.aim, Some(NEW[1] + 0x2_3450), "the exact address, for zooming in");
        assert_eq!(app.rows_above_cursor(), above, "in the same row of the screen");
        press(&mut app, KeyCode::Right);
        assert_eq!(app.grid.cursor, Some(NEW[1] + 0x2_4000), "from here on the user moves it");
    }

    #[test]
    fn the_cursor_stays_where_the_user_moves_it_meanwhile() {
        let (mut app, _) = next_run(OLD[1] + 0x2_3450);
        let new = of(NEW);
        show(&mut app, &new[..4]);
        press(&mut app, KeyCode::Right);
        show(&mut app, &new[4..]);
        assert_eq!(app.grid.cursor, Some(NEW[0] + PAGE));
    }

    /// Nobody moved it: it stands at the start of the memory, in this run too.
    #[test]
    fn a_cursor_that_was_never_moved_starts_at_the_start() {
        let last = session(&of(OLD));
        let mut app = App::new(TargetSummary::default());
        app.look_as(Look::of(&last));
        show(&mut app, &of(NEW));
        assert_eq!(app.grid.cursor, Some(NEW[0]));
    }

    /// A run that ends before it has such memory hands the place on, and so does one in
    /// which the cursor went there by itself.
    #[test]
    fn a_place_goes_on_through_several_runs() {
        let (mut second, _) = next_run(OLD[1] + 0x2_3450);
        show(&mut second, &of(NEW)[..4]);
        let mut third = App::new(TargetSummary::default());
        third.look_as(Look::of(&second));
        show(&mut third, &of(NEW));
        assert_eq!(third.grid.cursor, Some(NEW[1] + 0x2_3000));
        let mut fourth = App::new(TargetSummary::default());
        fourth.look_as(Look::of(&third));
        show(&mut fourth, &of(OLD));
        assert_eq!((fourth.grid.cursor, fourth.grid.aim), (Some(OLD[1] + 0x2_3000), Some(OLD[1] + 0x2_3450)));
    }

    /// Memory that holds nothing but zeros.
    struct Zeros;

    impl MemoryReader for Zeros {
        fn read(&self, _: u64, buf: &mut [u8]) -> Result<usize, String> {
            buf.fill(0);
            Ok(buf.len())
        }
    }

    /// The hex view was open: it opens again once that memory is there, unless the user
    /// has gone elsewhere.
    #[test]
    fn the_bytes_are_shown_again_where_they_were() {
        let mut last = session(&of(OLD)).with_memory(Box::new(Zeros));
        last.jump_to(OLD[1] + 0x2_3450);
        last.prepare_grid(16, 10);
        press(&mut last, KeyCode::Char('x'));
        press(&mut last, KeyCode::Right);
        let begins = || {
            let mut app = App::new(TargetSummary::default()).with_memory(Box::new(Zeros));
            app.look_as(Look::of(&last));
            show(&mut app, &of(NEW)[..4]);
            app.tick(Duration::ZERO);
            assert!(app.hex.is_none(), "there is no heap yet");
            app
        };
        let mut stays = begins();
        show(&mut stays, &of(NEW)[4..]);
        assert!(stays.tick_at(Instant::now()).is_some(), "it opens though nothing else happens");
        stays.tick(Duration::ZERO);
        assert_eq!(stays.hex.as_ref().map(|hex| hex.cursor), Some(NEW[1] + 0x2_3451));
        let mut goes = begins();
        press(&mut goes, KeyCode::Right);
        show(&mut goes, &of(NEW)[4..]);
        goes.tick(Duration::ZERO);
        assert!(goes.hex.is_none());
    }

    /// The program executes another one, whose heap is elsewhere.
    #[test]
    fn the_place_is_looked_for_again_in_the_next_program_it_executes() {
        let (mut app, _) = next_run(OLD[1] + 0x2_3450);
        show(&mut app, &of(OLD));
        assert_eq!(app.grid.cursor, Some(OLD[1] + 0x2_3000));
        for map in of(OLD) {
            app.apply_live(Event::new(2, Source::ProcPoll, Body::unmap(map.0, map.1 - map.0)));
        }
        app.apply_live(Event::new(2, Source::ProcPoll, Body::Exec { name: "server".into() }));
        show(&mut app, &of(NEW)[..4]);
        assert_eq!(app.grid.cursor, Some(NEW[0]), "it has no heap yet");
        show(&mut app, &of(NEW)[4..]);
        assert_eq!(app.grid.cursor, Some(NEW[1] + 0x2_3000));
    }

    /// The tab, the scale, the colors, the order of the lists and what is searched for
    /// go on. A thread, an address, the baseline and a selection end with the run.
    #[test]
    fn what_names_nothing_of_the_old_run_goes_on() {
        let mut last = session(&of(OLD));
        (last.minimap, last.inspector.open, last.grid.hilbert) = (true, true, true);
        (last.tab, last.color_mode) = (Tab::Sites, ColorMode::Diff);
        (last.mappings.sort, last.sites.sort) = (SortKey::Rss, SiteSort::Churn);
        last.sites.open = Some("grow".into());
        last.sites.chosen.hold(0, SitesThing::Site("main".into()));
        last.events.filter = EventFilter::parse("heap cell").unwrap();
        last.search = Some(Search::new(Query::Text("grow".into()), "grow"));
        last.selection = Some(OLD[1]);
        let mut app = App::new(TargetSummary::default());
        app.look_as(Look::of(&last));
        assert_eq!((app.tab, app.color_mode), (Tab::Sites, ColorMode::Site), "the baseline ended");
        assert_eq!((app.mappings.sort, app.sites.sort), (SortKey::Rss, SiteSort::Churn));
        assert_eq!(app.sites.open.as_deref(), Some("grow"));
        assert_eq!(app.sites.chosen.kept(0), Some(&SitesThing::Site("main".into())));
        assert_eq!(app.events.filter, last.events.filter);
        assert_eq!(app.search.as_ref().map(|s| s.text.as_str()), Some("grow"));
        assert!(app.minimap && app.inspector.open && app.grid.hilbert, "the switches of the map");
        assert_eq!(app.selection, None);

        last.events.filter = EventFilter::parse("heap t 1234").unwrap();
        last.search = Some(Search::new(Query::Thread(1234), "tid 1234"));
        let mut app = App::new(TargetSummary::default());
        app.look_as(Look::of(&last));
        assert_eq!(app.events.filter, EventFilter::default(), "a thread of the last run");
        assert!(app.search.is_none(), "a thread of the last run");
    }
}
