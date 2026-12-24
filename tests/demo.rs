//! `memlive demo`: each scenario led through to its end, in a terminal of its
//! own, by the keys its hints name, by clicks on them there, and by the tour's
//! own key alone. The screen then has to show what each hint speaks of.
//!
//! A key that a hint names and that no longer does what it says leaves the tour
//! where it is, and the test waits in vain for the next hint.
#![cfg(feature = "collect")]

use std::io::Write;
use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use mlv_demo::SCENARIOS;
use mlv_testkit::terminal::{Screen, Terminal};
use mlv_testkit::{Need, skip};
use mlv_tui::tour::{BACK, Ends, NEXT, Scenario, keys, presses};
use ratatui::crossterm::event::KeyCode;

const MEMLIVE: &str = env!("CARGO_BIN_EXE_memlive");

/// The title of the list of scenarios.
const LIST: &str = "memlive demo · a guided tour";

/// The screens a scenario has to work on.
const SMALL: (u16, u16) = (80, 24);
const LARGE: (u16, u16) = (120, 44);

/// How long a hint's effect may take to show.
const PATIENCE: Duration = Duration::from_secs(40);

/// How often a key is pressed that a hint has pressed until something shows.
const MOST_PRESSES: usize = 12;

/// How a scenario is led through.
#[derive(Clone, Copy, PartialEq)]
enum By {
    /// By the keys that its hints name.
    ItsHints,
    /// By clicks on what they name, where the hint is drawn.
    Clicks,
    /// In a hurry: by the tour's own key alone.
    GoingOn,
}

/// What a screen has to show.
enum Seen {
    Text(&'static str),
    /// A row that has all of these.
    Row(&'static [&'static str]),
    /// The resident memory in the header, in MiB.
    RssOver(f64),
    RssUnder(f64),
}

use Seen::{Row, RssOver, RssUnder, Text};

/// What the session shows above each hint of a scenario, step by step.
const SHOWN: &[(&str, &[&[Seen]])] = &[
    (
        "map",
        &[
            &[Text("per cell")],
            &[Text("per cell")],
            &[Text("sorted by address")],
            &[Text("sorted by size"), Text("512M"), RssUnder(16.0)],
            &[Text("per cell")],
            &[Text("per row"), RssUnder(16.0)],
            &[RssOver(64.0)],
            &[RssUnder(48.0), RssOver(32.0)],
        ],
    ),
    (
        "leak",
        &[
            &[Text("9.4M in 1 block")],
            &[Text("9.4M"), Text("load_catalog")],
            &[Text("by live bytes"), Text("start_session")],
            &[Text("by growth rate"), Text("↗"), Text("start_session")],
            &[Text("by growth rate"), Text("start_session")],
            &[Text("serve_visitor")],
            &[Row(&["9.4M", "catalog"]), Text("nothing: these blocks leaked")],
            &[Text("leak scan"), Row(&["start_session", "\"visitor 1: 1 chair\""])],
        ],
    ),
    (
        "rewind",
        &[
            &[Text("3.8M in 200 blocks"), RssUnder(16.0)],
            &[Text("peak RSS 6"), RssUnder(16.0)],
            &[Text("RSS memory in RAM")],
            &[Text("the report is complete at")],
            &[Text("PAST"), RssOver(60.0)],
            &[Text("PAST"), Text("make_report"), Text("60M")],
            &[Text("PAST"), Text(" event ")],
            &[Text("LIVE"), RssUnder(16.0)],
        ],
    ),
    (
        "use-after-free",
        &[
            &[Text("48B in 1 block")],
            &[Text("match 1 of 1 for log_in"), Text("48 B")],
            &[Text("alice"), Text("u64 100"), Text("0x64")],
            &[Text("alice"), Text("0B in 0 blocks")],
            &[Text("a piano"), Text("48B in 1 block")],
            &[Text("log_in"), Text("free"), Text("place_order")],
            &[Text("2 found")],
        ],
    ),
    (
        "fragmentation",
        &[
            &[Text("19.1M in 20000 blocks")],
            &[Text("19.1M in use"), Text("19.2M"), RssOver(19.0)],
            &[Text("1.9M in use"), Text("free but still in RAM"), RssOver(19.0)],
            &[Text("[heap]")],
            &[Text("128 B per cell")],
            &[Text("color by page state"), RssOver(19.0)],
            &[RssUnder(16.0), RssOver(8.0)],
        ],
    ),
    (
        "threshold",
        &[
            &[Text("2.8M in 9 blocks")],
            &[Text("mappings")],
            &[Text("sorted by RSS"), Text("2.0M")],
            &[Text("800K in 8 blocks"), Text("[heap]")],
            &[Text("2.8M in 9 blocks"), Row(&[" 2.", "[heap]"])],
            &[Text("Press W to walk the heap")],
            &[Text("mmap threshold 2.0M")],
        ],
    ),
    (
        "arenas",
        &[
            &[Text("in 200 blocks")],
            &[Text("threads · 1"), Text("main arena")],
            &[Text("threads · 4"), Text("main arena")],
            &[Text("main ([heap])"), Text("391.5K"), Text("390.6K")],
            &[Text("in 203 blocks"), Text("0B")],
        ],
    ),
    (
        "fork",
        &[
            &[Text("8M in 1 block")],
            &[Text("match 1 of 1 for load_prices")],
            &[Text(" KiB per cell")],
            &[Text("color by sharing")],
            &[Text("processes")],
            &[Text("processes")],
            &[Text("child of")],
        ],
    ),
    (
        "secret",
        &[
            &[Text("64B in 1 block")],
            &[Text("of 2 for \"correct horse\""), Text("ask_password")],
            &[Text("of 2 for \"correct horse\""), Text("[heap]")],
            &[Text("0B in 0 blocks")],
            &[Text("match 1 of 1 for \"correct horse\""), Text("[heap]")],
        ],
    ),
];

/// memlive in a terminal of its own, ended when dropped.
struct Session(Terminal);

impl Deref for Session {
    type Target = Terminal;

    fn deref(&self) -> &Terminal {
        &self.0
    }
}

impl DerefMut for Session {
    fn deref_mut(&mut self) -> &mut Terminal {
        &mut self.0
    }
}

impl Session {
    /// Starts `memlive demo ARGS`, which puts its files under `runtime`.
    fn start(args: &[&str], size: (u16, u16), runtime: &Path) -> Session {
        let mut cmd = Command::new(MEMLIVE);
        cmd.env("MEMLIVE_GRAPHICS", "off").env("TERM", "xterm-256color");
        // As root the program goes under the temporary directory.
        cmd.env("XDG_RUNTIME_DIR", runtime).env("TMPDIR", runtime);
        cmd.arg("demo").args(args);
        Session(Terminal::start(&mut cmd, size, PATIENCE))
    }

    /// Presses the key a hint calls `name`.
    fn press(&mut self, name: &str) {
        let mut bytes = Vec::new();
        for key in presses(name) {
            match key.code {
                KeyCode::Char(c) => bytes.extend(c.to_string().bytes()),
                KeyCode::Enter => bytes.push(b'\r'),
                KeyCode::Tab => bytes.push(b'\t'),
                KeyCode::Esc => bytes.push(0x1b),
                KeyCode::Backspace => bytes.push(0x7f),
                KeyCode::Up => bytes.extend(b"\x1b[A"),
                KeyCode::Down => bytes.extend(b"\x1b[B"),
                KeyCode::Right => bytes.extend(b"\x1b[C"),
                KeyCode::Left => bytes.extend(b"\x1b[D"),
                other => panic!("no bytes for {other:?}"),
            }
        }
        self.terminal.write_all(&bytes).expect("a key");
    }

    /// Clicks on column `x` of row `y`.
    fn click(&mut self, (x, y): (usize, usize)) {
        let at = format!("\x1b[<0;{};{}", x + 1, y + 1);
        self.terminal.write_all(format!("{at}M{at}m").as_bytes()).expect("a click");
    }

    /// Takes the key that `hint` names as its `nth`.
    fn take(&mut self, by: By, hint: &str, nth: usize) {
        match by {
            By::Clicks => self.click(place_of(&self.screen, hint, nth)),
            By::ItsHints | By::GoingOn => self.press(keys(hint).nth(nth).expect("a key")),
        }
    }

    /// Has the tour go on.
    fn go_on(&mut self, by: By) {
        if by != By::Clicks {
            return self.press(&NEXT.to_string());
        }
        // Two clicks in one place are a double click if they come too fast, and
        // that goes on by one hint.
        std::thread::sleep(Duration::from_millis(450));
        self.read();
        let y = self.screen.rows.len() - 3;
        let row: String = self.screen.rows[y].iter().collect();
        let before = row.split(&format!("{NEXT} next")).next().expect("a part");
        self.click((before.chars().count(), y));
    }

    /// Leaves the list, and memlive with it.
    fn leave(mut self) {
        self.until_text(LIST);
        self.press("q");
        self.ends();
    }
}

/// A directory of the test's own, removed when dropped.
struct Dir(PathBuf);

impl Dir {
    fn new(what: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!("memlive-tour-{what}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).expect("a directory");
        Dir(dir)
    }

    fn holds(&self) -> Vec<String> {
        let entries = std::fs::read_dir(&self.0).expect("the directory");
        entries.map(|e| e.expect("an entry").file_name().to_string_lossy().into_owned()).collect()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The hint's rows at the bottom of the screen, and the session's above them.
fn parts(screen: &Screen) -> (String, String) {
    let text = screen.text();
    let lines: Vec<&str> = text.lines().collect();
    let (session, band) = lines.split_at(lines.len() - 3);
    (session.join("\n"), band.join(" ").split_whitespace().collect::<Vec<_>>().join(" "))
}

/// Where the `nth` key that `hint` names is drawn: the two last rows have its
/// words in their order, with blanks and a line's end between them.
fn place_of(screen: &Screen, hint: &str, nth: usize) -> (usize, usize) {
    let rows = screen.rows.len() - 2..screen.rows.len();
    let cells = rows.flat_map(|y| (0..screen.columns).map(move |x| (x, y)));
    let before = hint.split('`').take(2 * nth + 1).flat_map(str::chars).filter(|c| *c != ' ').count();
    cells.filter(|&(x, y)| screen.rows[y][x] != ' ').nth(before).expect("the hint on the screen")
}

/// The resident memory in the header, in MiB.
fn rss(screen: &Screen) -> Option<f64> {
    let text = screen.text();
    let value = text.split_once(" RSS ")?.1.split_whitespace().next()?;
    let (number, unit) = value.split_at(value.len() - 1);
    let number: f64 = number.parse().ok()?;
    match unit {
        "K" => Some(number / 1024.0),
        "M" => Some(number),
        "G" => Some(number * 1024.0),
        _ => None,
    }
}

/// Leads `scenario` through to its end.
fn lead_through(scenario: &Scenario, size: (u16, u16), by: By) {
    let shown = SHOWN.iter().find(|(name, _)| *name == scenario.name).expect("what its steps show").1;
    assert_eq!(shown.len(), scenario.steps.len(), "{}: what each step shows", scenario.name);
    let runtime = Dir::new(scenario.name);
    let mut memlive = Session::start(&[scenario.name], size, &runtime.0);
    for (i, (step, shown)) in scenario.steps.iter().zip(shown).enumerate() {
        let hint = step.hint.replace('`', "");
        let place = format!("{} · {} of {}", scenario.title, i + 1, scenario.steps.len());
        memlive.until(&format!("{place}: {hint}"), |screen| {
            let (_, band) = parts(screen);
            band.contains(&place) && band.contains(&hint)
        });
        if by == By::GoingOn && matches!(step.ends, Ends::Read | Ends::Shown(..)) {
            // Who is in a hurry does not read it: what the hints after it need
            // is for the tour to wait for.
            memlive.press(&NEXT.to_string());
            continue;
        }
        for seen in *shown {
            let what = match seen {
                Text(text) => format!("{text:?}"),
                Row(all) => format!("a row with {all:?}"),
                RssOver(mib) => format!("more than {mib} MiB in RAM"),
                RssUnder(mib) => format!("less than {mib} MiB in RAM"),
            };
            memlive.until(&format!("{what} above hint {} of {}", i + 1, scenario.name), |screen| match seen {
                Text(text) => parts(screen).0.contains(text),
                Row(all) => parts(screen).0.lines().any(|row| all.iter().all(|text| row.contains(text))),
                RssOver(mib) => rss(screen).is_some_and(|rss| rss > *mib),
                RssUnder(mib) => rss(screen).is_some_and(|rss| rss < *mib),
            });
        }
        println!("{}", memlive.screen.text());
        let named = keys(step.hint).count();
        match step.ends {
            _ if by == By::GoingOn => memlive.go_on(by),
            Ends::Read | Ends::Shown(..) | Ends::Act => memlive.go_on(by),
            Ends::Done(_) => (0..named).for_each(|nth| memlive.take(by, step.hint, nth)),
            // Once more than it takes would undo it: the screen is given the
            // time to show what a press did.
            Ends::Until(_) => {
                let next = format!("· {} of", i + 2);
                let pressed = (0..MOST_PRESSES).any(|_| {
                    memlive.take(by, step.hint, named - 1);
                    memlive.shows_within(Duration::from_secs(1), |screen| parts(screen).1.contains(&next))
                });
                assert!(pressed, "{hint:?} led nowhere:\n{}", memlive.screen.text());
            }
        }
    }
    memlive.until_text(&format!("✓ {}", scenario.name));
    memlive.leave();
}

/// Whether memlive was built with all that the demo needs; else the test skips.
fn can_run() -> bool {
    if !mlv_trace::agent::built_in() {
        skip(Need::Agent, "memlive was built without the preload agent");
    } else if mlv_demo::PROGRAM.is_empty() {
        skip(Need::Gcc, "memlive was built without the demo's program");
    } else {
        return true;
    }
    false
}

fn on_both_screens(name: &str) {
    if !can_run() {
        return;
    }
    let scenario = mlv_demo::scenario(name).expect("a scenario");
    lead_through(scenario, SMALL, By::ItsHints);
    lead_through(scenario, LARGE, By::Clicks);
    lead_through(scenario, SMALL, By::GoingOn);
}

#[test]
fn map() {
    on_both_screens("map");
}

#[test]
fn leak() {
    on_both_screens("leak");
}

#[test]
fn rewind() {
    on_both_screens("rewind");
}

#[test]
fn use_after_free() {
    on_both_screens("use-after-free");
}

#[test]
fn fragmentation() {
    on_both_screens("fragmentation");
}

#[test]
fn threshold() {
    on_both_screens("threshold");
}

#[test]
fn arenas() {
    on_both_screens("arenas");
}

#[test]
fn fork() {
    on_both_screens("fork");
}

#[test]
fn secret() {
    on_both_screens("secret");
}

/// Each scenario of the list is led through by a test above.
#[test]
fn every_scenario_is_tested() {
    let tested: Vec<&str> = SHOWN.iter().map(|(name, _)| *name).collect();
    let listed: Vec<&str> = SCENARIOS.iter().map(|s| s.name).collect();
    assert_eq!(tested, listed);
}

/// The list starts what is chosen from it and comes back when that is left, at
/// any step, with what memlive has to say about the program's heap. In the end
/// nothing stays of the program. On the way a hint is read again.
#[test]
fn the_list_comes_back_after_a_scenario() {
    if !can_run() {
        return;
    }
    let runtime = Dir::new("list");
    let mut memlive = Session::start(&[], SMALL, &runtime.0);
    memlive.until_text(LIST);
    for scenario in SCENARIOS {
        memlive.until_text(scenario.title);
    }
    let leak = SCENARIOS.iter().position(|s| s.name == "leak").expect("a scenario");
    (0..leak).for_each(|_| memlive.press("↓"));
    memlive.press("Enter");
    memlive.until_text("· 1 of");
    memlive.until_text("to see which functions allocated");
    memlive.press("3");
    memlive.until_text("· 2 of");
    memlive.press(&BACK.to_string());
    memlive.until_text("· 1 of");
    memlive.press("q");
    memlive.until_text(LIST);
    memlive.until_text("leak · the report memlive prints when you quit");
    memlive.until_text("load_catalog leak.c:");
    assert!(!memlive.screen.text().contains('✓'), "not led through to its end:\n{}", memlive.screen.text());
    memlive.leave();
    assert!(runtime.holds().is_empty(), "left behind: {:?}", runtime.holds());
}

/// The tour's own key alone leads through, and from elsewhere back: to a tab, to
/// the present, and to the moment of the past that a step is about.
#[test]
fn the_way_back_leads_to_where_a_hint_is_true() {
    if !can_run() {
        return;
    }
    let runtime = Dir::new("back");
    let mut memlive = Session::start(&["rewind"], SMALL, &runtime.0);
    let go_on = NEXT.to_string();
    memlive.until_text("will create a report");
    memlive.press("space");
    memlive.until_text("This step continues in the present. Press $ to go there.");
    memlive.press(&go_on);
    memlive.until_text("will create a report");
    for step in 2..=6 {
        memlive.press(&go_on);
        memlive.until_text(&format!("· {step} of"));
    }
    memlive.until_text("make_report was using 60 MiB");
    memlive.press("$");
    memlive.until_text("This step is about an earlier moment. Press ; to go back to it.");
    assert!(memlive.screen.text().contains("LIVE"), "{}", memlive.screen.text());
    memlive.press(&go_on);
    memlive.until_text("make_report was using 60 MiB");
    memlive.until_text("PAST");
    memlive.press("5");
    memlive.until_text("This step continues in the Sites tab. Press 3 to go there.");
    memlive.press(&go_on);
    memlive.until_text("make_report was using 60 MiB");
    memlive.press("q");
    memlive.leave();
}

/// Brings a scenario to `step` by the tour's own key, as someone in a hurry
/// does.
fn go_to_step(memlive: &mut Session, step: usize) {
    for at in 1..step {
        // The key does nothing while the program starts, nor during an act.
        memlive.until(&format!("step {at}, ready to go on"), |screen| {
            let (_, band) = parts(screen);
            band.contains(&format!("· {at} of")) && band.contains("; next")
        });
        memlive.press(&NEXT.to_string());
    }
    memlive.until_text(&format!("· {step} of"));
}

/// The list of sites is the user's to sort: the leak is found in any order, and
/// what the tour waits for stands in the hint's place. The key of the step after
/// that acts on the row under the cursor, so that the tour first goes to the row
/// that the step is about.
#[test]
fn a_leak_is_found_in_any_order_of_the_list() {
    if !can_run() {
        return;
    }
    let runtime = Dir::new("sorted");
    let mut memlive = Session::start(&["leak"], SMALL, &runtime.0);
    go_to_step(&mut memlive, 4);
    memlive.until_text("by growth rate");
    memlive.press("s");
    memlive.until_text("by live bytes");
    memlive.press(&NEXT.to_string());
    memlive.until_text("Please wait until ↗ appears next to start_session.");
    memlive.until_text("· 5 of");
    memlive.until_text("This step is about start_session. Press ; to go back to it.");
    memlive.press(&NEXT.to_string());
    memlive.until_text("With the cursor on start_session");
    memlive.press(&NEXT.to_string());
    memlive.until_text("· 6 of");
    memlive.until_text("← serve_visitor");
    memlive.press("q");
    memlive.leave();
}

/// A step ends once its keys have acted on what its hint speaks of, not on what
/// the user has gone to instead. From there the tour leads back.
#[test]
fn who_looks_around_is_led_back_to_what_a_step_is_about() {
    if !can_run() {
        return;
    }
    let cases: [(&str, usize, &[&str], &str); 6] = [
        ("map", 4, &["j"], "the new 512 MiB"),
        ("map", 5, &["g", "[heap]", "Enter"], "the new 512 MiB"),
        ("rewind", 4, &["h"], "the mark that the program set"),
        ("use-after-free", 5, &["j", "j", "j", "j"], "the block that log_in allocated"),
        ("fragmentation", 5, &["g", "[stack]", "Enter"], "the heap"),
        ("fork", 2, &["g", "[stack]", "Enter"], "the price list"),
    ];
    for (name, step, astray, about) in cases {
        let scenario = mlv_demo::scenario(name).expect("a scenario");
        let hint = scenario.steps[step - 1].hint.replace('`', "");
        let runtime = Dir::new(&format!("astray-{name}-{step}"));
        let mut memlive = Session::start(&[name], SMALL, &runtime.0);
        go_to_step(&mut memlive, step);
        let shown = |memlive: &mut Session, hint: &str| {
            memlive.until(&format!("{name}, step {step}: {hint}"), |screen| {
                let (_, band) = parts(screen);
                band.contains(&format!("· {step} of")) && band.contains(hint)
            });
        };
        shown(&mut memlive, &hint);
        astray.iter().for_each(|key| memlive.press(key));
        shown(&mut memlive, &format!("This step is about {about}. Press ; to go back to it."));
        memlive.press(&NEXT.to_string());
        shown(&mut memlive, &hint);
        memlive.press(&NEXT.to_string());
        memlive.until_text(&format!("· {} of", step + 1));
        memlive.press("q");
        memlive.leave();
    }
}

/// A search that finds nothing, as one that was mistyped does, leaves the tour
/// where it is: the hint after it speaks of what was to be found.
#[test]
fn a_search_that_finds_nothing_ends_no_step() {
    if !can_run() {
        return;
    }
    let runtime = Dir::new("mistyped");
    let mut memlive = Session::start(&["use-after-free"], SMALL, &runtime.0);
    memlive.until_text("to find the memory block");
    ["/", "log_on", "Enter"].iter().for_each(|key| memlive.press(key));
    memlive.until_text("nothing matches log_on");
    let went_on = memlive.shows_within(Duration::from_millis(500), |screen| screen.text().contains("· 2 of"));
    assert!(!went_on, "{}", memlive.screen.text());
    ["/", "log_in", "Enter"].iter().for_each(|key| memlive.press(key));
    memlive.until_text("· 2 of");
    memlive.press("q");
    memlive.leave();
}

/// What `malloc_trim` gave back is what the last hint of `fragmentation` says,
/// page by page, a row of the map each: the first page holds a letter, and the
/// second none.
#[test]
fn the_pages_without_a_letter_went_back() {
    if !can_run() {
        return;
    }
    let runtime = Dir::new("trim");
    let mut memlive = Session::start(&["fragmentation"], SMALL, &runtime.0);
    go_to_step(&mut memlive, 7);
    memlive.until_text("malloc_trim gave back 9 MiB");
    // The line under the map that says what the cursor's cell looks like.
    let looks = |screen: &Screen, as_: &str| {
        let text = screen.text();
        text.lines().any(|line| line.starts_with(" looks ") && line.contains(as_))
    };
    memlive.until("the first page in RAM", |screen| looks(screen, " anon in RAM "));
    memlive.press("j");
    memlive.until("the second page out of RAM", |screen| looks(screen, " not in RAM "));
    memlive.press("q");
    memlive.leave();
}

/// A signal to end has memlive leave from the list and from a scenario alike,
/// without showing the list again, and take its program with it.
#[test]
fn a_signal_ends_the_list_and_a_scenario() {
    if !can_run() {
        return;
    }
    let runtime = Dir::new("signal");
    for (args, shown) in [(&[][..], LIST), (&["leak"], "to see which functions allocated")] {
        let mut memlive = Session::start(args, SMALL, &runtime.0);
        memlive.until_text(shown);
        // SAFETY: plain signal delivery to our own child.
        unsafe { libc::kill(memlive.program.id() as i32, libc::SIGTERM) };
        memlive.ends();
        assert!(runtime.holds().is_empty(), "left behind: {:?}", runtime.holds());
    }
}

/// A memlive that is killed cannot end its program, nor remove its file: the
/// program ends by itself, and the next memlive removes the file.
#[test]
fn a_memlive_that_was_killed_leaves_nothing_for_long() {
    if !can_run() {
        return;
    }
    let runtime = Dir::new("killed");
    let mut memlive = Session::start(&["leak"], SMALL, &runtime.0);
    memlive.until_text("· 1 of");
    memlive.until_text("to see which functions allocated");
    let program = runtime.0.join(format!("memlive-demo-{}", memlive.program.id())).join("leak");
    let runs = || {
        let processes = std::fs::read_dir("/proc").expect("/proc").flatten();
        processes.filter_map(|p| std::fs::read_link(p.path().join("exe")).ok()).any(|exe| exe == program)
    };
    assert!(runs(), "{}", program.display());
    drop(memlive);
    let deadline = Instant::now() + PATIENCE;
    while runs() {
        assert!(Instant::now() < deadline, "the program outlived memlive");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(program.exists());
    Session::start(&[], SMALL, &runtime.0).leave();
    assert!(runtime.holds().is_empty(), "left behind: {:?}", runtime.holds());
}
