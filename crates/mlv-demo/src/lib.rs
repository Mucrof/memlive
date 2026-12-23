//! The scenarios of `memlive demo`, and the program they lead through.
//!
//! The program is a small one in C (`program/`), which the build script
//! compiles and memlive embeds ([`PROGRAM`]). It does what a scenario shows an
//! act at a time, as the tour asks for it ([`mlv_tui::tour`]). Each scenario has
//! a file here, with its steps, and one there, with its acts.

use mlv_tui::App;
use mlv_tui::heapview::site_name;
use mlv_tui::tour::Scenario;

mod arenas;
mod fork;
mod fragmentation;
mod leak;
mod map;
mod rewind;
mod secret;
mod threshold;
mod use_after_free;

/// The program: an executable file, to be named as the scenario it is to run.
/// Empty where memlive was built without it.
pub static PROGRAM: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/demo"));

/// In the order of the list.
pub static SCENARIOS: &[Scenario] = &[
    map::SCENARIO,
    leak::SCENARIO,
    rewind::SCENARIO,
    use_after_free::SCENARIO,
    fragmentation::SCENARIO,
    threshold::SCENARIO,
    arenas::SCENARIO,
    fork::SCENARIO,
    secret::SCENARIO,
];

/// The scenario called `name`.
pub fn scenario(name: &str) -> Option<&'static Scenario> {
    SCENARIOS.iter().find(|s| s.name == name)
}

/// The first block that `function` has allocated, `[start, end)`.
fn block_of(app: &App, function: &str) -> Option<(u64, u64)> {
    let heap = app.view().heap();
    let mut blocks = heap.allocations();
    let (start, block) = blocks.find(|(_, block)| site_name(heap, block.stack).starts_with(function))?;
    Some((start, start + block.size.max(1)))
}

/// Whether a search (`/`) has found `n` matches and gone to one of them. One
/// that was mistyped finds none, and the hint after it would not be true.
fn is_at_match(app: &App, n: usize) -> bool {
    app.status().is_some_and(|s| s.starts_with("match ") && s.contains(&format!(" of {n} for ")))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::process::CommandExt;

    use mlv_testkit::{Need, skip};
    use mlv_tui::tour::{Ends, NEXT, fits, keys, title_fits};

    use super::*;

    /// Each hint can be read whole on the narrowest screen, and says which keys
    /// end its step: the tour's own where the user only goes on. The last one
    /// leaves.
    #[test]
    fn hints_fit_and_name_the_keys_that_end_their_steps() {
        for s in SCENARIOS {
            assert!(title_fits(s), "too long: {}", s.title);
            for step in s.steps {
                assert!(fits(step.hint), "{}: too long: {}", s.name, step.hint);
                if let Ends::Shown(_, waits_for) = step.ends {
                    assert!(fits(waits_for), "{}: too long: {waits_for}", s.name);
                }
                let named: Vec<_> = keys(step.hint).collect();
                let goes_on = named == [NEXT.to_string()];
                let only_goes_on = !matches!(step.ends, Ends::Done(_) | Ends::Until(_));
                assert!(!named.is_empty() && goes_on == only_goes_on, "{}: {}", s.name, step.hint);
            }
            let last = s.steps.last().expect("steps").hint;
            assert_eq!(keys(last).collect::<Vec<_>>(), ["q"], "{}: {last}", s.name);
        }
    }

    /// The program knows every scenario, and ends once nobody can ask it for
    /// more.
    #[test]
    fn the_program_has_every_scenario() {
        if PROGRAM.is_empty() {
            return skip(Need::Gcc, "the demo's program was not built");
        }
        let file = std::env::temp_dir().join(format!("mlv-demo-test-{}", std::process::id()));
        std::fs::write(&file, PROGRAM).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o700)).unwrap();
        let run = |name: &str| {
            let mut program = std::process::Command::new(&file);
            program.arg0(name).stdin(std::process::Stdio::null()).status().unwrap().code()
        };
        let ended: Vec<_> = SCENARIOS.iter().map(|s| (s.name, run(s.name))).collect();
        let unknown = run("no such scenario");
        std::fs::remove_file(&file).unwrap();
        assert!(ended.iter().all(|(_, code)| *code == Some(0)), "{ended:?}");
        assert_eq!(unknown, Some(2));
    }
}
