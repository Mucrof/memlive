//! A leak, found by the function that allocates it.

use mlv_tui::app::{App, FindingsKind, FindingsState, Tab};
use mlv_tui::heapview::{SiteSort, SitesLine};
use mlv_tui::tour::{Ends, Scenario, Step, View};

pub const SCENARIO: Scenario = Scenario {
    name: "leak",
    title: "A leak, found by the function that allocates it",
    follows_forks: false,
    steps: &[
        Step {
            hint: "This program is a small shop, with its catalog loaded. Who allocated what it holds now? `3` lists \
                   the functions that did.",
            view: View::Any,
            ends: Ends::Done(|app| app.tab == Tab::Sites),
        },
        Step {
            hint: "load_catalog holds nearly all of the heap, and should: a shop needs its catalog. Go on, and \
                   visitors come in, twenty a second.",
            view: View::Tab(Tab::Sites),
            ends: Ends::Act,
        },
        Step {
            hint: "A leak is not what is large, but what keeps growing. Press `s` until the sites are sorted by growth \
                   rate.",
            view: View::Tab(Tab::Sites),
            ends: Ends::Until(|app| app.sites.sort == SiteSort::GrowthRate),
        },
        Step {
            hint: "Within ten seconds ↗ marks the sites that have only ever grown: start_session, and not \
                   load_catalog, however much larger it is.",
            view: View::Tab(Tab::Sites),
            ends: Ends::Shown(leak_is_marked),
        },
        Step {
            hint: "With the cursor on start_session, `l` shows the calls that lead there: serve_visitor, once for each \
                   visitor.",
            view: View::Tab(Tab::Sites),
            ends: Ends::Done(|app| app.sites.open.as_deref().is_some_and(is_the_leak)),
        },
        Step {
            hint: "Does the program still need those blocks? `R` looks through its memory for pointers to them, and \
                   lists the blocks that have none.",
            view: View::Tab(Tab::Sites),
            ends: Ends::Done(leaks_found),
        },
        Step {
            hint: "Nothing points to the sessions of past visitors any more: they leaked. `q` ends the program, and \
                   memlive then sums up its leaks by site.",
            view: View::Tab(Tab::Events),
            ends: Ends::Done(|app| app.quit),
        },
    ],
};

/// Whether `site` is the one that leaks, told apart by line (`L`) or not.
fn is_the_leak(site: &str) -> bool {
    site.starts_with("start_session")
}

/// Whether the Sites tab lists it first, as the one that only grows.
fn leak_is_marked(app: &App) -> bool {
    let lines = app.sites_lines();
    let Some(SitesLine::Site(first)) = lines.first() else { return false };
    is_the_leak(&first.name) && first.trend.is_some_and(|t| t.only_grows)
}

fn leaks_found(app: &App) -> bool {
    app.findings.as_ref().is_some_and(|f| f.what == FindingsKind::Leaks && matches!(f.state, FindingsState::Done(_)))
}
