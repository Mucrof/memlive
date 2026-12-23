//! A leak, found by the function that allocates it.

use mlv_tui::app::{App, FindingsKind, FindingsState, Found, Tab};
use mlv_tui::heapview::{SiteSort, SitesLine};
use mlv_tui::tour::{Ends, Scenario, Step, View};

pub const SCENARIO: Scenario = Scenario {
    name: "leak",
    title: "Find a memory leak and the code that causes it",
    follows_forks: false,
    steps: &[
        Step {
            hint: "This program is a small online shop that has just loaded its catalog. Press `3` to see which \
                   functions allocated the memory it is using.",
            view: View::Any,
            ends: Ends::Done(|app| app.tab == Tab::Sites),
        },
        Step {
            hint: "load_catalog allocated nearly all of it. That's fine: the shop needs its catalog. Press `;` and \
                   visitors will start to arrive, 20 per second.",
            view: View::Tab(Tab::Sites),
            ends: Ends::Act,
        },
        Step {
            hint: "A leak isn't the biggest allocation, it's the one that keeps growing. Press `s` until the list is \
                   sorted by growth rate.",
            view: View::Tab(Tab::Sites),
            ends: Ends::Until(|app| app.sites.sort == SiteSort::GrowthRate),
        },
        Step {
            hint: "Within ten seconds, ↗ appears next to start_session: its memory keeps growing. load_catalog has \
                   much more, but it doesn't grow. Press `;` to continue.",
            view: View::Tab(Tab::Sites),
            ends: Ends::Shown(leak_is_marked),
        },
        Step {
            hint: "With the cursor on start_session, press `l` to see what calls it: serve_visitor, once for every \
                   visitor.",
            view: View::Tab(Tab::Sites),
            ends: Ends::Done(|app| app.sites.open.as_deref().is_some_and(is_the_leak)),
        },
        Step {
            hint: "Does the program still need this memory? Press `R` to see what keeps it alive. If nothing \
                   points to a block any more, that block has leaked.",
            view: View::Tab(Tab::Sites),
            ends: Ends::Done(|app| shows(app, FindingsKind::Keepers)),
        },
        Step {
            hint: "The shop keeps its catalog in a variable. But nothing keeps the sessions: the visitors are gone. \
                   Press `j` and `Enter` to list these blocks.",
            view: View::Tab(Tab::Events),
            ends: Ends::Done(|app| shows(app, FindingsKind::Leaks)),
        },
        Step {
            hint: "These sessions have leaked: nothing points to them any more. Press `q` to quit, and memlive will \
                   show a summary of the leaks.",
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

/// Whether a scan found leaks, and this one of its lists is shown: a scan from
/// before the visitors came has found none.
fn shows(app: &App, list: FindingsKind) -> bool {
    app.findings.as_ref().is_some_and(|f| {
        f.what == list && matches!(&f.state, FindingsState::Done(Found::Leaks(found)) if !found.unreachable.is_empty())
    })
}
