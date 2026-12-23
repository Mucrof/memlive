//! A use-after-free bug, found through the history of its block.

use mlv_core::Body;
use mlv_tui::app::{App, BiographyState, BiographyView, FindingsKind, FindingsState, Tab};
use mlv_tui::tour::{Ends, Scenario, Step, Thing, View};

use crate::{block_of, is_at_match};

const BLOCK: Thing = Thing::Memory("the block that log_in allocated", block);

pub const SCENARIO: Scenario = Scenario {
    name: "use-after-free",
    title: "Track down a use-after-free bug",
    follows_forks: false,
    steps: &[
        Step {
            hint: "A user called alice has logged in to a shop. Press `/`, type `log_in` and press `Enter` to find \
                   the memory block that log_in allocated for the session.",
            view: View::Map,
            ends: Ends::Done(|app| is_at_match(app, 1)),
        },
        Step {
            hint: "memlive found one block of 48 bytes. Press `x` to see what is in it.",
            view: View::On(&View::Map, BLOCK),
            ends: Ends::Done(|app| app.hex.is_some()),
        },
        Step {
            hint: "The session starts with alice's balance: 100, or 64 in hex. The name is on the second line. Press \
                   `;` and alice will log out, which frees the block.",
            view: View::On(&View::Hex, BLOCK),
            ends: Ends::Act,
        },
        Step {
            hint: "The block is free, but the name is still there. malloc only overwrote the first 16 bytes, for its \
                   own use. Press `;` and someone will order a piano.",
            view: View::On(&View::Hex, BLOCK),
            ends: Ends::Act,
        },
        Step {
            hint: "malloc gave the same block to the new order. Press `B` to see the history of this block: \
                   everything that memlive recorded about it.",
            view: View::On(&View::Hex, BLOCK),
            ends: Ends::Done(history_is_shown),
        },
        Step {
            hint: "log_in allocated the block, then it was freed, and then place_order got it. Press `p` to find out \
                   what points to it now.",
            view: View::On(&View::Tab(Tab::Events), BLOCK),
            ends: Ends::Done(pointers_found),
        },
        Step {
            hint: "Two variables do: the order, and the old session, which log_out never cleared. So alice's balance \
                   is now the price of the piano! Press `q` to finish.",
            view: View::Tab(Tab::Events),
            ends: Ends::Done(|app| app.quit),
        },
    ],
};

/// The block of the session, and once that is freed of the order, which gets
/// the same one.
fn block(app: &App) -> Option<(u64, u64)> {
    block_of(app, "log_in").or_else(|| block_of(app, "place_order"))
}

/// Whether `[start, end)` holds any of it.
fn is_of_the_block(app: &App, start: u64, end: u64) -> bool {
    block(app).is_some_and(|(s, e)| start < e && s < end)
}

/// Whether its history is shown as the hint after it tells it: one asked for
/// before the order came has no second allocation.
fn history_is_shown(app: &App) -> bool {
    app.biography.as_ref().is_some_and(|BiographyView { start, end, state, .. }| match state {
        BiographyState::Done(history) => {
            let allocations = history.events.iter().filter(|(_, e)| matches!(e.body, Body::Alloc { .. })).count();
            is_of_the_block(app, *start, *end) && allocations > 1
        }
        _ => false,
    })
}

fn pointers_found(app: &App) -> bool {
    app.findings.as_ref().is_some_and(|f| match f.what {
        FindingsKind::WhoPoints { start, end } => {
            matches!(f.state, FindingsState::Done(_)) && is_of_the_block(app, start, end)
        }
        FindingsKind::Keepers | FindingsKind::Leaks => false,
    })
}
