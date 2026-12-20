//! A use-after-free bug, found through the history of its block.

use mlv_tui::app::{App, BiographyState, FindingsKind, FindingsState, Tab};
use mlv_tui::tour::{Ends, Scenario, Step, View};

use crate::is_at_match;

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
            view: View::Map,
            ends: Ends::Done(|app| app.hex.is_some()),
        },
        Step {
            hint: "The session starts with alice's balance: 100, or 64 in hex. The name is on the second line. Press \
                   `;` and alice will log out, which frees the block.",
            view: View::Hex,
            ends: Ends::Act,
        },
        Step {
            hint: "The block is free, but the name is still there. malloc only overwrote the first 16 bytes, for its \
                   own use. Press `;` and someone will order a piano.",
            view: View::Hex,
            ends: Ends::Act,
        },
        Step {
            hint: "malloc gave the same block to the new order. Press `B` to see the history of this block: \
                   everything that memlive recorded about it.",
            view: View::Hex,
            ends: Ends::Done(|app| app.biography.as_ref().is_some_and(|b| matches!(b.state, BiographyState::Done(_)))),
        },
        Step {
            hint: "log_in allocated the block, then it was freed, and then place_order got it. Press `p` to find out \
                   what points to it now.",
            view: View::Tab(Tab::Events),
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

fn pointers_found(app: &App) -> bool {
    app.findings
        .as_ref()
        .is_some_and(|f| matches!(f.what, FindingsKind::WhoPoints { .. }) && matches!(f.state, FindingsState::Done(_)))
}
