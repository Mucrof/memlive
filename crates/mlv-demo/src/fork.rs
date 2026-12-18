//! What a fork shares, until one of the two writes.

use mlv_tui::palette::ColorMode;
use mlv_tui::tour::{Ends, Scenario, Step, View};

use crate::is_at_match;

pub const SCENARIO: Scenario = Scenario {
    name: "fork",
    title: "A fork: what two processes share, until one writes",
    follows_forks: true,
    steps: &[
        Step {
            hint: "This program holds 8 MiB of prices. `/` `load_prices` `Enter` goes to them on the map.",
            view: View::Map,
            ends: Ends::Done(|app| is_at_match(app, 1)),
        },
        Step { hint: "`Z` fits their mapping to the screen.", view: View::Map, ends: Ends::Done(|app| !app.grid.fit) },
        Step {
            hint: "Press `c` until the colors are by sharing.",
            view: View::Map,
            ends: Ends::Until(|app| app.color_mode == ColorMode::Sharing),
        },
        Step {
            hint: "The prices are private: this process alone has them. Go on, and it forks.",
            view: View::Map,
            ends: Ends::Act,
        },
        Step {
            hint: "Their new color says that they are shared: there are two processes now, and the prices once in RAM. \
                   Go on, and the child writes to half of them.",
            view: View::Map,
            ends: Ends::Act,
        },
        Step {
            hint: "The kernel copied each page as it was written to, so that half is private again. The first line \
                   lists both processes: `P` shows the child.",
            view: View::Map,
            ends: Ends::Done(|app| app.target.parent.is_some()),
        },
        Step {
            hint: "The child has a map of its own, and all the other tabs. It shares the other half until one of the \
                   two writes there. `q` leaves.",
            view: View::Any,
            ends: Ends::Done(|app| app.quit),
        },
    ],
};
