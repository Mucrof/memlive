//! Memory that a process and its child share until one of them writes to it.

use mlv_tui::palette::ColorMode;
use mlv_tui::tour::{Ends, Scenario, Step, Thing, View};

use crate::{block_of, is_at_match};

const PRICES: Thing = Thing::Memory("the price list", |app| block_of(app, "load_prices"));

pub const SCENARIO: Scenario = Scenario {
    name: "fork",
    title: "Memory shared by a process and its child",
    follows_forks: true,
    steps: &[
        Step {
            hint: "This program holds a price list of 8 MiB. Press `/`, type `load_prices` and press `Enter` to find \
                   it on the map.",
            view: View::Map,
            ends: Ends::Done(|app| is_at_match(app, 1)),
        },
        Step {
            hint: "Press `Z` to fit this mapping to the screen.",
            view: View::On(&View::Map, PRICES),
            ends: Ends::Done(|app| app.is_fitted()),
        },
        Step {
            hint: "Press `c` until the map is colored by sharing.",
            view: View::On(&View::Map, PRICES),
            ends: Ends::Until(|app| app.color_mode == ColorMode::Sharing),
        },
        Step {
            hint: "The prices are private: only this process uses them. Press `;` and the program will fork, which \
                   creates a second process, its child.",
            view: View::On(&View::Map, PRICES),
            ends: Ends::Act,
        },
        Step {
            hint: "The new color means shared: there are two processes now, but only one copy of the prices in RAM. \
                   Press `;` and the child will change half of them.",
            view: View::On(&View::Map, PRICES),
            ends: Ends::Act,
        },
        Step {
            hint: "The kernel copied every page the child wrote to, so that half is private again. The top line \
                   lists both processes. Press `P` to switch to the child.",
            view: View::Map,
            ends: Ends::Until(|app| app.target.parent.is_some()),
        },
        Step {
            hint: "This is the child, with its own map and its own tabs. The other half stays shared until one of \
                   the two processes writes to it. Press `q` to finish.",
            view: View::Any,
            ends: Ends::Done(|app| app.quit),
        },
    ],
};
