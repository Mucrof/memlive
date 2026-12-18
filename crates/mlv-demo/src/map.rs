//! The map: memory asked for, and memory in RAM.

use mlv_tui::app::{SortKey, Tab};
use mlv_tui::tour::{Ends, Scenario, Step, View};

pub const SCENARIO: Scenario = Scenario {
    name: "map",
    title: "The map: memory asked for, and memory in RAM",
    follows_forks: false,
    steps: &[
        Step {
            hint: "The map shows all of a program's memory: each cell is a piece of it, as large as the header says. \
                   Go on, and the program asks for 512 MiB more.",
            view: View::Map,
            ends: Ends::Act,
        },
        Step {
            hint: "Where is it? `2` lists the mappings, the pieces of memory that the kernel gave the program.",
            view: View::Map,
            ends: Ends::Done(|app| app.tab == Tab::Mappings),
        },
        Step {
            hint: "Press `s` until they are sorted by size.",
            view: View::Tab(Tab::Mappings),
            ends: Ends::Until(|app| app.mappings.sort == SortKey::Size),
        },
        Step {
            hint: "The first is those 512 MiB. Its RSS, what it has in RAM, is 0: it was asked for, and not used yet. \
                   `Enter` shows it on the map.",
            view: View::Tab(Tab::Mappings),
            ends: Ends::Done(|app| app.tab == Tab::Map),
        },
        Step { hint: "`Z` fits it to the screen.", view: View::Map, ends: Ends::Done(|app| !app.grid.fit) },
        Step {
            hint: "The less of a cell is in RAM, the darker it is, and here nothing is. Go on, and the program writes \
                   to the first 64 MiB.",
            view: View::Map,
            ends: Ends::Act,
        },
        Step {
            hint: "The kernel found RAM for each page as it was written to: the RSS in the header went up by 64 MiB. \
                   Go on, and the program gives half of it back.",
            view: View::Map,
            ends: Ends::Act,
        },
        Step {
            hint: "What it gave back is dark again, but still the program's: memory takes no RAM until it is used. `q` \
                   leaves.",
            view: View::Map,
            ends: Ends::Done(|app| app.quit),
        },
    ],
};
