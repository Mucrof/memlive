//! The map: memory that was allocated, and memory that is in RAM.

use mlv_tui::app::{SortKey, Tab};
use mlv_tui::tour::{Ends, Scenario, Step, View};

pub const SCENARIO: Scenario = Scenario {
    name: "map",
    title: "The memory map, and what is really in RAM",
    follows_forks: false,
    steps: &[
        Step {
            hint: "This map shows all of the program's memory. Each cell is a small piece of it; the map's title \
                   says how big. Press `;` and the program will allocate 512 MiB.",
            view: View::Map,
            ends: Ends::Act,
        },
        Step {
            hint: "Where did the 512 MiB go? Press `2` to list the program's mappings: the regions of memory that \
                   the kernel gave it.",
            view: View::Map,
            ends: Ends::Done(|app| app.tab == Tab::Mappings),
        },
        Step {
            hint: "Press `s` until the list is sorted by size.",
            view: View::Tab(Tab::Mappings),
            ends: Ends::Until(|app| app.mappings.sort == SortKey::Size),
        },
        Step {
            hint: "The first row is the new 512 MiB. Its RSS (the part that is in RAM) is 0, because the program \
                   hasn't used it yet. Press `Enter` to see it on the map.",
            view: View::Tab(Tab::Mappings),
            ends: Ends::Done(|app| app.tab == Tab::Map),
        },
        Step {
            hint: "Press `Z` to fit this mapping to the screen.",
            view: View::Map,
            ends: Ends::Done(|app| !app.grid.fit),
        },
        Step {
            hint: "The darker a cell is, the less of it is in RAM. Right now, nothing here is in RAM. Press `;` and \
                   the program will write to the first 64 MiB.",
            view: View::Map,
            ends: Ends::Act,
        },
        Step {
            hint: "The kernel gave the program RAM for every page it wrote to, so RSS in the header went up by 64 \
                   MiB. Press `;` and the program will give half of it back.",
            view: View::Map,
            ends: Ends::Act,
        },
        Step {
            hint: "The part it gave back is dark again. It still belongs to the program, but it uses no RAM until \
                   the program writes to it again. Press `q` to finish.",
            view: View::Map,
            ends: Ends::Done(|app| app.quit),
        },
    ],
};
