//! A heap that stays large although most of it was freed.

use mlv_tui::app::Tab;
use mlv_tui::palette::ColorMode;
use mlv_tui::tour::{Ends, Scenario, Step, Thing, View};

const HEAP: Thing = Thing::Memory("the heap", |app| {
    app.view().vmas().find(|v| v.name.as_deref() == Some("[heap]")).map(|v| (v.start, v.end))
});

pub const SCENARIO: Scenario = Scenario {
    name: "fragmentation",
    title: "Fragmentation: why a heap doesn't shrink",
    follows_forks: false,
    steps: &[
        Step {
            hint: "This mailbox holds 20,000 letters, each in its own block of 1000 bytes. Press `6` to open the \
                   Heap tab and see how well malloc uses its memory.",
            view: View::Any,
            ends: Ends::Done(|app| app.tab == Tab::Heap),
        },
        Step {
            hint: "The program uses 19 MiB, and the heap takes up 19 MiB of RAM. Almost nothing is wasted. Press `;` \
                   and the program will delete 9 out of 10 letters.",
            view: View::Tab(Tab::Heap),
            ends: Ends::Act,
        },
        Step {
            hint: "The program now uses 2 MiB, but the heap still takes up 19 MiB of RAM. To see why, press `g`, \
                   type `[heap]` and press `Enter` to find it on the map.",
            view: View::Tab(Tab::Heap),
            ends: Ends::Done(|app| app.tab == Tab::Map && app.prompt.is_none()),
        },
        Step {
            hint: "Press `=`, type `128` and press `Enter` to make each cell 128 bytes. 32 cells are then one page, \
                   the smallest piece a program can give back.",
            view: View::On(&View::Map, HEAP),
            ends: Ends::Done(|app| app.grid.bytes_per_cell == 128),
        },
        Step {
            hint: "Press `c` until the map is colored by page state.",
            view: View::On(&View::Map, HEAP),
            ends: Ends::Until(|app| app.color_mode == ColorMode::Pages),
        },
        Step {
            hint: "The few full cells are the letters that are left. The dots around them are free memory, still in \
                   RAM. Press `;` and the program will call malloc_trim.",
            view: View::On(&View::Map, HEAP),
            ends: Ends::Act,
        },
        Step {
            hint: "malloc_trim gave back 9 MiB: every page with no letter on it. If even part of a letter is on a \
                   page, the whole page has to stay. Press `q` to finish.",
            view: View::Map,
            ends: Ends::Done(|app| app.quit),
        },
    ],
};
