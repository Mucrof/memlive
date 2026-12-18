//! A heap that stays large after most of it was freed.

use mlv_tui::app::Tab;
use mlv_tui::palette::ColorMode;
use mlv_tui::tour::{Ends, Scenario, Step, View};

pub const SCENARIO: Scenario = Scenario {
    name: "fragmentation",
    title: "Fragmentation: a heap that stays large",
    follows_forks: false,
    steps: &[
        Step {
            hint: "This mailbox holds 20 000 letters of 1000 bytes, a block for each. `6` shows the Stats tab, and how \
                   well the heap is used.",
            view: View::Any,
            ends: Ends::Done(|app| app.tab == Tab::Stats),
        },
        Step {
            hint: "19 MiB are live, in a heap that has 19 MiB in RAM: hardly a byte is wasted. Go on, and 9 of 10 \
                   letters are deleted.",
            view: View::Tab(Tab::Stats),
            ends: Ends::Act,
        },
        Step {
            hint: "2 MiB are live, and the heap still has 19 MiB in RAM. To see why, `g` `[heap]` `Enter` goes to it \
                   on the map.",
            view: View::Tab(Tab::Stats),
            ends: Ends::Done(|app| app.tab == Tab::Map && app.prompt.is_none()),
        },
        Step {
            hint: "`=` `128` `Enter` makes a cell 128 bytes. 32 of them are then a page, the smallest piece that a \
                   program can give back.",
            view: View::Map,
            ends: Ends::Done(|app| app.grid.bytes_per_cell == 128),
        },
        Step {
            hint: "Press `c` until the colors are by page state.",
            view: View::Map,
            ends: Ends::Until(|app| app.color_mode == ColorMode::Pages),
        },
        Step {
            hint: "The few full cells are the letters that are left. The dots around them are free memory, and still \
                   in RAM. Go on: the program calls malloc_trim.",
            view: View::Map,
            ends: Ends::Act,
        },
        Step {
            hint: "The pages without a letter went back to the kernel: 9 MiB less in RAM. A page that holds a part of \
                   one letter had to stay. `q` leaves.",
            view: View::Map,
            ends: Ends::Done(|app| app.quit),
        },
    ],
};
