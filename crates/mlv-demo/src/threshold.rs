//! malloc's mmap threshold: where a large block goes.

use mlv_tui::app::{SortKey, Tab};
use mlv_tui::tour::{Ends, Scenario, Step, View};

pub const SCENARIO: Scenario = Scenario {
    name: "threshold",
    title: "Small blocks and large ones: malloc's mmap threshold",
    follows_forks: false,
    steps: &[
        Step {
            hint: "This program shows a photo, in a block of 2 MiB, and its thumbnails, of 100 KiB each. `2` lists its \
                   mappings.",
            view: View::Any,
            ends: Ends::Done(|app| app.tab == Tab::Mappings),
        },
        Step {
            hint: "Press `s` until they are sorted by RSS, what each has in RAM.",
            view: View::Tab(Tab::Mappings),
            ends: Ends::Until(|app| app.mappings.sort == SortKey::Rss),
        },
        Step {
            hint: "The photo comes first, in a mapping of its own, [anon]; the thumbnails are in [heap]. Go on, and \
                   the photo is closed.",
            view: View::Tab(Tab::Mappings),
            ends: Ends::Act,
        },
        Step {
            hint: "Its mapping is gone: malloc gave it back to the kernel as soon as the photo was freed. Go on, and \
                   the photo is opened again.",
            view: View::Tab(Tab::Mappings),
            ends: Ends::Act,
        },
        Step {
            hint: "This time it is in [heap], which grew for it. `7` `W` shows why: the Malloc tab, after a walk \
                   through glibc's own records.",
            view: View::Tab(Tab::Mappings),
            ends: Ends::Done(|app| app.tab == Tab::Malloc && app.view().heap().malloc.is_some()),
        },
        Step {
            hint: "The mmap threshold was 128 KiB, until freeing the photo moved it up to 2 MiB. What is smaller than \
                   that comes from the heap. `q` leaves.",
            view: View::Tab(Tab::Malloc),
            ends: Ends::Done(|app| app.quit),
        },
    ],
};
