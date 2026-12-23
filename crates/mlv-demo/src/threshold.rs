//! malloc's mmap threshold: where a large block goes.

use mlv_tui::app::{App, SortKey, Tab};
use mlv_tui::tour::{Ends, Scenario, Step, View};

pub const SCENARIO: Scenario = Scenario {
    name: "threshold",
    title: "How malloc handles small and large blocks",
    follows_forks: false,
    steps: &[
        Step {
            hint: "This program shows a photo (one block of 2 MiB) and its thumbnails (100 KiB each). Press `2` to \
                   list the program's memory mappings.",
            view: View::Any,
            ends: Ends::Done(|app| app.tab == Tab::Mappings),
        },
        Step {
            hint: "Press `s` until the list is sorted by RSS, the amount of memory in RAM.",
            view: View::Tab(Tab::Mappings),
            ends: Ends::Until(|app| app.mappings.sort == SortKey::Rss),
        },
        Step {
            hint: "The photo comes first. It has a mapping to itself, called [anon]. The thumbnails are in [heap]. \
                   Press `;` and the program will close the photo.",
            view: View::Tab(Tab::Mappings),
            ends: Ends::Act,
        },
        Step {
            hint: "The photo's mapping is gone: malloc gave it back to the kernel as soon as the photo was freed. \
                   Press `;` and the program will open the photo again.",
            view: View::Tab(Tab::Mappings),
            ends: Ends::Act,
        },
        Step {
            hint: "This time the photo is in [heap], which grew to make room for it. To see why, press `7` for the \
                   Malloc tab.",
            view: View::Tab(Tab::Mappings),
            ends: Ends::Done(|app| app.tab == Tab::Malloc),
        },
        Step {
            hint: "malloc keeps records of its memory. Press `W` and memlive reads them, which stops the program for \
                   a moment.",
            view: View::Tab(Tab::Malloc),
            ends: Ends::Done(threshold_is_raised),
        },
        Step {
            hint: "The mmap threshold decides this: only bigger blocks get their own mapping. Freeing the photo \
                   raised it from 128 KiB to 2 MiB. Press `q` to finish.",
            view: View::Tab(Tab::Malloc),
            ends: Ends::Done(|app| app.quit),
        },
    ],
};

/// Whether memlive has read malloc's records since the photo was freed: before
/// that they have the threshold that every program begins with.
fn threshold_is_raised(app: &App) -> bool {
    let params = app.view().heap().malloc.as_ref().and_then(|m| m.params);
    params.is_some_and(|p| p.mmap_threshold > 128 << 10)
}
