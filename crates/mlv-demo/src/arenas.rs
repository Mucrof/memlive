//! Threads and malloc's arenas.

use mlv_tui::app::Tab;
use mlv_tui::tour::{Ends, Scenario, Step, View};

pub const SCENARIO: Scenario = Scenario {
    name: "arenas",
    title: "Threads and malloc's arenas",
    follows_forks: false,
    steps: &[
        Step {
            hint: "This program has one thread, which has filled a basket with 200 items of 2000 bytes. Press `4` to \
                   list the program's threads.",
            view: View::Any,
            ends: Ends::Done(|app| app.tab == Tab::Threads),
        },
        Step {
            hint: "The thread got its memory from the main arena. It is called brk here, and it's the same as \
                   [heap]. Press `;` and three more threads will start.",
            view: View::Tab(Tab::Threads),
            ends: Ends::Act,
        },
        Step {
            hint: "Each new thread got an arena of its own, so threads don't have to wait for each other when they \
                   allocate. Press `6` to list the arenas.",
            view: View::Tab(Tab::Threads),
            ends: Ends::Done(|app| app.tab == Tab::Stats),
        },
        Step {
            hint: "Each arena has 391 KiB in use. Press `;` and the three threads will free their items and exit.",
            view: View::Tab(Tab::Stats),
            ends: Ends::Act,
        },
        Step {
            hint: "The threads are gone, but malloc keeps their arenas for future threads. They still take up some \
                   RAM, although they are empty. Press `q` to finish.",
            view: View::Tab(Tab::Stats),
            ends: Ends::Done(|app| app.quit),
        },
    ],
};
