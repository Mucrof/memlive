//! Threads, and the arenas that malloc gives them.

use mlv_tui::app::Tab;
use mlv_tui::tour::{Ends, Scenario, Step, View};

pub const SCENARIO: Scenario = Scenario {
    name: "arenas",
    title: "Threads, and the arenas that malloc gives them",
    follows_forks: false,
    steps: &[
        Step {
            hint: "This program has one thread, which filled a basket with 200 items of 2000 bytes. `4` lists its \
                   threads.",
            view: View::Any,
            ends: Ends::Done(|app| app.tab == Tab::Threads),
        },
        Step {
            hint: "It allocated from the arena brk, which is [heap]. Go on, and three more threads fill baskets of \
                   their own.",
            view: View::Tab(Tab::Threads),
            ends: Ends::Act,
        },
        Step {
            hint: "Each of them got an arena of its own, so that none waits while another allocates. `6` lists the \
                   arenas.",
            view: View::Tab(Tab::Threads),
            ends: Ends::Done(|app| app.tab == Tab::Stats),
        },
        Step {
            hint: "In each arena 391 KiB are live. Go on, and the three threads free their items and end.",
            view: View::Tab(Tab::Stats),
            ends: Ends::Act,
        },
        Step {
            hint: "The threads are gone. Their arenas stay for threads to come, and keep some RAM in which nothing \
                   lives. `q` leaves.",
            view: View::Tab(Tab::Stats),
            ends: Ends::Done(|app| app.quit),
        },
    ],
};
