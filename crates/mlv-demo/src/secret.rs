//! A password that was erased, except for a copy of it.

use mlv_tui::tour::{Ends, Scenario, Step, View};

use crate::is_at_match;

pub const SCENARIO: Scenario = Scenario {
    name: "secret",
    title: "Find a password left behind in memory",
    follows_forks: false,
    steps: &[
        Step {
            hint: "alice has logged in. Where in memory is the password? Press `/`, type `\"correct horse\"` (with \
                   the quotes) and press `Enter` to search for it.",
            view: View::Map,
            ends: Ends::Done(|app| is_at_match(app, 2)),
        },
        Step {
            hint: "The password is in two places. The message above says what this one is. Press `n` to go to the \
                   other one.",
            view: View::Map,
            ends: Ends::Done(|app| is_at_match(app, 2)),
        },
        Step {
            hint: "One copy is in a block from ask_password. The other is in memory that send_login has already \
                   freed. Press `;` and the program will erase the password.",
            view: View::Map,
            ends: Ends::Act,
        },
        Step {
            hint: "Is it gone? Press `/`, type `\"correct horse\"` and press `Enter` to search again.",
            view: View::Map,
            ends: Ends::Done(|app| is_at_match(app, 1)),
        },
        Step {
            hint: "One copy is still there. The program never erased the login request, and freed memory keeps its \
                   contents until it is reused. Press `q` to finish.",
            view: View::Map,
            ends: Ends::Done(|app| app.quit),
        },
    ],
};
