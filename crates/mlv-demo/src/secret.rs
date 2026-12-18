//! A secret that was wiped, but for a copy.

use mlv_tui::tour::{Ends, Scenario, Step, View};

use crate::is_at_match;

pub const SCENARIO: Scenario = Scenario {
    name: "secret",
    title: "A password that was wiped, but for a copy",
    follows_forks: false,
    steps: &[
        Step {
            hint: "alice has logged in. Where in memory is the password? `/` `\"correct horse` `Enter` looks for that \
                   text everywhere.",
            view: View::Map,
            ends: Ends::Done(|app| is_at_match(app, 2)),
        },
        Step {
            hint: "Two places hold it, and the message above says what this one is. `n` goes to the other.",
            view: View::Map,
            ends: Ends::Done(|app| is_at_match(app, 2)),
        },
        Step {
            hint: "ask_password allocated one. The other, in [heap] but in no block, is a request that send_login \
                   freed. Go on, and the program wipes the password.",
            view: View::Map,
            ends: Ends::Act,
        },
        Step {
            hint: "Is it gone? `/` `\"correct horse` `Enter` looks again.",
            view: View::Map,
            ends: Ends::Done(|app| is_at_match(app, 1)),
        },
        Step {
            hint: "One is gone, and one is left: nobody cleared the request, and freed memory keeps its bytes until \
                   something overwrites them. `q` leaves.",
            view: View::Map,
            ends: Ends::Done(|app| app.quit),
        },
    ],
};
