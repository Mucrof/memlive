//! A use after free, told by what happened at its address.

use mlv_tui::app::{App, BiographyState, FindingsKind, FindingsState, Tab};
use mlv_tui::tour::{Ends, Scenario, Step, View};

use crate::is_at_match;

pub const SCENARIO: Scenario = Scenario {
    name: "use-after-free",
    title: "A use after free: who had this block before?",
    follows_forks: false,
    steps: &[
        Step {
            hint: "alice has logged in to a shop. `/` `log_in` `Enter` goes to the block that log_in allocated for the \
                   session.",
            view: View::Map,
            ends: Ends::Done(|app| is_at_match(app, 1)),
        },
        Step {
            hint: "One block of 48 bytes, says the message above. `x` shows the bytes themselves.",
            view: View::Map,
            ends: Ends::Done(|app| app.hex.is_some()),
        },
        Step {
            hint: "The session starts with a balance of 100, which is 64 in hex; the name is on the second line. Go \
                   on, and alice logs out, which frees the block.",
            view: View::Hex,
            ends: Ends::Act,
        },
        Step {
            hint: "Free, and the name is still there: malloc only wrote to the first 16 bytes, for its list of free \
                   blocks. Go on, and someone orders a piano.",
            view: View::Hex,
            ends: Ends::Act,
        },
        Step {
            hint: "malloc handed out the same block again, for the order. `B` tells the story of the block, all that \
                   memlive recorded of it.",
            view: View::Hex,
            ends: Ends::Done(|app| app.biography.as_ref().is_some_and(|b| matches!(b.state, BiographyState::Done(_)))),
        },
        Step {
            hint: "log_in allocated it, it was freed, and place_order allocated it. Who points to it now? `p` looks \
                   through the program's memory.",
            view: View::Tab(Tab::Events),
            ends: Ends::Done(pointers_found),
        },
        Step {
            hint: "Two variables do: the order, and the session, which log_out left as it was. The program now takes \
                   the piano's price for alice's balance. `q` leaves.",
            view: View::Tab(Tab::Events),
            ends: Ends::Done(|app| app.quit),
        },
    ],
};

fn pointers_found(app: &App) -> bool {
    app.findings
        .as_ref()
        .is_some_and(|f| matches!(f.what, FindingsKind::WhoPoints { .. }) && matches!(f.state, FindingsState::Done(_)))
}
