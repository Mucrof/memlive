//! A peak that is over: going back to it.

use mlv_tui::app::Tab;
use mlv_tui::history::Mode;
use mlv_tui::tour::{Ends, Scenario, Step, View};

pub const SCENARIO: Scenario = Scenario {
    name: "rewind",
    title: "A peak that is over: going back in time",
    follows_forks: false,
    steps: &[
        Step {
            hint: "This program keeps 4 MiB of notes. Watch the RSS curve in the timeline, and go on: it makes a \
                   report, in less than a second.",
            view: View::Any,
            ends: Ends::Act,
        },
        Step {
            hint: "A peak of 60 MiB, over before one could look at it. What was it? `t` shows the timeline on the \
                   whole screen.",
            view: View::Any,
            ends: Ends::Done(|app| app.time_view.is_some()),
        },
        Step {
            hint: "The program marked the moment when its report was complete, with MLV_MARK of memlive.h. `\"` moves \
                   the cursor back to that mark.",
            view: View::Timeline,
            ends: Ends::Done(|app| app.time_view.as_ref().is_some_and(|v| v.cursor.is_some())),
        },
        Step {
            hint: "memlive records what happens as it goes. `Enter` goes back to the moment under the cursor: every \
                   tab then shows the program as it was.",
            view: View::Timeline,
            ends: Ends::Done(|app| matches!(app.mode, Mode::History { .. })),
        },
        Step {
            hint: "Who held all that memory? `3` shows the Sites tab as of that moment.",
            view: View::Past(None),
            ends: Ends::Done(|app| app.tab == Tab::Sites && app.time_view.is_none()),
        },
        Step {
            hint: "make_report held 60 MiB, in pages of 1 MiB each. `,` steps back by one event, and the message above \
                   says what it was.",
            view: View::Past(Some(Tab::Sites)),
            ends: Ends::Done(|app| app.status().is_some_and(|s| s.starts_with("event "))),
        },
        Step {
            hint: "Step back as often as you like, and see it hold less. `$` returns to the present, where the program \
                   went on meanwhile.",
            view: View::Past(Some(Tab::Sites)),
            ends: Ends::Done(|app| app.following()),
        },
        Step {
            hint: "Any session can be gone through like this, as far back as its buffer reaches. `q` leaves.",
            view: View::Any,
            ends: Ends::Done(|app| app.quit),
        },
    ],
};
