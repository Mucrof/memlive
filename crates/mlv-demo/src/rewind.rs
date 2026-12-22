//! A memory spike that is over, and how to go back to it.

use mlv_tui::app::Tab;
use mlv_tui::history::Mode;
use mlv_tui::tour::{Ends, Scenario, Step, View};

pub const SCENARIO: Scenario = Scenario {
    name: "rewind",
    title: "Go back in time to a memory spike",
    follows_forks: false,
    steps: &[
        Step {
            hint: "This program keeps 4 MiB of notes. Watch the RSS graph in the timeline. Press `;` and the program \
                   will create a report in less than a second.",
            view: View::Any,
            ends: Ends::Act,
        },
        Step {
            hint: "Memory use jumped to 60 MiB and dropped again before you could look at it. What happened? Press \
                   `t` to open the timeline in full screen.",
            view: View::Any,
            ends: Ends::Done(|app| app.time_view.is_some()),
        },
        Step {
            hint: "When the report was ready, the program set a mark in the timeline, using MLV_MARK from memlive.h. \
                   Press `\"` to move the cursor to that mark.",
            view: View::Timeline,
            ends: Ends::Done(|app| app.time_view.as_ref().is_some_and(|v| v.cursor.is_some())),
        },
        Step {
            hint: "memlive records everything as it happens. Press `Enter` to go back to the moment under the \
                   cursor. Every tab will show the program as it was then.",
            view: View::Timeline,
            ends: Ends::Done(|app| matches!(app.mode, Mode::History { .. })),
        },
        Step {
            hint: "What was using all that memory? Press `3` to open the Sites tab, which lists the functions that \
                   allocated it.",
            view: View::Past(None),
            ends: Ends::Done(|app| app.tab == Tab::Sites && app.time_view.is_none()),
        },
        Step {
            hint: "make_report was using 60 MiB, allocated 1 MiB at a time. Press `,` to step back by one event. The \
                   message above will say what that event was.",
            view: View::Past(Some(Tab::Sites)),
            ends: Ends::Done(|app| {
                app.status().is_some_and(|s| s.starts_with("before event ") || s.starts_with("after event "))
            }),
        },
        Step {
            hint: "You can keep stepping back to watch the memory shrink. Press `$` to return to the present. The \
                   program kept running in the meantime.",
            view: View::Past(Some(Tab::Sites)),
            ends: Ends::Done(|app| app.following()),
        },
        Step {
            hint: "You can rewind any session like this, as far back as memlive's recording goes. Press `q` to finish.",
            view: View::Any,
            ends: Ends::Done(|app| app.quit),
        },
    ],
};
