//! `Ctrl+R`: the program that memlive started is started again. The interface asks
//! before a program that still runs is ended for that, and leaves as when the user
//! quits. The binary then starts the next run on the same terminal
//! ([`crate::Between`]).

use ratatui::crossterm::event::{KeyCode, KeyEvent};

use crate::app::{Prompt, PromptKind};
use crate::sessions::Processes;
use crate::typing::alone;

/// Says whether the program could be started now, and if not why: a sentence for the
/// user.
pub type CanStart = Box<dyn Fn() -> Result<(), String>>;

/// What `Ctrl+R` says where there is nothing that it could start again.
pub(crate) const ONLY_AFTER_RUN: &str = "Ctrl+R only works with a program that memlive started itself (`memlive run`)";

/// What the user was told once, and is not told again in the next run.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Told {
    limit: bool,
    follow: bool,
}

impl Processes {
    /// `Ctrl+R`: starts the program again if it has ended. While it runs, the user is
    /// asked first. A program that cannot be started now is not ended for it.
    pub(super) fn press_again(&mut self) {
        let says = match &self.again {
            None if self.tour.is_some() => {
                "Ctrl+R does not work in the demo. Press q to go back to the list, and start the lesson again there"
                    .into()
            }
            None => ONLY_AFTER_RUN.into(),
            Some(can_start) => match can_start() {
                Err(why) => why,
                Ok(()) if self.program_ended() => {
                    self.restarts = true;
                    return;
                }
                Ok(()) => {
                    let name = self.list[0].app.target.name.clone();
                    let app = self.shown();
                    app.prompt = Some(Prompt { kind: PromptKind::Again(name), input: String::new() });
                    app.clear_status();
                    return;
                }
            },
        };
        self.shown().set_status(says);
    }

    /// `key` answers whether the program is to be ended and started again. Returns
    /// false if nothing was asked.
    pub(super) fn answer_again(&mut self, key: &KeyEvent) -> bool {
        let has_ended = self.program_ended();
        let app = self.shown();
        let Some(Prompt { kind: PromptKind::Again(name), .. }) = &app.prompt else { return false };
        let says = format!("{name} keeps running");
        app.prompt = None;
        match key.code {
            KeyCode::Char('y' | 'Y') if alone(key) => {
                // Its file can have changed since the question.
                match self.again.as_ref().map_or(Ok(()), |can_start| can_start()) {
                    Ok(()) => self.restarts = true,
                    Err(why) => self.shown().set_status(why),
                }
            }
            _ if has_ended => {}
            _ => app.set_status(says),
        }
        true
    }

    /// Whether the program is to be started again, as the user asked.
    pub(crate) fn restarts(&self) -> bool {
        self.restarts
    }

    /// The program has ended, and the next run of it is being prepared.
    pub(crate) fn has_stopped(&mut self) {
        self.list.iter_mut().for_each(|p| p.app.stopping = false);
        let first = &mut self.list[0].app;
        let killed_by = first.live().exited().and_then(|exit| exit.signal);
        first.ended_by_memlive = killed_by.is_some_and(|signal| self.signalled.contains(&signal));
        self.shown().prompt = None;
        self.shown().clear_status();
    }

    pub(crate) fn told(&self) -> Told {
        Told { limit: self.told_limit, follow: self.told_follow }
    }

    pub(crate) fn was_told(&mut self, told: Told) {
        (self.told_limit, self.told_follow) = (told.limit, told.follow);
    }
}
