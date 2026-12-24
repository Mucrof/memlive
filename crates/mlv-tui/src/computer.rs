//! `memlive ram`: the RAM of the computer, with a color for each of the programs
//! that use the most of it.
//!
//! It draws what the view on `r` draws (see [`crate::ramview`]). But there the
//! reader tells the kinds of one program's memory apart, and here the programs
//! of the computer. It runs before the session, on a terminal of its own, as the
//! list of `memlive top` does, and gives back the process that the user wants to
//! watch.

use std::ops::ControlFlow;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use mlv_core::computer::{Board, OTHER_OWNER, Picture, Program, Use, Wanted};
use mlv_core::pages::PAGE_SIZE;
use ratatui::Frame;
use ratatui::crossterm::event::{
    Event as TermEvent, KeyCode, KeyEvent, KeyEventKind, MouseButton, MouseEvent, MouseEventKind,
};
use ratatui::layout::{Constraint, Layout};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

use crate::app::mouse::Presses;
use crate::input::{Next, TermInput};
use crate::palette::{Hue, detect_truecolor, slot_rgb};
use crate::ramview::{RamView, Taken};
use crate::sessions::ONLY_AFTER_RUN;
use crate::squares::SquareSize;
use crate::terminal::Screen;
use crate::typing::{alone, ctrl};
use crate::ui::fit::fitted;
use crate::ui::ramview::{REDRAW, REDRAW_SOON, Subject, draw, draw_instead};
use crate::ui::{clip, dim, scrub};

/// How long a frame waits for a terminal that has not taken the last one,
/// before the keys pressed meanwhile are looked at.
const BUSY: Duration = Duration::from_millis(250);

/// How many programs have a color of their own: as many as can be told apart at a
/// glance (see [`slot_rgb`]).
const COLORS: usize = 6;

/// How much more RAM than one that has a color another program needs to take it
/// over. Two that use about as much would else change places all the time.
const MORE: f64 = 1.25;

/// Which programs have a color, by their numbers.
#[derive(Debug, Default)]
struct Colors {
    of: [Option<u8>; COLORS],
    /// The same, with the largest first, for the legend. Between two looks, the order
    /// stays: programs that are about as large would swap places all the time.
    order: Vec<u8>,
    /// The look at the programs' pages that they were given by.
    looked: Option<Instant>,
}

impl Colors {
    fn slot(&self, owner: u8) -> Option<usize> {
        self.of.iter().position(|of| *of == Some(owner))
    }

    /// Gives the colors to the programs that use the most RAM, after each look at
    /// their pages. A program keeps its color as long as it is about among them.
    fn follow(&mut self, picture: &Picture) {
        if self.looked == picture.looked() && self.of.iter().any(Option::is_some) {
            return;
        }
        self.looked = picture.looked();
        // The reader puts those first that have the most memory by the kernel's count,
        // which is what there is to go by until the first look is over.
        let total = picture.total();
        let frames = |owner: u8| total.sum(|what| what == Use::Owned(owner));
        let mut programs: Vec<(u8, u64)> =
            picture.programs.iter().filter(|p| p.owner != OTHER_OWNER).map(|p| (p.owner, frames(p.owner))).collect();
        if self.looked.is_some() {
            programs.sort_by_key(|&(_, frames)| std::cmp::Reverse(frames));
            programs.retain(|&(_, frames)| frames > 0);
        }
        for slot in &mut self.of {
            *slot = slot.filter(|owner| programs.iter().any(|(of, _)| of == owner));
        }
        let largest = &programs[..programs.len().min(COLORS)];
        for &(owner, frames) in largest {
            if self.slot(owner).is_some() {
                continue;
            }
            let others = |of: u8| programs.iter().find(|(owner, _)| *owner == of).map_or(0, |(_, frames)| *frames);
            let is_large = |of: u8| largest.iter().any(|(owner, _)| *owner == of);
            // A free color, or that of the smallest which is not among them any more.
            let given_up = self.of.iter().enumerate().filter(|(_, of)| !of.is_some_and(is_large));
            let Some((slot, of)) = given_up.min_by_key(|(_, of)| of.map_or(0, others)) else { break };
            if of.is_none_or(|of| frames as f64 > others(of) as f64 * MORE) {
                self.of[slot] = Some(owner);
            }
        }
        self.order = programs.iter().map(|&(owner, _)| owner).filter(|&owner| self.slot(owner).is_some()).collect();
    }
}

/// The programs of the computer, whose memory the picture tells apart.
struct Programs<'a> {
    colors: &'a Colors,
    all: &'a [Program],
}

impl Programs<'_> {
    fn program(&self, owner: u8) -> Option<&Program> {
        self.all.iter().find(|program| program.owner == owner)
    }

    /// The program that has the most of the frames from `first` to before `end`.
    fn most_of(&self, picture: &Picture, (first, end): (u64, u64)) -> Option<&Program> {
        let tally = picture.tally(first, end);
        let owners = tally.iter().filter_map(|(what, frames)| match what {
            Use::Owned(owner) => Some((frames, owner)),
            _ => None,
        });
        owners.max_by_key(|&(frames, owner)| (frames, std::cmp::Reverse(owner))).and_then(|(_, of)| self.program(of))
    }
}

impl Subject for Programs<'_> {
    fn rgb(&self, owner: u8) -> (u8, u8, u8) {
        self.colors.slot(owner).map_or(Hue::SoloOther.rgb(), |slot| slot_rgb(slot as u32))
    }

    fn name(&self, owner: u8) -> String {
        match self.program(owner) {
            Some(Program { name, processes, .. }) if processes.len() > 1 => {
                format!("{name}, {} processes", processes.len())
            }
            Some(program) => program.name.clone(),
            None => "a program".into(),
        }
    }

    fn all(&self) -> String {
        "programs".into()
    }

    /// Each names itself.
    fn lead(&self) -> String {
        String::new()
    }

    fn legend_lines(&self) -> u16 {
        3
    }

    /// The programs without a color share one.
    fn seen(&self, what: Use) -> Use {
        match what {
            Use::Owned(owner) if self.colors.slot(owner).is_none() => Use::Programs,
            _ => what,
        }
    }

    fn place(&self, owner: u8) -> usize {
        self.colors.order.iter().position(|of| *of == owner).unwrap_or(usize::MAX)
    }

    fn within(&self, picture: &Picture, first: u64, end: u64) -> Vec<(u64, String)> {
        let name = |owner| match end - first {
            1 => format!("a page of {}", self.program(owner).map_or("a program", |program| &program.name)),
            _ => self.name(owner),
        };
        let mut programs: Vec<(u64, String)> = Vec::new();
        for (what, frames) in picture.tally(first, end).iter() {
            if let Use::Owned(owner) = what {
                programs.push((frames * PAGE_SIZE, name(owner)));
            }
        }
        programs.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        programs
    }

    fn notes(&self, view: &RamView, picture: &Picture) -> Vec<String> {
        let (first, end) = view.cursor();
        let unseen = picture.tally(first, end).sum(|what| what == Use::Unseen) > 0;
        Vec::from_iter(unseen.then(|| format!("{IN_A_CONTAINER}.")))
    }
}

/// Why the program that has some memory can stay unknown.
const IN_A_CONTAINER: &str = "memlive only sees the programs of this container, or of WSL 2";

/// Which of these processes has the most of its memory in the frames from the first
/// to before the second number.
type MostOf<'a> = &'a dyn Fn(&[u32], u64, u64) -> Option<u32>;

struct Ram<'a> {
    board: &'a Board,
    most_of: MostOf<'a>,
    view: RamView,
    colors: Colors,
    truecolor: bool,
    presses: Presses,
    /// What there is to say to the last key.
    status: Option<String>,
}

impl Ram<'_> {
    /// Draws the RAM, and the keys under it. Returns when to draw again.
    fn draw(&mut self, f: &mut Frame) -> Duration {
        let [area, foot] = Layout::vertical([Constraint::Min(3), Constraint::Length(1)]).areas(f.area());
        let now = Instant::now();
        let drawn = self.board.see(|picture| {
            self.colors.follow(picture);
            let programs = Programs { colors: &self.colors, all: &picture.programs };
            draw(f, area, &mut self.view, picture, &programs, self.truecolor, now);
            programs.most_of(picture, self.view.cursor()).map(|program| program.name.clone())
        });
        let refused = self.board.refused();
        if drawn.is_none() {
            draw_instead(f, area, refused.as_deref());
        }
        let line = match &self.status {
            Some(status) => Line::raw(format!(" {status}")),
            None => {
                let hint = |rank, keys, what: &str| (rank, vec![Span::styled(format!(" {keys} {what} "), dim())]);
                let mut hints = vec![hint(2, "hjkl", "move"), hint(3, "+ -", "zoom"), hint(5, "0", "all of the RAM")];
                hints.extend(
                    drawn
                        .as_ref()
                        .and_then(Option::as_ref)
                        .map(|name| hint(0, "Enter", &format!("watch {}", clip(name, 24)))),
                );
                let (keys, does) = if self.view.is_open { ("e Esc", "close") } else { ("e", "inspector") };
                hints.extend([hint(4, keys, does), hint(6, "* _", "larger cells"), hint(1, "q", "quit")]);
                fitted(hints, foot.width.into())
            }
        };
        f.render_widget(Paragraph::new(line), foot);
        scrub(f.buffer_mut());
        self.board.show(Wanted { shown: self.view.shown(), memory: Arc::default() });
        if drawn.is_none() && refused.is_none() { REDRAW_SOON } else { REDRAW }
    }

    fn see<R>(&self, see: impl FnOnce(&Programs, &Picture) -> R) -> Option<R> {
        self.board.see(|picture| see(&Programs { colors: &self.colors, all: &picture.programs }, picture))
    }

    /// A key. Breaks with the process to watch, or with none if the user leaves.
    fn key(&mut self, key: KeyEvent) -> ControlFlow<Option<u32>> {
        if key.kind != KeyEventKind::Press {
            return ControlFlow::Continue(());
        }
        self.status = None;
        match key.code {
            _ if ctrl(&key, 'c') => return ControlFlow::Break(None),
            _ if ctrl(&key, 'r') => self.status = Some(ONLY_AFTER_RUN.into()),
            _ if !alone(&key) => {}
            KeyCode::Esc if self.view.is_open => self.view.is_open = false,
            KeyCode::Char('q') | KeyCode::Esc => return ControlFlow::Break(None),
            KeyCode::Enter => return self.choose(),
            KeyCode::Char(key @ ('*' | '_')) => {
                let (next, said) = self.view.next_size(key == '*');
                next.into_iter().for_each(|size| self.view.resize(size));
                self.status = Some(said);
            }
            _ => match self.view.handle_key(&key, |view| landing(view, self.board, &self.colors)) {
                Taken::Yes => {}
                Taken::Saying(what) => self.status = Some(what.into()),
                Taken::No => self.status = Some("this key does nothing here".into()),
            },
        }
        ControlFlow::Continue(())
    }

    /// Enter: watches the program that has the most of the square.
    fn choose(&mut self) -> ControlFlow<Option<u32>> {
        let (first, end) = self.view.cursor();
        let Some(program) = self.see(|programs, picture| programs.most_of(picture, (first, end)).cloned()).flatten()
        else {
            let has = |what| self.board.see(|picture| picture.tally(first, end).sum(|of| of == what) > 0) == Some(true);
            let said = if has(Use::Unseen) {
                "memlive cannot see which program has the memory in this cell"
            } else if has(Use::Unattributed) {
                "memlive does not know yet which program has the memory in this cell"
            } else {
                "no program has memory of its own in this cell"
            };
            self.status = Some(said.into());
            return ControlFlow::Continue(());
        };
        let own = std::process::id();
        let processes: Vec<u32> = program.processes.iter().copied().filter(|&pid| pid != own).collect();
        match (self.most_of)(&processes, first, end) {
            Some(pid) => return ControlFlow::Break(Some(pid)),
            None if processes.is_empty() && !program.processes.is_empty() => {
                self.status = Some("this is memlive itself, which it cannot watch".into());
            }
            None => self.status = Some(format!("{} has no memory in this cell any more", program.name)),
        }
        ControlFlow::Continue(())
    }

    fn mouse(&mut self, ev: MouseEvent, now: Instant) -> ControlFlow<Option<u32>> {
        let (x, y) = (ev.column, ev.row);
        self.presses.pointer_at(x, y);
        match ev.kind {
            MouseEventKind::Down(MouseButton::Left) => {
                let again = self.presses.press(x, y, now);
                if self.view.click(x, y) && again {
                    return self.choose();
                }
            }
            MouseEventKind::ScrollUp | MouseEventKind::ScrollDown => {
                let up = ev.kind == MouseEventKind::ScrollUp;
                self.view.wheel(x, y, up, |view| landing(view, self.board, &self.colors));
            }
            _ => {}
        }
        ControlFlow::Continue(())
    }
}

/// Where the cursor goes when it zooms in: to the first page of the program that has
/// the most of its square.
fn landing(view: &RamView, board: &Board, colors: &Colors) -> u64 {
    let (first, end) = view.cursor();
    let page = board.see(|picture| {
        let owner = Programs { colors, all: &picture.programs }.most_of(picture, (first, end))?.owner;
        picture.first_of(first, end, |what| what == Use::Owned(owner))
    });
    page.flatten().unwrap_or(first)
}

/// Shows the RAM of the computer, which a reader draws on `board`, on a terminal of
/// its own: the pid of the process that the user wants to watch, or `None` if the user
/// left. `most_of` says which of some processes has the most memory in some frames.
/// `sees_all` is false in a container.
pub fn show(board: &Board, most_of: MostOf, sees_all: bool) -> Result<Option<u32>> {
    let mut screen = Screen::take()?;
    screen.take_mouse();
    let mut ram = Ram {
        board,
        most_of,
        view: RamView::new(None),
        colors: Colors::default(),
        truecolor: detect_truecolor(),
        presses: Presses::default(),
        status: (!sees_all).then(|| IN_A_CONTAINER.into()),
    };
    match SquareSize::at_start() {
        Ok(size) => ram.view.wanted = size,
        Err(said) => ram.status = Some(said),
    }
    let chosen = run(&mut screen, &mut ram);
    board.close();
    chosen
}

fn run(screen: &mut Screen, ram: &mut Ram) -> Result<Option<u32>> {
    // Read on a thread of its own, so that a terminal that hangs up never
    // holds this one (see `crate::input`); dropped, and its thread stopped,
    // before the session asks the terminal what it can draw.
    let mut input = TermInput::start()?;
    let mut again = Instant::now();
    loop {
        // A terminal that has not taken the last frame gets the next one later.
        if screen.ready_within(BUSY) {
            let mut wait = Duration::ZERO;
            if let Err(e) = screen.draw(|f| wait = ram.draw(f)) {
                // A terminal that hung up takes nothing, and no one is left to
                // choose.
                if input.hung_up() {
                    return Ok(None);
                }
                return Err(e.into());
            }
            again = Instant::now() + wait;
        }
        let done = match input.next(again.saturating_duration_since(Instant::now()))? {
            // No one is left to choose.
            Next::HungUp => return Ok(None),
            Next::Event(TermEvent::Key(key)) if ctrl(&key, 'l') => {
                screen.repaint();
                ControlFlow::Continue(())
            }
            Next::Event(TermEvent::Key(key)) => ram.key(key),
            Next::Event(TermEvent::Mouse(ev)) => ram.mouse(ev, Instant::now()),
            Next::Event(_) | Next::Idle => ControlFlow::Continue(()),
        };
        if let ControlFlow::Break(chosen) = done {
            return Ok(chosen);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use mlv_core::computer::{BLOCK, Ram as Frames};
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use ratatui::crossterm::event::KeyModifiers;

    use super::*;

    const MIB: u64 = 1 << 20;

    fn program(owner: u8, name: &str, processes: &[u32]) -> Program {
        Program { owner, name: name.into(), processes: processes.into() }
    }

    /// A computer with 64 MiB of RAM, half of which is files, and programs that have as
    /// many frames as `amounts` says, one after the other from the start.
    fn picture(programs: &[Program], amounts: &[(u8, usize)]) -> Picture {
        let mut picture = Picture::new(Frames::new(&[(0, 64 * MIB)]));
        let now = Instant::now();
        for block in 0..picture.blocks() {
            picture.read(block, &[if block < 16 { Use::Free } else { Use::Files }; BLOCK], now);
        }
        let mut at = 0;
        for &(owner, frames) in amounts {
            for index in at..at + frames {
                picture.find(index);
                picture.own(index, Use::Owned(owner));
            }
            at += frames;
        }
        picture.programs = programs.into();
        picture.end_look(Arc::default(), now, false);
        picture
    }

    /// The largest programs have the colors, and keep them as long as they are about as
    /// large as others.
    #[test]
    fn a_program_keeps_its_color_while_it_is_among_the_largest() {
        let names = ["a", "b", "c", "d", "e", "f", "g", "h"];
        let programs: Vec<Program> = (0..8).map(|i| program(i as u8, names[i], &[10 + i as u32])).collect();
        let mut colors = Colors::default();
        // Before the first look is over, the order of the reader counts.
        let mut begun = Picture::new(Frames::new(&[(0, 64 * MIB)]));
        begun.programs = programs.clone().into();
        colors.follow(&begun);
        assert_eq!(colors.of, [0, 1, 2, 3, 4, 5].map(Some));
        // The seventh is larger than the sixth, but not by much.
        let amounts =
            |sixth, seventh| [(0, 900), (1, 800), (2, 700), (3, 600), (4, 500), (5, sixth), (6, seventh), (7, 9)];
        colors.follow(&picture(&programs, &amounts(400, 420)));
        assert_eq!(colors.of, [0, 1, 2, 3, 4, 5].map(Some));
        colors.follow(&picture(&programs, &amounts(300, 420)));
        assert_eq!(colors.of, [0, 1, 2, 3, 4, 6].map(Some));
        // One ends: its color is free for the next in size.
        colors.follow(&picture(&programs, &[(0, 900), (2, 700), (3, 600), (4, 500), (5, 300), (6, 420), (7, 9)]));
        assert_eq!(colors.of, [0, 5, 2, 3, 4, 6].map(Some));
        colors.follow(&picture(&programs[..2], &[(0, 900), (1, 5)]));
        assert_eq!(colors.of, [Some(0), Some(1), None, None, None, None]);
    }

    /// A computer on whose board firefox has 40 MiB, java 10 MiB, and a library lies
    /// between them.
    fn board() -> Board {
        let programs = [
            program(4, "firefox", &[30, 31, 32]),
            program(7, "java", &[40]),
            program(9, "memlive", &[std::process::id()]),
        ];
        let mut picture = picture(&programs, &[(4, 40 * 256), (7, 10 * 256), (9, 100)]);
        for index in 50 * 256 + 100..50 * 256 + 400 {
            picture.find(index);
            picture.own(index, Use::Several);
        }
        let board = Board::default();
        board.show(Wanted { shown: (0, 1), memory: Arc::default() });
        board.begin(picture);
        board
    }

    fn ram<'a>(board: &'a Board, most_of: MostOf<'a>) -> Ram<'a> {
        Ram {
            board,
            most_of,
            view: RamView::new(None),
            colors: Colors::default(),
            truecolor: true,
            presses: Presses::default(),
            status: None,
        }
    }

    fn screen(ram: &mut Ram, columns: u16, rows: u16) -> String {
        let mut terminal = Terminal::new(TestBackend::new(columns, rows)).unwrap();
        terminal.draw(|f| _ = ram.draw(f)).unwrap();
        let cells: Vec<&str> = terminal.backend().buffer().content.iter().map(|cell| cell.symbol()).collect();
        cells.chunks(columns.into()).map(|row| row.concat() + "\n").collect()
    }

    /// The largest program comes first, with its processes and its amount, and what
    /// nobody has alone is not given to one of them.
    #[test]
    fn the_legend_names_the_programs() {
        let board = board();
        let most_of = |_: &[u32], _, _| None;
        let shown = screen(&mut ram(&board, &most_of), 100, 30);
        let legend = ["firefox, 3 processes 40M", "java 10M", "memlive 400K", "shared by several programs 1.2M"];
        let places: Vec<Option<usize>> = legend.iter().map(|entry| shown.find(entry)).collect();
        assert!(places.iter().all(Option::is_some) && places.is_sorted(), "{places:?}\n{shown}");
        assert!(shown.contains(" RAM of this computer · 64 MiB"), "{shown}");
        assert!(shown.contains("Enter watch firefox"), "{shown}");
    }

    /// The programs without a color are the other programs. What a program took since the
    /// last look is not said to be theirs.
    #[test]
    fn memory_of_which_the_program_is_not_known_is_not_that_of_the_others() {
        let names = ["a", "b", "c", "d", "e", "f", "g", "h"];
        let programs: Vec<Program> = (0..8).map(|i| program(i as u8, names[i], &[10 + i as u32])).collect();
        let amounts: Vec<(u8, usize)> = (0..8).map(|i| (i, (9 - i as usize) * 256)).collect();
        let mut picture = picture(&programs, &amounts);
        picture.read(31, &[Use::Unattributed; BLOCK], Instant::now());
        let board = Board::default();
        board.show(Wanted { shown: (0, 1), memory: Arc::default() });
        board.begin(picture);
        let most_of = |_: &[u32], _, _| None;
        let mut ram = ram(&board, &most_of);
        let shown = screen(&mut ram, 100, 30);
        for entry in ["f 4M", "other programs 5M", "programs, not known which yet 2M"] {
            assert!(shown.contains(entry), "{entry}\n{shown}");
        }
        ram.view.go_to(31 * BLOCK as u64);
        assert_eq!(ram.key(KeyEvent::from(KeyCode::Enter)), ControlFlow::Continue(()));
        assert_eq!(ram.status.as_deref(), Some("memlive does not know yet which program has the memory in this cell"));
    }

    /// In a container, some memory is of programs that memlive does not see. It says so at the
    /// start, and where that memory is.
    #[test]
    fn in_a_container_some_programs_stay_unknown() {
        let mut picture = picture(&[program(0, "a", &[10])], &[(0, 2048)]);
        picture.read(31, &[Use::Unseen; BLOCK], Instant::now());
        let board = Board::default();
        board.show(Wanted { shown: (0, 1), memory: Arc::default() });
        board.begin(picture);
        let most_of = |_: &[u32], _, _| None;
        let mut ram = ram(&board, &most_of);
        let shown = screen(&mut ram, 100, 30);
        assert!(shown.contains("programs, not known which 2M") && !shown.contains("of this container"), "{shown}");
        ram.view.go_to(31 * BLOCK as u64);
        let shown = screen(&mut ram, 100, 30);
        assert!(shown.contains("memlive only sees") && shown.contains("of this container"), "{shown}");
        assert_eq!(ram.key(KeyEvent::from(KeyCode::Enter)), ControlFlow::Continue(()));
        assert_eq!(ram.status.as_deref(), Some("memlive cannot see which program has the memory in this cell"));
    }

    /// Enter gives the process that has the most of the square, and says so where there is
    /// none to watch.
    #[test]
    fn enter_watches_the_program_of_the_square() {
        let board = board();
        let asked = RefCell::new(Vec::new());
        let most_of = |processes: &[u32], first: u64, end: u64| {
            asked.borrow_mut().push((processes.to_vec(), first, end));
            processes.last().copied()
        };
        let mut ram = ram(&board, &most_of);
        screen(&mut ram, 100, 30);
        let press = |ram: &mut Ram, code| ram.key(KeyEvent::from(code));
        assert_eq!(press(&mut ram, KeyCode::Enter), ControlFlow::Break(Some(32)));
        let square = ram.view.cell_bytes() / PAGE_SIZE;
        assert_eq!(asked.take(), [(vec![30, 31, 32], 0, square)]);
        // memlive's own memory begins at 50 MiB, and the library behind it.
        ram.view.go_to(50 * 256);
        while ram.view.cell_bytes() > PAGE_SIZE {
            _ = press(&mut ram, KeyCode::Char('+'));
        }
        assert!(screen(&mut ram, 100, 30).contains("a page of memlive"));
        assert_eq!(press(&mut ram, KeyCode::Enter), ControlFlow::Continue(()));
        assert_eq!(ram.status.as_deref(), Some("this is memlive itself, which it cannot watch"));
        ram.view.go_to(50 * 256 + 200);
        assert_eq!(press(&mut ram, KeyCode::Enter), ControlFlow::Continue(()));
        assert_eq!(ram.status.as_deref(), Some("no program has memory of its own in this cell"));
        assert!(asked.take().iter().all(|(processes, ..)| processes.is_empty()), "nobody was looked for");
        // No program of memlive's own is here, for it to start again.
        let ctrl_r = KeyEvent::new(KeyCode::Char('r'), KeyModifiers::CONTROL);
        assert_eq!(ram.key(ctrl_r), ControlFlow::Continue(()));
        assert!(screen(&mut ram, 100, 30).contains(ONLY_AFTER_RUN));
        assert_eq!(press(&mut ram, KeyCode::Esc), ControlFlow::Break(None));
    }

    /// `+` goes to the memory of the program that has the most of the square.
    #[test]
    fn zooming_in_goes_to_the_program() {
        let board = board();
        let most_of = |_: &[u32], _, _| None;
        let mut ram = ram(&board, &most_of);
        screen(&mut ram, 100, 30);
        ram.view.go_to(40 * 256 - 1);
        _ = ram.key(KeyEvent::from(KeyCode::Char('+')));
        let (first, end) = ram.view.cursor();
        let most = ram.see(|programs, picture| programs.most_of(picture, (first, end)).map(|p| p.owner)).flatten();
        assert_eq!(most, Some(4), "{first}-{end}");
    }
}
