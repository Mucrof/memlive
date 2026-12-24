//! The RAM of the computer on the key `r`: whether this session can show it, its
//! keys and clicks, and which memory of the watched program the pages in it are.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use mlv_core::Vma;
use mlv_core::arena::ArenaId;
use mlv_core::computer::{Board, Page, Picture, Wanted, kind_of_owner};
use mlv_core::pages::PAGE_SIZE;
use mlv_core::vma::VmaKind;
use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::Rect;

use crate::app::{App, Tab};
use crate::describe::thread;
use crate::ramview::{Asked, RamView, Taken};
use crate::ui::ramview::{REDRAW, REDRAW_SOON, Subject, draw, draw_instead, rgb_of_kind};

/// How old the threads' arenas may be.
const ARENAS_EVERY: Duration = Duration::from_secs(5);

impl App {
    /// `r` shows the RAM of the computer, which a thread draws on `board`.
    pub fn with_computer(mut self, board: Arc<Board>) -> App {
        self.computer = Some(board);
        self
    }

    /// The name of the program that the process runs now: of the last one that it
    /// executed.
    fn program_now(&self) -> &str {
        self.view().execs().last().map_or(&self.target.name, |(_, name)| name)
    }

    /// Why there is no view of the RAM, if there is none.
    pub(super) fn why_no_ram_view(&self) -> Option<&'static str> {
        Some(if self.core.is_some() {
            "a core file does not say where in the computer's RAM the memory of the program was"
        } else if self.replay {
            "a recording does not say where in the computer's RAM the program's memory was. memlive can only show \
             this while the program runs"
        } else if self.served {
            "`memlive view` cannot show the RAM of the computer that the program runs on. To see it, run memlive \
             there with sudo"
        } else if self.traced_only {
            "this process had ended before memlive could follow it, so none of its memory is in RAM any more"
        } else if self.computer.is_none() {
            "to show where the program's memory lies in the RAM of this computer, memlive needs root: the kernel \
             tells nobody else. Start memlive with sudo"
        } else if !self.following() {
            "memlive can only show the RAM as it is now, and you are looking at an earlier moment. Press $ to go \
             back to the present, then r"
        } else {
            return None;
        })
    }

    /// What `r` asks about, and what it is called: the memory that the other keys of
    /// this tab act on.
    fn asked_of_ram(&self) -> Option<Asked> {
        let (start, end) = self.place('r').ok()?;
        let name = match self.tab {
            Tab::Map => match &self.hex {
                Some(hex) if self.view().heap().at(hex.cursor).is_none() => "the bytes at the cursor",
                Some(_) => "the block",
                None if self.selected_range().is_some() => "the selection",
                None => "the map's cell",
            },
            Tab::Mappings => "the mapping",
            Tab::Threads => "the thread's stack",
            Tab::Heap => "the arena",
            Tab::Events if self.findings.is_none() && self.biography.is_none() => "the filter's range",
            _ => "the block",
        };
        Some(Asked::new(start, end, name))
    }

    /// `r`: shows the RAM of the computer, with the pages marked that the cursor's
    /// cell of the map has.
    pub(super) fn open_ram_view(&mut self) {
        match self.why_no_ram_view() {
            Some(why) => self.set_status(why),
            None => {
                self.ram_view = Some(RamView::new(self.asked_of_ram()));
                self.status = None;
            }
        }
    }

    /// Tells the thread that reads the RAM what of it is on the screen, or that it
    /// can rest.
    pub(super) fn sync_ram_view(&self, shown: bool) {
        let Some(board) = &self.computer else { return };
        match self.ram_view.as_ref().filter(|_| shown) {
            Some(view) => board.show(Wanted { shown: view.shown(), memory: view.memory_of(self.view()) }),
            None => board.close(),
        }
    }

    /// Draws the view of the RAM in `area`.
    pub(crate) fn draw_ram_view(&mut self, f: &mut Frame, area: Rect) {
        let (Some(mut view), Some(board)) = (self.ram_view.take(), self.computer.clone()) else { return };
        view.wanted = self.grid.size;
        let now = Instant::now();
        let watched = Watched { app: self };
        let drawn = board.see(|picture| draw(f, area, &mut view, picture, &watched, self.truecolor, now));
        let refused = board.refused();
        if drawn.is_none() {
            draw_instead(f, area, refused.as_deref());
        }
        self.redraw_by(now + if drawn.is_none() && refused.is_none() { REDRAW_SOON } else { REDRAW });
        self.ram_view = Some(view);
        // What is on the screen is known only now.
        self.sync_ram_view(true);
    }

    /// Keys of the view of the RAM. Returns false for those that close it and do
    /// something else as well.
    pub(super) fn handle_ram_view_key(&mut self, key: KeyEvent) -> bool {
        let (Some(view), Some(board)) = (self.ram_view.as_mut(), self.computer.clone()) else { return false };
        match key.code {
            KeyCode::Char('q') => return false,
            KeyCode::Esc if view.is_open => view.is_open = false,
            KeyCode::Char('r') | KeyCode::Esc => {
                self.ram_view = None;
                self.status = None;
            }
            // Help is under it: closing the view shows it.
            KeyCode::Char('?') if self.tab == Tab::Help => self.ram_view = None,
            // Help opens at the part for the view, and closes it.
            KeyCode::Char('?') => return false,
            KeyCode::Tab | KeyCode::BackTab | KeyCode::Char('1'..='7' | 't') => {
                self.ram_view = None;
                return false;
            }
            KeyCode::Enter if view.cell_bytes() == PAGE_SIZE => self.go_to_page_in_ram(),
            KeyCode::Enter => _ = view.zoom_in(landing(view, &board)),
            KeyCode::Char(key @ ('*' | '_')) => {
                // The squares of the map have the same size.
                let (next, said) = view.next_size(key == '*');
                if let Some(size) = next {
                    view.resize(size);
                    self.set_size(size);
                }
                self.set_status(said);
            }
            _ => match view.handle_key(&key, |view| landing(view, &board)) {
                Taken::Yes => {}
                Taken::Saying(what) => self.set_status(what),
                Taken::No => self.set_status(
                    "the RAM of the computer (hjkl: move, + -: zoom, 0: all of the RAM, Enter: zoom in, and at last \
                     show the page on the map, r or Esc: close)",
                ),
            },
        }
        true
    }

    /// Enter on a single page frame: shows the page of the program in it on the
    /// map.
    fn go_to_page_in_ram(&mut self) {
        let (Some(view), Some(board)) = (self.ram_view.as_ref(), &self.computer) else { return };
        let (first, end) = view.cursor();
        let place = first * PAGE_SIZE;
        match board.see(|picture| picture.pages_on(first, end).next()).flatten() {
            Some(Page { addr, .. }) => {
                self.ram_view = None;
                self.jump_to(addr);
                let text = format!("the page {addr:#x} is at {place:#x} in the RAM of the computer");
                self.say_with_way_back(text, "");
            }
            None => self.set_status(format!(
                "there is no page of {} at this place in the RAM, so there is nothing to show on the map",
                self.program_now()
            )),
        }
    }

    /// A click in the view of the RAM, or the second one of a double click
    /// (`again`).
    pub(super) fn click_ram(&mut self, x: u16, y: u16, again: bool) -> bool {
        let clicked = self.ram_view.as_mut().is_some_and(|view| view.click(x, y));
        if clicked && again {
            self.handle_key(KeyEvent::from(KeyCode::Enter));
        }
        clicked
    }

    pub(super) fn wheel_ram(&mut self, x: u16, y: u16, up: bool) -> bool {
        let (Some(view), Some(board)) = (self.ram_view.as_mut(), &self.computer) else { return false };
        view.wheel(x, y, up, |view| landing(view, board))
    }
}

/// Where the cursor goes when it zooms in: to the first of the pages in its square
/// that the view was opened for, or else of the program.
fn landing(view: &RamView, board: &Board) -> u64 {
    let (first, end) = view.cursor();
    let page = board.see(|picture| {
        let frame = |page: &Page| picture.ram().frame_at(page.index);
        let is_asked = |page: &Page| view.asked.is_some_and(|asked| asked.has(page));
        let pages = picture.pages_on(first, end);
        pages.map(|page| (!is_asked(&page), frame(&page))).min().map(|(_, frame)| frame)
    });
    page.flatten().unwrap_or(first)
}

/// The watched program, whose memory the view tells apart by its kinds.
struct Watched<'a> {
    app: &'a App,
}

/// What a page of the program belongs to.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Part {
    /// The stack of this thread, or of one that is not known.
    Stack(Option<u32>),
    Arena(ArenaId),
    /// A mapping with a name, and its kind.
    Named(Arc<str>, VmaKind),
    Unnamed(VmaKind),
    /// The program has given the memory back since.
    Gone,
}

impl Part {
    fn of(app: &App, vma: &Vma) -> Part {
        let model = app.view();
        let arenas = model.arenas();
        let kind = arenas.kind_of(vma);
        if vma.name.as_deref() == Some("[stack]") {
            return Part::Stack(Some(app.target.pid));
        }
        if kind == VmaKind::Stack {
            return Part::Stack(model.stack_in_mapping_of(vma.start).and_then(|stack| stack.owner));
        }
        match (arenas.of(vma), &vma.name) {
            (Some(id), _) => Part::Arena(id),
            (None, Some(name)) => Part::Named(name.as_ref().into(), kind),
            (None, None) => Part::Unnamed(kind),
        }
    }

    /// What it is, after an amount of it.
    fn text(&self, app: &App) -> String {
        let model = app.view();
        match self {
            Part::Stack(Some(tid)) => format!("the stack of {}", thread(*tid, model)),
            Part::Stack(None) => "a stack that no thread uses now".into(),
            Part::Arena(ArenaId::Main) => "the heap".into(),
            Part::Arena(ArenaId::OnTheirOwn) => "large blocks of the heap".into(),
            Part::Arena(id @ ArenaId::At(_)) => {
                let arenas = app.thread_arenas(ARENAS_EVERY);
                let mut tids: Vec<u32> = arenas.iter().filter(|(_, (of, _))| of == id).map(|(tid, _)| *tid).collect();
                tids.sort_unstable();
                match tids[..] {
                    [] => format!("the heap, {}", id.label()),
                    [tid] => format!("the heap of {}", thread(tid, model)),
                    [tid, ..] => format!("the heap of {} and {} more", thread(tid, model), tids.len() - 1),
                }
            }
            Part::Named(name, kind) => {
                let name = name.rsplit('/').next().unwrap_or(name);
                match kind {
                    VmaKind::Code => format!("the code of {name}"),
                    VmaKind::ReadOnly => format!("the constants of {name}"),
                    VmaKind::Data => format!("the variables of {name}"),
                    _ => name.into(),
                }
            }
            Part::Unnamed(kind) => format!("{} memory", kind.label()),
            Part::Gone => "memory that the program has just given back".into(),
        }
    }
}

impl Subject for Watched<'_> {
    fn rgb(&self, owner: u8) -> (u8, u8, u8) {
        rgb_of_kind(owner)
    }

    fn name(&self, owner: u8) -> String {
        kind_of_owner(owner).label().into()
    }

    fn all(&self) -> String {
        self.app.program_now().into()
    }

    fn within(&self, picture: &Picture, first: u64, end: u64) -> Vec<(u64, String)> {
        let model = self.app.view();
        let mut parts: HashMap<Part, u64> = HashMap::new();
        let mut last: Option<(&Vma, Part)> = None;
        for page in picture.pages_on(first, end) {
            if !last.as_ref().is_some_and(|(vma, _)| (vma.start..vma.end).contains(&page.addr)) {
                last = model.vma_at(page.addr).map(|vma| (vma, Part::of(self.app, vma)));
            }
            let part = last.as_ref().map_or(Part::Gone, |(_, part)| part.clone());
            *parts.entry(part).or_default() += PAGE_SIZE;
        }
        let mut parts: Vec<(u64, String)> =
            parts.into_iter().map(|(part, bytes)| (bytes, part.text(self.app))).collect();
        parts.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        parts
    }

    fn notes(&self, view: &RamView, picture: &Picture) -> Vec<String> {
        let name = self.app.program_now();
        let mut notes = Vec::new();
        if picture.ended() {
            notes.push(format!("{name} has ended, so none of its memory is in RAM any more"));
        }
        let (first, end) = view.cursor();
        if end - first == 1 {
            let pages: Vec<Page> = picture.pages_on(first, end).collect();
            if let Some(page) = pages.first() {
                notes.push(format!("the page {:#x} of {name} (Enter: show it on the map)", page.addr));
            }
            if pages.len() > 1 {
                notes.push(format!("{name} has it mapped at {} addresses", pages.len()));
            } else if pages.iter().any(|page| page.shared) {
                notes.push("another process uses this page too".into());
            }
        }
        if let Some(asked) = view.asked.filter(|_| picture.looked().is_some()) {
            let (all, of) = (asked.pages(picture).count(), asked.name);
            let here = picture.pages_on(first, end).filter(|page| asked.has(page)).count();
            if all == 0 {
                notes.push(format!("nothing of {of} is in RAM"));
            } else if here > 0 && end - first > 1 {
                notes.push(match all {
                    1 => format!("the page of {of} is here"),
                    _ if here == all => format!("all {all} pages of {of} are here"),
                    _ if here == 1 => format!("one of the {all} pages of {of} is here"),
                    _ => format!("{here} of the {all} pages of {of} are here"),
                });
            }
        }
        notes
    }
}
