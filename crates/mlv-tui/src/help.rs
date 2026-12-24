//! The help as data: its lines, each under its title, with the keys that a line
//! is about and the views in which they do what it says. So `?` opens the help
//! at the part for the view shown. The texts are in `ui::help`.

use std::borrow::Cow;
use std::rc::Rc;

use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::style::Color;

use crate::tour::presses;

/// A view that has keys of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Where {
    Map,
    /// The whole inspector, over the map or the hex view, whose keys it takes too.
    Inspector,
    Hex,
    /// The timeline in full screen.
    Timeline,
    /// The RAM of the computer (`r`).
    Ram,
    Mappings,
    Sites,
    Threads,
    /// The threads of a core file, with their call stacks.
    CoreThreads,
    Events,
    /// What keeps the memory (`R`).
    Keepers,
    /// The other lists that a scan makes: pointers, and blocks that leaked.
    Found,
    /// The history of a piece of memory (`B`).
    History,
    Heap,
    Help,
}

/// The views in which the keys of a line do what it says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum On {
    Only(&'static [Where]),
    /// In all but these.
    Except(&'static [Where]),
}

impl On {
    fn has(self, view: Where) -> bool {
        match self {
            // What is not the inspector's own acts on the map under it.
            On::Only(views) => views.contains(&view) || view == Where::Inspector && views.contains(&Where::Map),
            On::Except(views) => !views.contains(&view),
        }
    }

    /// Whether it names `view`, for which the help then opens there.
    fn names(self, view: Where) -> bool {
        matches!(self, On::Only(views) if views.contains(&view))
    }
}

/// How a piece of the help is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Title,
    /// Keys, or the name of something, and what it says about them.
    Keys,
    /// More about the piece before it.
    Also,
    Text,
    /// One of the things that a cell of the map shows.
    Channel,
    /// A fact about this session.
    Field,
}

/// A piece of the help: a title, or a paragraph under it.
#[derive(Clone, Debug)]
pub(crate) struct Piece {
    pub(crate) kind: Kind,
    /// What stands in the first column, or the title.
    pub(crate) name: Cow<'static, str>,
    pub(crate) text: Cow<'static, str>,
    /// The color of the text, if it has one of its own.
    pub(crate) color: Option<Color>,
    /// A line without its own has that of its title. `?` opens the help at the
    /// title that names the view shown.
    on: Option<On>,
}

fn piece(kind: Kind, name: impl Into<Cow<'static, str>>, text: impl Into<Cow<'static, str>>) -> Piece {
    Piece { kind, name: name.into(), color: None, text: text.into(), on: None }
}

/// The title of what follows. In parentheses it can say more.
pub(crate) fn section(title: &'static str) -> Piece {
    piece(Kind::Title, title, "")
}

/// A line about `keys`, whose names [`keys_named`] reads, or about something else
/// that has a name.
pub(crate) fn key(keys: &'static str, what: impl Into<Cow<'static, str>>) -> Piece {
    piece(Kind::Keys, keys, what)
}

/// More about the line above.
pub(crate) fn also(what: impl Into<Cow<'static, str>>) -> Piece {
    piece(Kind::Also, "", what)
}

pub(crate) fn text(what: &'static str) -> Piece {
    piece(Kind::Text, "", what)
}

pub(crate) fn channel(name: &'static str, what: &'static str) -> Piece {
    piece(Kind::Channel, name, what)
}

pub(crate) fn field(name: &'static str, value: impl Into<Cow<'static, str>>) -> Piece {
    piece(Kind::Field, name, value)
}

impl Piece {
    pub(crate) fn on(self, on: On) -> Piece {
        Piece { on: Some(on), ..self }
    }

    /// Written in `color`, if there is one.
    pub(crate) fn colored(self, color: Option<Color>) -> Piece {
        Piece { color, ..self }
    }
}

/// The keys that `names` begins with, as the first column of the help has them:
/// "h j k l / arrows", "Ctrl+U, Ctrl+W", "g <addr|name>". Any other word ends them.
pub(crate) fn keys_named(names: &str) -> Vec<KeyEvent> {
    let mut keys = Vec::new();
    for (i, name) in names.split_whitespace().enumerate() {
        let name = name.strip_suffix(',').filter(|name| !name.is_empty()).unwrap_or(name);
        // Between two names it means "or".
        if name == "/" && names.ends_with("arrows") && i > 0 {
            continue;
        }
        match key_named(name) {
            named if named.is_empty() => break,
            named => keys.extend(named),
        }
    }
    keys
}

/// The keys that one name stands for; none if it is no key's.
fn key_named(name: &str) -> Vec<KeyEvent> {
    let with = |held: KeyModifiers, codes: &[KeyCode]| codes.iter().map(|&code| KeyEvent::new(code, held)).collect();
    const ARROWS: [KeyCode; 4] = [KeyCode::Left, KeyCode::Down, KeyCode::Up, KeyCode::Right];
    if let Some(letter) = name.strip_prefix("Ctrl+").and_then(|name| name.chars().next()) {
        return with(KeyModifiers::CONTROL, &[KeyCode::Char(letter.to_ascii_lowercase())]);
    }
    match name {
        "arrows" => with(KeyModifiers::NONE, &ARROWS),
        "Shift+arrows" => with(KeyModifiers::SHIFT, &ARROWS),
        "PgUp" => with(KeyModifiers::NONE, &[KeyCode::PageUp]),
        "PgDn" => with(KeyModifiers::NONE, &[KeyCode::PageDown]),
        "Shift+Tab" => with(KeyModifiers::NONE, &[KeyCode::BackTab]),
        _ => match (presses(name), name.split_once('-')) {
            (keys, _) if keys.len() == 1 => keys,
            (_, Some((from, to))) if from.len() == 1 && to.len() == 1 => {
                let range = from.as_bytes()[0]..=to.as_bytes()[0];
                with(KeyModifiers::NONE, &range.map(|c| KeyCode::Char(char::from(c))).collect::<Vec<_>>())
            }
            _ => Vec::new(),
        },
    }
}

/// Which line of the help one is. Those about the session come and go while it
/// runs, and the others keep their numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Nth {
    Session(usize),
    Line(usize),
}

/// A line of the help: what it says first, and more about that.
#[derive(Clone, Debug)]
pub(crate) struct HelpLine {
    pub(crate) nth: Nth,
    pub(crate) title: Rc<Piece>,
    pub(crate) pieces: Vec<Piece>,
    keys: Vec<KeyEvent>,
}

impl HelpLine {
    /// The title it stands under, without what that says in parentheses.
    pub(crate) fn title(&self) -> &str {
        self.title.name.split(" (").next().unwrap_or_default()
    }

    fn on(&self) -> On {
        self.pieces[0].on.or(self.title.on).unwrap_or(On::Except(&[]))
    }
}

/// All lines of the help.
pub(crate) struct Help {
    pub(crate) lines: Vec<HelpLine>,
}

impl Help {
    /// The help from the pieces about this `session`, and the `rest`.
    pub(crate) fn new(session: Vec<Piece>, rest: Vec<Piece>) -> Help {
        let mut lines: Vec<HelpLine> = Vec::new();
        let mut title = Rc::new(section(""));
        let mut add = |pieces: Vec<Piece>, nth: fn(usize) -> Nth| {
            let before = lines.len();
            for piece in pieces {
                match (piece.kind, lines.last_mut()) {
                    (Kind::Title, _) => title = Rc::new(piece),
                    (Kind::Also, Some(line)) => line.pieces.push(piece),
                    _ => lines.push(HelpLine {
                        nth: nth(lines.len() - before),
                        title: title.clone(),
                        keys: if piece.kind == Kind::Keys { keys_named(&piece.name) } else { Vec::new() },
                        pieces: vec![piece],
                    }),
                }
            }
        };
        add(session, Nth::Session);
        add(rest, Nth::Line);
        Help { lines }
    }

    pub(crate) fn line(&self, nth: Nth) -> Option<&HelpLine> {
        self.lines.iter().find(|line| line.nth == nth)
    }

    /// The first line of what the help says about `view`: under the title for it,
    /// or else the line that names it.
    pub(crate) fn part_for(&self, view: Where) -> Option<Nth> {
        let first =
            |on: fn(&HelpLine) -> Option<On>| self.lines.iter().find(|line| on(line).is_some_and(|on| on.names(view)));
        first(|line| line.title.on).or_else(|| first(|line| line.pieces[0].on)).map(|line| line.nth)
    }

    /// The first line that says what `name` is of this session.
    pub(crate) fn field(&self, name: &str) -> Option<Nth> {
        let is_it = |line: &&HelpLine| line.pieces[0].kind == Kind::Field && line.pieces[0].name == name;
        self.lines.iter().find(is_it).map(|line| line.nth)
    }

    /// The keys that do something in `view`, as the lines have them.
    pub(crate) fn keys_in(&self, view: Where) -> Vec<KeyEvent> {
        self.lines.iter().filter(|line| line.on().has(view)).flat_map(|line| line.keys.clone()).collect()
    }
}
