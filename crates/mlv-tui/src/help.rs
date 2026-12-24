//! The help as data: its lines, each under its title, with the keys that a line
//! is about and the views in which they do what it says. So `?` opens the help
//! at the part for the view shown, `/` finds a line by other words than its own,
//! and Enter presses the key of a line. The texts are in `ui::help`.

use std::borrow::Cow;
use std::ops::Range;
use std::rc::Rc;

use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::style::Color;

use crate::app::Tab;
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

impl Where {
    /// Where that is, and how to get there from the help.
    fn told(self) -> (String, String) {
        let tab = |tab: Tab| (format!("in the {} tab", tab.title()), format!("Press {} to go there", tab.digit()));
        let map = Tab::Map.digit();
        let told = |view: &str, way: &str| (view.to_string(), way.to_string());
        match self {
            Where::Map => told("on the map", &format!("Press {map} to go there")),
            Where::Inspector => told("in the full inspector", "Press e on the map to open it"),
            Where::Hex => told("in the hex view", "Press x on the map to open it"),
            Where::Timeline => told("in the full-screen timeline", "Press t to open it"),
            Where::Ram => told("in the RAM of the computer", "Press r to open it"),
            Where::Mappings => tab(Tab::Mappings),
            Where::Sites => tab(Tab::Sites),
            Where::Threads | Where::CoreThreads => tab(Tab::Threads),
            Where::Events => tab(Tab::Events),
            Where::Keepers | Where::Found => told("in the results of a scan", "Press R to get some"),
            Where::History => told("in the history of a piece of memory", "Press B on the map to see one"),
            Where::Heap => tab(Tab::Heap),
            Where::Help => told("in the help", ""),
        }
    }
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

/// What Enter does with a line that has keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Enter {
    /// It presses the first of them.
    Presses,
    /// It says why not.
    Says(&'static str),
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
    enter: Enter,
    /// Other words that somebody could look for.
    words: &'static str,
}

fn piece(kind: Kind, name: impl Into<Cow<'static, str>>, text: impl Into<Cow<'static, str>>) -> Piece {
    Piece { kind, name: name.into(), color: None, text: text.into(), on: None, enter: Enter::Presses, words: "" }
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

    /// Other words that find this line, as somebody would type them who does not
    /// know the one it uses.
    pub(crate) fn words(self, words: &'static str) -> Piece {
        Piece { words, ..self }
    }

    /// Enter does not press the keys of this line, and says why.
    pub(crate) fn says(self, why: &'static str) -> Piece {
        Piece { enter: Enter::Says(why), ..self }
    }

    /// Its keys only move something, which from here is no use.
    pub(crate) fn moves(self) -> Piece {
        self.says("these keys only move and scroll. Press Esc to go back, and use them there")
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

/// What Enter does on a line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Pressed {
    /// It has no key.
    Nothing,
    /// Presses this key where the help was opened.
    There(KeyEvent),
    /// Presses this key of the help's own.
    Here(KeyEvent),
    /// Says why it presses none.
    Says(String),
}

impl HelpLine {
    pub(crate) fn has_a_key(&self) -> bool {
        !self.keys.is_empty()
    }

    /// The title it stands under, without what that says in parentheses.
    pub(crate) fn title(&self) -> &str {
        self.title.name.split(" (").next().unwrap_or_default()
    }

    fn on(&self) -> On {
        self.pieces[0].on.or(self.title.on).unwrap_or(On::Except(&[]))
    }

    /// The first of its keys, by name.
    fn key_name(&self) -> &str {
        let name = self.pieces[0].name.split_whitespace().next().unwrap_or_default();
        name.strip_suffix(',').filter(|name| !name.is_empty()).unwrap_or(name)
    }

    /// The words it is about: its title, its keys, its first sentence, and the
    /// words that stand for others.
    fn about(&self) -> String {
        let first = &self.pieces[0];
        let mut words = [self.title(), &first.name, first_sentence(&first.text)].map(in_words).join("|");
        self.pieces.iter().for_each(|piece| words.push_str(&format!("|{}", in_words(piece.words))));
        words
    }

    /// Every word it says.
    fn says(&self) -> String {
        self.pieces.iter().map(|piece| in_words(&piece.text) + "|").collect()
    }
}

fn first_sentence(text: &str) -> &str {
    text.split_inclusive(". ").next().unwrap_or_default()
}

/// The words of `text`, and where they are in it.
fn words_of(text: &str) -> impl Iterator<Item = (usize, &str)> {
    let words = text.split(|c: char| !c.is_alphanumeric()).filter(|word| !word.is_empty());
    words.map(|word| (word.as_ptr() as usize - text.as_ptr() as usize, word))
}

/// The words of `text`, in lower case, with a space before each one.
fn in_words(text: &str) -> String {
    words_of(text).flat_map(|(_, word)| [" ".to_string(), word.to_lowercase()]).collect()
}

/// Where `text` has what `query` finds: its words side by side, of the last one
/// at least the beginning, or else its longer words.
pub(crate) fn marks(text: &str, query: &str) -> Vec<Range<usize>> {
    let sought: Vec<String> = words_of(query).map(|(_, word)| word.to_lowercase()).collect();
    let words: Vec<(usize, &str)> = words_of(text).collect();
    // The end of the word at `at`, or of the part of it that `sought` is.
    let begins = |(at, word): (usize, &str), sought: &str| {
        let end = word.char_indices().map(|(i, c)| i + c.len_utf8()).nth(sought.chars().count() - 1)?;
        (word[..end].to_lowercase() == sought).then_some(at + end)
    };
    let Some((last, before)) =
        sought.split_last().filter(|(last, before)| !before.is_empty() || last.chars().count() > 1)
    else {
        return Vec::new();
    };
    let phrases = words.windows(sought.len()).filter_map(|found| {
        let whole = found.iter().zip(before).all(|((_, word), sought)| word.to_lowercase() == *sought);
        let end = begins(found[found.len() - 1], last).filter(|_| whole)?;
        Some(found[0].0..end)
    });
    let phrases: Vec<Range<usize>> = phrases.collect();
    if !phrases.is_empty() {
        return phrases;
    }
    let long: Vec<&String> = sought.iter().filter(|word| word.chars().count() > 3).collect();
    let word = |&word: &(usize, &str)| Some(word.0..long.iter().find_map(|sought| begins(word, sought))?);
    words.iter().filter_map(word).collect()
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

    /// The lines that `query` finds, first those that are about it, then those
    /// that only mention it. Words count from their beginning. A letter is the
    /// name of a key.
    pub(crate) fn finding(&self, query: &str) -> Vec<Nth> {
        let query = query.trim();
        let mut letters = query.chars();
        if let (Some(letter), None) = (letters.next(), letters.next()) {
            let is_it = |line: &&HelpLine| line.keys.iter().any(|key| *key == KeyEvent::from(KeyCode::Char(letter)));
            let found: Vec<Nth> = self.lines.iter().filter(is_it).map(|line| line.nth).collect();
            if !found.is_empty() {
                return found;
            }
        }
        let phrase = in_words(query);
        if phrase.is_empty() {
            // "??", "¾": as it is typed.
            let says = |piece: &Piece| [&piece.name[..], &piece.text, piece.words].iter().any(|s| s.contains(query));
            let has = |line: &&HelpLine| line.pieces.iter().any(says);
            return self.lines.iter().filter(has).map(|line| line.nth).collect();
        }
        let texts: Vec<(Nth, String, String)> =
            self.lines.iter().map(|line| (line.nth, line.about(), line.says())).collect();
        let fitting = |fits: &dyn Fn(&str) -> bool| -> Vec<Nth> {
            let about = texts.iter().filter(|(_, about, _)| fits(about));
            let mention = texts.iter().filter(|(_, about, says)| !fits(about) && fits(&format!("{about}|{says}")));
            about.chain(mention).map(|(nth, ..)| *nth).collect()
        };
        let found = fitting(&|text| text.contains(&phrase));
        if !found.is_empty() {
            return found;
        }
        let words: Vec<String> = phrase.split_whitespace().map(|word| format!(" {word}")).collect();
        fitting(&|text| words.iter().all(|word| text.contains(word)))
    }

    /// What Enter does on `line`, where the help was opened in `view`.
    pub(crate) fn press(&self, line: &HelpLine, view: Where) -> Pressed {
        let Some(&key) = line.keys.first() else { return Pressed::Nothing };
        let name = line.key_name();
        if let Enter::Says(why) = line.pieces[0].enter {
            return Pressed::Says(why.into());
        }
        let own = line.on();
        if own.names(Where::Help) {
            return Pressed::Here(key);
        }
        match own {
            On::Only(views) if !own.has(view) => {
                let (there, way) = views.first().map(|view| view.told()).unwrap_or_default();
                Pressed::Says(format!("{name} does this only {there}. {way} first"))
            }
            On::Except(_) if !own.has(view) => {
                let (there, _) = view.told();
                Pressed::Says(format!(
                    "{name} does not do this {there}. Press {} to go to the map first",
                    Tab::Map.digit()
                ))
            }
            On::Only(_) => Pressed::There(key),
            // A view can have a use of its own for the key.
            On::Except(_) => match self.lines.iter().find(|line| line.on().names(view) && line.keys.contains(&key)) {
                Some(other) => Pressed::Says(format!(
                    "where you came from, {name} does something else: {}",
                    first_sentence(&other.pieces[0].text).trim_end().trim_end_matches('.')
                )),
                None => Pressed::There(key),
            },
        }
    }
}
