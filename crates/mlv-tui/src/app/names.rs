//! What the memory under the cursor is called: the functions and variables there, by
//! the names in the file that the program has loaded (see [`mlv_core::names`]).
//!
//! # When a file is read
//!
//! A file is read whole, beside the interface, once the cursor has stayed in its memory
//! for [`REST`]. Who holds an arrow key down passes many files, and none of them is
//! read. From then on, the names are only looked up as the panel is drawn. They are
//! there with the cursor, and nothing appears late while it moves.
//!
//! # For how long the names are kept
//!
//! For as long as the program has the file loaded, now or at the moment shown, but only
//! those used last where they take much memory. If the program loads the file again, it
//! is asked for again, as it can be another build by then.

use std::cell::RefCell;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::time::{Duration, Instant};

use mlv_core::names::{FileNames, Thing, Things, file_at, first_of};
use mlv_core::symbols::MappedFile;
use mlv_core::{Model, Vma};

use crate::app::{App, Query};

/// How long the cursor stays in the memory of a file before memlive reads its names.
const REST: Duration = Duration::from_millis(100);

/// The memory that the names of several files take together at most.
const MOST_BYTES: usize = 256 << 20;

/// How long memlive takes the names of a stripped file for all that there are: its
/// debug file can come later.
const STRIPPED_FOR: Duration = Duration::from_secs(60);

/// How many functions and variables are told of beside the map at most, and in the
/// panel that covers it.
const FEW: usize = 8;
const MANY: usize = 40;

/// A file as the program loaded it once.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Loading {
    /// Its device and inode.
    file: ((u32, u32), u64),
    /// Where its first mapping starts, and when the program made that.
    start: u64,
    born_ns: u64,
    /// How many other programs the process had executed by then.
    execs: usize,
}

impl Loading {
    fn of(model: &Model, first: &Vma) -> Loading {
        let (start, execs) = (first.start, model.execs().len());
        Loading { file: (first.dev, first.inode), start, born_ns: model.born_ns(start), execs }
    }

    fn is_in(&self, model: &Model) -> bool {
        model.vma_at(self.start).is_some_and(|v| Loading::of(model, v) == *self)
    }
}

/// The names of a file, none if it is no program or library, or why memlive cannot
/// tell them.
type Answer = Result<Option<Arc<FileNames>>, String>;

/// A file under the cursor whose names are to be read.
struct Wanted {
    loading: Loading,
    file: MappedFile,
    since: Instant,
}

/// The names of files, and what is read of them.
#[derive(Default)]
pub(super) struct Names {
    /// Those that were read, with when that was, the ones used last at the end.
    known: RefCell<Vec<(Loading, Answer, Instant)>>,
    wanted: RefCell<Option<Wanted>>,
    reading: Option<(Loading, Receiver<Answer>)>,
}

/// What has a name in a range of memory.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Named {
    /// The file's name, without its directories.
    pub(crate) file: String,
    /// The one function or variable that has all of the range, or where there is none,
    /// the file's data has it.
    pub(crate) whole: bool,
    /// Else how many have a part of it.
    pub(crate) functions: usize,
    pub(crate) variables: usize,
    /// That one, or the largest of several, the largest first.
    pub(crate) largest: Vec<NamedThing>,
    /// The range starts in the file's data.
    pub(crate) in_data: bool,
    /// Says that the file has no names to tell, or not all, and why.
    pub(crate) lacking: Option<String>,
}

/// A function or variable, as the panel tells of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NamedThing {
    pub(crate) thing: Thing,
    pub(crate) name: String,
    /// The other names that it has, where the panel has room for them.
    pub(crate) others: Vec<String>,
}

impl App {
    /// What has a name in `[start, end)`, the cell under the cursor or the byte under
    /// the hex cursor: how much, and the largest, as many as the panel can have room for,
    /// or more if it is the `whole` one. None while memlive does not know that yet, and
    /// where the memory belongs to no file.
    ///
    /// Of a range with several mappings, it is about the file of the first, which the
    /// panel describes.
    pub(crate) fn named(&self, start: u64, end: u64, whole: bool) -> Option<Named> {
        // Without anybody to ask, a wish would be there again with each frame.
        self.symbols.as_ref()?;
        let view = self.view();
        let first = view.vma_at(start).or_else(|| view.overlapping(start, end).next());
        let Some((v, mapped)) = first.and_then(|v| Some((v, file_at(view, v)?))) else {
            // It has not stayed in the file that it was in before.
            *self.names.wanted.borrow_mut() = None;
            return None;
        };
        let file = mapped.file_name()?.to_string();
        let names = match self.names_of(mapped)? {
            Ok(names) => names?,
            Err(why) => {
                let lacking = Some(format!("memlive knows no names in {file}: {why}"));
                return Some(Named { file, lacking, ..Named::default() });
            }
        };
        let from = start.max(v.start);
        let loaded = names.loaded_at(view, from)?;
        let lacking = names.stripped.then(|| format!("{file} was stripped, and only names what it exports"));
        let mut named = Named { file, in_data: loaded.in_data, lacking, ..Named::default() };
        let things = match names.thing_around(&loaded, start, end) {
            Some(thing) => {
                named.whole = true;
                Things { functions: 0, variables: 0, largest: vec![thing] }
            }
            None => {
                let mut things = names.things(&loaded, start, end, if whole { MANY } else { FEW });
                // What the user went to by its name comes before all others.
                let went_to = self.went_to().map(|(at, _)| at).filter(|at| (start..end).contains(at));
                if let Some(thing) = went_to.and_then(|at| names.thing_around(&loaded, at, at + 1)) {
                    let place = |thing: &Thing| (thing.kind, thing.start, thing.size);
                    things.largest.retain(|other| place(other) != place(&thing));
                    things.largest.insert(0, thing);
                }
                things
            }
        };
        (named.functions, named.variables) = (things.functions, things.variables);
        if things.largest.is_empty() {
            named.whole = names.loaded_at(view, end - 1) == Some(loaded);
        }
        let with_others = whole && things.largest.len() == 1;
        named.largest = things.largest.iter().map(|thing| self.told(&names, thing, with_others)).collect();
        Some(named)
    }

    /// Where `g` and `n` went last by a name, and what is there:
    /// `function malloc (libc.so.6, 512 B)`.
    fn went_to(&self) -> Option<(u64, &str)> {
        let search = self.search.as_ref()?;
        let Query::Places(places) = &search.query else { return None };
        places.get(search.shown?).map(|(at, _, what)| (*at, &what[..]))
    }

    /// `thing` by the name by which the user went to it, or else by the plainest that it
    /// has; with its other names if they are to be told too.
    fn told(&self, names: &FileNames, thing: &Thing, with_others: bool) -> NamedThing {
        let went_to = self.went_to().filter(|(at, _)| *at == thing.start).and_then(|(_, what)| {
            let name = what.strip_prefix(thing.kind.word())?.strip_prefix(' ')?;
            Some(name.rsplit_once(" (")?.0)
        });
        // One function can have hundreds of names, where a linker joined equal ones.
        let mut others = if with_others || went_to.is_some() { names.names(thing) } else { Vec::new() };
        let went_to = went_to.filter(|name| others.iter().any(|other| other == name));
        let name = went_to.map_or_else(|| names.name(thing), str::to_string);
        others.retain(|other| *other != name);
        NamedThing { thing: *thing, name, others }
    }

    /// The names of the file of `mapped`, a mapping of the moment shown, if memlive has
    /// read them. If not, they are read once the cursor has been here for a while.
    fn names_of(&self, mapped: &Vma) -> Option<Answer> {
        let view = self.view();
        let loading = Loading::of(view, first_of(view, mapped));
        let mut known = self.names.known.borrow_mut();
        let place = known.iter().position(|(of, ..)| *of == loading);
        if let Some(i) = place {
            known[i..].rotate_left(1);
        }
        let is_outdated = |answer: &Answer| match (answer, &self.symbols) {
            (Ok(Some(names)), Some(finder)) => finder.are_outdated(names),
            _ => false,
        };
        let answer = place.and_then(|_| known.last()).filter(|(_, answer, _)| !is_outdated(answer));
        let answer = answer.map(|(_, answer, at)| (answer.clone(), *at));
        let is_old = |(answer, at): &(Answer, Instant)| {
            matches!(answer, Ok(Some(names)) if names.stripped) && at.elapsed() > STRIPPED_FOR
        };
        let is_read_now = self.names.reading.as_ref().is_some_and(|(of, _)| *of == loading);
        let mut wanted = self.names.wanted.borrow_mut();
        match &answer {
            _ if is_read_now => *wanted = None,
            Some(known) if !is_old(known) => *wanted = None,
            _ if wanted.as_ref().is_some_and(|wanted| wanted.loading == loading) => {}
            _ => {
                let since = Instant::now();
                *wanted = MappedFile::of(mapped).map(|file| Wanted { loading, file, since });
            }
        }
        // The next frame comes by then, and the tick before it starts to read.
        if let Some(wanted) = wanted.as_ref().filter(|_| self.names.reading.is_none()) {
            self.chrome_by(wanted.since + REST);
        }
        answer.map(|(answer, _)| answer)
    }

    /// Takes the names that were read, and reads those of the file that the cursor has
    /// stayed in, one file at a time.
    pub(super) fn tick_names(&mut self) {
        if let Some((_, answer)) = &self.names.reading {
            let answer = match answer.try_recv() {
                Ok(answer) => answer,
                Err(TryRecvError::Empty) => return,
                Err(TryRecvError::Disconnected) => Err("memlive failed to read them".into()),
            };
            if let Some((loading, _)) = self.names.reading.take() {
                let known = self.names.known.get_mut();
                known.retain(|(of, ..)| *of != loading);
                known.push((loading, answer, Instant::now()));
                self.chrome_by(Instant::now());
            }
        }
        self.forget_names();
        let is_due = |wanted: &mut Wanted| wanted.since.elapsed() >= REST;
        let (Some(finder), Some(wanted)) = (self.symbols.clone(), self.names.wanted.get_mut().take_if(is_due)) else {
            return;
        };
        let (to, answer) = channel();
        let (file, seen_ns) = (wanted.file, wanted.loading.born_ns);
        let read = move || {
            // Nobody waits for it once the session has ended.
            let _ = to.send(finder.names(&file, seen_ns));
            crate::bell::wake();
        };
        // Without a thread, the sender is gone, and the next tick says so.
        let _ = std::thread::Builder::new().name("mlv-names".into()).spawn(read);
        self.names.reading = Some((wanted.loading, answer));
    }

    /// Forgets the names of files that the program no longer has, and where all of them
    /// take much memory, those that were used longest ago.
    fn forget_names(&mut self) {
        let mut known = std::mem::take(self.names.known.get_mut());
        known.retain(|(loading, ..)| loading.is_in(&self.live) || loading.is_in(self.view()));
        let bytes = |answer: &Answer| answer.as_ref().ok().and_then(|names| names.as_ref()).map_or(0, |n| n.bytes());
        let mut all: usize = known.iter().map(|(_, answer, _)| bytes(answer)).sum();
        while all > MOST_BYTES && known.len() > 1 {
            all -= bytes(&known.remove(0).1);
        }
        *self.names.known.get_mut() = known;
    }
}

#[cfg(test)]
mod tests;
