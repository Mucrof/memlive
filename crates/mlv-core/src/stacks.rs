//! Call stacks: the frames the collectors captured, and the names the
//! symbolizer gave them, by stack id.
//!
//! # Names
//!
//! The symbolizer names a frame by its source ([`FrameName`]): the
//! functions whose code is at the frame's address, innermost first, each at
//! its file and line where the debug information says. Functions the
//! compiler inlined there come first; the last is the function whose code
//! holds the address.
//!
//! A program's stacks share most of their names: a compiler's 324 443
//! stacks held 4.8 million named frames, of 10 720 functions, and in a
//! compile of C++ 5.17 million frames had 18 810 addresses. So the table
//! keeps each string, a function's name or a file's path, once, in
//! [`Names`], and each frame's source once too, as places among those
//! strings. A stack holds its frames' sources as places ([`SourceId`]): 4
//! bytes a frame, against the 16 of a pointer to a shared source. A stack's
//! names are read through [`StackRef`], which pairs it with the table.
//!
//! The places are the table's own. Events carry names as text, and each
//! model places them in its own table as it applies them, so two models of
//! one program can number the same name differently.
//!
//! # Keyframes
//!
//! A keyframe holds the strings once, then the sources as places among
//! them, then each stack with its frames' places among the sources: a
//! frame's name costs about two bytes there. Reading one makes one string
//! for each name, which every source through it shares. Each place read is
//! checked against what was read before it, so a damaged or crafted
//! keyframe is refused rather than read into stacks whose names are not
//! there.

use std::borrow::Cow;
use std::ops::Deref;
use std::sync::Arc;

use serde::de::Error as _;
use serde::ser::SerializeStruct;
use serde::{Deserialize, Serialize};

use crate::heap::{FastMap, StackId};
use crate::python;
use crate::site::{Fit, SiteRule, site_among};
use crate::symbols::short_name;

/// The place of a string, a function's name or a file's path, in a table of
/// names ([`Names`]).
pub type NameId = u32;

/// The place of a frame's source in a table of names ([`Names`]).
pub type SourceId = u32;

/// One function of a frame's source (see [`FrameName`]): its name, and the
/// file and line of its code at the frame's address, where the debug
/// information says.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SourceLine {
    pub function: Arc<str>,
    /// The source file's path, as the debug information gives it.
    pub file: Option<Arc<str>>,
    /// From 1; 0 where the line is not known.
    pub line: u32,
}

/// What the symbolizer named a frame by: its source, the functions whose
/// code is at the frame's address, innermost first. Those the compiler
/// inlined there come first, each at the line of its code there; the last
/// is the function whose code holds the address, at the line of the call
/// to the first inlined one, or of the address itself. Never empty: a frame
/// nothing names has for function the place in its file, `libfoo.so+0x1234`,
/// or outside of any file its address, `0x…`. An older recording has the
/// address for both.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct FrameName(Arc<[SourceLine]>);

impl FrameName {
    /// The source `lines`, innermost first; `None` if there are none.
    pub fn new(lines: Vec<SourceLine>) -> Option<FrameName> {
        (!lines.is_empty()).then(|| FrameName(lines.into()))
    }

    /// The functions of the source, innermost first.
    pub fn lines(&self) -> &[SourceLine] {
        &self.0
    }

    /// The function whose code holds the frame's address: the last of the
    /// source.
    pub fn function(&self) -> &Arc<str> {
        &self.0[self.0.len() - 1].function
    }
}

impl From<Arc<str>> for FrameName {
    /// A frame named by its function alone, with no file or line.
    fn from(function: Arc<str>) -> FrameName {
        FrameName(Arc::new([SourceLine { function, file: None, line: 0 }]))
    }
}

impl From<&str> for FrameName {
    fn from(function: &str) -> FrameName {
        FrameName::from(Arc::<str>::from(function))
    }
}

impl From<String> for FrameName {
    fn from(function: String) -> FrameName {
        FrameName::from(Arc::<str>::from(function))
    }
}

impl Serialize for FrameName {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for FrameName {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        FrameName::new(Vec::deserialize(deserializer)?).ok_or_else(|| D::Error::custom("a frame named by nothing"))
    }
}

/// A function of a frame's source as a table holds it: the places of its
/// name and of its file among the strings, and its line.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub(crate) struct Spot {
    function: NameId,
    /// [`NO_FILE`] where the file is not known.
    file: NameId,
    line: u32,
}

/// The place of the file of a [`Spot`] whose file is not known.
const NO_FILE: NameId = NameId::MAX;

/// What tells a site from others in a table of names: the function, and for one of
/// Python its file (see [`crate::python`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SiteId {
    function: NameId,
    /// [`NO_FILE`] for a function that its name alone tells.
    file: NameId,
}

/// The strings of a model's stack frames, each held once, in the order they
/// came, and the sources of the frames, each held once as places among the
/// strings. A string or a source keeps its place for as long as the table
/// lasts.
#[derive(Clone, Debug, Default)]
pub struct Names {
    list: Vec<Arc<str>>,
    places: FastMap<Arc<str>, NameId>,
    sources: Vec<Arc<[Spot]>>,
    source_places: FastMap<Arc<[Spot]>, SourceId>,
}

impl Names {
    /// The string at `place`.
    pub fn get(&self, place: NameId) -> Option<&Arc<str>> {
        self.list.get(place as usize)
    }

    /// How many strings the table holds.
    pub fn len(&self) -> usize {
        self.list.len()
    }

    pub fn is_empty(&self) -> bool {
        self.list.is_empty()
    }

    /// How many frame sources the table holds.
    pub fn sources(&self) -> usize {
        self.sources.len()
    }

    /// The place of `name`, added at the end if it is new.
    fn place(&mut self, name: &Arc<str>) -> NameId {
        if let Some(&place) = self.places.get(&**name) {
            return place;
        }
        let place = self.list.len() as NameId;
        self.list.push(name.clone());
        self.places.insert(name.clone(), place);
        place
    }

    /// The place of the source `name`, added at the end if it is new, its
    /// strings too.
    fn place_source(&mut self, name: &FrameName) -> SourceId {
        let spots = name
            .lines()
            .iter()
            .map(|l| Spot {
                function: self.place(&l.function),
                file: l.file.as_ref().map_or(NO_FILE, |f| self.place(f)),
                line: l.line,
            })
            .collect();
        self.place_spots(spots)
    }

    /// The place here of the source at `place` of the table `other`, added as
    /// [`Names::place_source`] adds one.
    fn place_from(&mut self, other: &Names, place: SourceId) -> SourceId {
        let spots = other.sources[place as usize]
            .iter()
            .map(|s| Spot {
                function: self.place(&other.list[s.function as usize]),
                file: other.list.get(s.file as usize).map_or(NO_FILE, |f| self.place(f)),
                line: s.line,
            })
            .collect();
        self.place_spots(spots)
    }

    fn place_spots(&mut self, spots: Vec<Spot>) -> SourceId {
        if let Some(&place) = self.source_places.get(spots.as_slice()) {
            return place;
        }
        let place = self.sources.len() as SourceId;
        let spots: Arc<[Spot]> = spots.into();
        self.sources.push(spots.clone());
        self.source_places.insert(spots, place);
        place
    }

    /// The functions of the source at `place`, innermost first, as frame
    /// `frame` of a stack has them.
    fn source(&self, place: SourceId, frame: usize) -> impl Iterator<Item = SourceRef<'_>> + '_ {
        let spots = self.sources.get(place as usize).map_or(&[][..], |s| &s[..]);
        spots.iter().enumerate().filter_map(move |(i, spot)| {
            Some(SourceRef {
                frame,
                function: self.list.get(spot.function as usize)?,
                file: self.list.get(spot.file as usize),
                line: spot.line,
                inlined: i + 1 < spots.len(),
            })
        })
    }

    /// How the site `site` reads.
    pub fn site_name(&self, site: SiteId) -> Option<Cow<'_, str>> {
        let function = self.get(site.function)?;
        Some(match self.get(site.file) {
            Some(file) => Cow::Owned(python::site(function, Some(file), 0)),
            None => Cow::Borrowed(&**function),
        })
    }

    /// The function whose code holds the address of a frame of source
    /// `place`: the last of the source.
    fn function(&self, place: SourceId) -> Option<&Arc<str>> {
        let spot = self.sources.get(place as usize)?.last()?;
        self.list.get(spot.function as usize)
    }

    /// A table of the strings `list` and the sources `sources`, each at its
    /// index, as a keyframe holds them; an error if a source names a string
    /// the list does not hold, or none. A string or a source listed twice
    /// keeps both places, and is found at the first.
    fn of_lists(list: Vec<Arc<str>>, sources: Vec<Vec<Spot>>) -> Result<Names, String> {
        let mut places = FastMap::with_capacity_and_hasher(list.len(), Default::default());
        for (place, name) in list.iter().enumerate() {
            places.entry(name.clone()).or_insert(place as NameId);
        }
        let within = |spot: &Spot| {
            (spot.function as usize) < list.len() && (spot.file == NO_FILE || (spot.file as usize) < list.len())
        };
        let mut source_places = FastMap::with_capacity_and_hasher(sources.len(), Default::default());
        let mut kept = Vec::with_capacity(sources.len());
        for (place, spots) in sources.into_iter().enumerate() {
            if spots.is_empty() || !spots.iter().all(within) {
                return Err(format!("frame source {place} names a string outside the table of names, or none"));
            }
            let spots: Arc<[Spot]> = spots.into();
            source_places.entry(spots.clone()).or_insert(place as SourceId);
            kept.push(spots);
        }
        Ok(Names { list, places, sources: kept, source_places })
    }
}

/// One function of a frame's source (see [`FrameName`]), as a stack reads
/// it from its table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourceRef<'a> {
    /// The frame whose source it is, innermost first.
    pub frame: usize,
    pub function: &'a Arc<str>,
    pub file: Option<&'a Arc<str>>,
    /// From 1; 0 where the line is not known.
    pub line: u32,
    /// The compiler inlined it into the next function of the frame's
    /// source.
    pub inlined: bool,
}

/// A captured call stack, innermost frame first, starting at the caller of
/// the allocation function. Names arrive later from the symbolizer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Stack {
    pub frames: Vec<u64>,
    /// Each frame's source, as its place in the table's [`Names`]: empty
    /// until the symbolizer has named the stack. [`StackRef`] reads them.
    pub(crate) names: Vec<SourceId>,
    /// The allocation site, once names are known, by the heap's
    /// [`SiteRule`]: the place of its function among the functions of the
    /// frames' sources, innermost first (see [`StackRef::lines`]).
    pub site_line: Option<usize>,
    /// Its outer callers are missing: the stack went deeper than the frames
    /// kept, or they were not found.
    pub cut: bool,
}

/// A stack as keyframes hold it. Its site is not held: a stack read chooses
/// it by the process's rule (see [`crate::site`]), once its names are read.
#[derive(Deserialize)]
struct StoredStack {
    frames: Vec<u64>,
    names: Vec<SourceId>,
    cut: bool,
}

/// A stack as a keyframe writes it (see [`StoredStack`]).
#[derive(Serialize)]
struct StoredStackOut<'a> {
    frames: &'a [u64],
    names: &'a [SourceId],
    cut: bool,
}

/// A call stack with the table that holds its names, as
/// [`crate::heap::Heap::stack`] gives it. It reads as the [`Stack`] itself
/// for the frames, the site and whether it was cut.
#[derive(Clone, Copy, Debug)]
pub struct StackRef<'a> {
    stack: &'a Stack,
    table: &'a Names,
    fits: &'a [Box<[Fit]>],
}

impl Deref for StackRef<'_> {
    type Target = Stack;

    fn deref(&self) -> &Stack {
        self.stack
    }
}

impl<'a> StackRef<'a> {
    /// Whether the symbolizer has named the frames.
    pub fn is_named(&self) -> bool {
        !self.stack.names.is_empty()
    }

    /// The function whose code holds frame `i`, innermost first, once
    /// named: the last of the frame's source.
    pub fn name(&self, i: usize) -> Option<&'a Arc<str>> {
        self.stack.names.get(i).and_then(|&place| self.table.function(place))
    }

    /// For each frame, innermost first, the function whose code holds it;
    /// none until they are named.
    pub fn names(&self) -> impl Iterator<Item = &'a Arc<str>> + 'a {
        let table = self.table;
        self.stack.names.iter().filter_map(move |&place| table.function(place))
    }

    /// The place of frame `i`'s source in the table, once named: frames of one
    /// source have one place, and no other frames do.
    pub fn source_id(&self, i: usize) -> Option<SourceId> {
        self.stack.names.get(i).copied()
    }

    /// The functions of frame `i`'s source, innermost first (see
    /// [`FrameName`]); none until named.
    pub fn source(&self, i: usize) -> impl Iterator<Item = SourceRef<'a>> + 'a {
        let table = self.table;
        self.stack.names.get(i).into_iter().flat_map(move |&place| table.source(place, i))
    }

    /// The functions of every frame's source, the stack's innermost first:
    /// each frame's inlined functions, then its own. Those of memlive's agent are
    /// left out: it starts each thread of the program and stands in for functions
    /// of the C library, which are no calls of the program.
    pub fn lines(&self) -> impl Iterator<Item = SourceRef<'a>> + 'a {
        let table = self.table;
        self.without_agent(self.stack.names.iter().enumerate().flat_map(move |(i, &place)| table.source(place, i)))
    }

    /// What `of_each` has for the functions of all the frames' sources, but for
    /// those of memlive's agent.
    fn without_agent<T>(&self, of_each: impl Iterator<Item = T> + 'a) -> impl Iterator<Item = T> + 'a {
        let fits = all_fits(self.fits, &self.stack.names);
        of_each.zip(fits).filter_map(|(of, fit)| (fit != Fit::Agent).then_some(of))
    }

    /// Whether frame `i` is one of memlive's agent, once named.
    pub fn is_in_agent(&self, i: usize) -> bool {
        let fits = self.stack.names.get(i).and_then(|&place| self.fits.get(place as usize));
        fits.is_some_and(|fits| fits.last() == Some(&Fit::Agent))
    }

    /// Those of the functions of [`StackRef::lines`] that are the program's own
    /// by the heap's rule (see [`SiteRule::skips_line`]).
    pub fn own_lines(&self) -> impl Iterator<Item = SourceRef<'a>> + 'a {
        let own = fits_of(self.fits, &self.stack.names).map(|fit| matches!(fit, Fit::Program | Fit::Installed));
        self.lines().zip(own).filter_map(|(line, own)| own.then_some(line))
    }

    /// Whether frame `i` is a function of Python, or Python itself (see
    /// [`crate::python`]).
    pub fn is_python(&self, i: usize) -> bool {
        self.stack.frames.get(i).is_some_and(|&frame| python::is_frame(frame))
    }

    /// Whether the stack says what Python did. Its functions come last, after the C
    /// functions that they called, and Python itself comes first.
    pub fn is_of_python(&self) -> bool {
        are_of_python(&self.stack.frames)
    }

    /// Each frame's name as the event that named the stack carried it (see
    /// [`FrameName`]); none until named.
    pub fn frame_names(&self) -> Vec<FrameName> {
        let owned = |l: SourceRef<'_>| SourceLine { function: l.function.clone(), file: l.file.cloned(), line: l.line };
        (0..self.stack.names.len()).filter_map(|i| FrameName::new(self.source(i).map(owned).collect())).collect()
    }

    /// The function of the allocation site, if known.
    pub fn site(&self) -> Option<&'a str> {
        self.site_line().map(|l| &**l.function)
    }

    /// The allocation site, if known, as a function of a frame's source.
    pub fn site_line(&self) -> Option<SourceRef<'a>> {
        self.stack.site_line.and_then(|i| self.lines().nth(i))
    }

    /// The frame that holds the allocation site, if known.
    pub fn site_frame(&self) -> Option<usize> {
        self.site_line().map(|l| l.frame)
    }

    /// The allocation site's name: its function's, with its file for one of Python.
    pub fn site_name(&self) -> Option<Cow<'a, str>> {
        self.table.site_name(self.site_id()?)
    }

    /// The allocation site's name as this thread tells sites apart (see
    /// [`SiteRule::split_by_line`]): as [`StackRef::site_name`] has it, or, split by
    /// line and where the line is known, the function's without its arguments with
    /// the last part of its file and its line, "make_node node.h:12".
    pub fn site_label(&self) -> Option<Cow<'a, str>> {
        let site = self.site_line()?;
        match site.file {
            Some(file) if site.line > 0 && SiteRule::by_line() => Some(Cow::Owned(if self.is_python(site.frame) {
                python::site(site.function, Some(file), site.line)
            } else {
                let file = file.rsplit('/').next().unwrap_or(file);
                format!("{} {file}:{}", short_name(site.function), site.line)
            })),
            _ => self.site_name(),
        }
    }

    /// What tells the allocation site from others in the table: every stack through
    /// that site has it, and no other does. Sites split by line share it too.
    pub fn site_id(&self) -> Option<SiteId> {
        let (i, table) = (self.stack.site_line?, self.table);
        let sources = self.stack.names.iter().map(|&place| table.sources.get(place as usize));
        let spots = sources
            .enumerate()
            .flat_map(|(frame, s)| s.into_iter().flat_map(move |s| s.iter().map(move |s| (frame, s))));
        let (frame, spot) = self.without_agent(spots).nth(i)?;
        Some(SiteId { function: spot.function, file: if self.is_python(frame) { spot.file } else { NO_FILE } })
    }
}

/// The call stacks by id, the names of their frames, and how many frames
/// they hold in all. A keyframe carries every stack with its frames, so a
/// program that makes many stacks, such as a compiler, has keyframes made
/// mostly of them; the writer spaces keyframes by this count as well as by
/// heap blocks.
///
/// It is stored as the strings, the sources and the stacks (see
/// [`StoredTable`]); the counts are made again when a keyframe is read. A
/// table read takes the process's rule, by which its stacks choose their
/// sites again.
///
/// # Names that come later
///
/// The symbolizer names a stack some milliseconds after its first block, and
/// again once it has fetched the debug information of a file. So the table of
/// an earlier moment lacks names that a later one has: the stacks of the
/// earlier are named by the later ([`StackTable::name_from`]). The ids are the
/// session's, so both have the same stack by one id.
#[derive(Clone, Debug, Default)]
pub struct StackTable {
    by_id: FastMap<StackId, Stack>,
    names: Names,
    frames: u64,
    /// How many stacks have frames and no names.
    unnamed: usize,
    /// Some stack is one of Python (see [`StackRef::is_of_python`]).
    of_python: bool,
    /// No names will come any more (see [`StackTable::final_names`]).
    is_final: bool,
    /// The rule that tells each stack's site.
    rule: SiteRule,
    /// What the rule says of the functions of each source of `names`. Stacks
    /// share their sources, so each is judged once.
    fits: Vec<Box<[Fit]>>,
}

/// The stacks of a table as a keyframe writes them, by id.
struct StoredStacksOut<'a>(&'a FastMap<StackId, Stack>);

impl Serialize for StoredStacksOut<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_map(
            self.0.iter().map(|(id, st)| (id, StoredStackOut { frames: &st.frames, names: &st.names, cut: st.cut })),
        )
    }
}

/// A table as keyframes hold it: each string once, then each frame source
/// once as places among the strings, then the stacks, their frames named by
/// places among the sources.
#[derive(Deserialize)]
struct StoredTable {
    names: Vec<Arc<str>>,
    sources: Vec<Vec<Spot>>,
    stacks: FastMap<StackId, StoredStack>,
}

impl Serialize for StackTable {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut out = serializer.serialize_struct("StoredTable", 3)?;
        out.serialize_field("names", &self.names.list)?;
        out.serialize_field("sources", &self.names.sources)?;
        out.serialize_field("stacks", &StoredStacksOut(&self.by_id))?;
        out.end()
    }
}

impl<'de> Deserialize<'de> for StackTable {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let stored = StoredTable::deserialize(deserializer)?;
        let names = Names::of_lists(stored.names, stored.sources).map_err(D::Error::custom)?;
        let mut table = StackTable { names, rule: SiteRule::default(), ..StackTable::default() };
        table.judge_new_sources();
        let StackTable { by_id, names, frames, unnamed, of_python, rule, fits, .. } = &mut table;
        by_id.reserve(stored.stacks.len());
        for (id, st) in stored.stacks {
            if st.names.iter().any(|&place| place as usize >= names.sources.len()) {
                return Err(D::Error::custom(format!("call stack {id} names a frame outside the table of names")));
            }
            judge_python(rule, names, fits, &st.frames, &st.names);
            let site_line = site_among(fits_of(fits, &st.names));
            let stack = Stack { frames: st.frames, names: st.names, site_line, cut: st.cut };
            *frames += stack.frames.len() as u64;
            *unnamed += usize::from(stack.lacks_names());
            *of_python |= are_of_python(&stack.frames);
            by_id.insert(id, stack);
        }
        Ok(table)
    }
}

/// Whether `frames` are those of a stack of Python (see [`StackRef::is_of_python`]).
fn are_of_python(frames: &[u64]) -> bool {
    [frames.first(), frames.last()].into_iter().flatten().any(|&frame| python::is_frame(frame))
}

/// Asks `rule` again about the functions of Python in a stack whose frames `frames`
/// have the sources `sources`: a source does not say that it is one of those, the frame
/// does.
fn judge_python(rule: &SiteRule, names: &Names, fits: &mut [Box<[Fit]>], frames: &[u64], sources: &[SourceId]) {
    for (_, &place) in frames.iter().zip(sources).filter(|(frame, _)| python::is_frame(**frame)) {
        let fits = &mut fits[place as usize];
        if !matches!(fits.first(), Some(Fit::Python { .. })) {
            *fits = names.source(place, 0).map(|l| rule.fit_python(&l)).collect();
        }
    }
}

/// What a table's rule says of the functions of a stack whose frames have the
/// sources `names`, innermost first.
fn all_fits<'a>(fits: &'a [Box<[Fit]>], names: &'a [SourceId]) -> impl Iterator<Item = Fit> + Clone + 'a {
    names.iter().filter_map(|&place| fits.get(place as usize)).flat_map(|fits| fits.iter().copied())
}

/// [`all_fits`] of the functions that [`StackRef::lines`] gives.
fn fits_of<'a>(fits: &'a [Box<[Fit]>], names: &'a [SourceId]) -> impl Iterator<Item = Fit> + Clone + 'a {
    all_fits(fits, names).filter(|fit| *fit != Fit::Agent)
}

impl Stack {
    fn lacks_names(&self) -> bool {
        self.names.is_empty() && !self.frames.is_empty()
    }
}

/// The names that `later` has for stack `st`, the same stack in another table,
/// if it is named there and otherwise than here. `place` gives the place here of
/// a source of that table.
fn other_names(st: &Stack, later: &Stack, place: impl FnMut(SourceId) -> SourceId) -> Option<Vec<SourceId>> {
    if later.names.is_empty() || later.frames != st.frames {
        return None;
    }
    let named: Vec<SourceId> = later.names.iter().copied().map(place).collect();
    (named != st.names).then_some(named)
}

impl StackTable {
    /// How many stacks the symbolizer has not named.
    pub(crate) fn unnamed(&self) -> usize {
        self.unnamed
    }

    /// Whether no names will come any more.
    pub(crate) fn is_final(&self) -> bool {
        self.is_final
    }

    /// The table of a session that is over, whose names are the last: what has
    /// none gets none.
    pub fn final_names(&self) -> StackTable {
        StackTable { is_final: true, ..self.clone() }
    }

    /// Gives each stack the names that `later` has for it, the table of a later
    /// moment of the session.
    pub(crate) fn name_from(&mut self, later: &StackTable) {
        let StackTable { by_id, names, .. } = self;
        // The place here of each source there, once looked up.
        let mut places = vec![SourceId::MAX; later.names.sources.len()];
        let mut place = |there: SourceId| {
            let here = &mut places[there as usize];
            if *here == SourceId::MAX {
                *here = names.place_from(&later.names, there);
            }
            *here
        };
        let mut renamed = Vec::new();
        for (&id, st) in by_id.iter() {
            let named = later.by_id.get(&id).and_then(|later| other_names(st, later, &mut place));
            renamed.extend(named.map(|names| (id, names)));
        }
        for (id, names) in renamed {
            self.set_names(id, names);
        }
        self.is_final = later.is_final;
    }

    /// Gives stack `id` alone the names that `later` has for it (see
    /// [`StackTable::name_from`]).
    pub(crate) fn name_one_from(&mut self, id: StackId, later: &StackTable) {
        let StackTable { by_id, names, .. } = self;
        let (Some(st), Some(named)) = (by_id.get(&id), later.by_id.get(&id)) else { return };
        if let Some(names) = other_names(st, named, |there| names.place_from(&later.names, there)) {
            self.set_names(id, names);
        }
    }

    pub fn get(&self, id: StackId) -> Option<StackRef<'_>> {
        let (table, fits) = (&self.names, &self.fits[..]);
        self.by_id.get(&id).map(|stack| StackRef { stack, table, fits })
    }

    /// Every stack, by id, in no particular order.
    pub(crate) fn iter(&self) -> impl ExactSizeIterator<Item = (StackId, StackRef<'_>)> {
        let (table, fits) = (&self.names, &self.fits[..]);
        self.by_id.iter().map(move |(&id, stack)| (id, StackRef { stack, table, fits }))
    }

    /// Asks the rule about the sources that came since it was last asked.
    fn judge_new_sources(&mut self) {
        for place in self.fits.len()..self.names.sources() {
            let functions = self.names.source(place as SourceId, 0);
            self.fits.push(functions.map(|l| self.rule.fit(&l)).collect());
        }
    }

    /// Whether some stack is one of Python (see [`StackRef::is_of_python`]).
    pub(crate) fn is_of_python(&self) -> bool {
        self.of_python
    }

    pub(crate) fn names(&self) -> &Names {
        &self.names
    }

    /// How many frames the stacks hold in all.
    pub(crate) fn frames(&self) -> u64 {
        self.frames
    }

    /// Gives stack `id` its frames.
    pub(crate) fn add(&mut self, id: StackId, frames: Vec<u64>, cut: bool) {
        let st = self.by_id.entry(id).or_default();
        self.frames = self.frames - st.frames.len() as u64 + frames.len() as u64;
        self.unnamed -= usize::from(st.lacks_names());
        self.of_python |= are_of_python(&frames);
        st.frames = frames;
        st.cut = cut;
        self.unnamed += usize::from(st.lacks_names());
    }

    /// Gives stack `id` the names of its frames, innermost first.
    pub(crate) fn name(&mut self, id: StackId, names: &[FrameName]) {
        let names = names.iter().map(|name| self.names.place_source(name)).collect();
        self.set_names(id, names);
    }

    /// Gives the frames of stack `id` the sources at `names`, by which its site
    /// is chosen.
    fn set_names(&mut self, id: StackId, names: Vec<SourceId>) {
        self.judge_new_sources();
        let st = self.by_id.entry(id).or_default();
        self.unnamed -= usize::from(st.lacks_names());
        judge_python(&self.rule, &self.names, &mut self.fits, &st.frames, &names);
        st.site_line = site_among(fits_of(&self.fits, &names));
        st.names = names;
        self.unnamed += usize::from(st.lacks_names());
    }

    pub(crate) fn rule(&self) -> &SiteRule {
        &self.rule
    }

    /// Tells each stack's site by `rule`, from now on and again for the
    /// stacks named already.
    pub(crate) fn set_rule(&mut self, rule: SiteRule) {
        self.rule = rule;
        self.fits.clear();
        self.judge_new_sources();
        for st in self.by_id.values_mut() {
            judge_python(&self.rule, &self.names, &mut self.fits, &st.frames, &st.names);
            st.site_line = site_among(fits_of(&self.fits, &st.names));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn named(table: &mut StackTable, id: StackId, names: &[&str]) {
        let frames = (0..names.len() as u64).map(|i| 0x1000 * u64::from(id) + i).collect();
        table.add(id, frames, false);
        table.name(id, &names.iter().map(|&n| FrameName::from(n)).collect::<Vec<_>>());
    }

    /// A function of a frame's source, at `file`:`line`.
    fn at(function: &str, file: &str, line: u32) -> SourceLine {
        SourceLine { function: function.into(), file: Some(file.into()), line }
    }

    fn names_of(table: &StackTable, id: StackId) -> Vec<&str> {
        table.get(id).map(|st| st.names().map(|n| &**n).collect()).unwrap_or_default()
    }

    #[test]
    fn each_name_is_held_once_and_stacks_through_a_site_share_its_place() {
        let mut table = StackTable::default();
        named(&mut table, 1, &["malloc", "Cache::grow()", "main"]);
        named(&mut table, 2, &["operator new(unsigned long)", "Cache::grow()", "run()", "main"]);
        assert_eq!(table.names().len(), 5);
        assert_eq!(names_of(&table, 2), ["operator new(unsigned long)", "Cache::grow()", "run()", "main"]);
        let (one, two) = (table.get(1).unwrap(), table.get(2).unwrap());
        assert_eq!((one.site(), two.site()), (Some("Cache::grow()"), Some("Cache::grow()")));
        assert_eq!(one.site_id(), two.site_id());
        assert!(Arc::ptr_eq(one.name(2).unwrap(), two.name(3).unwrap()));
        // Unnamed, a stack has no names and no site.
        table.add(3, vec![0x10, 0x20], false);
        let three = table.get(3).unwrap();
        assert!(!three.is_named() && three.name(0).is_none() && three.site().is_none());
    }

    /// A keyframe holds each name once, whatever the number of frames that
    /// have it; read back, the stacks share one string a name again.
    #[test]
    fn a_keyframe_holds_each_name_once_and_reads_back_shared() {
        let mut table = StackTable::default();
        let long = "void std::vector<Block, std::allocator<Block> >::_M_realloc_append<Block const&>(Block const&)";
        for id in 1..=1000 {
            named(&mut table, id, &["malloc", long, "load_blocks(int)", "main"]);
        }
        let raw = postcard::to_stdvec(&table).unwrap();
        let held = |text: &str| raw.windows(text.len()).filter(|w| *w == text.as_bytes()).count();
        assert_eq!((held(long), held("load_blocks(int)")), (1, 1));
        let back: StackTable = postcard::from_bytes(&raw).unwrap();
        assert_eq!((back.by_id.len(), back.frames(), back.names().len()), (1000, 4000, 4));
        assert_eq!(names_of(&back, 700), ["malloc", long, "load_blocks(int)", "main"]);
        assert_eq!(back.get(700).unwrap().site(), Some("load_blocks(int)"));
        assert!(Arc::ptr_eq(back.get(1).unwrap().name(1).unwrap(), back.get(1000).unwrap().name(1).unwrap()));
        // A name placed after reading gets the place it had.
        let mut back = back;
        named(&mut back, 1001, &["malloc", "main"]);
        assert_eq!(back.names().len(), 4);
        let id = |table: &StackTable, name: &str| {
            table.names.places.get(name).map(|&function| SiteId { function, file: NO_FILE })
        };
        assert_eq!(back.get(1001).unwrap().site_id(), id(&back, "main"));
    }

    /// A frame's source lists the functions inlined at its address before
    /// its own; the site is chosen among them all, so the program's inlined
    /// helper is a site, and the standard library's inlined code is passed
    /// over as the library is.
    #[test]
    fn a_site_is_chosen_among_the_functions_inlined_at_a_frame() {
        let mut table = StackTable::default();
        let inner = FrameName::new(vec![
            at("std::__new_allocator<int>::allocate(unsigned long, void const*)", "new_allocator.h", 151),
            at("std::vector<int>::_M_realloc_append<int>(int&&)", "vector.tcc", 596),
            at("make_node(int)", "/src/node.h", 12),
            at("build()", "/src/tree.cc", 57),
        ])
        .unwrap();
        let outer = FrameName::new(vec![at("main", "/src/main.cc", 3)]).unwrap();
        table.add(1, vec![0x1000, 0x2000], false);
        table.name(1, &[inner.clone(), outer]);
        let st = table.get(1).unwrap();
        assert_eq!((st.name(0).map(|n| &**n), st.name(1).map(|n| &**n)), (Some("build()"), Some("main")));
        let site = st.site_line().unwrap();
        assert_eq!(st.own_lines().map(|l| &**l.function).collect::<Vec<_>>(), ["make_node(int)", "build()", "main"]);
        assert_eq!((&**site.function, site.file.map(|f| &**f), site.line), ("make_node(int)", Some("/src/node.h"), 12));
        assert!(site.inlined);
        assert_eq!((st.site(), st.site_frame(), st.site_line), (Some("make_node(int)"), Some(0), Some(2)));
        let inlined: Vec<bool> = st.lines().map(|l| l.inlined).collect();
        assert_eq!(inlined, [true, true, true, false, false]);
        assert_eq!(st.source(1).map(|l| l.line).collect::<Vec<_>>(), [3]);
        // The program's helper skipped too: the function it was inlined
        // into is the site, at the line of the call.
        table.set_rule(SiteRule::skipping(["make_node"]));
        let st = table.get(1).unwrap();
        assert_eq!((st.site(), st.site_line().map(|l| l.line)), (Some("build()"), Some(57)));
        // A source is held once, and its strings once.
        table.add(2, vec![0x1000], false);
        table.name(2, &[inner]);
        assert_eq!((table.names().sources(), table.names().len()), (2, 10));
    }

    /// memlive's agent runs the start routine of each thread and stands in for
    /// functions of the C library. A stack is told without it, and its site is
    /// found among what is told.
    #[test]
    fn a_stack_is_told_without_the_agent() {
        const AGENT: &str = "/home/someone/.cache/memlive/libmlv_agent.so.0123456789abcdef";
        let frames = [
            ("__GI___pthread_create", "libc.so.6/nptl/pthread_create.c"),
            ("pthread_create", AGENT),
            ("start_worker", "/src/shop.cpp"),
            ("mlv_agent::started", AGENT),
            ("start_thread", "libc.so.6/nptl/pthread_create.c"),
        ];
        let mut table = StackTable::default();
        table.add(1, vec![0x10, 0x20, 0x30, 0x40, 0x50], false);
        table.name(1, &frames.map(|(function, file)| FrameName::new(vec![at(function, file, 0)]).unwrap()));
        let st = table.get(1).unwrap();
        let told: Vec<_> = st.lines().map(|l| (l.frame, &**l.function)).collect();
        assert_eq!(told, [(0, "__GI___pthread_create"), (2, "start_worker"), (4, "start_thread")]);
        assert_eq!((st.site(), st.site_line, st.site_frame()), (Some("start_worker"), Some(1), Some(2)));
        let start_worker = table.names.places["start_worker"];
        assert_eq!(st.site_id(), Some(SiteId { function: start_worker, file: NO_FILE }));
        assert_eq!(st.own_lines().map(|l| l.frame).collect::<Vec<_>>(), [2]);
        assert_eq!((0..5).filter(|&i| st.is_in_agent(i)).collect::<Vec<_>>(), [1, 3]);
        // What was recorded has it all.
        assert_eq!(st.frame_names().len(), 5);
    }

    /// A site is named by its function, or split by line on this thread by
    /// its function at its file's line; a site whose line is not known
    /// keeps its function's name either way.
    #[test]
    fn a_site_split_by_line_is_named_by_its_line() {
        let mut table = StackTable::default();
        let built = FrameName::new(vec![at("make_node(int)", "/src/node.h", 12), at("build()", "/src/tree.cc", 57)]);
        table.add(1, vec![0x1000], false);
        table.name(1, &[built.unwrap()]);
        named(&mut table, 2, &["malloc", "load(int)"]);
        let label = |table: &StackTable, id| table.get(id).and_then(|st| st.site_label()).map(String::from);
        assert!(!SiteRule::by_line(), "by function unless this thread splits them");
        assert_eq!(label(&table, 1).as_deref(), Some("make_node(int)"));
        SiteRule::split_by_line(true);
        assert_eq!(label(&table, 1).as_deref(), Some("make_node node.h:12"));
        assert_eq!(label(&table, 2).as_deref(), Some("load(int)"));
        // Another thread keeps its own.
        assert!(!std::thread::spawn(SiteRule::by_line).join().unwrap());
        SiteRule::split_by_line(false);
        assert_eq!(label(&table, 1).as_deref(), Some("make_node(int)"));
    }

    /// The files and lines of the sources come back from a keyframe, each
    /// file once whatever the number of frames in it.
    #[test]
    fn a_keyframe_holds_each_file_once_and_reads_back_the_lines() {
        let mut table = StackTable::default();
        let file = "/home/someone/project/src/a_long_directory_name/loader.cc";
        for id in 1..=100 {
            let frame = |line| FrameName::new(vec![at("load(int)", file, line)]).unwrap();
            table.add(id, vec![0x10, 0x20 + u64::from(id)], false);
            table.name(id, &[FrameName::from("malloc"), frame(id)]);
        }
        let raw = postcard::to_stdvec(&table).unwrap();
        assert_eq!(raw.windows(file.len()).filter(|w| *w == file.as_bytes()).count(), 1);
        let back: StackTable = postcard::from_bytes(&raw).unwrap();
        let st = back.get(42).unwrap();
        let site = st.site_line().unwrap();
        assert_eq!(
            (&**site.function, site.file.map(|f| &**f), site.line, site.inlined),
            ("load(int)", Some(file), 42, false)
        );
        assert_eq!(back.names().sources(), 101);
    }

    /// A stack is named by the table of a later moment: one without names, and
    /// one whose names came again, better. Its site is told by them, and the
    /// places are this table's own. A stack of other frames keeps what it has,
    /// and so does one that the later table has no names for.
    #[test]
    fn a_later_table_names_the_stacks_of_an_earlier_one() {
        let mut earlier = StackTable::default();
        named(&mut earlier, 1, &["malloc", "make", "main"]);
        named(&mut earlier, 2, &["malloc", "0x1234", "main"]);
        named(&mut earlier, 5, &["malloc", "other", "main"]);
        earlier.add(3, vec![1, 2], false);
        earlier.add(4, vec![1, 2], true);
        earlier.add(6, vec![1, 2], false);
        assert_eq!((earlier.unnamed(), earlier.is_final()), (3, false));

        let mut later = StackTable::default();
        named(&mut later, 7, &["unrelated", "main"]);
        named(&mut later, 1, &["malloc", "make", "main"]);
        named(&mut later, 2, &["malloc", "fetched", "main"]);
        named(&mut later, 3, &["malloc", "build"]);
        later.add(3, vec![1, 2], false);
        later.add(4, vec![1, 2], true);
        named(&mut later, 6, &["elsewhere"]);
        let shares = |t: &StackTable, id| t.get(id).unwrap().names().map(Arc::as_ptr).collect::<Vec<_>>();
        let before = shares(&earlier, 1);

        let mut one = earlier.clone();
        one.name_one_from(3, &later);
        assert_eq!((names_of(&one, 3), one.unnamed()), (vec!["malloc", "build"], 2));
        assert_eq!(names_of(&one, 2), ["malloc", "0x1234", "main"], "only the stack asked for");
        for id in [4, 6, 100] {
            one.name_one_from(id, &later);
        }
        assert_eq!(one.unnamed(), 2);

        earlier.name_from(&later.final_names());
        assert_eq!(names_of(&earlier, 2), ["malloc", "fetched", "main"]);
        assert_eq!(names_of(&earlier, 3), ["malloc", "build"]);
        assert_eq!(names_of(&earlier, 5), ["malloc", "other", "main"]);
        assert_eq!(earlier.get(3).unwrap().site(), Some("build"));
        assert_eq!(shares(&earlier, 1), before, "a stack named alike is left as it is");
        assert_eq!((earlier.unnamed(), earlier.is_final()), (2, true));
        assert!(earlier.get(7).is_none(), "a stack that the moment has not seen");
    }

    /// A keyframe whose stacks name places it does not hold, damaged or
    /// made by hand, is refused: it would show frames without names.
    #[test]
    fn a_keyframe_naming_a_place_outside_its_names_is_refused() {
        let mut table = StackTable::default();
        named(&mut table, 1, &["malloc", "main"]);
        table.by_id.get_mut(&1).unwrap().names[1] = 7;
        let raw = postcard::to_stdvec(&table).unwrap();
        assert!(postcard::from_bytes::<StackTable>(&raw).is_err());
        table.by_id.get_mut(&1).unwrap().names[1] = 1;
        assert!(postcard::from_bytes::<StackTable>(&postcard::to_stdvec(&table).unwrap()).is_ok());
        // A source naming a string the table does not hold.
        table.names.sources[1] = Arc::new([Spot { function: 1, file: 9, line: 4 }]);
        assert!(postcard::from_bytes::<StackTable>(&postcard::to_stdvec(&table).unwrap()).is_err());
    }

    /// The word in a stack that stands for a function of Python with the number `code`.
    fn python(code: u32) -> u64 {
        mlv_ebpf_common::python::Frame { code, instruction: None }.word()
    }

    /// Gives stack `id` the functions `named`, each with a file and a line, of Python if
    /// its file is not one of C or of a shared library.
    fn stack(table: &mut StackTable, id: StackId, named: &[(&str, &str, u32)]) {
        let is_c = |file: &str| file.ends_with(".c") || file.contains(".so");
        let frame = |(i, &(_, file, _)): (usize, &_)| if is_c(file) { 0x1000 + i as u64 } else { python(i as u32 + 1) };
        table.add(id, named.iter().enumerate().map(frame).collect(), false);
        let name = |&(function, file, line): &_| FrameName::new(vec![at(function, file, line)]).unwrap();
        table.name(id, &named.iter().map(name).collect::<Vec<_>>());
    }

    /// The site is the innermost function of the program, whatever C function or
    /// function of a library allocated for it. The table tells it again from a keyframe
    /// and by a new rule.
    #[test]
    fn the_site_in_a_python_program_is_a_function_of_the_program() {
        const JSON: &str = "/usr/lib/python3.14/json/decoder.py";
        const ROWS: &str = "/srv/app/rows.py";
        const MODULE: (&str, &str, u32) = ("<module>", "/srv/app/main.py", 9);
        type Function = (&'static str, &'static str, u32);
        let stacks: [(&[Function], &str); 7] = [
            (&[("raw_decode", JSON, 361), ("load_rows", ROWS, 12), MODULE], "load_rows rows.py (/srv/app)"),
            // C functions of the C library, of a library that was installed, and of the
            // program's own extension module.
            (&[("strdup", "libc.so.6/string/strdup.c", 40), ("load_rows", ROWS, 12)], "load_rows rows.py (/srv/app)"),
            (
                &[("sqlite3Malloc", "/usr/lib/libsqlite3.so.0", 0), ("load_rows", ROWS, 13)],
                "load_rows rows.py (/srv/app)",
            ),
            (&[("sqlite3Malloc", "/usr/lib/libsqlite3.so.0", 0), ("make_index", "fast.c", 5), MODULE], "make_index"),
            // Everything is a library's.
            (
                &[("strdup", "libc.so.6/string/strdup.c", 40), ("raw_decode", JSON, 361), ("loads", JSON, 9)],
                "raw_decode decoder.py (/usr/lib/python3.14/json)",
            ),
            (&[("exec_module", "<frozen importlib._bootstrap>", 7)], "exec_module <frozen importlib._bootstrap>"),
            // A thread of a library without any function of Python.
            (&[("sqlite3Malloc", "/usr/lib/libsqlite3.so.0", 0), ("run", "server.c", 5)], "sqlite3Malloc"),
        ];
        let mut table = StackTable::default();
        for (id, (functions, _)) in (1..).zip(&stacks) {
            stack(&mut table, id, functions);
        }
        let back: StackTable = postcard::from_bytes(&postcard::to_stdvec(&table).unwrap()).unwrap();
        let mut again = back.clone();
        again.set_rule(SiteRule::skipping(["sqlite3"]));
        again.set_rule(SiteRule::builtin());
        for table in [&table, &back, &again] {
            for (id, (functions, site)) in (1..).zip(&stacks) {
                assert_eq!(table.get(id).unwrap().site_name().as_deref(), Some(*site), "{functions:?}");
            }
        }
        // Code without a name, called by a function of Python and by one of C.
        const UNNAMED: &str = "0x7315faebf8f7";
        let callers =
            [(8, python(1), at("load_rows", ROWS, 12), "load_rows"), (9, 0x2000, at("build", "tree.c", 3), UNNAMED)];
        for (id, frame, caller, site) in callers {
            table.add(id, vec![0x1000, frame], false);
            table.name(id, &[UNNAMED.into(), FrameName::new(vec![caller]).unwrap()]);
            assert_eq!(table.get(id).unwrap().site(), Some(site));
        }
        // A prefix takes functions of Python too.
        again.set_rule(SiteRule::skipping(["load_"]));
        assert_eq!(again.get(1).unwrap().site(), Some("<module>"));
    }

    /// What Python allocates for itself is one site, whichever of its C functions asked for
    /// it. They stay in the stack.
    #[test]
    fn python_itself_is_one_site() {
        let mut table = StackTable::default();
        for (id, function) in [(1, "PyMem_Malloc"), (2, "python3.14+0x685b8b")] {
            table.add(id, vec![python::ITSELF, 0x1000 + u64::from(id), 0x2000], false);
            table.name(id, &[python::ITSELF_NAME, function, "Py_BytesMain"].map(FrameName::from));
        }
        let (one, other) = (table.get(1).unwrap(), table.get(2).unwrap());
        assert_eq!(one.site_id(), other.site_id());
        assert_eq!(other.site_label().as_deref(), Some("Python itself"));
        assert_eq!(names_of(&table, 1), ["Python itself", "PyMem_Malloc", "Py_BytesMain"]);
        assert!(one.is_of_python() && one.is_python(0) && !one.is_python(1));
        let back: StackTable = postcard::from_bytes(&postcard::to_stdvec(&table).unwrap()).unwrap();
        assert!(table.is_of_python() && back.is_of_python() && !StackTable::default().is_of_python());
    }

    /// Functions of one name in two files are two sites, and one site at each of its
    /// lines. Of C functions the name alone tells.
    #[test]
    fn a_site_in_python_is_a_function_of_a_file() {
        let mut table = StackTable::default();
        stack(&mut table, 1, &[("get", "/srv/shop/cart/models.py", 5)]);
        stack(&mut table, 2, &[("get", "/srv/shop/users/models.py", 5)]);
        stack(&mut table, 3, &[("get", "/srv/shop/users/models.py", 8)]);
        stack(&mut table, 4, &[("get", "cart.c", 5)]);
        stack(&mut table, 5, &[("get", "users.c", 5)]);
        let id = |id| table.get(id).unwrap().site_id();
        assert!(id(1) != id(2) && id(2) == id(3) && id(3) != id(4) && id(4) == id(5));
        let label = |id| table.get(id).unwrap().site_label().unwrap().into_owned();
        assert_eq!((label(3), label(4)), ("get models.py (/srv/shop/users)".into(), "get".into()));
        SiteRule::split_by_line(true);
        assert_eq!((label(3), label(4)), ("get models.py:8 (/srv/shop/users)".into(), "get cart.c:5".into()));
        SiteRule::split_by_line(false);
    }

    /// A new rule tells the sites of stacks named already, from the table.
    #[test]
    fn a_new_rule_chooses_the_sites_again() {
        let mut table = StackTable::default();
        named(&mut table, 1, &["xmalloc", "parse_config(char const*)", "main"]);
        assert_eq!(table.get(1).unwrap().site(), Some("xmalloc"));
        table.set_rule(SiteRule::skipping(["xmalloc"]));
        assert_eq!(table.get(1).unwrap().site(), Some("parse_config(char const*)"));
    }
}
