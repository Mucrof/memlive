//! Call stacks: the frames the collectors captured, and the names the
//! symbolizer gave them, by stack id.
//!
//! # Names
//!
//! A program's stacks share most of their names: a compiler's 324 443
//! stacks held 4.8 million named frames, of 10 720 functions. So the table
//! keeps each name once, in [`Names`], and a stack holds its frames' names
//! as places in it ([`NameId`]): 4 bytes a frame, against the 16 of a
//! pointer to a shared string. A stack's names are read through
//! [`StackRef`], which pairs it with the table.
//!
//! The places are the table's own. Events carry names as text, and each
//! model places them in its own table as it applies them, so two models of
//! one program can number the same name differently.
//!
//! # Keyframes
//!
//! A keyframe holds the names once, then each stack with its frames' places
//! among them: a frame's name costs about two bytes there. Reading one makes
//! one string for each name, which every stack through it shares. Each place
//! read is checked against the names read, so a damaged or crafted keyframe
//! is refused rather than read into stacks whose names are not there.

use std::ops::Deref;
use std::sync::Arc;

use serde::de::Error as _;
use serde::{Deserialize, Serialize};

use crate::heap::{FastMap, StackId};
use crate::site::SiteRule;

/// The place of a name in a table of names ([`Names`]).
pub type NameId = u32;

/// The names of a model's stack frames, each held once, in the order they
/// came. A name keeps its place for as long as the table lasts.
#[derive(Clone, Debug, Default)]
pub struct Names {
    list: Vec<Arc<str>>,
    places: FastMap<Arc<str>, NameId>,
}

impl Names {
    /// The name at `place`.
    pub fn get(&self, place: NameId) -> Option<&Arc<str>> {
        self.list.get(place as usize)
    }

    /// How many names the table holds.
    pub fn len(&self) -> usize {
        self.list.len()
    }

    pub fn is_empty(&self) -> bool {
        self.list.is_empty()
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

    /// A table of `list`, each name at its index. A name listed twice keeps
    /// both places, and is found at the first.
    fn of_list(list: Vec<Arc<str>>) -> Names {
        let mut places = FastMap::with_capacity_and_hasher(list.len(), Default::default());
        for (place, name) in list.iter().enumerate() {
            places.entry(name.clone()).or_insert(place as NameId);
        }
        Names { list, places }
    }
}

/// A captured call stack, innermost frame first, starting at the caller of
/// the allocation function. Names arrive later from the symbolizer.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Stack {
    pub frames: Vec<u64>,
    /// Each frame's name, as its place in the table's [`Names`]: empty until
    /// the symbolizer has named the stack. [`StackRef`] reads them.
    pub(crate) names: Vec<NameId>,
    /// Index of the first frame outside the allocator (the allocation
    /// site), once names are known, by the heap's [`SiteRule`].
    pub site_frame: Option<usize>,
    /// The stack went deeper than the frames kept: its outer callers are
    /// missing.
    pub cut: bool,
}

/// A stack as keyframes hold it. The site stored is the one its writer's
/// rule chose: a stack read chooses it again, by the process's rule (see
/// [`crate::site`]), once its names are read.
#[derive(Deserialize)]
struct StoredStack {
    frames: Vec<u64>,
    names: Vec<NameId>,
    #[serde(rename = "site_frame")]
    _written_site: Option<usize>,
    cut: bool,
}

/// A call stack with the table that holds its names, as
/// [`crate::heap::Heap::stack`] gives it. It reads as the [`Stack`] itself
/// for the frames, the site's frame and whether it was cut.
#[derive(Clone, Copy, Debug)]
pub struct StackRef<'a> {
    stack: &'a Stack,
    table: &'a Names,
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

    /// The name of frame `i`, innermost first, once named.
    pub fn name(&self, i: usize) -> Option<&'a Arc<str>> {
        self.stack.names.get(i).and_then(|&place| self.table.get(place))
    }

    /// The frames' names, innermost first; none until they are named.
    pub fn names(&self) -> impl Iterator<Item = &'a Arc<str>> + 'a {
        let table = self.table;
        self.stack.names.iter().filter_map(move |&place| table.get(place))
    }

    /// The name of the allocation site, if known.
    pub fn site(&self) -> Option<&'a str> {
        self.site_id().and_then(|place| self.table.get(place)).map(|name| &**name)
    }

    /// The allocation site's name as its place in the table: every stack
    /// through that site has it, and no other name does.
    pub fn site_id(&self) -> Option<NameId> {
        self.stack.site_frame.and_then(|i| self.stack.names.get(i)).copied()
    }
}

/// The call stacks by id, the names of their frames, and how many frames
/// they hold in all. A keyframe carries every stack with its frames, so a
/// program that makes many stacks, such as a compiler, has keyframes made
/// mostly of them; the writer spaces keyframes by this count as well as by
/// heap blocks.
///
/// It is stored as the names and the stacks (see [`StoredTable`]); the
/// count is made again when a keyframe is read. A table read takes the
/// process's rule, by which its stacks choose their sites again.
#[derive(Clone, Debug, Default)]
pub(crate) struct StackTable {
    by_id: FastMap<StackId, Stack>,
    names: Names,
    frames: u64,
    /// The rule that tells each stack's site.
    rule: SiteRule,
}

/// A table as keyframes hold it: each name once, then the stacks, their
/// frames named by places among those names.
#[derive(Serialize)]
struct StoredTableOut<'a> {
    names: &'a [Arc<str>],
    stacks: &'a FastMap<StackId, Stack>,
}

#[derive(Deserialize)]
struct StoredTable {
    names: Vec<Arc<str>>,
    stacks: FastMap<StackId, StoredStack>,
}

impl Serialize for StackTable {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        StoredTableOut { names: &self.names.list, stacks: &self.by_id }.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for StackTable {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let stored = StoredTable::deserialize(deserializer)?;
        let names = Names::of_list(stored.names);
        let rule = SiteRule::default();
        let mut by_id = FastMap::with_capacity_and_hasher(stored.stacks.len(), Default::default());
        let mut frames = 0;
        for (id, st) in stored.stacks {
            if st.names.iter().any(|&place| names.get(place).is_none()) {
                return Err(D::Error::custom(format!("call stack {id} names a frame outside the table of names")));
            }
            let site_frame = rule.site_frame(st.names.iter().filter_map(|&place| names.get(place)));
            frames += st.frames.len() as u64;
            by_id.insert(id, Stack { frames: st.frames, names: st.names, site_frame, cut: st.cut });
        }
        Ok(StackTable { by_id, names, frames, rule })
    }
}

impl StackTable {
    pub(crate) fn get(&self, id: StackId) -> Option<StackRef<'_>> {
        let table = &self.names;
        self.by_id.get(&id).map(|stack| StackRef { stack, table })
    }

    /// Every stack, by id, in no particular order.
    pub(crate) fn iter(&self) -> impl ExactSizeIterator<Item = (StackId, StackRef<'_>)> {
        let table = &self.names;
        self.by_id.iter().map(move |(&id, stack)| (id, StackRef { stack, table }))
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
        st.frames = frames;
        st.cut = cut;
    }

    /// Gives stack `id` the names of its frames, innermost first.
    pub(crate) fn name(&mut self, id: StackId, names: &[Arc<str>]) {
        let StackTable { by_id, names: table, rule, .. } = self;
        let st = by_id.entry(id).or_default();
        st.site_frame = rule.site_frame(names);
        st.names = names.iter().map(|name| table.place(name)).collect();
    }

    pub(crate) fn rule(&self) -> &SiteRule {
        &self.rule
    }

    /// Tells each stack's site by `rule`, from now on and again for the
    /// stacks named already.
    pub(crate) fn set_rule(&mut self, rule: SiteRule) {
        self.rule = rule;
        let StackTable { by_id, names, rule, .. } = self;
        for st in by_id.values_mut() {
            st.site_frame = rule.site_frame(st.names.iter().filter_map(|&place| names.get(place)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn named(table: &mut StackTable, id: StackId, names: &[&str]) {
        let frames = (0..names.len() as u64).map(|i| 0x1000 * u64::from(id) + i).collect();
        table.add(id, frames, false);
        table.name(id, &names.iter().map(|&n| Arc::from(n)).collect::<Vec<_>>());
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
        assert_eq!(back.get(1001).unwrap().site_id(), Some(back.get(1).unwrap().names[3]));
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
