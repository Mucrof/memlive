//! Call stacks: the frames the collectors captured, and the names the
//! symbolizer gave them, by stack id.

use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::heap::{FastMap, StackId};
use crate::site::SiteRule;

/// A captured call stack, innermost frame first, starting at the caller of
/// the allocation function. Names arrive later from the symbolizer.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "StoredStack")]
pub struct Stack {
    pub frames: Vec<u64>,
    pub names: Vec<Arc<str>>,
    /// Index of the first frame outside the allocator (the allocation
    /// site), once names are known, by the heap's [`SiteRule`].
    pub site_frame: Option<usize>,
    /// The stack went deeper than the frames kept: its outer callers are
    /// missing.
    pub cut: bool,
}

/// A stack as keyframes hold it. The site stored is the one its writer's
/// rule chose: a stack read chooses it again, by the process's rule (see
/// [`crate::site`]), while its names are at hand.
#[derive(Deserialize)]
struct StoredStack {
    frames: Vec<u64>,
    names: Vec<Arc<str>>,
    #[serde(rename = "site_frame")]
    _written_site: Option<usize>,
    cut: bool,
}

impl From<StoredStack> for Stack {
    fn from(s: StoredStack) -> Stack {
        let site_frame = SiteRule::of_process().site_frame(&s.names);
        Stack { frames: s.frames, names: s.names, site_frame, cut: s.cut }
    }
}

impl Stack {
    /// The name of the allocation site, if known.
    pub fn site(&self) -> Option<&str> {
        self.site_frame.and_then(|i| self.names.get(i)).map(|s| &**s)
    }
}

/// The call stacks by id, and how many frames they hold in all. A keyframe
/// carries every stack with its frames and their names, so a program that
/// makes many stacks, such as a compiler, has keyframes made mostly of them;
/// the writer spaces keyframes by this count as well as by heap blocks.
///
/// It is stored as the map alone, so that keyframes keep their encoding,
/// and the count is made again when a keyframe is read. A table read takes
/// the process's rule, by which its stacks chose their sites again (see
/// [`StoredStack`]).
#[derive(Clone, Debug, Default)]
pub(crate) struct StackTable {
    pub(crate) by_id: FastMap<StackId, Stack>,
    pub(crate) frames: u64,
    /// The rule that tells each stack's site.
    pub(crate) rule: SiteRule,
}

impl Serialize for StackTable {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.by_id.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for StackTable {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let by_id = FastMap::<StackId, Stack>::deserialize(deserializer)?;
        let frames = by_id.values().map(|st| st.frames.len() as u64).sum();
        Ok(StackTable { by_id, frames, rule: SiteRule::default() })
    }
}

impl StackTable {
    /// Each stack's site again, by the table's rule.
    pub(crate) fn find_sites(&mut self) {
        for st in self.by_id.values_mut() {
            st.site_frame = self.rule.site_frame(&st.names);
        }
    }
}
