//! The target's child processes, as they are reported (see
//! [`crate::Body::Fork`]).
//!
//! A shell script, a build or a server that forks for each connection starts
//! hundreds of thousands in hours. Only the latest are listed, and the others
//! counted: each fork looks for its child in the list, and every keyframe of a
//! recording holds it.

use std::collections::{HashSet, VecDeque};
use std::sync::Arc;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// A child process of the target (see [`crate::Body::Fork`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChildProcess {
    pub pid: u32,
    pub name: Arc<str>,
    /// When it was created, or first seen.
    pub seen_ns: u64,
}

/// Most child processes that are listed. Many times what is reported between
/// two looks at the list, by which those to follow are found.
pub const MAX_LISTED: usize = 4096;

/// The child processes reported so far: how many, and the latest of them.
///
/// Stored as a plain list. Where some are only counted, it starts with an entry
/// of the pid 0, which no child has, whose time is their number.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Children {
    /// In the order reported.
    listed: VecDeque<ChildProcess>,
    /// The pids of those.
    pids: HashSet<u32, foldhash::fast::FixedState>,
    /// How many were reported before those.
    unlisted: u64,
}

impl Children {
    /// Adds a child, unless it is listed already. Says whether it was added.
    pub(crate) fn add(&mut self, child: ChildProcess) -> bool {
        if !self.pids.insert(child.pid) {
            return false;
        }
        self.listed.push_back(child);
        if self.listed.len() > MAX_LISTED
            && let Some(first) = self.listed.pop_front()
        {
            self.pids.remove(&first.pid);
            self.unlisted = self.unlisted.saturating_add(1);
        }
        true
    }

    /// Whether the child `pid` is listed. One that was reported long ago is
    /// not: its pid may name another by now.
    pub fn lists(&self, pid: u32) -> bool {
        self.pids.contains(&pid)
    }

    /// How many were reported.
    pub fn count(&self) -> u64 {
        self.unlisted.saturating_add(self.listed.len() as u64)
    }

    /// The latest, in the order reported: at most [`MAX_LISTED`].
    pub fn latest(&self) -> impl DoubleEndedIterator<Item = &ChildProcess> + ExactSizeIterator {
        self.listed.iter()
    }

    /// Those reported after the first `count`, as far as they are listed.
    pub fn after(&self, count: u64) -> impl Iterator<Item = &ChildProcess> {
        self.listed.iter().skip(usize::try_from(count.saturating_sub(self.unlisted)).unwrap_or(usize::MAX))
    }
}

impl Serialize for Children {
    fn serialize<S: Serializer>(&self, to: S) -> Result<S::Ok, S::Error> {
        let unlisted = (self.unlisted > 0).then(|| ChildProcess { pid: 0, name: "".into(), seen_ns: self.unlisted });
        let stored: Vec<&ChildProcess> = unlisted.iter().chain(&self.listed).collect();
        stored.serialize(to)
    }
}

impl<'de> Deserialize<'de> for Children {
    fn deserialize<D: Deserializer<'de>>(from: D) -> Result<Children, D::Error> {
        let mut children = Children::default();
        for child in Vec::<ChildProcess>::deserialize(from)? {
            match child.pid {
                0 => children.unlisted = children.unlisted.saturating_add(child.seen_ns),
                _ => drop(children.add(child)),
            }
        }
        Ok(children)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn child(pid: u32) -> ChildProcess {
        ChildProcess { pid, name: format!("child-{pid}").into(), seen_ns: 10 * pid as u64 }
    }

    /// However many are reported, the list has an end and none is lost from
    /// the count, also in what a keyframe stores.
    #[test]
    fn the_latest_are_listed_and_all_are_counted() {
        let mut c = Children::default();
        let many = 3 * MAX_LISTED as u32;
        for pid in 1..=many {
            assert!(c.add(child(pid)));
            assert!(!c.add(child(pid)), "reported again");
        }
        let stored = postcard::to_stdvec(&c).unwrap();
        assert!(stored.len() < 40 * MAX_LISTED, "{} bytes", stored.len());
        for c in [&c, &postcard::from_bytes(&stored).unwrap()] {
            assert_eq!((c.count(), c.latest().len()), (many as u64, MAX_LISTED));
            assert_eq!(c.latest().next_back(), Some(&child(many)));
            assert!(c.lists(many) && !c.lists(1));
            // Those since the last look at them.
            let after = |n: u32| c.after(n as u64).map(|c| c.pid).collect::<Vec<_>>();
            assert_eq!(after(many - 2), [many - 1, many]);
            assert_eq!(after(many), [0; 0]);
            assert_eq!(after(0).len(), MAX_LISTED);
        }
    }

    /// A list as it was stored before it had an end is read as one.
    #[test]
    fn a_stored_list_without_an_end_is_cut() {
        let stored: Vec<ChildProcess> = (1..=2 * MAX_LISTED as u32).map(child).collect();
        let c: Children = postcard::from_bytes(&postcard::to_stdvec(&stored).unwrap()).unwrap();
        assert_eq!((c.count(), c.latest().len()), (2 * MAX_LISTED as u64, MAX_LISTED));
        // A short one is stored as it was then.
        let few = [child(5), child(3)];
        let c: Children = postcard::from_bytes(&postcard::to_stdvec(&few[..]).unwrap()).unwrap();
        assert_eq!(postcard::to_stdvec(&c).unwrap(), postcard::to_stdvec(&few[..]).unwrap());
    }
}
