//! Turning successive snapshots into events.
//!
//! Polled sources (the polling collector, and the periodic reconciliation that
//! backs up eBPF) observe *state*, while the model consumes *events*. These
//! functions bridge the two so that the rest of the pipeline only ever sees
//! events, whatever the source.

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::event::Body;
use crate::vma::Vma;

/// Diffs two snapshots of the mapping list, each sorted by start address.
///
/// Every mapping that is not present unchanged in `new` produces an `Unmap`,
/// every mapping of `new` that was not present unchanged in `old` produces a
/// `Map`. All removals come before all additions, so applying the result in
/// order to a model holding `old` yields exactly `new`, including when the
/// kernel merged, split or re-protected mappings between the snapshots. This
/// is also the order the effect-timestamp rule prescribes for events that share
/// a timestamp.
pub fn diff_vmas(old: &[Vma], new: &[Vma]) -> Vec<Body> {
    let mut removed = Vec::new();
    let mut added = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < old.len() || j < new.len() {
        match (old.get(i), new.get(j)) {
            (Some(o), Some(n)) if o.same_mapping(n) => {
                i += 1;
                j += 1;
            }
            (Some(o), Some(n)) if o.start < n.start => {
                removed.push(o);
                i += 1;
            }
            (Some(o), Some(n)) if n.start < o.start => {
                added.push(n);
                j += 1;
            }
            (Some(o), Some(n)) => {
                // Same start, different mapping (resized, re-protected, replaced).
                removed.push(o);
                added.push(n);
                i += 1;
                j += 1;
            }
            (Some(o), None) => {
                removed.push(o);
                i += 1;
            }
            (None, Some(n)) => {
                added.push(n);
                j += 1;
            }
            (None, None) => unreachable!(),
        }
    }
    removed
        .into_iter()
        .map(|v| Body::Unmap { start: v.start, len: v.len() })
        .chain(added.into_iter().map(|v| Body::Map(v.clone())))
        .collect()
}

/// Diffs two snapshots of the thread list (`tid -> name`).
pub fn diff_threads(old: &BTreeMap<u32, Arc<str>>, new: &BTreeMap<u32, Arc<str>>) -> Vec<Body> {
    let mut out = Vec::new();
    for tid in old.keys() {
        if !new.contains_key(tid) {
            out.push(Body::ThreadExit { tid: *tid });
        }
    }
    for (tid, name) in new {
        match old.get(tid) {
            None => out.push(Body::ThreadStart { tid: *tid, name: name.clone() }),
            Some(old_name) if old_name != name => {
                out.push(Body::ThreadRename { tid: *tid, name: name.clone() })
            }
            Some(_) => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Model;
    use crate::vma::{Perms, VmaKind};
    use crate::event::{Event, Source};

    fn vma(start: u64, end: u64, perms: &str) -> Vma {
        let perms = Perms::parse(perms).unwrap();
        Vma {
            start,
            end,
            perms,
            offset: 0,
            dev: (0, 0),
            inode: 0,
            name: None,
            kind: crate::vma::classify(perms, 0, None),
        }
    }

    fn apply_all(model: &mut Model, bodies: Vec<Body>) {
        for b in bodies {
            model.apply(Event::new(1, Source::ProcPoll, b));
        }
    }

    #[test]
    fn identical_snapshots_produce_nothing() {
        let s = vec![vma(0x1000, 0x2000, "rw-p"), vma(0x5000, 0x9000, "r--p")];
        assert!(diff_vmas(&s, &s).is_empty());
    }

    #[test]
    fn diff_replays_split_merge_and_reprotect() {
        let old = vec![vma(0x1000, 0x9000, "rw-p"), vma(0x10000, 0x12000, "rw-p")];
        // mprotect split the first mapping in three; the second one grew.
        let new = vec![
            vma(0x1000, 0x3000, "rw-p"),
            vma(0x3000, 0x4000, "---p"),
            vma(0x4000, 0x9000, "rw-p"),
            vma(0x10000, 0x14000, "rw-p"),
            vma(0x20000, 0x21000, "r-xp"),
        ];
        let mut model = Model::default();
        apply_all(&mut model, diff_vmas(&[], &old));
        let bodies = diff_vmas(&old, &new);
        // Removals first.
        let first_map = bodies.iter().position(|b| matches!(b, Body::Map(_))).unwrap();
        assert!(bodies[first_map..].iter().all(|b| matches!(b, Body::Map(_))));
        apply_all(&mut model, bodies);
        let got: Vec<_> = model.vmas().map(|v| (v.start, v.end, v.perms)).collect();
        let want: Vec<_> = new.iter().map(|v| (v.start, v.end, v.perms)).collect();
        assert_eq!(got, want);
        assert!(model.vmas().all(|v| v.kind != VmaKind::Code || v.perms.exec));
    }

    #[test]
    fn thread_diff_reports_start_exit_rename() {
        let old: BTreeMap<u32, Arc<str>> = [(1, "main".into()), (2, "worker".into())].into();
        let new: BTreeMap<u32, Arc<str>> = [(1, "game".into()), (3, "io".into())].into();
        let d = diff_threads(&old, &new);
        assert!(d.contains(&Body::ThreadExit { tid: 2 }));
        assert!(d.contains(&Body::ThreadStart { tid: 3, name: "io".into() }));
        assert!(d.contains(&Body::ThreadRename { tid: 1, name: "game".into() }));
        assert_eq!(d.len(), 3);
    }
}
