//! Which sources lead to which nodes of a graph, for many of both.
//!
//! Blocks point at each other in every way: in rings, in chains of a million
//! nodes, in tables that several structures share. A walk from each source in
//! turn would go through a shared part as often as there are sources that lead
//! to it.
//!
//! # How it is done
//!
//! 1. Nodes that lead to each other have the same sources. They make one part
//!    ([`parts`]).
//! 2. The parts are gone through so that each comes after all that lead to it
//!    ([`Classes::of`]). One that has its sources from a single place has the
//!    same ones as that place: the two are of one class. Only where different
//!    classes meet, a new one begins.
//! 3. The sources are found per class, 64 at a time ([`Classes::sources`]).
//!
//! The first two steps follow each edge twice. The third depends on the number
//! of sources, but there are only as many classes as places where structures
//! meet, far fewer than nodes.
//!
//! Nothing here calls itself: a chain can be as long as there are nodes.

use std::ops::Range;

/// No part yet; no class, for a node that no source leads to.
pub(super) const NONE: u32 = u32::MAX;

/// Nodes, numbered from 0, and where the edges of each lead.
#[derive(Debug)]
pub(super) struct Graph {
    /// Where the edges of each node begin in `to`, and where the last ones end.
    first: Vec<usize>,
    to: Vec<u32>,
}

impl Graph {
    pub fn new() -> Graph {
        Graph { first: vec![0], to: Vec::new() }
    }

    /// Adds an edge to `node`, from the node that is added next.
    pub fn add_edge(&mut self, node: u32) {
        self.to.push(node);
    }

    /// Adds the next node, with the edges added since the last one.
    pub fn add_node(&mut self) {
        self.first.push(self.to.len());
    }

    /// The number of nodes.
    fn len(&self) -> usize {
        self.first.len() - 1
    }

    fn edges(&self, node: u32) -> &[u32] {
        &self.to[self.first[node as usize]..self.first[node as usize + 1]]
    }
}

/// The nodes of a graph, those that lead to each other in one part.
struct Parts {
    /// Of each node, its part. Edges from one part to another lead to one with a
    /// smaller number.
    of: Vec<u32>,
    count: usize,
    /// The nodes, part after part.
    nodes: Vec<u32>,
}

/// Finds the parts in one walk along the edges (Tarjan's way), as deep as it
/// goes before it leaves a node behind.
fn parts(graph: &Graph) -> Parts {
    let mut out = Parts { of: vec![NONE; graph.len()], count: 0, nodes: Vec::with_capacity(graph.len()) };
    // Of each node, the earliest one on the way that it is known to lead back to,
    // by the order in which the walk came to them.
    let mut back = vec![NONE; graph.len()];
    // The nodes that the walk has come to and whose part is not known yet.
    let mut open: Vec<u32> = Vec::new();
    // The way to the node that the walk is at: each node on it, when the walk
    // came to it, and its next edge.
    let mut way: Vec<(u32, u32, usize)> = Vec::new();
    let mut came = 0;
    for from in 0..graph.len() as u32 {
        let mut next = (back[from as usize] == NONE).then_some(from);
        loop {
            if let Some(node) = next.take() {
                back[node as usize] = came;
                open.push(node);
                way.push((node, came, graph.first[node as usize]));
                came += 1;
            }
            let Some((node, number, edge)) = way.last_mut() else { break };
            let (node, number) = (*node, *number);
            if *edge < graph.first[node as usize + 1] {
                let to = graph.to[*edge];
                *edge += 1;
                if back[to as usize] == NONE {
                    next = Some(to);
                } else if out.of[to as usize] == NONE {
                    back[node as usize] = back[node as usize].min(back[to as usize]);
                }
                continue;
            }
            way.pop();
            if let Some(&(before, ..)) = way.last() {
                back[before as usize] = back[before as usize].min(back[node as usize]);
            }
            if back[node as usize] == number {
                // It leads back to none before it: all that is open since then
                // leads to it, and it to them.
                while let Some(i) = open.pop() {
                    out.of[i as usize] = out.count as u32;
                    out.nodes.push(i);
                    if i == node {
                        break;
                    }
                }
                out.count += 1;
            }
        }
    }
    out
}

/// The nodes of a graph by what leads to them: those of one class have the same
/// sources.
pub(super) struct Classes {
    /// Of each node, its class: [`NONE`] where no source leads to it.
    pub of: Vec<u32>,
    /// The number of classes. The first ones are those of the nodes that have one
    /// source, in the order of the sources.
    pub count: usize,
    sources: usize,
    /// The other classes, each after those it is made of, which are at the range
    /// in `made_of`.
    mixed: Vec<(u32, Range<usize>)>,
    made_of: Vec<u32>,
}

impl Classes {
    /// The classes of `graph`, with `sources` sources. `starts` says which nodes
    /// they lead to first: a source and a node each.
    pub fn of(graph: &Graph, starts: &[(u32, u32)], sources: usize) -> Classes {
        let parts = parts(graph);
        let mut met = Met { class: vec![NONE; parts.count], sources, owners: Vec::new(), made_of: Vec::new() };
        for &(source, node) in starts {
            met.come(parts.of[node as usize], source);
        }
        let mut order = Vec::new();
        for nodes in parts.nodes.chunk_by(|a, b| parts.of[*a as usize] == parts.of[*b as usize]).rev() {
            let part = parts.of[nodes[0] as usize];
            let class = met.class[part as usize];
            if class == NONE {
                continue;
            }
            if met.owns(part, class) {
                order.push(class);
            }
            for to in nodes.iter().flat_map(|&node| graph.edges(node)) {
                let to = parts.of[*to as usize];
                if to != part {
                    met.come(to, class);
                }
            }
        }
        let count = sources + met.owners.len();
        let mut made_of = met.made_of;
        made_of.sort_unstable();
        made_of.dedup();
        let range = |class| {
            let first = made_of.partition_point(|m| m.0 < class);
            first..first + made_of[first..].partition_point(|m| m.0 == class)
        };
        Classes {
            of: parts.of.iter().map(|&part| met.class[part as usize]).collect(),
            count,
            sources,
            mixed: order.into_iter().map(|class| (class, range(class))).collect(),
            made_of: made_of.iter().map(|m| m.1).collect(),
        }
    }

    /// Of each class, which of the 64 sources from `first` on lead to its nodes, a
    /// bit for each.
    pub fn sources(&self, first: usize) -> Vec<u64> {
        let mut bits = vec![0; self.count];
        for (i, own) in bits[..self.sources].iter_mut().skip(first).take(64).enumerate() {
            *own = 1 << i;
        }
        for (class, made_of) in &self.mixed {
            bits[*class as usize] = self.made_of[made_of.clone()].iter().fold(0, |all, &c| all | bits[c as usize]);
        }
        bits
    }
}

/// What has come to each part so far.
struct Met {
    /// The class of what came: that of a part that leads there, or a source's,
    /// or one of its own.
    class: Vec<u32>,
    sources: usize,
    /// The part that each class was made for, from the first after the sources' on.
    owners: Vec<u32>,
    /// Those classes, and what each is made of.
    made_of: Vec<(u32, u32)>,
}

impl Met {
    fn owns(&self, part: u32, class: u32) -> bool {
        (class as usize).checked_sub(self.sources).is_some_and(|i| self.owners[i] == part)
    }

    /// `part` has the sources of `class` too.
    fn come(&mut self, part: u32, class: u32) {
        let now = self.class[part as usize];
        if now == NONE {
            self.class[part as usize] = class;
        } else if now != class {
            if self.owns(part, now) {
                return self.made_of.push((now, class));
            }
            let own = (self.sources + self.owners.len()) as u32;
            self.owners.push(part);
            self.made_of.extend([(own, now), (own, class)]);
            self.class[part as usize] = own;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use proptest::prelude::*;

    use super::*;

    fn graph(edges: &[Vec<u32>]) -> Graph {
        let mut graph = Graph::new();
        for to in edges {
            to.iter().for_each(|&node| graph.add_edge(node));
            graph.add_node();
        }
        graph
    }

    /// The sources of each node, as the classes tell.
    fn by_classes(edges: &[Vec<u32>], starts: &[(u32, u32)], sources: usize) -> Vec<BTreeSet<u32>> {
        let classes = Classes::of(&graph(edges), starts, sources);
        let mut out = vec![BTreeSet::new(); edges.len()];
        for first in (0..sources).step_by(64) {
            let bits = classes.sources(first);
            for (node, class) in classes.of.iter().enumerate().filter(|c| *c.1 != NONE) {
                out[node].extend((0..64).filter(|i| bits[*class as usize] >> i & 1 != 0).map(|i| first as u32 + i));
            }
        }
        out
    }

    /// The same by a walk from each source.
    fn by_walks(edges: &[Vec<u32>], starts: &[(u32, u32)]) -> Vec<BTreeSet<u32>> {
        let mut out = vec![BTreeSet::new(); edges.len()];
        for &(source, start) in starts {
            let mut todo = vec![start];
            while let Some(node) = todo.pop() {
                if out[node as usize].insert(source) {
                    todo.extend(&edges[node as usize]);
                }
            }
        }
        out
    }

    proptest! {
        /// Every node has the sources that a walk from each of them comes to,
        /// whatever the graph, and for more sources than are found at a time.
        #[test]
        fn each_node_has_the_sources_that_lead_to_it(
            edges in prop::collection::vec(prop::collection::vec(any::<prop::sample::Index>(), 0..4), 1..40),
            starts in prop::collection::vec((0..150u32, any::<prop::sample::Index>()), 0..60),
        ) {
            let n = edges.len();
            let edges: Vec<Vec<u32>> =
                edges.iter().map(|to| to.iter().map(|i| i.index(n) as u32).collect()).collect();
            let starts: Vec<(u32, u32)> = starts.iter().map(|(s, i)| (*s, i.index(n) as u32)).collect();
            prop_assert_eq!(by_classes(&edges, &starts, 150), by_walks(&edges, &starts));
        }
    }

    /// A chain with a source at each of its nodes, closed to a ring or not: as
    /// long as it is, the walk does not run out of stack, and the last node has
    /// all the sources.
    #[test]
    fn a_long_chain_is_walked_without_calls() {
        const LONG: u32 = 200_000;
        const SOURCES: u32 = 100;
        let starts: Vec<(u32, u32)> = (0..SOURCES).map(|s| (s, s * (LONG / SOURCES))).collect();
        for closed in [false, true] {
            let next = |node| (node < LONG || closed).then_some(node % LONG).into_iter().collect();
            let chain: Vec<Vec<u32>> = (1..=LONG).map(next).collect();
            let classes = Classes::of(&graph(&chain), &starts, SOURCES as usize);
            let sources = |node: u32| -> u32 {
                let class = classes.of[node as usize] as usize;
                (0..SOURCES as usize).step_by(64).map(|first| classes.sources(first)[class].count_ones()).sum()
            };
            let (first, last) = (sources(0), sources(LONG - 1));
            assert_eq!((first, last), (if closed { SOURCES } else { 1 }, SOURCES));
        }
    }
}
