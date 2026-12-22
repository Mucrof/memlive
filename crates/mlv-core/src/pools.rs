//! The live blocks of the program's own pools, which it reports through the
//! annotation API.
//!
//! The blocks of one pool do not overlap, but a pool is often cut from the
//! blocks of another: particles from chunks, the first at the start of its
//! chunk. So the blocks are kept in layers. Those of a layer do not overlap,
//! and a block goes into the first layer with room for it: there are as many
//! layers as blocks lay in one another, two or three as a rule, and finding
//! the blocks at an address costs a lookup in each.

use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::fmt;

use serde::de::{Deserialize, Deserializer, MapAccess, Visitor};
use serde::ser::{Serialize, SerializeMap, Serializer};

use crate::heap::PoolBlock;

/// The most layers: a block that would need one more takes the place of those
/// in the last one. Only a program that means to slow memlive down lays its
/// blocks that deep in one another.
const MAX_LAYERS: usize = 64;

type Layer = BTreeMap<u64, PoolBlock>;

#[derive(Clone, Debug, Default)]
pub(crate) struct PoolBlocks {
    layers: Vec<Layer>,
}

/// A block of 0 bytes takes one, as those of malloc do.
fn end_of(addr: u64, b: &PoolBlock) -> u64 {
    addr.saturating_add(b.size.max(1))
}

/// The blocks of `layer` that intersect `[start, end)`, by address.
fn in_layer(layer: &Layer, start: u64, end: u64) -> impl Iterator<Item = (u64, &PoolBlock)> {
    let before = layer.range(..start).next_back().filter(|&(&a, b)| end_of(a, b) > start);
    before.into_iter().chain(layer.range(start..end.max(start))).map(|(&a, b)| (a, b))
}

/// Takes the blocks that intersect `[start, end)` and that `which` picks out of
/// `layer`.
fn take_from(layer: &mut Layer, start: u64, end: u64, which: impl Fn(&PoolBlock) -> bool, taken: &mut Vec<PoolBlock>) {
    let picked: Vec<u64> = in_layer(layer, start, end).filter(|(_, b)| which(b)).map(|(a, _)| a).collect();
    taken.extend(picked.iter().filter_map(|a| layer.remove(a)));
}

impl PoolBlocks {
    /// Adds the block `b` at `addr`, and returns those it takes the place of:
    /// the blocks of its own pool there.
    pub fn insert(&mut self, addr: u64, b: PoolBlock) -> Vec<PoolBlock> {
        let end = end_of(addr, &b);
        let mut replaced = self.take(addr, end, |old| old.pool == b.pool);
        let room = self.layers.iter().position(|l| in_layer(l, addr, end).next().is_none());
        let layer = room.unwrap_or_else(|| {
            if self.layers.len() < MAX_LAYERS {
                self.layers.push(Layer::new());
            }
            self.layers.len() - 1
        });
        take_from(&mut self.layers[layer], addr, end, |_| true, &mut replaced);
        self.layers[layer].insert(addr, b);
        replaced
    }

    /// Takes out the block of `pool` at `addr`, if it was allocated at or
    /// before `ts`.
    pub fn remove(&mut self, pool: &str, addr: u64, ts: u64) -> Option<PoolBlock> {
        let freed = |b: &PoolBlock| &*b.pool == pool && b.born_ns <= ts;
        self.layers.iter_mut().find(|l| l.get(&addr).is_some_and(freed))?.remove(&addr)
    }

    /// Takes out the blocks that intersect `[start, end)` and that `which`
    /// picks.
    pub fn take(&mut self, start: u64, end: u64, which: impl Fn(&PoolBlock) -> bool) -> Vec<PoolBlock> {
        let mut taken = Vec::new();
        self.layers.iter_mut().for_each(|l| take_from(l, start, end, &which, &mut taken));
        taken
    }

    /// All the blocks, those of a layer after another's.
    pub fn iter(&self) -> impl Iterator<Item = (u64, &PoolBlock)> {
        self.layers.iter().flatten().map(|(&a, b)| (a, b))
    }

    /// The blocks that intersect `[start, end)`, by address, and at one address
    /// the largest first, which the others were cut from.
    pub fn overlapping(&self, start: u64, end: u64) -> impl Iterator<Item = (u64, &PoolBlock)> {
        let mut layers: Vec<_> = self.layers.iter().map(|l| in_layer(l, start, end).peekable()).collect();
        std::iter::from_fn(move || {
            let heads = layers.iter_mut().enumerate().filter_map(|(i, l)| l.peek().map(|&(a, b)| (a, b, i)));
            let (.., first) = heads.min_by_key(|&(a, b, _)| (a, Reverse(b.size), b.born_ns, &b.pool))?;
            layers[first].next()
        })
    }

    /// The blocks that intersect `[start, end)`, as [`PoolBlocks::overlapping`]
    /// gives them, each with its bytes there that no other block was cut from.
    pub fn shares(&self, start: u64, end: u64) -> Vec<(u64, &PoolBlock, u64)> {
        let mut shares: Vec<(u64, &PoolBlock, u64)> = Vec::new();
        // The blocks around `at`, the innermost last: where each ends, and its
        // place in `shares`.
        let mut open: Vec<(u64, usize)> = Vec::new();
        let mut at = start;
        // The bytes up to `to` are the innermost block's, as far as it goes.
        let mut advance = |to: u64, open: &mut Vec<(u64, usize)>, shares: &mut Vec<(u64, &PoolBlock, u64)>| {
            while let Some(&(ends, i)) = open.last() {
                let up_to = ends.min(to);
                shares[i].2 += up_to.saturating_sub(at);
                at = at.max(up_to);
                if ends > to {
                    break;
                }
                open.pop();
            }
            at = at.max(to);
        };
        for (addr, b) in self.overlapping(start, end) {
            advance(addr, &mut open, &mut shares);
            open.push((end_of(addr, b), shares.len()));
            shares.push((addr, b, 0));
        }
        advance(end, &mut open, &mut shares);
        shares
    }
}

/// Stored as one map from the address, where an address may come more than
/// once.
impl Serialize for PoolBlocks {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.layers.iter().map(BTreeMap::len).sum()))?;
        for (addr, b) in self.layers.iter().flatten() {
            map.serialize_entry(addr, b)?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for PoolBlocks {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<PoolBlocks, D::Error> {
        struct Blocks;
        impl<'de> Visitor<'de> for Blocks {
            type Value = PoolBlocks;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("the blocks of the pools by address")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<PoolBlocks, A::Error> {
                let mut blocks = PoolBlocks::default();
                while let Some((addr, b)) = map.next_entry()? {
                    blocks.insert(addr, b);
                }
                Ok(blocks)
            }
        }
        deserializer.deserialize_map(Blocks)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(pool: &str, size: u64, born_ns: u64) -> PoolBlock {
        PoolBlock { pool: pool.into(), size, born_ns, tid: 1, stack: 0 }
    }

    /// The blocks in `[start, end)` as `(address, pool, bytes of its own)`.
    fn shares(blocks: &PoolBlocks, start: u64, end: u64) -> Vec<(u64, String, u64)> {
        blocks.shares(start, end).into_iter().map(|(a, b, n)| (a, b.pool.to_string(), n)).collect()
    }

    /// Particles cut from a chunk, from its start on, and leaving its end.
    fn chunk_of_particles() -> PoolBlocks {
        let mut blocks = PoolBlocks::default();
        assert!(blocks.insert(0x1000, block("chunks", 4096, 1)).is_empty());
        for i in 0..60 {
            assert!(blocks.insert(0x1000 + i * 64, block("particles", 48, 2 + i)).is_empty());
        }
        blocks
    }

    #[test]
    fn blocks_cut_from_a_block_leave_it_in_place() {
        let mut blocks = chunk_of_particles();
        // The chunk is found from anywhere in it.
        let at = |blocks: &PoolBlocks, a| shares(blocks, a, a + 64);
        let chunk = |n| (0x1000, "chunks".to_string(), n);
        assert_eq!(at(&blocks, 0x1000), [chunk(16), (0x1000, "particles".into(), 48)]);
        assert_eq!(at(&blocks, 0x1000 + 40 * 64), [chunk(16), (0x1000 + 40 * 64, "particles".into(), 48)]);
        assert_eq!(at(&blocks, 0x1000 + 60 * 64), [chunk(64)]);
        assert_eq!(at(&blocks, 0x2000), []);
        let whole = shares(&blocks, 0, u64::MAX);
        assert_eq!((whole.len(), whole.iter().map(|(.., n)| n).sum::<u64>()), (61, 4096));
        // Each is freed under the name of its pool, once.
        assert!(blocks.remove("chunks", 0x1040, 100).is_none());
        assert_eq!(blocks.remove("chunks", 0x1000, 100).map(|b| b.size), Some(4096));
        assert!(blocks.remove("chunks", 0x1000, 100).is_none());
        assert_eq!(at(&blocks, 0x1000), [(0x1000, "particles".into(), 48)]);
        // A block replaces those of its own pool.
        assert_eq!(blocks.insert(0x1000, block("particles", 128, 200)).len(), 2);
        assert_eq!(shares(&blocks, 0, u64::MAX).len(), 59);
        assert!(blocks.remove("particles", 0x1000, 199).is_none(), "a free from before it");
        assert_eq!(blocks.take(0x1000, 0x1100, |_| true).len(), 3);
        assert_eq!(shares(&blocks, 0, u64::MAX).len(), 56);
    }

    #[test]
    fn what_is_stored_reads_back_the_same() {
        let blocks = chunk_of_particles();
        let bytes = postcard::to_stdvec(&blocks).unwrap();
        let read: PoolBlocks = postcard::from_bytes(&bytes).unwrap();
        let all = |blocks: &PoolBlocks| {
            blocks.overlapping(0, u64::MAX).map(|(a, b)| (a, b.clone())).collect::<Vec<(u64, PoolBlock)>>()
        };
        assert_eq!((all(&read).len(), all(&read)), (61, all(&blocks)));
        // As a plain map by address stores it.
        let plain = BTreeMap::from([(0x1000u64, block("chunks", 4096, 1)), (0x5000, block("chunks", 64, 2))]);
        let mut same = PoolBlocks::default();
        plain.iter().for_each(|(a, b)| drop(same.insert(*a, b.clone())));
        assert_eq!(postcard::to_stdvec(&same).unwrap(), postcard::to_stdvec(&plain).unwrap());
    }

    #[test]
    fn blocks_laid_ever_deeper_take_bounded_room() {
        let mut blocks = PoolBlocks::default();
        let gone: usize = (0..1000).map(|i| blocks.insert(0x1000, block(&format!("pool {i}"), 64, i)).len()).sum();
        assert_eq!((blocks.layers.len(), gone), (MAX_LAYERS, 1000 - MAX_LAYERS));
        assert_eq!(blocks.overlapping(0, u64::MAX).count(), MAX_LAYERS);
    }
}
