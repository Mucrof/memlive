//! Which of the leaked blocks the program lost.
//!
//! A program that loses its pointer to a table leaks all that the table leads
//! to. Something points to each of those blocks still, but the table: that is
//! the block it lost, the one it had to free or keep a pointer to. The others
//! leaked with it. So a leaked block that no other leaked block leads to was
//! lost, and those it leads to leaked with it.
//!
//! Blocks can lead to each other, as the nodes of a ring do, and nothing tells
//! which of them the program lost. The oldest stands for them: as a rule it is
//! the one that the others were added to.
//!
//! # How they are told apart
//!
//! In two walks along the pointers, each of which reads every leaked block
//! once. The first starts at the oldest block and goes on to every block it
//! leads to, as deep as it can, before it leaves one behind; then it starts at
//! the oldest one left. A block that leads to another, which does not lead
//! back, is left behind after it, wherever the walk came upon the two. So the
//! last block left behind was lost. The second walk takes the blocks in the
//! reverse order: one that it has not come upon yet was lost, and those it then
//! comes upon from there leaked with it.

use crate::leaks::{Blocks, Held};

/// The blocks lost of those that `leaked` says, each with what leaked with it.
/// Where two lead to the same block, that counts with one of them. `born` is
/// when each block was allocated, or empty where that is not known: of blocks of
/// the same age the one at the lowest address is the oldest.
pub(super) fn lost(blocks: &Blocks, born: &[u64], leaked: &[bool]) -> Vec<(usize, Held)> {
    let mut oldest_first: Vec<usize> = (0..leaked.len()).filter(|&i| leaked[i]).collect();
    oldest_first.sort_by_key(|&i| born.get(i));
    // The blocks the first walk came upon, and the second did not yet.
    let mut met = vec![false; leaked.len()];
    let mut left_behind = Vec::with_capacity(oldest_first.len());
    // The way to the block the first walk is at: each block on it, and the word
    // to go on from there.
    let mut way: Vec<(usize, u64)> = Vec::new();
    for from in oldest_first {
        if met[from] {
            continue;
        }
        met[from] = true;
        way.push((from, blocks.ranges[from].0));
        while let Some((i, at)) = way.last_mut() {
            let new = |word| blocks.at(word).filter(|&to| leaked[to] && !met[to]);
            match blocks.image.find_word(*at, blocks.end(*i), new) {
                Some((to, after)) => {
                    *at = after;
                    met[to] = true;
                    way.push((to, blocks.ranges[to].0));
                }
                None => {
                    left_behind.push(*i);
                    way.pop();
                }
            }
        }
    }
    let mut out = Vec::new();
    let mut todo = Vec::new();
    for from in left_behind.into_iter().rev() {
        if !std::mem::take(&mut met[from]) {
            continue;
        }
        let mut with_it = Held::default();
        todo.push(from);
        while let Some(i) = todo.pop() {
            blocks.image.for_each_word(blocks.ranges[i].0, blocks.end(i), |_, word| {
                if let Some(to) = blocks.at(word)
                    && std::mem::take(&mut met[to])
                {
                    with_it.add(blocks.size(to));
                    todo.push(to);
                }
            });
        }
        out.push((from, with_it));
    }
    out
}
