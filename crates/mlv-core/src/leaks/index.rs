//! Finds the block that a word points into.

/// So many blocks make a group to search in.
const GROUP: usize = 64;

/// Finds blocks among many, which are `[start, end)` in address order. It keeps
/// none of them: each question comes with the blocks it was made of.
pub(crate) struct Index {
    /// Where the first block of each [`GROUP`] starts: a search among a million
    /// blocks begins with these, which a processor's cache holds.
    groups: Vec<u64>,
    /// From the first block to the end of the last.
    span: (u64, u64),
}

impl Index {
    pub(crate) fn of(blocks: &[(u64, u64)]) -> Index {
        let span = match (blocks.first(), blocks.last()) {
            (Some(first), Some(last)) => (first.0, last.1.max(last.0 + 1)),
            _ => (0, 0),
        };
        Index { groups: blocks.iter().step_by(GROUP).map(|b| b.0).collect(), span }
    }

    /// The one of `blocks` that `word` points into, the first byte of one of no
    /// bytes included.
    #[inline]
    pub(crate) fn at(&self, blocks: &[(u64, u64)], word: u64) -> Option<usize> {
        // Most words are far from every block.
        if word < self.span.0 || word >= self.span.1 {
            return None;
        }
        let first = GROUP * (self.groups.partition_point(|&start| start <= word) - 1);
        let group = &blocks[first..blocks.len().min(first + GROUP)];
        let i = first + group.partition_point(|b| b.0 <= word) - 1;
        let (start, end) = blocks[i];
        (word < end.max(start + 1)).then_some(i)
    }
}
