//! A copy of a program's memory, made while its threads stood still, that a
//! leak scan reads once they have gone on.

/// A thread of the program as the copy was made.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImageThread {
    pub tid: u32,
    /// Its thread pointer.
    pub tp: u64,
    /// From where up its stack is in use: its stack pointer, less what
    /// functions use below it without moving it; of the thread that exits,
    /// where the program's own frames begin.
    pub stack_from: u64,
    /// Its registers, or of the thread that exits those the program's
    /// frames had.
    pub registers: Vec<u64>,
}

/// What a mapping that was copied is to the scan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AreaKind {
    /// The brk heap, `[heap]`: malloc's main arena, as a rule.
    Brk,
    /// The main thread's stack, `[stack]`.
    MainStack,
    /// The writable data of the C library, zero-initialized data included:
    /// glibc keeps the state of its main arena there.
    CLibrary,
    /// Private anonymous memory without a name: arenas of threads, blocks
    /// mapped on their own, threads' stacks, the program's own mappings.
    Anonymous,
    /// Anything else: the program's data and that of its libraries, shared
    /// memory.
    Other,
}

/// A mapping the copy was made of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Area {
    pub start: u64,
    pub end: u64,
    pub kind: AreaKind,
}

/// What the program had written in its memory, at one moment. Memory it never
/// touched holds zeros, which point nowhere, and is not in the copy, nor are
/// the pages of files it mapped for itself and left as they are.
#[derive(Debug, Default)]
pub struct MemoryImage {
    /// The mappings the program can have written in, in address order.
    pub areas: Vec<Area>,
    pub threads: Vec<ImageThread>,
    /// Pages that mark the end of a thread's stack in place (guard pages,
    /// which no mapping of their own shows), in address order.
    pub guards: Vec<(u64, u64)>,
    /// The copied ranges, whole pages in address order: where each starts and
    /// ends in the program, and where its bytes start in `bytes`.
    pieces: Vec<(u64, u64, usize)>,
    bytes: Vec<u8>,
}

/// Room for a part of an image: what is at `ranges` of the program goes into
/// it, one after the other.
#[derive(Debug)]
pub struct Part<'a> {
    pub ranges: Vec<(u64, u64)>,
    pub room: &'a mut [u8],
}

/// `ranges` of the program, in address order, cut into parts of `most` bytes
/// and a last one.
pub fn cut(ranges: impl IntoIterator<Item = (u64, u64)>, most: u64) -> impl Iterator<Item = Vec<(u64, u64)>> {
    let mut ranges = ranges.into_iter();
    let mut rest = ranges.next();
    std::iter::from_fn(move || {
        let (mut part, mut room) = (Vec::new(), most);
        while room > 0
            && let Some((start, end)) = rest
        {
            let upto = end.min(start + room);
            part.push((start, upto));
            room -= upto - start;
            rest = if upto < end { Some((upto, end)) } else { ranges.next() };
        }
        (!part.is_empty()).then_some(part)
    })
}

impl PartialEq for MemoryImage {
    /// The same copy, not an equal one: copies are not compared.
    fn eq(&self, other: &MemoryImage) -> bool {
        std::ptr::eq(self, other)
    }
}

impl MemoryImage {
    /// An image with room for the copied `ranges` of the program, in address
    /// order and apart, to fill by its [`MemoryImage::parts`]; zeros until
    /// then.
    pub fn with_room(ranges: impl IntoIterator<Item = (u64, u64)>) -> MemoryImage {
        let mut at = 0;
        let pieces: Vec<(u64, u64, usize)> = ranges
            .into_iter()
            .map(|(start, end)| {
                let piece = (start, end, at);
                at += (end - start) as usize;
                piece
            })
            .collect();
        debug_assert!(pieces.is_sorted_by(|a, b| a.1 <= b.0), "ranges in order and apart");
        MemoryImage { pieces, bytes: vec![0; at], ..MemoryImage::default() }
    }

    /// The room for the copied bytes, in address order.
    pub fn room(&mut self) -> &mut [u8] {
        &mut self.bytes
    }

    /// The room for the copied bytes cut into parts of `most` bytes and a
    /// last one, which several threads can fill at once.
    pub fn parts(&mut self, most: usize) -> Vec<Part<'_>> {
        let ranges = cut(self.pieces.iter().map(|p| (p.0, p.1)), most as u64);
        ranges.zip(self.bytes.chunks_mut(most)).map(|(ranges, room)| Part { ranges, room }).collect()
    }

    /// Bytes copied.
    pub fn len(&self) -> u64 {
        self.bytes.len() as u64
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// The bytes copied from `at` on, to the end of the copied range that holds it.
    /// Where `at` was not copied: where the next copied range starts, if there is one.
    pub fn bytes_from(&self, at: u64) -> Result<&[u8], Option<u64>> {
        match self.pieces.get(self.pieces.partition_point(|p| p.1 <= at)) {
            Some(&(start, end, from)) if start <= at => {
                let bytes = &self.bytes[from..from + (end - start) as usize];
                Ok(&bytes[(at - start) as usize..])
            }
            next => Err(next.map(|p| p.0)),
        }
    }

    /// The word at `at`, a multiple of 8: 0 where nothing was copied.
    pub fn word(&self, at: u64) -> u64 {
        let i = self.pieces.partition_point(|p| p.1 <= at);
        match self.pieces.get(i) {
            Some(&(start, end, from)) if start <= at && at + 8 <= end => {
                let i = from + (at - start) as usize;
                u64::from_le_bytes(self.bytes[i..i + 8].try_into().expect("8 bytes"))
            }
            _ => 0,
        }
    }

    /// The words copied of `[start, end)`, those at multiples of 8 that lie in
    /// it whole: a run of them for each copied range, with the address of the
    /// first.
    fn words(&self, start: u64, end: u64) -> impl Iterator<Item = (u64, &[[u8; 8]])> {
        let first = self.pieces.partition_point(|p| p.1 <= start);
        self.pieces[first..].iter().take_while(move |p| p.0 < end).filter_map(move |&(from, to, at)| {
            let (s, e) = (start.max(from).next_multiple_of(8), end.min(to));
            let at = at + (s.checked_sub(from)?) as usize;
            let bytes = &self.bytes[at..at + e.checked_sub(s)? as usize];
            Some((s, bytes.as_chunks::<8>().0))
        })
    }

    /// Hands `f` each word copied of `[start, end)`, with its address:
    /// those at multiples of 8 that lie in it whole.
    pub fn for_each_word(&self, start: u64, end: u64, mut f: impl FnMut(u64, u64)) {
        for (at, words) in self.words(start, end) {
            for (i, w) in words.iter().enumerate() {
                f(at + 8 * i as u64, u64::from_le_bytes(*w));
            }
        }
    }

    /// What `f` makes of the first word copied of `[start, end)` that it takes,
    /// and the address of the word after that.
    pub fn find_word<T>(&self, start: u64, end: u64, mut f: impl FnMut(u64) -> Option<T>) -> Option<(T, u64)> {
        self.words(start, end).find_map(|(at, words)| {
            let mut words = (at + 8..).step_by(8).zip(words);
            words.find_map(|(after, w)| Some((f(u64::from_le_bytes(*w))?, after)))
        })
    }

    /// The copied ranges, in address order.
    pub fn ranges(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.pieces.iter().map(|p| (p.0, p.1))
    }

    /// What was copied of `[start, end)`, in address order.
    pub fn ranges_in(&self, start: u64, end: u64) -> impl Iterator<Item = (u64, u64)> + '_ {
        let first = self.pieces.partition_point(|p| p.1 <= start);
        self.pieces[first..].iter().take_while(move |p| p.0 < end).map(move |p| (p.0.max(start), p.1.min(end)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Words are read across the copied ranges and nowhere else, however the
    /// image was filled: here in parts that end inside a range and hold
    /// several.
    #[test]
    fn words_are_read_where_they_were_copied() {
        let mut image = MemoryImage::with_room([(0x1000, 0x2000), (0x4000, 0x7000)]);
        let parts = image.parts(0x1800);
        assert_eq!(parts.iter().map(|p| p.room.len()).collect::<Vec<_>>(), [0x1800, 0x1800, 0x1000]);
        assert_eq!(parts[0].ranges, [(0x1000, 0x2000), (0x4000, 0x4800)]);
        for p in parts {
            let words = p.ranges.iter().flat_map(|&(start, end)| (start..end).step_by(8));
            p.room.as_chunks_mut::<8>().0.iter_mut().zip(words).for_each(|(w, at)| *w = at.to_le_bytes());
        }
        let word = |at| image.word(at);
        assert_eq!((image.len(), word(0x1ff8), word(0x2000), word(0x4008)), (0x4000, 0x1ff8, 0, 0x4008));
        assert_eq!(word(0x6ff8), 0x6ff8);
        let mut seen = Vec::new();
        // An unaligned start, a hole, and an end inside a word.
        image.for_each_word(0x1ff1, 0x4014, |at, w| {
            assert_eq!(at, w);
            seen.push(at);
        });
        assert_eq!(seen, [0x1ff8, 0x4000, 0x4008]);
        // The same words, one after the other.
        let mut from = 0x1ff1;
        while let Some((at, after)) = image.find_word(from, 0x4014, Some) {
            assert_eq!((at, after), (seen.remove(0), at + 8));
            from = after;
        }
        assert!(seen.is_empty(), "{seen:x?}");
        assert_eq!(image.find_word(0x4000, 0x7000, |w| (w > 0x5000).then_some(())), Some(((), 0x5010)));
        // And the bytes themselves, with where there are more.
        let bytes = |at| image.bytes_from(at).map(|bytes| (bytes.len(), bytes[0]));
        assert_eq!([bytes(0x1000), bytes(0x4fff)], [Ok((0x1000, 0)), Ok((0x2001, 0))]);
        assert_eq!([bytes(0xfff), bytes(0x2000), bytes(0x7000)], [Err(Some(0x1000)), Err(Some(0x4000)), Err(None)]);
        assert_eq!(image.bytes_from(0x1ff9).unwrap(), [0x1f, 0, 0, 0, 0, 0, 0]);
        let ranges = |start, end| image.ranges_in(start, end).collect::<Vec<_>>();
        assert_eq!(ranges(0x1800, 0x4800), [(0x1800, 0x2000), (0x4000, 0x4800)]);
        assert_eq!((ranges(0x2000, 0x4000), ranges(0, 0x9000)), (vec![], image.ranges().collect()));
    }
}
