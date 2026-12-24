//! Where malloc has the program's blocks, told without going through them.
//!
//! To walk the heap in a copy, all of it has to be copied. Beside it, a program can
//! have far more memory that is not malloc's, and that needs no copy. malloc's records
//! tell where the heaps of its arenas are. The blocks that it mapped on their own are
//! looked for as a walk does it: along each anonymous mapping, one after the other, and
//! then at every page that the program wrote. malloc counts them, and so it is known
//! whether any is missing.

use std::time::Instant;

use mlv_core::vma::Vma;

use crate::heapwalk::arenas::{Arenas, brk_heap, heap_records, is_main, writable_data};
use crate::heapwalk::mapped::{Mapped, along, mapped_block, search_every_page};
use crate::heapwalk::memory::Window;
use crate::heapwalk::{Budget, Glibc, HEAP_MAX, Locked, choose, joined, steps, unwalked, without};

/// The memory that holds every block that glibc's malloc has, and what malloc knows of
/// them.
pub(super) struct Located {
    /// The brk heap, and all that the heaps of thread arenas can take: `[start, end)`,
    /// in address order.
    pub(super) heaps: Vec<(u64, u64)>,
    /// The blocks mapped on their own.
    pub(super) mapped: Vec<Mapped>,
    /// Where malloc keeps its records outside the heap.
    pub(super) records: Vec<(u64, u64)>,
}

impl Located {
    /// All of it, `[start, end)`, in address order, apart.
    pub(super) fn all(mut self) -> Vec<(u64, u64)> {
        self.heaps.extend(self.mapped.iter().map(|block| block.region));
        self.heaps.append(&mut self.records);
        joined(self.heaps)
    }
}

/// The memory that holds every block that glibc's malloc has in process `pid`, and what
/// malloc knows of them: `[start, end)`, in address order, apart. The program's threads
/// stand still, and it has the mappings `maps`. `None` if that cannot be told by
/// `deadline`.
pub(crate) fn heap_lies_in(pid: u32, maps: &[Vma], glibc: &Glibc, deadline: Instant) -> Option<Vec<(u64, u64)>> {
    let mem = crate::ProcessMemory::new(pid);
    locate(&mut Window::new(&mem, Budget::new(deadline, steps(maps))), maps, glibc).map(Located::all)
}

/// [`heap_lies_in`], read through `w`.
pub(super) fn locate(w: &mut Window, maps: &[Vma], glibc: &Glibc) -> Option<Located> {
    let data = writable_data(maps, &glibc.file);
    let found = heap_records(w.mem, maps, w.budget.steps_until);
    if found.cut.is_some() {
        return None;
    }
    let (_, arenas) = choose(w, maps, &data, &found, glibc, &Locked::Wait(&|| false)).ok()?.ok()?;
    let Arenas { heaps, states, par, .. } = arenas;
    // The records do not say where the parts of a main arena are that has several.
    let main = states.iter().find(|s| is_main(s.addr, &heaps, &data))?;
    if !main.unused() && !main.contiguous() {
        return None;
    }
    let mut heaps: Vec<(u64, u64)> = heaps.keys().map(|&heap| (heap, heap + HEAP_MAX)).collect();
    heaps.extend(brk_heap(maps).map(|heap| (heap.start, heap.end)));
    heaps.sort_unstable();
    // malloc's count of the blocks that it has mapped on their own.
    let count = par?.mapped as usize;
    let mut mapped = Vec::new();
    if count > 0 {
        let areas = without(&unwalked(maps, false), &heaps);
        along(w, &areas, |w, pos, end| {
            let block = mapped_block(w, pos, end)?;
            let after = block.region.1;
            mapped.push(block);
            Some(after)
        });
        if mapped.len() < count {
            let taken: Vec<(u64, u64)> = mapped.iter().map(|block| block.region).collect();
            mapped.extend(search_every_page(w, &without(&areas, &taken), count - mapped.len()));
        }
    }
    // Out of time, the search for the records gave its best guess, too.
    if mapped.len() < count || Instant::now() >= w.budget.steps_until {
        return None;
    }
    Some(Located { heaps, mapped, records: data })
}
