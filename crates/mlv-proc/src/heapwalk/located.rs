//! Where malloc has the program's blocks, told without going through them.
//!
//! A scan that walks the heap in a copy has to copy all of it. Beside it, a program can
//! have far more memory that is not malloc's, and that needs no copy. malloc's records
//! tell where the heaps of its arenas are. The blocks that it mapped on their own are
//! looked for where a walk looks for them first: along each anonymous mapping, one
//! after the other. malloc counts them, and so it is known whether any is missing.

use std::time::Instant;

use mlv_core::vma::Vma;

use crate::heapwalk::arenas::{Arenas, brk_heap, heap_records, is_main, writable_data};
use crate::heapwalk::mapped::{along, mapped_block};
use crate::heapwalk::memory::Window;
use crate::heapwalk::{Budget, Glibc, HEAP_MAX, Locked, choose, steps, unwalked, without};

/// The memory that holds every block that glibc's malloc has in process `pid`, and what
/// malloc knows of them: `[start, end)`, in address order, apart. The program's threads
/// stand still, and it has the mappings `maps`. `None` if that cannot be told by
/// `deadline`.
pub(crate) fn heap_lies_in(pid: u32, maps: &[Vma], glibc: &Glibc, deadline: Instant) -> Option<Vec<(u64, u64)>> {
    let mem = crate::ProcessMemory::new(pid);
    locate(&mut Window::new(&mem, Budget::new(deadline, steps(maps))), maps, glibc)
}

/// [`heap_lies_in`], read through `w`.
pub(super) fn locate(w: &mut Window, maps: &[Vma], glibc: &Glibc) -> Option<Vec<(u64, u64)>> {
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
    let mut out: Vec<(u64, u64)> = heaps.keys().map(|&heap| (heap, heap + HEAP_MAX)).collect();
    out.extend(brk_heap(maps).map(|heap| (heap.start, heap.end)));
    out.sort_unstable();
    // malloc's count of the blocks that it has mapped on their own.
    let count = par?.mapped as usize;
    let mut mapped = Vec::new();
    if count > 0 {
        along(w, &without(&unwalked(maps, false), &out), |w, pos, end| {
            let block = mapped_block(w, pos, end)?;
            mapped.push(block.region);
            Some(block.region.1)
        });
    }
    // Out of time, the search for the records gave its best guess, too.
    if mapped.len() < count || Instant::now() >= w.budget.steps_until {
        return None;
    }
    out.extend(mapped);
    out.extend(data);
    out.sort_unstable();
    out.dedup_by(|next, last| {
        let touches = next.0 <= last.1;
        if touches {
            last.1 = last.1.max(next.1);
        }
        touches
    });
    Some(out)
}
