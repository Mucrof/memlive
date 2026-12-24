//! Reads what a place in a program's memory leads to (see
//! [`mlv_core::ripples`]), in a running program and in a core file. What is read
//! and what is left out is the same as for a search (see [`crate::search`]).

use std::sync::Mutex;
use std::time::Duration;

use mlv_core::ripples::{LiveBlocks, Progress, RippleReader, Ripples, spread};

use crate::search::{CoreContents, Held, Live, ProcessContents};

/// How long a reading waits for pages on the move, in all. What is not read of a
/// list hides all the nodes that come after it.
const PATIENCE: Duration = Duration::from_millis(200);

/// Held while a program's memory is read: one reading at a time keeps a
/// processor busy, however many viewers of `memlive serve` ask.
static READING: Mutex<()> = Mutex::new(());

impl RippleReader for ProcessContents {
    fn ripples(&self, blocks: &LiveBlocks, start: u64, end: u64, progress: &Progress) -> Result<Ripples, String> {
        let _one = READING.lock().unwrap_or_else(|e| e.into_inner());
        self.ended()?;
        let found = spread(&mut Live::of(self.pid(), PATIENCE)?, blocks, start, end, progress);
        // What was read by the pid is the program's if it has not ended.
        self.ended()?;
        found
    }
}

impl RippleReader for CoreContents {
    fn ripples(&self, blocks: &LiveBlocks, start: u64, end: u64, progress: &Progress) -> Result<Ripples, String> {
        spread(&mut Held(self.memory()), blocks, start, end, progress)
    }
}

#[cfg(test)]
mod tests {
    use mlv_core::pages::{PAGE_SIZE, PageFlags};
    use mlv_core::search::LeftOut;
    use mlv_testkit::corefile::{HEAP, Load, R, W, kernel, put, with_file};

    use super::*;
    use crate::corefile::CoreFile;
    use crate::pagemap::PageScanner;

    const PAGE: u64 = PAGE_SIZE;

    /// Each block's address with its step, and what was left out.
    fn found(reader: &dyn RippleReader, blocks: &[(u64, u64)]) -> (Vec<(u64, u32)>, LeftOut) {
        let (blocks, (start, end)) = (LiveBlocks::from(blocks.to_vec()), blocks[0]);
        let found = reader.ripples(&blocks, start, end, &Progress::default()).unwrap();
        (found.blocks.iter().map(|b| (b.start, b.step)).collect(), found.left_out)
    }

    /// In memory of the test's own: from page to page as far as they are in RAM.
    /// A page never touched stays so.
    #[test]
    fn a_running_program_s_pointers_are_followed_in_what_it_has_in_ram() {
        let size = 64 * PAGE as usize;
        let prot = libc::PROT_READ | libc::PROT_WRITE;
        // SAFETY: anonymous memory of the test's own, unmapped at its end.
        let at = unsafe {
            libc::mmap(std::ptr::null_mut(), size, prot, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0) as u64
        };
        let node = |page: u64| (at + page * PAGE + 64, at + page * PAGE + 96);
        // A small block, one of 40 pages, and one that was never touched.
        let blocks = [node(0), (at + 2 * PAGE, at + 42 * PAGE), node(50), node(60)];
        let write = |at: u64, word: u64| {
            // SAFETY: a word in the memory mapped above.
            unsafe { std::ptr::write_volatile(at as *mut u64, word) }
        };
        write(blocks[0].0 + 8, blocks[1].0 + 100);
        write(blocks[1].1 - 8, blocks[2].0);
        let reader = ProcessContents::new(std::process::id());
        let steps = [(blocks[0].0, 0), (blocks[1].0, 1), (blocks[2].0, 2)];
        assert_eq!(found(&reader, &blocks), (steps.to_vec(), LeftOut::default()));
        let mut runs = Vec::new();
        PageScanner::open(std::process::id()).unwrap().scan(at, at + size as u64, 0, &mut runs).unwrap();
        let in_ram = runs.iter().filter(|r| r.flags.has(PageFlags::PRESENT)).map(|r| (r.start, r.end));
        let touched = [at, at + 41 * PAGE].map(|page| (page, page + PAGE));
        assert_eq!(in_ram.collect::<Vec<_>>(), touched);
        // SAFETY: mapped above, and used no more.
        unsafe { libc::munmap(at as *mut _, size) };
    }

    /// In a core file as well, which says what it does not have.
    #[test]
    fn a_core_file_s_pointers_are_followed_in_what_it_holds() {
        let mut image = kernel(b"/no/such/prog");
        let mapped = HEAP + (1 << 40);
        let blocks = [(HEAP + 0x40, HEAP + 0x60), (HEAP + 0x100, HEAP + 0x140), (mapped, mapped + 2 * PAGE)];
        let i = image.loads.iter().position(|l| l.start == HEAP).unwrap();
        put(&mut image.loads[i].bytes, 0x48, &blocks[1].0.to_le_bytes());
        put(&mut image.loads[i].bytes, 0x100, &blocks[2].0.to_le_bytes());
        // The file has its first page only.
        let bytes = vec![0; PAGE as usize];
        image.loads.insert(i + 1, Load { start: mapped, len: 2 * PAGE, flags: R | W, bytes });
        with_file(&image.bytes(), |file| {
            let core = CoreFile::open(file).unwrap();
            let steps = [(blocks[0].0, 0), (blocks[1].0, 1), (blocks[2].0, 2)];
            let left_out = LeftOut { unknown: PAGE, ..LeftOut::default() };
            assert_eq!(found(&core.contents(), &blocks), (steps.to_vec(), left_out));
        });
    }
}
