//! What `B`, `p`, `w` and `X` act on: the memory under the cursor of the map
//! or of the hex view, and in a list the memory that the selected row stands
//! for, never a cell of the map that is out of sight.

use mlv_core::heap::StackId;
use mlv_core::units::counted;

use crate::app::{App, BiographyView, HEX_ROW_BYTES, Tab};
use crate::heapview::{self, SitesLine, short_name};
use crate::lists::List;

impl App {
    /// The addresses `[start, end)` that `key` acts on. Where there are none, the
    /// status line says why.
    pub(super) fn place_for(&mut self, key: char) -> Option<(u64, u64)> {
        let why = match self.place(key) {
            Ok(place) => return Some(place),
            Err(why) => why,
        };
        self.set_status(why);
        None
    }

    /// Whether these keys would act on memory of `[start, end)`.
    pub(crate) fn is_at(&self, start: u64, end: u64) -> bool {
        self.place('p').is_ok_and(|(s, e)| s < end && start < e)
    }

    /// Has the tab shown stand at `[start, end)`, so that these keys act on it.
    pub(crate) fn go_to_place(&mut self, start: u64, end: u64) {
        self.stepping(|app| match app.tab {
            Tab::Mappings => {
                let row = app.sorted_mappings().iter().position(|v| v.start < end && start < v.end);
                if let Some(row) = row {
                    app.choose_row(List::Mappings, row);
                }
            }
            Tab::Events => app.open_biography_of(start, end),
            _ => app.jump_to(start),
        })
    }

    pub(super) fn place(&self, key: char) -> Result<(u64, u64), String> {
        match self.tab {
            Tab::Map => match &self.hex {
                Some(hex) => Ok(self.block_at(hex.cursor)),
                None => {
                    self.selected_range().or_else(|| self.cursor_cell()).ok_or_else(|| "nothing is mapped yet".into())
                }
            },
            Tab::Mappings => self.selected_mapping().map(|v| (v.start, v.end)).ok_or_else(|| self.why_nothing().into()),
            Tab::Sites => self.block_of_site(key),
            Tab::Threads => self.stack_of_thread(),
            Tab::Heap => self.selected_arena().map_or_else(|| Err(self.why_nothing().into()), |at| self.mapping_at(at)),
            Tab::Events => match (&self.findings, &self.biography) {
                (Some(view), _) => match (view.kept_row().and_then(|row| row.place()), view.selected_address()) {
                    (Some(place), _) => Ok(place),
                    (None, Some(at)) => Ok(self.block_at(at)),
                    (None, None) => Err("there is no address in this row".into()),
                },
                (None, Some(BiographyView { start, end, .. })) => Ok((*start, *end)),
                (None, None) => self.events.filter.range_with(self.cursor_cell()).ok_or_else(|| {
                    format!("{key} needs a range of addresses. First add a range, or `cell`, to the filter (f)")
                }),
            },
            Tab::Help => Err(self.does_nothing(key)),
        }
    }

    /// The live block at `at`, or the 16 bytes that a line of the hex view shows
    /// it in.
    fn block_at(&self, at: u64) -> (u64, u64) {
        match self.view().heap().at(at) {
            Some((start, al)) => (start, start + al.size.max(1)),
            None => (at & !(HEX_ROW_BYTES - 1), (at & !(HEX_ROW_BYTES - 1)) + HEX_ROW_BYTES),
        }
    }

    fn mapping_at(&self, at: u64) -> Result<(u64, u64), String> {
        let vma = self.view().vma_at(at);
        vma.map(|v| (v.start, v.end)).ok_or_else(|| format!("nothing is {} at {at:#x}", self.mapped()))
    }

    /// The block of the site or call path selected, if it has only one.
    fn block_of_site(&self, key: char) -> Result<(u64, u64), String> {
        let line = self.selected_site().ok_or_else(|| self.why_nothing())?;
        let heap = self.view().heap();
        let (name, stacks) = match &line {
            SitesLine::Site(row) if row.stacks == 0 => {
                return Err("memlive counts all blocks of a pool together, so it does not know where they are".into());
            }
            SitesLine::Site(row) => (&row.name, self.stacks_of_site(&row.name)),
            SitesLine::Path { site, path, .. } => (site, path.stacks.clone()),
        };
        let mut blocks = heap.allocations().filter(|(_, al)| stacks.binary_search(&al.stack).is_ok());
        let first = blocks.next().map(|(start, al)| (start, start + al.size.max(1)));
        match (first, blocks.count() as u64) {
            (Some(block), 0) => Ok(block),
            (Some(_), more) => Err(format!(
                "{} has {}. Press Enter to go to the largest one on the map, then {key}",
                short_name(name),
                counted(more + 1, "block")
            )),
            (None, _) => Err(format!("{} has no live blocks", short_name(name))),
        }
    }

    /// The call stacks that are one site in the list, in order.
    pub(super) fn stacks_of_site(&self, name: &str) -> Vec<StackId> {
        let heap = self.view().heap();
        let mut stacks: Vec<StackId> = heap.sites().keys().copied().collect();
        stacks.retain(|&stack| heapview::site_name(heap, stack) == name);
        stacks.sort_unstable();
        stacks
    }

    /// The largest live block with one of these call stacks, which are in order: its
    /// address and its size. Of equals, the first.
    pub(super) fn largest_block_of(&self, stacks: &[StackId]) -> Option<(u64, u64)> {
        let blocks = self.view().heap().allocations().filter(|(_, al)| stacks.binary_search(&al.stack).is_ok());
        blocks.map(|(at, al)| (at, al.size)).reduce(|largest, b| if b.1 > largest.1 { b } else { largest })
    }

    /// The mapping of the selected thread's stack.
    fn stack_of_thread(&self) -> Result<(u64, u64), String> {
        if let Some(core) = &self.core {
            let sp = core.threads.get(self.threads.selected).map(|t| t.sp).ok_or_else(|| self.why_nothing())?;
            return self.mapping_at(sp);
        }
        let t = self.selected_thread().ok_or_else(|| self.why_nothing())?;
        let main = || self.view().vmas().find(|v| v.name.as_deref() == Some("[stack]")).map(|v| (v.start, v.end));
        t.stack
            .or_else(|| (t.tid == self.target.pid).then(main).flatten())
            .ok_or_else(|| "memlive does not know the stack of this thread (this needs eBPF)".into())
    }

    /// Where the arena selected in the Heap tab starts.
    pub(super) fn selected_arena(&self) -> Option<u64> {
        let arenas = self.arenas();
        let mut rows = arenas.rows.iter();
        let arena = match self.heap.chosen.thing(self.heap.selected) {
            Some(id) => rows.find(|arena| arena.id == *id),
            None => rows.nth(self.heap.selected.min(arenas.rows.len().checked_sub(1)?)),
        };
        arena.map(|arena| arena.start)
    }
}
