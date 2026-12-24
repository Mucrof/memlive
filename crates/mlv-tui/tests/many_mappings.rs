//! How much work a frame is for a program with a great many mappings.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use mlv_core::vma::classify;
use mlv_core::{Body, Event, Message, Perms, Source, Vma};
use mlv_tui::app::Tab;
use mlv_tui::{App, TargetSummary, ui};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::crossterm::event::{KeyCode, KeyEvent};

thread_local! {
    /// How often this thread has allocated memory.
    static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
}

/// The system's allocator, and a count of its calls.
struct Counting;

// SAFETY: every call goes to the system's allocator as it is.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.set(ALLOCATIONS.get() + 1);
        // SAFETY: the caller has promised what the system's allocator asks for.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        // SAFETY: `alloc` got `block` from the system's allocator, for the same `layout`.
        unsafe { System.dealloc(block, layout) }
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

/// The texts of a row are made only if it is on the screen. So a frame allocates about as
/// often for a hundred times as many mappings, at the start of the list and at its end.
#[test]
fn the_mappings_tab_makes_only_the_rows_on_the_screen() {
    let perms = Perms::parse("r--s").unwrap();
    let mapping = |i: u64| {
        let start = 0x7f00_0000_0000 + i * 0x1000;
        let name = Some(format!("/srv/data/part-{i}").into());
        let kind = classify(perms, 0, name.as_deref());
        let vma = Vma { start, end: start + 0x1000, perms, offset: 0, dev: (0, 0), inode: 1, name, kind };
        Event::new(1, Source::ProcPoll, Body::map(vma))
    };
    let allocations = |mappings: u64, key: KeyCode| {
        let mut app = App::new(TargetSummary::default());
        app.ingest(Message::Events((0..mappings).map(mapping).collect()));
        app.tab = Tab::Mappings;
        let mut terminal = Terminal::new(TestBackend::new(120, 40)).unwrap();
        terminal.draw(|f| ui::draw(f, &mut app)).unwrap();
        app.handle_key(KeyEvent::from(key));
        terminal.draw(|f| ui::draw(f, &mut app)).unwrap();
        let before = ALLOCATIONS.get();
        terminal.draw(|f| ui::draw(f, &mut app)).unwrap();
        ALLOCATIONS.get() - before
    };
    for key in [KeyCode::Home, KeyCode::End] {
        let (few, many) = (allocations(100, key), allocations(10_000, key));
        assert!(many < few + 200, "{few} allocations for 100 mappings, {many} for 10 000");
    }
}
