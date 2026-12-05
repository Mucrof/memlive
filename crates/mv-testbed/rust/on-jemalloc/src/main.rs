//! The allocating program of `allocs.rs` on the `tikv-jemallocator` crate.

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[path = "../../allocs.rs"]
mod allocs;

fn main() {
    allocs::main();
}
