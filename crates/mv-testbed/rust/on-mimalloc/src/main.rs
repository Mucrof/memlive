//! The allocating program of `allocs.rs` on the `mimalloc` crate.

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[path = "../../allocs.rs"]
mod allocs;

fn main() {
    allocs::main();
}
