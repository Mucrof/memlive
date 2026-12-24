//! Core of memlive: the event schema, the memory model built from events,
//! snapshot diffing and the grid layout math.
//!
//! This crate deliberately has no operating-system dependencies, so that the
//! model and the replay of recordings work on any platform. Everything
//! Linux-specific lives in `mlv-proc`.

pub mod arena;
pub mod cells;
pub mod children;
pub mod chunks;
pub mod computer;
pub mod contents;
pub mod event;
pub mod fault;
pub mod filter;
pub mod focus;
pub mod heap;
pub mod layout;
pub mod leaks;
pub mod ledger;
pub mod memory;
pub mod model;
pub mod names;
pub mod packed;
pub mod pages;
pub mod pointers;
mod pools;
pub mod python;
pub mod ram;
pub mod reconcile;
pub mod ripples;
pub mod search;
pub mod sequencer;
pub mod site;
pub mod stacks;
pub mod stored;
pub mod symbols;
pub mod text;
pub mod units;
pub mod vma;
pub mod walk;

pub use children::ChildProcess;
pub use event::{
    AccessRound, Body, Counters, Event, ExitInfo, MARK_NOT_SET, MAX_BATCH, Message, NOTHING_MORE, PIPELINE_DEPTH,
    PendingCall, PendingChange, Source, VmaSnapshot, VmaUsage, pipeline,
};
pub use ledger::{Collector, Gap, Layer, Layers, Ledger, Loss};
pub use model::Model;
pub use stacks::{FrameName, SourceLine};
pub use vma::{Perms, Vma, VmaKind};
