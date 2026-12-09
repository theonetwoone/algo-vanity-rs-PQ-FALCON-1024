mod engine;
pub mod gui;
mod pq;
mod tui;

pub use engine::{
    default_threads, pattern_errors, run_cli, spawn_search, split_ends, AddressMatch, GlobalState,
    Placement, SearchConfig, SearchPlacement, SearchSession,
};
