//! slots: the stack-slot tools, tools/c2slots.py (`c2trace.py slots`, what, search, orig, ebpadj) and tools/slotwant.py
//! (docs/c2/slots.md, slotwant.md; tools/c2rs/README.md).
//!
//! - `types`: the snapshot's records; `build`: what a compile hooks, per build; `parse`: the trace log -> snapshot;
//! - `model`: the packer replay and the what-if edits; `ebpadj`: the EBP adjustment;
//! - `listing`: our /FAsc listing; `orig`: the original's frame walk and the map onto our elements;
//! - `report`: the reports; `compile`: a traced compile (crates/toolchain); `cli`: the commands;
//! - `want`: slotwant; `api`: the questions the Python tools ask through the extension module.

pub mod api;
pub mod args;
pub mod build;
pub mod cli;
pub mod compile;
pub mod ebpadj;
pub mod listing;
pub mod model;
pub mod orig;
pub mod parse;
pub mod report;
pub mod types;
pub mod want;
