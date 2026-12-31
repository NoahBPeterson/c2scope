//! The register allocator NColor of cl 17.00 (x64 and x86), 19.29 and 19.38, traced: which register every candidate got,
//! in which order, and why. tools/c2ncol.py starts it as `c2scope ncol`; docs/c2/ncolor.md.
//!
//! `build::Target` is what a build's table says about its NColor, `hooks::Plan` the hooks of one trace with the role of
//! each, `parse::functions` a log's records (`record::Function`), `report::report` the text.

pub mod absent;
pub mod api;
pub mod build;
pub mod cli;
pub mod hooks;
pub mod il;
pub mod parse;
pub mod record;
pub mod report;

pub use build::Target;
pub use hooks::{Options, Plan, Role};
pub use parse::functions;
pub use record::{Candidate, Export, Function, State};
