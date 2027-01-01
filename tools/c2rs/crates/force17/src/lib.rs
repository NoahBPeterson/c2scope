//! c2force on cl 17.00 (Visual C++ 2012), both compilers: directives of every kind in one forced compile
//! (docs/c2/c2force.md "cl 17.00"), and the proof that a function differs from an original by its block order,
//! and the registers an original asks for (`derive`).
//!
//!   c2scope force17 SRC --func F --force KIND:ARGS .. -- FLAGS     tools/c2force.py's run on cl 17.00 (cli.rs)
//!
//! `Compiler::compile` and `Compiler::many` compile (many files in few cl processes), `Said` reads what c2 answered,
//! `functions` the code of an object, `names::names` and `numbers::numbers` what a directive can address.

pub mod api;
pub mod cli;
pub mod compile;
pub mod derive;
mod difflib;
pub mod events;
pub mod hookchk;
pub mod line;
pub mod names;
pub mod numbers;
pub mod object;
pub mod prove;
mod run;
mod stop;

pub use compile::{Compiled, Compiler, Job, BATCH_MAX};
pub use events::{Said, Status};
pub use line::Line;
pub use object::functions;
pub use stop::{Result, Stop};
