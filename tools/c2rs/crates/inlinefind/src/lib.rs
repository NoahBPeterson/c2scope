//! tools/inlinefind.py in Rust (docs/c2/inlinefind.md): which small known functions are inlined in a function of an
//! original binary. `expr` the expressions of tools/judge.py, `slim` an analysed function, `flow` tools/codeflow.py
//! (machine code to values), `index` the functions of an image and their constants.
pub mod candidates;
pub mod dump;
pub mod expr;
pub mod index;
pub mod pattern;
pub mod replay;
pub mod search;
pub mod slim;
pub mod sym;
