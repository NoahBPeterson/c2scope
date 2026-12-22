//! tools/inlinefind.py in Rust (docs/c2/inlinefind.md): which small known functions are inlined in a function of an
//! original binary. `expr` the expressions of tools/judge.py, `slim` an analysed function, `flow` tools/codeflow.py
//! (machine code to values), `index` the functions of an image and their constants.
pub mod code;
pub mod dump;
pub mod expr;
pub mod flow;
pub mod image;
pub mod index;
pub mod slim;
pub mod sym;
