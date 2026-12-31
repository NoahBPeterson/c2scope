//! tsweep: every combination of a template's `{{a<|>b}}` alternatives compiled with the traced c2 and ranked by an
//! expression over its trace and its listing; `--search hill` changes one alternative at a time instead.
//! `c2scope tsweep ARGS..` is tools/tsweep.py's command line (its text says what the expressions know).

/// println! that does not end the program when the reader has gone.
macro_rules! say {
    ($($t:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stdout(), $($t)*);
    }};
}

mod ctx;
pub mod expr;
pub mod names;
mod pyrand;
pub mod spots;
mod sweep;

use c2core::Build;
use toolchain::error::{Notes, Result};
use toolchain::run::{Runners, TraceOutput, TraceRequest, Tracer};
use toolchain::workspace::Workspace;

/// How a variant is compiled. The default compiles as `c2trace.py` does; a caller that compiles another way (the
/// Python extension: c2ltcg.py's /LTCG build) gives its own.
pub trait Compiler: Sync {
    fn compile(&self, ws: &Workspace, req: TraceRequest, notes: &Notes) -> Result<TraceOutput> {
        Tracer::new(ws, Runners::default(), notes)?.run(&req)
    }
}

pub struct Traced;
impl Compiler for Traced {}

/// What every compile of a run shares.
pub struct Session {
    pub ws: Workspace,
    pub build: Build,
    pub x64: bool,
    pub func: String,
    pub asm_func: String,
    pub cl: Vec<String>,
}

pub use sweep::run;
