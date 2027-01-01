//! tools/c2force.py's x86 run (docs/c2/c2force.md): compile a function with c2's choices forced, say what became of each
//! directive, compare the code with the original's and give the verdict; with `--derive`, find the directives first (derive/).
//! The analyses are crates/c2force's.

pub mod after;
pub mod derive;
pub mod frames;
pub mod job;
pub mod names;
pub mod options;
pub mod record;
pub mod report;
pub mod review;
pub mod rounds;
pub mod run;
pub mod score;
pub mod set;
#[cfg(test)]
mod tests;

/// `c2scope c2force run ARGS`: the exit status.
pub fn main(args: Vec<String>) -> i32 {
    let a = match options::parse(&args) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("c2force.py: {e}");
            return 2;
        }
    };
    match toolchain::workspace::Workspace::here() {
        Ok(mut ws) => {
            if a.ltcg {
                ws.env.set("C2TRACE_LTCG", "1");
            }
            if let Some(c) = &a.ltcg_conv {
                ws.env.set("C2TRACE_LTCG_CONV", c.clone());
            }
            rounds::drive(&ws, &a).unwrap_or_else(|| run::main(ws, &a))
        }
        Err(e) => {
            eprintln!("c2force: {e}");
            1
        }
    }
}
