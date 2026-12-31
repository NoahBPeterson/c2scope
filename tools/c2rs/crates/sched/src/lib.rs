//! sched: c2's list scheduler as the tools see it (docs/c2/sched.md, sched17.md): c2sched.py, c2sched_x64.py,
//! schedwant.py and schedil.py.
//!
//!   c2scope c2sched ARGS      = c2sched.py ARGS       the traced regions, --verify
//!   c2scope c2sched64 ARGS    = c2sched_x64.py ARGS   the x64 report, --check, --predict, --export, diff
//!   c2scope schedwant ARGS    = schedwant.py ARGS     which DAG changes give the original's order
//!   c2scope schedil ARGS      = schedil.py ARGS       which IL order gives it (x64)
//!
//! The issue models: models.rs (P6, the 13.00.9044 Pentium model, the Xbox 360 Xenon model; the P6 pick is proved
//! against c2 by tools/regsm/schedpick.py), replay.rs (the same models driven by an edited DAG), x64/sim.rs (K8, Atom).

pub mod build;
pub mod cli;
pub mod ilorder;
pub mod matching;
pub mod models;
pub mod ppc;
pub mod region64;
pub mod replay;
pub mod want;
pub mod x64;
pub mod x86log;
