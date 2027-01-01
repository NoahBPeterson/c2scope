//! What Python asks of this crate in its own process (crates/pyext: `c2scope_py.ncol_call(request, log)`): one JSON call in, one
//! JSON answer out. tools/c2ncol.py is the only caller; the command itself is the binary's (cli.rs).
use crate::cli::{answer, vol_flag, Args, Ended};
use crate::hooks::{numbered, x64, Plan};
use crate::parse::{functions, Reading};
use crate::record::{Candidate, Function, RegNum, State};
use crate::{absent, build, il, report, Target};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Deserialize)]
struct Request {
    /// the build's name and the repository its table is in
    build: String,
    root: String,
    #[serde(flatten)]
    call: Call,
}

#[derive(Deserialize)]
#[serde(tag = "call", rename_all = "snake_case")]
enum Call {
    /// the hook texts and sizes, for a tool that makes its own list of them
    Layout,
    Constants,
    /// a log's NColor runs; the hooks numbered as `Layout` says, those from `absent0` on --absent's, `prio_kind` the priority one
    Parse { fn_flags: bool, absent0: Option<usize>, prio_kind: Option<usize> },
    Report { cands: Vec<Candidate>, given: Vec<String>, state: Option<State>, absent: Option<Vec<absent::Absent>> },
    Absent { function: Box<Function> },
    /// what to trace for this command line
    Plan { argv: Vec<String> },
    /// what the command says to that trace's log
    Answer { argv: Vec<String> },
    /// a build's IL dump lines in 17.00's layout
    RawIl { lines: Vec<String> },
    RegisterNames { lines: Vec<String> },
}

#[derive(Serialize)]
struct Layout {
    hooks: Vec<String>,
    why_specs: Vec<String>,
    state_export_specs: Vec<String>,
    curfunc: String,
    avail_regs: Vec<RegNum>,
    prefwin_regs: Vec<RegNum>,
}

/// 17.00 x64's probes, and how many blocks and tuples a state event reads.
#[derive(Serialize)]
struct Constants {
    before: &'static str,
    regset: &'static str,
    perfunc: &'static str,
    nblk: usize,
    ntup: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum Planned {
    Trace { src: String, func: Option<String>, keep: Option<String>, cl: Vec<String>, hooks: Vec<String>, env: Vec<(&'static str, String)> },
    Ended(Ended),
}

fn json<T: Serialize>(x: &T) -> Result<String, String> {
    serde_json::to_string(x).map_err(|e| e.to_string())
}

pub fn call(request: &str, log: &str) -> Result<String, String> {
    let r: Request = serde_json::from_str(request).map_err(|e| format!("ncol call: {e}"))?;
    let build_name = c2core::build_name(&r.build);
    let target = || Target::load(Path::new(&r.root), &r.build);
    let planned = |argv: &[String]| {
        let t = target().map_err(crate::cli::Stop::Error)?;
        let a = Args::parse(argv)?;
        let p = a.plan(&t)?;
        Ok((t, a, p))
    };
    match r.call {
        Call::Layout => {
            let t = target()?;
            json(&Layout {
                hooks: t.probes.ncol.clone(),
                why_specs: t.why_specs(),
                state_export_specs: t.state_export_specs(),
                curfunc: t.curfunc.clone(),
                avail_regs: t.avail_regs(),
                prefwin_regs: t.prefwin_regs(),
            })
        }
        Call::Constants => json(&Constants { before: x64::BEFORE, regset: x64::REGSET, perfunc: x64::PERFUNC, nblk: build::NBLK, ntup: build::NTUP }),
        Call::Parse { fn_flags, absent0, prio_kind } => {
            json(&functions(log, &target()?, &Reading { roles: numbered(absent0, prio_kind), fn_flags }).map_err(|e| e.to_string())?)
        }
        Call::Report { cands, given, state, absent } => {
            let x86 = Target::load(Path::new(&r.root), &r.build).is_ok_and(|t| t.is_x86());
            json(&report::report(&cands, &given, state.as_ref(), &absent.unwrap_or_default(), x86))
        }
        Call::Absent { function } => json(&absent::absent(&function, vol_flag(&target()?))),
        Call::Plan { argv } => json(&match planned(&argv) {
            Ok((_, a, Plan { hooks, env, .. })) => Planned::Trace { src: a.src, func: a.func, keep: a.keep, cl: a.cl, hooks, env },
            Err(s) => Planned::Ended(Ended::of(Err(s))),
        }),
        Call::Answer { argv } => json(&Ended::of(planned(&argv).and_then(|(t, a, p)| answer(&a, &t, &p, log)))),
        Call::RawIl { lines } => json(&il::raw_words(&lines, &build_name)?),
        Call::RegisterNames { lines } => json(&il::register_names(&lines)),
    }
}
