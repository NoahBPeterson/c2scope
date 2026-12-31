//! `c2scope ncol`: tools/c2ncol.py.
use crate::hooks::{Options, Plan};
use crate::parse::{functions, Reading};
use crate::record::{Export, Function};
use crate::{absent, il, report, Target};
use serde::Serialize;
use std::path::Path;
use toolchain::error::{Error, Notes};
use toolchain::names::split_cl;
use toolchain::run::{Runners, TraceRequest, Tracer};
use toolchain::workspace::Workspace;

const DOC: &str = include_str!("usage.txt");

/// A command line.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Args {
    pub src: String,
    /// None: every function (--export)
    pub func: Option<String>,
    pub raw: bool,
    pub options: Options,
    pub export: Option<String>,
    pub keep: Option<String>,
    pub cl: Vec<String>,
}

/// Why there is no result, and its exit status.
#[derive(Clone, Debug, PartialEq)]
pub enum Stop {
    /// --help: 0
    Help,
    /// 2
    Usage(String),
    /// 1
    Error(String),
}

impl Args {
    pub fn parse(argv: &[String]) -> Result<Args, Stop> {
        const VALUED: [&str; 3] = ["--func", "--export", "--keep"];
        const FLAGS: [&str; 6] = ["--raw", "--why", "--absent", "--il", "--cov", "--dpa"];
        let (own, cl) = split_cl(argv);
        let mut a = Args { cl: cl.to_vec(), ..Default::default() };
        let mut free = vec![];
        let mut it = own.iter();
        while let Some(x) = it.next() {
            if matches!(x.as_str(), "-h" | "--help") {
                return Err(Stop::Help);
            }
            if !x.starts_with('-') || x.len() < 2 {
                free.push(x.clone());
                continue;
            }
            let (name, given) = x.split_once('=').map_or((x.as_str(), None), |(n, v)| (n, Some(v.to_string())));
            // a unique start of a long option names it
            let all = || VALUED.iter().chain(&FLAGS).copied();
            let hits: Vec<&str> = all().filter(|o| name.len() > 2 && o.starts_with(name)).collect();
            let Some(o) = all().find(|o| *o == name).or(if let [o] = hits[..] { Some(o) } else { None }) else {
                return Err(Stop::Usage(if hits.is_empty() { format!("unrecognized arguments: {x}") } else { format!("ambiguous option: {x}") }));
            };
            let mut value = || given.clone().or_else(|| it.next().cloned()).ok_or_else(|| Stop::Usage(format!("argument {o}: expected one argument")));
            let on = match o {
                "--func" => { a.func = Some(value()?).filter(|f| !f.is_empty()); continue }
                "--export" => { a.export = Some(value()?).filter(|f| !f.is_empty()); continue }
                "--keep" => { a.keep = Some(value()?).filter(|f| !f.is_empty()); continue }
                "--raw" => &mut a.raw,
                "--why" => &mut a.options.why,
                "--absent" => &mut a.options.absent,
                "--il" => &mut a.options.il,
                "--cov" => &mut a.options.cov,
                _ => &mut a.options.dpa,
            };
            if given.is_some() {
                return Err(Stop::Usage(format!("argument {o}: ignored explicit argument")));
            }
            *on = true;
        }
        if free.len() != 1 {
            return Err(Stop::Usage(if free.is_empty() { "the following arguments are required: src".into() } else { format!("unrecognized arguments: {}", free[1..].join(" ")) }));
        }
        a.src = free.remove(0);
        a.options.export = a.export.is_some();
        if a.func.is_none() && a.export.is_none() {
            return Err(Stop::Error("c2ncol: --func is required (or --export)".into()));
        }
        Ok(a)
    }

    /// The compile to trace, and what its log's hooks are.
    pub fn plan(&self, t: &Target) -> Result<Plan, Stop> {
        Plan::of(t, self.options).map_err(Stop::Error)
    }
}

fn reading(a: &Args, p: &Plan) -> Reading {
    Reading { roles: p.roles.clone(), fn_flags: a.options.export && a.options.il }
}

/// The functions of a log with what --il and --absent add to an export.
fn exported(a: &Args, t: &Target, p: &Plan, log: &str) -> Result<(Vec<Function>, Vec<String>), String> {
    let (mut fns, notes) = functions(log, t, &reading(a, p)).map_err(|e| format!("c2ncol: {e}"))?;
    fns.retain(|f| !f.cands.is_empty());
    for f in &mut fns {
        if a.options.il {
            if t.modern().is_some() {
                f.il = il::register_names(&il::raw_words(&f.il, &t.build)?);
                f.il_pre = il::register_names(&il::raw_words(&f.il_pre, &t.build)?);
            }
            // the REGSET probe ran (x86 has none, and the readers take the missing list as empty)
            f.regsets.get_or_insert_with(Vec::new);
        }
        if a.options.absent {
            f.absent = Some(absent::absent(f, vol_flag(t)));
        }
    }
    Ok((fns, notes))
}

pub fn vol_flag(t: &Target) -> u32 {
    t.modern().map_or(0x100, |m| m.vol_flag)
}

/// What the log says, as the command prints it: (stdout, notes for stderr).
pub fn answer(a: &Args, t: &Target, p: &Plan, log: &str) -> Result<(String, Vec<String>), Stop> {
    if a.raw {
        return Ok((log.into(), vec![]));
    }
    if let Some(path) = &a.export {
        let (functions, notes) = exported(a, t, p, log).map_err(Stop::Error)?;
        let src = Path::new(&a.src).file_name().map_or(String::new(), |n| n.to_string_lossy().into_owned());
        let e = Export { c2: t.build.clone(), src, functions };
        let text = serde_json::to_string(&e).map_err(|x| Stop::Error(x.to_string()))?;
        std::fs::write(path, text).map_err(|x| Stop::Error(format!("{path}: {x}")))?;
        let n: usize = e.functions.iter().map(|f| f.cands.len()).sum();
        return Ok((format!("{} functions, {n} candidates -> {path}\n", e.functions.len()), notes));
    }
    let (fns, notes) = functions(log, t, &reading(a, p)).map_err(|e| Stop::Error(format!("c2ncol: {e}")))?;
    // the first run, unless it allocated nothing (a wrapper of the wanted function)
    let f = fns.first().filter(|f| !f.cands.is_empty()).or(fns.last()).filter(|f| !f.cands.is_empty());
    let f = f.ok_or_else(|| Stop::Error(format!("c2ncol: no NColor events for {} (wrong --func, or the function was not optimized)",
        a.func.as_deref().unwrap_or("None"))))?;
    let gone = if a.options.absent { absent::absent(f, vol_flag(t)) } else { vec![] };
    Ok((report::report(&f.cands, &f.given, f.state.as_ref(), &gone, t.is_x86()), notes))
}

fn traced(ws: &mut Workspace, argv: &[String], notes: &Notes) -> Result<(i32, String), (Stop, i32)> {
    let one = |s: Stop| (s, 1);
    let mut a = Args::parse(argv).map_err(one)?;
    if a.cl.is_empty() {
        a.cl.push("/O2".into());
    }
    let t = Target::load(Path::new(&ws.root), ws.env.get("C2_BUILD").unwrap_or("")).map_err(|e| one(Stop::Error(e)))?;
    let p = a.plan(&t).map_err(one)?;
    for (k, v) in &p.env {
        if ws.env.get(k).is_none() {
            ws.env.set(k, v.clone());
        }
    }
    let func = match (&a.func, &a.export) {
        (Some(f), _) => toolchain::config::FuncFilter::Named(f.clone()),
        (None, Some(_)) => toolchain::config::FuncFilter::All,
        (None, None) => toolchain::config::FuncFilter::Default,
    };
    let req = TraceRequest { src: a.src.clone(), hooks: p.hooks.clone(), cl: a.cl.clone(), keep: a.keep.clone(), func, ..Default::default() };
    let failed = |e: Error| {
        let said = match &e {
            Error::DiskFull(_) | Error::Truncated(_) => String::new(), // (said through the notes)
            Error::NoLog { output, why } => format!("{output}{why}"),
            _ => e.to_string(),
        };
        (Stop::Error(said), e.exit_code())
    };
    let r = Tracer::new(ws, Runners::default(), notes).and_then(|t| t.run(&req)).map_err(failed)?;
    if let Some(d) = &r.kept {
        notes.out(format!("# kept {d}"));
    }
    if r.status != 0 {
        return Ok((r.status, r.output));
    }
    let (out, said) = answer(&a, &t, &p, &r.log).map_err(one)?;
    said.into_iter().for_each(|s| notes.err(s));
    Ok((0, out))
}

fn emit(text: &str) {
    use std::io::Write;
    let mut o = std::io::stdout();
    if o.write_all(text.as_bytes()).and_then(|_| o.flush()).is_err_and(|e| e.kind() == std::io::ErrorKind::BrokenPipe) {
        std::process::exit(141);
    }
}

/// `c2scope ncol ARG..`: its exit status.
pub fn run(mut argv: Vec<String>) -> i32 {
    let mut ws = match Workspace::here() {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    toolchain::cli::common_args(&mut ws, &mut argv);
    let notes = Notes::default();
    let r = traced(&mut ws, &argv, &notes);
    notes.print();
    match r {
        Ok((rc, out)) => {
            emit(&out);
            rc
        }
        Err((stop, rc)) => ended(&stop).map_or(rc, |(rc, said)| { emit(&said); rc }),
    }
}

/// Says why there is no result; the status of the ends that have their own, with what goes to stdout.
fn ended(s: &Stop) -> Option<(i32, String)> {
    match s {
        Stop::Help => Some((0, DOC.into())),
        Stop::Usage(e) => {
            eprintln!("{DOC}\nc2ncol.py: error: {e}");
            Some((2, String::new()))
        }
        Stop::Error(e) => {
            if !e.is_empty() {
                eprintln!("{e}");
            }
            None
        }
    }
}

/// How a command ended, for a caller that compiled itself (tools/c2ltcg.py).
#[derive(Serialize)]
pub struct Ended {
    pub status: i32,
    pub stdout: String,
    pub stderr: String,
}

impl Ended {
    pub fn of(r: Result<(String, Vec<String>), Stop>) -> Ended {
        match r {
            Ok((stdout, notes)) => Ended { status: 0, stdout, stderr: notes.iter().map(|n| format!("{n}\n")).collect() },
            Err(Stop::Help) => Ended { status: 0, stdout: DOC.into(), stderr: String::new() },
            Err(Stop::Usage(e)) => Ended { status: 2, stdout: String::new(), stderr: format!("c2ncol.py: error: {e}\n") },
            Err(Stop::Error(e)) => Ended { status: 1, stdout: String::new(), stderr: format!("{e}\n") },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_lines() {
        let p = |s: &str| Args::parse(&s.split_whitespace().map(String::from).collect::<Vec<_>>());
        let a = p("f.c --func=f --wh -- /O1 --func").unwrap();
        assert_eq!((a.func.as_deref(), a.options.why, a.cl.len()), (Some("f"), true, 2));
        assert!(matches!(p("f.c"), Err(Stop::Error(_))));
        assert!(matches!(p("--func f"), Err(Stop::Usage(_))));
        assert!(matches!(p("f.c --nope"), Err(Stop::Usage(_))));
        assert_eq!(p("-h"), Err(Stop::Help));
        assert_eq!(p("f.c --export o.json --il").unwrap().options, Options { export: true, il: true, ..Default::default() });
    }

    #[test]
    fn roles_of_a_plan() {
        let t = crate::build::tests::target("17.00");
        let a = Args { func: Some("f".into()), ..Default::default() };
        assert_eq!(a.plan(&t).unwrap().roles.last(), Some(&crate::hooks::Role::Rewrite));
    }
}
