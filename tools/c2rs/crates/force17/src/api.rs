//! What Python asks of this crate in its own process (crates/pyext: `c2scope_py.force17_call(request)`): one JSON call in, one
//! JSON answer out. Its callers: tools/c2force17.py (for c2force.py, ncolsteps.py, derive_prio.py, pgolayout_trace.py) and
//! tools/prove_layout.py's host.
use crate::cli::{command, file_lines, wanted, Ended};
use crate::compile::{check_supported, BatchLog, Compiler, Job};
use crate::events::{rows, summary, Row, Said};
use crate::hookchk;
use crate::line::Line;
use crate::names::expand_sswaps;
use crate::object::{functions, sweep, Relocs, Rows};
use crate::stop::{Result, Stop};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::time::Duration;
use toolchain::{Error, Note, Notes, workspace::Workspace};

#[derive(Deserialize)]
struct Request {
    /// the repository
    root: String,
    call: Call,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Call {
    /// a run of c2force.py's on cl 17.00
    Main { argv: Vec<String> },
    /// is that run for this driver?
    Wanted { argv: Vec<String> },
    Compile { src: String, cl: Vec<String>, keep: String, lines: Vec<String> },
    CompileMany { jobs: Vec<(String, Vec<String>, String)>, cl: Vec<String>, procs: usize, batch: usize, timeout: Option<f64> },
    Functions { obj: String },
    Sweep { x64: bool, code: String, val: i64, symbols: BTreeMap<i64, String>, table: BTreeMap<i64, Option<i64>>, org: i64 },
    /// the lines of a run against its log: statuses, the closing lines of a report, the lists' rows
    Said { lines: Vec<String>, log: String },
    ExpandSswaps { lines: Vec<String>, src: String, cl: Vec<String>, keep: String, func: String },
    /// a link that runs under the tracing DLL: its configuration and environment
    PrepareLink { lines: Vec<String>, keep: String },
    /// a `forced` marker's parts as lines (prove_layout.py)
    GivenLines { repo: String, func: String, extra: Vec<String> },
    /// --force KIND:ARGS as a line
    LineOf { text: String, func: String },
    CheckSupported { log: String, lines: Vec<String> },
    FileLines { path: String },
    BatchLog { text: String },
    /// an x86 listing's instructions as metrics::x64 compares them
    WideRows { lines: Vec<String> },
    Hookchk,
}

#[derive(Serialize)]
#[serde(untagged)]
enum Value {
    Ended(Box<Ended>),
    Bool(bool),
    Compiled { log: String, obj: String },
    Many(Vec<(String, Option<String>)>),
    Functions(Vec<(String, Rows)>),
    Rows(Rows),
    Text(String),
    Texts(Vec<String>),
    Said { rows: Vec<Row>, summary: Vec<String>, lists: Vec<String> },
    Link { env: BTreeMap<&'static str, String>, link: String },
    Batch { done: BTreeMap<usize, String>, bad: Vec<usize>, seen: Vec<usize>, at: Option<usize> },
    Nothing(()),
}

/// Why a call has no value.
#[derive(Serialize)]
struct Failed {
    status: i32,
    why: String,
    /// a call that cannot be made (ValueError)
    misuse: bool,
    /// what cl printed
    output: Option<String>,
    compile_failed: bool,
}

#[derive(Serialize)]
struct Answer {
    value: Option<Value>,
    failed: Option<Failed>,
    /// lines for the user: (stderr?, text)
    said: Vec<(bool, String)>,
    compiles: usize,
    cached: usize,
}

fn read(lines: &[String]) -> Vec<Line> {
    lines.iter().map(|t| Line::read(t)).collect()
}

pub(crate) fn bytes(hex: &str) -> std::result::Result<Vec<u8>, String> {
    (0..hex.len() / 2).map(|k| hex.get(2 * k..2 * k + 2).and_then(|h| u8::from_str_radix(h, 16).ok()).ok_or("bad hex".to_string())).collect()
}

fn answer(ws: &Workspace, c: &Compiler, notes: &Notes, call: Call) -> Result<Value> {
    Ok(match call {
        Call::Main { argv } => {
            let e = command(ws, &argv, notes);
            c.compiles.fetch_add(e.compiles, Ordering::Relaxed);
            c.cached.fetch_add(e.cached, Ordering::Relaxed);
            Value::Ended(Box::new(e))
        }
        Call::Wanted { argv } => Value::Bool(wanted(&argv, ws.build()?.arch())?),
        Call::Compile { src, cl, keep, lines } => {
            let r = c.compile(&src, &cl, &keep, &read(&lines))?;
            Value::Compiled { log: r.log, obj: r.obj }
        }
        Call::CompileMany { jobs, cl, procs, batch, timeout } => {
            let jobs = jobs.into_iter().map(|(src, lines, keep)| Job { src, lines: read(&lines), keep }).collect();
            let limit = timeout.filter(|t| t.is_finite() && *t >= 0.0).map(Duration::from_secs_f64);
            Value::Many(c.many(jobs, &cl, procs, batch, limit)?.into_iter().map(|r| r.map_or_else(|why| (why, None), |d| (d.log, Some(d.obj)))).collect())
        }
        Call::Functions { obj } => Value::Functions(functions(&obj)?),
        Call::Sweep { x64, code, val, symbols, table, org } => Value::Rows(sweep(x64, &bytes(&code)?, val, &Relocs { symbol: symbols, table }, org)),
        Call::Said { lines, log } => {
            let (lines, said) = (read(&lines), Said::read(&log));
            let r = rows(&lines, &said);
            Value::Said { summary: summary(&r, &said, &lines), rows: r, lists: said.rows }
        }
        Call::ExpandSswaps { lines, src, cl, keep, func } => {
            let l = expand_sswaps(&read(&lines), &func, &mut |ls| Ok(c.compile(&src, &cl, &keep, ls)?.log))?;
            Value::Texts(l.into_iter().map(|l| l.text).collect())
        }
        Call::PrepareLink { lines, keep } => {
            let l = c.prepare_link(&read(&lines), &keep)?;
            Value::Link { env: l.env, link: l.link }
        }
        Call::GivenLines { repo, func, extra } => Value::Texts(crate::prove::given_lines(&repo, &func, &extra)?.into_iter().map(|l| l.text).collect()),
        Call::LineOf { text, func } => Value::Text(Line::from_force(&text, &func)?.text),
        Call::CheckSupported { log, lines } => Value::Nothing(check_supported(ws, &log, &read(&lines))?),
        Call::FileLines { path } => Value::Texts(file_lines(&path)?.into_iter().map(|l| l.text).collect()),
        Call::BatchLog { text } => {
            let b = BatchLog::read(&text);
            Value::Batch { done: b.done, bad: b.bad.into_iter().collect(), seen: b.seen.into_iter().collect(), at: b.at }
        }
        Call::WideRows { lines } => Value::Texts(crate::derive::rows(&lines)),
        Call::Hookchk => Value::Texts(hookchk::check(ws)?),
    })
}

pub fn call(request: &str) -> std::result::Result<String, String> {
    let r: Request = serde_json::from_str(request).map_err(|e| format!("force17: {e}"))?;
    let (ws, notes) = (Workspace::new(&r.root, toolchain::workspace::Env::process()), Notes::default());
    let c = Compiler::new(&ws, &notes);
    let (value, failed) = match answer(&ws, &c, &notes, r.call) {
        Ok(v) => (Some(v), None),
        Err(e) => {
            let output = match &e {
                Stop::Compile { output, .. } | Stop::Tool(Error::NoLog { output, .. }) => Some(output.clone()),
                _ => None,
            };
            (None, Some(Failed { status: e.status(), why: e.to_string(), misuse: matches!(e, Stop::Usage(_)), output, compile_failed: matches!(e, Stop::Compile { .. }) }))
        }
    };
    let said = notes.take().into_iter().map(|n| match n {
        Note::Out(s) => (false, s),
        Note::Err(s) => (true, s),
    }).collect();
    let a = Answer { value, failed, said, compiles: c.compiles.load(Ordering::Relaxed), cached: c.cached.load(Ordering::Relaxed) };
    serde_json::to_string(&a).map_err(|e| e.to_string())
}
