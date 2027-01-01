//! `c2scope slots ..` (tools/c2slots.py, `c2trace.py slots`) and `c2scope slotwant ..` (tools/slotwant.py): the
//! command lines.

use crate::args::{va, Args, Take};
use crate::build::BuildInfo;
use crate::compile::{self, Failed};
use crate::ebpadj::AdjMode;
use crate::orig::{image_orig, orig_map, orig_slots, read_orig, CalleePop, Insn};
use crate::report::{self, modelled};
use crate::types::*;
use std::collections::BTreeMap;
use std::io::Write;
use toolchain::builds::Arch;
use toolchain::cli::common_args;
use toolchain::error::Notes;
use toolchain::unit::{self, Spec};
use toolchain::workspace::Workspace;

pub const HELP: &str = "usage: c2trace.py slots <src> --func F [--export SNAP.json] [--keep DIR] [--all] [--tried N]
                        [--what EDIT ...] [--orig ORIG.s | --image EXE --va VA] [--search] [--top K]
                        [--diff] [--quiet] [--ebpadj trace|model] [-- <cl args>]
       c2slots.py what SNAP.json EDIT [EDIT ...]          what-if on an exported snapshot (no compile)
       c2slots.py search SNAP.json --asm OUR.asm (--orig ORIG.s | --image EXE --va VA) [--top K] [--limit N]
                                                          (OUR.asm: DIR/<stem>.asm of the snapshot's compile with --keep DIR)
       c2slots.py orig (--orig ORIG.s | --image EXE --va VA)   the original's frame slots alone (push depth removed)
       c2slots.py ebpadj [--ebpadj trace|model] SNAP.json ...   the traced EBP adjustment against the model's
       c2slots.py log LOG --asm OUR.asm [--func F] [..]   the report from a kept trace log and listing (no compile)
EDIT: uses:NAME=N[^]  size:NAME=N  pos:NAME=P  conf+:A,B  conf-:A,B  add:NAME,SIZE,USES[,POS][,conf=A;B;...]  del:NAME
Doc: docs/c2/slots.md";

const SEARCH_HELP: &str = "search needs the snapshot (--export), our listing (--asm) and the original (--orig or --image/--va). The listing \
is not in the snapshot: it is the /FAsc listing DIR/<source stem>.asm that the same compile kept with --keep DIR, e.g. \
`c2trace.py slots SRC --func F --export SNAP.json --keep DIR`, then `c2slots.py search SNAP.json --asm DIR/SRC.asm --orig ORIG.s`";

pub fn is_x64(ws: &Workspace) -> bool {
    ws.build().is_ok_and(|b| b.arch() == Some(Arch::X64))
}

/// The line map of the composed unit the Python start made (`--unit`), handed on in C2SCOPE_UNIT_MAP.
pub fn env_unit(ws: &Workspace) -> Option<unit::Map> {
    ws.env.some("C2SCOPE_UNIT_MAP").and_then(|t| serde_json::from_str(t).ok())
}

/// A command's end: a message (exit 1, or 2 for a usage error) or a toolchain error.
enum Stop {
    Message(i32, String),
    Tool(toolchain::error::Error),
}

impl From<Error> for Stop {
    fn from(e: Error) -> Stop {
        Stop::Message(1, e.0)
    }
}

fn usage(e: Error) -> Stop {
    Stop::Message(2, format!("usage: see `c2slots.py --help`\nc2slots.py: error: {}", e.0))
}

fn out(t: &str) {
    let mut o = std::io::stdout().lock();
    let _ = o.write_all(t.as_bytes()).and_then(|_| o.flush());
}

/// The original a command line names.
struct Original {
    path: Option<String>,
    image: Option<String>,
    va: Option<u64>,
}

impl Original {
    fn of(a: &Args) -> R<Original> {
        Ok(Original {
            path: a.get("--orig").or_else(|| a.get("--asm-vs")).map(str::to_string),
            image: a.get("--image").map(str::to_string),
            va: a.get("--va").map(va).transpose()?,
        })
    }
    fn given(&self) -> bool {
        self.path.is_some() || self.image.is_some()
    }
    fn read(&self, x64: bool) -> R<Vec<Insn>> {
        match (&self.path, &self.image) {
            (Some(p), _) => read_orig(p),
            (None, Some(i)) => image_orig(i, self.va.ok_or_else(|| Error("--image needs --va".into()))?, x64),
            (None, None) => err("no original: --orig ORIG.s or --image EXE --va VA"),
        }
    }
    fn callees(&self) -> R<Option<CalleePop>> {
        self.image.as_ref().map(|i| CalleePop::open(i)).transpose()
    }
}

struct RunOpts {
    original: Original,
    export: Option<String>,
    all: bool,
    quiet: bool,
    diff: bool,
    search: bool,
    what: Vec<String>,
    tried: usize,
    top: usize,
    limit: usize,
    ebpadj: AdjMode,
    x64: bool,
}

const RUN_OPTS: &[(&str, Take)] = &[
    ("--func", Take::One), ("--keep", Take::One), ("--export", Take::One), ("--all", Take::Flag), ("--tried", Take::One),
    ("--what", Take::Many), ("--orig", Take::One), ("--asm-vs", Take::One), ("--image", Take::One), ("--va", Take::One),
    ("--search", Take::Flag), ("--diff", Take::Flag), ("--top", Take::One), ("--limit", Take::One),
    ("--quiet", Take::Flag), ("--ebpadj", Take::One),
];

fn adj_mode(v: Option<&str>) -> R<AdjMode> {
    match v {
        None | Some("trace") => Ok(AdjMode::Trace),
        Some("model") => Ok(AdjMode::Model),
        Some(x) => err(format!("argument --ebpadj: invalid choice: '{x}' (choose from 'trace', 'model')")),
    }
}

fn run_opts(a: &Args, x64: bool) -> R<RunOpts> {
    Ok(RunOpts {
        original: Original::of(a)?,
        export: a.get("--export").map(str::to_string),
        all: a.flag("--all"),
        quiet: a.flag("--quiet"),
        diff: a.flag("--diff"),
        search: a.flag("--search"),
        what: a.all("--what"),
        tried: a.number("--tried", 8)?,
        top: a.number("--top", 15)?,
        limit: a.number("--limit", 800)?,
        ebpadj: adj_mode(a.get("--ebpadj"))?,
        x64,
    })
}

/// One function: the report, the export, the what-if and the original's map. true: the model differs from the trace.
fn run_one(s: &Snapshot, asm: &str, o: &RunOpts) -> R<bool> {
    let m = modelled(s)?;
    if o.quiet || (o.diff && o.original.given()) {
        out(&report::summary(s, &m, o.ebpadj));
    } else {
        out(&report::report(s, &m, o.ebpadj, o.tried)?);
    }
    if let Some(path) = &o.export {
        let path = if o.all {
            // one snapshot per function: SNAP.<name>.json
            let safe: String = s.func.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { ' ' }).collect();
            let safe = safe.split_whitespace().collect::<Vec<_>>().join("_");
            let safe = safe.trim_matches('_');
            let safe = if safe.is_empty() { "f" } else { safe };
            format!("{}.{safe}.json", path.strip_suffix(".json").unwrap_or(path))
        } else {
            path.clone()
        };
        let text = serde_json::to_string(s).map_err(|e| Error(e.to_string()))?;
        std::fs::write(&path, text).map_err(|e| Error(format!("{path}: {e}")))?;
    }
    if !o.what.is_empty() {
        out("\n");
        out(&report::what(s, &o.what)?);
    }
    if o.original.given() {
        let ins = o.original.read(o.x64)?;
        let mut pop = o.original.callees()?;
        let (om, oi) = orig_map(s, asm, &ins, pop.as_mut(), o.x64)?;
        out(&report::orig_info(&oi));
        out(&report::side_by_side(s, &om, &m.res, o.diff));
        if o.search {
            out(&report::search(s, &om, o.top, o.limit)?);
        }
    }
    Ok(!m.bad.is_empty())
}

/// The functions of a log, each reported.
fn reports(info: &BuildInfo, log: &str, asm: &str, func: &str, ws: &Workspace, o: &RunOpts) -> R<i32> {
    let funcs = compile::functions(log, info, func)?;
    if funcs.is_empty() {
        return err(format!("no stack packing seen for '{func}' (no frame elements, or the compile failed)"));
    }
    let mut rc = 0;
    for f in funcs.iter().take(if o.all { funcs.len() } else { 1 }) {
        let s = compile::named_snapshot(f, info, asm, env_unit(ws).as_ref())?;
        rc |= i32::from(run_one(&s, asm, o)?);
    }
    Ok(rc)
}

/// `c2trace.py slots SRC ..`: compile with the hooks and report.
fn traced(ws: &mut Workspace, argv: &[String]) -> Result<i32, Stop> {
    let split = argv.iter().position(|x| x == "--").unwrap_or(argv.len());
    let cl = argv.get(split + 1..).unwrap_or(&[]).to_vec();
    let a = Args::parse(&argv[..split], RUN_OPTS).map_err(usage)?;
    let [src] = &a.free[..] else { return Err(usage(Error(format!("want one source file (got {})", a.free.len())))) };
    let func = a.get("--func").ok_or_else(|| usage(Error("the following arguments are required: --func".into())))?.to_string();
    let o = run_opts(&a, is_x64(ws)).map_err(usage)?;
    ws.func = Some(func.clone());
    let info = BuildInfo::load(ws)?;
    let notes = Notes::default();
    let keep = a.get("--keep");
    let got = compile::trace(ws, &info, src, &cl, keep, &notes);
    notes.print();
    let got = got.map_err(|e| match e {
        Failed::Message(e) => Stop::from(e),
        Failed::Tool(e) => Stop::Tool(e),
    })?;
    if got.status != 0 {
        out(&got.output);
    }
    let rc = reports(&info, &got.log, &got.asm, &func, ws, &o);
    if let Some(t) = &got.temp {
        let _ = std::fs::remove_dir_all(t);
    }
    Ok(rc?)
}

/// `slots log LOG --asm ASM ..`: the same from a kept log.
fn from_log(ws: &mut Workspace, argv: &[String]) -> Result<i32, Stop> {
    let mut known = RUN_OPTS.to_vec();
    known.push(("--asm", Take::One));
    let a = Args::parse(argv, &known).map_err(usage)?;
    let [log] = &a.free[..] else { return Err(usage(Error("log LOG --asm OUR.asm [..]".into()))) };
    let asm = a.get("--asm").ok_or_else(|| usage(Error("log needs --asm OUR.asm".into())))?;
    let o = run_opts(&a, is_x64(ws)).map_err(usage)?;
    let info = BuildInfo::load(ws)?;
    let text = crate::listing::read_text(log)?;
    Ok(reports(&info, &text, asm, a.get("--func").unwrap_or(""), ws, &o)?)
}

fn load(ws: &Workspace, path: &str) -> R<Snapshot> {
    let mut s = Snapshot::load(path)?;
    s.unit = env_unit(ws);
    Ok(s)
}

/// `what`, `search`, `orig`: on an exported snapshot.
fn offline(ws: &Workspace, cmd: &str, argv: &[String]) -> Result<i32, Stop> {
    if cmd == "what" {
        let Some((snap, edits)) = argv.split_first() else { return Err(usage(Error("what SNAP.json EDIT..".into()))) };
        out(&report::what(&load(ws, snap)?, edits)?);
        return Ok(0);
    }
    let a = Args::parse(argv, &[
        ("--orig", Take::One), ("--asm-vs", Take::One), ("--image", Take::One), ("--va", Take::One), ("--asm", Take::One),
        ("--top", Take::One), ("--limit", Take::One),
    ]).map_err(usage)?;
    let o = Original::of(&a).map_err(usage)?;
    let asm = a.get("--asm");
    if cmd == "search" {
        match asm {
            None => return Err(Error(format!("search: --asm OUR.asm is missing. {SEARCH_HELP}")).into()),
            Some(p) if !std::path::Path::new(p).is_file() => {
                return Err(Error(format!("search: --asm {p}: no such file. {SEARCH_HELP}")).into())
            }
            _ => {}
        }
    }
    if !(o.path.is_some() || (o.image.is_some() && o.va.is_some())) {
        return Err(Error(format!("{cmd} needs the original: --orig ORIG.s or --image EXE --va VA")).into());
    }
    for p in [&o.path, &o.image].into_iter().flatten() {
        if !std::path::Path::new(p).is_file() {
            return Err(Error(format!("{cmd}: {p}: no such file")).into());
        }
    }
    let x64 = is_x64(ws);
    let ins = o.read(x64)?;
    if cmd == "orig" {
        let (slots, info) = orig_slots(&ins, None, x64);
        let mut count: BTreeMap<i64, usize> = BTreeMap::new();
        for k in slots.iter().flat_map(|x| &x.1) {
            *count.entry(*k).or_insert(0) += 1;
        }
        let frame = info.frame.filter(|f| *f != 0).map_or_else(String::new, |f| format!(", frame {f:#x}"));
        out(&format!("# {} instructions, {} reached, {} depth conflicts{frame}\n", info.total, info.reached, info.conflicts));
        for (k, n) in count {
            out(&format!("{k:>6}  {n:>4} refs\n"));
        }
        return Ok(0);
    }
    let Some(snap) = a.free.first() else { return Err(usage(Error("search SNAP.json ..".into()))) };
    let s = load(ws, snap)?;
    let mut pop = o.callees()?;
    let (om, oi) = orig_map(&s, asm.unwrap_or(""), &ins, pop.as_mut(), x64)?;
    out(&report::orig_info(&oi));
    let m = modelled(&s)?;
    out(&report::side_by_side(&s, &om, &m.res, false));
    let top = a.number("--top", 15).map_err(usage)?;
    let limit = a.number("--limit", 800).map_err(usage)?;
    out(&report::search(&s, &om, top, limit)?);
    Ok(0)
}

/// Per snapshot the traced EbpAdj, the model's, and the listing's offsets against the model's final ones.
fn ebpadj_cmd(argv: &[String]) -> Result<i32, Stop> {
    let a = Args::parse(argv, &[("--ebpadj", Take::One)]).map_err(usage)?;
    let mode = adj_mode(a.get("--ebpadj")).map_err(usage)?;
    let (mut n, mut known, mut same, mut lok, mut ln, mut lfn, mut lfnok) = (0, 0, 0, 0, 0, 0, 0);
    for p in &a.free {
        let s = Snapshot::load(p)?;
        let m = modelled(&s)?;
        let bad = m.bad.iter().filter(|b| !b.starts_with("EbpAdj")).count();
        let (ea, t) = (&m.adj, s.f.ebpadj);
        let is_same = ea.known && t == Some(ea.adj);
        n += 1;
        known += usize::from(ea.known);
        same += usize::from(is_same);
        let mut lst = String::new();
        if let Some(fin) = report::final_offsets(&s, &m, mode).filter(|_| !s.listing.is_empty()) {
            let (ok, total, miss) = report::listing_agree(&s, &fin);
            lok += ok;
            ln += total;
            lfn += 1;
            lfnok += usize::from(ok == total);
            let miss: Vec<String> = miss.iter().take(3).map(|m| format!("{} {}/{}", m.0, m.1, m.2)).collect();
            lst = format!("  listing {ok}/{total}{}", if miss.is_empty() { String::new() } else { format!(" ({})", miss.join(", ")) });
        }
        out(&format!("{:<5} T={:<5} trace {:<5} model {:<5} {:<44} packer {}{lst}  {}\n",
                     if is_same { "ok" } else if !ea.known { "?" } else { "DIFF" }, m.res.t, opt(t),
                     if ea.known { ea.adj.to_string() } else { "?".into() }, ea.why.chars().take(44).collect::<String>(),
                     if bad == 0 { "exact".into() } else { format!("{bad} diffs") }, toolchain::paths::basename(p)));
    }
    let mode = if mode == AdjMode::Model { "model" } else { "trace" };
    out(&format!("# EbpAdj: model = trace in {same} of {n} snapshots ({known} decided); listing offsets: {lok} of {ln} elements, \
{lfnok} of {lfn} functions all right (--ebpadj {mode})\n"));
    Ok(i32::from(same != known))
}

fn finish(r: Result<i32, Stop>) -> i32 {
    match r {
        Ok(n) => n,
        Err(Stop::Message(n, m)) => {
            eprintln!("{m}");
            n
        }
        Err(Stop::Tool(e)) => {
            match &e {
                toolchain::error::Error::NoLog { output, why } => {
                    out(output);
                    eprintln!("{why}");
                }
                toolchain::error::Error::DiskFull(_) | toolchain::error::Error::Truncated(_) => {} // (said through the notes)
                _ => eprintln!("{e}"),
            }
            e.exit_code()
        }
    }
}

/// The workspace and arguments of a command: `--c2`, `--allow-local`, and `--unit` when the command line still has it.
fn start(args: &mut Vec<String>, name: &str) -> Result<Workspace, Stop> {
    let mut ws = Workspace::here().map_err(Stop::Tool)?;
    common_args(&mut ws, args);
    let argv: Vec<String> = std::iter::once(name.to_string()).chain(args.iter().cloned()).collect();
    if let Some(t) = unit::take_argv(&ws, &argv, &[], &Spec::load).map_err(Stop::Tool)? {
        eprintln!("{}", t.said);
        *args = t.argv[1..].to_vec();
        ws.env.set("C2SCOPE_UNIT_MAP", serde_json::to_string(&t.map).unwrap_or_default());
        if let Some(f) = t.func {
            ws.env.set("C2TRACE_FUNC", f);
        }
    }
    Ok(ws)
}

/// `c2scope slots ARGS`
pub fn slots(mut args: Vec<String>) -> i32 {
    finish(start(&mut args, "slots").and_then(|mut ws| {
        let end = args.iter().position(|x| x == "--").unwrap_or(args.len());
        if args[..end].iter().any(|x| x == "-h" || x == "--help") || args.is_empty() {
            let search = args.first().is_some_and(|x| x == "search");
            out(&format!("{HELP}\n{}", if search { format!("\n{SEARCH_HELP}\n") } else { String::new() }));
            return Ok(if args.is_empty() { 2 } else { 0 });
        }
        match args[0].as_str() {
            "what" | "search" | "orig" => offline(&ws, &args[0], &args[1..]),
            "ebpadj" => ebpadj_cmd(&args[1..]),
            "log" => from_log(&mut ws, &args[1..]),
            _ => traced(&mut ws, &args),
        }
    }))
}

/// `c2scope slotwant ARGS`
pub fn slotwant(mut args: Vec<String>) -> i32 {
    finish(start(&mut args, "slotwant").and_then(|mut ws| {
        crate::want::drive::run(&mut ws, &args).map_err(|m| Stop::Message(1, m))
    }))
}
