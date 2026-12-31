//! `c2sched_x64.py`: the x64 scheduler of cl 17.00 and later (docs/c2/sched17.md).

use super::{emit, finish, flag, globals, read_log, trace, usage_error, val, Args, Compile};
use crate::build::{Result, Sched};
use crate::x64::check::{check, predict_report, report};
use crate::x64::log::{complete, hooks, load_export, parse, ported};
use crate::x64::sim::SYN_BASE;
use crate::x64::tables::{Tables, BUILD_17};
use crate::x64::types::{Export, Func};

pub const USAGE: &str = "\
c2sched_x64.py SRC --func F [--ready] [--check] [--predict] [--il] [--raw] [-- <cl args>]     (--c2 17.00/19.29/19.38)
       c2sched_x64.py diff SRC [--func F] [--verbose] [--json OUT] [--keep DIR] [-- <cl args>]       (--c2 17.00/19.16/19.29/19.38)
       c2sched_x64.py EXPORT.json [--predict]          (an --export file: no compile)
  --check: replay every region with the model against the traced issue order
  --predict: build each region's DAG, latencies, units and static priorities from its IL (the IL is logged at DAG
            construction, --il) and measure them and the schedule against the trace (docs/c2/sched17.md 6.x); --il with
            --export keeps the IL for offline --predict
  --log LOG: a kept c2trace.log (no compile)

One pass after register allocation (dop2_PreEncode -> Schedule), K8 model at /O2, the Atom model with /favor:ATOM
(MOD+0x398 bit 6, logged per function; sched17.md 7: 2 issues, dyn = static + 2^25 for a port pair). Per region (a DAG
of up to 81 tuples ending in a branch or label), the report lists each issued instruction:

  cyc  slot  #lex  instruction            static = B L nsucc height C S   dyn   est  lat unit
static priority = B<<23 + L<<15 + nsucc<<10 + height<<5 + C<<1 + S (B: sets the final branch's flags, L: reads
memory, C: on the critical path, S: writes memory); dyn = static + 8 when a decoder pair formed this cycle.
Within a cycle, nodes go by dyn descending, then by lexical index; a node is skipped (and a lower one issued)
when its unit is full, a macro-fusible compare is held for its jcc, or its earliest cycle (est) is not reached.
--ready also prints the ready list (lexical index:dyn) at the start of each cycle.";

fn export(tables: &Tables, mut fns: Vec<Func>, src: &str, path: &str) -> Result<()> {
    let mut k8 = None;
    let mut used = std::collections::BTreeSet::new();
    for f in &mut fns {
        let model = f.model();
        for r in &mut f.regions {
            complete(tables, &mut r.sel, model, &mut k8)?;
            used.extend(r.sel.iter().filter_map(|x| x.opc).chain(r.nodes.iter().flatten().map(|n| n.opc)).filter(|&o| o >= SYN_BASE));
        }
    }
    let n = fns.len();
    let oprows = if used.is_empty() { None } else { Some(tables.oprows_of(&used)?) };
    let src = std::path::Path::new(src).file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let d = Export { c2: tables.b.name.clone(), src, functions: fns, oprows };
    let text = serde_json::to_string(&d).map_err(|e| e.to_string())?;
    std::fs::write(path, text).map_err(|e| format!("{}: {}", path, e))?;
    println!("{} functions -> {}", n, path);
    Ok(())
}

fn diff(argv: &[String]) -> i32 {
    let a = match Args::parse(argv, &[val("--func"), flag("--verbose"), val("--json"), val("--keep"), val("--log")]) {
        Ok(a) => a,
        Err(e) => return usage_error(USAGE, &e),
    };
    let Some(src) = a.pos.first() else { return usage_error(USAGE, "the following arguments are required: src") };
    finish((|| {
        let b = Sched::here()?;
        if !b.is_x64() {
            return Err("c2sched_x64 diff: requires an x64 build (--c2 17.00 / 19.16 / 19.29 / 19.38)".into());
        }
        let tables = Tables::new(&b);
        let func = a.get("--func").unwrap_or("");
        let log = match a.get("--log") {
            Some(p) => read_log(p)?,
            None => {
                let spec = trace::ilcmd::IlHooks::of(&b.core_build()?)?.spec;
                let h = vec![format!("@Schedule@8{}", spec), format!("@Encode@4{}", spec)];
                let cl = if a.cl.is_empty() { vec!["/O2".to_string()] } else { a.cl.clone() };
                let t = trace(&b, Compile { src, hooks: &h, cl: &cl, keep: a.get("--keep"), func, only: true, say: true, env: &[] })?;
                if t.status != 0 {
                    emit(&t.output);
                    return Ok(t.status);
                }
                t.log
            }
        };
        let name = std::path::Path::new(src).file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
        let (text, json) = crate::x64::diff::diff(&tables, &log, func, &name, a.has("--verbose"))?;
        emit(&text);
        if let Some(p) = a.get("--json") {
            std::fs::write(p, json).map_err(|e| format!("{}: {}", p, e))?;
        }
        Ok(0)
    })())
}

fn go(a: &Args, src: &str) -> Result<i32> {
    let b = Sched::here()?;
    let tables = Tables::new(&b);
    if src.ends_with(".json") {
        // an export: no compile
        let mut fns = load_export(&tables, src)?;
        if a.has("--predict") {
            emit(&predict_report(&tables, &fns, 8)?);
        } else {
            emit(&check(&tables, &mut fns, 10)?.2);
        }
        return Ok(0);
    }
    if !b.is_x64() {
        return Err("c2sched_x64: the x64 scheduler of cl 17.00: run with --c2 17.00 (x86 builds: c2trace.py sched)".into());
    }
    if b.name != BUILD_17 && !ported(&b) {
        return Err(format!("c2sched_x64: build {} is not ported (uses hardcoded 17.00.61030-x64 SchSelectInstrs/DagBuildGraph probes; \
                            use `c2sched_x64.py diff` or `c2trace.py il --at @Schedule@8,@Encode@4` for pass-level scheduling diff)", b.name));
    }
    let il = a.has("--il") || a.has("--predict");
    let func = a.get("--func").unwrap_or("");
    let text = match a.get("--log") {
        Some(p) => read_log(p)?,
        None => {
            let h = hooks(&b, a.has("--ready"), il)?;
            let cl = if a.cl.is_empty() { vec!["/O2".to_string()] } else { a.cl.clone() };
            // memory leaves print their points-at-set index (leaf +0x28; ItfPasInterf's input)
            let env: &[(&str, &str)] = if il { &[("C2TRACE_ILPAS", "1")] } else { &[] };
            let t = trace(&b, Compile { src, hooks: &h, cl: &cl, keep: a.get("--keep"), func, only: true, say: true, env })?;
            if t.status != 0 {
                emit(&t.output);
                return Ok(t.status);
            }
            t.log
        }
    };
    if a.has("--raw") {
        emit(&text);
        return Ok(0);
    }
    if !text.starts_with("E ") && !text.contains("\nE ") && a.cl.iter().any(|x| x.get(1..).is_some_and(|r| r.eq_ignore_ascii_case("GL"))) {
        return Err("c2sched_x64: nothing was scheduled: with /GL the code is generated at link time; use tools/c2ltcg.py sched SRC".into());
    }
    let mut fns = parse(&tables, &text)?;
    if let Some(p) = a.get("--export") {
        export(&tables, fns, src, p)?;
    } else if a.has("--predict") {
        emit(&predict_report(&tables, &fns, 8)?);
    } else if a.has("--check") {
        emit(&check(&tables, &mut fns, 10)?.2);
    } else {
        emit(&report(&fns, a.has("--ready")));
    }
    Ok(0)
}

pub fn run(argv: Vec<String>) -> i32 {
    let argv = globals(&argv);
    if argv.iter().take_while(|x| *x != "--").any(|x| x == "-h" || x == "--help") {
        println!("usage: {}", USAGE);
        return 0;
    }
    if argv.first().is_some_and(|x| x == "diff") {
        return diff(&argv[1..]);
    }
    let opts = [val("--func"), flag("--ready"), flag("--raw"), flag("--check"), val("--export"), flag("--il"), flag("--predict"),
                val("--keep"), val("--log")];
    let a = match Args::parse(&argv, &opts) {
        Ok(a) => a,
        Err(e) => return usage_error(USAGE, &e),
    };
    let Some(src) = a.pos.first().cloned() else { return usage_error(USAGE, "the following arguments are required: src") };
    finish(go(&a, &src))
}
