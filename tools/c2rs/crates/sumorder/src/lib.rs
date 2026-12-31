//! sumorder: from a commutative sort in the wrong order (`symkeys.py sites`) to the C++ edit that turns it round.
//! `c2scope sumorder ARGS..` is tools/sumorder.py's command line (docs/c2/sumorder.md).
//!
//! 1. One traced compile of the source: which sorts are WRONG, and why (why.rs).
//! 2. The source constructs that can move a key, made at every place they fit (source.rs). One traced compile each says
//!    whether the code stays and what the construct does to the symbol stream (stream.rs).
//! 3. Every combination of them is predicted from those effects, without a compile; the ones predicted to give each
//!    wanted order and to keep the right ones are compiled.

pub mod source;
pub mod stream;
pub mod why;

use opsites::analyse::{Rec, Status};
use rayon::prelude::*;
use serde_json::{json, Value};
use source::{Class, Edit, Gen, Instance, Unit, CLASSES};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use stream::{judge, keys, Effect, Stream, Verdict, Want};
use symkeys::engine::{Model, Params};
use symkeys::model::Func;

struct Args {
    src: String,
    func: String,
    orig: String,
    out: PathBuf,
    /// the command that starts a tracing worker (tools/sumorder.py --worker ..)
    worker: Vec<String>,
    flags: Vec<String>,
    classes: Vec<Class>,
    jobs: usize,
    depth: usize,
    beam: usize,
    max_names: usize,
    max_compiles: usize,
    verify: usize,
    why_only: bool,
    list: bool,
    json: Option<String>,
}

fn fail(msg: &str) -> ! {
    eprintln!("sumorder: {msg}");
    std::process::exit(2)
}

fn parse(argv: Vec<String>) -> Args {
    let mut a = Args { src: String::new(), func: String::new(), orig: String::new(), out: PathBuf::new(), worker: vec![], flags: vec![],
                       classes: CLASSES.to_vec(), jobs: 6, depth: 3, beam: 400, max_names: 24, max_compiles: 400, verify: 24, why_only: false,
                       list: false, json: None };
    let mut it = argv.into_iter();
    while let Some(x) = it.next() {
        if x == "--" {
            a.flags = it.collect();
            break;
        }
        if x == "--why" {
            a.why_only = true;
            continue;
        }
        if x == "--list" {
            a.list = true;
            continue;
        }
        if !x.starts_with("--") {
            a.src = x;
            continue;
        }
        let Some(v) = it.next() else { fail(&format!("{x} needs a value")) };
        let num = |v: &str| v.parse::<usize>().unwrap_or_else(|_| fail(&format!("{x}: not a number: {v}")));
        match x.as_str() {
            "--func" => a.func = v,
            "--asm-vs" => a.orig = v,
            "--out" => a.out = PathBuf::from(v),
            "--worker-cmd" => a.worker = serde_json::from_str(&v).unwrap_or_else(|e| fail(&format!("--worker-cmd: {e}"))),
            "--classes" => a.classes = v.split(',').map(|c| Class::parse(c).unwrap_or_else(|| fail(&format!("--classes: unknown class {c} ({})",
                CLASSES.iter().map(|c| c.name()).collect::<Vec<_>>().join(", "))))).collect(),
            "--jobs" => a.jobs = num(&v).max(1),
            "--depth" => a.depth = num(&v),
            "--beam" => a.beam = num(&v),
            "--names" => a.max_names = num(&v),
            "--max-compiles" => a.max_compiles = num(&v),
            "--verify" => a.verify = num(&v),
            "--json" => a.json = Some(v),
            _ => fail(&format!("unknown option {x}")),
        }
    }
    if a.src.is_empty() || a.func.is_empty() || a.orig.is_empty() || a.worker.is_empty() {
        fail("give SRC, --func F and --asm-vs ORIG.s (start it with tools/sumorder.py)");
    }
    a
}

/// One traced compile, read: the original's verdicts, the code's distance, the symbol stream.
struct Trace {
    f: &'static Func,
    wants: Vec<Want>,
    ptrs: Vec<Option<u64>>,
    tally: String,
    right: usize,
    wrong: usize,
    open: usize,
    bdiff: i64,
    shape: BTreeMap<String, i64>,
    stream: Stream,
}

fn wants(recs: &[Rec]) -> Vec<Want> {
    recs.iter().filter_map(|r| match r.status {
        Status::Same | Status::Swap => Some(Want { si: r.si, want: r.want.clone()?, loose: r.loose.is_some(), wrong: r.status == Status::Swap }),
        Status::Unknown | Status::Fixed | Status::Nary | Status::Forced | Status::Gone | Status::Ambiguous | Status::Equal | Status::Hidden
        | Status::Memory | Status::Either | Status::Unpaired | Status::Part => None,
    }).collect()
}

/// The code without what a sort or the allocators decide: integer instructions with their registers and frame offsets
/// masked, and the number of x87 instructions but fxch.
fn shape(rows: &[(String, String)]) -> BTreeMap<String, i64> {
    let reg = regex::Regex::new(r"\b(?:e?(?:ax|bx|cx|dx|si|di|bp)|[abcd][lh])\b").unwrap();
    let frame = regex::Regex::new(r"\[esp[^\]]*\]").unwrap();
    let mut m = BTreeMap::new();
    for (mn, ops) in rows {
        let k = if mn == "fxch" {
            continue;
        } else if mn.starts_with('f') {
            "x87".to_string()
        } else if mn.starts_with('j') || mn == "call" {
            mn.clone()
        } else {
            format!("{mn} {}", reg.replace_all(&frame.replace_all(ops, "[S]"), "R"))
        };
        *m.entry(k).or_insert(0) += 1;
    }
    m
}

fn read_trace(path: &Path) -> Trace {
    let data = c2core::read_json(&path.to_string_lossy());
    let build = c2core::Build::select(data["build"].as_str());
    let f: &'static Func = Box::leak(Box::new(symkeys::model::load(&json!([data["export"]])).pop().unwrap_or_else(|| fail("no function in the trace"))));
    let m = Model::new(f, Params::from_build(&build));
    let inp = opsites::input(&data, &m);
    let an = opsites::analyse::analyse(&inp);
    let (right, wrong, _, open, tally) = opsites::tally(&m, &an.recs);
    let dec: Vec<(String, String, bool, bool)> = inp.listing.iter().map(|l| (l.mn.clone(), l.ops.clone(), l.ir, l.mr)).collect();
    let addrs: Vec<i64> = inp.listing.iter().map(|l| l.off as i64).collect();
    let od: Vec<(String, String, bool, bool)> = inp.orig.iter().map(|(a, b)| (a.clone(), b.clone(), false, false)).collect();
    let oa: Option<Vec<i64>> = inp.orig_addrs.as_ref().map(|a| a.iter().map(|x| *x as i64).collect());
    let ours = c2force::score::Listing { dec: &dec, addrs: Some(&addrs), relocs: true, symat: None };
    let orig = c2force::score::Listing { dec: &od, addrs: oa.as_deref(), relocs: false, symat: None };
    let bdiff = c2force::score::bdiff_of(inp.ctx.x64, &ours, &orig, oa.as_ref().and_then(|a| a.first().copied())).0;
    let rows: Vec<(String, String)> = dec.iter().map(|d| (d.0.clone(), d.1.clone())).collect();
    Trace { f, wants: wants(&an.recs), ptrs: inp.ptrs.clone(), tally, right, wrong, open, bdiff, shape: shape(&rows), stream: Stream::new(f) }
}

/// Traces of the units, in order: Err says why one has none. `jobs` workers, each a tools/sumorder.py that stays up.
fn trace_all(a: &Args, units: &[String], tag: &str) -> Vec<Result<Trace, String>> {
    let name = Path::new(&a.src).file_name().map(|x| x.to_os_string()).unwrap_or_default();
    let next = Mutex::new(0);
    let out: Vec<Mutex<Option<Result<Trace, String>>>> = units.iter().map(|_| Mutex::new(None)).collect();
    std::thread::scope(|sc| {
        for _ in 0..a.jobs.min(units.len()) {
            sc.spawn(|| {
                let mut child = Command::new(&a.worker[0]).args(&a.worker[1..]).args(["--worker", "--func", &a.func, "--asm-vs", &a.orig, "--"])
                    .args(&a.flags).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap_or_else(|e| fail(&format!("{}: {e}", a.worker[0])));
                let mut to = child.stdin.take().unwrap();
                let mut from = BufReader::new(child.stdout.take().unwrap()).lines();
                loop {
                    let i = {
                        let mut n = next.lock().unwrap();
                        *n += 1;
                        *n - 1
                    };
                    if i >= units.len() {
                        break;
                    }
                    let d = a.out.join(format!("{tag}{i}"));
                    let (src, ans) = (d.join(&name), d.join("trace.json"));
                    let r = std::fs::create_dir_all(&d).and_then(|()| std::fs::write(&src, &units[i])).map_err(|e| e.to_string()).and_then(|()| {
                        writeln!(to, "{}", json!({"src": src, "out": ans})).map_err(|e| e.to_string())?;
                        let l = from.next().and_then(Result::ok).ok_or("the tracing worker ended")?;
                        let v: Value = serde_json::from_str(&l).map_err(|e| format!("the tracing worker said {l:?}: {e}"))?;
                        match v["error"].as_str() {
                            Some(e) => Err(e.to_string()),
                            None => Ok(read_trace(&ans)),
                        }
                    });
                    let _ = std::fs::remove_file(&ans);
                    *out[i].lock().unwrap() = Some(r);
                }
                drop(to);
                let _ = child.wait();
            });
        }
    });
    out.into_iter().map(|m| m.into_inner().unwrap().unwrap_or_else(|| Err("not traced".into()))).collect()
}

/// A construct the search may use: its edits, what it does to the stream, how far it is from ordinary source.
struct Item {
    class: Class,
    line: usize,
    what: String,
    edits: Vec<Edit>,
    effect: Effect,
    cost: usize,
}

/// What became of one class's instances.
#[derive(Default)]
struct Cover {
    made: usize,
    untried: usize,
    errors: usize,
    code: usize,
    still: usize,
    moves: usize,
}

#[derive(Clone)]
struct Pick {
    items: Vec<usize>,
    wrong: usize,
    broken: usize,
    open: usize,
    cost: usize,
    sig: Vec<i64>,
}

impl Pick {
    fn rank(&self) -> (usize, usize, usize) {
        (2 * self.wrong + 2 * self.broken + self.open, self.items.len(), self.cost)
    }
    fn solves(&self) -> bool {
        self.wrong + self.broken == 0
    }
}

struct Search<'a> {
    m: &'a Model<'a>,
    base: &'a Trace,
    items: &'a [Item],
    syms: Vec<usize>,
}

impl Search<'_> {
    fn predict(&self, pick: &[usize]) -> Option<Pick> {
        let es: Vec<&Effect> = pick.iter().map(|&i| &self.items[i].effect).collect();
        let key = keys(&self.m.p, &self.base.stream, &es)?;
        let mut p = Pick { items: pick.to_vec(), wrong: 0, broken: 0, open: 0, cost: pick.iter().map(|&i| self.items[i].cost).sum(),
                           sig: self.syms.iter().map(|&s| key[s].unwrap_or(-1)).collect() };
        for w in &self.base.wants {
            match judge(self.m, w, &key) {
                Verdict::Right => {}
                Verdict::Wrong => if w.wrong { p.wrong += 1 } else { p.broken += 1 },
                Verdict::Open => p.open += 1,
            }
        }
        Some(p)
    }

    /// Combinations of up to `depth` items: all singles and pairs, then the best `beam` of each size taken further.
    /// Returns the ones that solve it (at most a few per set of keys), how many were predicted, and the best others.
    fn run(&self, depth: usize, beam: usize) -> (Vec<Pick>, usize, Vec<Pick>) {
        let (mut solved, mut n, mut near) = (vec![], 0, vec![]);
        let mut level: Vec<Pick> = vec![Pick { items: vec![], wrong: 0, broken: 0, open: 0, cost: 0, sig: vec![] }];
        for d in 1..=depth {
            let grown: Vec<Pick> = level.par_iter().flat_map_iter(|p| {
                let last = p.items.last().map_or(0, |i| i + 1);
                let from = if d <= 2 { last } else { 0 };
                (from..self.items.len()).filter(move |i| !p.items.contains(i) && p.items.iter().all(|&j| self.fits(j, *i))).filter_map(move |i| {
                    let mut v = p.items.clone();
                    v.push(i);
                    v.sort_unstable();
                    self.predict(&v)
                })
            }).collect();
            n += grown.len();
            let mut grown = grown;
            grown.sort_by(|a, b| a.rank().cmp(&b.rank()).then_with(|| a.items.cmp(&b.items)));
            grown.dedup_by(|a, b| a.items == b.items);
            let mut seen: HashMap<Vec<i64>, usize> = HashMap::new();
            level = vec![];
            for p in grown {
                let c = seen.entry(p.sig.clone()).or_insert(0);
                *c += 1;
                if p.solves() {
                    if *c <= 4 {
                        solved.push(p);
                    }
                } else if *c == 1 && (d == 1 || level.len() < beam) {
                    level.push(p);
                }
            }
            near.extend(level.first().cloned());
        }
        solved.sort_by_key(|p| (p.open, p.cost, p.items.len()));
        near.sort_by_key(|p| p.rank());
        (solved, n, near)
    }

    fn fits(&self, a: usize, b: usize) -> bool {
        !source::clash(&self.items[a].edits, &self.items[b].edits)
    }
}

fn describe(items: &[Item], p: &[usize]) -> String {
    p.iter().map(|&i| format!("{} at line {}: {}", items[i].class.name(), items[i].line, items[i].what)).collect::<Vec<_>>().join("; ")
}

pub fn run(argv: Vec<String>) -> i32 {
    let a = parse(argv);
    let text = std::fs::read(&a.src).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_else(|e| fail(&format!("{}: {e}", a.src)));
    let unit = Unit::new(text.clone());
    let Some(f) = unit.function(&a.func) else { fail(&format!("no definition of {} in {}", a.func, a.src)) };
    let insts: Vec<Instance> = Gen::new(&unit, f).all(&a.classes);
    if a.list {
        insts.iter().for_each(|i| println!("{:<14} line {:>5}  {}", i.class.name(), i.line, i.what));
        return 0;
    }
    let base = match trace_all(&a, std::slice::from_ref(&text), "base").pop().unwrap() {
        Ok(t) => t,
        Err(e) => fail(&format!("the source does not compile or trace: {e}")),
    };
    let build = c2core::Build::select(None);
    let m = Model::new(base.f, Params::from_build(&build));
    println!("#### {}: {}; bdiff {}", base.f.name.as_deref().unwrap_or("?"), base.tally, base.bdiff);
    if base.wrong == 0 {
        println!("# no sort is in the wrong order: nothing for this tool to do");
        return 0;
    }
    print!("{}", why::report(&m, &base.wants, &base.ptrs));
    if a.why_only {
        return 0;
    }

    // ---- one compile per construct
    let mut cover: BTreeMap<Class, Cover> = a.classes.iter().map(|c| (*c, Cover::default())).collect();
    let mut order: Vec<&Instance> = vec![];
    {
        // a class at a time in turn, so that a limit on compiles cuts every class alike
        let mut by: Vec<Vec<&Instance>> = a.classes.iter().map(|c| insts.iter().filter(|i| i.class == *c).rev().collect()).collect();
        while by.iter().any(|v| !v.is_empty()) {
            order.extend(by.iter_mut().filter_map(Vec::pop));
        }
    }
    insts.iter().for_each(|i| cover.get_mut(&i.class).unwrap().made += 1);
    order.iter().skip(a.max_compiles).for_each(|i| cover.get_mut(&i.class).unwrap().untried += 1);
    order.truncate(a.max_compiles);
    eprintln!("sumorder: {} constructs, one traced compile each", order.len());
    let units: Vec<String> = order.iter().map(|i| source::apply(&text, &[&i.edits])).collect();
    let traces = trace_all(&a, &units, "one");
    let mut items: Vec<Item> = vec![];
    let mut hits: Vec<(i64, usize, String, String)> = vec![];     // (bdiff, wrong, what, unit)
    for ((i, t), u) in order.iter().zip(&traces).zip(&units) {
        let c = cover.get_mut(&i.class).unwrap();
        let t = match t {
            Ok(t) => t,
            Err(e) => {
                eprintln!("sumorder: {} line {}: {}: {}", i.class.name(), i.line, i.what, e.lines().next().unwrap_or(""));
                c.errors += 1;
                continue;
            }
        };
        if t.wrong + t.open < base.wrong + base.open || t.bdiff < base.bdiff {
            hits.push((t.bdiff, t.wrong, format!("{} at line {}: {}", i.class.name(), i.line, i.what), u.clone()));
        }
        if t.shape != base.shape {
            c.code += 1;
            continue;
        }
        let (hunks, new) = base.stream.diff(&t.stream);
        if hunks.is_empty() {
            c.still += 1;
            continue;
        }
        c.moves += 1;
        let one = Effect { hunks, new };
        if i.class == Class::Names {
            let block = i.edits[0].text.trim_start_matches(" int so_n").split('_').next().and_then(|n| n.parse().ok()).unwrap_or(0);
            for n in 1..=a.max_names {
                items.push(Item { class: i.class, line: i.line, what: format!("{n} more initialised local{} at the start of this block", if n == 1 { "" } else { "s" }),
                                  edits: vec![Edit { text: source::name_decls(block, n), ..i.edits[0].clone() }], effect: one.times(n), cost: 2 + n });
            }
        } else {
            items.push(Item { class: i.class, line: i.line, what: i.what.clone(), edits: i.edits.clone(), effect: one, cost: 1 });
        }
    }

    // ---- all combinations, predicted
    let mut syms: Vec<usize> = base.wants.iter().flat_map(|w| base.f.sorts[w.si].ops.iter().flat_map(|o| o.syms())).collect();
    syms.sort_unstable();
    syms.dedup();
    let s = Search { m: &m, base: &base, items: &items, syms };
    let (solved, tried, near) = s.run(a.depth, a.beam);
    println!("# constructs (one traced compile each)");
    println!("  {:<14} {:>5} {:>7} {:>9} {:>9} {:>8} {:>9}  what", "class", "made", "untried", "no-compile", "new code", "no effect", "moves keys");
    for (c, v) in &cover {
        println!("  {:<14} {:>5} {:>7} {:>9} {:>9} {:>8} {:>9}  {}", c.name(), v.made, v.untried, v.errors, v.code, v.still, v.moves, c.what());
    }
    println!("# {} combinations of up to {} predicted without a compile: {} give every wanted order and keep the right ones", tried, a.depth, solved.len());

    // ---- the predicted ones, compiled
    let mut picks: Vec<&Pick> = vec![];
    let mut sigs: HashSet<&Vec<i64>> = HashSet::new();
    picks.extend(solved.iter().filter(|p| sigs.insert(&p.sig)).take(a.verify));
    for p in &solved {
        if picks.len() < a.verify && !picks.iter().any(|q| q.items == p.items) {
            picks.push(p);
        }
    }
    let units: Vec<String> = picks.iter().map(|p| source::apply(&text, &p.items.iter().map(|&i| &items[i].edits[..]).collect::<Vec<_>>())).collect();
    let (mut asked, mut held) = (0, 0);
    for ((p, u), t) in picks.iter().zip(&units).zip(trace_all(&a, &units, "set")) {
        let what = describe(&items, &p.items);
        match t {
            Ok(t) => {
                asked += 1;
                held += usize::from(t.wrong == 0 && t.right >= base.right + base.wrong);
                println!("  bdiff {:>4}, {} right, {} WRONG, {} not compared: {}", t.bdiff, t.right, t.wrong, t.open, what);
                hits.push((t.bdiff, t.wrong, what, u.clone()));
            }
            Err(e) => println!("  no compile ({}): {}", e.lines().next().unwrap_or(""), what),
        }
    }
    if asked > 0 {
        println!("# {held} of {asked} compiles gave the predicted orders");
    }
    hits.sort_by_key(|h| (h.0, h.1, h.2.len()));
    let best = hits.first().filter(|h| h.0 < base.bdiff || h.1 < base.wrong);
    let code = match best {
        Some((d, w, what, u)) => {
            let to = a.out.join(format!("best_{}", Path::new(&a.src).file_name().unwrap_or_default().to_string_lossy()));
            if let Err(e) = std::fs::write(&to, u) {
                fail(&format!("{}: {e}", to.display()));
            }
            println!("# best: bdiff {} -> {d}, WRONG {} -> {w}: {what}\n# written to {}", base.bdiff, base.wrong, to.display());
            print!("{}", source::patch(&a.src.replace('\\', "/"), &text, u));
            if *d == 0 { 0 } else { 3 }
        }
        None => {
            println!("# none found: no construct above, alone or with up to {} others, gives every wanted order with the code kept", a.depth.saturating_sub(1));
            for p in near.iter().take(3) {
                println!("  nearest prediction: {} still wrong, {} broken, {} open: {}", p.wrong, p.broken, p.open, describe(&items, &p.items));
            }
            4
        }
    };
    if let Some(p) = &a.json {
        let v = json!({"func": base.f.name, "bdiff": base.bdiff, "wrong": base.wrong, "right": base.right, "predicted": tried, "solved": solved.len(),
                       "verified": asked, "held": held, "status": code,
                       "best": best.map(|(d, w, what, _)| json!({"bdiff": d, "wrong": w, "what": what})),
                       "classes": cover.iter().map(|(c, v)| (c.name().to_string(), json!({"made": v.made, "untried": v.untried, "errors": v.errors,
                                  "new_code": v.code, "no_effect": v.still, "moves": v.moves}))).collect::<serde_json::Map<_, _>>()});
        if let Err(e) = std::fs::write(p, v.to_string()) {
            fail(&format!("{p}: {e}"));
        }
    }
    code
}
