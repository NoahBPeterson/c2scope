//! c2sched_x64's trace: the hooks, the log as records, and an export read back.

use super::probes;
use super::sim::SimOpts;
use super::tables::{Tables, BUILD_17};
use super::types::{AliasAnswers, Export, Func, Model, NodeRec, Region, SelEntry};
use crate::build::{hex, Result, Sched};
use std::collections::{BTreeSet, HashMap};

/// Hook numbers of the probes, in order.
const FN: i64 = 0;
const REGION: i64 = 1;
const SEL: i64 = 2;
const READY: i64 = 3;
const GRAPH: i64 = 4;
const NODE: i64 = 5;
const PASI: i64 = 6;
const MEMB: i64 = 7;
const KILL: i64 = 8;
const PART: i64 = 9;
const SLOT: i64 = 10;

/// The builds whose scheduler probes are known.
pub fn ported(b: &Sched) -> bool {
    matches!(b.name.as_str(), BUILD_17 | "19.29.30159-x64" | "19.38.33145-x64")
}

/// The hooks of a trace; `ready`: the ready list per cycle too; `il`: each region's IL, edge types and alias answers.
pub fn hooks(b: &Sched, ready: bool, il: bool) -> Result<Vec<String>> {
    let (list, op) = match (b.name.as_str(), il) {
        ("19.38.33145-x64", false) => (probes::H1938, b.opname_key().unwrap_or("100f63b0")),
        ("19.38.33145-x64", true) => (probes::H1938_IL, b.opname_key().unwrap_or("100f63b0")),
        ("19.29.30159-x64", false) => (probes::H1929, b.opname_key().unwrap_or("100e28b8")),
        ("19.29.30159-x64", true) => (probes::H1929_IL, b.opname_key().unwrap_or("100e28b8")),
        (BUILD_17, false) => (probes::H17, "100226e8"),
        (BUILD_17, true) => (probes::H17_IL, "100226e8"),
        _ => {
            return Err(format!("c2sched_x64: build {} is not ported (hardcoded 17.00 SchSelectInstrs/DagBuildGraph probes; \
                                use `c2sched_x64.py diff` for the pass-level scheduling diff, docs/c2/sched17.md)", b.name))
        }
    };
    let mut h: Vec<String> = list.iter().map(|x| x.replace("{op}", op)).collect();
    if !il && !ready {
        h.pop(); // the ready-list hook is the last without --il
    }
    Ok(h)
}

fn num(v: &[String], k: usize) -> Result<i64> {
    hex(v.get(k).ok_or("too few values")?)
}

/// None for `?` and an absent value.
fn opt(v: &[String], k: usize) -> Result<Option<i64>> {
    match v.get(k) {
        Some(x) if x != "?" && !x.is_empty() => hex(x).map(Some),
        _ => Ok(None),
    }
}

fn words(t: &str) -> Result<Vec<i64>> {
    if !t.starts_with('[') {
        return Ok(vec![]);
    }
    t.trim_matches(|c| c == '[' || c == ']').split_whitespace().map(hex).collect()
}

fn pairs(t: &str) -> Result<Vec<(i64, i64)>> {
    Ok(words(t)?.chunks_exact(2).map(|c| (c[0], c[1])).collect())
}

/// Leaf kind bytes of an operand list ('*N:0xc:0xc:4' logs each kind twice).
fn kinds(t: &str) -> Result<Vec<i64>> {
    Ok(words(t)?.iter().step_by(2).map(|w| w & 0xff).collect())
}

fn rows4(t: &str) -> Result<Vec<Vec<i64>>> {
    Ok(pairs(t)?.into_iter().map(|(a, b)| vec![a, b]).collect())
}

/// ItfPartialInterf's two leaves (kind, +0x24, +0x28 each) -> (variable SYM, points-at set) when one is an
/// address-taken variable (kind 2) and the other a memory (6) or memory-set (11) leaf.
fn membership(v: &[String]) -> Result<Option<(i64, i64)>> {
    let mut w = [0i64; 6];
    for (k, x) in w.iter_mut().enumerate() {
        match opt(v, k)? {
            Some(n) => *x = n,
            None => return Ok(None),
        }
    }
    let (a, b) = ((w[0] & 0xff, w[1], w[2]), (w[3] & 0xff, w[4], w[5]));
    for (x, y) in [(a, b), (b, a)] {
        if x.0 == 2 && matches!(y.0, 6 | 11) {
            return Ok(Some((x.1, if y.0 == 6 { y.2 } else { y.1 })));
        }
    }
    Ok(None)
}

#[derive(Default)]
struct Graph {
    nodes: Vec<NodeRec>,
    pas: BTreeSet<(i64, i64, i64)>,
    memb: BTreeSet<(i64, i64, i64)>,
    kill: indexmap::IndexMap<String, Vec<i64>>,
    slot: BTreeSet<i64>,
}

/// The pending entry of an alias probe.
struct Pending {
    hook: i64,
    ab: Option<(i64, i64)>,
}

/// The functions of a trace, with their regions.
pub fn parse(tables: &Tables, text: &str) -> Result<Vec<Func>> {
    let b = tables.b;
    let m = tables.modern();
    let facts = m.is_some();
    let part = facts.then_some(PART); // elsewhere hook 9 is the caller's own (schedwant.py)
    let slot = m.filter(|m| m.slot).map(|_| SLOT);
    let mut fns: Vec<Func> = vec![];
    let mut cur: HashMap<i64, usize> = HashMap::new();
    // per thread: (speed flag, macro-fusion hold) of the function (19.29)
    let mut popt: HashMap<i64, (bool, bool)> = HashMap::new();
    // per thread: the region being filled (function, region) and the DAG being built
    let mut reg: HashMap<i64, (usize, usize)> = HashMap::new();
    let mut graph: HashMap<i64, Graph> = HashMap::new();
    let mut last: HashMap<i64, ()> = HashMap::new();
    let mut stack: HashMap<i64, Vec<Pending>> = HashMap::new();
    let mut th = 0i64;
    for (ln_no, ln) in text.lines().enumerate() {
        let ln = ln.strip_suffix('\r').unwrap_or(ln);
        let at = |e: String| format!("log line {}: {}", ln_no + 1, e);
        if let Some(rest) = ln.strip_prefix("# thread ") {
            th = rest.split_whitespace().next().and_then(|x| x.parse().ok()).ok_or_else(|| at("thread".into()))?;
            continue;
        }
        if ln.starts_with("T ") && last.contains_key(&th) {
            let kind = ln.split_whitespace().nth(1);
            if let Some(n) = graph.get_mut(&th).and_then(|g| g.nodes.last_mut()) {
                match kind {
                    Some("I") => n.il = Some(ln[2..].to_string()),
                    Some("L") => n.il = Some("L".to_string()),
                    _ => {}
                }
            }
            continue;
        }
        let hook_of = |head: &str| -> Result<i64> {
            head.split_whitespace().nth(3).and_then(|x| x.parse().ok()).ok_or_else(|| at("not an event line".into()))
        };
        if ln.starts_with("X ") {
            if let Some((head, rest)) = ln.split_once('|') {
                let kind = hook_of(head)?;
                if (kind == PASI || kind == MEMB || Some(kind) == part || Some(kind) == slot) && stack.get(&th).is_some_and(|s| !s.is_empty()) {
                    let Some(p) = stack.get_mut(&th).and_then(Vec::pop) else { continue };
                    let v = trace::split(rest);
                    let Some(g) = graph.get_mut(&th) else { continue };
                    if p.hook != kind {
                        continue;
                    }
                    let ans = num(&v, 0).map_err(at)?;
                    if Some(kind) == slot {
                        if ans != 0 {
                            g.slot.extend(p.ab.map(|x| x.0));
                        }
                    } else if let Some((a, c)) = p.ab {
                        if kind == PASI {
                            g.pas.insert((a, c, ans));
                        } else {
                            // (PART answers are membership answers)
                            g.memb.insert((a, c, ans));
                        }
                    }
                }
            }
            continue;
        }
        if !ln.starts_with("E ") || !ln.contains('|') {
            continue;
        }
        last.remove(&th);
        let (head, rest) = ln.split_once('|').unwrap_or((ln, ""));
        let kind = hook_of(head)?;
        let v = trace::split(rest);
        if kind == PASI || kind == MEMB {
            let ab = Some((num(&v, 0).map_err(at)?, num(&v, 1).map_err(at)?));
            stack.entry(th).or_default().push(Pending { hook: kind, ab });
            continue;
        }
        if Some(kind) == part {
            stack.entry(th).or_default().push(Pending { hook: kind, ab: membership(&v).map_err(at)? });
            continue;
        }
        if Some(kind) == slot {
            stack.entry(th).or_default().push(Pending { hook: kind, ab: Some((num(&v, 0).map_err(at)?, 0)) });
            continue;
        }
        if kind == KILL {
            if let Some(g) = graph.get_mut(&th) {
                let (lo, hi) = (pairs(v.get(1).map_or("", String::as_str)).map_err(at)?, pairs(v.get(2).map_or("", String::as_str)).map_err(at)?);
                let mut regs = vec![];
                for (&(base, w), &(_, w2)) in lo.iter().zip(&hi) {
                    let bits = w as u64 | (w2 as u64) << 32;
                    regs.extend((0..64).filter(|i| bits >> i & 1 != 0).map(|i| base + i));
                }
                if let Some(m) = m {
                    let names = b.regnames().is_some();
                    regs = regs.into_iter().map(|r| tables.kill_reg(r, m.bnd, names)).collect::<Result<_>>().map_err(at)?;
                }
                g.kill.insert((num(&v, 0).map_err(at)? & 0xffff).to_string(), regs);
            }
            continue;
        }
        if kind == GRAPH {
            graph.insert(th, Graph::default());
            continue;
        }
        if kind == NODE && graph.contains_key(&th) {
            let raw0 = num(&v, 0).map_err(at)?;
            let kd = num(&v, 1).map_err(at)?;
            let text_of = |k: usize| v.get(k).map(String::as_str).unwrap_or("");
            let mut n = NodeRec {
                opc: if m.is_some() { tables.opcode(raw0).map_err(at)? } else { raw0 },
                kind: kd & 0xff,
                tflags: kd >> 8 & 0xff,
                cc: Some(kd >> 24 & 0x1f),
                ty: num(&v, 2).map_err(at)? & 0xffff,
                node: Some(num(&v, 3).map_err(at)?),
                lex: num(&v, 4).map_err(at)? & 0xffff,
                src: pairs(text_of(5)).map_err(at)?.into_iter().map(|(k, f)| (k & 0xff, f)).collect(),
                dst: pairs(text_of(6)).map_err(at)?.into_iter().map(|(k, f)| (k & 0xff, f)).collect(),
                ..Default::default()
            };
            if m.is_some() {
                n.raw_opc = Some(raw0);
                n.widen = Some(tables.widens(raw0).map_err(at)?);
            }
            if v.len() > 9 {
                // leaf +0x24 / +0x28 words; SYM kind / flags of src 0..2, dst 0..1
                n.src2 = Some(pairs(&v[8]).map_err(at)?);
                n.dst2 = Some(pairs(&v[9]).map_err(at)?);
                let mut symw = vec![];
                for k in 10..15 {
                    let x = text_of(k);
                    if !x.starts_with('[') {
                        symw.push(None);
                        continue;
                    }
                    let mut w: Vec<Option<i64>> = x.trim_matches(|c| c == '[' || c == ']').split_whitespace()
                        .map(|w| if w == "?" { Ok(None) } else { hex(w).map(Some) }).collect::<Result<_>>().map_err(at)?;
                    if m.is_some() && w.len() >= 11 {
                        // modern SYM words -> the 17.00 indices the readers use
                        w = vec![w[0], w[2], w[3], w[5], Some(0), Some(0), Some(0), Some(0), w[1], w[9], w[10]];
                    }
                    symw.push(Some(w));
                }
                n.symw = Some(symw);
            }
            if v.len() > 16 && v[15].starts_with('[') {
                // leaf (+0x2c, +8) words: a memory leaf's form
                let norm = |ps: Vec<(i64, i64)>| -> Vec<(i64, i64)> {
                    match m {
                        Some(m) => ps.into_iter().map(|(a, b)| (a, if b >= m.form { b - m.form } else { b })).collect(),
                        None => ps,
                    }
                };
                n.src3 = Some(norm(pairs(&v[15]).map_err(at)?));
                n.dst3 = Some(norm(pairs(&v[16]).map_err(at)?));
            }
            if let Some(g) = graph.get_mut(&th) {
                g.nodes.push(n);
                last.insert(th, ());
            }
            continue;
        }
        if kind == FN {
            let mut f = Func { func: v.first().map(|s| s.trim_matches('"').to_string()).unwrap_or_default(), ..Default::default() };
            if let Some(mv) = opt(&v, 1).map_err(at)? {
                // MOD+0x398 bit 6: the Atom model (SchmdInitialize)
                let atom = if m.is_some() { mv != 0 } else { mv & 0x40 != 0 };
                f.model = Some(if atom { Model::Atom } else { Model::K8 });
            }
            if facts && v.len() > 3 {
                let speed = opt(&v, 2).map_err(at)?.is_some_and(|x| x != 0);
                let fusion = !opt(&v, 3).map_err(at)?.is_some_and(|x| x & 0x2000 != 0);
                popt.insert(th, (speed, fusion));
            }
            fns.push(f);
            cur.insert(th, fns.len() - 1);
        } else if let Some(&c) = cur.get(&th).filter(|_| kind == REGION) {
            let (speed, fusion) = popt.get(&th).copied().unwrap_or((true, m.is_some()));
            let mut r = Region { fusion: Some(fusion), ..Default::default() };
            if !speed {
                r.speed = Some(false); // /O1: some address breaks are refused (breakable)
            }
            if let Some(g) = graph.remove(&th) {
                // the IL of this region's DAG (the graph SchSchedGraph is given was built last)
                r.alias = Some(AliasAnswers { pas: g.pas.into_iter().collect(), memb: g.memb.into_iter().collect() });
                r.nodes = Some(g.nodes);
                r.kill = Some(g.kill);
                if !g.slot.is_empty() {
                    r.slot = Some(g.slot.into_iter().collect());
                }
            }
            fns[c].regions.push(r);
            reg.insert(th, (c, fns[c].regions.len() - 1));
        } else if let Some(&(f, ri)) = reg.get(&th).filter(|_| kind == SEL) {
            let mut v = v;
            let mut pro: Vec<Option<i64>> = vec![];
            if facts {
                // node flags +0x3e; the prologue counters of this issue
                let keep = v.len().saturating_sub(4);
                for k in keep..v.len() {
                    pro.push(opt(&v, k).map_err(at)?);
                }
                v.truncate(keep);
                if let (Some(m), Some(&[Some(a), _, Some(_), Some(_)])) = (m, pro.first_chunk::<4>().map(|x| &x[..])) {
                    if m.prolog_after {
                        // 19.38 probes after SchmdSchedulingInstr counted the node: the counters before it
                        let i = if a & 4 != 0 { 2 } else { 3 };
                        pro[i] = pro[i].map(|x| x - 1);
                    }
                }
            }
            let x = sel_entry(tables, &v).map_err(at)?;
            let r = &mut fns[f].regions[ri];
            r.sel.push(x);
            if let [Some(p0), Some(p1), Some(p2), Some(p3)] = pro[..] {
                if p2 < p1 {
                    // prologue instructions are still waiting
                    r.prolog.get_or_insert([p1, p2, p3]);
                    if let Some(max) = m.and_then(|m| m.prolog_max) {
                        r.prolog_max.get_or_insert(max);
                    }
                    if p0 & 4 != 0 {
                        if let Some(x) = r.sel.last_mut() {
                            x.pro = true;
                        }
                    }
                }
            }
        } else if let Some(&(f, ri)) = reg.get(&th).filter(|_| kind == READY) {
            let x = match v.first() {
                Some(t) if t.starts_with('[') => words(t).map_err(at)?,
                _ => vec![],
            };
            fns[f].regions[ri].ready.push(x.chunks_exact(2).map(|c| (c[0] & 0xffff, c[1])).collect());
        }
    }
    sel_cc(&mut fns);
    Ok(fns)
}

fn sel_entry(tables: &Tables, v: &[String]) -> Result<SelEntry> {
    let hx = |k: usize| opt(v, k);
    let z = |k: usize| -> Result<i64> { Ok(opt(v, k)?.unwrap_or(0)) };
    if v.len() < 11 {
        return Err("too few values".into());
    }
    let hi = num(v, 1)?;
    let succ = match v.get(12) {
        Some(t) if t.starts_with('[') => pairs(t)?,
        _ => vec![],
    };
    let mut x = SelEntry {
        op: v[0].trim_matches('"').to_string(),
        height: hi & 0xffff,
        lex: hi >> 16,
        stat: z(2)?,
        dyn_: hx(3)?,
        est: z(4)?,
        cycle: z(5)?,
        unit: z(6)?,
        lat: z(7)? & 0xff,
        flags: z(8)? & 0xff,
        line: z(10)? & 0xffff,
        node: hx(11)?,
        succ,
        u: hx(13)?.map(|u| u & 0xffff),
        ..Default::default()
    };
    if let Some(o) = hx(14)? {
        x.opc = Some(if tables.modern().is_some() { tables.opcode(o)? } else { o });
    }
    x.srck = Some(match v.get(15) {
        Some(t) => kinds(t)?,
        None => vec![],
    });
    x.dstk = Some(match v.get(16) {
        Some(t) => kinds(t)?,
        None => vec![],
    });
    if v.len() > 20 && v[18].starts_with('[') {
        // tuple type word, leaf words (the Atom callbacks)
        x.ttype = hx(17)?;
        let (a, b) = (pairs(&v[18])?, pairs(&v[19])?);
        let mut srcw: Vec<Vec<i64>> = a.iter().zip(&b).map(|(&(p, q), &(r, s))| vec![p, q, r, s]).collect();
        x.dstw = Some(rows4(&v[20])?);
        if let Some(m) = tables.modern() {
            for w in &mut srcw {
                if w.len() >= 4 && w[3] >= m.form {
                    w[3] -= m.form;
                }
            }
        }
        x.srcw = Some(srcw);
    }
    let et = if v.len() > 21 { 21 } else { 17 };
    if v.len() > et && v[et].starts_with('[') && et == v.len() - 1 {
        // --il: successor edge types
        x.etype = Some(pairs(&v[et])?.into_iter().map(|p| p.1).collect());
    }
    Ok(x)
}

/// Each issued node's condition code (the IL probe's node `cc`) and the symbol kinds of its first two sources on its
/// sel entry, for the macro-fusion test, and its prologue mark on its IL node; regions traced without --il have no
/// nodes and keep none.
pub fn sel_cc(fns: &mut [Func]) {
    for f in fns {
        for r in &mut f.regions {
            let Some(nodes) = r.nodes.as_mut() else { continue };
            let at: HashMap<i64, usize> = nodes.iter().enumerate().map(|(i, n)| (n.lex, i)).collect();
            for x in &mut r.sel {
                let Some(&i) = at.get(&x.lex) else { continue };
                let n = &mut nodes[i];
                if x.cc.is_none() {
                    x.cc = n.cc;
                }
                if x.srcsk.is_none() {
                    if let Some(w) = n.symw.as_ref().filter(|w| !w.is_empty()) {
                        x.srcsk = Some(w.iter().take(2)
                            .map(|w| w.as_ref().filter(|w| w.len() >= 11).and_then(|w| w[2]).map(|k| k & 0xff))
                            .collect());
                    }
                }
                if x.pro {
                    n.pro = true;
                }
            }
        }
    }
}

/// The functions of an export file.
pub fn load_export(tables: &Tables, path: &str) -> Result<Vec<Func>> {
    let raw = std::fs::read(path).map_err(|e| format!("{}: {}", path, e))?;
    let d: Export = serde_json::from_slice(&raw).map_err(|e| format!("{}: {}", path, e))?;
    if let Some(r) = &d.oprows {
        tables.install_oprows(r)?;
    }
    let fusion = matches!(d.c2.as_str(), "19.29.30159-x64" | "19.38.33145-x64");
    let mut fns = d.functions;
    if fusion {
        for r in fns.iter_mut().flat_map(|f| &mut f.regions) {
            r.fusion.get_or_insert(true);
        }
    }
    sel_cc(&mut fns);
    Ok(fns)
}

/// The decoder class (K8) or issue port and throughput (Atom) of entries that lack them, from the tables.
pub fn complete(tables: &Tables, sel: &mut [SelEntry], model: Model, k8: &mut Option<Vec<super::tables::Row>>) -> Result<()> {
    for x in sel {
        match model {
            Model::K8 if x.dec.is_none() => {
                if k8.is_none() {
                    *k8 = Some(tables.k8_table()?.rows);
                }
                let rows = k8.as_deref().unwrap_or(&[]);
                x.dec = Some(super::cost::k8_decoder(rows, x.opc, x.srck.as_deref().unwrap_or(&[]), x.dstk.as_deref().unwrap_or(&[])));
            }
            Model::Atom if x.port.is_none() || x.thr.is_none() => {
                let v = super::cost::View::of_sel(x);
                x.port.get_or_insert(super::cost::atom_port(tables, &v)?);
                x.thr.get_or_insert(super::cost::atom_throughput(tables, &v)?);
            }
            _ => {}
        }
    }
    Ok(())
}

/// The simulation options a region's own facts give.
pub fn opts(r: &Region, model: Model) -> SimOpts {
    SimOpts {
        fusion: r.fusion.unwrap_or(false),
        prolog: r.prolog.unwrap_or([0; 3]),
        prolog_max: r.prolog_max.unwrap_or(super::sim::PROLOG_MAX),
        ..SimOpts::new(model)
    }
}
