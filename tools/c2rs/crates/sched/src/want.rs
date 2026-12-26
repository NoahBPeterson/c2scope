//! schedwant.analyse: the DAG perturbations of one region replayed and ranked against the wanted order (sched.md,
//! sched17.md 6.3). The region comes from Python (schedwant.analyse_rust): an x86 Region (its replay is x86.rs) or
//! an x64 Region17 (replay17 + sim17.rs); the moves of a Region17 (a DAG rebuilt from moved IL each) are computed in
//! Python and passed in. The text is analyse()'s, line for line.

use crate::sim17::{simulate, Sel};
use crate::x86::{Edge, Fail, Node, Region};
use rayon::prelude::*;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fmt::Write;

const LATE: i64 = 1 << 30;
const FWD: i64 = 1 << 29;
const MEM: i64 = 0xe0;
const ETYPE: [(i64, &str); 8] = [(1, "true"), (2, "anti"), (4, "output"), (0x20, "mem-true"), (0x40, "mem-anti"),
                                 (0x80, "mem-output"), (0x2000, "volatile"), (0x80000, "control")];

pub fn etype(t: i64) -> String {
    let v: Vec<&str> = ETYPE.iter().filter(|(b, _)| t & b != 0).map(|(_, n)| *n).collect();
    if v.is_empty() { format!("{:x}", t) } else { v.join("+") }
}

fn int(v: Option<&Value>) -> Option<i64> {
    v.and_then(|x| x.as_i64().or_else(|| x.as_bool().map(|b| b as i64)))
}

fn ints(v: Option<&Value>) -> Vec<i64> {
    v.and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|y| int(Some(y))).collect()).unwrap_or_default()
}

fn edge(v: &Value) -> Edge {
    let a = ints(Some(v));
    (a[0], a[1], a[2], a[3])
}

/// An x64 region (Region17): sel entries by lexical index, nn
pub struct R17 {
    pub sel: Vec<(i64, Sel, i64)>,
    pub nn: i64,
    pub model: String,
}

impl R17 {
    /// schedwant.replay17 -> (order, {lex: static})
    pub fn replay(&self, edges: &[Edge], nsd: &HashMap<i64, i64>) -> (Vec<i64>, HashMap<i64, i64>) {
        let ex = self.nn + 1;
        let mut succ: HashMap<i64, Vec<(i64, i64, i64)>> = HashMap::new();
        for &(a, b, lat, ty) in edges {
            succ.entry(a).or_default().push((b, lat, ty));
        }
        let mut keys: Vec<i64> = self.sel.iter().map(|x| x.0).collect();
        if !keys.contains(&0) {
            keys.push(0);
        }
        keys.sort();
        keys.dedup();
        let mut ht: HashMap<i64, i64> = HashMap::new();
        ht.insert(ex, 0);
        for &t in keys.iter().rev() {
            let m = succ.get(&t).map(|v| v.iter().filter(|e| e.2 & FWD == 0).map(|e| ht.get(&e.0).cloned().unwrap_or(0) + (e.1 & 0xffff))
                .max()).flatten().unwrap_or(0);
            ht.insert(t, 1 + m);
        }
        let mut crit: HashSet<i64> = HashSet::new();
        crit.insert(0);
        for &t in &keys {
            if crit.contains(&t) {
                if let Some(v) = succ.get(&t) {
                    for &(b, lat, ty) in v {
                        if ty & LATE == 0 && ht[&t] == ht.get(&b).cloned().unwrap_or(0) + (lat & 0xffff) + 1 {
                            crit.insert(b);
                        }
                    }
                }
            }
        }
        let mut prio = HashMap::new();
        let mut out: Vec<Sel> = vec![];
        for (t, x0, flags) in &self.sel {
            let t = *t;
            let ss = succ.get(&t).cloned().unwrap_or_default();
            let ns = (ss.iter().filter(|e| e.2 & LATE == 0).count() as i64 + nsd.get(&t).cloned().unwrap_or(0)).max(0);
            let f = *flags;
            let c = crit.contains(&t) as i64;
            let p = ((f >> 1 & 1) << 23) + ((f >> 2 & 1) << 15) + (x0.stat & 1) + (ht[&t].min(0xffff) << 5) + (ns << 10) + (c << 1);
            prio.insert(t, p);
            let mut x = x0.clone();
            x.stat = p;
            x.dyn_ = Some(p);
            x.node = Some(t);
            x.flags = (f & !1) | c;
            x.succ = ss.iter().map(|e| (e.0, e.1)).collect();
            out.push(x);
        }
        out.sort_by_key(|x| x.lex);
        (simulate(&out, 3, false, true, &self.model).unwrap_or_default(), prio)
    }
}

pub enum Reg {
    X86(Region),
    X64(R17),
}

impl Reg {
    fn replay(&self, edges: &[Edge], nsd: &HashMap<i64, i64>) -> Result<(Vec<i64>, HashMap<i64, i64>), Fail> {
        match self {
            Reg::X86(r) => r.replay(edges, nsd),
            Reg::X64(r) => Ok(r.replay(edges, nsd)),
        }
    }
}

fn prefix(a: &[i64], b: &[i64]) -> usize {
    a.iter().zip(b.iter()).take_while(|(x, y)| x == y).count()
}

struct Single {
    label: String,
    kind: String,
    drop: Vec<Edge>,
    nsd: Vec<(i64, i64)>,
    extra: Vec<Edge>,
}

/// The request schedwant.analyse_rust writes; prints what analyse() prints.
pub fn analyse(req: &Value, out: &mut String) -> Result<(), Fail> {
    let is64 = req["arch"].as_str() == Some("x64");
    let mut keys = vec![];
    let mut lexof: HashMap<i64, i64> = HashMap::new();
    let mut names: HashMap<i64, String> = HashMap::new();
    let mut istore: HashSet<i64> = HashSet::new();
    let reg: Reg;
    let edges: Vec<Edge> = req["edges"].as_array().map(|a| a.iter().map(edge).collect()).unwrap_or_default();
    for nd in req["nodes"].as_array().cloned().unwrap_or_default() {
        let t = int(nd.get("t")).unwrap();
        keys.push(t);
        lexof.insert(t, int(nd.get("lex")).unwrap_or(0));
        names.insert(t, nd["name"].as_str().unwrap_or("").to_string());
        if nd["istore"].as_bool() == Some(true) {
            istore.insert(t);
        }
    }
    if is64 {
        let sel = req["sel"].as_array().cloned().unwrap_or_default().iter()
            .map(|x| (int(x.get("lex")).unwrap_or(0), Sel::from_value(x), int(x.get("flags")).unwrap_or(0))).collect();
        reg = Reg::X64(R17 { sel, nn: int(req.get("nn")).unwrap_or(0), model: req["model"].as_str().unwrap_or("k8").to_string() });
    } else {
        let mut n = HashMap::new();
        for nd in req["nodes"].as_array().cloned().unwrap_or_default() {
            let g = |k: &str| int(nd.get(k)).unwrap_or(0);
            n.insert(int(nd.get("t")).unwrap(), Node {
                lex: g("lex"), ht: g("ht"), ns: g("ns"), prio: g("prio"), fl: g("fl"), est: g("est"), unit: g("unit"),
                op: g("op"), x: nd.get("x").filter(|v| v.is_array()).map(|v| ints(Some(v))),
            });
        }
        let cost: HashMap<i64, (i64, i64, i64)> = req["cost"].as_array().cloned().unwrap_or_default().iter().map(|r| {
            let v = ints(Some(r));
            (v[0], (v[1], v[2], v[3]))
        }).collect();
        let mut rows = vec![(0, 0, 0x300); cost.keys().max().map(|&m| m as usize + 1).unwrap_or(0)];
        for (&op, &r) in &cost {
            rows[op as usize] = r;
        }
        let mut params = crate::c2sched::Params::from_value(req);
        params.cost = rows;
        reg = Reg::X86(Region {
            keys: keys.clone(),
            n,
            edges: edges.clone(),
            brk: req["brk"].as_array().cloned().unwrap_or_default().iter().map(|p| {
                let v = ints(Some(p));
                (v[0], v[1])
            }).collect(),
            ekind: req["ekind"].as_array().cloned().unwrap_or_default().iter().map(|p| {
                let v = ints(Some(p));
                ((v[0], v[1]), v[2])
            }).collect(),
            p5: req["p5"].as_bool().unwrap_or(false),
            p5_paren: req["p5_paren"].as_i64().unwrap_or(0x263),
            p5_opmax: req["p5_opmax"].as_i64().unwrap_or(0x246),
            cycles: req["cycles"].as_bool().unwrap_or(true),
            cost,
            hwt: ints(req.get("hwt")),
            params,
        });
    }
    let inn: HashSet<i64> = keys.iter().cloned().collect();
    let order = ints(req.get("order"));
    let want = ints(req.get("want"));
    let depth = int(req.get("depth")).unwrap_or(2);
    let top = int(req.get("top")).unwrap_or(12);
    let cycles = req["cycles"].as_bool().unwrap_or(true);
    let l = |t: i64| lexof.get(&t).cloned().unwrap_or(t);
    let lj = |v: &[i64]| v.iter().map(|&t| l(t).to_string()).collect::<Vec<_>>().join(" ");
    let nsd0 = HashMap::new();
    let (base, prio) = reg.replay(&edges, &nsd0)?;
    let _ = writeln!(out, "   traced order : {}", lj(&order));
    let _ = writeln!(out, "   replayed     : {}{}", lj(&base), if base == order {
        "  (= traced)".to_string()
    } else {
        format!("  (model differs from the trace{}: its answers are not reliable)", if cycles { "" } else {
            "; replayed by the priority shortcut, the build's P5 pairing / AGI model is not" })
    });
    let _ = writeln!(out, "   wanted       : {}", lj(&want));
    let p0 = prefix(&base, &want);
    if base == want {
        let _ = writeln!(out, "   the replay already gives the wanted order");
        return Ok(());
    }
    if p0 >= base.len() {
        let _ = writeln!(out, "   the replay stops after {} of {} nodes", base.len(), want.len());
        return Ok(());
    }
    let (x, y) = (base[p0], want[p0]);
    let nm = |t: i64| names.get(&t).cloned().unwrap_or_default();
    let pr = |t: i64| prio.get(&t).cloned().ok_or_else(|| Fail(format!("KeyError: {}", t)));
    let _ = writeln!(out, "   first difference at position {}: the scheduler issues {} (prio {:x}), the original {} (prio {:x})",
                     p0, nm(x), pr(x)?, nm(y), pr(y)?);
    if pr(x)? == pr(y)? {
        let _ = writeln!(out, "   equal priority: the lexical (pre-schedule) order decides. Besides the perturbations below, the fix is\n   that order itself: statement order, or for register-allocator reloads / spill stores (operands like\n   `t883` with no source name) the order the allocator inserts them (regalloc.md 3.6.9, rasim --predict)");
    }
    let mut nodes = keys.clone();
    nodes.sort_by_key(|&t| l(t));
    let mut edits: Vec<Single> = vec![];
    for &t in &nodes {
        let mem: Vec<Edge> = edges.iter().cloned().filter(|e| (e.0 == t || e.1 == t) && e.3 & MEM != 0).collect();
        if !mem.is_empty() {
            edits.push(Single { label: format!("unalias:{}", l(t)), kind: "unalias".into(), drop: mem, nsd: vec![], extra: vec![] });
        }
        if istore.contains(&t) {
            let have: HashSet<(i64, i64)> = edges.iter().map(|e| (e.0, e.1)).collect();
            let add: Vec<Edge> = nodes.iter().cloned().filter(|&o| o != t && istore.contains(&o))
                .map(|o| if l(o) < l(t) { (o, t, 0, 0x80) } else { (t, o, 0, 0x80) })
                .filter(|e| !have.contains(&(e.0, e.1))).collect();
            if !add.is_empty() {
                edits.push(Single { label: format!("alias:{}", l(t)), kind: "alias".into(), drop: vec![], nsd: vec![], extra: add });
            }
        }
        edits.push(Single { label: format!("ns:{}+1", l(t)), kind: "ns+1".into(), drop: vec![], nsd: vec![(t, 1)], extra: vec![] });
        edits.push(Single { label: format!("ns:{}-1", l(t)), kind: "ns-1".into(), drop: vec![], nsd: vec![(t, -1)], extra: vec![] });
    }
    let nsingles = edits.len();
    for e in &edges {
        if inn.contains(&e.0) && inn.contains(&e.1) {
            let kind = format!("cut-{}", if e.3 & MEM != 0 { "memory" } else if e.3 & 1 != 0 { "true" } else if e.3 & 2 != 0 { "anti" } else { "output" });
            edits.push(Single { label: format!("cut:{}>{}({})", l(e.0), l(e.1), etype(e.3)), kind, drop: vec![*e], nsd: vec![], extra: vec![] });
            if e.3 & 0x20 != 0 && e.2 > 0 && !is64 {
                // a store -> reload edge with latency 0 (schedwant.py `lat0`)
                edits.push(Single { label: format!("lat0:{}>{}", l(e.0), l(e.1)), kind: "lat0".into(), drop: vec![*e], nsd: vec![],
                                    extra: vec![(e.0, e.1, 0, e.3)] });
            }
        }
    }
    let mut combos: Vec<Vec<usize>> = (0..edits.len()).map(|k| vec![k]).collect();
    if depth >= 2 {
        let after = |s: &str| s.find(':').map(|k| s[k + 1..].to_string()).unwrap_or_default();
        for a in 0..nsingles {
            for b in a + 1..nsingles {
                let (x, y) = (&edits[a], &edits[b]);
                let ks: HashSet<&str> = [x.kind.as_str(), y.kind.as_str()].into_iter().collect();
                let au: HashSet<&str> = ["alias", "unalias"].into_iter().collect();
                if ks != au || after(&x.label) != after(&y.label) {
                    combos.push(vec![a, b]);
                }
            }
        }
    }
    // (ok, prefix, -len, labels, kinds, order)
    let replays: Vec<Result<Vec<i64>, Fail>> = combos.par_iter().map(|c| {
        let mut drop: HashSet<Edge> = HashSet::new();
        let mut nsd: HashMap<i64, i64> = HashMap::new();
        let mut extra: Vec<Edge> = vec![];
        for &k in c {
            let x = &edits[k];
            drop.extend(x.drop.iter().cloned());
            extra.extend(x.extra.iter().cloned());
            for &(t, v) in &x.nsd {
                *nsd.entry(t).or_insert(0) += v;
            }
        }
        let mut es: Vec<Edge> = edges.iter().cloned().filter(|e| !drop.contains(e)).collect();
        es.extend(extra);
        reg.replay(&es, &nsd).map(|r| r.0)
    }).collect();
    let mut res: Vec<(bool, usize, i64, Vec<String>, Vec<String>, Vec<i64>)> = vec![];
    for (c, o) in combos.iter().zip(replays) {
        let o = o?;
        res.push((o == want, prefix(&o, &want), -(c.len() as i64), c.iter().map(|&k| edits[k].label.clone()).collect(),
                  c.iter().map(|&k| edits[k].kind.clone()).collect(), o));
    }
    for m in req["moves"].as_array().cloned().unwrap_or_default() {
        let label = m[0].as_str().unwrap_or("").to_string();
        let o = ints(m.get(1));
        res.push((o == want, prefix(&o, &want), -1, vec![label], vec!["move".into()], o));
    }
    res.sort_by_key(|r| (!r.0, -(r.1 as i64), -r.2));
    let nfull = res.iter().filter(|r| r.0).count();
    let _ = writeln!(out, "   {} of {} perturbations give the wanted order; best partial: {} of {} positions (traced DAG: {})",
                     nfull, res.len(), res.iter().map(|r| r.1).max().unwrap_or(0), want.len(), p0);
    if nfull == 0 {
        let _ = writeln!(out, "   (no DAG change of this size explains it: the pre-schedule order itself may differ, i.e. an operand sort\n    (symkeys.py sites, sulever.py) or the front end's statement order; compare c2trace.py il --at @Schedule@8)");
    }
    let mut shown = 0;
    for r in &res {
        if shown >= top || (!r.0 && r.1 <= p0) {
            break;
        }
        shown += 1;
        let tag = if r.0 { "WANTED".to_string() } else { format!("{:2}/{:<3}", r.1, want.len()) };
        let tail = if r.0 { String::new() } else { format!("-> {}", lj(&r.5)) };
        let _ = writeln!(out, "   {} {:<40} {}", tag, r.3.join(" + "), tail);
    }
    let mut kinds: Vec<String> = vec![];
    for r in res.iter().take(shown as usize) {
        for k in &r.4 {
            if !kinds.contains(k) {
                kinds.push(k.clone());
            }
        }
    }
    if !kinds.is_empty() {
        let _ = writeln!(out, "   meaning:");
        for k in &kinds {
            let m = req["meaning"].get(k.as_str()).and_then(|v| v.as_str()).ok_or_else(|| Fail(format!("KeyError: {:?}", k)))?;
            let _ = writeln!(out, "     {:<11} {}", k, m);
        }
    }
    if req["show_edges"].as_bool() == Some(true) {
        let _ = writeln!(out, "   edges (from > to: type, latency):");
        for e in &edges {
            if inn.contains(&e.0) {
                let to = if inn.contains(&e.1) { nm(e.1) } else { "exit".to_string() };
                let _ = writeln!(out, "     {} > {}: {}, {}", nm(e.0), to, etype(e.3), e.2);
            }
        }
    }
    Ok(())
}
