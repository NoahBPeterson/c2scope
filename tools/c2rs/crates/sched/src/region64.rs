//! One x64 region in the shape schedwant.py's analysis reads: nodes keyed by lexical index (1..N; 0 the entry, N+1 the
//! exit are not nodes), edges with the entry / exit ones, the traced issue order; the DAG predicted from the region's
//! IL where it gives the traced order, else the traced one (docs/c2/sched17.md 6.3).

use crate::build::Result;
use crate::replay::{E4, Replay};
use crate::x64::alias::AliasInfo;
use crate::x64::dag::{predict_dag, predicted_sel, AliasMode, Predicted};
use crate::x64::log::{complete, opts};
use crate::x64::sim::{simulate, SimOpts};
use crate::x64::tables::Tables;
use crate::x64::types::{Model, Region, SelEntry};
use indexmap::IndexMap;
use std::collections::{BTreeMap, HashMap, HashSet};

/// edge type bits of our own: made in the forward pass (no height), after the producer's priority (no nsucc, no
/// critical path either)
pub const LATE: i64 = 1 << 30;
pub const FWD: i64 = 1 << 29;

#[derive(Clone, Copy, Debug)]
pub struct Node64 {
    pub ht: i64,
    pub ns: i64,
    pub prio: i64,
    pub fl: i64,
}

pub enum How {
    Predicted,
    Traced,
    /// the traced DAG, and even its replay differs
    TracedReplayDiffers,
}

impl How {
    pub fn text(&self) -> &'static str {
        match self {
            How::Predicted => "predicted from the IL",
            How::Traced => "traced",
            How::TracedReplayDiffers => "traced (replay differs)",
        }
    }
}

/// What a replay of another DAG keeps from the region.
pub struct Sim {
    pub model: Model,
    opts: SimOpts,
    pub nn: i64,
    pub sel: BTreeMap<i64, SelEntry>,
}

impl Sim {
    /// Static priorities (1.5) of the nodes `sel` over `edges` (from, to, latency word, type; 0 = entry, nn + 1 = exit),
    /// B / L / S kept from each entry; then the replay.
    pub fn replay(&self, sel: &BTreeMap<i64, SelEntry>, edges: &[E4], nn: i64, nsd: &HashMap<i64, i64>) -> Replay {
        let ex = nn + 1;
        let mut succ: HashMap<i64, Vec<(i64, i64, i64)>> = HashMap::new();
        for &(a, b, lat, ty) in edges {
            succ.entry(a).or_default().push((b, lat, ty));
        }
        let mut keys: Vec<i64> = sel.keys().copied().collect();
        if !sel.contains_key(&0) {
            keys.push(0);
        }
        keys.sort();
        let empty = vec![];
        let of = |t: &i64| succ.get(t).unwrap_or(&empty);
        let mut ht: HashMap<i64, i64> = HashMap::from([(ex, 0)]);
        for &t in keys.iter().rev() {
            let m = of(&t).iter().filter(|e| e.2 & FWD == 0).map(|e| ht.get(&e.0).copied().unwrap_or(0) + (e.1 & 0xffff)).max();
            ht.insert(t, 1 + m.unwrap_or(0));
        }
        let mut crit: HashSet<i64> = HashSet::from([0]);
        for &t in &keys {
            if crit.contains(&t) {
                for &(b, lat, ty) in of(&t) {
                    if ty & LATE == 0 && ht[&t] == ht.get(&b).copied().unwrap_or(0) + (lat & 0xffff) + 1 {
                        crit.insert(b);
                    }
                }
            }
        }
        let mut prio = HashMap::new();
        let mut out = vec![];
        for (&t, x0) in sel {
            let ss = of(&t);
            let ns = (ss.iter().filter(|e| e.2 & LATE == 0).count() as i64 + nsd.get(&t).copied().unwrap_or(0)).max(0);
            let (f, c) = (x0.flags, crit.contains(&t) as i64);
            // B, L from the node's flags, S (a store of type class 5) from its static priority; the fields are added,
            // not or-ed: 32 successors carry into L as in the DLL
            let p = ((f >> 1 & 1) << 23) + ((f >> 2 & 1) << 15) + (x0.stat & 1) + (ht[&t].min(0xffff) << 5) + (ns << 10) + (c << 1);
            prio.insert(t, p);
            let mut x = x0.clone();
            (x.stat, x.dyn_, x.height, x.node) = (p, Some(p), ht[&t], Some(t));
            x.flags = (f & !1) | c;
            x.succ = ss.iter().map(|e| (e.0, e.1)).collect();
            x.etype = Some(ss.iter().map(|e| e.2 & !(LATE | FWD)).collect());
            out.push(x);
        }
        let order = simulate(&out, self.opts, None).unwrap_or_default();
        Replay { order, prio }
    }
}

pub struct Graph64 {
    pub nodes: IndexMap<i64, Node64>,
    pub edges: Vec<E4>,
    pub order: Vec<i64>,
    pub sim: Sim,
    pub txt: HashMap<i64, String>,
    /// the tuple id of each node
    pub tid: IndexMap<i64, String>,
    pub how: How,
    /// nodes whose recomputed static priority is the traced one
    pub static_same: usize,
    pub region: Region,
    pub info: Option<AliasInfo>,
}

fn etype_bits(p: &Predicted) -> Vec<i64> {
    let ty = p.sel.etype.as_deref().unwrap_or(&[]);
    ty.iter().enumerate().map(|(i, &t)| t | if p.late[i] { LATE } else { 0 } | if p.fwd[i] { FWD } else { 0 }).collect()
}

impl Graph64 {
    pub fn new(tables: &Tables, r: &Region, model: Model, info: Option<AliasInfo>) -> Result<Graph64> {
        let order: Vec<i64> = r.sel.iter().map(|s| s.lex).collect();
        let mut txt = HashMap::new();
        let mut tid = IndexMap::new();
        for n in r.nodes.iter().flatten() {
            match n.il.as_deref().filter(|il| !il.is_empty() && *il != "L") {
                Some(il) => {
                    let mut w = il.splitn(3, char::is_whitespace);
                    let (_, t, rest) = (w.next(), w.next().unwrap_or(""), w.next().unwrap_or(""));
                    txt.insert(n.lex, rest.trim_start().to_string());
                    tid.insert(n.lex, t.to_string());
                }
                None => {
                    txt.insert(n.lex, "label | ".to_string());
                }
            }
        }
        let nn = r.nodes.as_ref().map_or(0, |n| n.len() as i64);
        let o = SimOpts { breaks: true, ..opts(r, model) };
        let mut how = How::Traced;
        let mut sel: Option<Vec<SelEntry>> = None;
        let mut entry: Vec<E4> = vec![];
        if nn > 0 && r.sel.iter().all(|s| s.etype.is_some()) {
            let d = predict_dag(tables, r, AliasMode::Logged, model, info.as_ref())?;
            let ps = predicted_sel(&d);
            let v: Vec<SelEntry> = ps.iter().map(|p| p.sel.clone()).collect();
            if simulate(&v, o, None).as_ref() == Some(&order) {
                how = How::Predicted;
                entry = d.nodes[0].succ.iter().map(|&e| {
                    let e = &d.edges[e];
                    (0, e.to as i64, e.lat | e.brk << 16, e.ty | if e.late { LATE } else { 0 } | if e.fwd { FWD } else { 0 })
                }).collect();
                sel = Some(ps.iter().map(|p| SelEntry { etype: Some(etype_bits(p)), ..p.sel.clone() }).collect());
            }
        }
        let sel = match sel {
            Some(s) => s,
            None => {
                // the traced DAG (a broken breakable edge is not in it)
                let lexof: HashMap<Option<i64>, i64> = r.sel.iter().map(|s| (s.node, s.lex)).collect();
                let ex = if nn > 0 { nn } else { r.sel.len() as i64 } + 1;
                let mut sel: Vec<SelEntry> = r.sel.iter().map(|s| {
                    let mut x = s.clone();
                    x.node = Some(s.lex);
                    x.succ = s.succ.iter().map(|&(to, lat)| (lexof.get(&Some(to)).copied().unwrap_or(ex), lat)).collect();
                    x.etype = Some(s.etype.clone().filter(|v| !v.is_empty()).unwrap_or_else(|| vec![0; s.succ.len()]));
                    x
                }).collect();
                complete(tables, &mut sel, model, &mut None)?;
                let have: HashSet<i64> = sel.iter().flat_map(|s| s.succ.iter().map(|e| e.0)).collect();
                entry = sel.iter().filter(|s| !have.contains(&s.lex)).map(|s| (0, s.lex, 0, 0x80000)).collect();
                if simulate(&sel, o, None).as_ref() != Some(&order) {
                    how = How::TracedReplayDiffers;
                }
                sel
            }
        };
        let nn = nn.max(sel.len() as i64);
        let by: BTreeMap<i64, SelEntry> = sel.iter().map(|s| (s.lex, s.clone())).collect();
        let mut edges = entry;
        for s in &sel {
            let ty = s.etype.clone().unwrap_or_default();
            for (i, &(to, lat)) in s.succ.iter().enumerate() {
                edges.push((s.lex, to, lat, ty.get(i).copied().unwrap_or(0)));
            }
        }
        let nodes = sel.iter().map(|s| (s.lex, Node64 { ht: s.height, ns: s.succ.len() as i64, prio: s.stat, fl: s.flags & 0xff })).collect();
        let sim = Sim { model, opts: o, nn, sel: by };
        let mut g = Graph64 { nodes, edges, order, sim, txt, tid, how, static_same: 0, region: r.clone(), info };
        let got = g.replay(&g.edges, &HashMap::new());
        g.static_same = g.nodes.iter().filter(|(t, n)| got.prio.get(t) == Some(&n.prio)).count();
        Ok(g)
    }

    pub fn replay(&self, edges: &[E4], nsd: &HashMap<i64, i64>) -> Replay {
        self.sim.replay(&self.sim.sel, edges, self.sim.nn, nsd)
    }

    /// Statement moves: each node X moved to just before / after another node Y in the IL, the DAG rebuilt from the
    /// moved IL (predict_dag) and scheduled. Only when the region's DAG is the predicted one, and only moves that cross
    /// no register dependence of X (true: the moved code computes the same values); memory edges may be crossed, which
    /// is the source edit (a store or load moved past others). -> [(label, order in this region's numbering)]
    pub fn moves(&self, tables: &Tables) -> Result<Vec<(String, Vec<i64>)>> {
        let Some(recs) = self.region.nodes.as_ref().filter(|n| !n.is_empty() && matches!(self.how, How::Predicted)) else {
            return Ok(vec![]);
        };
        let mut reg_e: HashMap<i64, HashSet<i64>> = HashMap::new();
        for &(a, b, _, ty) in &self.edges {
            if ty & 1 != 0 && self.nodes.contains_key(&a) && self.nodes.contains_key(&b) {
                reg_e.entry(a).or_default().insert(b);
                reg_e.entry(b).or_default().insert(a);
            }
        }
        let mut lexes: Vec<i64> = recs.iter().map(|n| n.lex).collect();
        lexes.sort();
        let Some(&last) = lexes.last() else { return Ok(vec![]) };
        let mut limit = 40i64;
        if lexes.len() as i64 > 2 * limit {
            limit = (limit / 3).max(4); // a long region: shorter moves (cost: one DAG each)
        }
        let mut keys: Vec<i64> = self.nodes.keys().copied().collect();
        keys.sort();
        let mut seen: HashSet<Vec<i64>> = HashSet::new();
        let mut todo: Vec<(String, Vec<i64>, i64, HashSet<i64>)> = vec![];
        for &x in keys.iter().filter(|&&x| x != last) {
            for &y in &keys {
                if y == x || (y == last && y < x) {
                    continue;
                }
                for before in [true, false] {
                    let (mut lo, mut hi) = if y < x { (y, x - 1) } else { (x + 1, y) };
                    if before && y > x {
                        hi = y - 1;
                    }
                    if !before && y < x {
                        lo = y + 1;
                    }
                    if lo > hi || hi - lo + 1 > limit || (y == last && !before) {
                        continue;
                    }
                    if reg_e.get(&x).is_some_and(|s| (lo..=hi).any(|z| s.contains(&z))) {
                        continue;
                    }
                    let mut seq: Vec<i64> = lexes.iter().copied().filter(|&n| n != x).collect();
                    let Some(k) = seq.iter().position(|&n| n == y) else { continue };
                    seq.insert(if before { k } else { k + 1 }, x);
                    if seq == lexes || !seen.insert(seq.clone()) {
                        continue;
                    }
                    todo.push((format!("move:{}{}{}", x, if before { '<' } else { '>' }, y), seq, x, (lo..=hi).collect()));
                }
            }
        }
        use rayon::prelude::*;
        let got: Vec<Option<(String, Vec<i64>)>> = todo
            .par_iter()
            .map(|(label, seq, x, crossed)| {
                let o = self.moved(tables, seq, Some((*x, crossed)))?;
                Some((label.clone(), o))
            })
            .collect();
        Ok(got.into_iter().flatten().collect())
    }

    /// The issue order of the region with its IL tuples in the order `seq` (old lexical indices). The registers stay the
    /// traced allocation's, so the register anti / output edges between tuples whose order the new one changes are left
    /// out: `crossed` (X, the nodes it moved past), else every pair whose order flipped. In old numbering; None when the
    /// DAG cannot be made.
    pub fn moved(&self, tables: &Tables, seq: &[i64], crossed: Option<(i64, &HashSet<i64>)>) -> Option<Vec<i64>> {
        self.moved_with(tables, &self.region, seq, crossed)
    }

    /// `moved` with the region's IL replaced by `from` (schedil's renamed registers).
    pub fn moved_with(&self, tables: &Tables, from: &Region, seq: &[i64], crossed: Option<(i64, &HashSet<i64>)>) -> Option<Vec<i64>> {
        let new: HashMap<i64, i64> = seq.iter().enumerate().map(|(k, &old)| (old, k as i64 + 1)).collect();
        let back: HashMap<i64, i64> = new.iter().map(|(&o, &n)| (n, o)).collect();
        let mut r = from.clone();
        for n in r.nodes.iter_mut().flatten() {
            n.lex = *new.get(&n.lex)?;
        }
        for x in &mut r.sel {
            x.lex = new.get(&x.lex).copied().unwrap_or(x.lex);
        }
        if let Some(k) = &r.kill {
            r.kill = Some(k.iter().map(|(k, v)| {
                let n: i64 = k.parse().unwrap_or(0);
                (new.get(&n).copied().unwrap_or(n).to_string(), v.clone())
            }).collect());
        }
        let d = predict_dag(tables, &r, AliasMode::Logged, self.sim.model, self.info.as_ref()).ok()?;
        let sel: BTreeMap<i64, SelEntry> = predicted_sel(&d).into_iter().map(|p| (p.sel.lex, p.sel)).collect();
        let pos: HashMap<i64, usize> = {
            let mut v: Vec<i64> = seq.to_vec();
            v.sort();
            v.into_iter().enumerate().map(|(k, t)| (t, k)).collect()
        };
        let moved = crossed.map(|(x, c)| (new.get(&x).copied().unwrap_or(0), c.iter().filter_map(|z| new.get(z).copied()).collect::<HashSet<i64>>()));
        let mut edges = vec![];
        for (a, node) in d.nodes.iter().enumerate().take(d.nodes.len().saturating_sub(1)) {
            let a = a as i64;
            for &e in &node.succ {
                let e = &d.edges[e];
                let b = e.to as i64;
                if e.ty & 7 != 0 && e.ty & !7 == 0 {
                    let dropped = match &moved {
                        Some((xs, cs)) => (a == *xs && cs.contains(&b)) || (b == *xs && cs.contains(&a)),
                        None => match (back.get(&a), back.get(&b)) {
                            (Some(oa), Some(ob)) => (pos.get(oa) < pos.get(ob)) != (a < b),
                            _ => false,
                        },
                    };
                    if dropped {
                        continue;
                    }
                }
                edges.push((a, b, e.lat | e.brk << 16, e.ty | if e.late { LATE } else { 0 } | if e.fwd { FWD } else { 0 }));
            }
        }
        let got = self.sim.replay(&sel, &edges, d.nodes.len() as i64 - 2, &HashMap::new()).order;
        if got.is_empty() {
            return None;
        }
        got.iter().map(|t| back.get(t).copied()).collect()
    }
}
