//! The x86 and Xbox 360 scheduler driven by a DAG: heights, static priorities with the build's _SchmdHWT row, then
//! the P6 state machine, the 13.00.9044 Pentium model or the Xenon issue model. A region's DAG can be edited (schedwant.py's perturbations) and replayed.

use crate::build::{static_prio, Hwt, Model, Sched};
use crate::models::{p5_pairable, region_cfg, Dag, P6, P6Cfg, Units, Xenon, CONTROL, K_CONTROL};
use crate::x86log::{Edge, Node, Region, Result, Tid};
use indexmap::IndexMap;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// (from, to, latency, type)
pub type E4 = (Tid, Tid, i64, i64);

/// The tuple key of an extra node the Xbox 360 perturbations add.
pub const PSEUDO: Tid = -1;

#[derive(Clone)]
pub struct Graph {
    pub nodes: IndexMap<Tid, Node>,
    pub edges: Vec<E4>,
    /// the issued order
    pub order: Vec<Tid>,
    /// SchmdDepIsBreakable's kind of each edge; address edges (>= 0x10, the Pentium model) drive AGI
    pub ekind: IndexMap<(Tid, Tid), i64>,
    /// every breakable edge (kind != 0; sched.md rule 8) does not hold its consumer back
    pub brk: HashSet<(Tid, Tid)>,
    pub hwt: Hwt,
    pub model: Model,
    pub rates: HashMap<i64, i64>,
    pub m: Arc<Machine>,
}

/// The build's part of a replay, loaded once.
pub struct Machine {
    pub delay_cmp: Option<[i64; 3]>,
    pub p5_paren: i64,
    pub p5_opmax: i64,
    /// OpSchedInfo rows of the opcodes a region has
    pub cost: HashMap<i64, (i64, i64, i64)>,
    pub xenon: Option<Arc<Xenon>>,
}

pub struct Replay {
    pub order: Vec<Tid>,
    pub prio: HashMap<Tid, i64>,
}

impl Graph {
    pub fn new(b: &Sched, r: &Region, xenon: Option<Arc<Xenon>>) -> Result<Graph> {
        let nodes: IndexMap<Tid, Node> = r.nodes.iter().filter(|(&t, _)| t != 0).map(|(&t, n)| (t, n.clone())).collect();
        let edges: Vec<E4> = r.edges.iter().map(|e| (e.from, e.to, e.lat, e.typ)).collect();
        let order = r.order();
        let (hwt, model) = region_cfg(b, r.cpu);
        let mut ekind: IndexMap<(Tid, Tid), i64> = r.edges.iter().map(|e| ((e.from, e.to), e.kind & 0x1f)).collect();
        if !r.marked {
            // a log without the marks (hook 6): the edges this trace broke
            let at: HashMap<Tid, usize> = order.iter().enumerate().map(|(k, &t)| (t, k)).collect();
            for (&(a, to), k) in ekind.iter_mut() {
                *k = matches!((at.get(&a), at.get(&to)), (Some(x), Some(y)) if y < x) as i64;
            }
        }
        let brk = ekind.iter().filter(|(&(a, to), &k)| k != 0 && nodes.contains_key(&a) && nodes.contains_key(&to)).map(|(&e, _)| e).collect();
        let mut cost = HashMap::new();
        if model != Model::Xenon {
            for n in nodes.values() {
                cost.insert(n.op, b.op_cost(n.op)?);
            }
        }
        let m = Arc::new(Machine { delay_cmp: b.delay_cmp, p5_paren: b.p5_paren, p5_opmax: b.p5_opmax, cost, xenon });
        Ok(Graph { nodes, edges, order, ekind, brk, hwt, model, rates: r.rates.clone(), m })
    }

    /// A copy whose DAG has one more node, PSEUDO: a code-less pseudo-op (op2f5, unit 0) at lex pos + 1, the nodes
    /// after it moved one lex up (an Xbox 360 perturbation: barrier@X, slot@X).
    pub fn with_pseudo(&self, pos: i64) -> Graph {
        let mut g = self.clone();
        for n in g.nodes.values_mut() {
            if n.lex > pos {
                n.lex += 1;
            }
        }
        g.nodes.insert(PSEUDO, Node { lex: pos + 1, op: 0x2f5, ..Default::default() });
        g
    }

    /// A copy without node t (noslot:X, a code-less node removed).
    pub fn without(&self, t: Tid) -> Graph {
        let mut g = self.clone();
        g.nodes.shift_remove(&t);
        g
    }

    /// The edge list with what DagBuildGraph adds: a node a perturbation left without a predecessor is ordered after
    /// the closest earlier control point (DagMakeControlDep; none: the entry, no edge), one left without a successor
    /// before the next control point (DagMakeControlPoint; the exit is 0).
    fn connected(&self, edges: &[E4]) -> Vec<E4> {
        let gone = |f: fn(&E4) -> Tid| -> HashSet<Tid> {
            let now: HashSet<Tid> = edges.iter().map(f).collect();
            self.edges.iter().map(f).filter(|t| !now.contains(t)).collect()
        };
        let (from, to) = (gone(|e| e.0), gone(|e| e.1));
        let mut out = edges.to_vec();
        if from.is_empty() && to.is_empty() {
            return out;
        }
        let n = &self.nodes;
        let mut order: Vec<Tid> = n.keys().copied().collect();
        order.sort_by_key(|t| n[t].lex);
        let cps: Vec<Tid> = order.iter().copied().filter(|t| n[t].fl & CONTROL != 0).collect();
        for &t in order.iter().filter(|t| to.contains(t)) {
            if let Some(&cp) = cps.iter().rev().find(|c| n[*c].lex < n[&t].lex) {
                out.push((cp, t, 0, K_CONTROL));
            }
        }
        let lead: HashSet<Tid> = out.iter().map(|e| e.0).collect();
        for &t in order.iter().filter(|t| from.contains(t) && !lead.contains(t)) {
            let cp = cps.iter().copied().find(|c| n[c].lex > n[&t].lex).unwrap_or(0);
            out.push((t, cp, 0, K_CONTROL));
        }
        out
    }

    fn dag(&self, edges: &[E4]) -> Dag {
        let list: Vec<Edge> = edges
            .iter()
            .map(|&(from, to, lat, typ)| Edge { from, to, lat, typ, plat: 0, kind: self.ekind.get(&(from, to)).copied().unwrap_or(0) })
            .collect();
        Dag::build(&self.nodes, &list, &[], true)
    }

    /// {(producer, consumer)}: the edges that hold the consumer back, those marking a break adds included (the
    /// consumer inherits the producer's own predecessors: sched.md rule 8).
    pub fn holds(&self) -> HashSet<(Tid, Tid)> {
        if self.model != Model::P6 {
            return self
                .edges
                .iter()
                .map(|e| (e.0, e.1))
                .filter(|p| self.nodes.contains_key(&p.0) && self.nodes.contains_key(&p.1) && !self.brk.contains(p))
                .collect();
        }
        self.dag(&self.edges).holds()
    }

    /// Issue order under rules 5-8 for this edge list (nsd: extra successor counts).
    pub fn replay(&self, edges: &[E4], nsd: &HashMap<Tid, i64>) -> Result<Replay> {
        let p6 = self.model == Model::P6;
        let joined;
        let edges = if p6 {
            joined = self.connected(edges);
            &joined[..]
        } else {
            edges
        };
        let n = &self.nodes;
        let dag = p6.then(|| self.dag(edges));
        let ns0 = p6.then(|| self.dag(&self.edges).nsucc);
        let mut succ: HashMap<Tid, Vec<(Tid, i64)>> = HashMap::new();
        let mut pred: HashMap<Tid, HashSet<Tid>> = HashMap::new();
        let mut lat_in: HashMap<Tid, Vec<(Tid, i64)>> = HashMap::new();
        for &(a, b, lat, _) in edges {
            succ.entry(a).or_default().push((b, lat));
            if n.contains_key(&a) && n.contains_key(&b) {
                if !self.brk.contains(&(a, b)) {
                    // a breakable edge does not hold b back (rule 8)
                    pred.entry(b).or_default().insert(a);
                }
                lat_in.entry(b).or_default().push((a, lat));
            }
        }
        // heights: h(t) = 1 + max(h(b) + lat) over t's successors (0 for a non-node), the traced ht without any
        fn height(t: Tid, n: &IndexMap<Tid, Node>, succ: &HashMap<Tid, Vec<(Tid, i64)>>, ht: &mut HashMap<Tid, i64>, depth: usize) -> Result<i64> {
            let Some(node) = n.get(&t) else { return Ok(0) };
            if let Some(&v) = ht.get(&t) {
                return Ok(v);
            }
            if depth > 900 {
                return Err("the DAG has a cycle".into());
            }
            let v = match succ.get(&t) {
                Some(s) if !s.is_empty() => {
                    let mut m = i64::MIN;
                    for &(b, lat) in s {
                        m = m.max(height(b, n, succ, ht, depth + 1)? + lat);
                    }
                    1 + m
                }
                _ => node.ht,
            };
            ht.insert(t, v);
            Ok(v)
        }
        let mut ht = HashMap::new();
        let mut prio = HashMap::new();
        for (&t, x) in n {
            let ns = match &dag {
                Some(d) => d.nsucc.get(&t).copied().unwrap_or(0),
                None => succ.get(&t).map_or(0, |v| v.len() as i64),
            } + nsd.get(&t).copied().unwrap_or(0);
            // the static priority's bit the rule does not give (an x87 store's +1, HWT[6]) is kept from the trace
            let traced_ns = match &ns0 {
                Some(m) => m.get(&t).copied().unwrap_or(0),
                None => x.ns,
            };
            let p0 = static_prio(x.ht, traced_ns, x.fl, &self.hwt);
            let h = height(t, n, &succ, &mut ht, 0)?;
            prio.insert(t, static_prio(h, ns, x.fl, &self.hwt) + if x.prio >= p0 { x.prio - p0 } else { 0 });
        }
        let order = match (self.model, dag) {
            (Model::P6, Some(d)) => self.machine(d, prio.clone())?,
            (Model::P5, _) => self.pentium(&pred, &lat_in, &prio)?,
            _ => self.xenon(&pred, &lat_in, &prio)?,
        };
        Ok(Replay { order, prio })
    }

    /// The P6 state machine --verify checks pick by pick, left alone on this DAG.
    fn machine(&self, dag: Dag, prio: HashMap<Tid, i64>) -> Result<Vec<Tid>> {
        let cost = |op: i64| self.m.cost.get(&op).map_or(0, |c| c.1);
        let mut m = P6::new(&self.nodes, dag, P6Cfg { delay_cmp: self.m.delay_cmp, cost: &cost }, prio);
        let mut out = vec![];
        while out.len() < self.nodes.len() && m.cyc < 100000 {
            match m.pick() {
                None => m.next_cycle(),
                Some(t) => {
                    m.issue(t)?;
                    out.push(t);
                }
            }
        }
        Ok(out)
    }

    fn ready(&self, pred: &HashMap<Tid, HashSet<Tid>>, issued: &HashMap<Tid, i64>) -> Vec<Tid> {
        self.nodes
            .keys()
            .copied()
            .filter(|t| !issued.contains_key(t) && pred.get(t).is_none_or(|p| p.iter().all(|a| issued.contains_key(a))))
            .collect()
    }

    /// The Xbox 360 replay (the model `simulate_xenon` checks pick by pick): each cycle the dynamic priorities of the
    /// ready list are set (static + the unit bonus for a node whose est <= cycle), then up to `rate` slots each take
    /// the first node of the list (dynamic priority descending, lex ascending) whose unit passes the slot test and
    /// whose est <= cycle + max(busy, 0); a node made ready by an earlier slot joins the walk at its static priority.
    /// Costs land after the cycle's picks; every cycle subtracts 1 from every unit's busy counter. The rate is the
    /// trace's per cycle while the replay still issues the traced order, then 2 (8153's stalls, which set it to 0,
    /// are not modelled: port-x360.md 6.2).
    fn xenon(&self, pred: &HashMap<Tid, HashSet<Tid>>, lat_in: &HashMap<Tid, Vec<(Tid, i64)>>, prio: &HashMap<Tid, i64>) -> Result<Vec<Tid>> {
        let x = self.m.xenon.as_ref().ok_or("the Xbox 360 model is not loaded")?;
        let n = &self.nodes;
        let mut busy: Units = (0..x.nunits).map(|u| (u, 0)).collect();
        let mut count = Units::new();
        let (mut issued, mut beff) = (HashMap::new(), HashMap::new());
        let mut out: Vec<Tid> = vec![];
        let mut dynv: HashMap<Tid, i64> = HashMap::new();
        let mut cyc = 0;
        let mut follow = true; // the traced rates hold while the replay issues the traced order
        let est = |t: Tid, issued: &HashMap<Tid, i64>, beff: &HashMap<Tid, i64>| -> i64 {
            lat_in.get(&t).into_iter().flatten().filter_map(|&(a, lat)| issued.get(&a).map(|c| c + beff[&a] + lat)).max().unwrap_or(n[&t].est)
        };
        while out.len() < n.len() && cyc < 100000 {
            for t in self.ready(pred, &issued) {
                let bonus = if est(t, &issued, &beff) <= cyc { x.bonus(busy.get(&x.unit(n[&t].op)).copied().unwrap_or(0)) } else { 0 };
                dynv.insert(t, prio[&t] + bonus);
            }
            let (mut used, mut picks) = (vec![], vec![]);
            follow = follow && self.order.get(..out.len()) == Some(&out[..]);
            let rate = if follow { self.rates.get(&cyc).copied().unwrap_or(2) } else { 2 };
            for _ in 0..rate.max(0) {
                let mut pool = self.ready(pred, &issued);
                pool.sort_by_key(|t| (-dynv.get(t).copied().unwrap_or(prio[t]), n[t].lex));
                let pick = pool.into_iter().find_map(|t| {
                    let u = x.unit(n[&t].op);
                    (x.slot_ok(u, &used, &busy, &count) && est(t, &issued, &beff) <= cyc + busy.get(&u).copied().unwrap_or(0).max(0))
                        .then_some((t, u))
                });
                let Some((t, u)) = pick else { break };
                issued.insert(t, cyc);
                beff.insert(t, busy.get(&u).copied().unwrap_or(0).max(0));
                out.push(t);
                used.push(u);
                picks.push(t);
            }
            for t in picks {
                if let Some(cost) = x.cost(n[&t].op) {
                    let u = x.unit(n[&t].op);
                    let b = busy.entry(u).or_insert(0);
                    *b = (*b).max(0) + cost;
                    *count.entry(u).or_insert(0) += 1;
                }
            }
            cyc += 1;
            for b in busy.values_mut() {
                *b -= 1;
            }
        }
        Ok(out)
    }

    /// The 13.00.9044 Pentium replay (port-1300.md 5), driven by the DAG instead of the trace's events: each cycle
    /// fills slot 0 then slot 1 from the ready list (priority descending, lex ascending; a node is ready once its
    /// non-breakable predecessors have issued). Slot 0 needs units u and u+1 free (busy < 1), slot 1 must pair with
    /// slot 0 (SchmdPairable) and takes u+1; an fdiv waits on its 2-cycle flag, an address edge (break kind >= 0x10)
    /// whose producer is ready with est <= cycle+1 stalls its consumer (SchmdCauseAGI), and right after an fxch an
    /// integer node waits for a ready x87 node (SchmdBadForFPSch, /Ot). est = the latest issued predecessor's cycle
    /// + the edge latency (a node with none: its traced est); a pick needs est <= cycle + max(busy[unit], 0). An issue
    /// adds the op's cost to busy[unit]; every cycle subtracts 1. Slot 1 sees the nodes slot 0's issue freed.
    fn pentium(&self, pred: &HashMap<Tid, HashSet<Tid>>, lat_in: &HashMap<Tid, Vec<(Tid, i64)>>, prio: &HashMap<Tid, i64>) -> Result<Vec<Tid>> {
        let n = &self.nodes;
        let mut agi: HashMap<Tid, Vec<Tid>> = HashMap::new();
        for (&(a, b), &k) in &self.ekind {
            if k >= 0x10 && n.contains_key(&a) && n.contains_key(&b) {
                agi.entry(b).or_default().push(a);
            }
        }
        let word = |t: Tid| n[&t].x.ok_or_else(|| "the P5 model needs the tuple's type word".to_string());
        let row = |op: i64| self.m.cost.get(&op).copied().unwrap_or(crate::build::NO_COST);
        let mut issued: HashMap<Tid, i64> = HashMap::new();
        let mut out = vec![];
        let mut busy = [0i64; 4];
        let (mut cyc, mut fdiv) = (0i64, 0i64);
        let mut last: Option<Tid> = None;
        let est = |t: Tid, issued: &HashMap<Tid, i64>| -> i64 {
            lat_in.get(&t).into_iter().flatten().filter_map(|&(a, lat)| issued.get(&a).map(|c| c + lat)).fold(n[&t].est, i64::max)
        };
        let at = |busy: &[i64; 4], u: i64| busy.get(u as usize).copied().ok_or_else(|| format!("unit {} past the model", u));
        while out.len() < n.len() && cyc < 100000 {
            let mut first: Option<Tid> = None;
            let mut units: Vec<(Tid, i64)> = vec![];
            for slot in 0..2 {
                let mut ready = self.ready(pred, &issued);
                ready.sort_by_key(|t| (-prio[t], n[t].lex));
                let mut pick = None;
                for &t in &ready {
                    let x = &n[&t];
                    if x.op == 0x46 && fdiv > 0 {
                        continue;
                    }
                    let u0 = x.unit & 0xffff;
                    let u = if u0 >= 4 {
                        busy.iter().all(|&b| b < 1).then_some(0)
                    } else if slot == 0 {
                        (at(&busy, u0)? < 1 && at(&busy, u0 + 1)? < 1).then_some(u0)
                    } else {
                        match first {
                            Some(f) if p5_pairable(&|op| row(op).2, &n[&f], x)? => Some(u0 + 1),
                            _ => None,
                        }
                    };
                    let Some(u) = u else { continue };
                    if agi.get(&t).into_iter().flatten().any(|p| ready.contains(p) && est(*p, &issued) <= cyc + 1) {
                        continue;
                    }
                    let mut bad = false;
                    if let Some(l) = last {
                        let ln = &n[&l];
                        if ln.op == 0x5f || (ln.op == self.m.p5_paren && ln.x.map(|x| x[2]) == Some(0x5f)) {
                            let w = word(t)?[0] >> 28;
                            if (0..63).contains(&w) && (1i64 << w) & 0xe != 0 && busy[2] <= 1 {
                                for &y in &ready {
                                    if (word(y)?[0] >> 16) & 0xf000 == 0x4000 && est(y, &issued) <= cyc + 1 {
                                        bad = true;
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    if bad || est(t, &issued) > cyc + at(&busy, u)?.max(0) {
                        continue;
                    }
                    pick = Some((t, u));
                    break;
                }
                let Some((t, u)) = pick else { break };
                issued.insert(t, cyc);
                out.push(t);
                units.push((t, u));
                if slot == 0 {
                    first = Some(t);
                }
            }
            for &(t, u) in &units {
                // the costs land after both slots (SchSchedGraph 15e0d)
                let op = n[&t].op;
                if 0 < op && op < self.m.p5_opmax {
                    let c = row(op).1;
                    let x = busy.get_mut(u as usize).ok_or_else(|| format!("unit {} past the model", u))?;
                    *x = (*x).max(0) + c;
                    if op == 0x46 {
                        fdiv = 2;
                    }
                }
                last = Some(t);
            }
            cyc += 1;
            for b in &mut busy {
                *b -= 1;
            }
            fdiv -= 1;
        }
        Ok(out)
    }
}
