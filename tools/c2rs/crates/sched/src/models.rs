//! The issue models of c2's list scheduler on x86 and the Xbox 360 back ends (docs/c2/sched.md rules 5-8,
//! port-1300.md, port-x360-6251.md 5.1), checked pick by pick against a trace (`--verify`), and the report.

use crate::build::{flags, short, sh, static_prio, Hwt, Model, Sched, XenonKeys};
use crate::x86log::{instr_text, Edge, Event, Func, Node, Region, Result, Tid};
use indexmap::IndexMap;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write;

/// DAGNODE flags: a control point (DagMakeControlPoint)
pub const CONTROL: i64 = 0x20;
/// edge kind bit
pub const K_CONTROL: i64 = 0x80000;
const ISSUE_RATE: usize = 3;

/// The priority row and model of a region (13.00's table switches them for /G6).
pub fn region_cfg(b: &Sched, cpu: Option<i64>) -> (Hwt, Model) {
    match (cpu, b.g6) {
        (Some(6), Some((m, w))) => (w, m),
        _ => (b.hwt, b.model),
    }
}

#[derive(Clone, Copy, Debug)]
pub struct DagEdge {
    pub from: Tid,
    pub to: Tid,
    pub lat: i64,
    pub kind: i64,
    pub mark: i64,
}

/// A region's DAG after SchComputeStaticPriority: the edge arena, each node's lists, and the successor counts at the
/// time its priority was computed. The entry node's edges are left out (they are counted off before the first cycle),
/// the exit node is 0.
#[derive(Clone)]
pub struct Dag {
    edges: Vec<DagEdge>,
    succs: HashMap<Tid, Vec<usize>>,
    preds: HashMap<Tid, Vec<usize>>,
    pub nsucc: HashMap<Tid, i64>,
}

impl Dag {
    fn add(&mut self, e: DagEdge) {
        let i = self.edges.len();
        self.succs.entry(e.from).or_default().push(i);
        self.preds.entry(e.to).or_default().push(i);
        self.edges.push(e);
    }

    fn update(&mut self, a: Tid, to: Tid, kind: i64) {
        let found = self.preds.get(&to).and_then(|v| v.iter().copied().find(|&i| self.edges[i].from == a));
        match found {
            Some(i) => self.edges[i].kind |= kind,
            None => self.add(DagEdge { from: a, to, lat: 0, kind, mark: 0 }),
        }
    }

    /// {(producer, consumer)} of the edges that hold the consumer back.
    pub fn holds(&self) -> HashSet<(Tid, Tid)> {
        self.edges.iter().filter(|e| e.from != 0 && e.to != 0 && e.mark == 0).map(|e| (e.from, e.to)).collect()
    }

    /// SchmdDepIsBreakable edits the graph while it marks (schedmd.c; crit1500-order.md 4): a breakable true edge that
    /// carries anti / output bits too (a lea step only) is split; otherwise the user inherits the step's own true and
    /// control predecessors; a node whose predecessors are all breakable is then ordered after the closest earlier
    /// control point. `issue`: a log without the break-kind hook, where the edges this trace broke (the user issued
    /// first) are marked.
    pub fn build(nodes: &IndexMap<Tid, Node>, edges: &[Edge], issue: &[(i64, Vec<Tid>)], marked: bool) -> Dag {
        let mut d = Dag { edges: vec![], succs: HashMap::new(), preds: HashMap::new(), nsucc: HashMap::new() };
        let mut icyc = HashMap::new();
        if !marked {
            for (k, (_, ts)) in issue.iter().enumerate() {
                for (j, &t) in ts.iter().enumerate() {
                    icyc.insert(t, (k, j));
                }
            }
        }
        for e in edges {
            if nodes.contains_key(&e.from) && e.from != 0 && (nodes.contains_key(&e.to) || e.to == 0) {
                let mark = if marked {
                    e.kind & 0x1f
                } else {
                    let a = icyc.get(&e.to).copied().unwrap_or((0, 0));
                    let b = icyc.get(&e.from).copied().unwrap_or((0, 0));
                    (e.to != 0 && a < b) as i64
                };
                d.add(DagEdge { from: e.from, to: e.to, lat: e.lat, kind: e.typ, mark });
            }
        }
        let mut order: Vec<Tid> = nodes.keys().copied().filter(|&t| t != 0).collect();
        order.sort_by_key(|t| nodes[t].lex);
        for (i, &t) in order.iter().enumerate() {
            for ei in d.succs.get(&t).cloned().unwrap_or_default() {
                let e = d.edges[ei];
                if e.mark == 0 || e.kind & 1 == 0 || e.mark >= 0x10 {
                    continue;
                }
                if e.kind & 6 != 0 {
                    d.add(DagEdge { from: t, to: e.to, lat: (e.kind & 4 != 0) as i64, kind: e.kind & !1, mark: 0 });
                    d.edges[ei].kind = 1;
                    continue;
                }
                for qi in d.preds.get(&t).cloned().unwrap_or_default() {
                    let q = d.edges[qi];
                    if q.kind & 1 != 0 {
                        let old = d.preds.get(&e.to).is_some_and(|v| v.iter().any(|&x| d.edges[x].from == q.from));
                        if !old {
                            d.add(DagEdge { from: q.from, to: e.to, lat: e.lat, kind: 1, mark: 0 });
                        } else if q.kind & K_CONTROL != 0 {
                            d.update(q.from, e.to, K_CONTROL);
                        }
                    } else if q.kind & K_CONTROL != 0 {
                        d.update(q.from, e.to, K_CONTROL);
                    }
                }
            }
            if d.preds.get(&t).is_none_or(|v| v.iter().all(|&x| d.edges[x].mark != 0)) {
                if let Some(&cp) = order[..i].iter().rev().find(|x| nodes[*x].fl & CONTROL != 0) {
                    d.update(cp, t, K_CONTROL);
                }
            }
            let ns = d.succs.get(&t).map_or(0, |v| v.len() as i64);
            d.nsucc.insert(t, ns);
        }
        d
    }

    pub fn of(r: &Region) -> Dag {
        Dag::build(&r.nodes, &r.edges, &r.issue, r.marked)
    }
}

/// What the P6 machine needs of the build.
#[derive(Clone, Copy)]
pub struct P6Cfg<'a> {
    pub delay_cmp: Option<[i64; 3]>,
    /// the cost of an opcode (OpSchedInfo's second word)
    pub cost: &'a dyn Fn(i64) -> i64,
}

/// SchSchedGraph / SchSelectInstrs / SchmdBreakDep (14.00 10c720d0, 10c722c0, 10c601e0; 15.00 511da260) as a state
/// machine over the DAG alone: nothing is read from the trace but each node's fixed fields. `pick()` is the node the
/// next slot of the cycle takes (None: the cycle ends), `issue(t)` takes it, `next_cycle()` goes on.
///
/// A cycle has up to 3 slots; each walks the ready list (priority descending, lex ascending) from its head and takes
/// the first node whose unit is free (4 units, one node per unit and cycle, none while busy >= 3; unit >= 4 is `any`,
/// counted on unit 0) and whose est <= cycle + max(busy, 0). A node made ready by one slot is visible to the next.
/// The issued ops' costs reach the busy counters after the cycle. An issue raises its successors' est to cycle +
/// max(busy, 0) + latency; a node is ready when only breakable predecessors are left, and its issue breaks those:
/// a predecessor left without a successor is tied to the next control point (the region's branch then waits for it).
pub struct P6<'a> {
    nodes: &'a IndexMap<Tid, Node>,
    cfg: P6Cfg<'a>,
    dag: Dag,
    prio: HashMap<Tid, i64>,
    order: Vec<Tid>,
    np: HashMap<Tid, i64>,
    nc: HashMap<Tid, i64>,
    est: HashMap<Tid, i64>,
    ready: Vec<Tid>,
    issued: HashSet<Tid>,
    busy: [i64; 4],
    pub cyc: i64,
    used: HashSet<i64>,
    costs: Vec<(i64, i64)>,
}

impl<'a> P6<'a> {
    pub fn new(nodes: &'a IndexMap<Tid, Node>, dag: Dag, cfg: P6Cfg<'a>, prio: HashMap<Tid, i64>) -> P6<'a> {
        let mut order: Vec<Tid> = nodes.keys().copied().filter(|&t| t != 0).collect();
        order.sort_by_key(|t| nodes[t].lex);
        let mut all: Vec<Tid> = nodes.keys().copied().collect();
        if !nodes.contains_key(&0) {
            all.push(0);
        }
        let len = |m: &HashMap<Tid, Vec<usize>>, t: &Tid| m.get(t).map_or(0, |v| v.len() as i64);
        let np: HashMap<Tid, i64> = all.iter().map(|t| (*t, len(&dag.preds, t))).collect();
        let nc: HashMap<Tid, i64> =
            all.iter().map(|t| (*t, dag.preds.get(t).map_or(0, |v| v.iter().filter(|&&e| dag.edges[e].mark != 0).count() as i64))).collect();
        let ready = order.iter().copied().filter(|t| np[t] == nc[t]).collect();
        P6 { nodes, cfg, prio, order, np, nc, est: HashMap::new(), ready, issued: HashSet::new(), busy: [0; 4], cyc: 0,
             used: HashSet::new(), costs: vec![], dag }
    }

    /// cl 15.00 only (table key sched_delay_cmp): SchmdShouldDelayCmp keeps a cmp/test whose single successor is a jcc
    /// out of the pick while that jcc has another unissued predecessor, so the pair stays adjacent (port-1500.md)
    fn delayed(&self, x: Tid) -> bool {
        let Some(dly) = self.cfg.delay_cmp else { return false };
        let Some(n) = self.nodes.get(&x) else { return false };
        if n.op != dly[0] && n.op != dly[1] {
            return false;
        }
        let succ = self.dag.succs.get(&x).map(Vec::as_slice).unwrap_or(&[]);
        if succ.len() != 1 {
            return false;
        }
        let j = self.dag.edges[succ[0]].to;
        let Some(jn) = self.nodes.get(&j).filter(|_| j != 0) else { return false };
        if jn.op != dly[2] {
            return false;
        }
        if let (Some(xx), Some(jx)) = (n.x, jn.x) {
            if !(xx[1] & 0xff == 1 || xx[2] & 0xff == 1) {
                return false; // neither of the first two sources is a register
            }
            if n.op == dly[0] && ![1, 2, 7, 8, 9, 10].contains(&(jx[0] >> 16 & 0x1f)) {
                return false; // cmp: only for these jcc type codes
            }
        }
        self.np.get(&j) != Some(&1)
    }

    fn unit(&self, x: Tid) -> Option<i64> {
        let u = self.nodes[&x].unit & 0xff;
        if u >= 4 {
            return self.busy.iter().all(|&b| b < 3).then_some(0);
        }
        (!self.used.contains(&u) && self.busy[u as usize] < 3).then_some(u)
    }

    pub fn pick(&self) -> Option<Tid> {
        if self.costs.len() >= ISSUE_RATE {
            return None;
        }
        let mut order: Vec<Tid> = self.ready.clone();
        order.sort_by_key(|x| (-self.prio.get(x).copied().unwrap_or(0), self.nodes[x].lex));
        order.into_iter().find(|&x| {
            self.unit(x).is_some_and(|u| {
                self.est.get(&x).copied().unwrap_or(0) <= self.cyc + self.busy[u as usize].max(0) && !self.delayed(x)
            })
        })
    }

    pub fn issue(&mut self, t: Tid) -> Result<()> {
        let n = self.nodes.get(&t).ok_or_else(|| format!("issued tuple {:x} is no node of the region", t))?;
        let op = n.op;
        let u = self.unit(t).unwrap_or(0);
        let at = self.cyc + self.busy[u as usize].max(0);
        self.used.insert(u);
        self.costs.push((u, (self.cfg.cost)(op)));
        self.issued.insert(t);
        self.ready.retain(|&x| x != t);
        let broken: Vec<usize> = self.dag.preds.get(&t).map(|v| v.iter().copied().filter(|&e| !self.issued.contains(&self.dag.edges[e].from)).collect()).unwrap_or_default();
        for e in broken {
            // SchmdBreakDep
            let a = self.dag.edges[e].from;
            if let Some(v) = self.dag.succs.get_mut(&a) {
                v.retain(|&x| x != e);
            }
            if let Some(v) = self.dag.preds.get_mut(&t) {
                v.retain(|&x| x != e);
            }
            if self.dag.succs.get(&a).is_none_or(Vec::is_empty) {
                // DagMakeForwardControlDep
                let lex = self.nodes.get(&a).map_or(0, |n| n.lex);
                let cp = self.order.iter().copied().find(|x| self.nodes[x].lex > lex && self.nodes[x].fl & CONTROL != 0).unwrap_or(0);
                self.dag.add(DagEdge { from: a, to: cp, lat: 0, kind: K_CONTROL, mark: 0 });
                *self.np.entry(cp).or_insert(0) += 1;
            }
        }
        for e in self.dag.succs.get(&t).cloned().unwrap_or_default() {
            let DagEdge { to: b, lat, mark, .. } = self.dag.edges[e];
            let est = self.est.entry(b).or_insert(0);
            *est = (*est).max(at + lat);
            let (np, nc) = (self.np.get(&b).copied().unwrap_or(0), self.nc.get(&b).copied().unwrap_or(0));
            self.nc.insert(b, nc - (mark != 0) as i64);
            self.np.insert(b, np - 1);
            if np != nc && np - 1 == nc - (mark != 0) as i64 && b != 0 {
                self.ready.push(b);
            }
        }
        Ok(())
    }

    pub fn next_cycle(&mut self) {
        for &(u, c) in &self.costs {
            self.busy[u as usize] = self.busy[u as usize].max(0) + c;
        }
        for b in &mut self.busy {
            *b -= 1;
        }
        self.cyc += 1;
        self.used.clear();
        self.costs.clear();
    }
}

/// The Xbox 360 back ends' issue model (table key sched_xenon; docs/c2/port-x360-6251.md 5.1, port-x360.md 6.2).
/// SchSelectInstrs fills up to `rate` slots per cycle (2; 8153: 4 under a flag, 0 in a load-hit-store stall; hook 3
/// logs each cycle's rate at its entry). Each slot walks the ready list, sorted by the dynamic priority (descending;
/// ties: the lower lex), and takes the first node that (1) its unit test passes: 6251 (callback 0x109023c2): no node
/// of the same unit in an earlier slot of this cycle, and the unit free: busy < cap or cap > the region's issues on
/// that unit so far (or a unit number past the table); 8153 (0x10c13921): unit 0 always passes, else not the unit of
/// an earlier slot, fewer than 2 earlier slots with a unit, and busy <= 0; (2) est <= cycle + max(busy[unit], 0). The
/// unit is OpSchedInfo's third word (the node's +0x4c), the cost its second; an issue sets busy = max(busy, 0) + cost
/// once the cycle's picks are made, every cycle subtracts 1 from every unit. The dynamic priority, set at each
/// SchSelectInstrs entry: the static priority, plus (for a node whose est <= cycle) 7 when its unit's busy <= 0,
/// (6 - busy) >> 1 up to busy 12, 0 above, shifted by the priority row's 8th entry (0 on both builds). A successor's
/// est becomes the issuing cycle + max(busy[unit], 0) + the edge latency.
pub struct Xenon {
    pub v8153: bool,
    pub nunits: i64,
    caps: Vec<i64>,
    tab: Vec<(i64, i64, i64)>,
    bonus_shift: i64,
}

pub type Units = HashMap<i64, i64>;

impl Xenon {
    pub fn of(b: &Sched) -> Result<Xenon> {
        let t: &XenonKeys = b.xenon_keys().ok_or_else(|| format!("c2 {}: no sched_xenon in the build table", b.name))?;
        let pe = b.image()?;
        let h = crate::build::hex;
        let short16 = |va: i64| -> Result<i64> {
            let x: [u8; 2] = pe.read(va as u32, 2).try_into().map_err(|_| format!("{}: {:x} is outside the image", b.orig_c2(), va))?;
            Ok(i16::from_le_bytes(x) as i64)
        };
        let nunits = short16(h(&t.units)?)?;
        let caps = (0..nunits).map(|u| short16(h(&t.caps)? + 4 * u)).collect::<Result<_>>()?;
        let rows = h(&t.rows)?;
        let at = h(&t.optab)?;
        let tab = (0..rows)
            .map(|k| crate::build::row3(&pe, at + 12 * k).ok_or_else(|| format!("{}: no OpSchedInfo row {}", b.orig_c2(), k)))
            .collect::<Result<_>>()?;
        Ok(Xenon { v8153: t.variant.as_deref() == Some("8153"), nunits, caps, tab, bonus_shift: t.bonus_shift.unwrap_or(0) })
    }

    fn row(&self, op: i64) -> Option<&(i64, i64, i64)> {
        (op > 0).then(|| self.tab.get(op as usize)).flatten()
    }

    pub fn unit(&self, op: i64) -> i64 {
        self.row(op).map_or(0, |r| r.2)
    }

    /// None: no busy update (pseudo-ops)
    pub fn cost(&self, op: i64) -> Option<i64> {
        self.row(op).map(|r| r.1)
    }

    pub fn bonus(&self, b: i64) -> i64 {
        let c = if b <= 0 { 7 } else if b > 12 { 0 } else { (6 - b) >> 1 };
        sh(c, self.bonus_shift)
    }

    /// Does unit u pass the slot test, given the units of this cycle's earlier picks?
    pub fn slot_ok(&self, u: i64, used: &[i64], busy: &Units, count: &Units) -> bool {
        let b = busy.get(&u).copied().unwrap_or(0);
        if self.v8153 {
            if u == 0 {
                return true;
            }
            if used.contains(&u) || used.iter().filter(|&&x| x != 0).count() >= 2 {
                return false;
            }
            return b <= 0 || u > self.nunits;
        }
        if used.contains(&u) {
            return false;
        }
        let cap = if u >= 0 && u < self.nunits { self.caps.get(u as usize).copied().unwrap_or(0) } else { 0 };
        b < cap || cap > count.get(&u).copied().unwrap_or(0) || u > self.nunits
    }
}

/// (matching picks, picks) and, for P6, (cycle ends as modelled, cycle ends)
#[derive(Default, Clone, Copy)]
pub struct Hits {
    pub hit: i64,
    pub picks: i64,
    pub ends_hit: i64,
    pub ends: i64,
}

fn pick_name(n: &IndexMap<Tid, Node>, t: Option<Tid>) -> String {
    match t.and_then(|t| n.get(&t)) {
        Some(x) => format!("lex {} (prio {:x})", x.lex, x.prio),
        None => "nothing".into(),
    }
}

fn node<'a>(n: &'a IndexMap<Tid, Node>, t: Tid) -> Result<&'a Node> {
    n.get(&t).ok_or_else(|| format!("tuple {:x} is no node of the region", t))
}

/// Replay every pick (all slots) of each traced cycle with the Xenon model, on the trace's ready lists: a node is in
/// the walk of a cycle once its first add precedes the cycle's select, or, added during the select, from the slot
/// after the one that issued its last predecessor. est is the traced first est of a node with no predecessor in the
/// region, else the latest of its issued predecessors' cycle + max(busy, 0) + edge latency. A slot the trace leaves
/// empty counts as a pick of nothing.
fn simulate_xenon(x: &Xenon, funcs: &[Func], verbose: bool, out: &mut String) -> Result<Hits> {
    let (mut n, mut bad) = (0, 0);
    for f in funcs {
        for (k, r) in f.regions.iter().enumerate() {
            let nn = &r.nodes;
            let mut preds: HashMap<Tid, HashSet<Tid>> = HashMap::new();
            let mut lat_in: HashMap<Tid, Vec<(Tid, i64)>> = HashMap::new();
            for e in &r.edges {
                if e.from != 0 && e.to != 0 && nn.contains_key(&e.from) && nn.contains_key(&e.to) {
                    preds.entry(e.to).or_default().insert(e.from);
                    lat_in.entry(e.to).or_default().push((e.from, e.lat));
                }
            }
            let mut busy: Units = (0..x.nunits).map(|u| (u, 0)).collect();
            let mut count = Units::new();
            let mut ready: Vec<Tid> = vec![];
            let mut issued: HashMap<Tid, i64> = HashMap::new();
            let mut beff: HashMap<Tid, i64> = HashMap::new();
            let mut added: HashSet<Tid> = HashSet::new();
            let mut cyc: Option<i64> = None;
            let ev = &r.events;
            let mut i = 0;
            while i < ev.len() {
                let c = match &ev[i] {
                    Event::Add(t) => {
                        if *t != 0 && added.insert(*t) {
                            ready.push(*t);
                        }
                        i += 1;
                        continue;
                    }
                    Event::Select(c) => *c,
                    Event::Issue(..) => {
                        i += 1;
                        continue;
                    }
                };
                if let Some(prev) = cyc {
                    for b in busy.values_mut() {
                        *b -= (c - prev).max(0);
                    }
                }
                cyc = Some(c);
                let mut j = i + 1;
                let mut mid: Vec<Tid> = vec![];
                while let Some(Event::Add(t)) = ev.get(j) {
                    // 8153 logs a node's add more than once in one select: one ready-list entry each
                    if *t != 0 && !added.contains(t) && !mid.contains(t) {
                        mid.push(*t);
                    }
                    j += 1;
                }
                let picks: Vec<Tid> = match ev.get(j) {
                    Some(Event::Issue(_, ts)) => ts.iter().copied().filter(|&t| t != 0).collect(),
                    _ => vec![],
                };
                added.extend(mid.iter().copied());
                let slot_of: HashMap<Tid, i64> = picks.iter().enumerate().map(|(s, &t)| (t, s as i64)).collect();
                let est = |t: Tid, issued: &HashMap<Tid, i64>, beff: &HashMap<Tid, i64>| -> Result<i64> {
                    let v = lat_in.get(&t).into_iter().flatten().filter_map(|&(a, lat)| issued.get(&a).map(|c| c + beff[&a] + lat)).max();
                    match v {
                        Some(v) => Ok(v),
                        None => Ok(node(nn, t)?.est),
                    }
                };
                let mut dynv: HashMap<Tid, i64> = HashMap::new();
                for &t in &ready {
                    let nd = node(nn, t)?;
                    let bonus = if est(t, &issued, &beff)? <= c { x.bonus(busy.get(&x.unit(nd.op)).copied().unwrap_or(0)) } else { 0 };
                    dynv.insert(t, nd.prio + bonus);
                }
                let mut used: Vec<i64> = vec![];
                let mut done: HashSet<Tid> = HashSet::new();
                let rate = r.rates.get(&c).copied().unwrap_or(2);
                for s in 0..((picks.len() as i64 + 1).min(rate)).max(0) {
                    let mut pool: Vec<Tid> = ready.iter().copied().filter(|t| !done.contains(t)).collect();
                    pool.extend(mid.iter().copied().filter(|t| {
                        !done.contains(t) && preds.get(t).into_iter().flatten().map(|p| slot_of.get(p).copied().unwrap_or(-1)).max().unwrap_or(-1) < s
                    }));
                    for &t in &pool {
                        node(nn, t)?;
                    }
                    pool.sort_by_key(|t| (-dynv.get(t).copied().unwrap_or(nn[t].prio), nn[t].lex));
                    let mut best = None;
                    for &t in &pool {
                        let u = x.unit(nn[&t].op);
                        if !x.slot_ok(u, &used, &busy, &count) {
                            continue;
                        }
                        if est(t, &issued, &beff)? <= c + busy.get(&u).copied().unwrap_or(0).max(0) {
                            best = Some(t);
                            break;
                        }
                    }
                    let want = picks.get(s as usize).copied();
                    if let Some(w) = want {
                        node(nn, w)?;
                    }
                    n += 1;
                    if best != want {
                        bad += 1;
                        if verbose {
                            let _ = writeln!(out, "SIM  {} r{} cyc {} slot {}: issued {}, model says {}", f.name, k, c, s,
                                             pick_name(nn, want), pick_name(nn, best));
                        }
                    }
                    let Some(w) = want else { break };
                    let u = x.unit(nn[&w].op);
                    used.push(u);
                    done.insert(w);
                    issued.insert(w, c);
                    beff.insert(w, busy.get(&u).copied().unwrap_or(0).max(0));
                }
                for &t in &picks {
                    ready.retain(|&y| y != t);
                    let nd = node(nn, t)?;
                    if let Some(cost) = x.cost(nd.op) {
                        let u = x.unit(nd.op);
                        let b = busy.entry(u).or_insert(0);
                        *b = (*b).max(0) + cost;
                        *count.entry(u).or_insert(0) += 1;
                    }
                }
                ready.extend(mid.iter().copied().filter(|t| !done.contains(t)));
                i = j + 1;
            }
        }
    }
    Ok(Hits { hit: n - bad, picks: n, ..Default::default() })
}

/// SchmdPairable (13.00.9044 0x1075f2ee): may s issue in the V pipe next to f (issued first this cycle)? Pairing
/// class = OpSchedInfo column 3: 0 UV, 0x100 U only, 0x200 V only, 0x300 not pairable; an x87 first instruction (type
/// class 4) pairs only when its class is 0x102 and s is fxch (op 0x5f).
pub fn p5_pairable(class: &dyn Fn(i64) -> i64, f: &Node, s: &Node) -> Result<bool> {
    let x = f.x.ok_or("the P5 model needs the tuple's type word")?;
    if (x[0] >> 16) & 0xf000 == 0x4000 {
        return Ok(class(f.op) == 0x102 && s.op == 0x5f);
    }
    Ok(matches!(class(f.op), 0 | 0x100) && matches!(class(s.op), 0 | 0x200))
}

/// The ready list's walk order.
fn by_prio(n: &IndexMap<Tid, Node>, mut v: Vec<Tid>) -> Vec<Tid> {
    v.sort_by_key(|t| n.get(t).map_or((0, 0), |x| (-x.prio, x.lex)));
    v
}

/// Table key sched_model "p5" (13.00.9044; port-1300.md): SchSelectInstrs 0x10715a7c with the Pentium unit model.
/// Each cycle fills up to 2 issue slots; for each slot the ready list is walked in (prio desc, lex asc) order and the
/// first node that passes these tests is taken (the walk stops at the region's exit node):
///   unit    SchmdGetFuncUnit 0x1075f249: an fdiv (op 0x46) waits while the last fdiv's 2-cycle flag is set; slot 0
///           needs units u and u+1 free (busy < 1; u = node +0x3a, 0 here), slot 1 needs SchmdPairable with slot 0's
///           node and gets unit u+1
///   AGI     SchmdCauseAGI 0x10715ce0: a node with an unissued predecessor over an address edge (break kind, edge
///           +0x16 & 0x1f >= 0x10) waits while that predecessor is itself ready and its est <= cycle + 1
///   x87     SchmdBadForFPSch 0x10715d3e (/Ot): right after an fxch an integer node waits while an x87 node is ready
///           with est <= cycle + 1 (and unit 2 busy <= 1)
///   est     est <= cycle + max(busy[unit], 0)
/// An issue adds the op's cost (column 2) to busy[unit]; every cycle subtracts 1 from every unit.
///
/// Ready-list timing (port-1300.md 5): SchSelectInstrs fills slot 0 from the list as the cycle began, then slot 1
/// from the list AFTER slot 0's issue walk has added its successors (10715adc). A node becomes ready in the walk of
/// its last non-breakable predecessor: if that predecessor took slot 0 the node is visible to slot 1, if it took slot
/// 1 only to the next cycle. The trace logs every add between the cycle's entry and exit probes (the entry re-sort
/// 15c7d re-adds the whole list), so a first add is placed by whether slot 1's node is one of its non-breakable
/// predecessors, not by its position in the log.
fn simulate_region_p5(b: &Sched, f: &Func, k: usize, verbose: bool, out: &mut String) -> Result<(i64, i64)> {
    let r = &f.regions[k];
    let nn = &r.nodes;
    let (mut n, mut bad) = (0i64, 0i64);
    let mut preds: HashMap<Tid, Vec<(Tid, i64)>> = HashMap::new();
    for e in &r.edges {
        preds.entry(e.to).or_default().push((e.from, e.kind & 0x1f));
    }
    let preds_of = |x: Tid| preds.get(&x).map(Vec::as_slice).unwrap_or(&[]);
    let mut busy = [0i64; 4];
    let mut fdiv = 0i64;
    let mut ready: Vec<Tid> = vec![];
    let mut issued: HashSet<Tid> = HashSet::new();
    let mut added: HashSet<Tid> = HashSet::new();
    let mut pending: Vec<Tid> = vec![];
    let mut last: Option<Tid> = None;
    let mut lastc: Option<i64> = None;
    let mut snap: Vec<Tid> = vec![];
    let mut cyc = 0;
    let cost = |op: i64| b.op_cost(op).map(|c| c.1);
    let class = |op: i64| b.op_cost(op).map_or(0x300, |c| c.2);
    let push = |v: &mut Vec<Tid>, t: Tid| {
        if !v.contains(&t) {
            v.push(t);
        }
    };
    for e in &r.events {
        let ts = match e {
            Event::Add(t) => {
                if added.insert(*t) {
                    pending.push(*t);
                }
                continue;
            }
            Event::Select(c) => {
                for t in pending.drain(..) {
                    push(&mut ready, t);
                }
                if let Some(prev) = lastc {
                    for _ in prev..*c {
                        for x in &mut busy {
                            *x -= 1;
                        }
                        fdiv -= 1;
                    }
                }
                cyc = *c;
                lastc = Some(*c);
                for &t in ready.iter().filter(|&&t| t != 0) {
                    node(nn, t)?;
                }
                snap = by_prio(nn, ready.clone());
                continue;
            }
            Event::Issue(_, ts) => ts,
        };
        let ts: Vec<Tid> = ts.iter().copied().filter(|&t| t != 0).collect();
        let t1 = ts.get(1).copied();
        let (mut after0, mut after1) = (vec![], vec![]);
        for t in pending.drain(..) {
            let late = preds_of(t).iter().any(|&(p, ty)| Some(p) == t1 && ty == 0);
            if late {
                after1.push(t);
            } else {
                after0.push(t);
            }
        }
        let mut first: Option<Tid> = None;
        let mut units: Vec<(Tid, i64)> = vec![];
        for (j, &t) in ts.iter().enumerate() {
            let pool = if j == 0 { snap.clone() } else { by_prio(nn, ready.clone()) };
            let unit = |x: Tid, fdiv: i64, first: Option<Tid>| -> Result<Option<i64>> {
                let xn = node(nn, x)?;
                if xn.op == 0x46 && fdiv > 0 {
                    return Ok(None);
                }
                let u = xn.unit & 0xffff;
                if u >= 4 {
                    return Ok(busy.iter().all(|&b| b < 1).then_some(0));
                }
                let at = |u: i64| busy.get(u as usize).copied().ok_or_else(|| format!("unit {} past the model", u));
                if j == 0 {
                    return Ok((at(u)? < 1 && at(u + 1)? < 1).then_some(u));
                }
                let first = first.ok_or("no first pick")?;
                Ok(p5_pairable(&class, node(nn, first)?, xn)?.then_some(u + 1))
            };
            let agi = |x: Tid| preds_of(x).iter().any(|&(p, ty)| ty >= 0x10 && ready.contains(&p) && nn.get(&p).is_some_and(|p| p.est <= cyc + 1));
            let badfp = |x: Tid| -> Result<bool> {
                let Some(l) = last else { return Ok(false) };
                let ln = node(nn, l)?;
                if !(ln.op == 0x5f || (ln.op == b.p5_paren && ln.x.map(|x| x[2]) == Some(0x5f))) {
                    return Ok(false);
                }
                let w = node(nn, x)?.x.ok_or("the P5 model needs the tuple's type word")?[0] >> 28;
                if !(0..63).contains(&w) || (1i64 << w) & 0xe == 0 || busy[2] > 1 {
                    return Ok(false);
                }
                for &y in &pool {
                    if y != 0 {
                        let yn = node(nn, y)?;
                        if (yn.x.ok_or("the P5 model needs the tuple's type word")?[0] >> 16) & 0xf000 == 0x4000 && yn.est <= cyc + 1 {
                            return Ok(true);
                        }
                    }
                }
                Ok(false)
            };
            let mut best = None;
            for &x in &pool {
                if x == 0 {
                    break; // the exit node ends the walk
                }
                let Some(u) = unit(x, fdiv, first)? else { continue };
                let bu = *busy.get(u as usize).ok_or_else(|| format!("unit {} past the model", u))?;
                if agi(x) || badfp(x)? || nn[&x].est > cyc + bu.max(0) {
                    continue;
                }
                best = Some(x);
                break;
            }
            n += 1;
            if best != Some(t) {
                bad += 1;
                if verbose {
                    let tn = node(nn, t)?;
                    let _ = writeln!(out, "SIM  {} r{} cyc {} slot {}: issued lex {} (prio {:x}), model says {}", f.name, k, cyc, j,
                                     tn.lex, tn.prio, pick_name(nn, best));
                }
            }
            let u = unit(t, fdiv, first)?.unwrap_or(if j == 0 { 0 } else { 1 });
            ready.retain(|&y| y != t);
            issued.insert(t);
            units.push((t, u));
            if j == 0 {
                first = Some(t);
                for x in after0.drain(..) {
                    push(&mut ready, x); // slot 0's issue walk added these: slot 1 (or the next cycle) sees them
                }
            }
        }
        for x in after1 {
            push(&mut ready, x); // slot 1's issue walk added these: the next cycle sees them
        }
        for &(t, u) in &units {
            let op = node(nn, t)?.op;
            if 0 < op && op < b.p5_opmax {
                let c = cost(op)?;
                let x = busy.get_mut(u as usize).ok_or_else(|| format!("unit {} past the model", u))?;
                *x = (*x).max(0) + c;
                if op == 0x46 {
                    fdiv = 2;
                }
            }
            last = Some(t);
        }
        issued.extend(ts.iter().copied());
    }
    Ok((n - bad, n))
}

/// Every slot of every cycle: the P6 state machine's pick against the traced one, which it then takes. With no miss
/// the machine left alone issues the whole region as traced, cycle by cycle. Cycles that issue fewer than ISSUE_RATE
/// nodes are counted apart: the machine must have found nothing more to issue.
fn simulate_region_p6(b: &Sched, f: &Func, k: usize, verbose: bool, out: &mut String) -> Result<Hits> {
    let r = &f.regions[k];
    let (mut n, mut bad, mut nend, mut badend) = (0, 0, 0, 0);
    let nn = &r.nodes;
    let costs: HashMap<i64, i64> = nn.values().map(|x| Ok((x.op, b.op_cost(x.op)?.1))).collect::<Result<_>>()?;
    let cost = |op: i64| costs.get(&op).copied().unwrap_or(0);
    let prio = nn.iter().map(|(&t, x)| (t, x.prio)).collect();
    let mut m = P6::new(nn, Dag::of(r), P6Cfg { delay_cmp: b.delay_cmp, cost: &cost }, prio);
    let mut miss = |cyc: i64, what: String, best: Option<Tid>| {
        if verbose {
            let _ = writeln!(out, "SIM  {} r{} cyc {}: {}, model says {}", f.name, k, cyc, what, pick_name(nn, best));
        }
    };
    for (cyc, ts) in &r.issue {
        if *cyc > 1_000_000 {
            return Err(format!("cycle {} in the trace", cyc));
        }
        while m.cyc < *cyc {
            m.next_cycle();
        }
        let slots: Vec<Tid> = ts.iter().copied().filter(|&t| t != 0).collect();
        for &t in &slots {
            let best = m.pick();
            n += 1;
            if best != Some(t) {
                bad += 1;
                let tn = node(nn, t)?;
                miss(m.cyc, format!("issued lex {} (prio {:x})", tn.lex, tn.prio), best);
            }
            m.issue(t)?;
        }
        if slots.len() < ISSUE_RATE {
            nend += 1;
            let best = m.pick();
            if best.is_some() {
                badend += 1;
                miss(m.cyc, format!("ends after {} issue(s)", slots.len()), best);
            }
        }
    }
    Ok(Hits { hit: n - bad, picks: n, ends_hit: nend - badend, ends: nend })
}

fn simulate_check(b: &Sched, funcs: &[Func], verbose: bool, out: &mut String) -> Result<Hits> {
    if b.model == Model::Xenon {
        return simulate_xenon(&Xenon::of(b)?, funcs, verbose, out);
    }
    let mut sum = Hits::default();
    for f in funcs {
        for (k, r) in f.regions.iter().enumerate() {
            if region_cfg(b, r.cpu).1 == Model::P5 {
                let (hit, picks) = simulate_region_p5(b, f, k, verbose, out)?;
                sum.hit += hit;
                sum.picks += picks;
            } else {
                let h = simulate_region_p6(b, f, k, verbose, out)?;
                sum.hit += h.hit;
                sum.picks += h.picks;
                sum.ends_hit += h.ends_hit;
                sum.ends += h.ends;
            }
        }
    }
    Ok(sum)
}

/// Check sched.md rules 5 (height), 6 (static priority) and 7 (selection) against every scheduled region.
pub fn verify(b: &Sched, funcs: &[Func], verbose: bool, out: &mut String) -> Result<()> {
    let (mut np_, mut nbad_p, mut nsel, mut nbad_sel, mut nbad_noest) = (0, 0, 0, 0, 0);
    for f in funcs {
        let txt = instr_text(&f.pre, &f.regions, b);
        let text = |t: Tid| short(txt.get(&t).map(String::as_str).unwrap_or("?"));
        for (k, r) in f.regions.iter().enumerate() {
            let w = region_cfg(b, r.cpu).0;
            let nn = &r.nodes;
            let nsucc = Dag::of(r).nsucc;
            for (&t, n) in nn {
                if t == 0 {
                    continue;
                }
                let want = static_prio(n.ht, nsucc.get(&t).copied().unwrap_or(n.ns), n.fl, &w);
                np_ += 1;
                if n.prio != want && n.prio != want + sh(1, w[6]) {
                    nbad_p += 1;
                    if verbose {
                        let _ = writeln!(out, "PRIO {} r{} lex {}: {:x} want {:x}  {}", f.name, k, n.lex, n.prio, want, text(t));
                    }
                }
            }
            let mut ready: Vec<Tid> = vec![];
            let mut issued: HashSet<Tid> = HashSet::new();
            let (mut cyc, mut snap): (Option<i64>, Vec<Tid>) = (None, vec![]);
            for e in &r.events {
                match e {
                    Event::Add(t) => ready.push(*t),
                    Event::Select(c) => {
                        cyc = Some(*c);
                        snap = ready.iter().copied().filter(|t| !issued.contains(t)).collect();
                    }
                    Event::Issue(_, all) => {
                        let ts: Vec<Tid> = all.iter().copied().filter(|&t| t != 0).collect();
                        if let (Some(&first), Some(c)) = (ts.first(), cyc) {
                            for &t in &snap {
                                if t != 0 {
                                    node(nn, t)?;
                                }
                            }
                            let key = |t: &Tid| nn.get(t).map_or((0, 0), |x| (-x.prio, x.lex));
                            let cand = snap.iter().copied().filter(|t| *t != 0 && nn[t].est <= c).min_by_key(key);
                            nsel += 1;
                            if let Some(best) = cand.filter(|&x| x != first) {
                                nbad_sel += 1;
                                if verbose {
                                    let (a, z) = (node(nn, first)?, &nn[&best]);
                                    let _ = writeln!(out, "SEL  {} r{} cyc {}: issued lex {} (prio {:x}), rule says lex {} (prio {:x})",
                                                     f.name, k, c, a.lex, a.prio, z.lex, z.prio);
                                }
                            }
                            if snap.iter().copied().filter(|&t| t != 0).min_by_key(key).is_some_and(|x| x != first) {
                                nbad_noest += 1;
                            }
                        }
                        issued.extend(all.iter().copied());
                    }
                }
            }
        }
    }
    let (mut nh, mut nbad_h) = (0, 0);
    let xenon = b.model == Model::Xenon; // edges logged without a producer latency
    let mut lat_by_type: BTreeMap<(String, String), i64> = BTreeMap::new();
    for f in funcs {
        let txt = instr_text(&f.pre, &f.regions, b);
        for (k, r) in f.regions.iter().enumerate() {
            let nn = &r.nodes;
            let mut succ: HashMap<Tid, Vec<(Tid, i64)>> = HashMap::new();
            for e in &r.edges {
                succ.entry(e.from).or_default().push((e.to, e.lat));
                let what = if e.lat == 0 {
                    "0".to_string()
                } else if xenon {
                    format!("lat{}", e.lat)
                } else if e.lat == e.plat {
                    "=prod".to_string()
                } else {
                    format!("prod{:+}", e.lat - e.plat)
                };
                *lat_by_type.entry((format!("type {:x}", e.typ), what)).or_insert(0) += 1;
            }
            for (&t, n) in nn {
                let Some(s) = succ.get(&t).filter(|_| t != 0) else { continue };
                let want = 1 + s.iter().map(|&(x, lat)| nn.get(&x).map_or(0, |x| x.ht) + lat).max().unwrap_or(0);
                nh += 1;
                if want != n.ht {
                    nbad_h += 1;
                    if verbose {
                        let _ = writeln!(out, "HT   {} r{} lex {}: ht {} want {}  {}", f.name, k, n.lex, n.ht, want,
                                         short(txt.get(&t).map(String::as_str).unwrap_or("?")));
                    }
                }
            }
        }
    }
    let _ = writeln!(out, "rule 5 (height = 1 + max(succ height + edge latency)): {} of {} nodes match", nh - nbad_h, nh);
    out.push_str(if xenon {
        "edge latency by dep type (0 / latN: the edge's own latency, no producer latency on Xbox 360)\n"
    } else {
        "edge latency by dep type (0 / = producer latency / other):\n"
    });
    let types: std::collections::BTreeSet<&String> = lat_by_type.keys().map(|k| &k.0).collect();
    for ty in types {
        let row: Vec<String> = lat_by_type.iter().filter(|(k, _)| &k.0 == ty).map(|(k, c)| format!("{}:{}", k.1, c)).collect();
        let _ = writeln!(out, "   {:<12} {}", ty, row.join("  "));
    }
    let _ = writeln!(out, "rule 6 (static priority): {} of {} nodes match", np_ - nbad_p, np_);
    let h = simulate_check(b, funcs, verbose, out)?;
    let _ = writeln!(out, "rule 7 with the unit/busy model (simulate): {} of {} picks match", h.hit, h.picks);
    if h.ends > 0 {
        let _ = writeln!(out, "        (cycles that end where the model has nothing left to issue: {} of {})", h.ends_hit, h.ends);
    }
    let _ = writeln!(out, "rule 7, simplified (pick max (prio, -lex) among ready with est <= cycle): {} of {} picks match",
                     nsel - nbad_sel, nsel);
    let _ = writeln!(out, "        (ignoring est, i.e. latency: {} of {})", nsel - nbad_noest, nsel);
    Ok(())
}

/// A region's nodes in lex order.
pub fn by_lex(r: &Region) -> Vec<Tid> {
    let mut v: Vec<Tid> = r.nodes.keys().copied().filter(|&t| t != 0).collect();
    v.sort_by_key(|t| r.nodes[t].lex);
    v
}

/// The default report: each region the scheduler reordered (`show_all`: every region).
pub fn report(b: &Sched, funcs: &[Func], show_all: bool, out: &mut String) {
    let mut seen: HashMap<&str, i64> = HashMap::new();
    for f in funcs {
        let run = seen.entry(&f.name).or_insert(0);
        *run += 1;
        // Schedule can run more than once per function (Xbox 360: around Globregs and Color, and in CodegenFinish)
        let many = funcs.iter().filter(|g| g.name == f.name).count() > 1;
        let tag = if many { format!(" (Schedule run {})", run) } else { String::new() };
        let _ = writeln!(out, "== {}{}: {} regions scheduled", f.name, tag, f.regions.len());
        let txt = instr_text(&f.pre, &f.regions, b);
        let text = |t: Tid| short(&txt.get(&t).cloned().unwrap_or_else(|| format!("?{:x}", t)));
        for (k, r) in f.regions.iter().enumerate() {
            let tups = by_lex(r);
            let issued: Vec<(i64, Tid)> =
                r.issue.iter().flat_map(|(c, ts)| ts.iter().filter(|&&t| t != 0).map(move |&t| (*c, t))).collect();
            let moved = issued.iter().zip(&tups).any(|((_, t), u)| t != u);
            if !moved && !show_all {
                continue;
            }
            let _ = writeln!(out, "-- region {} ({} instrs){}", k, tups.len(), if moved { "" } else { "  [unchanged]" });
            let _ = writeln!(out, "   {:>3} {:>3} {:>3} {:<4} {:>7} {:>3} {:>3}  instr", "lex", "ht", "ns", "fl", "prio", "rdy", "est");
            for &t in &tups {
                let n = &r.nodes[&t];
                let _ = writeln!(out, "   {:>3} {:>3} {:>3} {:<4} {:>7} {:>3} {:>3}  {}", n.lex, n.ht, n.ns, flags(n.fl),
                                 format!("{:x}", n.prio), n.rdy, n.est, text(t));
            }
            let _ = writeln!(out, "   issued:");
            for (&(c, t), &u) in issued.iter().zip(&tups) {
                let lex = r.nodes.get(&t).map_or(0, |n| n.lex);
                let _ = writeln!(out, "   cyc {:>2} {} lex {:>2}  {}", c, if t != u { "*" } else { " " }, lex, text(t));
            }
        }
    }
}
