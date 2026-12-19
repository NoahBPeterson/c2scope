//! schedwant.Region.replay: the x86 list scheduler (sched.md rules 5-8) driven by a DAG: heights, static priorities
//! with the build's _SchmdHWT row, then the P6 unit / busy model (SchSelectInstrs), the 13.00.9044 Pentium model
//! (pairing, AGI, fdiv, x87 after fxch) or, when a node lacks its unit / op, the priority shortcut.
//!
//! Nodes are numbered by their position in the Python dict (`keys`). The ready list of a cycle is the nodes whose
//! non-breakable predecessors have all issued, in (priority desc, lex asc) order with ties in dict order (Python's
//! stable sort of the dict's order): that order is fixed for one replay, so it is sorted once and filtered.

use std::collections::{HashMap, HashSet};

#[derive(Clone, Debug, Default)]
pub struct Node {
    pub lex: i64,
    pub ht: i64,
    pub ns: i64,
    pub prio: i64,
    pub fl: i64,
    pub est: i64,
    pub unit: i64,
    pub op: i64,
    pub x: Option<Vec<i64>>,
}

pub type Edge = (i64, i64, i64, i64);

pub struct Region {
    /// the nodes in the Python dict's order
    pub keys: Vec<i64>,
    pub n: HashMap<i64, Node>,
    pub edges: Vec<Edge>,
    pub brk: HashSet<(i64, i64)>,
    pub ekind: Vec<((i64, i64), i64)>,
    pub p5: bool,
    pub p5_paren: i64,
    pub p5_opmax: i64,
    pub cycles: bool,
    /// OpSchedInfo rows (latency, cost, unit) of the ops in the region; a missing op is (0, 0, 0x300)
    pub cost: HashMap<i64, (i64, i64, i64)>,
    pub hwt: Vec<i64>,
    pub delay_cmp: Vec<i64>,
}

fn sh(x: i64, n: i64) -> i64 {
    if n >= 0 { x << n } else { x >> -n }
}

pub struct Fail(pub String);

/// The per-replay view: indices, predecessor lists (non-breakable), latency-in lists, priorities.
struct Rp<'a> {
    r: &'a Region,
    nodes: Vec<&'a Node>,
    pred: Vec<Vec<usize>>,
    lat_in: Vec<Vec<(usize, i64)>>,
    /// node indices in ready-list order
    rank: Vec<usize>,
    cost1: Vec<i64>,
    cost2: Vec<i64>,
}

impl Region {
    fn cost(&self, op: i64) -> (i64, i64, i64) {
        *self.cost.get(&op).unwrap_or(&(0, 0, 0x300))
    }

    /// schedwant._prio
    pub fn prio(&self, ht: i64, ns: i64, fl: i64) -> i64 {
        let w = &self.hwt;
        sh(fl >> 1 & 1, w[0]) + sh(ht, w[1]) + sh(ns, w[2]) + sh(fl & 1, w[3]) + sh(fl >> 2 & 1, w[5])
    }

    /// Region.replay(edges, nsd) -> (order, prio)
    pub fn replay(&self, edges: &[Edge], nsd: &HashMap<i64, i64>) -> Result<(Vec<i64>, HashMap<i64, i64>), Fail> {
        let k = self.keys.len();
        let idx: HashMap<i64, usize> = self.keys.iter().enumerate().map(|(i, &t)| (t, i)).collect();
        let nodes: Vec<&Node> = self.keys.iter().map(|t| &self.n[t]).collect();
        // succ (every edge from a node: heights and successor counts) and pred (both ends nodes, not breakable)
        let mut succ: Vec<Vec<(Option<usize>, i64)>> = vec![vec![]; k];
        let mut pred: Vec<Vec<usize>> = vec![vec![]; k];
        let mut lat_in: Vec<Vec<(usize, i64)>> = vec![vec![]; k];
        for &(a, b, lat, _ty) in edges {
            let (ia, ib) = (idx.get(&a).cloned(), idx.get(&b).cloned());
            if let Some(ia) = ia {
                succ[ia].push((ib, lat));
            }
            if let (Some(ia), Some(ib)) = (ia, ib) {
                if !self.brk.contains(&(a, b)) && !pred[ib].contains(&ia) {
                    pred[ib].push(ia);
                }
                lat_in[ib].push((ia, lat));
            }
        }
        // heights: h(t) = 1 + max(h(b) + lat) over t's successors (0 for a non-node), the traced ht without any
        let mut ht: Vec<Option<i64>> = vec![None; k];
        fn h(t: usize, nodes: &[&Node], succ: &[Vec<(Option<usize>, i64)>], ht: &mut Vec<Option<i64>>, depth: usize) -> Result<i64, Fail> {
            if let Some(v) = ht[t] {
                return Ok(v);
            }
            if depth > 900 {
                return Err(Fail("RecursionError".into()));
            }
            let v = if succ[t].is_empty() {
                nodes[t].ht
            } else {
                let mut m = i64::MIN;
                for &(b, lat) in &succ[t] {
                    let hb = match b {
                        Some(b) => h(b, nodes, succ, ht, depth + 1)?,
                        None => 0,
                    };
                    m = m.max(hb + lat);
                }
                1 + m
            };
            ht[t] = Some(v);
            Ok(v)
        }
        let mut prio_v = vec![0i64; k];
        let mut prio: HashMap<i64, i64> = HashMap::new();
        for i in 0..k {
            let x = nodes[i];
            let ns = succ[i].len() as i64 + nsd.get(&self.keys[i]).cloned().unwrap_or(0);
            let hi = h(i, &nodes, &succ, &mut ht, 0)?;
            let p0 = self.prio(x.ht, x.ns, x.fl);
            let p = self.prio(hi, ns, x.fl) + if x.prio >= p0 { x.prio - p0 } else { 0 };
            prio_v[i] = p;
            prio.insert(self.keys[i], p);
        }
        let mut rank: Vec<usize> = (0..k).collect();
        rank.sort_by_key(|&i| (-prio_v[i], nodes[i].lex));
        let rp = Rp {
            r: self,
            cost1: nodes.iter().map(|n| self.cost(n.op).1).collect(),
            cost2: nodes.iter().map(|n| self.cost(n.op).2).collect(),
            nodes,
            pred,
            lat_in,
            rank,
        };
        let order = if !self.cycles {
            rp.shortcut()
        } else if self.p5 {
            rp.simulate_p5(&idx)?
        } else {
            rp.simulate(&idx)
        };
        Ok((order.into_iter().map(|i| self.keys[i]).collect(), prio))
    }
}

impl<'a> Rp<'a> {
    fn ready(&self, issued: &[Option<i64>]) -> Vec<usize> {
        self.rank.iter().cloned().filter(|&i| issued[i].is_none() && self.pred[i].iter().all(|&a| issued[a].is_some())).collect()
    }

    fn shortcut(&self) -> Vec<usize> {
        let k = self.nodes.len();
        let mut done: Vec<Option<i64>> = vec![None; k];
        let mut out = vec![];
        while out.len() < k {
            match self.ready(&done).first() {
                Some(&t) => {
                    out.push(t);
                    done[t] = Some(0);
                }
                None => break,
            }
        }
        out
    }

    fn est_of(&self, x: usize, issued: &[Option<i64>]) -> Option<i64> {
        self.lat_in[x].iter().filter_map(|&(a, lat)| issued[a].map(|c| c + lat)).max()
    }

    /// SchSelectInstrs (13.10.3077 107b529d, 13.00.9466 1075fdc1): a successor's est counts from the issue cycle plus
    /// the issuing unit's busy counter at the cycle's start, so `eff` holds cyc + max(busy, 0); the issued ops' costs
    /// are added after the cycle's picks (SchSchedGraph), as schedwant.Region._simulate does.
    fn simulate(&self, idx: &HashMap<i64, usize>) -> Vec<usize> {
        let k = self.nodes.len();
        let mut issued: Vec<Option<i64>> = vec![None; k];
        let mut eff: Vec<Option<i64>> = vec![None; k];
        let mut out = vec![];
        let mut busy = [0i64; 4];
        let mut cyc = 0i64;
        let dl = Delay::new(self, idx);
        while out.len() < k && cyc < 100000 {
            let mut used = [false; 4];
            let mut picked: Vec<(usize, i64)> = vec![];
            for _slot in 0..3 {
                let mut pick = None;
                for x in self.ready(&issued) {
                    let mut u = self.nodes[x].unit & 0xff;
                    let ok;
                    if u >= 4 {
                        ok = busy.iter().all(|&b| b < 3);
                        u = 0;
                    } else {
                        ok = !(used[u as usize] || busy[u as usize] >= 3);
                    }
                    if !ok {
                        continue;
                    }
                    let est = self.est_of(x, &eff).unwrap_or(self.nodes[x].est);
                    if est <= cyc + busy[u as usize].max(0) && !dl.delayed(x, &issued) {
                        pick = Some((x, u));
                        break;
                    }
                }
                let (x, u) = match pick {
                    Some(p) => p,
                    None => break,
                };
                issued[x] = Some(cyc);
                eff[x] = Some(cyc + busy[u as usize].max(0));
                out.push(x);
                used[u as usize] = true;
                picked.push((x, u));
            }
            for &(x, u) in &picked {
                // the costs land after the cycle's picks (SchSchedGraph)
                busy[u as usize] = busy[u as usize].max(0) + self.cost1[x];
            }
            cyc += 1;
            for b in busy.iter_mut() {
                *b -= 1;
            }
        }
        out
    }

    fn p5_pairable(&self, f: usize, s: usize) -> Result<bool, Fail> {
        let fx = self.nodes[f].x.as_ref().ok_or_else(|| Fail("KeyError: 'x'".into()))?;
        if (fx[0] >> 16) & 0xf000 == 0x4000 {
            return Ok(self.cost2[f] == 0x102 && self.nodes[s].op == 0x5f);
        }
        let (a, b) = (self.cost2[f], self.cost2[s]);
        Ok((a == 0 || a == 0x100) && (b == 0 || b == 0x200))
    }

    fn simulate_p5(&self, idx: &HashMap<i64, usize>) -> Result<Vec<usize>, Fail> {
        let k = self.nodes.len();
        let n = &self.nodes;
        let mut agi: Vec<Vec<usize>> = vec![vec![]; k];
        for &((a, b), ty) in &self.r.ekind {
            if ty >= 0x10 {
                if let (Some(&ia), Some(&ib)) = (idx.get(&a), idx.get(&b)) {
                    agi[ib].push(ia);
                }
            }
        }
        let mut issued: Vec<Option<i64>> = vec![None; k];
        let mut out = vec![];
        let mut busy = [0i64; 4];
        let (mut cyc, mut fdiv) = (0i64, 0i64);
        let mut last: Option<usize> = None;
        let est = |x: usize, issued: &[Option<i64>]| -> i64 { self.est_of(x, issued).unwrap_or(i64::MIN).max(n[x].est) };
        let bget = |busy: &[i64; 4], u: i64| -> Result<i64, Fail> {
            if (0..4).contains(&u) { Ok(busy[u as usize]) } else { Err(Fail("IndexError: list index out of range".into())) }
        };
        let xs = |t: usize| -> Result<&Vec<i64>, Fail> { n[t].x.as_ref().ok_or_else(|| Fail("KeyError: 'x'".into())) };
        while out.len() < k && cyc < 100000 {
            let mut first: Option<usize> = None;
            let mut units: Vec<(usize, i64)> = vec![];
            for slot in 0..2 {
                let ready = self.ready(&issued);
                let mut inr = vec![false; k];
                for &x in &ready {
                    inr[x] = true;
                }
                let mut pick = None;
                for &x in &ready {
                    let xn = n[x];
                    if xn.op == 0x46 && fdiv > 0 {
                        continue;
                    }
                    let u0 = xn.unit & 0xffff;
                    let u: Option<i64> = if u0 >= 4 {
                        if busy.iter().all(|&b| b < 1) { Some(0) } else { None }
                    } else if slot == 0 {
                        if bget(&busy, u0)? < 1 && bget(&busy, u0 + 1)? < 1 { Some(u0) } else { None }
                    } else if first.is_some() && self.p5_pairable(first.unwrap(), x)? {
                        Some(u0 + 1)
                    } else {
                        None
                    };
                    let u = match u {
                        Some(u) => u,
                        None => continue,
                    };
                    if agi[x].iter().any(|&p| inr[p] && est(p, &issued) <= cyc + 1) {
                        continue;
                    }
                    // badfp(x, ready)
                    let bad = match last {
                        None => false,
                        Some(l) => {
                            let ln = n[l];
                            let lx2 = ln.x.as_ref().map(|v| v[2]).unwrap_or(0);
                            if !(ln.op == 0x5f || (ln.op == self.r.p5_paren && lx2 == 0x5f)) {
                                false
                            } else {
                                let s = xs(x)?[0] >> 28;
                                if (if (0..63).contains(&s) { 1i64 << s } else { 0 }) & 0xe == 0 {
                                    false
                                } else {
                                    let mut any = false;
                                    for &y in &ready {
                                        if (xs(y)?[0] >> 16) & 0xf000 == 0x4000 && est(y, &issued) <= cyc + 1 {
                                            any = true;
                                            break;
                                        }
                                    }
                                    busy[2] <= 1 && any
                                }
                            }
                        }
                    };
                    if bad || est(x, &issued) > cyc + bget(&busy, u)?.max(0) {
                        continue;
                    }
                    pick = Some((x, u));
                    break;
                }
                let (x, u) = match pick {
                    Some(p) => p,
                    None => break,
                };
                issued[x] = Some(cyc);
                out.push(x);
                units.push((x, u));
                if slot == 0 {
                    first = Some(x);
                }
            }
            for &(x, u) in &units {
                let op = n[x].op;
                if 0 < op && op < self.r.p5_opmax {
                    let b = bget(&busy, u)?.max(0) + self.cost1[x];
                    busy[u as usize] = b;
                    if op == 0x46 {
                        fdiv = 2;
                    }
                }
                last = Some(x);
            }
            cyc += 1;
            for b in busy.iter_mut() {
                *b -= 1;
            }
            fdiv -= 1;
        }
        Ok(out)
    }
}

/// Region._delayed (cl 15.00, sched_delay_cmp) over the region's own edges (not the perturbed ones): for a cmp /
/// test x whose one successor j is a jcc, the predecessors of j (one entry per edge) that x waits on.
struct Delay {
    /// per node: None (never delayed) or Some(the node sources of j's in-edges, one per edge)
    cand: Vec<Option<Vec<usize>>>,
}

impl Delay {
    fn new(rp: &Rp, idx: &HashMap<i64, usize>) -> Delay {
        let r = rp.r;
        let d = &r.delay_cmp;
        let k = rp.nodes.len();
        let mut cand = vec![None; k];
        if d.len() < 3 {
            return Delay { cand };
        }
        for x in 0..k {
            let nx = rp.nodes[x];
            if !(nx.op == d[0] || nx.op == d[1]) {
                continue;
            }
            let t = r.keys[x];
            let succ: HashSet<i64> = r.edges.iter().filter(|e| e.0 == t).map(|e| e.1).collect();
            if succ.len() != 1 {
                continue;
            }
            let j = *succ.iter().next().unwrap();
            let jn = match r.n.get(&j) {
                Some(n) if n.op == d[2] => n,
                _ => continue,
            };
            if let (Some(xx), Some(jx)) = (&nx.x, &jn.x) {
                if !xx.is_empty() && !jx.is_empty() {
                    if !(xx[1] & 0xff == 1 || xx[2] & 0xff == 1) {
                        continue;
                    }
                    if nx.op == d[0] && ![1, 2, 7, 8, 9, 10].contains(&(jx[0] >> 16 & 0x1f)) {
                        continue;
                    }
                }
            }
            cand[x] = Some(r.edges.iter().filter(|e| e.1 == j).filter_map(|e| idx.get(&e.0).cloned()).collect());
        }
        Delay { cand }
    }

    fn delayed(&self, x: usize, issued: &[Option<i64>]) -> bool {
        match &self.cand[x] {
            None => false,
            Some(ps) => ps.iter().filter(|&&a| issued[a].is_none()).count() != 1,
        }
    }
}
