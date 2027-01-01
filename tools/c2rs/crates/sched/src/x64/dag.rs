//! DagBuildGraph + SchComputeStaticPriority from a region's IL (docs/c2/sched17.md 6.x): the IL dump of each tuple,
//! the leaf kinds and flags, the memory leaves' points-at sets and the build's cost rows give the DAG.

use super::alias::{memb_interf, pas_interf, AliasInfo, Facts, ILAlias};
use super::cost::{self, View};
use super::il::{covers, il_tuple, imm, overlap, reginfo, IlTuple, Leaf, CC, RSP};
use super::tables::Tables;
use super::types::{Model, Region, SelEntry};
use crate::build::Result;
use std::collections::HashMap;

/// Which alias facts predict_dag uses.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AliasMode {
    /// the compiler's logged answers; without them, derived from the IL (unless C2SCHED17_ALIAS_IL=0)
    Logged,
    /// derived from the IL (6.2)
    Il,
    /// the guess from the set numbers
    Guess,
}

#[derive(Clone, Debug)]
pub struct DEdge {
    pub from: usize,
    pub to: usize,
    pub ty: i64,
    pub lat: i64,
    /// the break kind (latency word bits 16..)
    pub brk: i64,
    /// made after the producer's priority (no nsucc, no critical path either)
    pub late: bool,
    /// made in the forward pass (in no height)
    pub fwd: bool,
}

#[derive(Clone, Debug, Default)]
pub struct DNode {
    pub t: Option<IlTuple>,
    view: Option<View>,
    pub succ: Vec<usize>,
    pred: Vec<usize>,
    pub flags: i64,
    pub lat: i64,
    pub unit: i64,
    pub dec: Option<i64>,
    pub port: Option<i64>,
    pub thr: Option<i64>,
    pub height: i64,
    pub stat: i64,
    nbreak: usize,
}

/// The nodes by lexical index (0 the entry, N + 1 the exit) and the edges in creation order.
pub struct PDag {
    pub nodes: Vec<DNode>,
    pub edges: Vec<DEdge>,
    last: HashMap<(usize, usize), usize>,
    /// the forward pass's current node: an edge made then from an earlier node is `late`
    fwd: Option<usize>,
}

impl PDag {
    fn add(&mut self, e: DEdge) -> usize {
        let i = self.edges.len();
        self.nodes[e.from].succ.push(i);
        self.nodes[e.to].pred.push(i);
        self.edges.push(e);
        i
    }

    /// DagMakeDep / DagMakeOrUpdateDep: one edge per pair (the producer is found in b's predecessor list).
    fn mk(&mut self, a: usize, b: usize, ty: i64, lat: i64, update: bool) -> usize {
        if update {
            if let Some(&i) = self.last.get(&(a, b)) {
                self.edges[i].ty |= ty;
                return i;
            }
        }
        let (fwd, late) = match self.fwd {
            Some(n) => (true, a < n),
            None => (false, false),
        };
        let i = self.add(DEdge { from: a, to: b, ty, lat, brk: 0, late, fwd });
        self.last.insert((a, b), i);
        i
    }

    fn dep(&mut self, a: usize, b: usize, ty: i64) -> usize {
        self.mk(a, b, ty, 0, true)
    }
}

#[derive(Clone, PartialEq)]
enum VKey {
    Root(i64),
    Name(Option<String>),
}

#[derive(Clone, PartialEq)]
struct Var {
    key: VKey,
    off: i64,
    size: i64,
}

enum RKey {
    Reg(i64),
    Var(Var),
}

#[derive(Default)]
struct Lists {
    /// the last control point
    cp: usize,
    defs: Vec<(RKey, usize)>,
    uses: Vec<(RKey, usize)>,
    mdefs: Vec<(Leaf, usize)>,
    muses: Vec<(Leaf, usize)>,
}

const CONTROL_KINDS: [i64; 8] = [0xf, 0x11, 0x13, 0x14, 0x17, 0x18, 0x19, 0x1a];
/// the opcodes of SchmdAgiStall's implicit rsp users on K8: push, pop, _epush, _epop
const PUSHPOP: [i64; 4] = [0x1fd, 0x1d4, 0x81, 0x80];

/// The registers a call's register-set leaf (kind 10) clobbers: the Win64 volatile set (rax rcx rdx r8-r11, xmm0-5;
/// the flags are the call's own unnamed cc destination).
fn call_clobbers() -> Vec<i64> {
    [1, 2, 3, 9, 10, 11, 12].into_iter().chain(112..118).collect()
}

fn mem_interf(e: &Leaf, c: &Leaf, facts: Option<&Facts>) -> bool {
    // ItfPartialInterf 0x100ddb70 for the memory lists (leaf kinds 6 memory, 11 memory set, 2 address-taken variable):
    // by PAS and set membership; a memory set marked by +0x1c bit 8 meets only another marked one
    if e.kind == 11 || c.kind == 11 {
        let (fe, fc) = (e.kind == 11 && e.flags & 0x100 != 0, c.kind == 11 && c.flags & 0x100 != 0);
        if (fe || fc) && !(fe && fc) {
            return false;
        }
    }
    if e.kind == 2 && c.kind == 2 {
        if let (Some(a), Some(b)) = (e.root, c.root) {
            return a == b && (e.symid == c.symid || (c.off < e.off + e.size && e.off < c.off + c.size));
        }
        return e.symid == c.symid;
    }
    if e.kind == 2 || c.kind == 2 {
        let (v, m) = if e.kind == 2 { (e, c) } else { (c, e) };
        return memb_interf(v.symid, m.pas, facts);
    }
    pas_interf(e.pas, c.pas, facts, e, c)
}

fn same_var(a: &Var, b: &Var) -> bool {
    // ItfSymsPartialInterf of two variables: the same root and overlapping ranges (or no sizes known)
    a.key == b.key && (a == b || (b.off < a.off + a.size && a.off < b.off + b.size))
}

struct Build<'a> {
    d: PDag,
    st: Lists,
    region: &'a Region,
    atom: bool,
    facts: Option<Facts>,
    tups: &'a [IlTuple],
}

impl Build<'_> {
    fn tup(&self, n: usize) -> Option<&IlTuple> {
        self.d.nodes[n].t.as_ref()
    }

    /// DagMakeControlPoint: a control edge from every node since the last control point without successors.
    fn control(&mut self, n: usize) {
        for m in self.st.cp..n {
            if self.d.nodes[m].succ.is_empty() {
                self.d.mk(m, n, 0x80000, 0, false);
            }
        }
        if self.tup(n).is_some_and(|t| t.kind == 0x1a) && self.tup(self.st.cp).is_some_and(|t| t.kind == 0x1a) {
            self.d.dep(self.st.cp, n, 0x80000);
        }
        self.d.nodes[n].flags |= 0x20;
        self.st = Lists { cp: n, ..Default::default() };
    }

    /// SchmdAgiStall 0x100e46d0 (K8): 1 when the consumer's first memory leaf (sources: kind 5 / 6, then destinations:
    /// kind 6) has reg as index or base; with no memory leaf at all, 1 when reg is rsp itself and the consumer is a
    /// push / pop / _epush / _epop and the producer is none of them.
    fn agi(&self, prod: usize, cons: usize, reg: i64) -> i64 {
        let Some(t) = self.tup(cons) else { return 0 };
        let m = t.src.iter().filter(|l| matches!(l.kind, 5 | 6)).chain(t.dst.iter().filter(|l| l.kind == 6)).next();
        if let Some(l) = m {
            return (l.index == Some(reg) || l.base == Some(reg)) as i64;
        }
        if reg == RSP && !self.tup(prod).is_some_and(|p| PUSHPOP.contains(&p.opc)) && PUSHPOP.contains(&t.opc) {
            return 1;
        }
        0
    }

    fn true_dep(&mut self, prod: usize, n: usize, reg: i64) {
        let e = self.d.dep(prod, n, 1);
        let none = self.tup(prod).is_some_and(|p| p.opc == 0x517);
        let lat = if self.atom {
            match (&self.d.nodes[prod].view, &self.d.nodes[n].view) {
                (Some(p), Some(c)) if !none => cost::atom_true_lat(p, c, self.d.nodes[prod].lat, reg),
                _ => 0,
            }
        } else if none {
            0
        } else {
            self.d.nodes[prod].lat + self.agi(prod, n, reg)
        };
        let x = &mut self.d.edges[e].lat;
        *x = (*x).max(lat);
    }

    fn reg_def(&mut self, n: usize, r: i64, cc_free: bool, anti_r: Option<i64>) {
        if !cc_free {
            for k in 0..self.st.defs.len() {
                let (RKey::Reg(dr), dn) = (&self.st.defs[k].0, self.st.defs[k].1) else { continue };
                let dr = *dr;
                if !overlap(dr, r) {
                    continue;
                }
                let e = self.d.dep(dn, n, 4); // output: latency max(lat, 0) on K8, max(lat, 1) on Atom
                if self.atom {
                    let x = &mut self.d.edges[e].lat;
                    *x = (*x).max(1);
                }
                if reginfo(r).0 == CC {
                    continue; // a flags definition kills nothing
                }
                if covers(dr, r) {
                    break;
                }
            }
        }
        let ar = anti_r.unwrap_or(r);
        for k in 0..self.st.uses.len() {
            if let (RKey::Reg(ur), un) = (&self.st.uses[k].0, self.st.uses[k].1) {
                if overlap(*ur, ar) {
                    self.d.dep(un, n, 2);
                }
            }
        }
    }

    /// The widened root replaced in the destination's anti-edge check (19.38: a vector partial register's SYM class
    /// bits; text names xmmN / ymmNh / ymmN, not the scalar fxmmN* pseudo-registers).
    fn anti_reg(t: &IlTuple, l: &Leaf) -> Option<i64> {
        let r = l.reg.filter(|_| t.widen)?;
        let nm = l.rvar().0;
        if nm.starts_with("xmm") || nm.starts_with("ymm") || nm.starts_with("zmm") {
            let fam = reginfo(r).0;
            if (112..=127).contains(&fam) {
                return Some(fam);
            }
        }
        None
    }

    /// SchmdPseudoCCDef 0x100e51c0 (and the same walk inline at 0x100e3624): an unnamed flags clobber (the leaf's own
    /// symbol is cc) that a later instruction of the region overwrites before anything reads the flags, with no branch
    /// or non-instruction between.
    fn pseudo_cc(&self, n: usize, l: &Leaf) -> bool {
        if l.reg != Some(CC) || l.sym.as_deref() != Some("cc") {
            return false;
        }
        for t in self.tups.iter().skip(n) {
            if !t.instr || t.kind == 0x11 {
                return false;
            }
            let flags = |x: &Leaf| x.kind == 1 && x.reg.is_some_and(|r| r != 0 && reginfo(r).0 == CC);
            if t.src.iter().any(flags) {
                return false;
            }
            if t.dst.iter().any(flags) {
                return true;
            }
        }
        false
    }

    /// The registers of a register-set destination (a call's clobbers, in register-number order): the bit vector as
    /// logged, else the Win64 volatile set.
    fn kills(&self, n: usize) -> Vec<i64> {
        self.region.kill.as_ref().and_then(|k| k.get(&n.to_string())).cloned().unwrap_or_else(call_clobbers)
    }

    /// A variable leaf goes to the memory lists when its SYM is not a variable / temporary (kind 3, 4, 5) or is
    /// address-taken (SYM +9 bit 1), on 19.29 also when a variable of its stack slot is.
    fn is_mem(&self, l: &Leaf) -> bool {
        !matches!(l.symkind, Some(3 | 4 | 5) | None)
            || l.addrtaken
            || l.symid.is_some_and(|s| self.region.slot.as_ref().is_some_and(|v| v.contains(&s)))
    }

    /// A variable in the register lists: (root, offset, size) when its SYM was logged, else its name.
    fn sv(l: &Leaf) -> Var {
        match l.root {
            Some(r) => Var { key: VKey::Root(r), off: l.off, size: l.size },
            None => Var { key: VKey::Name(l.sym.clone()), off: 0, size: 0 },
        }
    }

    /// DagChkSymDefs on a variable (a kind-2 leaf that is not address-taken): the register lists, by symbol.
    fn sym_defs(&mut self, sym: &Var, n: usize, ty: i64) {
        for k in 0..self.st.defs.len() {
            let (RKey::Var(dr), dn) = (&self.st.defs[k].0, self.st.defs[k].1) else { continue };
            if !same_var(dr, sym) {
                continue;
            }
            let whole = dr.key == sym.key && dr.off <= sym.off && dr.off + dr.size >= sym.off + sym.size;
            let e = self.d.dep(dn, n, ty);
            if ty == 0x20 {
                self.d.edges[e].lat = 1;
            }
            if whole {
                break;
            }
        }
    }

    fn sym_refs(&mut self, sym: &Var, n: usize, ty: i64) {
        for k in 0..self.st.uses.len() {
            if let (RKey::Var(ur), un) = (&self.st.uses[k].0, self.st.uses[k].1) {
                if same_var(ur, sym) {
                    self.d.dep(un, n, ty);
                }
            }
        }
    }

    /// Edges from the memory definitions to node n for the operand l (DagChkMemrefDefs).
    fn mdefs(&mut self, l: &Leaf, n: usize, ty: i64) {
        for k in 0..self.st.mdefs.len() {
            let (ml, mn) = (&self.st.mdefs[k].0, self.st.mdefs[k].1);
            if l.kind == 2 && ml.kind == 2 && ml.symid == l.symid {
                self.d.dep(mn, n, ty); // ItfInterfVolatileFilter(.., ItfTotalInterf): and stop
                break;
            }
            if (ml.flags & 0x2000 != 0 && !(l.kind == 6 && l.pas == Some(3))) || mem_interf(ml, l, self.facts.as_ref()) {
                self.d.dep(mn, n, ty);
            }
        }
    }

    fn node(&mut self, n: usize, t: &IlTuple) {
        let k = t.kind;
        if (CONTROL_KINDS.contains(&k) && t.opc != 0x577 && !(k == 0x14 && t.opc == 0x58f)) || k == 0x15 || (k == 0x16 && t.opc != 0x59e) {
            self.control(n);
        }
        if t.instr {
            let (srcs, dsts) = (&t.src, &t.dst);
            let zero = (matches!(t.opc, 0x2b5 | 0x2b6 | 0x2b7 | 0x3e8 | 0x3e9) && srcs.len() >= 2 && srcs[0].kind == 1
                && srcs[1].kind == 1 && srcs[0].reg.is_some() && srcs[0].reg == srcs[1].reg)
                || (t.opc == 0x16d && srcs.len() >= 2 && srcs[0].kind == 1 && imm(&srcs[1]) == Some(-1));
            if zero {
                // DagMakeAntiOutputDeps 0x100e4e10: the destinations' output / anti edges only
                for l in dsts {
                    if let (1, Some(r)) = (l.kind, l.reg) {
                        let cc = self.pseudo_cc(n, l);
                        self.reg_def(n, r, cc, Self::anti_reg(t, l));
                    }
                }
            } else {
                for l in srcs {
                    if let (1, Some(r)) = (l.kind, l.reg) {
                        for j in 0..self.st.defs.len() {
                            if let (RKey::Reg(dr), dn) = (&self.st.defs[j].0, self.st.defs[j].1) {
                                let dr = *dr;
                                if overlap(dr, r) {
                                    self.true_dep(dn, n, r);
                                    if covers(dr, r) {
                                        break;
                                    }
                                }
                            }
                        }
                    } else if l.kind == 2 && !self.is_mem(l) {
                        self.sym_defs(&Self::sv(l), n, 0x20);
                    } else if matches!(l.kind, 6 | 11 | 2) && !(l.kind == 6 && l.pas == Some(2)) {
                        self.mdefs(l, n, 0x20);
                    }
                }
                for l in dsts {
                    if let (1, Some(r)) = (l.kind, l.reg) {
                        let cc = self.pseudo_cc(n, l);
                        self.reg_def(n, r, cc, Self::anti_reg(t, l));
                    } else if l.kind == 2 && !self.is_mem(l) {
                        self.sym_defs(&Self::sv(l), n, 0x80);
                        self.sym_refs(&Self::sv(l), n, 0x40);
                    } else if matches!(l.kind, 6 | 11 | 2) {
                        if !(l.kind == 6 && l.pas == Some(2)) {
                            self.mdefs(l, n, 0x80);
                        }
                        for j in 0..self.st.muses.len() {
                            let (ml, mn) = (&self.st.muses[j].0, self.st.muses[j].1);
                            if mem_interf(ml, l, self.facts.as_ref()) {
                                self.d.dep(mn, n, 0x40);
                            }
                        }
                    } else if l.kind == 10 {
                        for r in self.kills(n) {
                            self.reg_def(n, r, false, None);
                        }
                    }
                }
            }
            if matches!(t.opc, 0x18 | 0x3eb | 0x4f0 | 0x4f2 | 0x4f3) {
                self.control(n); // call (and four others): a control point
            }
            // the lists (newest first; pushed at the end, walked in reverse order): see `newest`
            let mut uses = vec![];
            let mut muses = vec![];
            let mut defs = vec![];
            let mut mdefs = vec![];
            for l in srcs {
                match (l.kind, l.reg) {
                    (1, Some(r)) => uses.push((RKey::Reg(r), n)),
                    (2, _) => {
                        uses.push((RKey::Reg(RSP), n)); // get_local_base_reg: the frame register is used too
                        if self.is_mem(l) {
                            muses.push((l.clone(), n));
                        } else {
                            uses.push((RKey::Var(Self::sv(l)), n));
                        }
                    }
                    (6 | 11, _) => muses.push((l.clone(), n)),
                    _ => {}
                }
            }
            for l in dsts {
                match (l.kind, l.reg) {
                    (1, Some(r)) => defs.push((RKey::Reg(r), n)),
                    (2, _) => {
                        uses.push((RKey::Reg(RSP), n));
                        if self.is_mem(l) {
                            mdefs.push((l.clone(), n));
                        } else {
                            defs.push((RKey::Var(Self::sv(l)), n));
                        }
                    }
                    (6 | 11, _) => mdefs.push((l.clone(), n)),
                    (10, _) => defs.extend(self.kills(n).into_iter().map(|r| (RKey::Reg(r), n))),
                    _ => {}
                }
            }
            newest(&mut self.st.uses, uses);
            newest(&mut self.st.muses, muses);
            newest(&mut self.st.defs, defs);
            newest(&mut self.st.mdefs, mdefs);
        }
        if self.d.nodes[n].pred.is_empty() {
            self.d.mk(self.st.cp, n, 0x80000, 0, false);
        }
    }
}

/// The lists are newest first: each new entry goes to the front.
fn newest<T>(list: &mut Vec<T>, mut new: Vec<T>) {
    new.reverse();
    new.append(list);
    *list = new;
}

/// DagBuildGraph + SchmdFindCBranchDep + SchComputeStaticPriority from the region's IL. Model::Atom: OpSchedInfoAtom's
/// latencies, units, ports and throughputs, the Atom true / output edge latencies and breakable cases (7).
pub fn predict_dag(tables: &Tables, region: &Region, alias: AliasMode, model: Model, info: Option<&AliasInfo>) -> Result<PDag> {
    let atom = model == Model::Atom;
    let mut recs: Vec<_> = region.nodes.as_deref().ok_or("the region was traced without --il")?.iter().collect();
    recs.sort_by_key(|n| n.lex);
    let mut tups = recs.iter().map(|n| il_tuple(tables, n)).collect::<Result<Vec<_>>>()?;
    let srcw: HashMap<i64, &Vec<Vec<i64>>> = region.sel.iter().filter_map(|s| Some((s.lex, s.srcw.as_ref()?))).collect();
    for (k, t) in tups.iter_mut().enumerate() {
        // exports traced before the IL probe logged (+0x2c, +8): those of the first four sources from the issue probe
        for (i, l) in t.src.iter_mut().take(4).enumerate() {
            if matches!(l.kind, 5 | 6) && l.w8.is_none() {
                if let Some(w) = srcw.get(&(k as i64 + 1)).and_then(|v| v.get(i)).filter(|w| w.len() >= 4) {
                    (l.w2c, l.w8) = (Some(w[2]), Some(w[3]));
                }
            }
        }
    }
    let n = tups.len();
    let from_il = || Facts::Il(Box::new(ILAlias::new(&tups, &info.cloned().unwrap_or_default())));
    let facts = match alias {
        AliasMode::Il => Some(from_il()),
        AliasMode::Logged => match &region.alias {
            Some(a) => Some(Facts::logged(a)),
            // no logged answers (a trace without the alias probes): derive them
            None if tables.b.ws.env.get("C2SCHED17_ALIAS_IL") != Some("0") => Some(from_il()),
            None => None,
        },
        AliasMode::Guess => None,
    };
    let mut d = PDag { nodes: vec![DNode { flags: 0x20, ..Default::default() }], edges: vec![], last: HashMap::new(), fwd: None };
    for t in &tups {
        let f = (if t.src.iter().any(|l| matches!(l.kind, 6 | 2)) { 4 } else { 0 })
            | (if t.dst.iter().any(|l| matches!(l.kind, 6 | 2)) { 8 } else { 0 });
        let mut node = DNode { t: Some(t.clone()), flags: f, ..Default::default() };
        if atom {
            let v = View::of_il(t);
            if t.instr {
                node.lat = cost::atom_latency(tables, &v)?;
                node.unit = cost::atom_unit(tables, &v)?;
            }
            node.port = Some(cost::atom_port(tables, &v)?);
            node.thr = Some(cost::atom_throughput(tables, &v)?);
            node.view = Some(v);
        } else {
            node.lat = if t.instr { cost::k8_latency(tables, t)? } else { 0 }; // a non-instruction tuple: 0
            node.unit = cost::k8_unit(tables, t)?;
            node.dec = cost::k8_dec(tables, t)?;
        }
        d.nodes.push(node);
    }
    let mut b = Build { d, st: Lists::default(), region, atom, facts, tups: &tups };
    for (k, t) in tups.iter().enumerate() {
        b.node(k + 1, t);
    }
    b.d.nodes.push(DNode::default());
    b.control(n + 1);
    let mut d = b.d;
    // SchmdFindCBranchDep: the final jcc
    if let Some(t) = d.nodes[n].t.clone().filter(|t| (0xff..=0x102).contains(&t.opc)) {
        let br = t.src.get(1);
        for ei in d.nodes[n].pred.clone() {
            let p = d.edges[ei].from;
            if d.edges[ei].ty & 1 != 0 {
                d.nodes[p].flags |= 2;
            } else if d.edges[ei].ty & 0x80000 != 0 {
                let Some(br) = br.filter(|l| l.kind == 1) else { continue };
                let same = d.nodes[p].t.as_ref().filter(|t| t.instr).is_some_and(|t| {
                    t.dst.iter().any(|l| {
                        l.kind == 1 && matches!((l.reg, br.reg), (Some(a), Some(c)) if reginfo(a).0 == reginfo(c).0)
                    })
                });
                if same {
                    d.nodes[p].flags |= 2;
                    d.edges[ei].ty |= 1;
                    d.edges[ei].lat = 1;
                }
            }
        }
    }
    // heights (backward), then breakable edges, C and the static priority (forward)
    let last = d.nodes.len() - 1;
    for k in (0..last).rev() {
        let h = d.nodes[k].succ.iter().map(|&e| d.nodes[d.edges[e].to].height + d.edges[e].lat).max().unwrap_or(0);
        d.nodes[k].height = 1 + h;
    }
    d.nodes[0].flags |= 1;
    for k in 0..last {
        d.fwd = Some(k);
        for e in d.nodes[k].succ.clone() {
            breakable(&mut d, e, model, region.speed.unwrap_or(true))?;
        }
        if k != 0 && d.nodes[k].pred.len() == d.nodes[k].nbreak {
            // DagMakeBackwardControlDep 0x100e71d0: only breakable predecessors: a control edge from the nearest
            // earlier control point, made with DagMakeOrUpdateDep
            let cp = (0..k).rev().find(|&m| d.nodes[m].flags & 0x20 != 0).ok_or("no control point before a node")?;
            d.dep(cp, k, 0x80000);
        }
        if d.nodes[k].flags & 1 != 0 {
            for e in d.nodes[k].succ.clone() {
                let to = d.edges[e].to;
                if d.nodes[k].height == d.nodes[to].height + d.edges[e].lat + 1 {
                    d.nodes[to].flags |= 1;
                }
            }
        }
        let nd = &mut d.nodes[k];
        let f = nd.flags;
        let mut p = ((f >> 1 & 1) << 23) + (nd.height.min(0xffff) << 5) + ((nd.succ.len() as i64) << 10) + ((f & 1) << 1)
            + ((f >> 2 & 1) << 15);
        if nd.t.as_ref().is_some_and(|t| t.ty & 0x1f000 == 0x5000) {
            p += f >> 3 & 1;
        }
        nd.stat = p;
    }
    Ok(d)
}

/// SchmdFindAGI 0x100e7070: a's first register destination that is not a memory leaf or the flags, and b's memory leaf
/// (its first memory source, else first memory destination) addressed through exactly that register, unless b reads
/// the flags or names the register as its first source, or as its second one other than as that leaf's base / index.
fn find_agi<'t>(a: &IlTuple, b: &'t IlTuple) -> Option<(&'t Leaf, i64)> {
    let mut sym = None;
    for l in &a.dst {
        if l.kind == 6 {
            return None;
        }
        if l.kind == 1 {
            if let Some(r) = l.reg.filter(|&r| r != 0 && reginfo(r).0 != CC) {
                sym = Some(r);
                break;
            }
        }
    }
    let sym = sym?;
    let m = b.src.iter().find(|l| l.kind == 6).or_else(|| b.dst.iter().find(|l| l.kind == 6))?;
    if m.index != Some(sym) && m.base != Some(sym) {
        return None;
    }
    if b.src.iter().any(|l| l.kind == 1 && l.reg.is_some_and(|r| r != 0 && reginfo(r).0 == CC)) {
        return None;
    }
    let fam = reginfo(sym).0;
    let same = |l: Option<&Leaf>| l.filter(|l| l.kind == 1).and_then(|l| l.reg).filter(|&r| r != 0 && reginfo(r).0 == fam);
    if same(b.src.first()).is_some() {
        return None;
    }
    // the second source (0x100e7118): the register's family there refuses too, unless that leaf is m's own base or
    // index leaf. The address registers of a tuple's memory leaves are the last leaves of its source chain, so src[1]
    // is one of m's when it lies in that tail and names m's register.
    if let Some(r) = same(b.src.get(1)) {
        let naddr: usize = b.src.iter().chain(&b.dst).filter(|l| matches!(l.kind, 5 | 6))
            .map(|l| l.base.is_some() as usize + l.index.is_some() as usize).sum();
        if !(1 + naddr >= b.src.len() && (m.base == Some(r) || m.index == Some(r))) {
            return None;
        }
    }
    Some((m, sym))
}

fn disp(m: &Leaf) -> i64 {
    m.disp.trim().parse().unwrap_or(0)
}

// memory / address leaf forms (leaf +8, sched17.md 1.6.1): [b + d], [b + i*s + d], [S + i*s + d] (a symbol at +0x2c,
// not printed by the IL dump), [i*s + d]
const AF_BD: i64 = 0x4fe;
const AF_BISD: i64 = 0x4ff;
const AF_ISD: i64 = 0x501;

/// A memory / address leaf's form code: logged by the IL probe, else from the text (an index-only address is taken to
/// be [i*s + d]).
fn form(l: &Leaf) -> Option<i64> {
    if let Some(w) = l.w8.filter(|w| (AF_BD..=AF_ISD).contains(w)) {
        return Some(w);
    }
    match (l.base, l.index) {
        (Some(_), Some(_)) => Some(AF_BISD),
        (Some(_), None) => Some(AF_BD),
        (None, Some(_)) => Some(AF_ISD),
        _ => None,
    }
}

/// SchmdDepIsBreakable 0x100e67b0, every case (sched17.md 1.6.1): an edge between an instruction that moves an address
/// register by a constant (add / sub / inc / dec imm, mul by a scale, lea) and a memory access through that register can
/// be broken by rewriting the access's address. Marks the edge's break kind (>= 0x10: an anti edge, the consumer moves
/// the register), counts it in the consumer's nbreak, and for a true edge gives the consumer the producer's own true /
/// control predecessors. speed: the speed flag; without it a lea's address is never folded, and a displacement is not
/// added to an access that has neither one nor a symbol.
fn breakable(d: &mut PDag, e: usize, model: Model, speed: bool) -> Result<()> {
    let (pi, ci, ety) = (d.edges[e].from, d.edges[e].to, d.edges[e].ty);
    let (p, c) = (&d.nodes[pi], &d.nodes[ci]);
    if p.flags & 0x20 != 0 || c.flags & 0x20 != 0 {
        return Ok(());
    }
    let (Some(pt), Some(ct)) = (p.t.as_ref(), c.t.as_ref()) else { return Ok(()) };
    let isrsp = |t: &IlTuple| t.dst.first().is_some_and(|d| d.kind == 1 && d.reg == Some(RSP));
    let s1imm = |t: &IlTuple| t.src.get(1).and_then(imm);
    let has = |l: &Leaf| l.w2c.is_some_and(|w| w != 0);
    if ety & 1 != 0 {
        // true edge: the switch on the producer's opcode (0x100e684b)
        let Some((m, sym)) = find_agi(pt, ct) else { return Ok(()) };
        let (op, fm) = (pt.opc, form(m));
        let (kind, delta) = if op == 0x29e {
            // sub r, imm: kind 3 (not rsp)
            match s1imm(pt) {
                Some(c) if !isrsp(pt) => (3, -c),
                _ => return Ok(()),
            }
        } else if op == 3 {
            // add r, imm: kind 1; add r, r2: kind 2, always undone at 0x100e6c52
            match s1imm(pt) {
                Some(c) => (1, c),
                None => return Ok(()),
            }
        } else if op == 0xf7 {
            (0xb, 1) // inc: kind 0xb (no rsp test on this path)
        } else if op == 0x75 {
            // dec: kind 0xc (not rsp)
            if isrsp(pt) {
                return Ok(());
            }
            (0xc, -1)
        } else if op == 0x163 {
            // mul r, c (cold 0x102df6fe): kind 4, c a scale
            let Some(c) = s1imm(pt) else { return Ok(()) };
            if m.index.is_none() {
                if !matches!(c, 1 | 2 | 4 | 8) {
                    return Ok(()); // (m has a base: rejected at 0x102df743)
                }
            } else if m.base.is_some() || !matches!(c.checked_shl(m.scale as u32), Some(1 | 2 | 4 | 8)) {
                return Ok(());
            }
            (4, 0)
        } else if op == 0x114 {
            // lea (0x100e68ce): kind 5, 7 or 9
            if has(m) || !speed {
                return Ok(()); // the consumer's address has a symbol part (+0x2c)
            }
            let Some(la) = pt.src.iter().find(|l| l.kind == 5) else { return Ok(()) };
            if la.base == Some(RSP) && la.index.is_none() {
                return Ok(());
            }
            let (fa, ad, md) = (form(la), disp(la), disp(m));
            let kind = if fm == Some(AF_BD) || (fm == Some(AF_ISD) && m.scale == 0) {
                // kind 5 (0x100e6c0b): the lea's address replaces the register; refused when a short displacement
                // would become long, unless both are long already
                if (md.abs() < 0x80 || ad.abs() < 0x80) && (md + ad).abs() > 0x80 {
                    return Ok(());
                }
                5
            } else if m.base == Some(sym) {
                // kind 7: the register is the consumer's base; the lea's address is [b + d] or [i*1 + d]
                if !(fa == Some(AF_BD) || (fa == Some(AF_ISD) && la.scale == 0)) {
                    return Ok(());
                }
                7
            } else {
                // kind 9 (0x100e6db1): the register is the consumer's index; the lea's address is [b + d] (scale 0)
                // or [i*s + d], and the two scales add up to <= 3
                let sa = match fa {
                    Some(AF_BD) => 0,
                    Some(AF_ISD) => la.scale,
                    _ => 99,
                };
                if sa + m.scale > 3 {
                    return Ok(());
                }
                9
            };
            (kind, ad)
        } else {
            return Ok(());
        };
        // 0x100e6c4b, every true kind
        let dp = disp(m);
        if !speed && delta != 0 && dp == 0 && !has(m) {
            return Ok(());
        }
        if dp.abs() < 0x80 && (dp + delta).abs() >= 0x80 {
            return Ok(());
        }
        if ety & 6 != 0 {
            // also anti / output (0x100e6f0a): only for a lea whose address does not use its own destination; the edge
            // is split into a breakable true edge of kind + 1 (folded at issue time by SchmdHasFoldableAGI) and a new
            // plain edge with the other bits (latency 1 when it is an output edge)
            let ok = op == 0x114 && pt.src.first().is_some_and(|a0| a0.base != Some(sym) && a0.index != Some(sym));
            if !ok {
                return Ok(());
            }
            d.add(DEdge { from: pi, to: ci, ty: ety & !1, lat: (ety & 4 != 0) as i64, brk: 0, late: false, fwd: false });
            d.edges[e].ty = 1;
            d.edges[e].brk = kind + 1;
            d.nodes[ci].nbreak += 1;
            return Ok(());
        }
        d.edges[e].brk = kind;
        let lat = d.edges[e].lat;
        for pe in d.nodes[pi].pred.clone() {
            // 0x100e6cb9: a true predecessor of the producer that is not yet one of the consumer (an edge of any type)
            // becomes one with the broken edge's latency (on Atom the producer's own edge is then set to 1); a control
            // bit is copied (DagMakeOrUpdateDep)
            let (from, ty) = (d.edges[pe].from, d.edges[pe].ty);
            let have = d.nodes[ci].pred.iter().any(|&x| d.edges[x].from == from);
            if ty & 1 != 0 && !have {
                let ne = d.mk(from, ci, 1, 0, false);
                d.edges[ne].lat = lat;
                if model == Model::Atom {
                    d.edges[pe].lat = 1;
                }
            } else if ty & 0x80000 != 0 {
                d.dep(from, ci, 0x80000);
            }
        }
        d.nodes[ci].nbreak += 1;
        return Ok(());
    }
    if ety & 2 != 0 {
        // anti edge: the switch on the consumer's opcode (0x100e6810); on Atom only a lea (cold 0x102df7b1)
        let op = ct.opc;
        if model == Model::Atom && op != 0x114 {
            return Ok(());
        }
        let Some((m, sym)) = find_agi(ct, pt) else { return Ok(()) };
        let (kind, delta) = if op == 3 {
            // add r, imm: kind 0x10 (not rsp)
            match s1imm(ct) {
                Some(c) if !isrsp(ct) => (0x10, -c),
                _ => return Ok(()),
            }
        } else if op == 0x29e {
            // sub r, imm: kind 0x11
            match s1imm(ct) {
                Some(c) => (0x11, c),
                None => return Ok(()),
            }
        } else if op == 0xf7 {
            // inc: kind 0x15 (not rsp)
            if isrsp(ct) {
                return Ok(());
            }
            (0x15, -1)
        } else if op == 0x75 {
            (0x16, 1) // dec: kind 0x16
        } else if op == 0x114 {
            // lea r, [r + d] / [r*1 + d] with no symbol part (0x100e69ae): kind 0x13 when r is the producer's base,
            // 0x14 when it is its index; the new displacement must fit in 32 bits
            let Some(a) = ct.src.iter().find(|l| l.kind == 5).filter(|a| !has(a)) else { return Ok(()) };
            let fa = form(a);
            if !((fa == Some(AF_BD) && a.base == Some(sym)) || (fa == Some(AF_ISD) && a.index == Some(sym) && a.scale == 0)) {
                return Ok(());
            }
            let (ad, md) = (disp(a), disp(m));
            let (kind, nd) = if m.base == Some(sym) {
                (0x13, md - ad)
            } else if m.index == Some(sym) {
                (0x14, md - (ad << m.scale))
            } else {
                return Ok(());
            };
            if !(-0x80000000..=0x7fffffff).contains(&nd) {
                return Ok(());
            }
            (kind, -ad)
        } else {
            return Ok(());
        };
        // 0x100e6a5f: through rsp only when the new displacement stays >= 0; not also an output edge
        if (sym == RSP && disp(m) + delta < 0) || ety & 4 != 0 {
            return Ok(());
        }
        if !speed && delta != 0 && disp(m) == 0 && !has(m) {
            return Ok(());
        }
        d.edges[e].brk = kind;
        d.nodes[ci].nbreak += 1;
    }
    Ok(())
}

/// The predicted DAG in the shape simulate() reads (node = lexical index), with each edge's late / fwd marks.
#[derive(Clone, Debug)]
pub struct Predicted {
    pub sel: SelEntry,
    pub late: Vec<bool>,
    pub fwd: Vec<bool>,
}

pub fn predicted_sel(d: &PDag) -> Vec<Predicted> {
    let mut out = vec![];
    let n = d.nodes.len();
    for (lex, nd) in d.nodes.iter().enumerate().take(n.saturating_sub(1)).skip(1) {
        let Some(t) = nd.t.as_ref() else { continue };
        let kinds = |v: &[Leaf]| v.iter().map(|l| l.kind).collect::<Vec<_>>();
        let sk: Vec<Option<i64>> = (0..2).map(|i| t.src.get(i).and_then(|l| l.symkind)).collect();
        let edges: Vec<&DEdge> = nd.succ.iter().map(|&e| &d.edges[e]).collect();
        let sel = SelEntry {
            op: t.op.clone(), lex: lex as i64, node: Some(lex as i64), stat: nd.stat, dyn_: Some(nd.stat), height: nd.height,
            lat: nd.lat, u: Some(nd.unit), flags: nd.flags, opc: Some(t.opc), srck: Some(kinds(&t.src)), dstk: Some(kinds(&t.dst)),
            dec: Some(nd.dec), cc: t.cc, srcsk: Some(sk), succ: edges.iter().map(|e| (e.to as i64, e.lat | e.brk << 16)).collect(),
            etype: Some(edges.iter().map(|e| e.ty).collect()), pro: t.pro, port: nd.port, thr: nd.thr, ..Default::default()
        };
        out.push(Predicted { sel, late: edges.iter().map(|e| e.late).collect(), fwd: edges.iter().map(|e| e.fwd).collect() });
    }
    out
}
