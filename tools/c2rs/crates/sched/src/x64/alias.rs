//! The alias facts: ItfPasInterf / ItfIsMemberOfPas, answered from the trace, derived from the IL (sched17.md 6.2) or
//! guessed.

use super::il::{il_tuple, rvar, IlTuple, Leaf};
use super::tables::Tables;
use super::types::{AliasAnswers, Func};
use crate::build::Result;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};

const ARGREGS: [&str; 8] = ["rcx", "rdx", "r8", "r9", "ecx", "edx", "r8d", "r9d"];

/// Function-level inputs of ILAlias: the SYMs whose address the IL takes anywhere (kind-3 leaves: a `lea` of a local,
/// an address constant; such a local can be reached through a pointer), and the variables that hold an incoming
/// argument (read in rcx / rdx / r8 / r9 before a definition in the first region, their copies there, X$k for a
/// parameter X: a kind-2 leaf of SYM kind 5). A pointer argument cannot point at this function's locals (zlib: every
/// answer between a parameter's set and a local's is 0). And the arrays reached by symbol (+0x2c) the function stores
/// to: a table it only reads is taken for a global.
#[derive(Clone, Debug, Default)]
pub struct AliasInfo {
    pub esc: HashSet<i64>,
    pub params: HashSet<String>,
    pub pnames: HashSet<String>,
    pub stored: HashSet<i64>,
}

pub fn fn_alias_info(tables: &Tables, f: &Func) -> Result<AliasInfo> {
    let mut i = AliasInfo::default();
    for (k, r) in f.regions.iter().enumerate() {
        let mut defined: HashSet<String> = HashSet::new();
        let mut nodes: Vec<_> = r.nodes.iter().flatten().collect();
        nodes.sort_by_key(|n| n.lex);
        for n in nodes {
            let t = il_tuple(tables, n)?;
            for l in &t.dst {
                if let (6, Some(w)) = (l.kind, l.w2c.filter(|&w| w != 0)) {
                    i.stored.insert(w);
                }
            }
            for l in t.src.iter().chain(&t.dst) {
                if let (3, Some(w)) = (l.kind, l.w24.filter(|&w| w != 0)) {
                    i.esc.insert(w);
                }
                if l.kind == 2 && l.symkind == Some(5) {
                    i.pnames.insert(l.text.split(':').next().unwrap_or("").to_string());
                }
            }
            if k != 0 {
                continue;
            }
            for l in t.src.iter().filter(|l| l.kind == 1) {
                let (reg, var) = l.rvar();
                if let Some(var) = var.filter(|v| !v.is_empty() && ARGREGS.contains(&reg) && !defined.contains(*v)) {
                    i.params.insert(var.to_string());
                }
            }
            if t.op == "mov" {
                if let (Some(d), Some(s)) = (t.dst.first().filter(|l| l.kind == 1), t.src.first().filter(|l| l.kind == 1)) {
                    if let (Some(dv), Some(sv)) = (d.rvar().1, s.rvar().1) {
                        if i.params.contains(sv) {
                            i.params.insert(dv.to_string());
                        }
                    }
                }
            }
            for l in t.dst.iter().filter(|l| l.kind == 1) {
                if let Some(v) = l.rvar().1.filter(|v| !v.is_empty()) {
                    defined.insert(v.to_string());
                }
            }
        }
    }
    Ok(i)
}

/// The answers of a region: what the compiler answered, or what ILAlias derives.
pub enum Facts {
    Logged { pas: HashMap<(i64, i64), bool>, memb: HashMap<(i64, i64), bool> },
    Il(Box<ILAlias>),
}

impl Facts {
    pub fn logged(a: &AliasAnswers) -> Facts {
        let m = |v: &[(i64, i64, i64)]| v.iter().map(|&(a, b, r)| ((a, b), r != 0)).collect();
        Facts::Logged { pas: m(&a.pas), memb: m(&a.memb) }
    }

    pub fn pas(&self, a: i64, b: i64) -> Option<bool> {
        match self {
            Facts::Logged { pas, .. } => pas.get(&(a, b)).copied(),
            Facts::Il(x) => x.pas_answer(a, b),
        }
    }

    pub fn memb(&self, sym: i64, pas: i64) -> Option<bool> {
        match self {
            Facts::Logged { memb, .. } => memb.get(&(sym, pas)).copied(),
            Facts::Il(x) => x.memb_answer(sym, pas),
        }
    }
}

/// The variable a memory leaf's base register holds (the name after '=' in the dump).
fn base_sym(l: &Leaf) -> Option<&str> {
    let body = mem_body(&l.text);
    let parts: Vec<&str> = body.split('+').collect();
    let b = parts[..parts.len() - 1].iter().copied().find(|x| !x.contains('*') && x.contains(':'))?;
    b.rsplit_once(':').map(|x| x.0).unwrap_or(b).rsplit('=').next()
}

/// What is inside a memory leaf's brackets.
fn mem_body(text: &str) -> &str {
    let t = text.get(1..).unwrap_or("");
    t.split(']').next().unwrap_or(t)
}

/// Without the alias sets (IL only), from zlib's answers: set 6 meets only itself; 7 (the call / escaping set), 10, 13
/// and 15 meet every set but 6; two per-access sets (>= 16) meet unless both leaves are based on the same variable
/// without an index.
fn pas_guess(a: i64, b: i64, la: &Leaf, lb: &Leaf) -> bool {
    let (lo, hi) = (a.min(b), a.max(b));
    if lo == 6 || hi == 6 {
        return lo == hi;
    }
    if lo < 16 {
        return true;
    }
    let (ba, bb) = (base_sym(la), base_sym(lb));
    !(ba.is_some() && ba == bb && la.index.is_none() && lb.index.is_none())
}

/// ItfPasInterf 0x100de4f0 on two points-at-set indices: 2 = never, 3 only with 3, equal or 1 (unknown) interfere; two
/// other sets interfere when their bit vectors intersect (not in the IL dump): from `facts`, else the guess.
pub fn pas_interf(a: Option<i64>, b: Option<i64>, facts: Option<&Facts>, la: &Leaf, lb: &Leaf) -> bool {
    let (Some(a), Some(b)) = (a, b) else { return true };
    if a == 2 || b == 2 {
        return false;
    }
    if a == 3 || b == 3 {
        return a == b;
    }
    if a == b || a == 1 || b == 1 {
        return true;
    }
    if let Some(f) = facts {
        if let Some(r) = f.pas(a, b).or_else(|| f.pas(b, a)) {
            return r;
        }
    }
    pas_guess(a, b, la, lb)
}

/// ItfIsMemberOfPas(sym, pas): an address-taken variable in a points-at set.
pub fn memb_interf(sym: Option<i64>, pas: Option<i64>, facts: Option<&Facts>) -> bool {
    match pas {
        Some(1) => return true,
        Some(2 | 3) => return false,
        _ => {}
    }
    if let (Some(f), Some(s), Some(p)) = (facts, sym, pas) {
        if let Some(r) = f.memb(s, p) {
            return r;
        }
    }
    matches!(pas, Some(7 | 10 | 13 | 15))
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Base {
    /// a local array's (or table's) SYM, the leaf's +0x2c
    Sym(i64),
    /// the root variable of the region's copies
    Var(String),
    /// the frame register
    Frame(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Kind {
    /// a local array whose address is never taken
    Local,
    Frame,
    Param,
    Ptr,
    Glob,
    Escaped,
    Mixed,
}

/// A set's (keys, ranges, indexed, kind).
#[derive(Clone, Debug)]
struct Key {
    keys: HashSet<Base>,
    spans: Vec<(i64, i64)>,
    indexed: bool,
    kind: Kind,
}

struct Parts<'a> {
    var: Option<&'a str>,
    reg: Option<&'a str>,
    indexed: bool,
    disp: Option<i64>,
    sym: Option<i64>,
}

/// A memory leaf -> (base variable, base register, indexed, displacement, symbol part).
fn parts(l: &Leaf) -> Parts<'_> {
    let body = mem_body(&l.text);
    let v: Vec<&str> = body.split('+').collect();
    let head = &v[..v.len() - 1];
    let b = head.iter().copied().find(|x| !x.contains('*') && x.contains(':'));
    let (reg, var) = match b {
        Some(b) => {
            let (r, v) = rvar(b);
            (Some(r), v.filter(|v| !v.is_empty()))
        }
        None => (None, None),
    };
    Parts { var, reg, indexed: head.iter().any(|x| x.contains('*')), disp: v[v.len() - 1].trim().parse().ok(), sym: l.w2c.filter(|&s| s != 0) }
}

/// The answers of ItfPasInterf / ItfIsMemberOfPas for one region, from its IL (and fn_alias_info).
///
/// ItfPasInterf (0x100de4f0) on two derived sets (index >= [TLS+0xec48]): each is a record of [TLS+0xec1c] (16 bytes:
/// parent set, key, size, offset). The same key: they interfere iff [offset, offset + size) overlap; other keys: the
/// parents are compared (up the chain) and in the end the base sets' bit vectors. The IL does not carry the records,
/// so ILAlias rebuilds them from the region's memory leaves: a set's key is the base the access goes through (a
/// variable, after the region's copies `mov x, y` and `lea x, [y + d]` are folded in; a local array's SYM; the frame
/// register), its range the leaves' [disp, disp + size).
///
/// Two derived sets (>= 16) whose keys meet interfere iff an index is involved or their ranges overlap; other keys: a
/// local (frame register, a local array's SYM) against another local or against a set reached through a pointer
/// argument does not interfere, anything else does. A small set (7, 10, 13, 15: calls, escaping memory) meets a local
/// array only when the array's address is taken. A variable (ItfIsMemberOfPas) is in a set when it is a global (SYM
/// kind other than 3..5), or its address is taken and the set is not reached through a pointer argument; set 6 holds
/// none.
pub struct ILAlias {
    info: AliasInfo,
    parent: HashMap<String, (String, i64)>,
    variant: HashSet<String>,
    per: HashMap<i64, Vec<Leaf>>,
    root: HashMap<i64, Option<i64>>,
    skind: HashMap<i64, Option<i64>>,
    keys: RefCell<HashMap<i64, Option<Key>>>,
}

fn find(parent: &HashMap<String, (String, i64)>, x: &str) -> (String, i64) {
    let (mut x, mut o) = (x.to_string(), 0);
    let mut steps = 0;
    while let Some((p, d)) = parent.get(&x).filter(|p| p.0 != x) {
        o += d;
        x = p.clone();
        steps += 1;
        if steps > parent.len() {
            break;
        }
    }
    (x, o)
}

/// x = y + d
fn union(parent: &mut HashMap<String, (String, i64)>, x: &str, y: &str, d: i64) {
    let (rx, ox) = find(parent, x);
    let (ry, oy) = find(parent, y);
    if rx != ry {
        parent.insert(rx, (ry, oy + d - ox));
    }
}

impl ILAlias {
    pub fn new(tups: &[IlTuple], info: &AliasInfo) -> ILAlias {
        let mut parent = HashMap::new();
        let mut variant = HashSet::new();
        let mut per: indexmap::IndexMap<i64, Vec<Leaf>> = Default::default();
        let (mut root, mut skind) = (HashMap::new(), HashMap::new());
        for t in tups {
            for l in t.src.iter().chain(&t.dst) {
                if let (2, Some(s)) = (l.kind, l.symid) {
                    root.insert(s, l.root);
                    skind.insert(s, l.symkind);
                }
            }
            let d0 = t.dst.first().filter(|l| l.kind == 1);
            let s0 = t.src.first();
            let dv = d0.and_then(|l| l.rvar().1).filter(|v| !v.is_empty());
            let copy = match (dv, s0) {
                (Some(dv), Some(s0)) if t.op == "mov" && s0.kind == 1 && s0.ty & 0xff == 8 => {
                    s0.rvar().1.filter(|v| !v.is_empty()).map(|sv| (dv, sv.to_string(), 0))
                }
                (Some(dv), Some(s0)) if t.op == "lea" && matches!(s0.kind, 5 | 6) => {
                    let p = parts(s0);
                    match (p.var, p.disp) {
                        // lea x, [y + d]: x = y + d
                        (Some(v), Some(d)) if v != dv && !p.indexed => Some((dv, v.to_string(), d)),
                        _ => None,
                    }
                }
                _ => None,
            };
            match copy {
                Some((x, y, d)) => union(&mut parent, x, &y, d),
                None => {
                    for l in t.dst.iter().filter(|l| l.kind == 1) {
                        // a variable redefined from itself (add r, 3): its accesses get fresh keys
                        if let Some(v) = l.rvar().1.filter(|v| !v.is_empty()) {
                            if t.src.iter().any(|s| s.kind == 1 && s.rvar().1 == Some(v)) {
                                variant.insert(v.to_string());
                            }
                        }
                    }
                }
            }
            for l in t.src.iter().chain(&t.dst) {
                if let (6, Some(p)) = (l.kind, l.pas) {
                    per.entry(p).or_default().push(l.clone());
                }
            }
        }
        for l in per.values() {
            // one set reached through two variables at one displacement: one pointer
            let vs: Vec<(String, i64)> = l
                .iter()
                .filter_map(|x| {
                    let p = parts(x);
                    match (p.var, p.disp) {
                        (Some(v), Some(d)) if !p.indexed => Some((v.to_string(), d)),
                        _ => None,
                    }
                })
                .collect();
            for (v, d) in vs.iter().skip(1) {
                if *d == vs[0].1 {
                    union(&mut parent, v, &vs[0].0, 0);
                }
            }
        }
        ILAlias { info: info.clone(), parent, variant, per: per.into_iter().collect(), root, skind, keys: Default::default() }
    }

    fn key(&self, p: i64) -> Option<Key> {
        if let Some(k) = self.keys.borrow().get(&p) {
            return k.clone();
        }
        let k = self.make_key(p);
        self.keys.borrow_mut().insert(p, k.clone());
        k
    }

    /// None when a key is unknown.
    fn make_key(&self, set: i64) -> Option<Key> {
        let (mut keys, mut spans, mut indexed) = (HashSet::new(), vec![], false);
        let mut kinds: HashSet<Kind> = HashSet::new();
        for l in self.per.get(&set).into_iter().flatten() {
            let p = parts(l);
            let sz = l.ty & 0xff;
            indexed |= p.indexed;
            let (k, o) = if let Some(sym) = p.sym {
                kinds.insert(if !self.info.stored.contains(&sym) {
                    Kind::Glob
                } else if !self.info.esc.contains(&sym) {
                    Kind::Local
                } else {
                    Kind::Escaped
                });
                (Base::Sym(sym), 0)
            } else if let Some(var) = p.var {
                if self.variant.contains(var) {
                    return None;
                }
                let (r, o) = find(&self.parent, var);
                let param = self.info.params.contains(var)
                    || self.info.params.contains(&r)
                    || var.split_once('$').is_some_and(|x| self.info.pnames.contains(x.0));
                kinds.insert(if param { Kind::Param } else { Kind::Ptr });
                (Base::Var(r), o)
            } else if let Some(reg) = p.reg.filter(|r| !r.is_empty()) {
                kinds.insert(Kind::Frame);
                (Base::Frame(reg.to_string()), 0)
            } else {
                return None;
            };
            keys.insert(k);
            if let (Some(d), false) = (p.disp, p.indexed) {
                spans.push((o + d, o + d + sz));
            }
        }
        if keys.is_empty() {
            return None;
        }
        let kind = if kinds.len() == 1 { kinds.into_iter().next()? } else { Kind::Mixed };
        Some(Key { keys, spans, indexed, kind })
    }

    pub fn pas_answer(&self, a: i64, b: i64) -> Option<bool> {
        if a < 16 && b < 16 {
            return None;
        }
        if a < 16 || b < 16 {
            let (small, d) = if a < 16 { (a, b) } else { (b, a) };
            if matches!(small, 7 | 10 | 13 | 15) && self.key(d).is_some_and(|k| k.kind == Kind::Local) {
                return Some(false); // a local array whose address is never taken
            }
            return None;
        }
        let (Some(ka), Some(kb)) = (self.key(a), self.key(b)) else { return Some(true) };
        if !ka.keys.is_disjoint(&kb.keys) {
            if ka.indexed || kb.indexed || ka.spans.is_empty() || kb.spans.is_empty() {
                return Some(true);
            }
            return Some(ka.spans.iter().any(|&(x1, y1)| kb.spans.iter().any(|&(x2, y2)| x1 < y2 && x2 < y1)));
        }
        let loc = |k: Kind| matches!(k, Kind::Local | Kind::Frame | Kind::Escaped);
        let store = |k: Kind| loc(k) || k == Kind::Glob;
        if store(ka.kind) && store(kb.kind) {
            return Some(false); // two locals / arrays
        }
        if (loc(ka.kind) && kb.kind == Kind::Param) || (loc(kb.kind) && ka.kind == Kind::Param) {
            return Some(false); // a local and memory reached through an argument
        }
        // a local array whose address is never taken
        Some(ka.kind != Kind::Local && kb.kind != Kind::Local)
    }

    pub fn memb_answer(&self, sym: i64, pas: i64) -> Option<bool> {
        if pas == 6 {
            return Some(false);
        }
        if !matches!(self.skind.get(&sym).copied().flatten(), Some(3 | 4 | 5) | None) {
            return Some(true); // a global
        }
        let e = self.info.esc.contains(&sym) || self.root.get(&sym).copied().flatten().is_some_and(|r| self.info.esc.contains(&r));
        if e && pas >= 16 && self.key(pas).is_some_and(|k| k.kind == Kind::Param) {
            return Some(false);
        }
        Some(e)
    }
}
