//! The search (inlinefind.py's Matcher, Walk, Search and Finder.find): a candidate's pattern walked in step with the
//! caller's code from every place where it could begin. The rules are the Python's, statement for statement:
//! tests/inlinefind_rs_diff.py compares the two.
use crate::expr::{cc_neg, cc_swap, Arena, Arg, Id, Key, Node};
use crate::index::{ccname, subexprs, Ctx, FKey, Feature, Stats, CAP};
use crate::pattern::{by_name, coef_of, events_features, is_var, kinds, term_features, tokens, Helper, Item, Kind, Names, PSeg, PTerm, Source};
use crate::slim::{Event, Place, Slim, Term, Val};
use crate::sym::{s, Sym};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

/// Steps (code stretches walked, stores and calls compared) spent on one function, and on one candidate in it.
pub const WORK_LIMIT: u64 = 3_000_000;
pub const WORK_EACH: u64 = 30_000;

/// What the matcher asks of the image.
pub trait Image {
    fn inside(&self, va: u32) -> bool;
    fn read(&self, va: u32, n: usize) -> Vec<u8>;
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Fact {
    K(Feature),
    Op(Id),
}

/// What the variables are bound to, in the order bound, and the constants already counted.
#[derive(Clone, Default, Debug)]
pub struct State {
    pub b: Vec<(Id, Id)>,
    seen: Vec<Fact>,
}

impl State {
    #[inline]
    pub fn get(&self, v: Id) -> Option<Id> {
        self.b.iter().find(|x| x.0 == v).map(|x| x.1)
    }
    #[inline]
    fn has(&self, v: Id) -> bool {
        self.b.iter().any(|x| x.0 == v)
    }
    fn set(&mut self, v: Id, c: Id) {
        match self.b.iter_mut().find(|x| x.0 == v) {
            Some(x) => x.1 = c,
            None => self.b.push((v, c)),
        }
    }
    #[inline]
    fn holds(&self, c: Id) -> bool {
        self.b.iter().any(|x| x.1 == c)
    }
}

/// A caller: its analysis and what the search looks up in it, made as needed.
pub struct Target<'a> {
    pub f: &'a Slim,
    tok: HashMap<u32, Rc<SegTok>>,
    ix: Option<Index>,
    own: HashMap<u32, Rc<HashSet<Feature>>>,
    region: HashMap<(u32, u32), Rc<HashSet<Feature>>>,
    pub slack: f64,
    /// a draft: it names its callees where the candidates' tokens hold addresses, so a candidate is tried everywhere
    pub open: bool,
}

struct SegTok {
    c: HashSet<Feature>,
    e: HashSet<Feature>,
    ops: HashSet<Sym>,
    kind: Kind,
}

#[derive(Default)]
struct Index {
    kind: HashMap<u8, Vec<u32>>,
    c: HashMap<Feature, Vec<u32>>,
    e: HashMap<Feature, Vec<u32>>,
    o: HashMap<Sym, Vec<u32>>,
}

fn kind_of(t: &Term) -> Kind {
    match t {
        Term::Cond { .. } => Kind::Cond,
        Term::Switch { .. } => Kind::Switch,
        Term::Ret { .. } => Kind::Ret,
        _ => Kind::Other,
    }
}

fn near(set: &mut HashSet<Feature>) {
    let more: Vec<u32> = set
        .iter()
        .filter_map(|f| match f {
            Feature { ctx: Ctx::Cmp, k: FKey::I(k) } => Some(*k),
            _ => None,
        })
        .collect();
    for k in more {
        set.insert(Feature::int(Ctx::Cmp, k.wrapping_add(1)));
        set.insert(Feature::int(Ctx::Cmp, k.wrapping_sub(1)));
    }
}

impl<'a> Target<'a> {
    pub fn new(f: &'a Slim) -> Target<'a> {
        let slack = (f.blocks.len().max(1) as f64).log2();
        Target { f, tok: HashMap::new(), ix: None, own: HashMap::new(), region: HashMap::new(), slack, open: false }
    }

    fn tokens(&mut self, ar: &Arena, b: u32) -> Rc<SegTok> {
        let f = self.f;
        self.tok
            .entry(b)
            .or_insert_with(|| {
                let sg = f.seg(b);
                let (mut c, mut e) = (vec![], vec![]);
                term_features(ar, &sg.term, &mut c);
                events_features(ar, sg.events.iter(), &mut e);
                let mut c: HashSet<Feature> = tokens(c).into_iter().collect();
                near(&mut c);
                let ops = sg.vals.iter().filter_map(|v| ar.op_name(v.v)).collect();
                Rc::new(SegTok { c, e: tokens(e).into_iter().collect(), ops, kind: kind_of(&sg.term) })
            })
            .clone()
    }

    fn own(&mut self, ar: &Arena, b: u32) -> Rc<HashSet<Feature>> {
        let f = self.f;
        self.own
            .entry(b)
            .or_insert_with(|| {
                let sg = f.seg(b);
                let mut o = vec![];
                events_features(ar, sg.events.iter(), &mut o);
                sg.vals.iter().for_each(|v| subexprs(ar, v.v, Ctx::Val, &mut o));
                term_features(ar, &sg.term, &mut o);
                let mut o: HashSet<Feature> = o.into_iter().filter(|x| !matches!(x.ctx, Ctx::Op | Ctx::Off)).collect();
                near(&mut o);
                Rc::new(o)
            })
            .clone()
    }

    /// The features of the code at most about d branches behind block b.
    fn region(&mut self, ar: &Arena, b: u32, d: usize) -> Rc<HashSet<Feature>> {
        let d = [1u32, 3, 6, 12, 25, 1 << 30].into_iter().find(|x| d as u32 <= *x).unwrap_or(1 << 30);
        if let Some(r) = self.region.get(&(b, d)) {
            return r.clone();
        }
        let (mut seen, mut now, mut r) = (HashSet::new(), vec![b], HashSet::new());
        for _ in 0..=d {
            let mut nxt = vec![];
            for x in now {
                if seen.contains(&x) || self.f.block(x).is_none() {
                    continue;
                }
                seen.insert(x);
                r.extend(self.own(ar, x).iter().copied());
                nxt.extend(self.f.seg(x).term.succ().into_iter().flatten());
            }
            now = nxt;
            if now.is_empty() {
                break;
            }
        }
        let r = Rc::new(r);
        self.region.insert((b, d), r.clone());
        r
    }

    fn index(&mut self, ar: &Arena) {
        if self.ix.is_some() {
            return;
        }
        let mut ix = Index::default();
        for b in self.f.blocks.iter().map(|b| b.start) {
            let t = self.tokens(ar, b);
            ix.kind.entry(t.kind as u8).or_default().push(b);
            t.c.iter().for_each(|x| ix.c.entry(*x).or_default().push(b));
            t.e.iter().for_each(|x| ix.e.entry(*x).or_default().push(b));
            t.ops.iter().for_each(|x| ix.o.entry(*x).or_default().push(b));
        }
        self.ix = Some(ix);
    }
}

/// Where a candidate's result was found.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Found {
    At(Place),
    Branch,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Cut {
    Taken(bool),
    Value,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Exit {
    pub cs: u32,
    pub src: Option<u32>,
    pub v: Option<Id>,
}

/// One candidate laid over one place of the caller.
#[derive(Clone, Debug)]
pub struct Walk {
    pub s: State,
    pub got: Vec<(Item, f64)>,
    seen: HashSet<(u32, u32)>,
    pub exits: Vec<Exit>,
    used: Vec<u32>,
    /// caller addresses of what matched, each once
    pub at: Vec<u32>,
    pub exprs: Vec<Id>,
    cut: Vec<(u32, Cut)>,
    lost: Vec<Item>,
    pub blocks: Vec<u32>,
    pub valued: Option<(Id, u32, Found)>,
    steps: u32,
    spare: f64,
    gone: f64,
    pub folded: Vec<u32>,
    pub missing: Vec<Item>,
    pub total: f64,
    pub bits: f64,
    pub ratio: f64,
}

impl Walk {
    fn new() -> Walk {
        Walk {
            s: State::default(),
            got: vec![],
            seen: HashSet::new(),
            exits: vec![],
            used: vec![],
            at: vec![],
            exprs: vec![],
            cut: vec![],
            lost: vec![],
            blocks: vec![],
            valued: None,
            steps: 0,
            spare: 1e9,
            gone: 0.0,
            folded: vec![],
            missing: vec![],
            total: 1.0,
            bits: 0.0,
            ratio: 0.0,
        }
    }
    fn sum(&self) -> f64 {
        self.got.iter().map(|x| x.1).sum()
    }
    fn put(&mut self, i: Item, v: f64) {
        match self.got.iter_mut().find(|x| x.0 == i) {
            Some(x) => x.1 = v,
            None => self.got.push((i, v)),
        }
    }
    fn cut_at(&self, b: u32) -> Option<Cut> {
        self.cut.iter().find(|x| x.0 == b).map(|x| x.1)
    }
    fn set_cut(&mut self, b: u32, c: Cut) {
        match self.cut.iter_mut().find(|x| x.0 == b) {
            Some(x) => x.1 = c,
            None => self.cut.push((b, c)),
        }
    }
}

fn once<T: PartialEq>(v: &mut Vec<T>, x: T) {
    if !v.contains(&x) {
        v.push(x);
    }
}

fn full_of(h: &Helper, i: Item) -> Option<f64> {
    h.full.iter().find(|x| x.0 == i).map(|x| x.1)
}

pub struct Matcher<'a> {
    pub stats: &'a Stats,
    pub img: Option<&'a dyn Image>,
    /// project names with an address in the image
    pub names: &'a Names,
    /// the bytes of the project's constants
    pub data: &'a HashMap<Sym, Vec<u8>>,
    memo: HashMap<Feature, f64>,
    big: Vec<Id>,
    pub work: u64,
    pub stop: u64,
}

impl<'a> Matcher<'a> {
    pub fn new(stats: &'a Stats, img: Option<&'a dyn Image>, names: &'a Names, data: &'a HashMap<Sym, Vec<u8>>) -> Matcher<'a> {
        Matcher { stats, img, names, data, memo: HashMap::new(), big: vec![], work: 0, stop: u64::MAX }
    }

    pub fn bits(&mut self, f: Feature) -> f64 {
        let st = self.stats;
        *self.memo.entry(f).or_insert_with(|| st.bits(f.ctx, f.k))
    }
    fn op_bits(&mut self, name: Sym) -> f64 {
        self.bits(Feature::name(Ctx::Op, name))
    }

    /// The pattern e with the bound variables put in, normalised again (a constant argument folds here).
    pub fn subst(&mut self, ar: &mut Arena, e: Id, st: &State) -> Id {
        if st.b.is_empty() && st.seen.is_empty() {
            return e;
        }
        match ar.node(e) {
            Node::C(_) | Node::K(_) => e,
            Node::A(..) => st.get(e).unwrap_or(e),
            Node::Sum(c, _) => {
                let ts = ar.terms(e).to_vec();
                let mut parts = Vec::with_capacity(ts.len() + 1);
                parts.push(ar.c(c));
                for (n, t) in ts {
                    let x = self.subst(ar, t, st);
                    parts.push(ar.scale(x, n));
                }
                ar.add_all(&parts)
            }
            Node::Ld(bits, a0) => {
                let a = self.subst(ar, a0, st);
                if on_frame(ar, a) {
                    let v = mem_var(ar, bits, a);
                    return st.get(v).unwrap_or(v);
                }
                ar.ld(bits, a)
            }
            Node::Op(name, _) => {
                let old = ar.args(e).to_vec();
                let new = self.subst_args(ar, &old, st);
                if new == old {
                    return e;
                }
                ar.op(name, &new)
            }
            Node::Cond(cc, kind, _) => {
                let old = ar.args(e).to_vec();
                let new = self.subst_args(ar, &old, st);
                if new == old {
                    return e;
                }
                match (kind, new[..].first(), new.get(1)) {
                    (s::CMP, Some(Arg::E(a)), Some(Arg::E(b))) => ar.canon_cond(cc, *a, *b),
                    _ => ar.raw_cond(cc, kind, &new),
                }
            }
        }
    }

    fn subst_args(&mut self, ar: &mut Arena, old: &[Arg], st: &State) -> Vec<Arg> {
        old.iter()
            .map(|a| match a {
                Arg::E(x) => Arg::E(self.subst(ar, *x, st)),
                a => *a,
            })
            .collect()
    }

    /// The bits of constant k, once: met again in one candidate it proves little.
    fn fact(&mut self, st: &mut State, f: Feature) -> f64 {
        let b = self.bits(f);
        if st.seen.contains(&Fact::K(f)) {
            return b.min(1.0);
        }
        st.seen.push(Fact::K(f));
        b
    }

    /// Bind variable v to the caller's c, or check it against what it is bound to.
    fn bind(&mut self, ar: &Arena, st: &mut State, v: Id, c: Id) -> Option<f64> {
        let Some(b) = st.get(v) else {
            if matches!(ar.node(v), Node::A(k, _) if k == kinds().sym) {
                return self.symbol(ar, st, v, c);
            }
            st.b.push((v, c));
            return Some(0.0);
        };
        if b == c {
            return Some(if ar.is_c(c) { 0.5 } else { 3.0 });
        }
        if let (Node::Ld(bb, ba), Node::Ld(cb, ca)) = (ar.node(b), ar.node(c)) {
            if ba == ca {
                if cb > bb {
                    st.set(v, c);
                }
                return Some(2.5);
            }
        }
        let of = |x: Id| if ar.is_op(x, s::TRUNC) { ar.arg(x, 1) } else { None };
        if of(b) == Some(c) || of(c) == Some(b) {
            if ar.is_op(b, s::TRUNC) {
                st.set(v, c);
            }
            return Some(2.5);
        }
        None
    }

    fn symbol(&mut self, ar: &Arena, st: &mut State, v: Id, c: Id) -> Option<f64> {
        let Node::A(_, Key::Str(name)) = ar.node(v) else { return None };
        if let Some(n) = ar.as_sym(c) {
            st.set(v, c);
            return Some(if n == name { CAP } else { 0.0 });
        }
        let k = ar.as_c(c)?;
        let img = self.img?;
        if !img.inside(k) {
            return None;
        }
        if name.as_str().starts_with("??_C@") {
            let data = self.data.get(&name)?;
            let n = data.iter().position(|b| *b == 0).map_or(data.len(), |n| n + 1);
            if img.read(k, n) != data[..n] {
                return None;
            }
            st.set(v, c);
            return Some(CAP);
        }
        st.set(v, c);
        Some(0.5)
    }

    fn uni(&mut self, ar: &mut Arena, st: &mut State, p: Id, c: Id, ctx: Ctx) -> Option<f64> {
        if ar.op_name(p).is_none() {
            return self.expr(ar, st, p, c, ctx);
        }
        let old = st.seen.contains(&Fact::Op(p));
        let r = self.expr(ar, st, p, c, ctx)?;
        if old {
            return Some(r.min(0.5));
        }
        st.seen.push(Fact::Op(p));
        Some(r)
    }

    /// Match the pattern p against the caller's c under the bindings: the bits of evidence, or None. On None st may be
    /// half extended.
    fn expr(&mut self, ar: &mut Arena, st: &mut State, mut p: Id, mut c: Id, ctx: Ctx) -> Option<f64> {
        let pn = ar.node(p);
        if let Node::A(kind, key) = pn {
            if kind.as_str().starts_with('?') {
                return self.bind(ar, st, p, c);
            }
            if p != c {
                return None;
            }
            if let (s::IMP, Key::Str(n)) = (kind, key) {
                return Some(self.fact(st, Feature::name(Ctx::Call, n)));
            }
            return Some(3.0);
        }
        if let Node::A(s::BIG, Key::Int(n)) = ar.node(c) {
            c = self.big.get(n as usize).copied().unwrap_or(c);
        }
        if !matches!(pn, Node::C(_)) && st.holds(p) {
            if p == c {
                return Some(3.0);
            }
            if let (Node::Ld(pb, pa), Node::Ld(cb, ca)) = (pn, ar.node(c)) {
                if pa == ca {
                    if cb > pb {
                        st.b.iter_mut().filter(|x| x.1 == p).for_each(|x| x.1 = c);
                    }
                    return Some(2.5);
                }
            }
        }
        match pn {
            Node::C(k) => {
                if let Some(k2) = ar.as_c(c) {
                    return if k == k2 { Some(self.fact(st, Feature::int(ctx, k))) } else { None };
                }
                if k <= 0x10000 {
                    return None;
                }
                let Some(n) = ar.as_sym(c) else {
                    // a field of a global: symbol + offset
                    let (cc, mut ct) = ar.lin(c);
                    if !matches!(ar.node(c), Node::Sum(..)) || ct.len() != 1 || k >= 1 << 31 {
                        return None;
                    }
                    let (v, bits) = self.address(ar, st, k, cc, &mut ct)?;
                    return if v.wrapping_add(cc) != k { None } else { Some(bits.unwrap_or_else(|| self.fact(st, Feature::int(ctx, k)))) };
                };
                if let Some(v) = self.names.get(&n) {
                    return if *v == k { Some(self.fact(st, Feature::int(ctx, k))) } else { None };
                }
                let a = ar.atom(kinds().adr, Key::Str(n));
                if st.has(a) {
                    return self.bind(ar, st, a, p);
                }
                st.b.push((a, p));
                Some(1.0)
            }
            Node::K(t) => {
                if p == c {
                    Some(self.fact(st, Feature::name(Ctx::Fk, t)))
                } else {
                    None
                }
            }
            Node::Ld(bits, a0) => {
                if coef_any(ar, a0, |t| st.has(t)) {
                    let a = self.subst(ar, a0, st);
                    if on_frame(ar, a) {
                        let v = mem_var(ar, bits, a);
                        return self.bind(ar, st, v, c);
                    }
                    p = ar.ld(bits, a);
                }
                let Node::Ld(_, pa) = ar.node(p) else { return None };
                if let Node::Ld(cb, ca) = ar.node(c) {
                    if cb != bits && !(ctx == Ctx::Mask && cb < bits) {
                        return None;
                    }
                    return self.uni(ar, st, pa, ca, Ctx::Addr).map(|r| r + 0.7);
                }
                self.local(ar, st, bits, pa, c)
            }
            Node::Sum(..) => self.sums(ar, st, p, c, ctx),
            Node::Op(name, _) => self.operation(ar, st, p, c, name),
            _ => None,
        }
    }

    fn operation(&mut self, ar: &mut Arena, st: &mut State, p: Id, c: Id, name: Sym) -> Option<f64> {
        let pa = ar.args(p).to_vec();
        if ar.is_op(c, name) {
            let ca = ar.args(c).to_vec();
            if ca.len() == pa.len() {
                let sub = op_ctx(name);
                let r0 = self.op_bits(name);
                if matches!(name, s::AND | s::OR | s::XOR | s::MUL | s::FADD | s::FMUL) {
                    return self.bag(ar, st, ids(&pa), &ids(&ca), sub).map(|r| r + r0);
                }
                let mut r = 0.0;
                for (x, y) in pa.iter().zip(&ca) {
                    match (x, y) {
                        (Arg::E(x), Arg::E(y)) => {
                            r += if matches!(ar.node(*x), Node::Cond(..)) {
                                self.cond(ar, st, *x, *y)?.1
                            } else {
                                self.uni(ar, st, *x, *y, sub)?
                            }
                        }
                        _ if x != y => return None,
                        _ => (),
                    }
                }
                return Some(r + r0);
            }
            if matches!(name, s::AND | s::OR | s::XOR | s::FADD | s::FMUL) && ca.len() > pa.len() {
                let ps = ids(&pa);
                let fixed: Vec<Id> = ps.iter().copied().filter(|x| !is_var(ar, *x)).collect();
                let free: Vec<Id> = ps.iter().copied().filter(|x| is_var(ar, *x) && !st.has(*x)).collect();
                if free.len() == 1 && fixed.len() == pa.len() - 1 {
                    let mut rest = ids(&ca);
                    let mut r = self.op_bits(name);
                    'fixed: for x in fixed {
                        for n in 0..rest.len() {
                            let mut s2 = st.clone();
                            if let Some(q) = self.uni(ar, &mut s2, x, rest[n], Ctx::Mask) {
                                *st = s2;
                                rest.remove(n);
                                r += q;
                                continue 'fixed;
                            }
                        }
                        return None;
                    }
                    let left: Vec<Arg> = rest.into_iter().map(Arg::E).collect();
                    let left = ar.raw_op(name, &left);
                    st.set(free[0], left);
                    return Some(r);
                }
            }
        }
        if matches!(name, s::TRUNC | s::ZEXT | s::SEXT) && !matches!(ar.node(c), Node::Sum(..)) {
            if let Some(Arg::E(v)) = pa.get(1) {
                if is_var(ar, *v) && !st.has(*v) {
                    st.b.push((*v, c)); // a byte or word parameter: the caller's value has that width
                    return Some(0.0);
                }
            }
        }
        None
    }

    /// A load through a parameter that points to the caller's own variable: the caller has the variable's value.
    fn local(&mut self, ar: &mut Arena, st: &mut State, bits: u16, a: Id, c: Id) -> Option<f64> {
        let (c0, ts) = ar.lin(a);
        let [(v, 1)] = ts[..] else { return None };
        let Node::A(kind, key) = ar.node(v) else { return None };
        if kind != kinds().init || st.has(v) {
            return None;
        }
        let l = ar.atom(kinds().local, key);
        st.b.push((v, l));
        let a = ar.add_c(l, c0);
        let m = mem_var(ar, bits, a);
        st.set(m, c);
        Some(0.0)
    }

    /// The operands of a commutative operation in any order.
    fn bag(&mut self, ar: &mut Arena, st: &mut State, mut ps: Vec<Id>, cs: &[Id], ctx: Ctx) -> Option<f64> {
        if ps.is_empty() {
            return Some(0.0);
        }
        ps.sort_by_key(|x| (is_var(ar, *x), !ar.is_c(*x)));
        let p = ps.remove(0);
        for n in 0..cs.len() {
            let mut s2 = st.clone();
            if let Some(r) = self.uni(ar, &mut s2, p, cs[n], ctx) {
                let mut rest = cs.to_vec();
                rest.remove(n);
                if let Some(q) = self.bag(ar, &mut s2, ps.clone(), &rest, ctx) {
                    *st = s2;
                    return Some(r + q);
                }
            }
        }
        None
    }

    /// The draft writes `symbol + cc + ..` where the image has one constant pc: (the symbol's address, bits), and the symbol
    /// is taken out of the terms ct. bits is None for a symbol with a known address (the constant is then a fact like any
    /// other); another symbol stands for whatever address it is first seen with, everywhere the same.
    fn address(&mut self, ar: &mut Arena, st: &mut State, pc: u32, cc: u32, ct: &mut Vec<(Id, u32)>) -> Option<(u32, Option<f64>)> {
        let i = ct.iter().position(|x| x.1 == 1 && ar.as_sym(x.0).is_some())?;
        let n = ar.as_sym(ct[i].0)?;
        let a = ar.atom(kinds().adr, Key::Str(n));
        let known = self.names.get(&n).copied();
        let bound = st.b.iter().find(|x| x.0 == a).and_then(|x| ar.as_c(x.1));
        let out = match (known, bound) {
            (Some(v), _) => (v, None),
            (_, Some(v)) => (v, Some(0.5)),
            _ => {
                let v = pc.wrapping_sub(cc);
                if v <= 0x10000 || v >= 1 << 31 {
                    return None;
                }
                let c = ar.c(v);
                st.b.push((a, c));
                (v, Some(1.0))
            }
        };
        ct.remove(i);
        Some(out)
    }

    fn sums(&mut self, ar: &mut Arena, st: &mut State, mut p: Id, c: Id, ctx: Ctx) -> Option<f64> {
        if coef_any(ar, p, |t| st.has(t)) {
            p = self.subst(ar, p, st);
            if !matches!(ar.node(p), Node::Sum(..)) {
                return self.uni(ar, st, p, c, ctx);
            }
        }
        let (pc, pt) = ar.lin(p);
        let (mut cc, mut ct) = ar.lin(c);
        let mut r = if ctx != Ctx::Addr { self.op_bits(s::SUM) } else { 0.0 };
        let mut known = None;
        let named = pt.iter().any(|x| ar.as_sym(x.0).is_some() || matches!(ar.node(x.0), Node::A(kd, _) if kd == kinds().sym));
        if pc > 0x10000 && pc < 1 << 31 && !named {
            if let Some((v, bits)) = self.address(ar, st, pc, cc, &mut ct) {
                (cc, known) = (cc.wrapping_add(v), bits);
            }
        }
        let mut free: Vec<(u32, Id)> = vec![];
        let parts: Vec<Id> = st.b.iter().flat_map(|x| ar.terms(x.1).iter().map(|t| t.1)).collect();
        let mut order = pt.clone();
        order.sort_by_key(|x| is_var(ar, x.0));
        for (t, k) in order {
            if is_var(ar, t) && !st.has(t) {
                free.push((k, t));
                continue;
            }
            if let Some(n) = ct.iter().position(|x| x.0 == t && x.1 == k) {
                if parts.contains(&t) {
                    ct.remove(n);
                    r += 1.0;
                    continue;
                }
            }
            let mut found = false;
            for n in 0..ct.len() {
                if ct[n].1 != k {
                    continue;
                }
                let mut s2 = st.clone();
                if let Some(q) = self.uni(ar, &mut s2, t, ct[n].0, Ctx::Term) {
                    *st = s2;
                    ct.remove(n);
                    r += q + if k != 1 { self.fact(st, Feature::int(Ctx::Coef, k)) } else { 0.0 };
                    found = true;
                    break;
                }
            }
            if !found {
                return None;
            }
        }
        let octx = if ctx == Ctx::Addr { Ctx::Off } else { Ctx::Add };
        if free.is_empty() {
            if !ct.is_empty() || cc != pc {
                return None;
            }
            return Some(r + known.unwrap_or_else(|| self.offset(ar, st, octx, &pt, pc)));
        }
        free.sort_by_key(|x| std::cmp::Reverse(if x.0 < 1 << 31 { x.0 } else { x.0.wrapping_neg() }));
        let (k, t) = free.pop()?;
        for (k, t) in free {
            let n = ct.iter().position(|x| x.1 == k)?;
            let u = ct[n].0;
            let q = self.bind(ar, st, t, u)?;
            ct.remove(n);
            r += q + if k != 1 { self.fact(st, Feature::int(Ctx::Coef, k)) } else { 0.0 };
        }
        let rest = ar.mk_sum(cc.wrapping_sub(pc), &ct);
        if k == 1 {
            let plain = !matches!(ar.node(rest), Node::Sum(..) | Node::C(_));
            if matches!(ar.node(t), Node::A(kd, _) if kd == kinds().sym) && !ar.is_c(rest) && ar.as_sym(rest).is_none() {
                return None;
            }
            let q = self.bind(ar, st, t, rest)?;
            return Some(r + q + known.unwrap_or_else(|| if pc != 0 && plain { self.fact(st, Feature::int(octx, pc)) } else { 0.0 }));
        }
        let (rc, rt) = ar.lin(rest);
        if rc % k == 0 && rt.iter().all(|x| x.1 % k == 0) {
            let div: Vec<(Id, u32)> = rt.iter().map(|x| (x.0, x.1 / k)).collect();
            let e = ar.mk_sum(rc / k, &div);
            let q = self.bind(ar, st, t, e)?;
            return Some(r + q + if !rt.is_empty() { self.fact(st, Feature::int(Ctx::Coef, k)) } else { 0.0 });
        }
        None
    }

    /// The bits of an equal constant beside equal terms: when a parameter took up an offset of the caller's, only the
    /// step between two fields was predicted.
    fn offset(&mut self, ar: &Arena, st: &mut State, ctx: Ctx, terms: &[(Id, u32)], k: u32) -> f64 {
        if k == 0 {
            return 0.5;
        }
        for n in 0..st.b.len() {
            let b = st.b[n].1;
            if let Node::Sum(bc, _) = ar.node(b) {
                let bt = ar.terms(b);
                if bc != 0 && bt.len() == terms.len() && bt.iter().all(|(c, t)| terms.contains(&(*t, *c))) {
                    return if k != bc { self.fact(st, Feature::int(ctx, k.wrapping_sub(bc))).min(2.0) } else { 0.5 };
                }
            }
        }
        self.fact(st, Feature::int(ctx, k))
    }

    /// (sense, bits) of the caller's condition c against the pattern p: sense false when c is p's opposite.
    fn cond(&mut self, ar: &mut Arena, st: &mut State, p: Id, c: Id) -> Option<(bool, f64)> {
        let (Node::Cond(pcc, pk, _), Node::Cond(ccc, ck, _)) = (ar.node(p), ar.node(c)) else { return None };
        if pk != ck {
            return None;
        }
        let r0 = self.bits(Feature::name(Ctx::Cc, ccname(pcc)));
        let (p3, p4) = (ar.arg(p, 0)?, ar.arg(p, 1)?);
        let (c3, c4) = (ar.arg(c, 0)?, ar.arg(c, 1)?);
        for (a, b, cc) in [(p3, p4, Some(pcc)), (p4, p3, cc_swap(pcc))] {
            let Some(cc) = cc else { continue };
            if ccc != cc && Some(ccc) != cc_neg(cc) {
                continue;
            }
            let mut s2 = st.clone();
            let v = is_var(ar, a);
            let mut r = 0.0;
            if !v {
                match self.uni(ar, &mut s2, a, c3, Ctx::Cmp) {
                    Some(x) => r = x,
                    None => continue,
                }
            }
            let Some(q) = self.uni(ar, &mut s2, b, c4, Ctx::Cmp) else { continue };
            if v {
                match self.uni(ar, &mut s2, a, c3, Ctx::Cmp) {
                    Some(x) => r = x,
                    None => continue,
                }
            }
            *st = s2;
            return Some((ccc == cc, r + q + r0));
        }
        if pk == s::CMP {
            let neg = cc_neg(pcc)?;
            let n = ar.canon_cond(neg, p3, p4);
            if let Node::Cond(ncc, _, _) = ar.node(n) {
                if ncc != neg && ccc == ncc {
                    let (n3, n4) = (ar.arg(n, 0)?, ar.arg(n, 1)?);
                    let mut s2 = st.clone();
                    let q = self.uni(ar, &mut s2, n3, c3, Ctx::Cmp)?;
                    let r = self.uni(ar, &mut s2, n4, c4, Ctx::Cmp)?;
                    *st = s2;
                    return Some((false, r + q + r0));
                }
            }
        }
        None
    }

    fn event(&mut self, ar: &mut Arena, st: &mut State, p: &Event, c: &Event) -> Option<f64> {
        match (p, c) {
            (Event::St { bits: pb, a: pa, v: pv, .. }, Event::St { bits: cb, a: ca, v: cv, .. }) => {
                if pb != cb {
                    return None;
                }
                let mut r = self.uni(ar, st, *pa, *ca, Ctx::Addr)?;
                if on_frame(ar, *ca) && coef_any(ar, *pa, |t| is_var(ar, t)) {
                    r = r.min(0.3); // an out parameter that is a local of the caller
                }
                let q = self.uni(ar, st, *pv, *cv, Ctx::St)?;
                if matches!(ar.node(*pv), Node::Ld(..) | Node::A(..)) {
                    return Some((r + q).min(if r > 5.0 { 5.0 } else { 1.5 }));
                }
                Some(r + q + 0.7)
            }
            (
                Event::Call { target: t, this: pthis, args: pargs, at: pat_ },
                Event::Call { target: u, this: cthis, args: cargs, at: cat },
            ) => {
                let k = kinds();
                let sym_of = |ar: &Arena, e: Id| match ar.node(e) {
                    Node::A(kd, Key::Str(n)) if kd == k.sym => Some(n),
                    _ => None,
                };
                let mut r = if let (Some(x), Some(y)) = (ar.as_c(*t), ar.as_c(*u)) {
                    if x != y {
                        return None;
                    }
                    self.fact(st, Feature::int(Ctx::Call, x))
                } else if matches!(ar.node(*t), Node::A(s::IMP, _)) {
                    self.uni(ar, st, *t, *u, Ctx::Call)?
                } else if let (Some(x), Some(y)) = (sym_of(ar, *t), ar.as_sym(*u)) {
                    if x != y {
                        return None;
                    }
                    9.0
                } else if ar.is_c(*t) && ar.as_sym(*u).is_some() || sym_of(ar, *t).is_some() {
                    self.uni(ar, st, *t, *u, Ctx::Call)?
                } else if let (Node::Ld(..), Node::Ld(..)) = (ar.node(*t), ar.node(*u)) {
                    self.uni(ar, st, *t, *u, Ctx::Val)?
                } else {
                    return None;
                };
                let mut bad = 0;
                for (a, b) in pargs.iter().zip(cargs.iter()) {
                    let mut s2 = st.clone();
                    let a = self.subst(ar, *a, &s2);
                    match self.uni(ar, &mut s2, a, *b, Ctx::Arg) {
                        None => bad += 1,
                        Some(q) => {
                            *st = s2;
                            r += q;
                        }
                    }
                }
                if bad > (pargs.len() >= 4) as i32 {
                    return None;
                }
                let mut s2 = st.clone();
                let a = self.subst(ar, *pthis, &s2);
                if let Some(q) = self.uni(ar, &mut s2, a, *cthis, Ctx::Arg) {
                    *st = s2;
                    r += q.min(4.0);
                }
                for (pk, ck) in [(k.ret, s::RET), (k.fret, s::FRET)] {
                    let v = ar.atom(pk, Key::Int(*pat_ as i64));
                    let c = ar.atom(ck, Key::Int(*cat as i64));
                    st.set(v, c);
                }
                Some((r - (3 * bad) as f64).max(0.3))
            }
            (Event::Rep { kind: pk, count: p2, src: p3, dst: p4, .. }, Event::Rep { kind: ck, count: c2, src: c3, dst: c4, .. }) => {
                if pk != ck {
                    return None;
                }
                let mut r = 0.0;
                for (x, y) in [(p2, c2), (p3, c3), (p4, c4)] {
                    r += self.uni(ar, st, *x, *y, Ctx::Arg)?;
                }
                Some(r.min(4.0)) // a block copy or fill of some size is in every program
            }
            _ => None,
        }
    }

    // the walk ----------------------------------------------------------------------------------------------

    /// Walk candidate h from its block ps and caller f from cs in step. The Walk, whatever its worth; it stops once more
    /// is missing than a share `ratio` of the candidate allows.
    fn matched(&mut self, ar: &mut Arena, h: &Helper, f: &Slim, ps: u32, cs: u32, given: Option<(Id, Id)>, ratio: f64) -> Walk {
        self.big.clone_from(&f.big);
        let mut w = Walk::new();
        if !h.full.is_empty() {
            w.spare = h.whole * (1.05 - ratio);
        }
        w.s.b.extend(given);
        self.go(ar, h, f, &mut w, ps, Some(cs), None, 1);
        self.finish(ar, h, &mut w);
        w
    }

    fn miss(&mut self, h: &Helper, w: &mut Walk, i: Item) {
        if !w.lost.contains(&i) {
            w.lost.push(i);
            let k = full_of(h, i).unwrap_or(0.0);
            w.spare -= k;
            w.gone += k;
            if w.gone > 15.0 && w.sum() < 0.5 * w.gone {
                w.spare = -1.0; // more is missing than found: another function
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn go(&mut self, ar: &mut Arena, h: &Helper, f: &Slim, w: &mut Walk, ps: u32, cs: Option<u32>, src: Option<u32>, skips: u32) {
        let Some(cs) = cs else { return };
        if w.seen.contains(&(ps, cs)) || f.block(cs).is_none() || w.steps > 400 || w.spare < 0.0 {
            return;
        }
        w.seen.insert((ps, cs));
        w.steps += 1;
        self.work += 1;
        let sg = f.seg(cs);
        for b in &sg.chain {
            once(&mut w.blocks, *b);
        }
        let end = sg.chain.last().copied();
        let Some(pg) = h.segs.get(&ps) else { return }; // a jump out of the candidate
        self.events(ar, h, w, ps, pg, &sg.events);
        match &pg.term {
            PTerm::Cond { c, taken, other } => {
                let pc = self.subst(ar, *c, &w.s);
                if let Some(d) = decide(ar, pc) {
                    w.set_cut(ps, Cut::Taken(d));
                    self.go(ar, h, f, w, if d { *taken } else { *other }, Some(cs), src, skips);
                    return;
                }
                if let Term::Cond { c: cc, taken: ct, other: co, at } = &sg.term {
                    if !w.used.contains(at) {
                        let mut st = std::mem::take(&mut w.s);
                        let r = self.cond(ar, &mut st, pc, *cc);
                        w.s = st;
                        if let Some((sense, bits)) = r {
                            w.put(Item::C(ps), bits);
                            w.used.push(*at);
                            once(&mut w.at, *at);
                            w.exprs.push(*cc);
                            let (a, b) = if sense { (*ct, Some(*co)) } else { (Some(*co), *ct) };
                            self.go(ar, h, f, w, *taken, a, end, skips);
                            self.go(ar, h, f, w, *other, b, end, skips);
                            return;
                        }
                    }
                }
                if bool_arms(ar, h, *taken, *other) {
                    for v in &sg.vals {
                        if !ar.is_op(v.v, s::BOOL) {
                            continue;
                        }
                        let Some(vc) = ar.arg(v.v, 0) else { continue };
                        let mut st = std::mem::take(&mut w.s);
                        let r = self.cond(ar, &mut st, pc, vc);
                        w.s = st;
                        if let Some((_, bits)) = r {
                            w.put(Item::C(ps), bits);
                            once(&mut w.at, v.at);
                            w.valued = Some((v.v, v.at, Found::At(v.place)));
                            w.exprs.push(v.v);
                            w.set_cut(*taken, Cut::Value);
                            w.set_cut(*other, Cut::Value);
                            return;
                        }
                    }
                }
                self.miss(h, w, Item::C(ps));
                if skips > 0 && w.spare >= 0.0 {
                    let mut best: Option<Walk> = None; // the caller knows the answer, or it moved: try one arm
                    for t in [*taken, *other] {
                        let mut x = Walk::new();
                        x.spare = w.spare;
                        x.s = w.s.clone();
                        x.used = w.used.clone();
                        x.seen = w.seen.clone();
                        self.go(ar, h, f, &mut x, t, Some(cs), src, 0);
                        if best.as_ref().is_none_or(|b| x.sum() > b.sum()) {
                            best = Some(x);
                        }
                    }
                    if let Some(b) = best.filter(|b| !b.got.is_empty()) {
                        w.s = b.s;
                        w.used = b.used;
                        b.got.iter().for_each(|(i, v)| w.put(*i, *v));
                        b.at.into_iter().for_each(|x| once(&mut w.at, x));
                        w.exprs.extend(b.exprs);
                        w.exits.extend(b.exits);
                        b.lost.into_iter().for_each(|x| once(&mut w.lost, x));
                        b.cut.into_iter().for_each(|(k, v)| w.set_cut(k, v));
                        w.valued = w.valued.or(b.valued);
                        b.blocks.into_iter().for_each(|x| once(&mut w.blocks, x));
                    }
                }
            }
            PTerm::Switch { x, targets } => {
                if let Term::Switch { x: cx, targets: ct, at } = &sg.term {
                    if ct.len() >= targets.len() {
                        let mut s2 = w.s.clone();
                        let q = self.subst(ar, *x, &s2);
                        if let Some(r) = self.uni(ar, &mut s2, q, *cx, Ctx::Cmp) {
                            w.s = s2;
                            w.put(Item::C(ps), r + 3.0);
                            once(&mut w.at, *at);
                            let mut to: Vec<(u32, u32)> = vec![]; // dict(zip(..)): the last target of an equal case
                            for (a, b) in targets.iter().zip(ct.iter()) {
                                match to.iter_mut().find(|x| x.0 == *a) {
                                    Some(x) => x.1 = *b,
                                    None => to.push((*a, *b)),
                                }
                            }
                            for (a, b) in to {
                                self.go(ar, h, f, w, a, Some(b), end, skips);
                            }
                            return;
                        }
                    }
                }
                self.miss(h, w, Item::C(ps));
            }
            PTerm::Ret { v } => {
                w.exits.push(Exit { cs, src, v: *v });
                if let Some(v) = v {
                    self.result(ar, h, f, w, ps, *v, src, &sg.vals, &sg.term);
                }
            }
            PTerm::Other => (),
        }
    }

    fn events(&mut self, ar: &mut Arena, h: &Helper, w: &mut Walk, ps: u32, pg: &PSeg, cev: &[Event]) {
        let mut order: Vec<(f64, u32, &Event)> =
            pg.events.iter().map(|(n, e)| (full_of(h, Item::E(ps, *n)).unwrap_or(1.0), *n, e)).collect();
        order.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
        for (_, n, e) in order {
            let item = Item::E(ps, n);
            if w.got.iter().any(|x| x.0 == item) {
                continue;
            }
            let mut best: Option<(f64, State, &Event)> = None;
            let mut p: Option<Event> = None;
            for c in cev {
                if w.used.contains(&c.at()) || !comparable(ar, e, c) {
                    continue;
                }
                if p.is_none() {
                    p = Some(self.subst_event(ar, e, &w.s));
                }
                let Some(q) = &p else { continue };
                let mut s2 = w.s.clone();
                self.work += 1;
                if let Some(r) = self.event(ar, &mut s2, q, c) {
                    if best.as_ref().is_none_or(|b| r > b.0 + 0.01) {
                        best = Some((r, s2, c));
                    }
                }
            }
            match best {
                Some((r, st, c)) => {
                    w.put(item, r);
                    w.s = st;
                    w.used.push(c.at());
                    once(&mut w.at, c.at());
                    match c {
                        Event::St { a, v, .. } => w.exprs.extend([*a, *v]),
                        Event::Call { target, this, .. } => w.exprs.extend([*target, *this]),
                        Event::Rep { count, src, dst, .. } => w.exprs.extend([*count, *src, *dst]),
                    }
                }
                None => {
                    self.miss(h, w, item);
                    if w.spare < 0.0 {
                        return;
                    }
                }
            }
        }
    }

    /// A call's arguments are put in one by one while matching (Matcher.event): they keep their variables here.
    fn subst_event(&mut self, ar: &mut Arena, e: &Event, st: &State) -> Event {
        match e {
            Event::St { bits, a, v, at } => {
                Event::St { bits: *bits, a: self.subst(ar, *a, st), v: self.subst(ar, *v, st), at: *at }
            }
            Event::Call { target, this, args, at } => Event::Call {
                target: self.subst(ar, *target, st),
                this: self.subst(ar, *this, st),
                args: args.clone(),
                at: *at,
            },
            Event::Rep { kind, count, src, dst, at } => Event::Rep {
                kind: *kind,
                count: self.subst(ar, *count, st),
                src: self.subst(ar, *src, st),
                dst: self.subst(ar, *dst, st),
                at: *at,
            },
        }
    }

    /// Find the value the candidate returns among what the caller computes there.
    #[allow(clippy::too_many_arguments)]
    fn result(&mut self, ar: &mut Arena, h: &Helper, f: &Slim, w: &mut Walk, ps: u32, v: Id, src: Option<u32>, vals: &[Val], ct: &Term) {
        let v = self.subst(ar, v, &w.s);
        if trivial(ar, v) {
            return;
        }
        let item = Item::R(ps);
        let mut best: Option<(f64, State, u32, Found, Id)> = None;
        let before = src.and_then(|b| f.block(b)).map_or(&[][..], |b| &b.vals);
        for x in vals.iter().chain(before) {
            let mut s2 = w.s.clone();
            if let Some(r) = self.uni(ar, &mut s2, v, x.v, Ctx::Val) {
                if best.as_ref().is_none_or(|b| r > b.0) {
                    best = Some((r, s2, x.at, Found::At(x.place), x.v));
                }
            }
        }
        if let (true, Term::Cond { c, at, .. }) = (ar.is_op(v, s::BOOL), ct) {
            if !w.used.contains(at) {
                if let Some(vc) = ar.arg(v, 0) {
                    let mut s2 = w.s.clone();
                    if let Some((_, r)) = self.cond(ar, &mut s2, vc, *c) {
                        if best.as_ref().is_none_or(|b| r >= b.0 - 2.0) {
                            best = Some((r, s2, *at, Found::Branch, *c)); // (no value was made: `bool` is no evidence)
                        }
                    }
                }
            }
        }
        match best {
            Some((r, st, at, place, x)) => {
                // two returns of the candidate that are one place in the caller: one fact
                w.put(item, if w.at.contains(&at) { r.min(1.0) } else { r });
                w.s = st;
                once(&mut w.at, at);
                w.valued = Some((x, at, place));
                w.exprs.push(x);
            }
            None => self.miss(h, w, item),
        }
    }

    /// Leave out what a constant argument decided, and compare with the candidate's match of itself.
    fn finish(&mut self, ar: &mut Arena, h: &Helper, w: &mut Walk) {
        let first = h.full.is_empty();
        let own = if first { w.got.clone() } else { vec![] };
        let full: &[(Item, f64)] = if first { &own } else { &h.full };
        let of = |i: Item| full.iter().find(|x| x.0 == i).map(|x| x.1);
        let share = |w: &Walk| w.got.iter().map(|x| of(x.0).unwrap_or(0.0)).sum::<f64>();
        let whole: f64 = full.iter().map(|x| x.1).sum();
        if w.spare < 0.0 || w.got.is_empty() || !first && w.cut.is_empty() && share(w) < 0.3 * whole {
            return;
        }
        let (mut alive, mut todo) = (HashSet::new(), vec![h.entry]);
        while let Some(b) = todo.pop() {
            let Some(pg) = h.segs.get(&b) else { continue };
            if !alive.insert(b) {
                continue;
            }
            if let PTerm::Cond { c, taken, other } = &pg.term {
                let d = match w.cut_at(b) {
                    Some(d) => Some(d),
                    None => {
                        let e = self.subst(ar, *c, &w.s);
                        let d = decide(ar, e).map(Cut::Taken);
                        if let Some(d) = d {
                            w.set_cut(b, d);
                        }
                        d
                    }
                };
                if let Some(Cut::Taken(d)) = d {
                    todo.push(if d { *taken } else { *other });
                    continue;
                }
            }
            todo.extend(pg.succ.iter().copied());
        }
        w.folded = w
            .cut
            .iter()
            .filter(|(b, d)| matches!(d, Cut::Taken(_)) && of(Item::C(*b)).is_some() && alive.contains(b))
            .map(|x| x.0)
            .collect();
        let live = |i: Item| alive.contains(&i.block()) && !w.folded.contains(&i.block());
        w.total = full.iter().filter(|x| live(x.0)).map(|x| x.1).sum();
        w.got.retain(|x| alive.contains(&x.0.block()));
        w.bits = w.got.iter().map(|x| x.1.min(of(x.0).unwrap_or(x.1))).sum();
        w.ratio = if w.total != 0.0 {
            w.got.iter().filter(|x| !w.folded.contains(&x.0.block())).map(|x| of(x.0).unwrap_or(0.0)).sum::<f64>() / w.total
        } else {
            0.0
        };
        if w.total < 0.5 * whole {
            w.ratio = 0.0; // an argument that decides most of it away leaves too little
        }
        w.missing = full.iter().map(|x| x.0).filter(|i| live(*i) && !w.got.iter().any(|g| g.0 == *i)).collect();
    }
}

/// The context of an operation's operands.
fn op_ctx(name: Sym) -> Ctx {
    match name {
        s::AND | s::OR | s::XOR => Ctx::Mask,
        s::SHL | s::SHR | s::SAR => Ctx::Sh,
        _ => Ctx::Opnd,
    }
}

fn ids(a: &[Arg]) -> Vec<Id> {
    a.iter().filter_map(|x| x.id()).collect()
}

fn mem_var(ar: &mut Arena, bits: u16, a: Id) -> Id {
    ar.atom(kinds().mem, Key::AtSt(bits as u32, a.0))
}

/// Does a term of lin(e) satisfy f?
fn coef_any(ar: &Arena, e: Id, f: impl Fn(Id) -> bool) -> bool {
    match ar.node(e) {
        Node::Sum(..) => ar.terms(e).iter().any(|x| f(x.1)),
        Node::C(_) => false,
        _ => f(e),
    }
}

/// An address in the caller's frame, or in a local a parameter points to.
fn on_frame(ar: &Arena, a: Id) -> bool {
    let l = kinds().local;
    coef_any(ar, a, |t| ar.is_esp0(t) || matches!(ar.node(t), Node::A(k, _) if k == l))
}

fn comparable(ar: &Arena, e: &Event, c: &Event) -> bool {
    match (e, c) {
        (Event::St { bits: a, v: x, .. }, Event::St { bits: b, v: y, .. }) => {
            a == b && !(ar.is_c(*x) && ar.is_c(*y) && x != y)
        }
        (Event::Call { target: x, .. }, Event::Call { target: y, .. }) => !(ar.is_c(*x) && ar.is_c(*y) && x != y),
        (Event::Rep { .. }, Event::Rep { .. }) => true,
        _ => false,
    }
}

/// Do the two arms of a condition return 0 and 1 (or 0xff) at once?
fn bool_arms(ar: &Arena, h: &Helper, a: u32, b: u32) -> bool {
    let k = |t: u32| match h.segs.get(&t) {
        Some(PSeg { events, term: PTerm::Ret { v: Some(v) }, .. }) if events.is_empty() => ar.as_c(*v).map(|k| k & 0xff),
        _ => None,
    };
    matches!((k(a), k(b)), (Some(0), Some(1 | 0xff)) | (Some(1 | 0xff), Some(0)))
}

/// A returned value that says nothing: a constant, a parameter as it is, something left in eax.
pub fn trivial(ar: &Arena, v: Id) -> bool {
    match ar.node(v) {
        Node::C(_) | Node::K(_) | Node::A(..) | Node::Op(s::MERGE, _) => true,
        Node::Op(s::TRUNC | s::ZEXT | s::SEXT, _) => ar.arg(v, 1).is_some_and(|x| matches!(ar.node(x), Node::A(..))),
        _ => false,
    }
}

/// True / False of a condition between two constants; the address of a variable is not 0.
pub fn decide(ar: &Arena, c: Id) -> Option<bool> {
    let Node::Cond(cc, s::CMP, _) = ar.node(c) else { return None };
    let (a, b) = (ar.arg(c, 0)?, ar.arg(c, 1)?);
    let (Some(x), Some(y)) = (ar.as_c(a), ar.as_c(b)) else {
        let (x, z) = if ar.is_c(b) { (a, b) } else { (b, a) };
        let addr = matches!(ar.node(x), Node::A(k, _) if k == kinds().local || k == s::SYM) || coef_of(ar, x, |t| ar.is_esp0(t)) == 1;
        if ar.as_c(z) == Some(0) && matches!(cc, s::E | s::NE) && addr {
            return Some(cc == s::NE);
        }
        return None;
    };
    let (i, j) = (x as i32, y as i32);
    Some(match cc {
        s::E => x == y,
        s::NE => x != y,
        s::B => x < y,
        s::AE => x >= y,
        s::BE => x <= y,
        s::A => x > y,
        s::L => i < j,
        s::GE => i >= j,
        s::LE => i <= j,
        s::G => i > j,
        _ => return None,
    })
}

// ------------------------------------------------------------------------------------------------------ the search

#[derive(Clone, Debug)]
pub struct Hit {
    /// index into the candidates
    pub h: usize,
    pub w: Walk,
    pub evidence: f64,
    pub second: bool,
    pub also: Vec<usize>,
}

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub evidence: f64,
    pub ratio: f64,
    pub second_evidence: f64,
    pub second_ratio: f64,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits { evidence: 14.0, ratio: 0.95, second_evidence: 10.0, second_ratio: 0.6 }
    }
}

impl Matcher<'_> {
    /// Search.prepare: the candidate against itself.
    pub fn prepare(&mut self, ar: &mut Arena, h: &mut Helper, raw: &Slim) {
        let w = self.matched(ar, h, raw, raw.entry, raw.entry, None, 0.0);
        h.full = w.got;
        h.whole = h.full.iter().map(|x| x.1).sum();
        let strong = [Ctx::Cmp, Ctx::Mask, Ctx::Fk, Ctx::Sh, Ctx::Call, Ctx::Coef, Ctx::Add];
        h.solid = h.feats.iter().filter(|x| strong.contains(&x.ctx)).map(|x| self.bits(*x)).sum();
        h.fbits = h.feats.iter().filter(|x| x.ctx != Ctx::Off).map(|x| self.bits(*x)).sum();
        for &b in &h.heads {
            let (mut seen, mut todo) = (HashSet::new(), vec![b]);
            while let Some(x) = todo.pop() {
                if let Some(pg) = h.segs.get(&x) {
                    if seen.insert(x) {
                        todo.extend(pg.succ.iter().copied());
                    }
                }
            }
            let r = h.full.iter().filter(|x| seen.contains(&x.0.block())).map(|x| x.1).sum();
            h.reach.insert(b, r);
        }
    }

    /// The blocks of f where the candidate's block hb could lie.
    fn starts(&mut self, ar: &Arena, h: &Helper, hb: u32, f: &mut Target) -> Vec<u32> {
        if f.open {
            let mut all: Vec<u32> = f.f.blocks.iter().map(|b| b.start).collect();
            all.sort_unstable();
            return all;
        }
        f.index(ar);
        let Some(ix) = f.ix.as_ref() else { return vec![] };
        let need = &h.need[&hb];
        let none = vec![];
        let zero = Feature::int(Ctx::Cmp, 0);
        let mut among: Vec<u32> = vec![];
        let mut all = false;
        if matches!(need.kind, Kind::Cond | Kind::Switch) {
            let lists: Vec<&Vec<u32>> = need.cond.iter().filter(|x| **x != zero).map(|x| ix.c.get(x).unwrap_or(&none)).collect();
            let start = ix.kind.get(&(need.kind as u8)).unwrap_or(&none);
            among.extend(start.iter().filter(|b| lists.iter().all(|l| l.contains(b))));
        }
        let hbool = need.kind == Kind::Cond && h.hbool.contains(&hb);
        if hbool {
            among.extend(ix.o.get(&s::BOOL).unwrap_or(&none));
        }
        for x in &need.events {
            let Some(first) = x.first() else {
                all = true;
                break;
            };
            let rest: Vec<&Vec<u32>> = x[1..].iter().map(|y| ix.e.get(y).unwrap_or(&none)).collect();
            among.extend(ix.e.get(first).unwrap_or(&none).iter().filter(|b| rest.iter().all(|l| l.contains(b))));
        }
        if let PTerm::Ret { v: Some(v) } = h.segs[&hb].term {
            if !trivial(ar, v) {
                match ar.op_name(v) {
                    Some(n) if !matches!(n, s::TRUNC | s::ZEXT | s::SEXT) => {
                        among.extend(ix.o.get(&n).unwrap_or(&none));
                        if n == s::BOOL {
                            among.extend(ix.kind.get(&(Kind::Cond as u8)).unwrap_or(&none));
                        }
                    }
                    _ => all = true,
                }
            }
        }
        if all {
            among = f.f.blocks.iter().map(|b| b.start).collect();
        }
        among.sort_unstable();
        among.dedup();
        among
    }

    /// Search.place: the candidate in f, best first, no two over the same code.
    pub fn place(&mut self, ar: &mut Arena, h: &Helper, no: usize, f: &mut Target, second: bool, lim: &Limits) -> Vec<Hit> {
        let (lo_r, lo_e) = if second { (lim.second_ratio, lim.second_evidence) } else { (lim.ratio, lim.evidence) };
        let want: Vec<(Feature, f64)> =
            if h.fbits >= 4.0 && !f.open { h.feats.iter().filter(|x| x.ctx != Ctx::Off).map(|x| (*x, self.bits(*x))).collect() } else { vec![] };
        let least = if second { 0.4 } else { 0.6 } * h.fbits;
        let mut walks: Vec<Walk> = vec![];
        for (n, &hb) in h.heads.iter().enumerate() {
            if n > 0 && (h.need[&hb].kind != Kind::Cond || h.reach[&hb] < 0.65 * h.whole || h.heads.len() < 4) {
                continue;
            }
            for b in self.starts(ar, h, hb, f) {
                if self.work > self.stop {
                    break;
                }
                if walks.iter().any(|w| w.blocks.first() == Some(&b) && w.ratio > 0.95) {
                    continue;
                }
                if !want.is_empty() {
                    let near = f.region(ar, b, h.heads.len());
                    if want.iter().filter(|x| near.contains(&x.0)).map(|x| x.1).sum::<f64>() < least {
                        continue;
                    }
                }
                let mut w = self.matched(ar, h, f.f, hb, b, None, lo_r);
                if w.ratio < 0.9 && (!w.got.is_empty() || h.heads.len() == 1) && h.solid >= 3.0 {
                    for &v in &h.ptrs {
                        // a parameter that points to a local of the caller
                        let Node::A(_, key) = ar.node(v) else { continue };
                        let l = ar.atom(kinds().local, key);
                        let x = self.matched(ar, h, f.f, hb, b, Some((v, l)), lo_r);
                        if x.bits > w.bits + 1.0 {
                            w = x;
                        }
                    }
                }
                if w.ratio >= lo_r && w.bits - f.slack >= lo_e {
                    walks.push(w);
                }
            }
        }
        walks.sort_by(|a, b| {
            let first = |w: &Walk| w.blocks.first().map_or(0, |x| -(*x as i64));
            b.bits.total_cmp(&a.bits).then(a.lost.len().cmp(&b.lost.len())).then(first(a).cmp(&first(b)))
        });
        let mut out: Vec<Hit> = vec![];
        for w in walks {
            if out.iter().any(|t| overlap(&w.at, &t.w.at) * 2 >= w.at.len().min(t.w.at.len())) {
                continue;
            }
            let evidence = w.bits - f.slack;
            out.push(Hit { h: no, w, evidence, second, also: vec![] });
        }
        out
    }
}

pub fn overlap(a: &[u32], b: &[u32]) -> usize {
    a.iter().filter(|x| b.contains(x)).count()
}

/// The candidates of a search, and where their features lead.
pub struct Candidates {
    pub list: Vec<Helper>,
    inverted: HashMap<Feature, Vec<(u32, f64)>>,
    loose: Vec<u32>,
    stats: Stats,
}

/// What Finder.find says beside its hits.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Stopped {
    /// the search stopped after .0 of .1 possible candidates
    pub limited: Option<(usize, usize)>,
    /// candidates not tried at every place
    pub cut_short: u32,
}

impl Candidates {
    pub fn new(list: Vec<Helper>, stats: &Stats) -> Candidates {
        let (mut inverted, mut loose) = (HashMap::<Feature, Vec<(u32, f64)>>::new(), vec![]);
        for (n, h) in list.iter().enumerate() {
            if h.fbits < 4.0 {
                loose.push(n as u32);
                continue;
            }
            for x in h.feats.iter().filter(|x| x.ctx != Ctx::Off) {
                inverted.entry(*x).or_default().push((n as u32, stats.bits(x.ctx, x.k)));
            }
        }
        Candidates { list, inverted, loose, stats: stats.clone() }
    }

    /// The candidates most of whose constants, callees and operations a function with these features has.
    pub fn possible(&self, feats: &HashSet<Feature>, low: f64) -> Vec<u32> {
        let mut fs = feats.clone();
        near(&mut fs);
        let mut fs: Vec<Feature> = fs.into_iter().collect();
        fs.sort_by(by_name); // the sums of floats depend on the order
        let mut got: HashMap<u32, f64> = HashMap::new();
        for x in &fs {
            for (h, b) in self.inverted.get(x).into_iter().flatten() {
                *got.entry(*h).or_default() += b;
            }
        }
        let mut more: Vec<u32> = got.into_iter().filter(|(h, b)| *b >= low * self.list[*h as usize].fbits - 1e-6).map(|x| x.0).collect();
        more.sort_unstable();
        self.loose.iter().copied().chain(more).collect()
    }

    /// Search.possible: could the function with these features contain most of candidate no?
    pub fn could(&self, no: usize, feats: &HashSet<Feature>, low: f64) -> bool {
        let h = &self.list[no];
        if h.fbits < 4.0 {
            return true;
        }
        let near = |f: &Feature| {
            feats.contains(f)
                || matches!(f, Feature { ctx: Ctx::Cmp, k: FKey::I(k) } if [k.wrapping_add(1), k.wrapping_sub(1)]
                    .iter().any(|k| feats.contains(&Feature::int(Ctx::Cmp, *k))))
        };
        h.feats.iter().filter(|x| x.ctx != Ctx::Off && near(x)).map(|x| self.stats.bits(x.ctx, x.k)).sum::<f64>() >= low * h.fbits
    }

    /// Finder.find: the hits in f (the function at va, or named name). `clash` says that a hit's results are not told
    /// apart in the caller.
    #[allow(clippy::too_many_arguments)]
    pub fn find(
        &self,
        ar: &mut Arena,
        m: &mut Matcher,
        f: &mut Target,
        feats: &HashSet<Feature>,
        va: Option<u32>,
        name: Option<Sym>,
        only: Option<&HashSet<usize>>,
        lim: &Limits,
        mut clash: impl FnMut(&mut Arena, &Walk) -> bool,
    ) -> (Vec<Hit>, Stopped) {
        let mut stopped = Stopped::default();
        let mut todo = self.possible(feats, 0.6);
        if let Some(o) = only {
            todo.retain(|n| o.contains(&(*n as usize)));
        }
        m.work = 0;
        let mut hits: Vec<Hit> = vec![];
        for (n, &no) in todo.iter().enumerate() {
            if m.work > WORK_LIMIT {
                stopped.limited = Some((n, todo.len()));
                break;
            }
            let h = &self.list[no as usize];
            let me = |v: Option<u32>, n: Sym| va.is_some() && v == va || name == Some(n);
            if me(h.va, h.name) || h.same.iter().any(|x| me(x.va, x.name)) || name.is_some_and(|n| h.spliced.contains(&n)) {
                continue;
            }
            m.stop = m.work + WORK_EACH;
            hits.extend(m.place(ar, h, no as usize, f, false, lim));
            stopped.cut_short += (m.work > m.stop) as u32;
        }
        hits.retain(|x| x.evidence >= 40.0 || !clash(ar, &x.w));
        let mut found: Vec<usize> = vec![];
        hits.iter().for_each(|x| once(&mut found, x.h));
        for no in found {
            let have: Vec<Vec<u32>> = hits.iter().filter(|x| x.h == no).map(|x| x.w.at.clone()).collect();
            m.stop = m.work + WORK_EACH;
            for x in m.place(ar, &self.list[no], no, f, true, lim) {
                if !have.iter().any(|y| overlap(&x.w.at, y) > 0) {
                    hits.push(x);
                }
            }
            stopped.cut_short += (m.work > m.stop) as u32;
        }
        (self.pick(hits), stopped)
    }

    /// Finder.pick: one hit per place, the candidate that explains most there; others that fit as well go to `also`.
    fn pick(&self, mut hits: Vec<Hit>) -> Vec<Hit> {
        let worth = |x: &Hit| x.w.bits - 2.0 * x.w.total * (1.0 - x.w.ratio);
        hits.sort_by(|a, b| {
            let key = |x: &Hit| -round1(worth(x));
            let (p, q) = (&self.list[a.h], &self.list[b.h]);
            key(a)
                .total_cmp(&key(b))
                .then((p.src != Source::Image).cmp(&(q.src != Source::Image)))
                .then_with(|| p.name.as_str().cmp(q.name.as_str()))
        });
        let mut out: Vec<Hit> = vec![];
        for x in hits {
            match out.iter_mut().find(|y| overlap(&x.w.at, &y.w.at) * 2 > x.w.at.len()) {
                Some(y) => {
                    let n = self.list[x.h].name;
                    if worth(&x) >= 0.9 * worth(y) && n != self.list[y.h].name && y.also.iter().all(|z| self.list[*z].name != n) {
                        y.also.push(x.h);
                    }
                }
                None => out.push(x),
            }
        }
        out.sort_by_key(|x| x.w.at.iter().min().copied());
        out
    }
}

/// Python's round(x, n).
pub fn round_to(x: f64, n: usize) -> f64 {
    format!("{x:.n$}").parse().unwrap_or(x)
}
pub fn round1(x: f64) -> f64 {
    round_to(x, 1)
}

