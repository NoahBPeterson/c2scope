//! The functions of an image, analysed: their constants (features), how common each is, and the cache on disk.
//! tools/inlinefind.py's `features`, `read_list`, `Index`, `default_bits`.
use crate::expr::{cc_neg, Arena, Arg, Id, Key, Node, M32};
use crate::slim::{Event, Term, Val};
use crate::sym::{s, Sym};
use std::collections::HashMap;

/// Where a constant stands: the first element of a Python feature.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
#[repr(u8)]
pub enum Ctx {
    Op,
    Cc,
    Cmp,
    Mask,
    Off,
    Add,
    Coef,
    Term,
    Sh,
    Opnd,
    Arg,
    St,
    Val,
    Fk,
    Call,
    Addr,
}

impl Ctx {
    pub const ALL: [Ctx; 16] = [Ctx::Op, Ctx::Cc, Ctx::Cmp, Ctx::Mask, Ctx::Off, Ctx::Add, Ctx::Coef, Ctx::Term, Ctx::Sh, Ctx::Opnd,
                                Ctx::Arg, Ctx::St, Ctx::Val, Ctx::Fk, Ctx::Call, Ctx::Addr];

    pub fn name(self) -> &'static str {
        ["op", "cc", "cmp", "mask", "off", "add", "coef", "term", "sh", "opnd", "arg", "st", "val", "fk", "call", "addr"][self as usize]
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum FKey {
    I(u32),
    S(Sym),
}

/// (context, constant) or (context, name).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Feature {
    pub ctx: Ctx,
    pub k: FKey,
}

impl Feature {
    pub fn int(ctx: Ctx, k: u32) -> Feature {
        Feature { ctx, k: FKey::I(k) }
    }
    pub fn name(ctx: Ctx, k: Sym) -> Feature {
        Feature { ctx, k: FKey::S(k) }
    }
}

/// inlinefind.ccname: a condition and its negation have one name.
pub fn ccname(cc: Sym) -> Sym {
    match cc_neg(cc) {
        Some(n) if n.as_str() < cc.as_str() => n,
        _ => cc,
    }
}

/// inlinefind.subexprs((e, ctx)), appended to `out`.
pub fn subexprs(ar: &Arena, e: Id, ctx: Ctx, out: &mut Vec<Feature>) {
    match ar.node(e) {
        Node::C(k) => out.push(Feature::int(ctx, k)),
        Node::K(t) => out.push(Feature::name(Ctx::Fk, t)),
        Node::A(..) => {}
        Node::Sum(c, _) => {
            out.push(Feature::name(Ctx::Op, s::SUM));
            if c != 0 {
                out.push(Feature::int(if ctx == Ctx::Addr { Ctx::Off } else { Ctx::Add }, c));
            }
            for (k, t) in ar.terms(e) {
                if *k != 1 {
                    out.push(Feature::int(Ctx::Coef, *k));
                }
                subexprs(ar, *t, Ctx::Term, out);
            }
        }
        Node::Ld(_, a) => {
            out.push(Feature::name(Ctx::Op, s::LD));
            subexprs(ar, a, Ctx::Addr, out);
        }
        Node::Op(name, _) => {
            out.push(Feature::name(Ctx::Op, name));
            let ctx = match name {
                s::AND | s::OR | s::XOR => Ctx::Mask,
                s::SHL | s::SHR | s::SAR => Ctx::Sh,
                _ => Ctx::Opnd,
            };
            for x in ar.args(e).iter().filter_map(|x: &Arg| x.id()) {
                subexprs(ar, x, ctx, out);
            }
        }
        Node::Cond(cc, _, _) => {
            out.push(Feature::name(Ctx::Cc, ccname(cc)));
            for x in ar.args(e).iter().filter_map(|x| x.id()) {
                subexprs(ar, x, Ctx::Cmp, out);
            }
        }
    }
}

/// inlinefind.features: the (context, constant) pairs of a stretch of code.
pub fn features(ar: &Arena, events: &[Event], vals: &[Val], term: &Term) -> Vec<Feature> {
    let mut out = vec![];
    for e in events {
        match e {
            Event::St { a, v, .. } => {
                out.push(Feature::name(Ctx::Op, s::ST));
                subexprs(ar, *a, Ctx::Addr, &mut out);
                subexprs(ar, *v, Ctx::St, &mut out);
            }
            Event::Call { target, args, .. } => {
                out.push(match ar.node(*target) {
                    Node::C(k) => Feature::int(Ctx::Call, k),
                    Node::A(s::SYM | s::IMP, Key::Str(n)) => Feature::name(Ctx::Call, n),
                    _ => Feature::name(Ctx::Op, s::ICALL),
                });
                if let Node::Ld(..) = ar.node(*target) {
                    subexprs(ar, *target, Ctx::Val, &mut out);
                }
                for a in args.iter() {
                    subexprs(ar, *a, Ctx::Arg, &mut out);
                }
            }
            Event::Rep { kind, .. } => out.push(Feature::name(Ctx::Op, *kind)),
        }
    }
    for v in vals {
        subexprs(ar, v.v, Ctx::Val, &mut out);
    }
    match term {
        Term::Cond { c, .. } => subexprs(ar, *c, Ctx::Val, &mut out),
        Term::Switch { .. } => out.push(Feature::name(Ctx::Op, s::SWITCH)),
        _ => {}
    }
    out
}

/// The most bits one constant, address or callee can add (inlinefind.CAP).
pub const CAP: f64 = 12.0;

/// How often each constant occurs, and all constants of a context.
#[derive(Clone, Default, Debug)]
pub struct Stats {
    pub count: HashMap<Feature, u32>,
    pub total: [u64; Ctx::ALL.len()],
}

impl Stats {
    /// Index.bits: how surprising constant k is in this context: -log2 of its share there, 0.3 .. CAP.
    pub fn bits(&self, ctx: Ctx, k: FKey) -> f64 {
        let n = self.count.get(&Feature { ctx, k }).copied().unwrap_or(0);
        let t = self.total[ctx as usize];
        if t > 50 {
            (-((n as f64 + 1.0) / (t as f64 + 2.0)).log2()).max(0.3).min(CAP)
        } else {
            default_bits(ctx, k)
        }
    }

    /// Set the contexts' totals from the counts.
    pub fn sum(&mut self) {
        self.total = Default::default();
        for (f, n) in &self.count {
            self.total[f.ctx as usize] += *n as u64;
        }
    }
}

/// Without an image's statistics (a draft checked alone): small round numbers are common, others are not.
pub fn default_bits(ctx: Ctx, k: FKey) -> f64 {
    match (ctx, k) {
        (Ctx::Op | Ctx::Cc, _) => 2.0,
        (Ctx::Call, _) => 9.0,
        (_, FKey::I(0 | 1 | M32) | FKey::S(s::F0 | s::F1)) => 1.0,
        (_, FKey::I(k)) if k < 64 => 4.0,
        _ => 8.0,
    }
}
