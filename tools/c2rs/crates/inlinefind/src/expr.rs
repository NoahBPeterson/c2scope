//! The expressions of tools/judge.py as interned nodes: equal expressions of one `Arena` have equal `Id`s.
//!
//! judge.py / codeflow.py                      here
//! ("c", k)                                    Node::C
//! ("k", "0.5")                                Node::K        a float constant, by its Python repr
//! ("a", kind, key)                            Node::A        an atom
//! ("sum", const, ((coef, term), ..))          Node::Sum      + `terms(id)`
//! ("ld", bits, address)                       Node::Ld
//! ("op", name, args ..)                       Node::Op       + `args(id)`
//! ("cond", cc, kind, args ..)                 Node::Cond     + `args(id)`
//!
//! The constructors give the same normal forms as the Python functions of the same name; `json` and `repr` print what
//! `json.dumps(e, separators=(",", ":"))` and `repr(e)` print.
//!
//! Threads: an Arena belongs to one thread. To share nodes (the candidates every caller is searched for), build them in
//! one Arena, freeze it in an `Arc` and give each worker `Arena::over(base)`: ids of the base stay valid there, new
//! nodes go to the worker's own part, `reset()` drops those and keeps the base.
use crate::sym::{s, Sym};
use hashbrown::HashTable;
use std::cmp::Ordering;
use std::sync::Arc;

pub const M32: u32 = 0xffff_ffff;

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct Id(pub u32);

/// An atom's third element.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Key {
    None,
    Int(i64),
    Str(Sym),
    /// ("s", offset): a frame slot, the offset relative to esp at entry
    Slot(i64),
    /// (address, offset)
    AtInt(u32, i64),
    /// (address or block, name)
    AtStr(u32, Sym),
    /// (block, ("s", offset))
    AtSlot(u32, i64),
    /// (block, ("st", k))
    AtSt(u32, u32),
}

/// An argument of an operation or a condition.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Arg {
    E(Id),
    I(i64),
    S(Sym),
}

impl Arg {
    pub fn id(self) -> Option<Id> {
        match self {
            Arg::E(e) => Some(e),
            _ => None,
        }
    }
}

impl From<Id> for Arg {
    fn from(e: Id) -> Arg {
        Arg::E(e)
    }
}

/// Where a node's terms or arguments lie in its arena.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Span(u32, u32);

impl Span {
    pub fn len(self) -> usize {
        self.1 as usize
    }
    pub fn is_empty(self) -> bool {
        self.1 == 0
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Node {
    C(u32),
    K(Sym),
    A(Sym, Key),
    Sum(u32, Span),
    Ld(u16, Id),
    Op(Sym, Span),
    Cond(Sym, Sym, Span),
}

/// What a new node is looked up by.
enum New<'a> {
    Plain(Node),
    Sum(u32, &'a [(u32, Id)]),
    Op(Sym, &'a [Arg]),
    Cond(Sym, Sym, &'a [Arg]),
}

#[derive(Default)]
pub struct Arena {
    base: Option<Arc<Arena>>,
    base_len: u32,
    nodes: Vec<Node>,
    terms: Vec<(u32, Id)>,
    args: Vec<Arg>,
    table: HashTable<u32>,
}

#[derive(Clone, Copy)]
struct Mix(u64);

impl Mix {
    fn add(self, x: u64) -> Mix {
        Mix((self.0.rotate_left(5) ^ x).wrapping_mul(0x517c_c1b7_2722_0a95))
    }
    fn arg(self, a: Arg) -> Mix {
        match a {
            Arg::E(e) => self.add(e.0 as u64),
            Arg::I(i) => self.add(1 << 40).add(i as u64),
            Arg::S(n) => self.add(2 << 40 | n.0 as u64),
        }
    }
    fn end(self) -> u64 {
        self.0 ^ self.0 >> 29
    }
}

fn hash_plain(n: Node) -> u64 {
    let h = Mix(0);
    match n {
        Node::C(k) => h.add(1).add(k as u64),
        Node::K(t) => h.add(2).add(t.0 as u64),
        Node::A(k, key) => {
            let h = h.add(3).add(k.0 as u64);
            match key {
                Key::None => h.add(1),
                Key::Int(i) => h.add(2).add(i as u64),
                Key::Str(t) => h.add(3).add(t.0 as u64),
                Key::Slot(i) => h.add(4).add(i as u64),
                Key::AtInt(a, i) => h.add(5).add(a as u64).add(i as u64),
                Key::AtStr(a, t) => h.add(6).add(a as u64).add(t.0 as u64),
                Key::AtSlot(a, i) => h.add(7).add(a as u64).add(i as u64),
                Key::AtSt(a, i) => h.add(8).add(a as u64).add(i as u64),
            }
        }
        Node::Ld(b, e) => h.add(4).add(b as u64).add(e.0 as u64),
        _ => h,
    }
    .end()
}

fn hash_sum(c: u32, t: &[(u32, Id)]) -> u64 {
    t.iter().fold(Mix(5).add(c as u64), |h, (k, e)| h.add((*k as u64) << 32 | e.0 as u64)).end()
}

fn hash_op(n: Sym, a: &[Arg]) -> u64 {
    a.iter().fold(Mix(6).add(n.0 as u64), |h, x| h.arg(*x)).end()
}

fn hash_cond(cc: Sym, k: Sym, a: &[Arg]) -> u64 {
    a.iter().fold(Mix(7).add(cc.0 as u64).add(k.0 as u64), |h, x| h.arg(*x)).end()
}

fn bit_length(k: u32) -> u32 {
    32 - k.leading_zeros()
}

pub fn cc_neg(cc: Sym) -> Option<Sym> {
    Some(match cc {
        s::E => s::NE,
        s::NE => s::E,
        s::L => s::GE,
        s::GE => s::L,
        s::LE => s::G,
        s::G => s::LE,
        s::B => s::AE,
        s::AE => s::B,
        s::BE => s::A,
        s::A => s::BE,
        s::S => s::NS,
        s::NS => s::S,
        s::P => s::NP,
        s::NP => s::P,
        s::O => s::NO,
        s::NO => s::O,
        _ => return None,
    })
}

pub fn cc_swap(cc: Sym) -> Option<Sym> {
    Some(match cc {
        s::E => s::E,
        s::NE => s::NE,
        s::L => s::G,
        s::G => s::L,
        s::LE => s::GE,
        s::GE => s::LE,
        s::B => s::A,
        s::A => s::B,
        s::BE => s::AE,
        s::AE => s::BE,
        _ => return None,
    })
}

/// judge.CC_ALIAS: the canonical name of a condition code's other spellings.
pub fn cc_alias(cc: &str) -> Sym {
    match cc {
        "z" => s::E,
        "nz" => s::NE,
        "nge" => s::L,
        "nl" => s::GE,
        "ng" => s::LE,
        "nle" => s::G,
        "c" | "nae" => s::B,
        "nb" | "nc" => s::AE,
        "na" => s::BE,
        "nbe" => s::A,
        "pe" => s::P,
        "po" => s::NP,
        _ => Sym::new(cc),
    }
}

impl Arena {
    pub fn new() -> Arena {
        Arena::default()
    }

    /// An arena whose first nodes are those of `base` (itself made with `new`), shared and never changed.
    pub fn over(base: Arc<Arena>) -> Arena {
        assert!(base.base.is_none(), "an arena over an arena over an arena");
        Arena { base_len: base.nodes.len() as u32, base: Some(base), ..Arena::default() }
    }

    /// Drop every node that is not the base's.
    pub fn reset(&mut self) {
        self.nodes.clear();
        self.terms.clear();
        self.args.clear();
        self.table.clear();
    }

    pub fn len(&self) -> usize {
        self.base_len as usize + self.nodes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    fn home(&self, e: Id) -> (&Arena, usize) {
        match &self.base {
            Some(b) if e.0 < self.base_len => (b, e.0 as usize),
            _ => (self, (e.0 - self.base_len) as usize),
        }
    }

    #[inline]
    pub fn node(&self, e: Id) -> Node {
        let (a, n) = self.home(e);
        a.nodes[n]
    }

    /// The (coefficient, term) pairs of a sum; empty for any other node.
    pub fn terms(&self, e: Id) -> &[(u32, Id)] {
        let (a, n) = self.home(e);
        match a.nodes[n] {
            Node::Sum(_, sp) => &a.terms[sp.0 as usize..(sp.0 + sp.1) as usize],
            _ => &[],
        }
    }

    /// The arguments of an operation (e[2:]) or of a condition (e[3:]); empty for any other node.
    pub fn args(&self, e: Id) -> &[Arg] {
        let (a, n) = self.home(e);
        match a.nodes[n] {
            Node::Op(_, sp) | Node::Cond(_, _, sp) => &a.args[sp.0 as usize..(sp.0 + sp.1) as usize],
            _ => &[],
        }
    }

    /// Argument n of an operation or condition, when it is an expression.
    pub fn arg(&self, e: Id, n: usize) -> Option<Id> {
        self.args(e).get(n).and_then(|x| x.id())
    }

    fn hash_of(&self, n: usize) -> u64 {
        match self.nodes[n] {
            Node::Sum(c, sp) => hash_sum(c, &self.terms[sp.0 as usize..(sp.0 + sp.1) as usize]),
            Node::Op(o, sp) => hash_op(o, &self.args[sp.0 as usize..(sp.0 + sp.1) as usize]),
            Node::Cond(c, k, sp) => hash_cond(c, k, &self.args[sp.0 as usize..(sp.0 + sp.1) as usize]),
            x => hash_plain(x),
        }
    }

    fn same(&self, n: usize, new: &New) -> bool {
        match (self.nodes[n], new) {
            (Node::Sum(c, sp), New::Sum(c2, t)) => c == *c2 && self.terms[sp.0 as usize..(sp.0 + sp.1) as usize] == **t,
            (Node::Op(o, sp), New::Op(o2, a)) => o == *o2 && self.args[sp.0 as usize..(sp.0 + sp.1) as usize] == **a,
            (Node::Cond(c, k, sp), New::Cond(c2, k2, a)) => {
                c == *c2 && k == *k2 && self.args[sp.0 as usize..(sp.0 + sp.1) as usize] == **a
            }
            (x, New::Plain(y)) => x == *y,
            _ => false,
        }
    }

    fn intern(&mut self, new: New) -> Id {
        let h = match &new {
            New::Plain(n) => hash_plain(*n),
            New::Sum(c, t) => hash_sum(*c, t),
            New::Op(o, a) => hash_op(*o, a),
            New::Cond(c, k, a) => hash_cond(*c, *k, a),
        };
        if let Some(b) = &self.base {
            if let Some(n) = b.table.find(h, |n| b.same(*n as usize, &new)) {
                return Id(*n);
            }
        }
        if let Some(n) = self.table.find(h, |n| self.same(*n as usize, &new)) {
            return Id(self.base_len + *n);
        }
        let node = match new {
            New::Plain(n) => n,
            New::Sum(c, t) => {
                let at = self.terms.len() as u32;
                self.terms.extend_from_slice(t);
                Node::Sum(c, Span(at, t.len() as u32))
            }
            New::Op(o, a) => {
                let at = self.args.len() as u32;
                self.args.extend_from_slice(a);
                Node::Op(o, Span(at, a.len() as u32))
            }
            New::Cond(c, k, a) => {
                let at = self.args.len() as u32;
                self.args.extend_from_slice(a);
                Node::Cond(c, k, Span(at, a.len() as u32))
            }
        };
        let n = self.nodes.len() as u32;
        self.nodes.push(node);
        let mut t = std::mem::take(&mut self.table);
        t.insert_unique(h, n, |n| self.hash_of(*n as usize));
        self.table = t;
        Id(self.base_len + n)
    }

    // nodes as they are, without simplification ------------------------------------------------------------

    /// C(k)
    pub fn c(&mut self, k: u32) -> Id {
        self.intern(New::Plain(Node::C(k)))
    }
    pub fn k(&mut self, text: Sym) -> Id {
        self.intern(New::Plain(Node::K(text)))
    }
    pub fn atom(&mut self, kind: Sym, key: Key) -> Id {
        self.intern(New::Plain(Node::A(kind, key)))
    }
    pub fn ld(&mut self, bits: u16, a: Id) -> Id {
        self.intern(New::Plain(Node::Ld(bits, a)))
    }
    pub fn raw_sum(&mut self, c: u32, t: &[(u32, Id)]) -> Id {
        self.intern(New::Sum(c, t))
    }
    pub fn raw_op(&mut self, name: Sym, a: &[Arg]) -> Id {
        self.intern(New::Op(name, a))
    }
    pub fn raw_cond(&mut self, cc: Sym, kind: Sym, a: &[Arg]) -> Id {
        self.intern(New::Cond(cc, kind, a))
    }
    /// ("a", "init", "esp")
    pub fn esp0(&mut self) -> Id {
        self.atom(s::INIT, Key::Str(s::ESP))
    }

    // questions --------------------------------------------------------------------------------------------

    #[inline]
    pub fn as_c(&self, e: Id) -> Option<u32> {
        match self.node(e) {
            Node::C(k) => Some(k),
            _ => None,
        }
    }
    #[inline]
    pub fn is_c(&self, e: Id) -> bool {
        self.as_c(e).is_some()
    }
    /// The name of an operation.
    #[inline]
    pub fn op_name(&self, e: Id) -> Option<Sym> {
        match self.node(e) {
            Node::Op(n, _) => Some(n),
            _ => None,
        }
    }
    #[inline]
    pub fn is_op(&self, e: Id, name: Sym) -> bool {
        self.op_name(e) == Some(name)
    }
    /// The symbol of ("a", "sym", name).
    #[inline]
    pub fn as_sym(&self, e: Id) -> Option<Sym> {
        match self.node(e) {
            Node::A(s::SYM, Key::Str(n)) => Some(n),
            _ => None,
        }
    }
    #[inline]
    pub fn is_esp0(&self, e: Id) -> bool {
        self.node(e) == Node::A(s::INIT, Key::Str(s::ESP))
    }

    /// (const, [(term, coefficient)]) of an expression, the terms in the order of judge.lin's dict.
    pub fn lin(&self, e: Id) -> (u32, Vec<(Id, u32)>) {
        match self.node(e) {
            Node::C(k) => (k, vec![]),
            Node::Sum(c, _) => (c, self.terms(e).iter().map(|(k, t)| (*t, *k)).collect()),
            _ => (0, vec![(e, 1)]),
        }
    }

    /// Bits the value can occupy at most, or 32 when not known.
    pub fn width(&self, e: Id) -> u32 {
        match self.node(e) {
            Node::C(k) => bit_length(k),
            Node::Ld(b, _) if b < 32 => b as u32,
            Node::Op(name, _) => {
                let a = self.args(e);
                let w = |n: usize| a.get(n).and_then(|x| x.id()).map_or(32, |x| self.width(x));
                match (name, a) {
                    (s::ZEXT | s::TRUNC, [Arg::I(b), Arg::E(x)]) => (*b as u32).min(self.width(*x)),
                    (s::SHR, [Arg::E(x), Arg::E(k)]) if self.is_c(*k) => {
                        self.width(*x).saturating_sub(self.as_c(*k).unwrap_or(0) & 31)
                    }
                    (s::AND, _) => (0..a.len()).map(w).min().unwrap_or(32),
                    (s::OR | s::XOR, _) => (0..a.len()).map(w).max().unwrap_or(32),
                    (s::BOOL, _) => 1,
                    _ => 32,
                }
            }
            Node::Sum(c, _) if c < 1 << 24 && self.terms(e).iter().all(|(k, _)| *k < 256) => {
                let top = self.terms(e).iter().fold(c as u64, |n, (k, t)| n + *k as u64 * ((1u64 << self.width(*t)) - 1));
                (64 - top.leading_zeros()).min(32)
            }
            _ => 32,
        }
    }

    /// shape(a) < shape(b), as Python compares the tuples: atoms compare by their kind alone.
    pub fn shape_cmp(&self, a: Id, b: Id) -> Ordering {
        if a == b {
            return Ordering::Equal;
        }
        let head = |n: Node| match n {
            Node::A(..) => 0,
            Node::C(..) => 1,
            Node::Cond(..) => 2,
            Node::K(..) => 3,
            Node::Ld(..) => 4,
            Node::Op(..) => 5,
            Node::Sum(..) => 6,
        };
        let text = |a: Sym, b: Sym| if a == b { Ordering::Equal } else { a.as_str().cmp(b.as_str()) };
        let list = |a: &[Arg], b: &[Arg]| {
            for (x, y) in a.iter().zip(b) {
                let o = match (*x, *y) {
                    (Arg::E(x), Arg::E(y)) => self.shape_cmp(x, y),
                    (Arg::I(x), Arg::I(y)) => x.cmp(&y),
                    (Arg::S(x), Arg::S(y)) => text(x, y),
                    (Arg::I(_), _) | (Arg::S(_), Arg::E(_)) => Ordering::Less, // (Python would raise: no such pair)
                    _ => Ordering::Greater,
                };
                if o != Ordering::Equal {
                    return o;
                }
            }
            a.len().cmp(&b.len())
        };
        let (x, y) = (self.node(a), self.node(b));
        match (x, y) {
            (Node::A(k, _), Node::A(l, _)) => text(k, l),
            (Node::C(k), Node::C(l)) => k.cmp(&l),
            (Node::K(k), Node::K(l)) => text(k, l),
            (Node::Ld(k, e), Node::Ld(l, f)) => k.cmp(&l).then_with(|| self.shape_cmp(e, f)),
            (Node::Op(k, _), Node::Op(l, _)) => text(k, l).then_with(|| list(self.args(a), self.args(b))),
            (Node::Cond(k, m, _), Node::Cond(l, n, _)) => {
                text(k, l).then_with(|| text(m, n)).then_with(|| list(self.args(a), self.args(b)))
            }
            (Node::Sum(k, _), Node::Sum(l, _)) => k.cmp(&l).then_with(|| {
                let (p, q) = (self.terms(a), self.terms(b));
                for ((c, t), (d, u)) in p.iter().zip(q) {
                    let o = c.cmp(d).then_with(|| self.shape_cmp(*t, *u));
                    if o != Ordering::Equal {
                        return o;
                    }
                }
                p.len().cmp(&q.len())
            }),
            _ => head(x).cmp(&head(y)),
        }
    }

    // constructors that simplify ----------------------------------------------------------------------------

    /// mk_sum(const, {term: coefficient}): the terms in the dict's order.
    pub fn mk_sum(&mut self, c: u32, terms: &[(Id, u32)]) -> Id {
        let mut t: Vec<(u32, Id)> = terms.iter().filter(|x| x.1 != 0).map(|x| (x.1, x.0)).collect();
        match t[..] {
            [] => return self.c(c),
            [(1, e)] if c == 0 => return e,
            _ => {}
        }
        t.sort_by(|x, y| x.0.cmp(&y.0).then_with(|| self.shape_cmp(x.1, y.1)));
        self.raw_sum(c, &t)
    }

    pub fn add_all(&mut self, es: &[Id]) -> Id {
        let (mut c, mut terms) = (0u32, Vec::<(Id, u32)>::new());
        for e in es {
            let (k, ts) = self.lin(*e);
            c = c.wrapping_add(k);
            for (t, n) in ts {
                match terms.iter_mut().find(|x| x.0 == t) {
                    Some(x) => x.1 = x.1.wrapping_add(n),
                    None => terms.push((t, n)),
                }
            }
        }
        self.mk_sum(c, &terms)
    }

    pub fn add(&mut self, a: Id, b: Id) -> Id {
        self.add_all(&[a, b])
    }

    /// e + k
    pub fn add_c(&mut self, e: Id, k: u32) -> Id {
        let k = self.c(k);
        self.add(e, k)
    }

    pub fn scale(&mut self, e: Id, k: u32) -> Id {
        let (c, mut ts) = self.lin(e);
        for t in &mut ts {
            t.1 = t.1.wrapping_mul(k);
        }
        self.mk_sum(c.wrapping_mul(k), &ts)
    }

    pub fn neg(&mut self, e: Id) -> Id {
        self.scale(e, M32)
    }

    pub fn narrow(&mut self, e: Id, bits: u16) -> Id {
        match self.node(e) {
            Node::Ld(b @ (16 | 32), a) if b > bits => self.ld(bits, a),
            _ => e,
        }
    }

    /// e without the truncations and extensions that cannot change its low n bits.
    pub fn low(&mut self, e: Id, n: u32) -> Id {
        match self.node(e) {
            Node::Op(name, _) => match (name, self.args(e)) {
                (s::TRUNC | s::ZEXT | s::SEXT, [Arg::I(b), Arg::E(x)]) if n as i64 <= *b => {
                    let x = *x;
                    self.low(x, n)
                }
                (s::MERGE, [Arg::I(b), Arg::S(s::LO), _, Arg::E(x)]) if n as i64 <= *b => {
                    let x = *x;
                    self.low(x, n)
                }
                (s::AND | s::OR | s::XOR, a) => {
                    let old = a.to_vec();
                    let new: Vec<Arg> = old.iter().map(|x| x.id().map_or(*x, |x| Arg::E(self.low(x, n)))).collect();
                    if new != old {
                        self.op(name, &new)
                    } else {
                        e
                    }
                }
                _ => e,
            },
            Node::Sum(c, _) => {
                let ts = self.terms(e).to_vec();
                let mut es = vec![self.c(c)];
                for (k, t) in ts {
                    let t = self.low(t, n);
                    es.push(self.scale(t, k));
                }
                self.add_all(&es)
            }
            _ => e,
        }
    }

    /// esp at entry plus a constant.
    fn is_esp(&self, e: Id) -> bool {
        self.is_esp0(e) || matches!(self.terms(e), [(_, t)] if self.is_esp0(*t))
    }

    pub fn op1(&mut self, name: Sym, x: Id) -> Id {
        self.op(name, &[Arg::E(x)])
    }
    pub fn op2(&mut self, name: Sym, a: Id, b: Id) -> Id {
        self.op(name, &[Arg::E(a), Arg::E(b)])
    }
    /// op("trunc" | "zext" | "sext", bits, x)
    pub fn opw(&mut self, name: Sym, bits: u32, x: Id) -> Id {
        self.op(name, &[Arg::I(bits as i64), Arg::E(x)])
    }
    fn op_ids(&mut self, name: Sym, xs: &[Id]) -> Id {
        let a: Vec<Arg> = xs.iter().map(|x| Arg::E(*x)).collect();
        self.op(name, &a)
    }

    pub fn op(&mut self, name: Sym, args: &[Arg]) -> Id {
        match (name, args) {
            (s::BOOL, [Arg::E(c)]) => self.op_bool(*c),
            (s::ZEXT | s::SEXT | s::TRUNC, [Arg::I(b), Arg::E(x)]) => self.op_ext(name, *b as u32, *x),
            (s::AND | s::OR | s::XOR | s::MUL, _) => {
                let xs: Vec<Id> = args.iter().filter_map(|x| x.id()).collect();
                self.op_flat(name, &xs)
            }
            (s::FADD | s::FMUL, _) => {
                let mut a = args.to_vec();
                a.sort_by(|x, y| match (x, y) {
                    (Arg::E(x), Arg::E(y)) => self.shape_cmp(*x, *y),
                    _ => Ordering::Equal,
                });
                self.raw_op(name, &a)
            }
            (s::SHL | s::SHR | s::SAR, [Arg::E(x), Arg::E(k)]) => self.op_shift(name, *x, *k),
            (s::MERGE, [Arg::I(b), Arg::S(s::LO), Arg::E(old), Arg::E(v)]) => {
                if self.as_c(*old) == Some(0) {
                    return self.opw(s::ZEXT, *b as u32, *v); // xor r, r; setcc r8 is movzx
                }
                if self.is_op(*old, s::MERGE) {
                    if let [Arg::I(b2), Arg::S(s::LO), first, _] = self.args(*old) {
                        if b2 <= b {
                            let first = *first; // the second write covers the first
                            return self.op(s::MERGE, &[Arg::I(*b), Arg::S(s::LO), first, Arg::E(*v)]);
                        }
                    }
                }
                self.raw_op(name, args)
            }
            _ => self.raw_op(name, args),
        }
    }

    fn op_bool(&mut self, mut c: Id) -> Id {
        if let Node::Cond(cc @ (s::E | s::NE), s::CMP, _) = self.node(c) {
            if let [Arg::E(z), Arg::E(x)] = *self.args(c) {
                if self.as_c(z) == Some(0) && self.is_op(x, s::AND) && self.args(x).len() == 2 {
                    let a = self.args(x).to_vec();
                    c = self.raw_cond(cc, s::TEST, &a); // canon_cond's form of test x, k
                }
            }
        }
        if let Node::Cond(cc @ (s::E | s::NE), s::TEST, _) = self.node(c) {
            if let [Arg::E(mut a), Arg::E(mut b), ..] = *self.args(c) {
                if self.is_c(a) {
                    std::mem::swap(&mut a, &mut b);
                }
                if let Some(k) = self.as_c(b).filter(|k| k.is_power_of_two()) {
                    let n = self.c(k.trailing_zeros()); // setne after test x, 2^k is bit k of x
                    let one = self.c(1);
                    let x = if k > 1 { self.op2(s::SHR, a, n) } else { a };
                    let bit = self.op2(s::AND, x, one);
                    return if cc == s::NE { bit } else { self.op2(s::XOR, bit, one) };
                }
            }
        }
        self.raw_op(s::BOOL, &[Arg::E(c)])
    }

    fn op_shift(&mut self, name: Sym, x: Id, mut k: Id) -> Id {
        // the processor takes a shift count's low five bits
        while let Some(n) = self.op_name(k) {
            let next = match (n, self.args(k)) {
                (s::AND, [Arg::E(a), Arg::E(b)]) if [a, b].iter().any(|x| self.as_c(**x).is_some_and(|c| c & 31 == 31)) => {
                    if !self.is_c(*a) {
                        *a
                    } else {
                        *b
                    }
                }
                (s::ZEXT | s::SEXT | s::TRUNC, [Arg::I(b), Arg::E(y)]) if *b >= 8 => *y,
                _ => break,
            };
            k = next;
        }
        if let Some(n) = self.as_c(k) {
            let n = n & 31;
            if name == s::SHL {
                return self.scale(x, 1 << n);
            }
            if let Some(v) = self.as_c(x) {
                return self.c(if name == s::SHR { v >> n } else { (v as i32 >> n) as u32 });
            }
        }
        self.raw_op(name, &[Arg::E(x), Arg::E(k)])
    }

    fn op_ext(&mut self, name: Sym, bits: u32, x: Id) -> Id {
        let mask = if bits >= 32 { M32 } else { (1 << bits) - 1 };
        if name != s::SEXT && !self.is_c(x) && self.width(x) <= bits {
            return x; // its bits above `bits` are already 0
        }
        if name == s::TRUNC {
            let old = x;
            let x = self.low(x, bits);
            if let Some(k) = self.as_c(x) {
                return self.c(k & mask);
            }
            match (self.op_name(x), self.args(x)) {
                (Some(s::ZEXT | s::SEXT), [Arg::I(b), Arg::E(y)]) if *b == bits as i64 => return *y,
                (Some(s::TRUNC), [Arg::I(b), Arg::E(y)]) if *b >= bits as i64 => {
                    let y = *y;
                    return self.opw(s::TRUNC, bits, y);
                }
                (Some(s::MERGE), [Arg::I(b), Arg::S(s::LO), _, Arg::E(y)]) if *b == bits as i64 => return *y,
                _ => {}
            }
            if matches!(self.node(x), Node::Sum(..)) && bits < 32 {
                let y = self.low(x, bits); // trunc(2 * trunc(2 * x)) is trunc(4 * x)
                if y != x {
                    return self.opw(s::TRUNC, bits, y);
                }
            }
            if self.width(x) <= bits {
                return x;
            }
            if x != old {
                return self.opw(s::TRUNC, bits, x);
            }
        } else if let Some(k) = self.as_c(x) {
            let k = k & mask;
            let up = name == s::SEXT && bits < 32 && bits > 0 && k >> (bits - 1) & 1 == 1;
            return self.c(if up { k | !mask } else { k });
        }
        self.raw_op(name, &[Arg::I(bits as i64), Arg::E(x)])
    }

    /// and, or, xor, mul
    fn op_flat(&mut self, name: Sym, args: &[Id]) -> Id {
        let (mut consts, mut rest) = (Vec::<u32>::new(), Vec::<Id>::new());
        for a in args {
            let mut one = |ar: &Arena, x: Id| match ar.as_c(x) {
                Some(k) => consts.push(k),
                None => rest.push(x),
            };
            if self.is_op(*a, name) {
                for x in self.args(*a).iter().filter_map(|x| x.id()) {
                    one(self, x);
                }
            } else {
                one(self, *a);
            }
        }
        if name == s::MUL && rest.len() <= 1 {
            let k = consts.iter().fold(1u32, |a, b| a.wrapping_mul(*b));
            return match rest.first() {
                Some(x) => self.scale(*x, k),
                None => self.c(k),
            };
        }
        if let Some(k) = consts.iter().copied().reduce(|a, b| match name {
            s::AND => a & b,
            s::OR => a | b,
            s::XOR => a ^ b,
            _ => a.wrapping_mul(b),
        }) {
            match (name, k) {
                (s::AND, M32) | (s::OR | s::XOR, 0) => {}
                (s::AND, 0) => return self.c(0),
                (s::OR, M32) => return self.c(M32),
                _ => {
                    let k = self.c(k);
                    rest.push(k);
                }
            }
            if name == s::AND && k < M32 {
                // a mask within the low bits: a trunc/zext under it
                for a in rest.iter_mut() {
                    if !self.is_c(*a) {
                        *a = self.low(*a, bit_length(k));
                    }
                }
                if k < 65536 {
                    for a in rest.iter_mut() {
                        *a = self.narrow(*a, if k < 256 { 8 } else { 16 });
                    }
                }
                let w = rest.iter().filter(|a| !self.is_c(**a)).map(|a| self.width(*a)).min().unwrap_or(32);
                if w < 32 {
                    rest.retain(|a| !self.is_c(*a));
                    let m = (1u32 << w) - 1;
                    if k & m == 0 {
                        return self.c(0);
                    }
                    if k & m != m {
                        let k = self.c(k & m);
                        rest.push(k);
                    }
                }
            }
        }
        if name == s::XOR {
            let esp0 = self.esp0();
            let mut cnt: Vec<(Id, usize)> = vec![];
            for a in &rest {
                let a = if self.is_esp(*a) { esp0 } else { *a }; // /GS: cookie ^ esp, whatever the frame's size
                match cnt.iter_mut().find(|x| x.0 == a) {
                    Some(x) => x.1 += 1,
                    None => cnt.push((a, 1)),
                }
            }
            rest = cnt.iter().filter(|x| x.1 % 2 == 1).map(|x| x.0).collect();
            if rest.len() > 1 {
                for t in rest.clone() {
                    // x ^ ((x ^ v) & m), a bit field's store: x & ~m | v & m
                    let (m, inner) = match (self.op_name(t), self.args(t)) {
                        (Some(s::AND), [Arg::E(a), Arg::E(b)]) => match (self.as_c(*a), self.as_c(*b)) {
                            (Some(m), _) => (m, *b),
                            (_, Some(m)) => (m, *a),
                            _ => continue,
                        },
                        _ => continue,
                    };
                    let xs: Vec<Id> = rest.iter().copied().filter(|a| *a != t).collect();
                    let mut parts: Vec<Id> = if self.is_op(inner, s::XOR) {
                        self.args(inner).iter().filter_map(|x| x.id()).collect()
                    } else {
                        vec![inner]
                    };
                    if !xs.iter().all(|x| parts.contains(x)) {
                        continue;
                    }
                    for x in &xs {
                        if let Some(n) = parts.iter().position(|p| p == x) {
                            parts.remove(n);
                        }
                    }
                    let x = self.op_ids(s::XOR, &xs);
                    let nm = self.c(!m);
                    let l = self.op2(s::AND, x, nm);
                    let r = if parts.is_empty() {
                        self.c(0)
                    } else {
                        let p = self.op_ids(s::XOR, &parts);
                        let m = self.c(m);
                        self.op2(s::AND, p, m)
                    };
                    return self.op2(s::OR, l, r);
                }
            }
        }
        if name == s::AND || name == s::OR {
            let mut seen: Vec<Id> = vec![];
            for a in &rest {
                if !seen.contains(a) {
                    seen.push(*a);
                }
            }
            rest = seen;
        }
        match rest[..] {
            [] => return self.c(if name == s::XOR || name == s::OR { 0 } else { M32 }),
            [x] => return x,
            _ => {}
        }
        rest.sort_by(|x, y| self.shape_cmp(*x, *y));
        let a: Vec<Arg> = rest.iter().map(|x| Arg::E(*x)).collect();
        self.raw_op(name, &a)
    }

    pub fn canon_cond(&mut self, mut cc: Sym, mut a: Id, mut b: Id) -> Id {
        let eq = cc == s::E || cc == s::NE;
        if eq {
            // setcc al; cmp eax, 0 is the condition itself
            let (mut x, k) = if self.is_c(a) { (b, a) } else { (a, b) };
            while self.is_op(x, s::ZEXT) {
                match self.arg(x, 1) {
                    Some(y) => x = y,
                    None => break,
                }
            }
            if let (Some(k @ (0 | 1)), true) = (self.as_c(k), self.is_op(x, s::BOOL)) {
                if let Some(c) = self.arg(x, 0).filter(|c| matches!(self.node(*c), Node::Cond(..))) {
                    return if (cc == s::NE) == (k == 0) { c } else { self.negate(c) };
                }
            }
        }
        if eq && (self.is_c(a) || self.is_c(b)) {
            // equality is unchanged by adding a constant to both
            if self.is_c(b) {
                std::mem::swap(&mut a, &mut b);
            }
            let (k, ts) = self.lin(b);
            if k != 0 && !ts.is_empty() {
                a = self.c(self.as_c(a).unwrap_or(0).wrapping_sub(k));
                b = self.mk_sum(0, &ts);
            }
        }
        if matches!(cc, s::L | s::GE | s::G | s::LE) && self.width(a) < 32 && self.width(b) < 32 {
            cc = match cc {
                s::L => s::B,
                s::GE => s::AE,
                s::G => s::A,
                _ => s::BE,
            };
        }
        if let Some(sw) = cc_swap(cc) {
            if self.shape_cmp(a, b) == Ordering::Greater {
                std::mem::swap(&mut a, &mut b);
                cc = sw;
            }
        }
        if let (Some(k), false) = (self.as_c(a), self.is_c(b)) {
            if matches!(cc, s::AE | s::GE | s::BE | s::LE) {
                // k >= x is k + 1 > x, k <= x is k - 1 < x, away from the ends of every operand width
                let up = matches!(cc, s::AE | s::GE);
                let k = k.wrapping_add(up as u32);
                if !matches!(k, 0 | 0x80 | 0x100 | 0x8000 | 0x10000 | 0x8000_0000) {
                    a = self.c(if up { k } else { k - 1 });
                    cc = match cc {
                        s::AE => s::A,
                        s::GE => s::G,
                        s::BE => s::B,
                        _ => s::L,
                    };
                }
            }
            let k = self.as_c(a);
            if (cc, k) == (s::A, Some(1)) || (cc, k) == (s::B, Some(0)) {
                let zero = self.c(0); // unsigned x < 1 is x == 0
                return self.canon_cond(if cc == s::A { s::E } else { s::NE }, b, zero);
            }
        }
        self.raw_cond(cc, s::CMP, &[Arg::E(a), Arg::E(b)])
    }

    pub fn negate(&mut self, c: Id) -> Id {
        let Node::Cond(cc, kind, _) = self.node(c) else { return c };
        if let (s::CMP, Some(n), [Arg::E(a), Arg::E(b)]) = (kind, cc_neg(cc), self.args(c)) {
            let (a, b) = (*a, *b);
            return self.canon_cond(n, a, b);
        }
        let n = cc_neg(cc).unwrap_or_else(|| Sym::new(&format!("!{}", cc)));
        let a = self.args(c).to_vec();
        self.raw_cond(n, kind, &a)
    }

    // text ------------------------------------------------------------------------------------------------

    /// What json.dumps(e, separators=(",", ":")) prints.
    pub fn json(&self, e: Id) -> String {
        let mut o = String::new();
        self.write(e, &mut o, &JSON);
        o
    }

    /// What repr(e) prints.
    pub fn repr(&self, e: Id) -> String {
        let mut o = String::new();
        self.write(e, &mut o, &REPR);
        o
    }

    pub fn write_json(&self, e: Id, o: &mut String) {
        self.write(e, o, &JSON);
    }

    fn write(&self, e: Id, o: &mut String, y: &Style) {
        o.push(y.open);
        match self.node(e) {
            Node::C(k) => {
                (y.text)("c", o);
                o.push_str(y.sep);
                o.push_str(&k.to_string());
            }
            Node::K(t) => {
                (y.text)("k", o);
                o.push_str(y.sep);
                (y.text)(t.as_str(), o);
            }
            Node::A(k, key) => {
                (y.text)("a", o);
                o.push_str(y.sep);
                (y.text)(k.as_str(), o);
                o.push_str(y.sep);
                write_key(key, o, y);
            }
            Node::Ld(b, a) => {
                (y.text)("ld", o);
                o.push_str(y.sep);
                o.push_str(&b.to_string());
                o.push_str(y.sep);
                self.write(a, o, y);
            }
            Node::Sum(c, _) => {
                (y.text)("sum", o);
                o.push_str(y.sep);
                o.push_str(&c.to_string());
                o.push_str(y.sep);
                o.push(y.open);
                let t = self.terms(e);
                for (n, (k, x)) in t.iter().enumerate() {
                    if n > 0 {
                        o.push_str(y.sep);
                    }
                    o.push(y.open);
                    o.push_str(&k.to_string());
                    o.push_str(y.sep);
                    self.write(*x, o, y);
                    o.push(y.close);
                }
                if t.len() == 1 {
                    o.push_str(y.single);
                }
                o.push(y.close);
            }
            Node::Op(name, _) => {
                (y.text)("op", o);
                o.push_str(y.sep);
                (y.text)(name.as_str(), o);
                self.write_args(e, o, y);
            }
            Node::Cond(cc, kind, _) => {
                (y.text)("cond", o);
                o.push_str(y.sep);
                (y.text)(cc.as_str(), o);
                o.push_str(y.sep);
                (y.text)(kind.as_str(), o);
                self.write_args(e, o, y);
            }
        }
        o.push(y.close);
    }

    fn write_args(&self, e: Id, o: &mut String, y: &Style) {
        for a in self.args(e) {
            o.push_str(y.sep);
            match a {
                Arg::E(x) => self.write(*x, o, y),
                Arg::I(i) => o.push_str(&i.to_string()),
                Arg::S(t) => (y.text)(t.as_str(), o),
            }
        }
    }
}

struct Style {
    open: char,
    close: char,
    sep: &'static str,
    single: &'static str,
    none: &'static str,
    text: fn(&str, &mut String),
}

static JSON: Style = Style { open: '[', close: ']', sep: ",", single: "", none: "null", text: json_text };
static REPR: Style = Style { open: '(', close: ')', sep: ", ", single: ",", none: "None", text: repr_text };

fn write_key(k: Key, o: &mut String, y: &Style) {
    let pair = |a: u32, o: &mut String, f: &dyn Fn(&mut String)| {
        o.push(y.open);
        o.push_str(&a.to_string());
        o.push_str(y.sep);
        f(o);
        o.push(y.close);
    };
    let place = |t: &str, i: i64, o: &mut String| {
        o.push(y.open);
        (y.text)(t, o);
        o.push_str(y.sep);
        o.push_str(&i.to_string());
        o.push(y.close);
    };
    match k {
        Key::None => o.push_str(y.none),
        Key::Int(i) => o.push_str(&i.to_string()),
        Key::Str(t) => (y.text)(t.as_str(), o),
        Key::Slot(i) => place("s", i, o),
        Key::AtInt(a, i) => pair(a, o, &|o| o.push_str(&i.to_string())),
        Key::AtStr(a, t) => pair(a, o, &|o| (y.text)(t.as_str(), o)),
        Key::AtSlot(a, i) => pair(a, o, &|o| place("s", i, o)),
        Key::AtSt(a, i) => pair(a, o, &|o| place("st", i as i64, o)),
    }
}

/// A string as json.dumps writes it (ASCII only).
pub fn json_text(t: &str, o: &mut String) {
    o.push('"');
    for c in t.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            '\u{8}' => o.push_str("\\b"),
            '\u{c}' => o.push_str("\\f"),
            ' '..='~' => o.push(c),
            _ => {
                let mut u = [0u16; 2];
                for x in c.encode_utf16(&mut u) {
                    o.push_str(&format!("\\u{:04x}", x));
                }
            }
        }
    }
    o.push('"');
}

/// A string as repr() writes it (Latin-1 text: what symbol and import names are).
pub fn repr_text(t: &str, o: &mut String) {
    let q = if t.contains('\'') && !t.contains('"') { '"' } else { '\'' };
    o.push(q);
    for c in t.chars() {
        match c {
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if c == q => {
                o.push('\\');
                o.push(c);
            }
            '\0'..='\x1f' | '\x7f'..='\u{a0}' | '\u{ad}' => o.push_str(&format!("\\x{:02x}", c as u32)),
            _ => o.push(c),
        }
    }
    o.push(q);
}

/// repr() of a float.
pub fn float_repr(x: f64) -> String {
    if x.is_nan() {
        return "nan".into();
    }
    if x.is_infinite() {
        return if x < 0.0 { "-inf" } else { "inf" }.into();
    }
    let mut t = format!("{:e}", x);
    // of the shortest texts that read back as x the nearest, and of two equally near ones the even one, as in Python
    let digits = t.bytes().take_while(|c| *c != b'e').filter(|c| c.is_ascii_digit()).count();
    let exact = format!("{:.*e}", digits - 1, x);
    if exact.parse() == Ok(x) {
        t = exact;
    }
    let (m, e) = t.split_once('e').unwrap_or((&t, "0"));
    let e: i32 = e.parse().unwrap_or(0);
    if (-4..16).contains(&e) || x == 0.0 {
        let (sign, m) = m.strip_prefix('-').map_or(("", m), |m| ("-", m));
        let d = m.replace('.', "");
        let point = e + 1; // digits before the point
        return if point <= 0 {
            format!("{}0.{}{}", sign, "0".repeat(-point as usize), d)
        } else if d.len() <= point as usize {
            format!("{}{}{}.0", sign, d, "0".repeat(point as usize - d.len()))
        } else {
            format!("{}{}.{}", sign, &d[..point as usize], &d[point as usize..])
        };
    }
    format!("{}e{}{:02}", m, if e < 0 { '-' } else { '+' }, e.abs())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reg(a: &mut Arena, n: &str) -> Id {
        a.atom(s::INIT, Key::Str(Sym::new(n)))
    }

    #[test]
    fn sums() {
        let mut a = Arena::new();
        let (x, y) = (reg(&mut a, "eax"), reg(&mut a, "ecx"));
        let xy = a.add(x, y);
        let x2 = a.scale(x, 2);
        let t = a.add(xy, x);
        assert_eq!(a.json(t), r#"["sum",0,[[1,["a","init","ecx"]],[2,["a","init","eax"]]]]"#);
        let ny = a.neg(y);
        assert_eq!(a.add(t, ny), x2);
        let d = a.neg(x);
        let z = a.add(x, d);
        assert_eq!(a.as_c(z), Some(0));
        assert_eq!(a.repr(x2), "('sum', 0, ((2, ('a', 'init', 'eax')),))");
    }

    #[test]
    fn equal_shapes_keep_their_order() {
        let mut a = Arena::new();
        let (x, y) = (reg(&mut a, "eax"), reg(&mut a, "ecx"));
        assert_eq!(a.shape_cmp(x, y), Ordering::Equal);
        let (p, q) = (a.op2(s::AND, x, y), a.op2(s::AND, y, x));
        assert_ne!(p, q);
        assert_eq!(a.arg(p, 0), Some(x));
        assert_eq!(a.arg(q, 0), Some(y));
    }

    #[test]
    fn masks_and_widths() {
        let mut a = Arena::new();
        let x = reg(&mut a, "eax");
        let (t, m) = (a.opw(s::TRUNC, 8, x), a.c(0xff));
        let z = a.opw(s::ZEXT, 8, t);
        assert_eq!(z, t); // the bits above are already 0
        assert_eq!(a.op2(s::AND, t, m), a.op2(s::AND, x, m)); // (the mask form, not the truncation)
        let p = reg(&mut a, "ecx");
        let ld = a.ld(32, p);
        let k = a.c(4);
        let e = a.op2(s::AND, ld, k); // the low bits of a wide load are the narrow load
        assert_eq!(a.json(e), r#"["op","and",["c",4],["ld",8,["a","init","ecx"]]]"#);
        let minus = a.c(0xff);
        let se = a.opw(s::SEXT, 8, minus);
        assert_eq!(a.as_c(se), Some(M32));
        let x31 = a.c(31);
        let cl = a.op2(s::AND, p, x31);
        let (s1, s2) = (a.op2(s::SHR, x, cl), a.op2(s::SHR, x, p));
        assert_eq!(s1, s2);
    }

    #[test]
    fn bit_field_store() {
        let mut a = Arena::new();
        let (x, v, m) = (reg(&mut a, "eax"), reg(&mut a, "ecx"), a.c(0xf0));
        let d = a.op2(s::XOR, x, v);
        let d = a.op2(s::AND, d, m);
        let got = a.op2(s::XOR, x, d);
        let nm = a.c(!0xf0);
        let (l, r) = (a.op2(s::AND, x, nm), a.op2(s::AND, v, m));
        assert_eq!(got, a.op2(s::OR, l, r));
    }

    #[test]
    fn conditions() {
        let mut a = Arena::new();
        let (x, y, zero) = (reg(&mut a, "eax"), reg(&mut a, "ecx"), a.c(0));
        let k = a.c(M32 - 4); // eax - 5 == 0 is eax == 5
        let d = a.add(x, k);
        let (c, five) = (a.canon_cond(s::E, d, zero), a.c(5));
        assert_eq!(c, a.canon_cond(s::E, five, x));
        let lt = a.canon_cond(s::L, x, y);
        let b = a.op1(s::BOOL, lt);
        assert_eq!(a.canon_cond(s::NE, b, zero), lt);
        let not = a.canon_cond(s::E, b, zero);
        assert_eq!(not, a.canon_cond(s::GE, x, y));
        assert_eq!(a.negate(not), lt);
        let one = a.c(1); // unsigned x < 1
        let ld = a.ld(32, x);
        let c = a.canon_cond(s::B, ld, one);
        assert_eq!(c, a.canon_cond(s::E, ld, zero));
        let c = a.canon_cond(s::B, x, one); // an atom sorts before a constant: left as it is, as in judge.py
        assert_ne!(c, a.canon_cond(s::E, x, zero));
        let four = a.c(4); // setne after test x, 4 is bit 2 of x
        let t = a.op2(s::AND, x, four);
        let ne = a.canon_cond(s::NE, t, zero);
        let b = a.op1(s::BOOL, ne);
        let two = a.c(2);
        let sh = a.op2(s::SHR, x, two);
        assert_eq!(b, a.op2(s::AND, sh, one));
    }

    #[test]
    fn floats() {
        for (x, t) in [(0.5, "0.5"), (1.0, "1.0"), (-0.0, "-0.0"), (1e16, "1e+16"), (1e15, "1000000000000000.0"), (1e-5, "1e-05"),
                       (0.0001, "0.0001"), (0.1f32 as f64, "0.10000000149011612"), (1.5e300, "1.5e+300"), (f64::NAN, "nan"),
                       (f64::NEG_INFINITY, "-inf"), (0.0, "0.0"), (-12.5, "-12.5"), (1200.0, "1200.0"), (0.7881546020507812, "0.7881546020507812"), (3.4028234663852886e38, "3.4028234663852886e+38")] {
            assert_eq!(float_repr(x), t);
        }
    }

    #[test]
    fn a_shared_base() {
        let mut a = Arena::new();
        let x = reg(&mut a, "eax");
        let x2 = a.scale(x, 2);
        let base = Arc::new(a);
        let mut w = Arena::over(base.clone());
        let y = reg(&mut w, "eax");
        assert_eq!(y, x);
        assert_eq!(w.scale(y, 2), x2);
        let z = w.scale(y, 3);
        assert!(z.0 as usize >= base.len());
        assert_eq!(w.terms(z), &[(3, x)]);
        w.reset();
        assert_eq!(w.len(), base.len());
        assert_eq!(w.scale(y, 5), z); // the number is free again
        std::thread::scope(|t| {
            for _ in 0..2 {
                t.spawn(|| assert_eq!(Arena::over(base.clone()).scale(x, 2), x2));
            }
        });
    }
}
