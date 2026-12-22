//! An analysed function: codeflow.Slim. Its expressions are `Id`s of the `Arena` it was made in or read into.
use crate::expr::{json_text, Arena, Arg, Id, Key, Node};
use crate::sym::Sym;
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

/// Where a value was put: codeflow's third element of `vals`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Place {
    None,
    /// a register ("eax", "xmm0"), or "st"
    Reg(Sym),
    /// ("s", offset)
    Slot(i64),
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Event {
    St { bits: u16, a: Id, v: Id, at: u32 },
    Call { target: Id, this: Id, args: Box<[Id]>, at: u32 },
    Rep { kind: Sym, count: Id, src: Id, dst: Id, at: u32 },
}

impl Event {
    pub fn at(&self) -> u32 {
        match self {
            Event::St { at, .. } | Event::Call { at, .. } | Event::Rep { at, .. } => *at,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Val {
    pub v: Id,
    pub at: u32,
    pub place: Place,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Term {
    /// ("cond", c, taken, other, at)
    Cond { c: Id, taken: Option<u32>, other: u32, at: u32 },
    Jmp(u32),
    Switch { x: Id, targets: Box<[u32]>, at: u32 },
    /// ("ret", eax, st0, at)
    Ret { v: Id, st: Option<Id>, at: u32 },
    End,
    /// only in a segment: jumps that lead back to block .0
    Loop(u32),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Arch {
    X86,
    X64,
}

impl Arch {
    pub fn name(self) -> &'static str {
        match self {
            Arch::X86 => "x86",
            Arch::X64 => "x64",
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Block {
    pub start: u32,
    pub events: Vec<Event>,
    pub vals: Vec<Val>,
    pub term: Term,
    pub preds: Vec<u32>,
    /// the address behind the last instruction, and the last instruction's
    pub stop: u32,
    pub last: u32,
}

/// The code from a block to the next branch, jumps followed.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Seg {
    pub events: Vec<Event>,
    pub vals: Vec<Val>,
    pub term: Term,
    pub chain: Vec<u32>,
}

#[derive(Clone, Debug)]
pub struct Slim {
    pub entry: u32,
    pub arch: Arch,
    pub size: u32,
    /// ("a", "big", n) names big[n]
    pub big: Vec<Id>,
    /// in the order of the Python dict (reverse postorder)
    pub blocks: Vec<Block>,
    pub balanced: bool,
    at: HashMap<u32, u32>,
    segs: RefCell<HashMap<u32, Rc<Seg>>>,
}

impl Term {
    /// Slim.succ
    pub fn succ(&self) -> Vec<Option<u32>> {
        match self {
            Term::Cond { taken, other, .. } => vec![*taken, Some(*other)],
            Term::Switch { targets, .. } => targets.iter().map(|t| Some(*t)).collect(),
            Term::Jmp(t) | Term::Loop(t) => vec![Some(*t)],
            Term::Ret { .. } | Term::End => vec![],
        }
    }
}

impl Slim {
    pub fn new(entry: u32, arch: Arch, size: u32, big: Vec<Id>, blocks: Vec<Block>, balanced: bool) -> Slim {
        let at = blocks.iter().enumerate().map(|(n, b)| (b.start, n as u32)).collect();
        Slim { entry, arch, size, big, blocks, balanced, at, segs: RefCell::default() }
    }

    pub fn block(&self, start: u32) -> Option<&Block> {
        self.at.get(&start).and_then(|n| self.blocks.get(*n as usize))
    }

    /// Slim.strip: keep what a candidate is matched with, no computed values.
    pub fn strip(&mut self) {
        for b in &mut self.blocks {
            b.vals = vec![];
        }
        self.segs.borrow_mut().clear();
    }

    /// Slim.seg (kept once made).
    pub fn seg(&self, b: u32) -> Rc<Seg> {
        if let Some(r) = self.segs.borrow().get(&b) {
            return r.clone();
        }
        let (mut events, mut vals, mut chain, mut x) = (vec![], vec![], vec![], b);
        let term = loop {
            let Some(blk) = self.block(x) else { break Term::End };
            if chain.contains(&x) {
                break Term::Loop(x);
            }
            chain.push(x);
            events.extend_from_slice(&blk.events);
            vals.extend_from_slice(&blk.vals);
            match blk.term {
                Term::Jmp(t) => x = t,
                ref t => break t.clone(),
            }
        };
        let r = Rc::new(Seg { events, vals, term, chain });
        self.segs.borrow_mut().insert(b, r.clone());
        r
    }

    /// {"entry", "arch", "size", "balanced", "big": [expression], "blocks": [[start, events, vals, term, preds, stop,
    /// last]]}, every tuple of the Python object a list: json.dumps with separators (",", ":").
    pub fn json(&self, ar: &Arena) -> String {
        let mut o = format!(
            "{{\"entry\":{},\"arch\":\"{}\",\"size\":{},\"balanced\":{},\"big\":[",
            self.entry,
            self.arch.name(),
            self.size,
            self.balanced
        );
        list(&mut o, &self.big, |o, e| ar.write_json(*e, o));
        o.push_str("],\"blocks\":[");
        list(&mut o, &self.blocks, |o, b| {
            o.push_str(&format!("[{},[", b.start));
            list(o, &b.events, |o, e| event_json(ar, e, o));
            o.push_str("],[");
            list(o, &b.vals, |o, v| {
                o.push('[');
                ar.write_json(v.v, o);
                o.push_str(&format!(",{},", v.at));
                match v.place {
                    Place::None => o.push_str("null"),
                    Place::Reg(r) => json_text(r.as_str(), o),
                    Place::Slot(f) => o.push_str(&format!("[\"s\",{}]", f)),
                }
                o.push(']');
            });
            o.push_str("],");
            term_json(ar, &b.term, o);
            o.push_str(",[");
            list(o, &b.preds, |o, p| o.push_str(&p.to_string()));
            o.push_str(&format!("],{},{}]", b.stop, b.last));
        });
        o.push_str("]}");
        o
    }

    /// Append the function to `out`: names, nodes and code, independent of any arena.
    pub fn write(&self, ar: &Arena, out: &mut Vec<u8>) {
        let mut w = Writer { ar, ids: HashMap::new(), names: vec![], name_of: HashMap::new(), nodes: vec![], n: 0 };
        let mut c = vec![];
        num(&mut c, self.entry as u64);
        num(&mut c, (self.arch == Arch::X64) as u64 | (self.balanced as u64) << 1);
        num(&mut c, self.size as u64);
        num(&mut c, self.big.len() as u64);
        for e in &self.big {
            let e = w.expr(*e);
            num(&mut c, e);
        }
        num(&mut c, self.blocks.len() as u64);
        for b in &self.blocks {
            for x in [b.start, b.stop, b.last] {
                num(&mut c, x as u64);
            }
            num(&mut c, b.preds.len() as u64);
            for p in &b.preds {
                num(&mut c, *p as u64);
            }
            num(&mut c, b.events.len() as u64);
            for e in &b.events {
                let (kind, first, ids): (u8, u64, Vec<Id>) = match e {
                    Event::St { bits, a, v, .. } => (0, *bits as u64, vec![*a, *v]),
                    Event::Call { target, this, args, .. } => {
                        (1, args.len() as u64, [*target, *this].iter().chain(args.iter()).copied().collect())
                    }
                    Event::Rep { kind, count, src, dst, .. } => (2, w.name(*kind), vec![*count, *src, *dst]),
                };
                c.push(kind);
                num(&mut c, first);
                num(&mut c, e.at() as u64);
                for x in ids {
                    let x = w.expr(x);
                    num(&mut c, x);
                }
            }
            num(&mut c, b.vals.len() as u64);
            for v in &b.vals {
                let x = w.expr(v.v);
                num(&mut c, x);
                num(&mut c, v.at as u64);
                match v.place {
                    Place::None => c.push(0),
                    Place::Reg(r) => {
                        c.push(1);
                        let r = w.name(r);
                        num(&mut c, r);
                    }
                    Place::Slot(f) => {
                        c.push(2);
                        num(&mut c, zig(f));
                    }
                }
            }
            match &b.term {
                Term::Cond { c: e, taken, other, at } => {
                    c.push(0);
                    let e = w.expr(*e);
                    num(&mut c, e);
                    num(&mut c, taken.map_or(0, |t| t as u64 + 1));
                    num(&mut c, *other as u64);
                    num(&mut c, *at as u64);
                }
                Term::Jmp(t) => {
                    c.push(1);
                    num(&mut c, *t as u64);
                }
                Term::Switch { x, targets, at } => {
                    c.push(2);
                    let x = w.expr(*x);
                    num(&mut c, x);
                    num(&mut c, *at as u64);
                    num(&mut c, targets.len() as u64);
                    for t in targets.iter() {
                        num(&mut c, *t as u64);
                    }
                }
                Term::Ret { v, st, at } => {
                    c.push(3);
                    let v = w.expr(*v);
                    num(&mut c, v);
                    let st = st.map_or(0, |e| w.expr(e) + 1);
                    num(&mut c, st);
                    num(&mut c, *at as u64);
                }
                Term::End => c.push(4),
                Term::Loop(t) => {
                    c.push(5);
                    num(&mut c, *t as u64);
                }
            }
        }
        num(out, w.names.len() as u64);
        for t in &w.names {
            let t = t.as_str().as_bytes();
            num(out, t.len() as u64);
            out.extend_from_slice(t);
        }
        num(out, w.n);
        out.extend_from_slice(&w.nodes);
        out.extend_from_slice(&c);
    }

    /// The function `write` wrote, its expressions interned in `ar`; the bytes used are taken off `data`. None when the
    /// bytes are not one.
    pub fn read(data: &mut &[u8], ar: &mut Arena) -> Option<Slim> {
        let mut names = vec![];
        for _ in 0..get(data)? {
            let n = get(data)? as usize;
            names.push(Sym::new(std::str::from_utf8(data.get(..n)?).ok()?));
            *data = data.get(n..)?;
        }
        let mut ids: Vec<Id> = vec![];
        for _ in 0..get(data)? {
            let e = read_node(data, ar, &names, &ids)?;
            ids.push(e);
        }
        let entry = get(data)? as u32;
        let fl = get(data)?;
        let size = get(data)? as u32;
        let mut big = vec![];
        for _ in 0..get(data)? {
            big.push(*ids.get(get(data)? as usize)?);
        }
        let mut blocks = vec![];
        for _ in 0..get(data)? {
            let (start, stop, last) = (get(data)? as u32, get(data)? as u32, get(data)? as u32);
            let mut preds = vec![];
            for _ in 0..get(data)? {
                preds.push(get(data)? as u32);
            }
            let mut events = vec![];
            for _ in 0..get(data)? {
                let kind = byte(data)?;
                let first = get(data)?;
                let at = get(data)? as u32;
                let mut e = || -> Option<Id> { ids.get(get(data)? as usize).copied() };
                events.push(match kind {
                    0 => Event::St { bits: first as u16, a: e()?, v: e()?, at },
                    1 => {
                        let (target, this) = (e()?, e()?);
                        let args = (0..first).map(|_| e()).collect::<Option<Box<[Id]>>>()?;
                        Event::Call { target, this, args, at }
                    }
                    2 => Event::Rep { kind: *names.get(first as usize)?, count: e()?, src: e()?, dst: e()?, at },
                    _ => return None,
                });
            }
            let mut vals = vec![];
            for _ in 0..get(data)? {
                let v = *ids.get(get(data)? as usize)?;
                let at = get(data)? as u32;
                let place = match byte(data)? {
                    0 => Place::None,
                    1 => Place::Reg(*names.get(get(data)? as usize)?),
                    2 => Place::Slot(zag(get(data)?)),
                    _ => return None,
                };
                vals.push(Val { v, at, place });
            }
            let term = match byte(data)? {
                0 => Term::Cond {
                    c: *ids.get(get(data)? as usize)?,
                    taken: get(data)?.checked_sub(1).map(|t| t as u32),
                    other: get(data)? as u32,
                    at: get(data)? as u32,
                },
                1 => Term::Jmp(get(data)? as u32),
                2 => {
                    let x = *ids.get(get(data)? as usize)?;
                    let at = get(data)? as u32;
                    let n = get(data)?;
                    let targets = (0..n).map(|_| get(data).map(|t| t as u32)).collect::<Option<Box<[u32]>>>()?;
                    Term::Switch { x, targets, at }
                }
                3 => {
                    let v = *ids.get(get(data)? as usize)?;
                    let st = match get(data)? {
                        0 => None,
                        n => Some(*ids.get(n as usize - 1)?),
                    };
                    Term::Ret { v, st, at: get(data)? as u32 }
                }
                4 => Term::End,
                5 => Term::Loop(get(data)? as u32),
                _ => return None,
            };
            blocks.push(Block { start, events, vals, term, preds, stop, last });
        }
        let arch = if fl & 1 == 1 { Arch::X64 } else { Arch::X86 };
        Some(Slim::new(entry, arch, size, big, blocks, fl & 2 == 2))
    }
}

fn list<T>(o: &mut String, xs: &[T], mut f: impl FnMut(&mut String, &T)) {
    for (n, x) in xs.iter().enumerate() {
        if n > 0 {
            o.push(',');
        }
        f(o, x);
    }
}

pub fn event_json(ar: &Arena, e: &Event, o: &mut String) {
    match e {
        Event::St { bits, a, v, at } => {
            o.push_str(&format!("[\"st\",{},", bits));
            ar.write_json(*a, o);
            o.push(',');
            ar.write_json(*v, o);
            o.push_str(&format!(",{}]", at));
        }
        Event::Call { target, this, args, at } => {
            o.push_str("[\"call\",");
            ar.write_json(*target, o);
            o.push(',');
            ar.write_json(*this, o);
            o.push_str(",[");
            list(o, args, |o, a| ar.write_json(*a, o));
            o.push_str(&format!("],{}]", at));
        }
        Event::Rep { kind, count, src, dst, at } => {
            o.push_str("[\"rep\",");
            json_text(kind.as_str(), o);
            for e in [count, src, dst] {
                o.push(',');
                ar.write_json(*e, o);
            }
            o.push_str(&format!(",{}]", at));
        }
    }
}

pub fn term_json(ar: &Arena, t: &Term, o: &mut String) {
    match t {
        Term::Cond { c, taken, other, at } => {
            o.push_str("[\"cond\",");
            ar.write_json(*c, o);
            o.push_str(&format!(",{},{},{}]", taken.map_or("null".into(), |t| t.to_string()), other, at));
        }
        Term::Jmp(t) => o.push_str(&format!("[\"jmp\",{}]", t)),
        Term::Switch { x, targets, at } => {
            o.push_str("[\"switch\",");
            ar.write_json(*x, o);
            o.push_str(",[");
            list(o, targets, |o, t| o.push_str(&t.to_string()));
            o.push_str(&format!("],{}]", at));
        }
        Term::Ret { v, st, at } => {
            o.push_str("[\"ret\",");
            ar.write_json(*v, o);
            o.push(',');
            match st {
                Some(e) => ar.write_json(*e, o),
                None => o.push_str("null"),
            }
            o.push_str(&format!(",{}]", at));
        }
        Term::End => o.push_str("[\"end\"]"),
        Term::Loop(t) => o.push_str(&format!("[\"loop\",{}]", t)),
    }
}

// bytes ---------------------------------------------------------------------------------------------------------

pub(crate) fn num(o: &mut Vec<u8>, mut x: u64) {
    while x >= 128 {
        o.push(x as u8 | 128);
        x >>= 7;
    }
    o.push(x as u8);
}

pub(crate) fn zig(x: i64) -> u64 {
    (x << 1 ^ x >> 63) as u64
}

pub(crate) fn zag(x: u64) -> i64 {
    (x >> 1) as i64 ^ -((x & 1) as i64)
}

pub(crate) fn byte(d: &mut &[u8]) -> Option<u8> {
    let (b, rest) = d.split_first()?;
    *d = rest;
    Some(*b)
}

pub(crate) fn get(d: &mut &[u8]) -> Option<u64> {
    let (mut x, mut sh) = (0u64, 0);
    loop {
        let b = byte(d)?;
        x |= ((b & 127) as u64).checked_shl(sh)?;
        if b < 128 {
            return Some(x);
        }
        sh += 7;
    }
}

struct Writer<'a> {
    ar: &'a Arena,
    ids: HashMap<Id, u64>,
    names: Vec<Sym>,
    name_of: HashMap<Sym, u64>,
    nodes: Vec<u8>,
    n: u64,
}

impl Writer<'_> {
    fn name(&mut self, t: Sym) -> u64 {
        let names = &mut self.names;
        *self.name_of.entry(t).or_insert_with(|| {
            names.push(t);
            names.len() as u64 - 1
        })
    }

    fn expr(&mut self, e: Id) -> u64 {
        if let Some(n) = self.ids.get(&e) {
            return *n;
        }
        let ar = self.ar;
        let mut b = vec![];
        let args = |w: &mut Self, b: &mut Vec<u8>| {
            num(b, ar.args(e).len() as u64);
            for a in ar.args(e) {
                match a {
                    Arg::E(x) => {
                        let x = w.expr(*x);
                        num(b, x << 2);
                    }
                    Arg::I(i) => num(b, zig(*i) << 2 | 1),
                    Arg::S(t) => {
                        let t = w.name(*t);
                        num(b, t << 2 | 2);
                    }
                }
            }
        };
        match ar.node(e) {
            Node::C(k) => {
                b.push(0);
                num(&mut b, k as u64);
            }
            Node::K(t) => {
                b.push(1);
                num(&mut b, self.name(t));
            }
            Node::Sum(c, _) => {
                b.push(2);
                num(&mut b, c as u64);
                num(&mut b, ar.terms(e).len() as u64);
                for (k, t) in ar.terms(e) {
                    num(&mut b, *k as u64);
                    let t = self.expr(*t);
                    num(&mut b, t);
                }
            }
            Node::Ld(bits, a) => {
                b.push(3);
                num(&mut b, bits as u64);
                let a = self.expr(a);
                num(&mut b, a);
            }
            Node::Op(name, _) => {
                b.push(4);
                num(&mut b, self.name(name));
                args(self, &mut b);
            }
            Node::Cond(cc, kind, _) => {
                b.push(5);
                num(&mut b, self.name(cc));
                num(&mut b, self.name(kind));
                args(self, &mut b);
            }
            Node::A(kind, key) => {
                let (t, x, y) = match key {
                    Key::None => (6, None, None),
                    Key::Int(i) => (7, None, Some(zig(i))),
                    Key::Str(t) => (8, None, Some(self.name(t))),
                    Key::Slot(i) => (9, None, Some(zig(i))),
                    Key::AtInt(a, i) => (10, Some(a), Some(zig(i))),
                    Key::AtStr(a, t) => (11, Some(a), Some(self.name(t))),
                    Key::AtSlot(a, i) => (12, Some(a), Some(zig(i))),
                    Key::AtSt(a, i) => (13, Some(a), Some(i as u64)),
                };
                b.push(t);
                num(&mut b, self.name(kind));
                for x in [x.map(|x| x as u64), y].into_iter().flatten() {
                    num(&mut b, x);
                }
            }
        }
        self.nodes.extend_from_slice(&b);
        self.n += 1;
        self.ids.insert(e, self.n - 1);
        self.n - 1
    }
}

fn read_node(d: &mut &[u8], ar: &mut Arena, names: &[Sym], ids: &[Id]) -> Option<Id> {
    let kind = byte(d)?;
    let name = |n: u64| names.get(n as usize).copied();
    let id = |n: u64| ids.get(n as usize).copied();
    let args = |d: &mut &[u8]| -> Option<Vec<Arg>> {
        (0..get(d)?)
            .map(|_| {
                let x = get(d)?;
                Some(match x & 3 {
                    0 => Arg::E(id(x >> 2)?),
                    1 => Arg::I(zag(x >> 2)),
                    _ => Arg::S(name(x >> 2)?),
                })
            })
            .collect()
    };
    Some(match kind {
        0 => ar.c(get(d)? as u32),
        1 => ar.k(name(get(d)?)?),
        2 => {
            let c = get(d)? as u32;
            let n = get(d)?;
            let t = (0..n).map(|_| Some((get(d)? as u32, id(get(d)?)?))).collect::<Option<Vec<_>>>()?;
            ar.raw_sum(c, &t)
        }
        3 => {
            let bits = get(d)? as u16;
            let a = id(get(d)?)?;
            ar.ld(bits, a)
        }
        4 => {
            let n = name(get(d)?)?;
            let a = args(d)?;
            ar.raw_op(n, &a)
        }
        5 => {
            let (cc, k) = (name(get(d)?)?, name(get(d)?)?);
            let a = args(d)?;
            ar.raw_cond(cc, k, &a)
        }
        6..=13 => {
            let k = name(get(d)?)?;
            let key = match kind {
                6 => Key::None,
                7 => Key::Int(zag(get(d)?)),
                8 => Key::Str(name(get(d)?)?),
                9 => Key::Slot(zag(get(d)?)),
                10 => Key::AtInt(get(d)? as u32, zag(get(d)?)),
                11 => Key::AtStr(get(d)? as u32, name(get(d)?)?),
                12 => Key::AtSlot(get(d)? as u32, zag(get(d)?)),
                _ => Key::AtSt(get(d)? as u32, get(d)? as u32),
            };
            ar.atom(k, key)
        }
        _ => return None,
    })
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::sym::s;

    fn sample(a: &mut Arena) -> Slim {
        let esp = a.esp0();
        let slot = a.add_c(esp, 4);
        let atoms = [Key::None, Key::Int(-3), Key::Slot(-8), Key::AtInt(7, -1), Key::AtStr(9, s::EAX), Key::AtSlot(9, 12), Key::AtSt(1, 2)]
            .map(|k| a.atom(s::PHI, k));
        let m = a.op(s::MERGE, &[Arg::I(8), Arg::S(s::HI), atoms[0].into(), atoms[1].into()]);
        let f = a.k(Sym::new("0.25"));
        let c = a.canon_cond(s::L, m, slot);
        let sym = a.atom(s::SYM, Key::Str(Sym::new("?f@@YAXXZ")));
        let ld = a.ld(16, sym);
        let b0 = Block {
            start: 0x401000,
            events: vec![
                Event::St { bits: 32, a: ld, v: m, at: 0x401000 },
                Event::Call { target: sym, this: esp, args: atoms.to_vec().into(), at: 0x401004 },
                Event::Rep { kind: Sym::new("rep movsd"), count: f, src: ld, dst: slot, at: 0x401009 },
            ],
            vals: vec![Val { v: m, at: 1, place: Place::None }, Val { v: ld, at: 2, place: Place::Slot(-4) },
                       Val { v: ld, at: 2, place: Place::Reg(s::ECX) }],
            term: Term::Cond { c, taken: Some(0), other: 0x401020, at: 0x401010 },
            preds: vec![0x401020],
            stop: 0x401012,
            last: 0x401010,
        };
        let b = |start, term| Block { start, events: b0.events[..1].to_vec(), vals: vec![], term, preds: vec![], stop: start + 1, last: start };
        let blocks = vec![
            b(1, Term::Jmp(2)),
            b(2, Term::Jmp(1)),
            b(3, Term::Jmp(4)),
            b(4, Term::Switch { x: m, targets: [1, 2, 1].into(), at: 5 }),
            b(5, Term::Ret { v: m, st: Some(f), at: 6 }),
            b(6, Term::Ret { v: m, st: None, at: 6 }),
            b(7, Term::Jmp(99)),
            b(8, Term::End),
            b0.clone(),
        ];
        Slim::new(0x401000, Arch::X64, 77, vec![m, ld], blocks, true)
    }

    #[test]
    fn bytes_and_back() {
        let mut a = Arena::new();
        let f = sample(&mut a);
        let mut out = vec![];
        f.write(&a, &mut out);
        out.push(42);
        let mut b = Arena::new();
        b.c(5); // other ids
        let mut d = &out[..];
        let g = Slim::read(&mut d, &mut b).expect("reads back");
        assert_eq!(d, [42]);
        assert_eq!(f.json(&a), g.json(&b));
        for n in 0..out.len() - 1 {
            assert!(Slim::read(&mut &out[..n], &mut Arena::new()).is_none());
        }
    }

    #[test]
    fn segments() {
        let mut a = Arena::new();
        let f = sample(&mut a);
        let s = f.seg(1);
        assert_eq!((s.term.clone(), s.chain.clone(), s.events.len()), (Term::Loop(1), vec![1, 2], 2));
        assert_eq!(f.seg(3).term.succ(), [Some(1), Some(2), Some(1)]);
        assert_eq!(f.seg(7).term, Term::End);
    }
}
