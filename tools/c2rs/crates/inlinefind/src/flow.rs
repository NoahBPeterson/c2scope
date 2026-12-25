//! One function's machine code as values: tools/codeflow.py's `analyse`. Every compare, store, call and result is an
//! expression over the function's inputs, whatever register or frame slot holds it (docs/c2/inlinefind.md section 2).
//! The names follow the Python: a change there has to be made here (tests/inlinefind_rs_diff.py fails otherwise).
use crate::code::{Ins, Insns, Mem, Op};
use crate::expr::{cc_alias, cc_swap, float_repr, Arena, Arg, Id, Key, Node, M32};
use crate::image::Img;
use crate::slim::{Arch, Block, Event, Place, Slim, Term, Val};
use crate::sym::{s, Sym};
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};

/// A larger expression gets a name of its own ("big"): sizes stay bounded.
pub const MAXSIZE: usize = 48;
/// The most instructions of a function that is analysed.
pub const LIMIT: usize = 60000;

/// What a call goes to, to look up how many bytes it pops.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Callee {
    Va(u32),
    Name(Sym),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Flags {
    Cmp(Id, Id),
    Test(Id, Id),
    Res(Id),
    Neg(Id),
    Fcmp(Id, Id),
}

/// The machine at one place of a block; the function keeps each block's last one.
#[derive(Clone, Debug)]
pub struct State {
    /// the registers read or written in the block (esp apart)
    pub regs: Vec<(Sym, Id)>,
    /// the frame slots written in the block, by their offset from esp at entry
    pub slots: HashMap<i64, Id>,
    pub esp: Id,
    kills: Vec<(i64, i64, u32)>,
    fst: Vec<Id>,
    flags: Option<Flags>,
    fsw: Option<(Id, Id)>,
    last: Option<u32>,
    pushed: Vec<(Option<i64>, bool)>,
}

impl State {
    fn reg(&self, r: Sym) -> Option<Id> {
        self.regs.iter().find(|x| x.0 == r).map(|x| x.1)
    }
    fn set(&mut self, r: Sym, v: Id) {
        match self.regs.iter_mut().find(|x| x.0 == r) {
            Some(x) => x.1 = v,
            None => self.regs.push((r, v)),
        }
    }
    /// What the block itself says about a place: codeflow's look at slots, kills and registers.
    fn local(&self, ar: &mut Arena, p: Place) -> Option<Id> {
        match p {
            Place::Slot(f) => self.slots.get(&f).copied().or_else(|| {
                let k = self.kills.iter().rev().find(|k| k.0 <= f && f < k.1)?;
                Some(ar.atom(s::MEM, Key::AtInt(k.2, f)))
            }),
            Place::Reg(r) => self.reg(r),
            Place::None => None,
        }
    }
}

/// The analysis of one function, with what is needed to ask for the value of any place at any block's end.
pub struct Func {
    pub entry: u32,
    pub arch: Arch,
    /// ("a", "big", n) names big[n]
    pub big: Vec<Id>,
    /// in reverse postorder
    pub blocks: Vec<Block>,
    pub balanced: bool,
    pos: HashMap<u32, usize>,
    /// per block (by its place in `blocks`): the instructions, the blocks before it, whether it is a loop head
    insns: Vec<Box<[u32]>>,
    preds: Vec<Vec<usize>>,
    heads: Vec<bool>,
    ends: Vec<Option<State>>,
    entries: HashMap<(usize, Place), Id>,
    same: HashSet<(usize, Place)>,
    phis: Vec<(usize, Place)>,
}

fn phi_key(start: u32, p: Place) -> Key {
    match p {
        Place::Reg(r) => Key::AtStr(start, r),
        Place::Slot(f) => Key::AtSlot(start, f),
        Place::None => Key::Int(start as i64),
    }
}

/// The entry-relative offset of a frame address, or None.
pub fn frame(ar: &Arena, a: Id) -> Option<i64> {
    match ar.node(a) {
        Node::Sum(c, _) => match ar.terms(a) {
            [(1, t)] if ar.is_esp0(*t) => Some(c as i32 as i64),
            _ => None,
        },
        _ if ar.is_esp0(a) => Some(0),
        _ => None,
    }
}

impl Func {
    fn start(&self, b: usize) -> u32 {
        self.blocks[b].start
    }

    /// The value of a place at the end of the block that starts at `block`; None for an address no block starts at.
    pub fn end_value(&mut self, ar: &mut Arena, block: u32, p: Place) -> Option<Id> {
        let b = *self.pos.get(&block)?;
        self.end_at(ar, b, p)
    }

    /// The value of a place at the start of a block.
    pub fn entry_value(&mut self, ar: &mut Arena, block: u32, p: Place) -> Option<Id> {
        let b = *self.pos.get(&block)?;
        Some(self.entry_at(ar, b, p))
    }

    /// The state at the end of a block: esp, the slots written.
    pub fn end(&self, block: u32) -> Option<&State> {
        self.ends.get(*self.pos.get(&block)?)?.as_ref()
    }

    /// The addresses of a block's instructions, in order.
    pub fn insns_of(&self, block: u32) -> &[u32] {
        self.pos.get(&block).map_or(&[], |b| &self.insns[*b])
    }

    pub fn slim(&self, size: u32) -> Slim {
        Slim::new(self.entry, self.arch, size, self.big.clone(), self.blocks.clone(), self.balanced)
    }

    fn end_at(&mut self, ar: &mut Arena, b: usize, p: Place) -> Option<Id> {
        match self.ends[b].as_ref()?.local(ar, p) {
            None => Some(self.entry_at(ar, b, p)),
            v => v,
        }
    }

    fn entry_at(&mut self, ar: &mut Arena, b: usize, p: Place) -> Id {
        let k = (b, p);
        if let Some(v) = self.entries.get(&k) {
            return *v;
        }
        let start = self.start(b);
        let v = if start == self.entry && self.preds[b].is_empty() {
            let key = match p {
                Place::Reg(r) => Key::Str(r),
                Place::Slot(f) => Key::Slot(f),
                Place::None => Key::None,
            };
            ar.atom(s::INIT, key)
        } else if self.heads[b] && (!self.same.contains(&k) || start == self.entry) {
            self.phis.push(k);
            ar.atom(s::PHI, phi_key(start, p))
        } else {
            let ps: Vec<usize> =
                self.preds[b].iter().copied().filter(|q| self.ends[*q].is_some() && (!self.heads[b] || *q < b)).collect();
            if let [q] = ps[..] {
                self.end_at(ar, q, p).unwrap_or_else(|| ar.atom(s::PHI, phi_key(start, p)))
            } else {
                let phi = ar.atom(s::PHI, phi_key(start, p));
                self.entries.insert(k, phi);
                let vs: Vec<Option<Id>> = ps.iter().map(|q| self.end_at(ar, *q, p)).collect();
                match vs.first() {
                    Some(Some(v)) if vs.iter().all(|x| *x == Some(*v)) => *v,
                    _ => phi,
                }
            }
        };
        self.entries.insert(k, v);
        v
    }
}

/// A rayon pool of n threads (0: one per core) whose stacks hold the recursion over long chains of blocks.
pub fn pool(n: usize) -> Result<rayon::ThreadPool, String> {
    rayon::ThreadPoolBuilder::new().num_threads(n).stack_size(512 << 20).build().map_err(|e| e.to_string())
}

/// codeflow.analyse. `pops`: how many bytes a callee pops, None when unknown; `data`: an object's constants
/// (Obj.data). None when `entry` is no instruction or the function has more than LIMIT.
pub fn analyse(
    ar: &mut Arena,
    ins: &Insns,
    entry: u32,
    arch: Arch,
    img: Option<&Img>,
    pops: &dyn Fn(Callee) -> Option<i64>,
    data: &HashMap<Sym, Vec<u8>>,
) -> Option<Func> {
    if ins.find(entry).is_none() || ins.len() > LIMIT {
        return None;
    }
    let (code, next, f) = cfg(ar, ins, entry, arch);
    let esp0 = ar.esp0();
    let word = if arch == Arch::X64 { 8 } else { 4 };
    let mut a = Analysis {
        ar, ins, arch, img, pops, data, word, esp0, f, code, next,
        bigs: HashMap::new(),
        rets: vec![],
        s: State::new(esp0),
        b: 0,
        at: 0,
        events: vec![],
        vals: vec![],
    };
    a.run();
    Some(a.f)
}

fn is_jcc(mn: &str) -> bool {
    mn.len() > 1 && mn.starts_with('j') && !mn.starts_with("jmp") && mn[1..].bytes().all(|c| c.is_ascii_lowercase())
}

/// The constant target of a branch.
fn branch_to(ar: &Arena, i: &Ins) -> Option<u32> {
    match i.ops.first() {
        Some(Op::I(Some(t))) => ar.as_c(*t),
        _ => None,
    }
}

/// Where control goes from an instruction; None: on to the next one.
fn targets(ar: &Arena, ins: &Insns, i: &Ins) -> Option<Vec<u32>> {
    let (mn, to) = (i.mn.as_str(), branch_to(ar, i));
    if is_jcc(mn) || mn.starts_with("loop") {
        return Some(to.into_iter().chain([i.end()]).collect());
    }
    match (i.mn, &i.table) {
        (s::SPLICE | s::UNSPLICE, _) => Some(to.into_iter().collect()),
        (s::JMP, Some(t)) if !t.is_empty() => Some(t.to_vec()),
        (s::JMP, _) => Some(to.into_iter().filter(|t| ins.find(*t).is_some()).collect()),
        _ if mn.starts_with("ret") || matches!(mn, "int3" | "hlt" | "ud2" | "jmpout") => Some(vec![]),
        _ => None,
    }
}

type Code = Vec<std::ops::Range<usize>>;

/// The blocks reached from the entry in reverse postorder: their instructions, the block each falls through to, and the
/// Func with its blocks still empty.
fn cfg(ar: &Arena, ins: &Insns, entry: u32, arch: Arch) -> (Code, Vec<Option<u32>>, Func) {
    let all = ins.all();
    let (mut seen, mut starts) = (vec![false; all.len()], vec![false; all.len()]);
    let mut succ: HashMap<usize, Vec<u32>> = HashMap::new();
    let mut todo: Vec<usize> = ins.find(entry).into_iter().collect();
    todo.iter().for_each(|n| starts[*n] = true);
    while let Some(mut n) = todo.pop() {
        while !seen[n] {
            seen[n] = true;
            if let Some(t) = targets(ar, ins, &all[n]) {
                for x in t.iter().filter_map(|x| ins.find(*x)) {
                    starts[x] = true;
                    todo.push(x);
                }
                succ.insert(n, t);
                break;
            }
            match all.get(n + 1) {
                Some(i) if i.addr == all[n].end() => n += 1,
                _ => break,
            }
        }
    }
    // the blocks in the order of their addresses
    let mut code: Code = vec![];
    let mut open = false;
    for n in (0..all.len()).filter(|n| seen[*n]) {
        match code.last_mut() {
            Some(c) if open && !starts[n] => c.end = n + 1,
            _ => code.push(n..n + 1),
        }
        open = !succ.contains_key(&n) && all.get(n + 1).is_some_and(|i| seen[n + 1] && i.addr == all[n].end());
    }
    let by_start: HashMap<u32, usize> = code.iter().enumerate().map(|(b, c)| (all[c.start].addr, b)).collect();
    let next: Vec<Vec<usize>> = code
        .iter()
        .map(|c| {
            let last = c.end - 1;
            let mut out = vec![];
            for x in succ.get(&last).cloned().unwrap_or_else(|| vec![all[last].end()]) {
                if let Some(x) = by_start.get(&x).filter(|x| !out.contains(*x)) {
                    out.push(*x);
                }
            }
            out
        })
        .collect();
    let first = by_start.get(&entry).copied().unwrap_or(0);
    let (mut order, mut met, mut stack) = (vec![], vec![false; code.len()], vec![(first, 0)]);
    met[first] = true;
    while let Some(top) = stack.last_mut() {
        let b = top.0;
        match next[b].get(top.1) {
            Some(x) => {
                top.1 += 1;
                if !met[*x] {
                    met[*x] = true;
                    stack.push((*x, 0));
                }
            }
            None => {
                order.push(b);
                stack.pop();
            }
        }
    }
    order.reverse();
    let mut place = vec![usize::MAX; code.len()];
    for (k, b) in order.iter().enumerate() {
        place[*b] = k;
    }
    let mut preds = vec![vec![]; order.len()];
    for (b, ss) in next.iter().enumerate().filter(|(b, _)| met[*b]) {
        for x in ss {
            preds[place[*x]].push(place[b]);
        }
    }
    let start = |b: usize| all[code[order[b]].start].addr;
    let blocks: Vec<Block> = (0..order.len())
        .map(|k| {
            let last = &all[code[order[k]].end - 1];
            Block {
                start: start(k),
                events: vec![],
                vals: vec![],
                term: Term::End,
                preds: preds[k].iter().map(|p| start(*p)).collect(),
                stop: last.end(),
                last: last.addr,
            }
        })
        .collect();
    let f = Func {
        entry,
        arch,
        big: vec![],
        pos: blocks.iter().enumerate().map(|(k, b)| (b.start, k)).collect(),
        blocks,
        balanced: true,
        insns: order.iter().map(|b| all[code[*b].clone()].iter().map(|i| i.addr).collect()).collect(),
        heads: preds.iter().enumerate().map(|(k, ps)| ps.iter().any(|p| *p >= k)).collect(),
        ends: vec![None; order.len()],
        preds,
        entries: HashMap::new(),
        same: HashSet::new(),
        phis: vec![],
    };
    let fall = order.iter().map(|b| next[*b].first().map(|x| all[code[*x].start].addr)).collect();
    (order.iter().map(|b| code[*b].clone()).collect(), fall, f)
}

struct Analysis<'a> {
    ar: &'a mut Arena,
    ins: &'a Insns,
    arch: Arch,
    img: Option<&'a Img>,
    pops: &'a dyn Fn(Callee) -> Option<i64>,
    data: &'a HashMap<Sym, Vec<u8>>,
    word: u32,
    esp0: Id,
    f: Func,
    code: Code,
    next: Vec<Option<u32>>,
    bigs: HashMap<Id, Id>,
    /// esp at each return, relative to the entry
    rets: Vec<Option<i64>>,
    s: State,
    b: usize,
    at: u32,
    events: Vec<Event>,
    vals: Vec<Val>,
}

fn saved(arch: Arch, r: Sym) -> bool {
    match r {
        s::EBX | s::ESI | s::EDI | s::EBP => true,
        s::R12 | s::R13 | s::R14 | s::R15 => arch == Arch::X64,
        _ => false,
    }
}

const XMM: [Sym; 8] = [s::XMM0, s::XMM1, s::XMM2, s::XMM3, s::XMM4, s::XMM5, s::XMM6, s::XMM7];

/// Is a value one that the block's list of computed values names?
fn computed(ar: &Arena, v: Id) -> bool {
    matches!(ar.node(v), Node::Op(..) | Node::Ld(..))
}

impl Analysis<'_> {
    fn get(&mut self, p: Place) -> Id {
        if let Some(v) = self.s.local(self.ar, p) {
            return v;
        }
        let v = self.f.entry_at(self.ar, self.b, p);
        if let Place::Reg(r) = p {
            self.s.set(r, v);
        }
        v
    }

    fn getr(&mut self, r: Sym) -> Id {
        self.get(Place::Reg(r))
    }

    fn atom_at(&mut self, kind: Sym, name: Sym) -> Id {
        self.ar.atom(kind, Key::AtStr(self.at, name))
    }

    // operands ------------------------------------------------------------------------------------------------

    fn boxed(&mut self, v: Id) -> Id {
        if count(self.ar, v, 0) <= MAXSIZE {
            return v;
        }
        if let Some(a) = self.bigs.get(&v) {
            return *a;
        }
        let a = self.ar.atom(s::BIG, Key::Int(self.f.big.len() as i64));
        self.bigs.insert(v, a);
        self.f.big.push(v);
        a
    }

    fn address(&mut self, m: &Mem) -> Id {
        let mut v = m.disp;
        if let Some(b) = m.base {
            let b = self.reg(b, 32, false);
            v = self.ar.add(v, b);
        }
        if let Some(x) = m.index {
            let x = self.reg(x, 32, false);
            let x = self.ar.scale(x, m.scale);
            v = self.ar.add(v, x);
        }
        v
    }

    fn reg(&mut self, r: Sym, bits: u16, high: bool) -> Id {
        let v = if r == s::ESP { self.s.esp } else { self.getr(r) };
        if bits >= 32 {
            return v;
        }
        if high && self.ar.is_op(v, s::FSWBITS) {
            let a = self.ar.args(v).to_vec();
            return self.ar.raw_op(s::FSW, &a);
        }
        let v = if high {
            let k = self.ar.c(8);
            self.ar.op2(s::SHR, v, k)
        } else {
            v
        };
        self.ar.opw(s::TRUNC, bits as u32, v)
    }

    fn setreg(&mut self, r: Sym, bits: u16, high: bool, mut v: Id) {
        if bits < 32 {
            let old = self.getr(r);
            let part = if high { s::HI } else { s::LO };
            v = self.ar.op(s::MERGE, &[Arg::I(bits as i64), Arg::S(part), Arg::E(old), Arg::E(v)]);
        }
        if r == s::ESP {
            self.s.esp = v;
        } else {
            self.s.set(r, v);
        }
    }

    fn load(&mut self, m: &Mem, flt: bool) -> Id {
        if let Some(seg) = m.seg {
            let a = self.ar.atom(s::SEG, Key::Str(seg));
            return self.ar.ld(m.bits, a);
        }
        let a = self.address(m);
        self.load_at(a, m.bits, flt)
    }

    fn load_at(&mut self, a: Id, bits: u16, flt: bool) -> Id {
        if let Some(f) = frame(self.ar, a) {
            let v = self.get(Place::Slot(f));
            return if bits < 32 && !flt { self.ar.opw(s::TRUNC, bits as u32, v) } else { v };
        }
        if flt {
            if let Some(k) = self.constant(a, bits) {
                return k;
            }
        }
        if let (Some(k), Some(img)) = (self.ar.as_c(a), self.img) {
            if let Some(n) = img.imports.get(&k) {
                return self.ar.atom(s::IMP, Key::Str(*n));
            }
        }
        if let Some(n) = self.ar.as_sym(a).filter(|n| n.as_str().starts_with("__imp_")) {
            let n = Sym::new(import_name(n.as_str()));
            return self.ar.atom(s::IMP, Key::Str(n));
        }
        self.ar.ld(bits.min(128), a)
    }

    /// The float a read-only address holds.
    fn constant(&mut self, a: Id, bits: u16) -> Option<Id> {
        let n = bits as usize / 8;
        let raw = match (self.ar.as_c(a), self.ar.as_sym(a), self.img) {
            (Some(k), _, Some(img)) if img.readonly(k) && !img.imports.contains_key(&k) => img.read(k, n).into_owned(),
            (_, Some(t), _) => match self.data.get(&t) {
                Some(d) => d[..n.min(d.len())].to_vec(),
                None => real_name(t.as_str())?,
            },
            _ => return None,
        };
        let x = match raw[..] {
            [a, b, c, d] => f32::from_le_bytes([a, b, c, d]) as f64,
            [a, b, c, d, e, f, g, h] => f64::from_le_bytes([a, b, c, d, e, f, g, h]),
            _ => return None,
        };
        Some(self.ar.k(Sym::new(&float_repr(x))))
    }

    fn store_at(&mut self, a: Id, mut v: Id, bits: u16) {
        if let Some(f) = frame(self.ar, a) {
            v = self.cut(v, bits);
            self.s.slots.insert(f, v);
            if bits == 64 && self.word == 4 {
                let hi = self.ar.atom(s::HI, Key::AtInt(self.at, f));
                self.s.slots.insert(f + 4, hi);
            }
        }
        self.events.push(Event::St { bits, a, v, at: self.at });
    }

    /// A constant written to a place of fewer than 32 bits.
    fn cut(&mut self, v: Id, bits: u16) -> Id {
        match self.ar.as_c(v) {
            Some(k) if bits < 32 => self.ar.c(k & ((1u32 << bits) - 1)),
            _ => v,
        }
    }

    fn val(&mut self, o: &Op, flt: bool) -> Id {
        match o {
            Op::R(r, bits, high) => self.reg(*r, *bits, *high),
            Op::I(k) => k.unwrap_or_else(|| self.ar.c(0)),
            Op::M(m) => self.load(m, flt),
            Op::X(r) => self.getr(*r),
            Op::F(k) => self.fget(*k as usize),
            Op::O(n) => self.atom_at(s::UNK, *n),
        }
    }

    fn put(&mut self, o: &Op, v: Id) {
        let mut v = self.boxed(v);
        let is_sum = matches!(self.ar.node(v), Node::Sum(..));
        let mut place = Place::None;
        match o {
            Op::R(r, bits, high) => {
                v = self.cut(v, *bits);
                self.setreg(*r, *bits, *high, v);
                place = Place::Reg(*r);
            }
            Op::M(m) if m.seg.is_none() => {
                let a = self.address(m);
                self.store_at(a, v, m.bits);
            }
            Op::X(r) => {
                self.s.set(*r, v);
                place = Place::Reg(*r);
            }
            Op::F(k) => {
                self.fset(*k as usize, v);
                place = Place::Reg(s::ST);
            }
            _ => {}
        }
        if computed(self.ar, v) || is_sum && matches!(o, Op::R(r, ..) if *r != s::ESP) {
            if let Op::M(m) = o {
                let a = self.address(m);
                place = frame(self.ar, a).map_or(Place::None, Place::Slot);
            }
            self.vals.push(Val { v, at: self.at, place });
        }
    }

    /// Note a computed value.
    fn note(&mut self, v: Id, place: Place) {
        self.vals.push(Val { v, at: self.at, place });
    }

    fn fget(&mut self, k: usize) -> Id {
        while self.s.fst.len() <= k {
            let v = self.ar.atom(s::FRET, self.s.last.map_or(Key::None, |a| Key::Int(a as i64)));
            self.s.fst.insert(0, v);
        }
        self.s.fst[self.s.fst.len() - 1 - k]
    }

    fn fset(&mut self, k: usize, v: Id) {
        self.fget(k);
        let n = self.s.fst.len() - 1 - k;
        self.s.fst[n] = v;
    }

    fn fpush(&mut self, v: Id) {
        let b = self.boxed(v);
        self.s.fst.push(b);
        if computed(self.ar, v) {
            self.note(v, Place::Reg(s::ST));
        }
    }

    // conditions ----------------------------------------------------------------------------------------------

    /// The canonical condition `cc` of the flags.
    fn cond(&mut self, cc: &str, fl: Option<Flags>) -> Id {
        let cc = cc_alias(cc);
        let zero = self.ar.c(0);
        let x = match fl {
            None => {
                let u = self.atom_at(s::UNK, s::FLAGS);
                return self.ar.raw_cond(cc, s::RAW, &[Arg::E(u), Arg::E(zero)]);
            }
            Some(Flags::Fcmp(a, b)) => {
                let cc = match cc {
                    s::B => s::L,
                    s::BE => s::LE,
                    s::A => s::G,
                    s::AE => s::GE,
                    cc => cc,
                };
                return self.fcond(cc, a, b);
            }
            Some(Flags::Cmp(a, b)) => return self.compare(cc, a, b),
            Some(Flags::Neg(a)) => return self.compare(cc, zero, a),
            Some(Flags::Test(a, b)) => {
                if let (Some(s::FSW), Some(m)) = (self.ar.op_name(a), self.ar.as_c(b)) {
                    let r = match (m, cc) {
                        (0x41, s::NE | s::NP) | (0x45, s::NE) => s::LE,
                        (0x41, s::E | s::P) | (0x45, s::E) => s::G,
                        (5, s::P) | (1, s::E) => s::GE,
                        (5, s::NP) | (1, s::NE) => s::L,
                        (0x44, s::P) | (0x40, s::E) => s::NE,
                        (0x44, s::NP) | (0x40, s::NE) => s::E,
                        _ => s::EMPTY,
                    };
                    return match (r, self.ar.arg(a, 0), self.ar.arg(a, 1)) {
                        (r, Some(x), Some(y)) if r != s::EMPTY => self.fcond(r, x, y),
                        _ => self.ar.raw_cond(cc, s::FSW, &[Arg::E(a), Arg::E(b)]),
                    };
                }
                if a == b {
                    a
                } else {
                    self.ar.op2(s::AND, a, b)
                }
            }
            Some(Flags::Res(x)) => x,
        };
        let cc = match cc {
            s::S => s::L,
            s::NS => s::GE,
            s::BE => s::E,
            s::A => s::NE,
            cc => cc,
        };
        self.ar.canon_cond(cc, x, zero)
    }

    fn compare(&mut self, cc: Sym, a: Id, b: Id) -> Id {
        if cc == s::S || cc == s::NS {
            let b = self.ar.neg(b);
            let (d, zero) = (self.ar.add(a, b), self.ar.c(0));
            return self.ar.canon_cond(if cc == s::S { s::L } else { s::GE }, d, zero);
        }
        self.ar.canon_cond(cc, a, b)
    }

    fn fcond(&mut self, cc: Sym, mut a: Id, mut b: Id) -> Id {
        let mut cc = match cc {
            s::P => s::NE,
            s::NP => s::E,
            cc => cc,
        };
        if let (Some(sw), Ordering::Greater) = (cc_swap(cc), self.ar.shape_cmp(a, b)) {
            std::mem::swap(&mut a, &mut b);
            cc = sw;
        }
        self.ar.raw_cond(cc, s::FCMP, &[Arg::E(a), Arg::E(b)])
    }

    // instructions --------------------------------------------------------------------------------------------

    fn push(&mut self, v: Id, saved: bool) {
        self.s.esp = self.ar.add_c(self.s.esp, self.word.wrapping_neg());
        let f = frame(self.ar, self.s.esp);
        if let Some(f) = f {
            self.s.slots.insert(f, v);
        }
        self.s.pushed.push((f, saved));
    }

    fn pop(&mut self) -> Id {
        let v = match frame(self.ar, self.s.esp) {
            Some(f) => self.get(Place::Slot(f)),
            None => self.atom_at(s::UNK, s::POP),
        };
        self.s.esp = self.ar.add_c(self.s.esp, self.word);
        self.s.pushed.pop();
        v
    }

    /// The two in the order of their shapes (sorted(.., key=shape)).
    fn sorted(&self, a: Id, b: Id) -> [Id; 2] {
        if self.ar.shape_cmp(a, b) == Ordering::Greater {
            [b, a]
        } else {
            [a, b]
        }
    }

    fn step(&mut self, i: &Ins, nxt: &[Ins]) {
        let (ops, full) = (&i.ops[..], i.mn.as_str());
        let mn = full.strip_prefix("lock ").unwrap_or(full);
        let string = string_op(mn).filter(|_| !ops.iter().any(|o| matches!(o, Op::X(_))));
        if let (Some((kind, size)), [d, o], false) = (string, ops, mn.starts_with("rep")) {
            return self.element(kind, size, d, o);
        }
        let moves = matches!(
            mn,
            "movabs" | "movaps" | "movups" | "movapd" | "movupd" | "movdqa" | "movdqu" | "movss" | "movsd" | "movd" | "movq"
                | "vmovaps" | "vmovups" | "vmovapd" | "vmovupd" | "vmovdqa" | "vmovdqu" | "vmovss" | "vmovsd" | "vmovd" | "vmovq"
        );
        match (mn, ops) {
            ("mov", [d, v, ..]) => {
                let v = self.val(v, matches!(d, Op::X(_)));
                return self.put(d, v);
            }
            (_, [d @ (Op::R(..) | Op::M(_) | Op::X(_)), v @ (Op::R(..) | Op::M(_) | Op::X(_) | Op::I(_))]) if moves => {
                let v = self.val(v, true);
                return self.put(d, v);
            }
            ("movzx" | "movsx" | "movsxd", [d, o, ..]) => {
                let bits = match o {
                    Op::R(_, b, _) => *b,
                    Op::M(m) => m.bits,
                    _ => 32,
                };
                let mut v = self.val(o, false);
                if bits < 32 {
                    v = self.ar.opw(if mn == "movzx" { s::ZEXT } else { s::SEXT }, bits as u32, v);
                }
                return self.put(d, v);
            }
            ("lea", [d, Op::M(m), ..]) => {
                let v = self.address(m);
                return self.put(d, v);
            }
            ("push", [o, ..]) => {
                let v = self.val(o, false);
                let keep = matches!(o, Op::R(r, ..) if saved(self.arch, *r) && self.ar.node(v) == Node::A(s::INIT, Key::Str(*r)));
                return self.push(v, keep);
            }
            ("pop", _) => {
                let v = self.pop();
                if let Some(Op::R(r, bits, _)) = ops.first() {
                    self.setreg(*r, *bits, false, v);
                }
                return;
            }
            ("nop" | "npad" | "wait" | "fwait" | "int3" | "cld" | "fnclex" | "fldcw" | "fnstcw" | "vzeroupper", _) => return,
            ("leave", _) => {
                self.s.esp = self.getr(s::EBP);
                let v = self.pop();
                return self.s.set(s::EBP, v);
            }
            (
                "add" | "sub" | "and" | "or" | "xor" | "adc" | "sbb" | "inc" | "dec" | "neg" | "not" | "shl" | "sal" | "shr" | "sar"
                | "imul" | "rol" | "ror",
                [_, ..],
            ) => return self.arith(mn, ops),
            ("cmp" | "test", [a, b, ..]) => {
                let (a, b) = (self.val(a, false), self.val(b, false));
                self.s.flags = Some(if mn == "cmp" { Flags::Cmp(a, b) } else { Flags::Test(a, b) });
                for x in [a, b] {
                    if matches!(self.ar.node(x), Node::Ld(..)) {
                        self.note(x, Place::None);
                    }
                }
                if mn == "test" && a != b {
                    let x = self.ar.op2(s::AND, a, b);
                    if self.ar.op_name(x).is_some() {
                        self.note(x, Place::None);
                    }
                }
                return;
            }
            ("call", _) => return self.call(i, nxt),
            ("cdq" | "cqo", _) => {
                let (a, k) = (self.getr(s::EAX), self.ar.c(31));
                let v = self.ar.op2(s::SAR, a, k);
                return self.s.set(s::EDX, v);
            }
            ("cwde" | "cdqe", _) => {
                if mn == "cwde" {
                    let a = self.getr(s::EAX);
                    let v = self.ar.opw(s::TRUNC, 16, a);
                    let v = self.ar.opw(s::SEXT, 16, v);
                    self.s.set(s::EAX, v);
                }
                return;
            }
            ("mul" | "div" | "idiv", [o, ..]) => {
                let (a, b) = (self.getr(s::EAX), self.val(o, false));
                let (lo, hi) = match mn {
                    "mul" => {
                        let [x, y] = self.sorted(a, b);
                        (self.ar.op2(s::MUL, a, b), self.ar.op2(s::MULHU, x, y))
                    }
                    "idiv" => (self.ar.op2(s::SDIV, a, b), self.ar.op2(s::SMOD, a, b)),
                    _ => (self.ar.op2(s::UDIV, a, b), self.ar.op2(s::UMOD, a, b)),
                };
                for (r, v) in [(s::EAX, lo), (s::EDX, hi)] {
                    let v = self.boxed(v);
                    self.s.set(r, v);
                    if matches!(self.ar.node(v), Node::Op(..) | Node::Sum(..)) {
                        self.note(v, Place::Reg(r));
                    }
                }
                self.s.flags = None;
                return;
            }
            ("xchg", [x, y, ..]) => {
                let (a, b) = (self.val(x, false), self.val(y, false));
                self.put(x, b);
                return self.put(y, a);
            }
            _ => {}
        }
        if let (Some(cc), [o]) = (mn.strip_prefix("set"), ops) {
            let c = self.cond(cc, self.s.flags);
            let v = self.ar.op1(s::BOOL, c);
            return self.put(o, v);
        }
        if let (Some(cc), [d, o, ..]) = (mn.strip_prefix("cmov"), ops) {
            let c = self.cond(cc, self.s.flags);
            let (v, old) = (self.val(o, false), self.val(d, false));
            let v = self.ar.op(s::SEL, &[Arg::E(c), Arg::E(v), Arg::E(old)]);
            return self.put(d, v);
        }
        if let Some((kind, size)) = string {
            return self.string(i.mn, mn, kind, size);
        }
        if mn.starts_with('f') {
            return self.x87(mn, ops);
        }
        let xmm = matches!(ops.first(), Some(Op::X(_)));
        if xmm || ["cvt", "comis", "ucomis", "vcvt", "vcomis", "vucomis"].iter().any(|p| mn.starts_with(p)) {
            return self.sse(mn, ops);
        }
        if let Some(o @ Op::R(..)) = ops.first() {
            let v = self.atom_at(s::UNK, Sym::new(mn)); // anything else: a fresh name for its result
            self.put(o, v);
        }
        if mn == "cpuid" || mn == "rdtsc" {
            for r in [s::EAX, s::EBX, s::ECX, s::EDX] {
                let v = self.atom_at(s::UNK, r);
                self.s.set(r, v);
            }
        }
        self.s.flags = None;
    }

    fn string(&mut self, name: Sym, mn: &str, kind: &str, size: i64) {
        let count = if mn.starts_with("rep") { self.getr(s::ECX) } else { self.ar.c(1) };
        let src = self.getr(if kind == "stos" || kind == "scas" { s::EAX } else { s::ESI });
        let dst = self.getr(s::EDI);
        self.events.push(Event::Rep { kind: name, count, src, dst, at: self.at });
        let compares = kind == "cmps" || kind == "scas";
        if let (Some(f), false) = (frame(self.ar, dst), compares) {
            let n = self.ar.as_c(count).map_or(256, |k| k as i64 * size);
            self.kill(f, f + n.min(65536));
        }
        for r in [s::ECX, s::ESI, s::EDI] {
            let v = self.atom_at(s::STR, r);
            self.s.set(r, v);
        }
        if compares {
            let v = self.atom_at(s::STR, s::FLAGS);
            self.s.flags = Some(Flags::Res(v));
        }
    }

    /// A string instruction without rep: a move or compare of one element, then esi and edi go on by its size (the
    /// direction flag is clear in compiled code).
    fn element(&mut self, kind: &str, size: i64, d: &Op, o: &Op) {
        if kind == "cmps" || kind == "scas" {
            let (a, b) = (self.val(d, false), self.val(o, false));
            self.s.flags = Some(Flags::Cmp(a, b));
            for x in [a, b] {
                if matches!(self.ar.node(x), Node::Ld(..)) {
                    self.note(x, Place::None);
                }
            }
        } else {
            let v = self.val(o, false);
            self.put(d, v);
        }
        let on: &[Sym] = match kind {
            "stos" | "scas" => &[s::EDI],
            "lods" => &[s::ESI],
            _ => &[s::ESI, s::EDI],
        };
        for r in on {
            let v = self.getr(*r);
            let v = self.ar.add_c(v, size as u32);
            self.s.set(*r, v);
        }
    }

    fn arith(&mut self, mn: &str, ops: &[Op]) {
        let d = &ops[0];
        let a = self.val(d, false);
        let b = ops.get(1).map(|o| self.val(o, false));
        let b1 = b.unwrap_or_else(|| self.ar.c(1));
        let mut fl = None;
        let v = match mn {
            "sbb" if ops.get(1) == Some(d) => {
                // sbb r, r after neg / cmp: 0 or -1 by the borrow
                let c = match self.s.flags {
                    Some(Flags::Neg(x)) => {
                        let zero = self.ar.c(0);
                        self.ar.raw_cond(s::NE, s::CMP, &[Arg::E(zero), Arg::E(x)])
                    }
                    f => self.cond("b", f.filter(|f| matches!(f, Flags::Cmp(..)))),
                };
                let c = self.ar.op1(s::BOOL, c);
                self.ar.scale(c, M32)
            }
            "adc" => self.ar.op2(s::ADC, a, b1),
            "sbb" => self.ar.op2(s::SBB, a, b1),
            "add" => self.ar.add(a, b1),
            "sub" => {
                fl = Some(Flags::Cmp(a, b1));
                let n = self.ar.neg(b1);
                self.ar.add(a, n)
            }
            "inc" => self.ar.add_c(a, 1),
            "dec" => self.ar.add_c(a, M32),
            "neg" => {
                fl = Some(Flags::Neg(a));
                self.ar.neg(a)
            }
            "not" => {
                let k = self.ar.c(M32);
                self.ar.op2(s::XOR, a, k)
            }
            "imul" if ops.len() == 1 => {
                let x = self.getr(s::EAX);
                let [p, q] = self.sorted(x, a);
                let (lo, hi) = (self.ar.op2(s::MUL, x, a), self.ar.op2(s::MULHS, p, q));
                for (r, v) in [(s::EAX, lo), (s::EDX, hi)] {
                    let v = self.boxed(v);
                    self.s.set(r, v);
                    self.note(v, Place::Reg(r));
                }
                self.s.flags = None;
                return;
            }
            "imul" if ops.len() == 3 => {
                let k = self.val(&ops[2], false);
                self.ar.op2(s::MUL, b1, k)
            }
            "and" if matches!(d, Op::R(s::ESP, _, false)) && self.ar.is_c(b1) => return, // the frame is aligned: its slots stay named
            _ => {
                let name = match mn {
                    "imul" => s::MUL,
                    "sal" => s::SHL,
                    _ => Sym::new(mn),
                };
                self.ar.op2(name, a, b1)
            }
        };
        let bits = match d {
            Op::R(_, b, _) => *b,
            Op::M(m) => m.bits,
            _ => 32,
        };
        if matches!(d, Op::R(s::ESP, ..)) {
            self.s.esp = v;
            if mn == "add" || mn == "sub" {
                self.s.pushed.clear();
            }
        } else {
            let v = if bits < 32 { self.ar.opw(s::TRUNC, bits as u32, v) } else { v };
            self.put(d, v);
        }
        self.s.flags = Some(fl.unwrap_or(Flags::Res(v)));
    }

    fn kill(&mut self, lo: i64, hi: i64) {
        self.s.slots.retain(|k, _| !(lo <= *k && *k < hi));
        self.s.kills.push((lo, hi, self.at));
    }

    fn call(&mut self, i: &Ins, nxt: &[Ins]) {
        let w = self.word as i64;
        let t = match i.ops.first() {
            Some(o) => self.val(o, false),
            None => self.ar.c(0),
        };
        let ax = self.getr(s::EAX);
        let npush = self.s.pushed.iter().rev().take_while(|p| !p.1).count() as i64;
        let mut clean = 0i64;
        for n in nxt {
            // `add esp, N` before the next call or push: cdecl
            if let ("add", [Op::R(s::ESP, ..), Op::I(k)]) = (n.mn.as_str(), &n.ops[..]) {
                clean = k.and_then(|k| self.ar.as_c(k)).unwrap_or(0) as i64;
                break;
            }
            if n.mn.as_str().starts_with('j') || matches!(n.mn, s::CALL | s::PUSH | s::POP | s::RET | s::SPLICE | s::UNSPLICE) {
                break;
            }
        }
        let (mut pop, mut args) = (0i64, vec![]);
        if self.arch == Arch::X64 {
            for r in [s::ECX, s::EDX, s::R8, s::R9] {
                args.push(self.getr(r));
            }
        } else {
            let key = match self.ar.node(t) {
                Node::C(k) => Some(Callee::Va(k)),
                Node::A(s::SYM, Key::Str(n)) => Some(Callee::Name(n)),
                _ => None, // (an import: `add esp` behind it, or it pops its own)
            };
            let known = key.and_then(|k| (self.pops)(k));
            pop = match (known, key) {
                (Some(p), _) => p,
                (None, Some(Callee::Name(n))) => {
                    let n = n.as_str();
                    match decorated_pop(n) {
                        Some(k) => k - if n.starts_with('@') { 8 } else { 0 },
                        None if clean != 0 || is_cdecl(n) && !n.starts_with("__imp_") => 0,
                        None => 4 * npush,
                    }
                }
                _ if clean != 0 => 0,
                _ => 4 * npush,
            };
            let n = if pop != 0 { pop.max(0) / 4 } else { (clean / 4).min(npush) };
            if let Some(f) = frame(self.ar, self.s.esp) {
                for k in 0..n.min(32) {
                    args.push(self.get(Place::Slot(f + 4 * k)));
                }
            }
        }
        let this = self.getr(s::ECX);
        self.events.push(Event::Call { target: t, this, args: args.clone().into(), at: self.at });
        let at: Vec<i64> = args.iter().filter_map(|v| frame(self.ar, *v)).collect();
        let own = if self.arch == Arch::X86 { frame(self.ar, this) } else { None };
        for f in at.iter().copied().chain(own) {
            let hi = at.iter().copied().filter(|x| *x > f).fold(f + 64, i64::min);
            self.kill(f, hi);
        }
        if pop != 0 {
            self.s.esp = self.ar.add_c(self.s.esp, pop as u32);
            let keep = (self.s.pushed.len() as i64 - pop.div_euclid(4)).max(0) as usize;
            self.s.pushed.truncate(keep);
        }
        if let Some(k) = self.ar.as_c(ax).filter(|k| (0x1000..0x1000000).contains(k)) {
            if npush == 0 && clean == 0 && self.arch == Arch::X86 && self.f.start(self.b) == self.f.entry {
                self.s.esp = self.ar.add_c(self.s.esp, k.wrapping_neg()); // __chkstk
            }
        }
        debug_assert!(w > 0);
        let v = self.ar.atom(s::RET, Key::Int(self.at as i64));
        self.s.set(s::EAX, v);
        let mut lost = vec![s::ECX, s::EDX];
        if self.arch == Arch::X64 {
            lost.extend([s::R8, s::R9, s::R10, s::R11]);
        }
        lost.extend(self.s.regs.iter().map(|r| r.0).filter(|r| r.as_str().starts_with("xmm") || r.as_str().starts_with("ymm")));
        lost.extend(&XMM[..if self.arch == Arch::X64 { 6 } else { 8 }]);
        for r in lost {
            let v = self.atom_at(s::CLOB, r);
            self.s.set(r, v);
        }
        let v = self.ar.atom(s::FRET, Key::Int(self.at as i64));
        self.s.set(s::XMM0, v);
        self.s.last = Some(self.at);
        self.s.flags = None;
        self.s.fst.clear();
    }

    fn i2f(&mut self, v: Id) -> Id {
        self.ar.op1(s::I2F, v)
    }

    fn x87(&mut self, mn: &str, ops: &[Op]) {
        let st = Place::Reg(s::ST);
        let num = |o: Option<&Op>| match o {
            Some(Op::F(k)) => *k as usize,
            _ => 0,
        };
        let o = ops.first();
        match mn {
            "fld" | "fild" => {
                if let Some(o) = o {
                    let v = self.val(o, mn == "fld");
                    let v = if mn == "fild" { self.i2f(v) } else { v };
                    self.fpush(v);
                }
                return;
            }
            "fldz" | "fld1" | "fldpi" => {
                let v = self.ar.k(match mn {
                    "fldz" => s::F0,
                    "fld1" => s::F1,
                    _ => s::PI,
                });
                return self.fpush(v);
            }
            "fst" | "fstp" | "fsttp" | "fist" | "fistp" | "fisttp" => {
                let mut v = self.fget(0);
                if mn.starts_with("fi") {
                    v = self.ar.op1(s::F2I, v);
                }
                if let Some(o) = o {
                    self.put(o, v);
                }
                if mn.ends_with('p') {
                    self.s.fst.pop();
                }
                return;
            }
            "fchs" | "fabs" | "fsqrt" | "fsin" | "fcos" | "frndint" | "fptan" | "fpatan" | "fprem" | "f2xm1" | "fscale" => {
                let v = self.fget(0);
                let v = self.ar.op1(Sym::new(mn), v);
                let v = self.boxed(v);
                self.fset(0, v);
                return self.note(v, st);
            }
            "fxch" => {
                let k = if ops.is_empty() { 1 } else { num(ops.last()) };
                self.fget(k);
                let n = self.s.fst.len();
                return self.s.fst.swap(n - 1, n - 1 - k);
            }
            "ftst" => {
                let (a, z) = (self.fget(0), self.ar.k(s::F0));
                self.s.fsw = Some((a, z));
                return;
            }
            "fnstsw" | "fstsw" => {
                if let (Some((a, b)), Some(Op::R(..))) = (self.s.fsw, o) {
                    let v = self.ar.op2(s::FSWBITS, a, b);
                    return self.s.set(s::EAX, v);
                }
            }
            "ffree" => return,
            _ => {}
        }
        if let Some((int, name, reversed, mut p)) = x87_arith(mn) {
            let (d, mut a, mut b);
            match (ops, o) {
                ([x, y], _) => {
                    d = num(Some(x));
                    a = self.fget(d);
                    b = self.fget(num(Some(y)));
                }
                (_, Some(Op::F(k))) => {
                    let k = *k as usize;
                    d = if p { k } else { 0 };
                    a = self.fget(d);
                    b = self.fget(if p { 0 } else { k });
                }
                (_, Some(o)) => {
                    let v = self.val(o, !int);
                    d = 0;
                    a = self.fget(0);
                    b = if int { self.i2f(v) } else { v };
                }
                _ => {
                    d = 1;
                    a = self.fget(1);
                    b = self.fget(0);
                    p = true;
                }
            }
            if reversed {
                std::mem::swap(&mut a, &mut b);
            }
            let v = self.ar.op2(name, a, b);
            let v = self.boxed(v);
            self.fset(d, v);
            self.note(v, st);
            if p {
                self.s.fst.pop();
            }
            return;
        }
        if let Some((sets_flags, pops)) = x87_compare(mn) {
            let b = match ops.last() {
                None => self.fget(1),
                Some(o) => self.val(o, true),
            };
            let a = self.fget(0);
            if sets_flags {
                self.s.flags = Some(Flags::Fcmp(a, b));
            } else {
                self.s.fsw = Some((a, b));
            }
            for _ in 0..pops {
                self.fget(0);
                self.s.fst.pop();
            }
            return;
        }
        if let Some(o @ Op::R(..)) = o {
            let v = self.atom_at(s::UNK, Sym::new(mn));
            self.put(o, v);
        }
    }

    fn sse(&mut self, mn: &str, ops: &[Op]) {
        let (d, o) = match ops {
            [d, o, ..] => (d, o),
            [d] => (d, d),
            [] => return,
        };
        let vex = mn.starts_with('v');
        let base = if vex { &mn[1..] } else { mn };
        let (src_a, src_b) = if vex && ops.len() >= 3 { (&ops[1], &ops[2]) } else { (d, o) };
        let v = match base {
            _ if ops.len() > 1 && sse_arith(base).is_some() => {
                let (a, b) = (self.val(src_a, false), self.val(src_b, true));
                self.ar.op2(sse_arith(base).unwrap_or(s::EMPTY), a, b)
            }
            "sqrtss" | "sqrtsd" => {
                let v = self.val(src_b, true);
                self.ar.op1(s::FSQRT, v)
            }
            "xorps" | "xorpd" | "pxor" if src_a == src_b => self.ar.k(s::F0),
            "xorps" | "xorpd" => {
                let v = self.val(src_a, false);
                self.ar.op1(s::FCHS, v)
            }
            "comiss" | "ucomiss" | "comisd" | "ucomisd" => {
                let (a, b) = (self.val(d, false), self.val(o, true));
                self.s.flags = Some(Flags::Fcmp(a, b));
                return;
            }
            "cvtss2sd" | "cvtsd2ss" | "cvtps2pd" | "cvtpd2ps" => self.val(src_b, true),
            "unpcklps" | "unpcklpd" if src_a == src_b => return,
            "cvtsi2ss" | "cvtsi2sd" | "cvtdq2ps" | "cvtdq2pd" => {
                let v = self.val(src_b, false);
                self.i2f(v)
            }
            _ if base.starts_with("cvtt") => {
                let v = self.val(src_b, true);
                self.ar.op1(s::F2I, v)
            }
            _ if matches!(d, Op::R(..) | Op::X(_)) => {
                let mut a = vec![];
                for o in ops {
                    a.push(Arg::E(self.val(o, false)));
                }
                self.ar.op(Sym::new(&format!("sse_{}", mn)), &a)
            }
            _ => return,
        };
        self.put(d, v);
    }

    // the function --------------------------------------------------------------------------------------------

    /// The state a block starts with, from the ends of the blocks before it that have one.
    fn enter(&mut self, b: usize) {
        let ps: Vec<usize> = self.f.preds[b].iter().copied().filter(|p| self.f.ends[*p].is_some()).collect();
        let ends: Vec<&State> = ps.iter().filter_map(|p| self.f.ends[*p].as_ref()).collect();
        let mut st = State::new(self.esp0);
        let start = self.f.start(b);
        if let Some(q) = ends.first() {
            (st.esp, st.fst, st.flags, st.fsw, st.last) = (q.esp, q.fst.clone(), q.flags, q.fsw, q.last);
            if self.f.preds[b].len() == 1 || ends.iter().all(|x| x.pushed == q.pushed) {
                st.pushed = q.pushed.clone();
            }
            let ar = &mut *self.ar;
            let mut phi = |k: usize| ar.atom(s::PHI, Key::AtSt(start, k as u32));
            if ends.len() > 1 {
                if ends.iter().any(|x| x.flags != q.flags) {
                    st.flags = None;
                }
                let most = ends.iter().map(|x| x.fst.len()).max().unwrap_or(0);
                if ends.iter().any(|x| x.fst.len() != most) {
                    st.fst = (0..most).map(phi).collect();
                } else {
                    for k in 0..most {
                        if ends.iter().any(|x| x.fst[k] != q.fst[k]) {
                            st.fst[k] = phi(k);
                        }
                    }
                }
            } else if self.f.heads[b] {
                st.fst = (0..st.fst.len()).map(phi).collect();
            }
        }
        self.s = st;
    }

    fn round(&mut self) {
        self.f.ends.iter_mut().for_each(|e| *e = None);
        self.f.entries.clear();
        self.f.phis.clear();
        self.rets.clear();
        for b in 0..self.f.blocks.len() {
            self.enter(b);
            self.b = b;
            let ins = self.ins;
            let body = &ins.all()[self.code[b].clone()];
            let mut term = None;
            for (k, i) in body.iter().enumerate() {
                self.at = i.addr;
                if let Some(t) = self.branch(i) {
                    term = Some(t);
                } else {
                    self.step(i, &body[k + 1..body.len().min(k + 8)]);
                }
            }
            let blk = &mut self.f.blocks[b];
            blk.term = term.unwrap_or(self.next[b].map_or(Term::End, Term::Jmp));
            blk.events = std::mem::take(&mut self.events);
            blk.vals = std::mem::take(&mut self.vals);
            self.f.ends[b] = Some(std::mem::replace(&mut self.s, State::new(self.esp0)));
        }
    }

    /// The end of a block that a branch, a jump or a return makes; None: not one.
    fn branch(&mut self, i: &Ins) -> Option<Term> {
        let mn = i.mn.as_str();
        let at = i.addr;
        if is_jcc(mn) && !matches!(mn, "jcxz" | "jecxz" | "jrcxz") {
            let c = self.cond(&mn[1..], self.s.flags);
            return Some(Term::Cond { c, taken: branch_to(self.ar, i), other: i.end(), at });
        }
        match i.mn {
            s::JMP if i.table.as_ref().is_some_and(|t| !t.is_empty()) => {
                let x = match i.ops.first() {
                    Some(o @ Op::R(..)) => self.val(o, false),
                    Some(Op::M(Mem { index: Some(x), .. })) => self.getr(*x),
                    _ => self.ar.c(0),
                };
                Some(Term::Switch { x, targets: i.table.clone().unwrap_or_default(), at })
            }
            s::SPLICE => {
                let v = self.atom_at(s::UNK, s::RA);
                self.push(v, false);
                self.s.pushed.pop();
                Some(branch_to(self.ar, i).map_or(Term::End, Term::Jmp))
            }
            s::UNSPLICE => {
                let n = match i.ops.get(1) {
                    Some(Op::I(Some(k))) => self.ar.as_c(*k).unwrap_or(0),
                    _ => 0,
                };
                self.s.esp = self.ar.add_c(self.s.esp, self.word.wrapping_add(n));
                self.s.pushed.clear();
                Some(branch_to(self.ar, i).map_or(Term::End, Term::Jmp))
            }
            _ if mn.starts_with('j') => {
                if let Some(t) = targets(self.ar, self.ins, i).and_then(|t| t.last().copied()) {
                    return Some(Term::Jmp(t));
                }
                if !matches!(i.ops.first(), None | Some(Op::I(None))) {
                    self.s.pushed.clear(); // a tail call: a call, then the return
                    self.call(i, &[]);
                }
                Some(Term::Ret { v: self.getr(s::EAX), st: None, at })
            }
            _ if mn.starts_with("ret") => {
                let v = self.getr(s::EAX);
                let st = self.s.fst.last().copied().or_else(|| self.s.reg(s::XMM0));
                self.rets.push(frame(self.ar, self.s.esp));
                Some(Term::Ret { v, st, at })
            }
            _ => None,
        }
    }

    fn run(&mut self) {
        for _ in 0..4 {
            self.round();
            let (mut new, mut n) = (false, 0);
            while n < self.f.phis.len() {
                let (h, place) = self.f.phis[n]; // (looking up a value may add to the list)
                n += 1;
                let start = self.f.start(h);
                if start == self.f.entry || self.f.same.contains(&(h, place)) {
                    continue;
                }
                let me = Some(self.ar.atom(s::PHI, phi_key(start, place)));
                let mut vs: Vec<Option<Id>> = vec![];
                for p in self.f.preds[h].clone() {
                    let v = self.f.end_at(self.ar, p, place);
                    if (p < h || v != me) && !vs.contains(&v) {
                        vs.push(v);
                    }
                }
                if vs.len() == 1 {
                    self.f.same.insert((h, place));
                    new = true;
                }
            }
            if !new {
                break;
            }
        }
        self.f.balanced = self.rets.iter().all(|d| *d == Some(0));
    }
}

/// _Analysis.count: the nodes of an expression, counted up to MAXSIZE and a little.
fn count(ar: &Arena, e: Id, n: usize) -> usize {
    if n > MAXSIZE {
        return n;
    }
    match ar.node(e) {
        Node::C(_) | Node::K(_) | Node::A(..) => n + 1,
        Node::Ld(_, a) => count(ar, a, n + 1),
        Node::Op(..) | Node::Cond(..) => ar.args(e).iter().filter_map(|x| x.id()).fold(n + 1, |n, x| count(ar, x, n)),
        Node::Sum(..) => ar.terms(e).iter().fold(n + 1, |n, (_, t)| count(ar, *t, n)),
    }
}

impl State {
    fn new(esp: Id) -> State {
        State {
            regs: vec![],
            slots: HashMap::new(),
            esp,
            kills: vec![],
            fst: vec![],
            flags: None,
            fsw: None,
            last: None,
            pushed: vec![],
        }
    }
}

/// `movs`, `stos`, .. and the bytes of one element, of a string instruction with or without a rep prefix.
fn string_op(mn: &str) -> Option<(&str, i64)> {
    let mn = match mn.split_once(' ') {
        Some((p, rest)) if p.starts_with("rep") => rest,
        Some(_) => return None,
        None => mn,
    };
    let size = match mn.as_bytes().last()? {
        b'b' => 1,
        b'w' => 2,
        b'd' => 4,
        b'q' => 8,
        _ => return None,
    };
    let kind = &mn[..mn.len() - 1];
    matches!(kind, "movs" | "stos" | "cmps" | "scas" | "lods").then_some((kind, size))
}

/// f(i?)(add|sub|subr|mul|div|divr)(p?): (integer operand, the operation, operands reversed, pops)
fn x87_arith(mn: &str) -> Option<(bool, Sym, bool, bool)> {
    let t = mn.strip_prefix('f')?;
    let (int, t) = t.strip_prefix('i').map_or((false, t), |t| (true, t));
    let (p, t) = t.strip_suffix('p').map_or((false, t), |t| (true, t));
    let (name, r) = match t {
        "add" => (s::FADD, false),
        "sub" => (s::FSUB, false),
        "subr" => (s::FSUB, true),
        "mul" => (s::FMUL, false),
        "div" => (s::FDIV, false),
        "divr" => (s::FDIV, true),
        _ => return None,
    };
    Some((int, name, r, p))
}

/// f(u?)com(i?)(p{0,2}): (sets the processor's flags, values popped)
fn x87_compare(mn: &str) -> Option<(bool, usize)> {
    let t = mn.strip_prefix('f')?;
    let t = t.strip_prefix('u').unwrap_or(t).strip_prefix("com")?;
    let (i, t) = t.strip_prefix('i').map_or((false, t), |t| (true, t));
    match t {
        "" | "p" | "pp" => Some((i, t.len())),
        _ => None,
    }
}

fn sse_arith(mn: &str) -> Option<Sym> {
    if !["ss", "sd", "ps", "pd"].iter().any(|e| mn.ends_with(e)) {
        return None;
    }
    Some(match &mn[..mn.len() - 2] {
        "add" => s::FADD,
        "sub" => s::FSUB,
        "mul" => s::FMUL,
        "div" => s::FDIV,
        "min" => s::FMIN,
        "max" => s::FMAX,
        _ => return None,
    })
}

/// codeflow.import_name: the import a `__imp_` symbol of an object names, as the image's import table spells it.
fn import_name(sym: &str) -> &str {
    let n = &sym[6..];
    if n.starts_with('?') {
        return n;
    }
    let n = n.strip_prefix('_').unwrap_or(n);
    match n.rsplit_once('@') {
        Some((name, k)) if !k.is_empty() && k.bytes().all(|c| c.is_ascii_digit()) => name,
        _ => n,
    }
}

/// The bytes of a constant from its symbol: `__real@3f800000`.
fn real_name(t: &str) -> Option<Vec<u8>> {
    let h = t.trim_start_matches('_').strip_prefix("real@")?;
    if h.is_empty() || h.len() % 2 == 1 || !h.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let b: Option<Vec<u8>> = (0..h.len() / 2).map(|n| u8::from_str_radix(&h[2 * n..2 * n + 2], 16).ok()).collect();
    b.map(|b| b.into_iter().rev().collect())
}

fn word_text(t: &str) -> bool {
    !t.is_empty() && t.chars().all(|c| c.is_alphanumeric() || c == '_')
}

/// (?:__imp_)?[_@]?_?\w+@(\d+): the bytes of a __stdcall or __fastcall function's parameters, from its name.
fn decorated_pop(n: &str) -> Option<i64> {
    let (name, k) = n.rsplit_once('@')?;
    let k = k.parse::<i64>().ok().filter(|_| k.bytes().all(|c| c.is_ascii_digit()))?;
    let plain = |t: &str| word_text(t.strip_prefix('@').unwrap_or(t));
    (plain(name) || name.strip_prefix("__imp_").is_some_and(plain)).then_some(k)
}

/// judge.convention(name, ..)[0] == "cdecl"
fn is_cdecl(name: &str) -> bool {
    let n = name.strip_prefix("__imp_").unwrap_or(name);
    if n.starts_with('?') {
        let Some(k) = n.find("@@") else { return true };
        let t = &n.as_bytes()[k + 2..];
        let cc = match t.first() {
            None => return true,
            Some(b'Y' | b'C' | b'D' | b'K' | b'L' | b'S' | b'T') => t.get(1),
            _ => t.get(2),
        };
        return !matches!(cc, Some(b'E'..=b'J'));
    }
    match n.rsplit_once('@') {
        Some((t, k)) if !k.is_empty() && k.bytes().all(|c| c.is_ascii_digit()) => {
            !(t.starts_with('_') && t.len() > 1 && word_text(t) || t.strip_prefix('@').is_some_and(word_text))
        }
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::code::decode;

    #[test]
    fn avx2_vex_and_ymm_flow() {
        // x64 AVX2 sequence:
        //   c5 fc 10 01          vmovups ymm0, [rcx]
        //   c5 fc 58 c1          vaddps  ymm0, ymm0, ymm1
        //   c5 f2 59 c2          vmulss  xmm0, xmm1, xmm2
        //   c5 e0 57 db          vxorps  xmm3, xmm3, xmm3
        //   c5 f8 2f c3          vcomiss xmm0, xmm3
        //   77 02                ja      +2
        //   c5 fa 10 c3          vmovss  xmm0, xmm3 (actually 2-op vmovss xmm0, [rdx]: c5 fa 10 02)
        //   c3                   ret
        let code: &[u8] = &[
            0xc5, 0xfc, 0x10, 0x01,
            0xc5, 0xfc, 0x58, 0xc1,
            0xc5, 0xf2, 0x59, 0xc2,
            0xc5, 0xe0, 0x57, 0xdb,
            0xc5, 0xf8, 0x2f, 0xc3,
            0xc3,
        ];
        let mut ar = Arena::new();
        let ins = decode(&mut ar, code, 0x1000, Arch::X64, &HashMap::new());
        let data = HashMap::new();
        let mut f = analyse(&mut ar, &ins, 0x1000, Arch::X64, None, &|_| None, &data).expect("analyse");

        // ymm0 holds fadd(ld(rcx), init(ymm1))
        let ymm0 = f.end_value(&mut ar, 0x1000, Place::Reg(Sym::new("ymm0"))).expect("ymm0");
        assert_eq!(ar.op_name(ymm0), Some(s::FADD));

        // xmm0 holds fmul(init(xmm1), init(xmm2))
        let xmm0 = f.end_value(&mut ar, 0x1000, Place::Reg(s::XMM0)).expect("xmm0");
        assert_eq!(ar.op_name(xmm0), Some(s::FMUL));

        // xmm3 zeroed via vxorps xmm3, xmm3, xmm3 -> 0.0
        let xmm3 = f.end_value(&mut ar, 0x1000, Place::Reg(s::XMM3)).expect("xmm3");
        assert_eq!(ar.node(xmm3), Node::K(s::F0));

        // vcomiss sets Fcmp flags
        assert!(matches!(f.end(0x1000).and_then(|st| st.flags), Some(Flags::Fcmp(..))));
    }
}
