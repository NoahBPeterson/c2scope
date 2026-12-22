//! What a hit looks like in the caller (inlinefind.py's Caller, args_text, missing_text, confidence): where its code
//! lies, what each parameter is there, where the result goes.
use crate::code::Insns;
use crate::expr::{Arena, Arg, Id, Key, Node, M32};
use crate::flow::{frame, Func};
use crate::pattern::{kinds, Helper, Item};
use crate::search::{Found, Hit, Walk};
use crate::slim::{Arch, Place, Slim};
use crate::sym::{s, Sym};
use std::collections::{HashMap, HashSet};

const X86: [Sym; 7] = [s::EAX, s::ECX, s::EDX, s::EBX, s::ESI, s::EDI, s::EBP];
const X64: [Sym; 15] = [
    s::EAX, s::ECX, s::EDX, s::EBX, s::ESI, s::EDI, s::EBP, s::R8, s::R9, s::R10, s::R11, s::R12, s::R13, s::R14, s::R15,
];

/// The function searched, analysed with its states kept.
pub struct Caller<'a> {
    pub a: &'a mut Func,
    pub slim: &'a Slim,
    pub ins: &'a Insns,
    found: HashMap<Id, Vec<u32>>,
    block_of: HashMap<u32, u32>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Const {
    Int(u32),
    Name(Sym),
}

impl<'a> Caller<'a> {
    pub fn new(a: &'a mut Func, slim: &'a Slim, ins: &'a Insns) -> Caller<'a> {
        let (mut found, mut block_of) = (HashMap::<Id, Vec<u32>>::new(), HashMap::new());
        for b in &slim.blocks {
            for v in &b.vals {
                found.entry(v.v).or_default().push(v.at);
            }
            for i in a.insns_of(b.start) {
                block_of.insert(*i, b.start);
            }
        }
        Caller { a, slim, ins, found, block_of }
    }

    fn regs(&self) -> &'static [Sym] {
        if self.slim.arch == Arch::X64 {
            &X64
        } else {
            &X86
        }
    }

    fn named(&self, r: Sym) -> String {
        let t = r.as_str();
        if self.slim.arch == Arch::X64 && t.starts_with('e') {
            format!("r{}", &t[1..])
        } else {
            t.to_string()
        }
    }

    /// Frame offset `off` as an instruction of block b would write it.
    fn slot(&self, ar: &Arena, off: i64, b: u32) -> String {
        let r = if self.slim.arch == Arch::X64 { "rsp" } else { "esp" };
        match self.a.end(b).and_then(|e| frame(ar, e.esp)) {
            None => format!("[frame{off:+}]"),
            Some(d) if off >= d => format!("[{r}+0x{:x}]", off - d),
            Some(d) => format!("[{r}-0x{:x}]", d - off),
        }
    }

    fn end_value(&mut self, ar: &mut Arena, b: u32, r: Sym) -> Option<Id> {
        self.a.end_value(ar, b, Place::Reg(r))
    }

    fn register(&mut self, ar: &mut Arena, e: Id, at: &[u32]) -> Option<String> {
        for &x in at {
            for &r in self.regs() {
                if self.end_value(ar, x, r) == Some(e) || self.a.entry_value(ar, x, Place::Reg(r)) == Some(e) {
                    return Some(self.named(r));
                }
            }
        }
        None
    }

    /// The value e the way the code around the blocks `at` has it: a register, a memory operand, a constant.
    fn text(&mut self, ar: &mut Arena, e: Id, at: &[u32], depth: u32) -> String {
        let b = at[0];
        match ar.node(e) {
            Node::C(v) if v < 10 => return v.to_string(),
            Node::C(v) if v < 0xffff_0000 => return format!("0x{v:x}"),
            Node::C(v) => return format!("-0x{:x}", v.wrapping_neg()),
            Node::K(t) => return t.as_str().to_string(),
            Node::A(k, _) if k == kinds().local => return "a local of the caller".into(),
            _ => (),
        }
        if let Some(f) = frame(ar, e) {
            return format!("&{}", self.slot(ar, f, b));
        }
        if depth > 0 {
            if let Some(r) = self.register(ar, e, at) {
                return r;
            }
        }
        match ar.node(e) {
            Node::Ld(bits, a) => {
                let w = match bits {
                    8 => "byte ",
                    16 => "word ",
                    64 => "qword ",
                    _ => "",
                };
                return format!("{w}[{}]", self.text(ar, a, at, depth + 1));
            }
            Node::Sum(c0, _) => {
                let (_, ts) = ar.lin(e);
                for &x in at {
                    for &r in self.regs() {
                        let Some(v) = self.end_value(ar, x, r) else { continue };
                        if !matches!(ar.node(v), Node::Sum(..) | Node::Ld(..) | Node::A(..)) {
                            continue;
                        }
                        let (vc, vt) = ar.lin(v);
                        if vt.len() == ts.len() && vt.iter().all(|t| ts.contains(t)) {
                            let d = c0.wrapping_sub(vc);
                            return self.named(r) + &step(d);
                        }
                    }
                }
                let terms = ar.terms(e).to_vec();
                let parts: Vec<String> = terms
                    .into_iter()
                    .map(|(c, t)| {
                        let k = if c != 1 { format!("{}*", c as i32) } else { String::new() };
                        k + &self.text(ar, t, at, depth + 1)
                    })
                    .collect();
                return parts.join("+") + &step(c0);
            }
            _ => (),
        }
        if let Some(r) = self.register(ar, e, at) {
            return r;
        }
        match ar.node(e) {
            Node::A(s::INIT, Key::Str(p)) => format!("{} at entry", self.named(p)),
            Node::A(s::INIT, Key::Slot(p)) if p >= 4 && self.slim.arch == Arch::X86 => {
                format!("the caller's stack argument {}", (p - 4).div_euclid(4))
            }
            Node::A(s::INIT, _) => "a local".into(),
            Node::A(s::RET | s::FRET, Key::Int(a)) => format!("the result of the call at {a:x}"),
            Node::A(s::PHI, Key::AtStr(_, p)) => self.named(p),
            Node::A(s::PHI, Key::AtSlot(_, off)) => self.slot(ar, off, b),
            Node::A(s::PHI, _) => "st".into(),
            Node::A(s::BIG, Key::Int(n)) if depth < 4 => match self.slim.big.get(n as usize) {
                Some(x) => self.text(ar, *x, at, depth + 1),
                None => "?".into(),
            },
            Node::A(..) => "?".into(),
            _ if depth > 3 => "..".into(),
            Node::Op(name, _) => {
                let args = ar.args(e).to_vec();
                let parts: Vec<String> = args
                    .into_iter()
                    .map(|a| match a {
                        Arg::E(x) => self.text(ar, x, at, depth + 1),
                        Arg::I(i) => i.to_string(),
                        Arg::S(t) => t.as_str().to_string(),
                    })
                    .collect();
                format!("{}({})", name.as_str(), parts.join(", "))
            }
            Node::Cond(cc, _, _) => {
                let (Some(x), Some(y)) = (ar.arg(e, 0), ar.arg(e, 1)) else { return "?".into() };
                let o = match cc {
                    s::E => "==",
                    s::NE => "!=",
                    s::B | s::L => "<",
                    s::A | s::G => ">",
                    s::AE | s::GE => ">=",
                    s::BE | s::LE => "<=",
                    cc => cc.as_str(),
                };
                let x = self.text(ar, x, at, depth + 1);
                format!("{x} {o} {}", self.text(ar, y, at, depth + 1))
            }
            _ => "?".into(),
        }
    }

    /// [(first, past the last)] of the instructions that belong to the copy.
    pub fn ranges(&self, ar: &Arena, w: &Walk) -> Vec<(u32, u32)> {
        let bound: HashSet<Id> = w.s.b.iter().map(|x| x.1).filter(|c| !ar.is_c(*c)).collect();
        // block -> its last matched instruction: what the copy reads it reads before that (a later load of the same
        // place belongs to the code behind it)
        let mut last: HashMap<Option<u32>, u32> = HashMap::new();
        for x in &w.at {
            let l = last.entry(self.block_of.get(x).copied()).or_insert(0);
            *l = (*l).max(*x);
        }
        let mut at: HashSet<u32> = w.at.iter().copied().collect();
        let (mut seen, mut todo) = (HashSet::new(), w.exprs.clone());
        while let Some(e) = todo.pop() {
            let n = ar.node(e);
            if bound.contains(&e) || matches!(n, Node::A(..) | Node::C(_) | Node::K(_)) || !seen.insert(e) {
                continue;
            }
            for x in self.found.get(&e).into_iter().flatten() {
                if last.get(&self.block_of.get(x).copied()).is_some_and(|l| x <= l) {
                    at.insert(*x);
                }
            }
            match n {
                Node::Ld(_, a) => todo.push(a),
                Node::Sum(..) => todo.extend(ar.terms(e).iter().map(|x| x.1)),
                _ => todo.extend(ar.args(e).iter().filter_map(|x| x.id())),
            }
        }
        let mut at: Vec<u32> = at.into_iter().collect();
        at.sort_unstable();
        let mut out: Vec<(u32, u32)> = vec![];
        for x in at {
            let end = x + self.ins.get(x).map_or(0, |i| i.size as u32);
            match out.last_mut() {
                Some(l) if x as i64 - l.1 as i64 <= 16 => l.1 = l.1.max(end),
                _ => out.push((x, end)),
            }
        }
        out
    }

    /// Is most of the function this code? Then the two are more likely variants of one source than caller and inline.
    pub fn twin(&self, ranges: &[(u32, u32)]) -> bool {
        let n = ranges.iter().map(|(lo, hi)| self.ins.iter().filter(|i| *lo <= i.addr && i.addr < *hi).count()).sum::<usize>();
        n as f64 > 0.6 * self.ins.len() as f64
    }

    /// Where the candidate's result goes, and whether nothing tells its results apart.
    pub fn result(&mut self, ar: &mut Arena, w: &Walk) -> (String, bool) {
        let mut ex: Vec<((Option<u32>, u32), Const)> = vec![];
        for x in &w.exits {
            let Some(mut v) = x.v else { continue };
            let sym = |ar: &Arena, v: Id| match ar.node(v) {
                Node::A(k, Key::Str(n)) if k == kinds().sym || k == s::SYM => Some(n),
                _ => None,
            };
            if matches!(ar.node(v), Node::A(k, _) if k == kinds().sym) {
                v = w.s.get(v).unwrap_or(v);
            }
            let c = match (ar.as_c(v), sym(ar, v)) {
                (Some(k), _) => Const::Int(k),
                (_, Some(n)) => Const::Name(n),
                _ => continue,
            };
            match ex.iter_mut().find(|e| e.0 == (x.src, x.cs)) {
                Some(e) => e.1 = c,
                None => ex.push(((x.src, x.cs), c)),
            }
        }
        if let Some((_, at, place)) = w.valued {
            let t = match place {
                Found::Branch => format!("tested directly by the branch at {at:x}"),
                Found::At(Place::Reg(s::ST)) => format!("left in st(0) at {at:x}"),
                Found::At(Place::None) => format!("used in place at {at:x}"),
                Found::At(Place::Reg(r)) => format!("in {} at {at:x}", self.named(r)),
                Found::At(Place::Slot(off)) => {
                    let b = self.block_of.get(&at).copied().unwrap_or(self.slim.entry);
                    format!("in {} at {at:x}", self.slot(ar, off, b))
                }
            };
            return (t, false);
        }
        if ex.iter().all(|e| e.1 == ex[0].1) {
            return (String::new(), false);
        }
        let chains: Vec<Vec<u32>> =
            ex.iter().map(|((src, cs), _)| src.iter().copied().chain(self.slim.seg(*cs).chain.iter().copied()).collect()).collect();
        let join = chains[0].iter().skip(1).copied().find(|b| chains.iter().all(|c| c.iter().skip(1).any(|x| x == b)));
        let Some(join) = join else {
            let mut t: Vec<(String, Const, u32)> = ex
                .iter()
                .map(|((_, cs), v)| {
                    let k = match v {
                        Const::Int(i) => i.to_string(),
                        Const::Name(n) => {
                            let mut o = String::new();
                            crate::expr::repr_text(n.as_str(), &mut o);
                            o
                        }
                    };
                    (format!("({k}, {cs})"), *v, *cs)
                })
                .collect();
            t.sort_by(|a, b| a.0.cmp(&b.0));
            let mut by: Vec<(Const, Vec<u32>)> = vec![];
            for (_, v, b) in t {
                match by.iter_mut().find(|x| x.0 == v) {
                    Some(x) if x.1.contains(&b) => (),
                    Some(x) => x.1.push(b),
                    None => by.push((v, vec![b])),
                }
            }
            let clash = by[0].1.iter().any(|b| by[1].1.contains(b));
            let parts: Vec<String> = by
                .into_iter()
                .map(|(v, mut bs)| {
                    bs.sort_unstable();
                    let v = match v {
                        Const::Int(i) => (i as i32).to_string(),
                        Const::Name(n) => n.as_str().to_string(),
                    };
                    format!("{v} goes to {}", bs.iter().map(|b| format!("{b:x}")).collect::<Vec<_>>().join("/"))
                })
                .collect();
            return (format!("no value made: {}", parts.join(", ")), clash);
        };
        let pre: Vec<u32> = chains.iter().map(|c| c[c.iter().skip(1).position(|x| *x == join).unwrap_or(0)]).collect();
        let mut slots: Vec<i64> = chains.iter().flatten().filter_map(|b| self.a.end(*b)).flat_map(|e| e.slots.keys().copied()).collect();
        slots.sort_unstable();
        slots.dedup();
        let places: Vec<Place> = self.regs().iter().map(|r| Place::Reg(*r)).chain(slots.into_iter().map(Place::Slot)).collect();
        for place in places {
            let ok = ex.iter().zip(&pre).all(|((_, v), b)| {
                let Some(mut x) = self.a.end_value(ar, *b, place) else { return false };
                if ar.is_op(x, s::MERGE) {
                    match ar.arg(x, 3) {
                        Some(y) => x = y,
                        None => return false,
                    }
                }
                match (ar.as_c(x), v) {
                    (Some(k), Const::Int(v)) => (k ^ v) & 0xff == 0,
                    (Some(k), Const::Name(_)) => k > 0xffff,
                    (None, Const::Name(n)) => ar.as_sym(x) == Some(*n),
                    _ => false,
                }
            });
            if ok {
                let t = match place {
                    Place::Slot(off) => self.slot(ar, off, pre[0]),
                    Place::Reg(r) => self.named(r),
                    Place::None => String::new(),
                };
                return (format!("in {t} from {join:x} on"), false);
            }
        }
        (format!("both results lead to {join:x} and no register or slot tells them apart"), true)
    }

    /// `arg 0 = [esi+0x2c]` for each parameter the match has seen.
    pub fn args(&mut self, ar: &mut Arena, w: &Walk) -> Vec<String> {
        let Some(b) = w.at.iter().min().and_then(|x| self.block_of.get(x)).copied() else { return vec![] };
        let x64 = self.slim.arch == Arch::X64;
        let word = if x64 { 8 } else { 4 };
        let mut names: Vec<(i64, String, Id)> = vec![];
        for (v, c) in &w.s.b {
            let Node::A(k, p) = ar.node(*v) else { continue };
            if k != kinds().init {
                continue;
            }
            match p {
                Key::Slot(off) => {
                    let n = (off - word).div_euclid(word);
                    if n >= 0 {
                        names.push((n + 1, format!("arg {n}"), *c));
                    }
                }
                Key::Str(r) if x64 => match [s::ECX, s::EDX, s::R8, s::R9].iter().position(|x| *x == r) {
                    Some(k) => names.push((k as i64, format!("arg {k} ({})", self.named(r)), *c)),
                    None => names.push((9, r.as_str().to_string(), *c)),
                },
                Key::Str(s::ECX) => names.push((0, "this / ecx".into(), *c)),
                Key::Str(s::EDX) => names.push((0, "edx".into(), *c)),
                Key::Str(r) => names.push((50, r.as_str().to_string(), *c)),
                _ => (),
            }
        }
        names.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let mut at = vec![b];
        at.extend(w.blocks.iter().skip(1).take(2));
        names.into_iter().map(|(_, n, c)| format!("{n} = {}", self.text(ar, c, &at, 0))).collect()
    }
}

fn step(d: u32) -> String {
    match d {
        0 => String::new(),
        d if d < 1 << 31 => format!("+0x{d:x}"),
        d => format!("-0x{:x}", (M32 - d) + 1),
    }
}

/// high / medium / low (measured: docs/c2/inlinefind.md section 5).
pub fn confidence(evidence: f64, ratio: f64, clash: bool, twin: bool) -> &'static str {
    if clash || ratio < 0.8 || evidence < 14.0 {
        "low"
    } else if evidence >= 20.0 && ratio >= 0.95 && !twin {
        "high"
    } else {
        "medium"
    }
}

pub fn missing(h: &Helper, x: &Hit) -> Vec<String> {
    x.w.missing
        .iter()
        .map(|i| match i {
            Item::C(b) => format!("the test at +{:x}", h.segs.get(b).map_or(*b, |g| g.last).wrapping_sub(h.entry)),
            Item::E(b, n) => {
                let (kind, at) = h.segs.get(b).and_then(|g| g.raw.get(*n as usize)).copied().unwrap_or(("rep", 0));
                let kind = if kind == "st" { "store" } else { kind };
                format!("the {kind} at +{:x}", at.wrapping_sub(h.entry) & 0xf_ffff)
            }
            Item::R(_) => "the returned value".into(),
        })
        .collect()
}
