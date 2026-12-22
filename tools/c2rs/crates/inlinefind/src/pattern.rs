//! A candidate as a pattern (inlinefind.py's `pat` and `Helper`): its own inputs, call results, joins and frame
//! addresses are variables, atoms whose kind starts with `?`.
use crate::expr::{Arena, Arg, Id, Key, Node};
use crate::index::{subexprs, Ctx, FKey, Feature};
use crate::slim::{Event, Slim, Term};
use crate::sym::{s, Sym};
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

/// No block: a branch whose target is not known (Python's None).
pub const NOWHERE: u32 = u32::MAX;

macro_rules! kinds {
    ($($f:ident = $t:expr),* $(,)?) => {
        /// The kinds of atoms only the matcher makes.
        #[derive(Clone, Copy)]
        pub struct Kinds { $(pub $f: Sym),* }
        pub fn kinds() -> &'static Kinds {
            static K: OnceLock<Kinds> = OnceLock::new();
            K.get_or_init(|| Kinds { $($f: Sym::new($t)),* })
        }
    };
}
kinds! { loc = "?loc", sym = "?sym", init = "?init", ret = "?ret", fret = "?fret", mem = "?mem", adr = "?adr", local = "local" }

#[inline]
pub fn is_var(ar: &Arena, e: Id) -> bool {
    matches!(ar.node(e), Node::A(k, _) if k.as_str().starts_with('?'))
}

/// The coefficient of a term in `lin(e)`, 0 when it is not there.
pub fn coef_of(ar: &Arena, e: Id, term: impl Fn(Id) -> bool) -> u32 {
    match ar.node(e) {
        Node::Sum(..) => ar.terms(e).iter().find(|(_, t)| term(*t)).map_or(0, |(c, _)| *c),
        Node::C(_) => 0,
        _ => term(e) as u32,
    }
}

pub type Names = HashMap<Sym, u32>;

/// pat(e, memo, resolve)
pub fn pat(ar: &mut Arena, e: Id, memo: &mut HashMap<Id, Id>, names: &Names) -> Id {
    if let Some(r) = memo.get(&e) {
        return *r;
    }
    let k = kinds();
    let r = match ar.node(e) {
        Node::C(_) | Node::K(_) => e,
        Node::A(kind, key) => {
            if ar.is_esp0(e) {
                ar.atom(k.loc, Key::Int(0))
            } else if kind == s::IMP {
                e
            } else if kind == s::SYM {
                match key {
                    Key::Str(n) if names.contains_key(&n) => {
                        let va = names[&n];
                        ar.c(va)
                    }
                    _ => ar.atom(k.sym, key),
                }
            } else {
                let q = Sym::new(&format!("?{}", kind.as_str()));
                ar.atom(q, key)
            }
        }
        Node::Sum(c, _) => {
            let ts = ar.terms(e).to_vec();
            let frame = ts.iter().any(|(n, t)| *n == 1 && ar.is_esp0(*t));
            let mut parts = vec![if frame { ar.atom(k.loc, Key::Int(c as i32 as i64)) } else { ar.c(c) }];
            for (n, t) in ts {
                if frame && ar.is_esp0(t) {
                    continue;
                }
                let p = pat(ar, t, memo, names);
                parts.push(ar.scale(p, n));
            }
            ar.add_all(&parts)
        }
        Node::Ld(bits, a) => {
            let a = pat(ar, a, memo, names);
            ar.ld(bits, a)
        }
        Node::Op(name, _) => {
            let args = pat_args(ar, e, memo, names);
            ar.raw_op(name, &args)
        }
        Node::Cond(cc, kind, _) => {
            let args = pat_args(ar, e, memo, names);
            ar.raw_cond(cc, kind, &args)
        }
    };
    memo.insert(e, r);
    r
}

fn pat_args(ar: &mut Arena, e: Id, memo: &mut HashMap<Id, Id>, names: &Names) -> Vec<Arg> {
    let args = ar.args(e).to_vec();
    args.into_iter()
        .map(|a| match a {
            Arg::E(x) => Arg::E(pat(ar, x, memo, names)),
            a => a,
        })
        .collect()
}

#[derive(Clone, Debug)]
pub enum PTerm {
    Cond { c: Id, taken: u32, other: u32 },
    Switch { x: Id, targets: Box<[u32]> },
    Ret { v: Option<Id> },
    Other,
}

/// A stretch of the candidate from one of its heads to the next branch.
#[derive(Clone, Debug)]
pub struct PSeg {
    /// (number in the candidate's stretch, event), the candidate's own locals left out
    pub events: Vec<(u32, Event)>,
    pub term: PTerm,
    pub succ: Vec<u32>,
    /// the raw events' kind and address, and the address of the last instruction (missing_text)
    pub raw: Vec<(&'static str, u32)>,
    pub last: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Item {
    /// the test that ends stretch .0
    C(u32),
    /// event .1 of stretch .0
    E(u32, u32),
    /// the value returned by stretch .0
    R(u32),
}

impl Item {
    pub fn block(self) -> u32 {
        match self {
            Item::C(b) | Item::E(b, _) | Item::R(b) => b,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Cond,
    Switch,
    Ret,
    Other,
}

/// What a stretch must contain for the candidate to start there: (its branch's tokens, each event's, how it ends).
#[derive(Clone, Debug)]
pub struct Need {
    pub cond: Vec<Feature>,
    pub events: Vec<Vec<Feature>>,
    pub kind: Kind,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Source {
    Image,
    Project,
}

impl Source {
    pub fn name(self) -> &'static str {
        match self {
            Source::Image => "image",
            Source::Project => "project",
        }
    }
}

/// Another candidate with the same code.
#[derive(Clone, Debug)]
pub struct Alias {
    pub name: Sym,
    pub va: Option<u32>,
    pub src: Source,
}

#[derive(Clone, Debug)]
pub struct Helper {
    pub name: Sym,
    pub va: Option<u32>,
    pub size: u32,
    pub src: Source,
    pub spliced: Vec<Sym>,
    pub same: Vec<Alias>,
    pub entry: u32,
    pub heads: Vec<u32>,
    pub segs: HashMap<u32, PSeg>,
    /// {item: bits} of the match with itself, in the order found; made by Search::prepare
    pub full: Vec<(Item, f64)>,
    pub whole: f64,
    pub need: HashMap<u32, Need>,
    pub feats: Vec<Feature>,
    pub solid: f64,
    pub fbits: f64,
    /// parameters it reads memory through
    pub ptrs: Vec<Id>,
    /// bits of the parts reached from each head
    pub reach: HashMap<u32, f64>,
    pub hbool: HashSet<u32>,
}

/// judge.returns, as far as Helper.result asks: Some(true) float, Some(false) another type, Err(()) void, None unknown.
fn returned(name: &str) -> Result<Option<bool>, ()> {
    if !name.starts_with('?') {
        return Ok(None);
    }
    let Some(k) = name.find("@@") else { return Ok(None) };
    let b = name.as_bytes();
    let Some(code) = b.get(k + 2) else { return Ok(None) };
    let mut j = if b"YCDKLST".contains(code) { k + 3 } else { k + 4 };
    j += 1;
    if b.get(j) == Some(&b'?') {
        j += 2;
    }
    Ok(match b.get(j) {
        Some(b'X') => return Err(()),
        Some(b'M' | b'N' | b'O') => Some(true),
        _ => Some(false),
    })
}

impl Helper {
    /// The candidate's stretches as patterns. `raw` is the analysed function; its values are not kept.
    pub fn new(ar: &mut Arena, name: Sym, va: Option<u32>, size: u32, src: Source, raw: &Slim, names: &Names, spliced: Vec<Sym>) -> Helper {
        let mut memo = HashMap::new();
        let empty = Names::new();
        let names = if src == Source::Project { names } else { &empty };
        let mut heads = vec![];
        let mut todo = std::collections::VecDeque::from([raw.entry]);
        while let Some(b) = todo.pop_front() {
            if heads.contains(&b) || raw.block(b).is_none() {
                continue;
            }
            heads.push(b);
            todo.extend(raw.seg(b).term.succ().into_iter().map(|x| x.unwrap_or(NOWHERE)));
        }
        let ret = if src == Source::Image { Ok(None) } else { returned(name.as_str()) };
        let mut segs = HashMap::new();
        for &b in &heads {
            let sg = raw.seg(b);
            let mut p = |ar: &mut Arena, e: Id| pat(ar, e, &mut memo, names);
            let mut events = vec![];
            for (n, e) in sg.events.iter().enumerate() {
                let q = match e {
                    Event::St { bits, a, v, at } => {
                        if coef_of(ar, *a, |t| ar.is_esp0(t)) == 1 {
                            continue; // the candidate's own locals
                        }
                        Event::St { bits: *bits, a: p(ar, *a), v: p(ar, *v), at: *at }
                    }
                    Event::Call { target, this, args, at } => Event::Call {
                        target: p(ar, *target),
                        this: p(ar, *this),
                        args: args.iter().map(|a| p(ar, *a)).collect(),
                        at: *at,
                    },
                    Event::Rep { kind, count, src, dst, at } => {
                        Event::Rep { kind: *kind, count: p(ar, *count), src: p(ar, *src), dst: p(ar, *dst), at: *at }
                    }
                };
                events.push((n as u32, q));
            }
            let term = match &sg.term {
                Term::Cond { c, taken, other, .. } => PTerm::Cond { c: p(ar, *c), taken: taken.unwrap_or(NOWHERE), other: *other },
                Term::Switch { x, targets, .. } => PTerm::Switch { x: p(ar, *x), targets: targets.clone() },
                Term::Ret { v, st, .. } => PTerm::Ret {
                    v: match ret {
                        Err(()) => None,
                        Ok(r) => Some(p(ar, if r != Some(false) { st.unwrap_or(*v) } else { *v })),
                    },
                },
                _ => PTerm::Other,
            };
            let raws = sg.events.iter().map(|e| (kind_name(e), e.at())).collect();
            let last = sg.chain.last().and_then(|x| raw.block(*x)).map_or(b, |x| x.last);
            let succ = sg.term.succ().into_iter().map(|x| x.unwrap_or(NOWHERE)).collect();
            segs.insert(b, PSeg { events, term, succ, raw: raws, last });
        }
        let mut h = Helper {
            name,
            va,
            size,
            src,
            spliced,
            same: vec![],
            entry: raw.entry,
            heads,
            segs,
            full: vec![],
            whole: 0.0,
            need: HashMap::new(),
            feats: vec![],
            solid: 0.0,
            fbits: 0.0,
            ptrs: vec![],
            reach: HashMap::new(),
            hbool: HashSet::new(),
        };
        h.features(ar, raw, names);
        h.pointers(ar);
        for &b in &h.heads {
            if let PTerm::Cond { taken, other, .. } = h.segs[&b].term {
                if [taken, other].iter().all(|x| matches!(h.segs.get(x), Some(PSeg { term: PTerm::Ret { .. }, .. }))) {
                    h.hbool.insert(b);
                }
            }
        }
        h
    }

    /// Its expressions put into another arena.
    pub fn map(&mut self, f: &mut impl FnMut(Id) -> Id) {
        for g in self.segs.values_mut() {
            for (_, e) in &mut g.events {
                match e {
                    Event::St { a, v, .. } => (*a, *v) = (f(*a), f(*v)),
                    Event::Call { target, this, args, .. } => {
                        (*target, *this) = (f(*target), f(*this));
                        args.iter_mut().for_each(|a| *a = f(*a));
                    }
                    Event::Rep { count, src, dst, .. } => (*count, *src, *dst) = (f(*count), f(*src), f(*dst)),
                }
            }
            match &mut g.term {
                PTerm::Cond { c: e, .. } | PTerm::Switch { x: e, .. } | PTerm::Ret { v: Some(e) } => *e = f(*e),
                _ => (),
            }
        }
        self.ptrs.iter_mut().for_each(|e| *e = f(*e));
    }

    /// Helper.features and the tokens of Search.prepare.
    fn features(&mut self, ar: &Arena, raw: &Slim, names: &Names) {
        let imps: HashSet<Sym> = raw
            .blocks
            .iter()
            .flat_map(|b| &b.events)
            .filter_map(|e| match e {
                Event::Call { target, .. } => match ar.node(*target) {
                    Node::A(s::IMP, Key::Str(n)) => Some(n),
                    _ => None,
                },
                _ => None,
            })
            .collect();
        let mut set = HashSet::new();
        for &b in &self.heads {
            let sg = raw.seg(b);
            let own = |e: &Event| matches!(e, Event::St { a, .. } if coef_of(ar, *a, |t| ar.is_esp0(t)) == 1);
            let mut out = vec![];
            let evs: Vec<&Event> = sg.events.iter().filter(|e| !own(e)).collect();
            events_features(ar, evs.iter().copied(), &mut out);
            if let Term::Ret { v, st, .. } = &sg.term {
                subexprs(ar, *v, Ctx::Val, &mut out);
                if let Some(x) = st {
                    subexprs(ar, *x, Ctx::Val, &mut out);
                }
            }
            term_features(ar, &sg.term, &mut out);
            // the callees the project names at their addresses in the image; a callee without one is left out
            let resolved = |f: Feature| match f {
                Feature { ctx: Ctx::Call, k: FKey::S(n) } if !imps.contains(&n) => names.get(&n).map(|va| Feature::int(Ctx::Call, *va)),
                f => Some(f),
            };
            set.extend(out.into_iter().filter(|f| f.ctx != Ctx::Op).filter_map(resolved));
            let mut c = vec![];
            term_features(ar, &sg.term, &mut c);
            let events = evs
                .iter()
                .map(|e| {
                    let mut o = vec![];
                    events_features(ar, std::iter::once(*e), &mut o);
                    tokens(o).into_iter().filter_map(resolved).collect()
                })
                .collect();
            let kind = match self.segs[&b].term {
                PTerm::Cond { .. } => Kind::Cond,
                PTerm::Switch { .. } => Kind::Switch,
                PTerm::Ret { .. } => Kind::Ret,
                PTerm::Other => Kind::Other,
            };
            self.need.insert(b, Need { cond: tokens(c).into_iter().filter_map(resolved).collect(), events, kind });
        }
        self.feats = set.into_iter().collect();
        self.feats.sort_by(by_name);
    }

    fn pointers(&mut self, ar: &Arena) {
        let mut out = vec![];
        for b in &self.heads {
            let sg = &self.segs[b];
            for (_, e) in &sg.events {
                match e {
                    Event::St { a, v, .. } => {
                        read_through(ar, *a, &mut out);
                        read_through(ar, *v, &mut out);
                    }
                    Event::Call { target, this, args, .. } => {
                        read_through(ar, *target, &mut out);
                        read_through(ar, *this, &mut out);
                        args.iter().for_each(|a| read_through(ar, *a, &mut out));
                    }
                    Event::Rep { count, src, dst, .. } => [count, src, dst].iter().for_each(|a| read_through(ar, **a, &mut out)),
                }
            }
            match &sg.term {
                PTerm::Cond { c: e, .. } | PTerm::Switch { x: e, .. } | PTerm::Ret { v: Some(e) } => read_through(ar, *e, &mut out),
                _ => (),
            }
        }
        self.ptrs = out;
    }

    /// The candidate's code with names left out (key_of): two functions with one key cannot be told apart.
    pub fn key(&self, ar: &Arena) -> Vec<u8> {
        let mut num: HashMap<Id, u32> = HashMap::new();
        let mut o = String::new();
        let order: HashMap<u32, usize> = self.heads.iter().enumerate().map(|(n, b)| (*b, n)).collect();
        for b in &self.heads {
            let sg = &self.segs[b];
            for (_, e) in &sg.events {
                match e {
                    Event::St { bits, a, v, .. } => {
                        o.push_str(&format!("s{bits} "));
                        key_expr(ar, *a, &mut num, &mut o);
                        key_expr(ar, *v, &mut num, &mut o);
                    }
                    Event::Call { target, this, args, .. } => {
                        o.push_str(&format!("c{} ", args.len()));
                        for x in [target, this].into_iter().chain(args.iter()) {
                            key_expr(ar, *x, &mut num, &mut o);
                        }
                    }
                    Event::Rep { kind, count, src, dst, .. } => {
                        o.push_str(&format!("r{} ", kind.0));
                        for x in [count, src, dst] {
                            key_expr(ar, *x, &mut num, &mut o);
                        }
                    }
                }
            }
            let to = |x: &u32| order.get(x).map_or(-1, |n| *n as i64);
            match &sg.term {
                PTerm::Cond { c, taken, other } => {
                    o.push('?');
                    key_expr(ar, *c, &mut num, &mut o);
                    if *taken == NOWHERE {
                        o.push_str(&format!("{};", to(other)));
                    } else {
                        o.push_str(&format!("{},{};", to(taken), to(other)));
                    }
                }
                PTerm::Switch { x, .. } => {
                    o.push('w');
                    key_expr(ar, *x, &mut num, &mut o);
                    o.push(';');
                }
                PTerm::Ret { v } => {
                    o.push('=');
                    if let Some(v) = v {
                        key_expr(ar, *v, &mut num, &mut o);
                    }
                    o.push(';');
                }
                PTerm::Other => o.push('.'),
            }
        }
        o.into_bytes()
    }
}

pub fn kind_name(e: &Event) -> &'static str {
    match e {
        Event::St { .. } => "st",
        Event::Call { .. } => "call",
        Event::Rep { .. } => "rep",
    }
}

fn key_expr(ar: &Arena, e: Id, num: &mut HashMap<Id, u32>, o: &mut String) {
    use std::fmt::Write;
    let _ = match ar.node(e) {
        Node::A(s::IMP, Key::Str(n)) => write!(o, "m{} ", n.0),
        Node::A(..) => {
            let n = num.len() as u32;
            write!(o, "v{} ", num.entry(e).or_insert(n))
        }
        Node::C(k) => write!(o, "{k:x} "),
        Node::K(t) => write!(o, "k{} ", t.0),
        Node::Ld(bits, a) => {
            let _ = write!(o, "l{bits} ");
            key_expr(ar, a, num, o);
            Ok(())
        }
        Node::Sum(c, _) => {
            let _ = write!(o, "+{:x}/{} ", c, ar.terms(e).len());
            for (k, t) in ar.terms(e) {
                let _ = write!(o, "*{k:x} ");
                key_expr(ar, *t, num, o);
            }
            Ok(())
        }
        Node::Op(..) | Node::Cond(..) => {
            let _ = match ar.node(e) {
                Node::Op(n, _) => write!(o, "o{}/{} ", n.0, ar.args(e).len()),
                Node::Cond(c, k, _) => write!(o, "j{},{}/{} ", c.0, k.0, ar.args(e).len()),
                _ => Ok(()),
            };
            for a in ar.args(e) {
                match a {
                    Arg::E(x) => key_expr(ar, *x, num, o),
                    Arg::I(i) => {
                        let _ = write!(o, "i{i} ");
                    }
                    Arg::S(t) => {
                        let _ = write!(o, "s{} ", t.0);
                    }
                }
            }
            Ok(())
        }
    };
}

/// Search.pointers' inner walk.
fn read_through(ar: &Arena, e: Id, out: &mut Vec<Id>) {
    match ar.node(e) {
        Node::Ld(_, a) => {
            let mut look = |t: Id| {
                if matches!(ar.node(t), Node::A(k, _) if k == kinds().init) && !out.contains(&t) {
                    out.push(t);
                }
            };
            match ar.node(a) {
                Node::Sum(..) => ar.terms(a).iter().for_each(|(_, t)| look(*t)),
                Node::C(_) => (),
                _ => look(a),
            }
            read_through(ar, a, out);
        }
        Node::Sum(..) => ar.terms(e).iter().for_each(|(_, t)| read_through(ar, *t, out)),
        Node::Op(..) | Node::Cond(..) => ar.args(e).iter().filter_map(|a| a.id()).for_each(|a| read_through(ar, a, out)),
        _ => (),
    }
}

/// index::features of events that need not lie side by side.
pub fn events_features<'a>(ar: &Arena, events: impl Iterator<Item = &'a Event>, out: &mut Vec<Feature>) {
    for e in events {
        out.extend(crate::index::features(ar, std::slice::from_ref(e), &[], &Term::End));
    }
}

pub fn term_features(ar: &Arena, t: &Term, out: &mut Vec<Feature>) {
    out.extend(crate::index::features(ar, &[], &[], t));
}

/// The order of Python's sorted(key=(context name, is a string, key)): sums of floats depend on it.
pub fn by_name(a: &Feature, b: &Feature) -> std::cmp::Ordering {
    use std::cmp::Ordering::*;
    a.ctx.name().cmp(b.ctx.name()).then_with(|| match (a.k, b.k) {
        (FKey::I(x), FKey::I(y)) => x.cmp(&y),
        (FKey::S(x), FKey::S(y)) => x.as_str().cmp(y.as_str()),
        (FKey::I(_), _) => Less,
        _ => Greater,
    })
}

/// tokens(): the features a start is looked up by, each once.
pub fn tokens(fs: Vec<Feature>) -> Vec<Feature> {
    let mut out: Vec<Feature> = vec![];
    for f in fs {
        let keep = match f.ctx {
            Ctx::Call | Ctx::Cmp | Ctx::Mask | Ctx::Fk | Ctx::Sh => true,
            Ctx::Op => matches!(f.k, FKey::S(s::SWITCH | s::ICALL)),
            _ => false,
        };
        if keep && !out.contains(&f) {
            out.push(f);
        }
    }
    out
}
