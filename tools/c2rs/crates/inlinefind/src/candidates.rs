//! The candidates of both sources, one per code, those that would match by chance left out (Finder.collect).
use crate::expr::{Arena, Arg, Id, Node};
use crate::pattern::{Alias, Helper, Names, Source};
use crate::search::Matcher;
use crate::slim::Slim;
use crate::sym::Sym;
use std::collections::{HashMap, HashSet};

/// A candidate whose own code is worth fewer bits than this is not searched.
pub const MIN_BITS: f64 = 16.0;
pub const BITS_PER_BYTE: f64 = 0.25;

/// One function to make a candidate of.
pub struct Raw {
    pub src: Source,
    pub name: Sym,
    pub va: Option<u32>,
    pub size: u32,
    pub slim: Slim,
    pub spliced: Vec<Sym>,
}

/// A candidate made and measured in an arena of its own part of the work.
pub struct Made {
    h: Helper,
    key: Vec<u8>,
}

/// The candidate of a function, measured against itself.
pub fn make(ar: &mut Arena, m: &mut Matcher, names: &Names, r: Raw) -> Made {
    let mut h = Helper::new(ar, r.name, r.va, r.size, r.src, &r.slim, names, r.spliced);
    let key = h.key(ar);
    m.prepare(ar, &mut h, &r.slim);
    Made { h, key }
}

#[derive(Default)]
pub struct Collector {
    pub list: Vec<Helper>,
    /// code -> its candidate, None when it is too generic
    keys: HashMap<Vec<u8>, Option<usize>>,
    seen: HashSet<(bool, Sym)>,
    good: HashSet<(bool, Sym)>,
}

impl Collector {
    /// Take candidates in the order of the sources; `from` is the arena they were made in, `ar` the one they move to.
    pub fn take(&mut self, ar: &mut Arena, from: &Arena, made: Vec<Made>) {
        let mut moved = HashMap::new();
        for Made { mut h, key } in made {
            let me = (h.src == Source::Image, h.name);
            self.seen.insert(me);
            match self.keys.get(&key) {
                None => {
                    // worth little: generic; worth little for its size: most of it is code that cannot be compared
                    let big = h.whole >= MIN_BITS.max(BITS_PER_BYTE * h.size as f64);
                    self.keys.insert(key, big.then_some(self.list.len()));
                    if big {
                        h.map(&mut |e| copy(from, ar, e, &mut moved));
                        self.list.push(h);
                        self.good.insert(me);
                    }
                }
                Some(Some(n)) => {
                    self.good.insert(me);
                    let old = &mut self.list[*n];
                    if h.name != old.name && old.same.iter().all(|x| x.name != h.name) {
                        old.same.push(Alias { name: h.name, va: h.va, src: h.src });
                    }
                }
                Some(None) => (),
            }
        }
    }

    /// (names searched or left out, of these too generic)
    pub fn counts(&self) -> (usize, usize) {
        (self.seen.len(), self.seen.difference(&self.good).count())
    }
}

/// The expression e of one arena in another.
fn copy(from: &Arena, to: &mut Arena, e: Id, done: &mut HashMap<Id, Id>) -> Id {
    if let Some(r) = done.get(&e) {
        return *r;
    }
    let r = match from.node(e) {
        Node::C(k) => to.c(k),
        Node::K(t) => to.k(t),
        Node::A(k, key) => to.atom(k, key),
        Node::Sum(c, _) => {
            let t: Vec<(u32, Id)> = from.terms(e).iter().map(|(k, t)| (*k, copy(from, to, *t, done))).collect();
            to.raw_sum(c, &t)
        }
        Node::Ld(bits, a) => {
            let a = copy(from, to, a, done);
            to.ld(bits, a)
        }
        Node::Op(n, _) => {
            let a = copy_args(from, to, e, done);
            to.raw_op(n, &a)
        }
        Node::Cond(c, k, _) => {
            let a = copy_args(from, to, e, done);
            to.raw_cond(c, k, &a)
        }
    };
    done.insert(e, r);
    r
}

fn copy_args(from: &Arena, to: &mut Arena, e: Id, done: &mut HashMap<Id, Id>) -> Vec<Arg> {
    let f = |a: &Arg| match a {
        Arg::E(x) => Arg::E(copy(from, to, *x, done)),
        a => *a,
    };
    from.args(e).iter().map(f).collect()
}
