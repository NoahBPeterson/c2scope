//! What a source edit does to c2's symbol stream, and several edits at once without a compile.
//!
//! One traced compile per edit gives its stream of allocations and frees. Its difference from the base's is a list of
//! hunks; the hunks of edits made at different places are put into the base's stream together, and the allocator model
//! (symkeys::engine::St, exact on every traced stream) gives the keys all symbols then get.

use metrics::Tag;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use symkeys::engine::{Model, Params, St, NK, NONE};
use symkeys::model::{Cls, Ev, Func, Op};

/// A symbol of the merged stream: one of the base's (its index), or the k-th new one of an edit.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Id {
    Base(usize),
    New(usize),
}

#[derive(Clone, Copy, Debug)]
pub struct SOp {
    pub alloc: bool,
    pub cls: Option<Cls>,
    pub id: Id,
}

/// The base's ops i1..i2 become `ops`.
#[derive(Clone, Debug)]
pub struct Hunk {
    pub i1: usize,
    pub i2: usize,
    pub ops: Vec<SOp>,
}

pub struct Stream {
    pub ops: Vec<SOp>,
    toks: Vec<u64>,
    pub nsyms: usize,
}

/// A symbol's name without what an unrelated edit renumbers: `$T102681` is `$T`, a twin helper's `rot__so2_r` is `rot`.
fn plain(name: &str) -> String {
    let mut s = String::with_capacity(name.len());
    let b = name.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i..].starts_with(b"__so") {
            i += 4;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            continue;
        }
        if b[i] == b'$' && b.get(i + 1).is_some_and(|c| c.is_ascii_alphabetic()) {
            s.push('$');
            s.push(b[i + 1] as char);
            i += 2;
            while i < b.len() && b[i].is_ascii_digit() {
                i += 1;
            }
            continue;
        }
        s.push(b[i] as char);
        i += 1;
    }
    s
}

fn token(alloc: bool, cls: Option<Cls>, f: &Func, s: Option<usize>) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    (alloc, cls.map(|c| c as u8)).hash(&mut h);
    if let Some(s) = s.map(|s| &f.syms[s]) {
        // a copy of a helper is another function (its decorated name has its parameter types) on one line, and may take as
        // a local what was a parameter: an inlined symbol is known by its name and the helper's
        let (kind, line) = if s.inl_base.is_none() && s.cls == Cls::Frame { (s.kind, s.line) } else { (0, 0) };
        let helper = s.inl_base.as_deref().map(|n| plain(n.split("@@").next().unwrap_or(n)));
        (kind, plain(&s.name), line, &s.phase, &s.hph, helper, plain(&s.creator)).hash(&mut h);
    }
    h.finish()
}

impl Stream {
    pub fn new(f: &Func) -> Stream {
        let (mut ops, mut toks) = (vec![], vec![]);
        let mut owner: HashMap<i64, usize> = HashMap::new();
        for e in &f.events {
            let (alloc, cls, s) = match e {
                Ev::Alloc(s) => {
                    owner.insert(f.syms[*s].key, *s);
                    (true, Some(f.syms[*s].cls), Some(*s))
                }
                Ev::Free { key, cls } => (false, *cls, owner.remove(key)),
                Ev::Pool(_) | Ev::InlPlus { .. } | Ev::InlMinus | Ev::Sort(_) | Ev::Other => continue,
            };
            toks.push(token(alloc, cls, f, s));
            ops.push(SOp { alloc, cls, id: s.map_or(Id::New(usize::MAX), Id::Base) });
        }
        Stream { ops, toks, nsyms: f.syms.len() }
    }

    /// How `var`'s stream differs from this one, and how many symbols it adds.
    pub fn diff(&self, var: &Stream) -> (Vec<Hunk>, usize) {
        let (a, b) = (&self.toks, &var.toks);
        let pre = a.iter().zip(b).take_while(|(x, y)| x == y).count();
        let post = a[pre..].iter().rev().zip(b[pre..].iter().rev()).take_while(|(x, y)| x == y).count();
        let mut ids: HashMap<u64, u32> = HashMap::new();
        let mut intern = |v: &[u64]| -> Vec<u32> {
            v.iter().map(|t| {
                let n = ids.len() as u32;
                *ids.entry(*t).or_insert(n)
            }).collect()
        };
        let (x, y) = (intern(&a[pre..a.len() - post]), intern(&b[pre..b.len() - post]));
        let rows: Vec<(bool, usize, usize, usize, usize)> = std::iter::once((true, 0, pre, 0, pre))
            .chain(metrics::opcodes(&x, &y).into_iter().map(|(t, i1, i2, j1, j2)| (t == Tag::Equal, i1 + pre, i2 + pre, j1 + pre, j2 + pre)))
            .chain(std::iter::once((true, a.len() - post, a.len(), b.len() - post, b.len()))).collect();
        // the variant's symbols: the base's where their allocations are aligned, or one the edit only moved
        let mut to: HashMap<usize, Id> = HashMap::new();
        let sym = |o: &SOp| if let (true, Id::Base(s)) = (o.alloc, o.id) { Some(s) } else { None };
        let mut gone: HashMap<u64, Vec<usize>> = HashMap::new();
        for &(same, i1, i2, j1, _) in &rows {
            for i in i1..i2 {
                let Some(s) = sym(&self.ops[i]) else { continue };
                if same {
                    if let Some(v) = sym(&var.ops[j1 + i - i1]) {
                        to.insert(v, Id::Base(s));
                    }
                } else {
                    gone.entry(a[i]).or_default().push(s);
                }
            }
        }
        gone.values_mut().for_each(|v| v.reverse());
        let mut new = 0;
        for (j, o) in var.ops.iter().enumerate() {
            if let Some(v) = sym(o).filter(|v| !to.contains_key(v)) {
                let id = gone.get_mut(&b[j]).and_then(|g| g.pop()).map_or_else(|| {
                    new += 1;
                    Id::New(new - 1)
                }, Id::Base);
                to.insert(v, id);
            }
        }
        let map = |o: &SOp| SOp { id: if let Id::Base(v) = o.id { to.get(&v).copied().unwrap_or(Id::New(usize::MAX)) } else { o.id }, ..*o };
        let hunks = rows.iter().filter(|r| !r.0).map(|&(_, i1, i2, j1, j2)| Hunk { i1, i2, ops: var.ops[j1..j2].iter().map(map).collect() }).collect();
        (hunks, new)
    }
}

/// An edit's effect on the stream.
#[derive(Clone, Default, Debug)]
pub struct Effect {
    pub hunks: Vec<Hunk>,
    pub new: usize,
}

impl Effect {
    /// The effect of the same edit made n times over (n more locals of one kind at one place).
    pub fn times(&self, n: usize) -> Effect {
        let hunks = self.hunks.iter().map(|h| {
            let grow = h.i1 == h.i2;
            let ops = (0..if grow { n } else { 1 }).flat_map(|k| h.ops.iter().map(move |o| SOp {
                id: match o.id {
                    Id::New(x) if x != usize::MAX => Id::New(x + k * self.new),
                    Id::New(_) | Id::Base(_) => o.id,
                },
                ..*o
            })).collect();
            Hunk { ops, ..*h }
        }).collect();
        Effect { hunks, new: self.new * n }
    }
}

/// The base's symbols' keys with the effects together; None where two of them change the same stretch of the stream.
/// A symbol that is no longer made has no key.
pub fn keys(p: &Params, base: &Stream, effects: &[&Effect]) -> Option<Vec<Option<i64>>> {
    let mut hs: Vec<(usize, &Hunk)> = effects.iter().enumerate().flat_map(|(e, x)| x.hunks.iter().map(move |h| (e, h))).collect();
    hs.sort_by_key(|(e, h)| (h.i1, h.i2, *e));
    if hs.windows(2).any(|w| w[1].1.i1 < w[0].1.i2) {
        return None;
    }
    let mut off = vec![base.nsyms];
    for e in effects {
        off.push(off[off.len() - 1] + e.new);
    }
    let mut key = vec![NONE; off[off.len() - 1]];
    let mut st = St::init(p);
    let mut run = |o: &SOp, first_new: usize| {
        let slot = match o.id {
            Id::Base(s) => Some(s),
            Id::New(usize::MAX) => None,
            Id::New(k) => Some(first_new + k),
        };
        if o.alloc {
            let k = st.step(p, true, o.cls, None, 0);
            if let (Some(s), Some(k)) = (slot, k) {
                key[s] = k;
            }
        } else if let Some(k) = slot.map(|s| key[s]).filter(|k| *k != NONE) {
            st.step(p, false, o.cls, None, k);
        }
    };
    let mut i = 0;
    for (e, h) in hs {
        base.ops[i..h.i1].iter().for_each(|o| run(o, 0));
        h.ops.iter().for_each(|o| run(o, off[e]));
        i = h.i2;
    }
    base.ops[i..].iter().for_each(|o| run(o, 0));
    Some(key[..base.nsyms].iter().map(|k| (*k != NONE).then_some(*k)).collect())
}

/// What the model says of one sort and its wanted order.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verdict {
    Right,
    Wrong,
    /// two operands become equal that were not, so the list's order before the sort decides, or a symbol is gone
    Open,
}

/// One sort whose order the original's code shows: `want` lists our operands (as traced) in the original's order;
/// `loose`: which of the first two leads is not read.
#[derive(Clone, Debug)]
pub struct Want {
    pub si: usize,
    pub want: Vec<usize>,
    pub loose: bool,
    pub wrong: bool,
    /// the same tuple's pass-1 sort and, per operand, its place there where it is the same operand
    pub first: Option<(usize, Vec<Option<usize>>)>,
}

impl Want {
    /// Does operand a stand before b in the list the sort gets? None where the trace does not tell.
    fn comes_first(&self, m: &Model, nk: &NK, a: usize, b: usize) -> Option<bool> {
        let (si, at) = self.first.as_ref()?;
        let (x, y) = (at[a]?, at[b]?);
        let ops = &m.f.sorts[*si].ops;
        let (wx, wy) = (m.op_weight(&ops[x], nk)?, m.op_weight(&ops[y], nk)?);
        // two that pass 1 made equal stand as the source has them; the trace shows that only if they were equal there
        if wx == wy { (ops[x].w == ops[y].w).then_some(x < y) } else { Some(wx > wy) }
    }
}

pub fn judge(m: &Model, w: &Want, key: &[Option<i64>]) -> Verdict {
    let ops: &[Op] = &m.f.sorts[w.si].ops;
    if ops.iter().flat_map(|o| o.syms()).any(|s| key[s].is_none()) {
        return Verdict::Open;
    }
    let nk = NK(key.iter().map(|k| k.unwrap_or(NONE)).collect(), vec![]);
    judge_keys(m, w, &nk)
}

pub fn judge_keys(m: &Model, w: &Want, nk: &NK) -> Verdict {
    let ops: &[Op] = &m.f.sorts[w.si].ops;
    let ws: Vec<Option<i64>> = ops.iter().map(|o| m.op_weight(o, nk)).collect();
    let mut pairs: Vec<(usize, usize)> = w.want.windows(2).map(|p| (p[0], p[1])).collect();
    if w.loose && w.want.len() > 2 {
        pairs[0] = (w.want[0], w.want[2]);
    }
    let mut out = Verdict::Right;
    for (a, b) in pairs {
        match (ws[a], ws[b]) {
            (Some(x), Some(y)) if x > y => {}
            (Some(x), Some(y)) if x == y && w.comes_first(m, nk, a, b).is_some() => {
                if w.comes_first(m, nk, a, b) == Some(false) {
                    return Verdict::Wrong;
                }
            }
            // equal before and now: the sort is stable, the traced order is the list's
            (Some(x), Some(y)) if x == y && ops[a].w == ops[b].w => {
                if a > b {
                    // the list comes in pass 1's order, which other keys may have changed
                    let same = ops.iter().flat_map(|o| o.syms()).all(|s| nk.0[s] == m.f.syms[s].key);
                    if same {
                        return Verdict::Wrong;
                    }
                    out = Verdict::Open;
                }
            }
            (Some(x), Some(y)) if x == y => out = Verdict::Open,
            (Some(_), Some(_)) => return Verdict::Wrong,
            (None, _) | (_, None) => out = Verdict::Open,
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stream(rows: &[(bool, u64, usize)], nsyms: usize) -> Stream {
        Stream {
            ops: rows.iter().map(|r| SOp { alloc: r.0, cls: Some(Cls::Frame), id: Id::Base(r.2) }).collect(),
            toks: rows.iter().map(|r| r.1).collect(),
            nsyms,
        }
    }

    #[test]
    fn two_edits_at_once() {
        let p = Params { init_used: [0; 5], nofree: [false; 5] };
        // a, b, free b, c (which takes b's key)
        let base = stream(&[(true, 1, 0), (true, 2, 1), (false, 12, 1), (true, 3, 2)], 3);
        assert_eq!(keys(&p, &base, &[]).unwrap(), [Some(0), Some(1), Some(1)]);
        // one edit makes x before a, the other y before c
        let (h, n) = base.diff(&stream(&[(true, 9, 0), (true, 1, 1), (true, 2, 2), (false, 12, 2), (true, 3, 3)], 4));
        let one = Effect { hunks: h, new: n };
        let (h, n) = base.diff(&stream(&[(true, 1, 0), (true, 2, 1), (false, 12, 1), (true, 8, 2), (true, 3, 3)], 4));
        let two = Effect { hunks: h, new: n };
        assert_eq!(keys(&p, &base, &[&one]).unwrap(), [Some(1), Some(2), Some(2)]);
        assert_eq!(keys(&p, &base, &[&two]).unwrap(), [Some(0), Some(1), Some(2)]);
        assert_eq!(keys(&p, &base, &[&one, &two]).unwrap(), [Some(1), Some(2), Some(3)]);
        assert_eq!(keys(&p, &base, &[&one.times(3)]).unwrap(), [Some(3), Some(4), Some(4)]);
        // an edit that only exchanges a and b keeps both symbols
        let (h, n) = base.diff(&stream(&[(true, 2, 0), (true, 1, 1), (false, 12, 0), (true, 3, 2)], 3));
        assert_eq!(n, 0);
        assert_eq!(keys(&p, &base, &[&Effect { hunks: h, new: n }]).unwrap(), [Some(1), Some(0), Some(0)]);
    }
}
