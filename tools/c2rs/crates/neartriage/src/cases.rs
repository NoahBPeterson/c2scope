//! --by-case: a switch function cut into one row per switch case, both sides alike, and each row triaged.
use crate::ins::{self, rx};
use crate::jumptables as jt;
use crate::listing::Listing;
use crate::next::{next_step, Ctx, Target};
use crate::result::{Class, Components, Res, ORDER};
use crate::util::{ratio, Counter};
use indexmap::IndexMap;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

pub type Read<'a> = &'a dyn Fn(i64, usize) -> Vec<u8>;

const OUTSIDE: i64 = 0xffff_fff0; // a jump out of the row

fn polarity(mn: &str) -> Option<&'static str> {
    Some(match mn {
        "jne" => "je", "jge" => "jl", "jg" => "jle", "jae" => "jb", "ja" => "jbe", "jns" => "js", "jnp" => "jp", "jno" => "jo",
        _ => return None,
    })
}

/// One switch of one side.
struct Switch {
    row: usize,
    cases: BTreeMap<i64, usize>,
    default: Option<usize>,
    heads: BTreeSet<usize>,
    join: HashSet<usize>,
    entries: Vec<usize>,
}

impl Switch {
    fn head(&self, v: i64) -> Option<usize> {
        self.cases.get(&v).copied().or(self.default)
    }
}

/// One side as control flow over the rows of a listing.
struct Code<'a> {
    lst: &'a Listing,
    dec: Vec<(String, String, bool, bool)>,
    addrs: Vec<i64>,
    at: HashMap<i64, usize>,
    pad: Vec<bool>,
    switches: Vec<Switch>,
    missing: Vec<i64>,
    outside: Vec<i64>,
    used: HashSet<usize>,
}

impl<'a> Code<'a> {
    fn new(x64: bool, lst: &'a Listing, read: Option<Read>) -> Code<'a> {
        let dec = lst.dec();
        let mut addrs = lst.addrs.clone().unwrap_or_default();
        addrs.resize(dec.len(), 0);
        let mut at = HashMap::new();
        for (k, a) in addrs.iter().enumerate() {
            at.entry(*a).or_insert(k);
        }
        let pad: Vec<bool> = dec.iter().map(|d| {
            d.0 == "npad" || d.0 == "nop" || d.0 == "mov" && d.1.replace(' ', "") == "edi,edi"
                || d.0 == "lea" && rx!(r"\A\s*(\w+)\s*,\s*(?:dword ptr\s*)?\[\s*(\w+)\s*(?:\+\s*0x0*0?\s*|\+\s*0\s*)?\]\s*\z")
                    .captures(&d.1.to_lowercase()).is_some_and(|c| c[1] == c[2])
        }).collect();
        let mut c = Code { lst, dec, addrs, at, pad, switches: vec![], missing: vec![], outside: vec![], used: HashSet::new() };
        let uses = {
            let rows: Vec<jt::Row> = c.addrs.iter().zip(&c.dec).map(|(a, d)| (Some(*a), d.0.as_str(), d.1.as_str())).collect();
            let refs: HashMap<usize, i64> = lst.tabref.iter().map(|x| (*x.0, *x.1)).collect();
            jt::uses(&rows, x64, &refs)
        };
        for u in uses {
            let (mut j, mut b) = (lst.jt.clone(), lst.bt.clone());
            if let Some(read) = read {
                c.fill(&u, read, &mut j, &mut b);
            }
            let cs: Option<BTreeMap<i64, Option<usize>>> = jt::cases(&u, &j, &b).map(|m| m.into_iter().map(|(v, t)| (v, c.at.get(&t).copied())).collect());
            match cs {
                Some(m) if m.values().any(Option::is_none) => c.outside.push(c.addrs[u.row]),
                Some(m) if !m.is_empty() => {
                    let cases: BTreeMap<i64, usize> = m.into_iter().filter_map(|(v, t)| Some((v, c.thread(t?)))).collect();
                    let default = u.default.and_then(|d| c.at.get(&d).copied()).map(|d| c.thread(d));
                    let heads = cases.values().copied().chain(default).collect();
                    c.switches.push(Switch { row: u.row, cases, default, heads, join: HashSet::new(), entries: vec![] });
                }
                _ => c.missing.push(c.addrs[u.row]),
            }
        }
        for i in 0..c.switches.len() {
            c.find_join(i);
        }
        c
    }

    /// The tables of u from an image.
    fn fill(&self, u: &jt::Use, read: Read, j: &mut BTreeMap<i64, i64>, b: &mut BTreeMap<i64, i64>) {
        let n = u.n.filter(|n| *n != 0).unwrap_or(jt::MAX_CASES);
        let (mut i, mut top) = (u.first, -1i64);
        while i < u.first + n {
            let mut q = i;
            if let Some(bt) = u.bt {
                let x = read(bt + i, 1);
                let Some(x) = x.first() else { return };
                q = *x as i64;
                b.insert(bt + i, q);
            }
            let a = u.jt + 4 * q;
            let raw = read(a, 4);
            let t = u.base.unwrap_or(0) + raw.iter().rev().fold(0i64, |v, c| v << 8 | *c as i64);
            if !self.at.contains_key(&t) {
                if u.n.is_none() {
                    // no bounds check: the table ends here
                    if let Some(bt) = u.bt {
                        b.remove(&(bt + i));
                    }
                    j.remove(&a);
                }
                return;
            }
            j.insert(a, t);
            top = top.max(q);
            i += 1;
        }
    }

    /// The row execution falls into behind row k.
    fn next(&self, k: usize) -> Option<usize> {
        (k + 1 < self.dec.len() && !jt::ends(&self.dec[k].0) && {
            let d = self.addrs[k + 1] - self.addrs[k];
            0 < d && d <= 32
        }).then_some(k + 1)
    }

    fn target(&self, k: usize) -> Option<usize> {
        let (mn, ops) = (&self.dec[k].0, &self.dec[k].1);
        let t = if jt::is_jump(mn) { jt::number(ops) } else { None };
        t.and_then(|t| self.at.get(&t).copied())
    }

    /// Row k with pads and unconditional jumps followed.
    fn thread(&self, mut k: usize) -> usize {
        for _ in 0..64 {
            let t = if self.dec[k].0 == "jmp" { self.target(k) } else { None };
            if let Some(t) = t {
                k = t;
            } else if self.pad[k] && self.next(k).is_some() {
                k += 1;
            } else {
                break;
            }
        }
        k
    }

    fn succ(&self, k: usize) -> Vec<usize> {
        if let Some(s) = self.switches.iter().find(|s| s.row == k) {
            return s.heads.iter().copied().collect();
        }
        [self.target(k), self.next(k)].into_iter().flatten().collect()
    }

    fn reach(&self, start: usize, cut: usize) -> HashSet<usize> {
        let (mut seen, mut todo) = (HashSet::new(), vec![start]);
        while let Some(k) = todo.pop() {
            if seen.insert(k) && k != cut {
                todo.extend(self.succ(k));
            }
        }
        seen
    }

    fn find_join(&mut self, i: usize) {
        let s = &self.switches[i];
        let (row, heads) = (s.row, s.heads.clone());
        let order: Vec<usize> = s.cases.values().copied().chain(s.default).collect();
        let n = Counter::of(heads.iter().flat_map(|&h| {
            let mut v: Vec<usize> = self.reach(h, row).into_iter().collect();
            v.sort();
            v
        }));
        let join: HashSet<usize> = n.0.iter().filter(|(_, c)| **c >= 2 && 3 * **c > 2 * heads.len() as i64).map(|x| *x.0).collect();
        let (mut seen, mut out) = (HashSet::new(), vec![]);
        for h in order {
            let mut todo = vec![h];
            while let Some(k) = todo.pop() {
                let k = self.thread(k);
                if !seen.insert(k) {
                    continue;
                }
                if join.contains(&k) {
                    out.push(k);
                } else if k != row {
                    todo.extend(self.succ(k).into_iter().rev());
                }
            }
        }
        self.switches[i].join = join;
        self.switches[i].entries = out;
    }

    /// The rows walked from `start` as a listing of their own, the rows it left to, and the row each of its instructions is
    /// (None: a jump the walk wrote).
    #[allow(clippy::too_many_arguments)]
    fn piece(&mut self, start: usize, stop: &HashSet<usize>, own: usize, frame: Option<&str>, base: i64, through: bool) -> (Listing, Vec<usize>, Vec<Option<usize>>) {
        let mut out: Vec<(String, String, bool, bool)> = vec![];
        let mut from: Vec<Option<usize>> = vec![];
        let mut at: HashMap<usize, usize> = HashMap::new();
        let mut exits = vec![];
        let mut todo = vec![start];
        let heads: HashSet<usize> = if through {
            HashSet::new()
        } else {
            self.switches.iter().flat_map(|s| s.heads.iter().filter(move |h| !s.join.contains(h) && **h != own).copied()).collect()
        };
        let mut jumps: Vec<(usize, usize)> = vec![]; // (index in out, row it goes to)
        let jmp = |ops: String| ("jmp".to_string(), ops, false, false);
        while let Some(k0) = todo.pop() {
            let mut k = Some(self.thread(k0));
            let mut fell = false; // the walk came from a jcc
            while let Some(q) = k {
                if at.contains_key(&q) {
                    if fell || out.last().is_none_or(|d| !matches!(d.0.as_str(), "ret" | "jmp")) {
                        jumps.push((out.len(), q));
                        out.push(jmp(String::new()));
                        from.push(None);
                    }
                    break;
                }
                at.insert(q, out.len());
                if stop.contains(&q) || heads.contains(&q) {
                    exits.push(q);
                    out.push(jmp(format!("{:#x}", OUTSIDE)));
                    from.push(None);
                    break;
                }
                self.used.insert(q);
                from.push(Some(q));
                let d = self.dec[q].clone();
                let nx = self.next(q);
                if let Some(s) = self.switches.iter().find(|s| s.row == q) {
                    let e: Vec<usize> = s.entries.iter().copied().filter(|e| !stop.contains(e)).rev().collect();
                    out.push(d);
                    todo.extend(e);
                    break;
                }
                if let (Some(t), Some(n)) = (self.target(q), nx) {
                    if d.0 != "jmp" {
                        let (mut mn, mut t, mut n) = (d.0.clone(), self.thread(t), self.thread(n));
                        if let Some(p) = polarity(&mn) {
                            mn = p.to_string();
                            std::mem::swap(&mut t, &mut n);
                        }
                        jumps.push((out.len(), t));
                        out.push((mn, String::new(), false, false));
                        todo.push(t);
                        fell = true;
                        k = Some(n);
                        continue;
                    }
                }
                out.push(d);
                fell = false;
                k = nx.map(|n| self.thread(n));
            }
        }
        for (i, k) in jumps {
            let to = at.get(&k).map_or(OUTSIDE, |&a| base + 8 * a as i64);
            out[i] = (out[i].0.clone(), format!("{:#x}", to), false, false);
        }
        let l = Listing {
            rows: out.iter().map(|d| (d.0.clone(), d.1.clone())).collect(),
            addrs: Some((0..out.len()).map(|i| base + 8 * i as i64).collect()),
            decoded: Some(out),
            va0: self.lst.va0,
            relocs: self.lst.relocs,
            frame_reg: frame.map(str::to_string),
            walked: true, // a jmp of its own is where the walk met rows it had written
            ..Listing::default()
        };
        (l, exits, from)
    }

    /// What stands at row k, by mnemonics.
    fn looks(&self, k: usize) -> Vec<String> {
        let mut out: Vec<String> = vec![];
        let mut k = Some(k);
        while let Some(q) = k {
            if out.len() >= 6 {
                break;
            }
            let m = &self.dec[q].0;
            out.push(polarity(m).map_or_else(|| m.clone(), str::to_string));
            k = self.next(q).map(|n| self.thread(n));
        }
        out
    }

    /// Rows in no piece.
    fn unread(&self) -> Vec<usize> {
        (0..self.dec.len()).filter(|&k| {
            let d = &self.dec[k];
            !self.used.contains(&k) && !self.pad[k] && !matches!(d.0.as_str(), "db" | "int3") && !(d.0 == "jmp" && self.target(k).is_some())
        }).collect()
    }
}

/// [(switch of a, switch of b)] by the overlap of their case values, and the switches left over on each side.
fn pair_switches(a: &[Switch], b: &[Switch]) -> (Vec<(usize, usize)>, Vec<usize>, Vec<usize>) {
    let mut score: Vec<(f64, usize, usize, usize)> = vec![];
    for (i, x) in a.iter().enumerate() {
        for (j, y) in b.iter().enumerate() {
            let both = x.cases.keys().filter(|k| y.cases.contains_key(k)).count();
            if both > 0 {
                let all = x.cases.len() + y.cases.len() - both;
                score.push((-(both as f64) / all as f64, i.abs_diff(j), i, j));
            }
        }
    }
    score.sort_by(|p, q| p.0.total_cmp(&q.0).then((p.1, p.2, p.3).cmp(&(q.1, q.2, q.3))));
    let (mut pairs, mut ia, mut ib) = (vec![], HashSet::new(), HashSet::new());
    for (_, _, i, j) in score {
        if !ia.contains(&i) && !ib.contains(&j) {
            pairs.push((i, j));
            ia.insert(i);
            ib.insert(j);
        }
    }
    pairs.sort();
    (pairs, (0..a.len()).filter(|i| !ia.contains(i)).collect(), (0..b.len()).filter(|j| !ib.contains(j)).collect())
}

/// `4,7-9,12` cut to width with the number of values left out.
fn spell<'a>(values: impl IntoIterator<Item = &'a i64>, width: usize) -> String {
    let mut all: Vec<i64> = values.into_iter().copied().collect();
    all.sort();
    let mut runs: Vec<(i64, i64)> = vec![];
    for &v in &all {
        match runs.last_mut() {
            Some(r) if v == r.1 + 1 => r.1 = v,
            _ => runs.push((v, v)),
        }
    }
    let (mut text, mut n) = (String::new(), 0i64);
    for (a, b) in runs {
        let t = if a == b { a.to_string() } else { format!("{}-{}", a, b) };
        if !text.is_empty() && text.len() + t.len() + 1 > width {
            return format!("{},+{}", text, all.len() as i64 - n);
        }
        if !text.is_empty() {
            text.push(',');
        }
        text += &t;
        n += b - a + 1;
    }
    text
}

type Group = (String, usize, usize);
type Orders = (Vec<String>, Vec<String>);

/// A note when the case bodies of one switch lie in another order in the original than in the draft.
fn case_order(name: &str, a: &Code, b: &Code, s: &Switch, t: &Switch, groups: &[Group]) -> (Orders, Option<String>) {
    let na = Counter::of(groups.iter().map(|g| g.1));
    let nb = Counter::of(groups.iter().map(|g| g.2));
    let g: Vec<(&String, i64, i64)> = groups.iter()
        .filter(|g| !s.join.contains(&g.1) && !t.join.contains(&g.2) && na.get(&g.1) == 1 && nb.get(&g.2) == 1)
        .map(|g| (&g.0, a.addrs[g.1], b.addrs[g.2])).collect();
    let mut x = g.clone();
    x.sort_by_key(|v| (v.1, v.2));
    let oa: Vec<String> = x.iter().map(|v| v.0.clone()).collect();
    x.sort_by_key(|v| (v.2, v.1));
    let ob: Vec<String> = x.iter().map(|v| v.0.clone()).collect();
    if oa == ob {
        return ((oa, ob), None);
    }
    let k = oa.iter().zip(&ob).position(|(x, y)| x != y).unwrap_or(0);
    let off = oa.iter().zip(&ob).filter(|(x, y)| x != y).count();
    let posb: HashMap<&String, usize> = ob.iter().enumerate().map(|(i, l)| (l, i)).collect();
    let moved = oa.iter().enumerate().filter(|(i, l)| posb.get(l) != Some(i))
        .map(|(i, l)| format!("{}: {}. in the original, {}. in the draft", l, i + 1, posb.get(l).map_or(0, |p| p + 1)))
        .collect::<Vec<_>>().join("; ");
    let note = format!("{}the case bodies are laid out in another order ({} of {} at another position, the first difference at position \
        {}): reorder the `case` labels in the source to the original's order, the compiler emits the bodies in source order. Until \
        then the rows above pair the cases by value, but the function's size, its jumps and a whole-function comparison stay off\n    \
        original: {}\n    draft:    {}\n    moved:    {}",
        if name.is_empty() { String::new() } else { format!("{}: ", name) }, off, oa.len(), k + 1, oa.join(", "), ob.join(", "), moved);
    ((oa, ob), Some(note))
}

/// Notes for cases that are one body on one side and several on the other.
fn shared(name: &str, a: &Code, b: &Code, groups: &[Group]) -> Vec<String> {
    let mut out = vec![];
    for (q, one, many, s) in [(0, "original", "draft", a), (1, "draft", "original", b)] {
        let mut by: BTreeMap<usize, Vec<(&String, usize)>> = BTreeMap::new();
        for g in groups {
            let (h, o) = if q == 0 { (g.1, g.2) } else { (g.2, g.1) };
            by.entry(h).or_default().push((&g.0, o));
        }
        for (head, ls) in by {
            let others = ls.iter().map(|x| x.1).collect::<HashSet<_>>().len();
            if others < 2 {
                continue;
            }
            let labels = ls.iter().map(|x| x.0.as_str()).collect::<Vec<_>>().join(", ");
            out.push(format!("{}cases {} share one body in the {} (at {:#x}) and have {} bodies in the {}: not a layout order, \
                reordering the `case` labels does not change it. Either the {}'s source has these labels on one body (`case A: case \
                B:`), or its bodies were identical and merged (identical tails are merged after register allocation; `c2trace.py \
                merges SRC --func F` lists the pairs and the first difference that kept two apart). Make the draft's bodies {}: the \
                rows of these cases show what differs",
                if name.is_empty() { String::new() } else { format!("{}: ", name) }, labels, one, s.addrs[head], others, many, one,
                if q == 0 { "identical, or one body" } else { "differ as the original's do (it has one per case)" }));
        }
    }
    out
}

/// {index of a switch: (the switch it lies inside, [case values / None for default whose body holds it])}.
fn nesting(c: &Code, switches: &[usize]) -> HashMap<usize, (usize, Vec<Option<i64>>)> {
    let mut out = HashMap::new();
    for (i, &si) in switches.iter().enumerate() {
        let s = &c.switches[si];
        let mut best: Option<(usize, usize, Vec<Option<i64>>)> = None;
        for (j, &oi) in switches.iter().enumerate() {
            if i == j {
                continue;
            }
            let o = &c.switches[oi];
            let mut heads: IndexMap<usize, Vec<Option<i64>>> = IndexMap::new();
            for (v, h) in &o.cases {
                heads.entry(*h).or_default().push(Some(*v));
            }
            if let Some(d) = o.default {
                heads.entry(d).or_default().push(None);
            }
            let hit: Vec<usize> = heads.keys().copied().filter(|&h| c.reach(h, o.row).contains(&s.row)).collect();
            if hit.is_empty() || hit.len() >= 2 && 3 * hit.len() > 2 * heads.len() || hit.len() == heads.len() && heads.len() > 1 {
                continue; // behind the other switch, not inside it
            }
            if best.as_ref().is_none_or(|b| hit.len() < b.0) {
                best = Some((hit.len(), j, hit.iter().flat_map(|h| heads[h].clone()).collect()));
            }
        }
        if let Some(b) = best {
            out.insert(i, (b.1, b.2));
        }
    }
    out
}

pub struct CaseRow {
    pub name: String,
    pub values: Option<Vec<i64>>,
    pub orig: Listing,
    pub draft: Listing,
    pub note: Option<String>,
    /// per instruction of `orig` / `draft`: its row in the whole listing (None: a jump of the walk's own)
    pub orig_rows: Vec<Option<usize>>,
    pub draft_rows: Vec<Option<usize>>,
}

pub struct Rows {
    pub rows: Vec<CaseRow>,
    pub notes: Vec<String>,
    pub switches: usize,
}

/// The rows and notes of two sides.
pub fn rows(x64: bool, orig: &Listing, draft: &Listing, read: Option<Read>) -> Rows {
    let va0 = orig.va0.unwrap_or(0);
    let mut a = Code::new(x64, orig, read);
    let mut b = Code::new(x64, draft, None);
    let fr: Vec<Option<String>> = [orig, draft].iter().map(|x| ins::side(x64, x, Some(va0), None).frame_reg).collect();
    let mut notes: Vec<String> = vec![];
    let hexes = |v: &[i64]| v.iter().take(4).map(|x| format!("{:#x}", x)).collect::<Vec<_>>().join(", ");
    for (side, c) in [("original", &a), ("draft", &b)] {
        if !c.missing.is_empty() {
            notes.push(format!("{}: the jump table read at {} is not known{}: that switch is not cut", side, hexes(&c.missing),
                if side == "original" { " (give --image EXE, or `#table ADDR T1 T2 ..` / `#btable ADDR B1 B2 ..` lines)" } else { "" }));
        }
        if !c.outside.is_empty() {
            notes.push(format!("{}: the switch at {} has cases outside the listing (another part of the function?): it is not cut", side,
                hexes(&c.outside)));
        }
    }
    let (pairs, la, lb) = pair_switches(&a.switches, &b.switches);
    for (side, c, left) in [("original", &a, &la), ("draft", &b, &lb)] {
        for &i in left {
            let s = &c.switches[i];
            notes.push(format!("{}: the switch at {:#x} ({}) has no counterpart on the other side", side, c.addrs[s.row],
                spell(s.cases.keys(), 30)));
        }
    }
    // not a switch on the other side: its cases stay whole
    let keep = |v: &mut Vec<Switch>, kept: &[usize]| {
        let mut k = 0;
        v.retain(|_| {
            let r = kept.contains(&k);
            k += 1;
            r
        });
    };
    let ka: Vec<usize> = pairs.iter().map(|p| p.0).collect();
    let mut kb: Vec<usize> = pairs.iter().map(|p| p.1).collect();
    kb.sort();
    let pairs: Vec<(usize, usize)> = pairs.iter().enumerate().map(|(n, p)| (n, kb.iter().position(|x| *x == p.1).unwrap_or(0))).collect();
    keep(&mut a.switches, &ka);
    keep(&mut b.switches, &kb);
    let mut out: Vec<CaseRow> = vec![];
    let mut empty = 0;
    let mut add = |a: &mut Code, b: &mut Code, out: &mut Vec<CaseRow>, name: String, values: Option<Vec<i64>>, k: usize, s: Option<usize>, m: usize, t: Option<usize>| {
        if s.is_some_and(|s| a.switches[s].join.contains(&k) && t.is_some_and(|t| b.switches[t].join.contains(&m))) {
            empty += 1;
            return;
        }
        let join = |c: &Code, s: Option<usize>| s.map_or_else(HashSet::new, |s| c.switches[s].join.clone());
        let (ja, jb) = (join(a, s), join(b, t));
        // the least switch value whose case starts at row e
        let case_of = |c: &Code, q: Option<usize>, e: usize| {
            q.map(|q| &c.switches[q]).filter(|q| !q.join.contains(&e)).and_then(|q| q.cases.iter().filter(|x| *x.1 == e).map(|x| *x.0).min())
        };
        let mut got = None;
        for through in [false, true] {
            let (pa, ea_, fa) = a.piece(k, &ja, k, fr[0].as_deref(), va0, through && s.is_some());
            let (pb, eb_, fb) = b.piece(m, &jb, m, fr[1].as_deref(), 0, through && t.is_some());
            let ea: Vec<Option<i64>> = ea_.iter().map(|&x| case_of(a, s, x)).collect();
            let eb: Vec<Option<i64>> = eb_.iter().map(|&y| case_of(b, t, y)).collect();
            let same = ea.iter().flatten().collect::<BTreeSet<_>>() == eb.iter().flatten().collect::<BTreeSet<_>>();
            got = Some(((pa, fa), (pb, fb), ea_, eb_, ea, eb));
            if same {
                break; // else one side goes on into another case's code where the other has a copy: walk both
            }
        }
        let Some(((pa, orig_rows), (pb, draft_rows), ea_, eb_, ea, eb)) = got else { return };
        let mut note = None;
        for (((&x, &y), va), vb) in ea_.iter().zip(&eb_).zip(&ea).zip(&eb) {
            let (u, w) = (a.looks(x), b.looks(y));
            if va != vb || va.is_none() && ratio(&u, &w) < 0.5 {
                note = Some(format!("leaves to another place: {:#x} in the original, {:#x} in the draft", a.addrs[x], b.addrs[y]));
                break;
            }
        }
        out.push(CaseRow { name, values, orig: pa, draft: pb, note, orig_rows, draft_rows });
    };
    if !a.dec.is_empty() && !b.dec.is_empty() {
        add(&mut a, &mut b, &mut out, "outside".into(), None, 0, None, 0, None);
    }
    let order_a: Vec<usize> = pairs.iter().map(|p| p.0).collect();
    let nest = nesting(&a, &order_a);
    // ` (in switch 1 case 7)`: the body of another switch this one lies in
    let inside = |i: usize| -> String {
        let Some((j, vs)) = nest.get(&i) else { return String::new() };
        let nums: Vec<i64> = vs.iter().flatten().copied().collect();
        let mut what = vec![];
        if !nums.is_empty() {
            what.push(format!("case {}", spell(&nums, 16)));
        }
        if vs.contains(&None) {
            what.push("default".to_string());
        }
        format!("(in switch {} {}) ", j + 1, what.join(" "))
    };
    let mut orders: Vec<String> = vec![];
    // (switch, case values, the original's order, the draft's, the note)
    let mut per_switch: Vec<(usize, Vec<i64>, Vec<String>, Vec<String>, Option<String>)> = vec![];
    for (i, &(si, ti)) in pairs.iter().enumerate() {
        let pre = if pairs.len() > 1 { format!("switch {} {}", i + 1, inside(i)) } else { String::new() };
        let mut groups: BTreeMap<(Option<usize>, Option<usize>), Vec<i64>> = BTreeMap::new();
        let values: BTreeSet<i64> = a.switches[si].cases.keys().chain(b.switches[ti].cases.keys()).copied().collect();
        for &v in &values {
            groups.entry((a.switches[si].head(v), b.switches[ti].head(v))).or_default().push(v);
        }
        let dflt = (a.switches[si].default, b.switches[ti].default);
        if dflt.0.is_some() && dflt.1.is_some() {
            groups.entry(dflt).or_default();
        }
        let mut sorted: Vec<((Option<usize>, Option<usize>), Vec<i64>)> = groups.into_iter().collect();
        sorted.sort_by(|x, y| (x.0 == dflt, &x.1).cmp(&(y.0 == dflt, &y.1)));
        let mut both: Vec<Group> = vec![];
        for ((h, g), vs) in sorted {
            let name = format!("{}{}", pre, if (h, g) == dflt { "default".to_string() } else { format!("case {}", spell(&vs, 30)) });
            let (Some(h), Some(g)) = (h, g) else {
                notes.push(format!("{}: only the {} has it", name, if h.is_none() { "draft" } else { "original" }));
                continue;
            };
            both.push((name[pre.len()..].replacen("case ", "", 1), h, g));
            add(&mut a, &mut b, &mut out, name, Some(vs), h, Some(si), g, Some(ti));
        }
        let (bo, order) = case_order(pre.trim(), &a, &b, &a.switches[si], &b.switches[ti], &both);
        per_switch.push((i, a.switches[si].cases.keys().copied().collect(), bo.0, bo.1, order));
        orders.extend(shared(pre.trim(), &a, &b, &both));
    }
    // one source switch instantiated several times
    let mut inst: IndexMap<Vec<i64>, Vec<usize>> = IndexMap::new();
    for (k, r) in per_switch.iter().enumerate() {
        if r.1.len() >= 3 && !r.2.is_empty() {
            inst.entry(r.1.clone()).or_default().push(k);
        }
    }
    let (mut per_instance, mut front): (HashSet<usize>, Vec<String>) = Default::default();
    for (cs, rs) in &inst {
        let rs: Vec<_> = rs.iter().map(|&k| &per_switch[k]).collect();
        if rs.len() >= 2 && rs.iter().map(|r| &r.2).collect::<HashSet<_>>().len() >= 2 {
            per_instance.extend(rs.iter().map(|r| r.0));
            let off: Vec<_> = rs.iter().filter(|r| r.2 != r.3).collect();
            if off.is_empty() {
                continue;
            }
            let nums = |v: &[&(usize, Vec<i64>, Vec<String>, Vec<String>, Option<String>)]| v.iter().map(|r| (r.0 + 1).to_string()).collect::<Vec<_>>().join(", ");
            let offs: Vec<_> = off.iter().map(|r| **r).collect();
            front.push(format!("the same source switch appears {} times (switches {}: the same {} case values) with different body orders \
                in the original: layout per instance, not the source's label order. Reordering the `case` labels cannot give all of \
                them; {} instance(s) differ from the original's order (switch {}): what differs is the code around that instance (what \
                is inlined there, which cases its caller's constants leave), not the labels. Per instance, original / draft:\n{}",
                rs.len(), nums(&rs), cs.len(), off.len(), nums(&offs),
                rs.iter().map(|r| format!("    switch {}: {} / {}", r.0 + 1, r.2.join(", "), r.3.join(", "))).collect::<Vec<_>>().join("\n")));
        }
    }
    front.extend(per_switch.iter().filter(|r| !per_instance.contains(&r.0)).filter_map(|r| r.4.clone()));
    front.extend(orders);
    let switches = pairs.len();
    front.extend(notes); // the order notes first: they explain most of what the rows and the other notes say
    let mut notes = front;
    if empty > 0 {
        notes.push(format!("{} case(s) do nothing but leave the switch on both sides: no row", empty));
    }
    for (side, c) in [("original", &a), ("draft", &b)] {
        let k = c.unread();
        if !k.is_empty() {
            notes.push(format!("{}: {} of {} instructions are in no row (first at {:#x})", side, k.len(),
                c.dec.iter().filter(|d| d.0 != "db").count(), c.addrs[k[0]]));
        }
    }
    Rows { rows: out, notes, switches }
}

/// The case head addresses of one side.
pub fn head_addrs(x64: bool, lst: &Listing, read: Option<Read>) -> HashSet<i64> {
    let c = Code::new(x64, lst, read);
    c.switches.iter().flat_map(|s| s.heads.iter().map(|&h| c.addrs[h])).collect()
}

/// The `structure` next step of a row.
pub fn structure_next(text: &str, ctx: &Ctx) -> String {
    let s = Ctx::get(&ctx.src, "SRC");
    let f = Ctx::get(&ctx.func, "F");
    let o = Ctx::get(&ctx.orig, "orig.s");
    let d = Ctx::get(&ctx.draft, "my.s");
    let fl = Ctx::get(&ctx.flags, "FLAGS");
    let obj = |p: &str| p.to_lowercase().ends_with(".obj") || p.to_lowercase().ends_with(".o");
    let d = if obj(d) { "my.s" } else { d };
    let o = if obj(o) { "orig.s" } else { o };
    let u = "uv run tools/";
    let mut text = text.to_string();
    if !text.contains("callset.py") {
        text += &format!("   (which callees one side expands inline: {u}callset.py {o} {d} --func F)");
    }
    text + &format!("   (one case's statements: the variant search, {u}rwsweep.py {s} --func {f} --asm-vs {o} -- {fl}; your own \
        spellings of them: {u}tsweep.py with {{{{a<|>b}}}}; `--by-case -v` prints each row's evidence)")
}

/// The triaged rows.
pub fn run(t: &Target, orig: &Listing, draft: &Listing, ctx: &Ctx, read: Option<Read>) -> (Vec<Res>, Vec<String>, usize) {
    let got = rows(t.x64, orig, draft, read);
    (triaged(t, &got.rows, ctx), got.notes, got.switches)
}

/// Every row's triage.
pub fn triaged(t: &Target, rows: &[CaseRow], ctx: &Ctx) -> Vec<Res> {
    rows.iter().map(|r| {
        let mut v = crate::triage(t, &r.orig, &r.draft, ctx);
        v.name = Some(r.name.clone());
        v.values = Some(r.values.clone());
        if v.class == Some(Class::Structure) {
            if let Some(n) = &v.next {
                v.next = Some(structure_next(n, ctx));
            }
        }
        if let Some(note) = &r.note {
            v.detail.push(note.clone());
            if v.class == Some(Class::Match) {
                v.class = Some(Class::BlockOrder);
                v.components = Components(vec![(Class::BlockOrder, 1)]);
                v.next = Some(next_step(t, &v, ctx));
            }
        }
        v
    }).collect()
}

pub fn show(out: &[Res], notes: &[String], verbose: bool) {
    for x in notes {
        println!("note: {}", x);
    }
    if !notes.is_empty() {
        println!();
    }
    let name = |r: &Res| r.name.clone().unwrap_or_default();
    let w = out.iter().map(|r| name(r).chars().count()).chain([8]).max().unwrap_or(8);
    println!("{:<w$}  {:<26} {:>6}  {:>11}  also", "row", "class", "bdiff", "n");
    for r in out {
        println!("{:<w$}  {:<26} {:>6}  {:>5}/{:<5}  {}", name(r), r.label(), r.bdiff.map_or("None".into(), |b| b.to_string()),
            r.n[0], r.n[1], crate::also(r));
        if verbose {
            for d in &r.detail {
                println!("    {}", d);
            }
        }
    }
    crate::summary(out);
    let mut seen = HashSet::new();
    for c in ORDER {
        for r in out {
            if r.class == Some(c) {
                if let Some(n) = r.next.as_ref().filter(|n| !n.is_empty()) {
                    if seen.insert((c, r.sub.clone())) {
                        println!("  {}: {}", r.label(), n);
                    }
                }
            }
        }
    }
}

