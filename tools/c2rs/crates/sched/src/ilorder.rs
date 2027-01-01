//! schedil.py: which pre-schedule IL order of OUR tuples the Schedule model issues in the original's order, and, where
//! none does, the smallest DAG change that does (docs/c2/sched17.md).

use crate::build::Result;
use crate::matching::Placement;
use crate::region64::{Graph64, How};
use crate::replay::E4;
use crate::want::{etype, prefix, Reg};
use crate::x64::il::reginfo;
use crate::x64::tables::Tables;
use crate::x64::types::Region;
use regex::Regex;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write;
use std::sync::LazyLock;

static TEMP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:[ts]\d+|pas\d+|cc|cc_\w+|regset|s0|ymm\d+h|[re]?[a-d]x|[re]?[sd]i|[re]?bp|r\d+[dwb]?|xmm\d+|fxmm\d+s|[a-d][lh]|[sd]il|bpl|rsp)$")
        .expect("a constant pattern")
});
static LREG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(r(?:[0-9]+[dwb]?|[a-ds][xpi]l?|[sb]p)|e[a-ds][xpi]|[a-d][xlh]|[sd]il|[sb]pl|xmm\d+|[sd]i|[sb]p)\b").expect("a constant pattern")
});
static BRACKET: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\[[^\]]*\]").expect("a constant pattern"));
static MEMOP: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\[([^\]]*)\](?:@(\d+))?").expect("a constant pattern"));
static OFF: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[+-]\s*(?:0x[0-9a-f]+|\d+)$").expect("a constant pattern"));
static HOME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?:^|\s)(s\d+):").expect("a constant pattern"));

fn word(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// The end of the run of word bytes from i.
fn run(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && word(b[i]) {
        i += 1;
    }
    i
}

/// Source names in a tuple's IL text (`found$1`, `pCallback`, `newRef`), temporaries left out.
pub fn names(txt: &str) -> Vec<String> {
    let b = txt.as_bytes();
    let start = |i: usize| i < b.len() && (b[i].is_ascii_alphabetic() || b[i] == b'_');
    let mut out: Vec<String> = vec![];
    let mut i = 0;
    while i < b.len() {
        let prev = i.checked_sub(1).map(|k| b[k]);
        let mut got: Option<(usize, usize, usize)> = None; // name, its end, the match's end
        // `name$123`
        if start(i) && !prev.is_some_and(word) {
            let e = run(b, i);
            if b.get(e) == Some(&b'$') {
                let mut d = e + 1;
                while d < b.len() && b[d].is_ascii_digit() {
                    d += 1;
                }
                if d > e + 1 && !b.get(d).is_some_and(|&c| word(c)) {
                    got = Some((i, e, d));
                }
            }
        }
        // `name:1008`
        if got.is_none() && start(i) && !prev.is_some_and(|c| word(c) || c == b'$' || c == b'@') {
            let e = run(b, i);
            let ty = b.get(e) == Some(&b':') && b.get(e + 1..e + 5).is_some_and(|t| t.iter().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c)))
                && !b.get(e + 5).is_some_and(|&c| word(c));
            if e - i >= 3 && ty {
                got = Some((i, e, e));
            }
        }
        // `?name@`
        if got.is_none() && b[i] == b'?' && !prev.is_some_and(|c| word(c) || c == b'$') {
            let s = if b.get(i + 1) == Some(&b'?') { i + 2 } else { i + 1 };
            if start(s) {
                let e = run(b, s);
                if b.get(e) == Some(&b'@') {
                    got = Some((s, e, e + 1));
                }
            }
        }
        match got {
            Some((s, e, end)) => {
                let n = &txt[s..e];
                if !TEMP.is_match(n) {
                    let n = n.strip_prefix("__imp_").unwrap_or(n).to_string();
                    if !out.contains(&n) {
                        out.push(n);
                    }
                }
                i = end;
            }
            None => i += 1,
        }
    }
    out
}

fn memtext(txt: &str) -> HashSet<&str> {
    BRACKET.find_iter(txt).map(|m| m.as_str()).collect()
}

/// Registers by name and by (family, size, offset).
struct Regs {
    num: HashMap<String, i64>,
    name: HashMap<(i64, i64, i64), String>,
}

impl Regs {
    fn of(tables: &Tables) -> Result<Regs> {
        let num = tables.regnames()?.clone();
        let mut by: Vec<(&String, &i64)> = num.iter().collect();
        by.sort_by_key(|x| (*x.1, x.0));
        let mut name = HashMap::new();
        for (n, &r) in by {
            name.entry(reginfo(r)).or_insert_with(|| n.clone());
        }
        Ok(Regs { num, name })
    }

    fn fam(&self, n: &str) -> Option<i64> {
        self.num.get(n).map(|&r| reginfo(r).0)
    }

    /// {our register family: the original's} from one instruction pair (same mnemonic, same register count).
    fn rename_map(&self, ours: &(String, String), orig: &(String, String)) -> BTreeMap<i64, i64> {
        let none = BTreeMap::new;
        if ours.0 != orig.0 {
            return none();
        }
        let fams = |s: &str| LREG.captures_iter(s).map(|c| self.fam(&c[1])).collect::<Option<Vec<_>>>();
        let (Some(a), Some(b)) = (fams(&ours.1), fams(&orig.1)) else { return none() };
        if a.len() != b.len() {
            return none();
        }
        let mut m = BTreeMap::new();
        for (x, y) in a.into_iter().zip(b) {
            if m.get(&x).is_some_and(|&v| v != y) {
                return none();
            }
            m.insert(x, y);
        }
        m
    }

    /// The IL text with every register of a family in fmap replaced by the same-size part of the mapped family.
    fn rename_il(&self, il: &str, fmap: &BTreeMap<i64, i64>) -> String {
        let Some((head, ops)) = il.split_once(" | ") else { return il.to_string() };
        let b = ops.as_bytes();
        let mut out = String::new();
        let (mut i, mut done) = (0, 0);
        while i < b.len() {
            let prev = i.checked_sub(1).map(|k| b[k]);
            if b[i].is_ascii_lowercase() && !prev.is_some_and(|c| word(c) || c == b'$' || c == b'[') {
                let mut e = i + 1;
                while e < b.len() && (b[e].is_ascii_lowercase() || b[e].is_ascii_digit() || b[e] == b'_') {
                    e += 1;
                }
                if matches!(b.get(e), Some(b'=' | b':')) {
                    let n = &ops[i..e];
                    let new = self.num.get(n).and_then(|&r| {
                        let (f, sz, off) = reginfo(r);
                        self.name.get(&(*fmap.get(&f)?, sz, off))
                    });
                    if let Some(new) = new {
                        out.push_str(&ops[done..i]);
                        out.push_str(new);
                        done = e;
                    }
                    i = e;
                    continue;
                }
            }
            i += 1;
        }
        out.push_str(&ops[done..]);
        format!("{} | {}", head, out)
    }
}

type Score = (i64, i64);

struct Search<'a> {
    g: &'a Graph64,
    tables: &'a Tables<'a>,
    want: Vec<i64>,
    region: Region,
    renamed: usize,
    seq0: Vec<i64>,
    pos0: HashMap<i64, usize>,
    fixed: HashSet<i64>,
    pred: HashMap<i64, HashSet<i64>>,
    evals: usize,
    cache: HashMap<Vec<i64>, Option<Vec<i64>>>,
    /// the cache's answers in the order they were made
    scores: Vec<Score>,
    budget: usize,
}

fn index(seq: &[i64], t: i64) -> usize {
    seq.iter().position(|&x| x == t).unwrap_or(seq.len())
}

impl<'a> Search<'a> {
    fn new(g: &'a Graph64, tables: &'a Tables<'a>, want: &[i64], budget: usize, gamereg: Option<(&Regs, &Placement)>) -> Search<'a> {
        let mut region = g.region.clone();
        let mut renamed = 0;
        if let Some((regs, pl)) = gamereg.filter(|x| !x.1.pair.is_empty()) {
            for n in region.nodes.iter_mut().flatten() {
                let Some(pair) = pl.pair.get(&n.lex) else { continue };
                let fm: BTreeMap<i64, i64> = regs.rename_map(&pair.0, &pair.1).into_iter().filter(|(k, v)| k != v).collect();
                if let Some(il) = n.il.clone().filter(|il| !fm.is_empty() && !il.is_empty() && il != "L") {
                    renamed += 1;
                    n.il = Some(regs.rename_il(&il, &fm));
                }
            }
        }
        let mut seq0: Vec<i64> = g.region.nodes.iter().flatten().map(|n| n.lex).collect();
        seq0.sort();
        let pos0: HashMap<i64, usize> = seq0.iter().enumerate().map(|(k, &t)| (t, k)).collect();
        let text = |t: i64| g.txt.get(&t).map_or("", String::as_str);
        let fixed = seq0.iter().copied().filter(|&t| text(t).starts_with("label")).chain(seq0.last().copied()).collect();
        let mut pred: HashMap<i64, HashSet<i64>> = seq0.iter().map(|&t| (t, HashSet::new())).collect();
        for &(a, b, _, ty) in &g.edges {
            if pos0.contains_key(&a) && pos0.contains_key(&b) {
                // a true register dependence: the value itself; a store and a reload of the same memory operand
                if ty & 1 != 0 || (ty & 0x20 != 0 && !memtext(text(a)).is_disjoint(&memtext(text(b)))) {
                    pred.entry(b).or_default().insert(a);
                }
            }
        }
        Search { g, tables, want: want.to_vec(), region, renamed, seq0, pos0, fixed, pred, evals: 0, cache: HashMap::new(), scores: vec![], budget }
    }

    fn valid(&self, seq: &[i64]) -> bool {
        let p: HashMap<i64, usize> = seq.iter().enumerate().map(|(k, &t)| (t, k)).collect();
        seq.iter().all(|b| self.pred.get(b).into_iter().flatten().all(|a| p.get(a) < p.get(b)))
            && self.fixed.iter().all(|t| p.get(t) == self.pos0.get(t))
    }

    /// A valid order as close to keyseq as a stable topological sort gets (fixed tuples at their places).
    fn repair(&self, keyseq: &[i64]) -> Option<Vec<i64>> {
        let key: HashMap<i64, usize> = keyseq.iter().enumerate().map(|(k, &t)| (t, k)).collect();
        let mut remaining: Vec<i64> = self.seq0.iter().copied().filter(|t| !self.fixed.contains(t)).collect();
        remaining.sort_by_key(|t| key.get(t).copied().unwrap_or(usize::MAX));
        let mut done: HashSet<i64> = HashSet::new();
        let mut out = vec![];
        for k in 0..self.seq0.len() {
            if let Some(&t) = self.fixed.iter().find(|t| self.pos0.get(t) == Some(&k)) {
                out.push(t);
                done.insert(t);
                continue;
            }
            let i = remaining.iter().position(|t| self.pred[t].is_subset(&done))?;
            let t = remaining.remove(i);
            out.push(t);
            done.insert(t);
        }
        self.valid(&out).then_some(out)
    }

    /// The model's issue order (old lexical numbers) for the IL in the order seq.
    fn run(&mut self, seq: &[i64]) -> Option<Vec<i64>> {
        if let Some(r) = self.cache.get(seq) {
            return r.clone();
        }
        self.evals += 1;
        let res = self.g.moved_with(self.tables, &self.region, seq, None);
        if let Some(o) = &res {
            let s = self.score(Some(o));
            self.scores.push(s);
        }
        self.cache.insert(seq.to_vec(), res.clone());
        res
    }

    fn score(&self, o: Option<&Vec<i64>>) -> Score {
        match o {
            Some(o) if !o.is_empty() => (prefix(o, &self.want) as i64, o.iter().zip(&self.want).filter(|(x, y)| x == y).count() as i64),
            _ => (-1, -1),
        }
    }

    fn neighbours(&self, seq: &[i64], o: &[i64]) -> Vec<Vec<i64>> {
        let p = prefix(o, &self.want);
        let (Some(&x), Some(&y)) = (o.get(p), self.want.get(p)) else { return vec![] };
        let with = |t: i64, at: usize| {
            let mut s: Vec<i64> = seq.iter().copied().filter(|&u| u != t).collect();
            s.insert(at.min(s.len()), t);
            s
        };
        let mut out = vec![];
        // y to every place, x to every place (the repair keeps the true dependences)
        for i in 0..seq.len() {
            out.push(with(y, i));
            out.push(with(x, i));
        }
        // also y to the very front of the not yet issued part, x to the end
        out.push(with(y, 0));
        let mut s: Vec<i64> = seq.iter().copied().filter(|&u| u != x).collect();
        s.insert(s.len().saturating_sub(1), x);
        out.push(s);
        // adjacent swaps around the issued prefix
        let issued = &o[..(p + 2).min(o.len())];
        for i in 0..seq.len().saturating_sub(1) {
            if issued.contains(&seq[i]) || issued.contains(&seq[i + 1]) {
                let mut s = seq.to_vec();
                s.swap(i, i + 1);
                out.push(s);
            }
        }
        out
    }

    /// Beam search: the 6 best orders (prefix of the wanted order, then positions in place) are expanded each step;
    /// equal scores are kept (plateaus), visited orders are not expanded twice.
    fn climb(&mut self, start: &[i64]) -> (Option<Vec<i64>>, Option<Vec<i64>>) {
        let Some(seq) = self.repair(start) else { return (None, None) };
        let o = self.run(&seq);
        if o.as_ref() == Some(&self.want) {
            return (Some(seq), o);
        }
        let mut seen: HashSet<Vec<i64>> = HashSet::from([seq.clone()]);
        let mut beam: Vec<(Score, Vec<i64>, Option<Vec<i64>>)> = vec![(self.score(o.as_ref()), seq, o)];
        let mut top = beam[0].clone();
        let lim = self.evals + self.budget;
        let mut stale = 0;
        while self.evals < lim && !beam.is_empty() {
            let mut nxt = vec![];
            for (_, sq, oo) in &beam {
                for s in self.neighbours(sq, oo.as_deref().unwrap_or(&[])) {
                    let Some(s) = self.repair(&s) else { continue };
                    if !seen.insert(s.clone()) {
                        continue;
                    }
                    let o2 = self.run(&s);
                    if o2.as_ref() == Some(&self.want) {
                        return (Some(s), o2);
                    }
                    nxt.push((self.score(o2.as_ref()), s, o2));
                    if self.evals >= lim {
                        break;
                    }
                }
                if self.evals >= lim {
                    break;
                }
            }
            nxt.sort_by_key(|x| std::cmp::Reverse(x.0));
            nxt.truncate(6);
            beam = nxt;
            if beam.first().is_some_and(|x| x.0 > top.0) {
                top = beam[0].clone();
                stale = 0;
            } else {
                stale += 1;
                if stale >= 4 {
                    break;
                }
            }
        }
        (Some(top.1), top.2)
    }

    /// Each tuple back toward our IL order while the issue order stays the wanted one.
    fn minimise(&mut self, mut seq: Vec<i64>) -> Vec<i64> {
        let mut changed = true;
        let lim = self.evals + self.budget;
        while changed && self.evals < lim {
            changed = false;
            let mut disp = seq.clone();
            disp.sort_by_key(|&t| std::cmp::Reverse(index(&seq, t).abs_diff(self.pos0[&t])));
            for t in disp {
                if index(&seq, t) == self.pos0[&t] {
                    continue;
                }
                let mut s: Vec<i64> = seq.iter().copied().filter(|&u| u != t).collect();
                // the place in s that keeps t's original neighbours: before the first tuple that followed it
                let k = self.seq0[self.pos0[&t] + 1..].iter().filter(|u| s.contains(u)).map(|&u| index(&s, u)).min().unwrap_or(s.len());
                s.insert(k, t);
                let Some(s) = self.repair(&s) else { continue };
                if s != seq && self.run(&s).as_ref() == Some(&self.want) && self.flips(&s) < self.flips(&seq) {
                    seq = s;
                    changed = true;
                }
            }
        }
        seq
    }

    fn flips(&self, seq: &[i64]) -> usize {
        self.flip_pairs(seq).len()
    }

    fn flip_pairs(&self, seq: &[i64]) -> Vec<Flip> {
        let p: HashMap<i64, usize> = seq.iter().enumerate().map(|(k, &t)| (t, k)).collect();
        let mut out = vec![];
        for a in &self.seq0 {
            for b in &self.seq0 {
                if self.pos0[a] < self.pos0[b] && p.get(a) > p.get(b) {
                    out.push(Flip { before: *b, after: *a });
                }
            }
        }
        out
    }

    /// The fewest tuples whose move turns our IL order into seq (the complement of the longest run of tuples kept in our
    /// relative order) with their new neighbours.
    fn moves(&self, seq: &[i64]) -> Vec<Move> {
        let p: Vec<usize> = seq.iter().map(|t| self.pos0[t]).collect();
        let n = p.len();
        let (mut best, mut prev) = (vec![1usize; n], vec![usize::MAX; n]);
        for i in 0..n {
            for j in 0..i {
                if p[j] < p[i] && best[j] + 1 > best[i] {
                    (best[i], prev[i]) = (best[j] + 1, j);
                }
            }
        }
        let mut keep = HashSet::new();
        // the first of the longest (max_by_key keeps the last it sees: walk from the end)
        let mut k = (0..n).rev().max_by_key(|&i| best[i]).unwrap_or(usize::MAX);
        while k != usize::MAX {
            keep.insert(seq[k]);
            k = prev[k];
        }
        seq.iter().enumerate().filter(|(_, t)| !keep.contains(*t))
            .map(|(i, &t)| Move { tuple: t, after: i.checked_sub(1).map(|j| seq[j]), before: seq.get(i + 1).copied() })
            .collect()
    }
}

#[derive(Serialize, Clone, Copy)]
pub struct Flip {
    before: i64,
    after: i64,
}

#[derive(Serialize)]
pub struct Move {
    tuple: i64,
    after: Option<i64>,
    before: Option<i64>,
}

#[derive(Serialize)]
struct NodeRow {
    lex: i64,
    tid: Option<String>,
    il: String,
    names: Vec<String>,
    prio: Option<i64>,
    orig: Option<usize>,
    off: Option<i64>,
}

#[derive(Serialize)]
struct First {
    pos: usize,
    ours: i64,
    orig: i64,
    prio_ours: Option<i64>,
    prio_orig: Option<i64>,
}

#[derive(Serialize)]
struct GameReg {
    renamed: usize,
    same_order: bool,
    prefix: i64,
    pos: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    il_order: Option<Vec<i64>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    flips: Option<Vec<Flip>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    moves: Option<Vec<Move>>,
}

/// One DAG edit of edgeedit.
#[derive(Serialize, Clone)]
pub struct DagEdit {
    edit: &'static str,
    a: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    b: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    lat: Option<i64>,
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    ty: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    d: Option<i64>,
    why: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    prefix: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pos: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    a_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    b_name: Option<String>,
}

#[derive(Serialize)]
struct EdgeEdit {
    evals: usize,
    found: Vec<DagEdit>,
    chain: Option<Vec<DagEdit>>,
    chain_ok: bool,
    capped: bool,
}

#[derive(Serialize)]
pub struct Record {
    region: Option<String>,
    n: usize,
    how: &'static str,
    traced: Vec<i64>,
    wanted: Vec<i64>,
    nodes: Vec<NodeRow>,
    #[serde(skip_serializing_if = "Option::is_none")]
    first: Option<First>,
    pub verdict: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    why: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    selftest: Option<[usize; 2]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    evals: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    best_prefix: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    best_pos: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    gamereg: Option<GameReg>,
    #[serde(skip_serializing_if = "Option::is_none")]
    il_order: Option<Vec<i64>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    flips: Option<Vec<Flip>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    moves: Option<Vec<Move>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    edgeedit: Option<EdgeEdit>,
}

impl Record {
    /// (the registers alone give the order, registers and an IL order do)
    pub fn by_registers(&self) -> (bool, bool) {
        self.gamereg.as_ref().map_or((false, false), |g| (g.same_order, g.il_order.as_ref().is_some_and(|v| !v.is_empty())))
    }
}

/// [(base, offset text, PAS)] of a tuple's memory leaves (`[rsp:1008+272]@6:1008` -> ('rsp', '272', '6')).
fn memops(txt: &str) -> Vec<(String, String, String)> {
    MEMOP.captures_iter(txt).map(|m| {
        let inner = &m[1];
        let base = inner.split(['+', '-', '*']).next().unwrap_or("").split(':').next().unwrap_or("").rsplit('=').next().unwrap_or("").trim();
        let off = OFF.find(inner).map_or(String::new(), |x| x.as_str().replace(' ', ""));
        (base.to_string(), off, m.get(2).map_or(String::new(), |x| x.as_str().to_string()))
    }).collect()
}

/// The source construct an edge between tuples a and b stands for (named from their IL).
fn construct(g: &Graph64, a: i64, b: i64, ty: i64) -> String {
    let text = |t: i64| g.txt.get(&t).map_or("", String::as_str);
    let (ta, tb) = (text(a), text(b));
    let code = |t: &str| t.split_whitespace().next().unwrap_or("?").to_string();
    if (code(ta) + &code(tb)).to_lowercase().contains("call") {
        return "call: memory is ordered around the call (a store / load the callee may see)".into();
    }
    if ty & 0x2000 != 0 {
        return "volatile access".into();
    }
    if ty & 0x80000 != 0 && ty & 0xe7 == 0 {
        return "control edge: the region's branch / end holds it (block shape, not a source operand)".into();
    }
    if ty & 0xe0 == 0 {
        let k = if ty & 2 != 0 { "anti" } else if ty & 4 != 0 { "output" } else { "true" };
        return format!("register {} edge: the value / register reuse (allocation, not memory)", k);
    }
    let side = |t: &str| {
        let mut m = memops(t);
        if m.is_empty() {
            // a home symbol (s175: a local / spill slot the IL names) is a stack leaf
            if let Some(h) = HOME.captures(t.split_once(" | ").map_or(t, |x| x.1)) {
                m.push((format!("home {}", &h[1]), String::new(), String::new()));
            }
        }
        m
    };
    let (ma, mb) = (side(ta), side(tb));
    let (Some((ba, oa, pa)), Some((bb, ob, pb))) = (ma.first(), mb.first()) else {
        return "memory edge with one side without a memory leaf (a call-like / pseudo tuple)".into();
    };
    let stack = |x: &str| x == "rsp" || x == "rbp" || x.starts_with("home ");
    if stack(ba) && stack(bb) {
        return format!("stack slots [{}{}] / [{}{}]: locals / spills / outgoing arguments (frame layout)", ba, oa, bb, ob);
    }
    if ba == bb {
        let or0 = |o: &str| if o.is_empty() { "+0".to_string() } else { o.to_string() };
        let diff = if oa == ob { String::new() } else { format!(" ({} vs {})", or0(oa), or0(ob)) };
        return format!("same base {}, {} field{}: one pointer / reference, {}", ba, if oa == ob { "same" } else { "different" }, diff,
                       if oa == ob { "the same location" } else { "c2 keeps the edge unless it proves the fields disjoint" });
    }
    if !pa.is_empty() && pa == pb {
        return format!("different bases {} / {}, one alias set (PAS {}): two pointers / references that may alias", ba, bb, pa);
    }
    let q = |p: &str| if p.is_empty() { "?".to_string() } else { p.to_string() };
    format!("different bases {} / {}, alias sets {} / {}", ba, bb, q(pa), q(pb))
}

const CAP: usize = 6000;
const STEPS: usize = 8;

struct Capped;

struct Editor<'a> {
    g: &'a Graph64,
    want: &'a [i64],
    pw: HashMap<i64, usize>,
    mem: HashSet<i64>,
    evals: usize,
}

type Nsd = HashMap<i64, i64>;

impl Editor<'_> {
    fn run(&mut self, edges: &[E4], nsd: &Nsd) -> std::result::Result<Vec<i64>, Capped> {
        if self.evals >= CAP {
            return Err(Capped);
        }
        self.evals += 1;
        Ok(self.g.replay(edges, nsd).order)
    }

    fn score(&self, o: &[i64]) -> Score {
        if o.is_empty() {
            return (-1, -1);
        }
        (prefix(o, self.want) as i64, o.iter().zip(self.want).filter(|(x, y)| x == y).count() as i64)
    }

    fn apply(&self, e: &[E4], nsd: &Nsd, ed: &DagEdit) -> (Vec<E4>, Nsd) {
        let mut nsd = nsd.clone();
        let mut e = e.to_vec();
        let pair = (ed.a, ed.b.unwrap_or(0));
        let d = ed.d.unwrap_or(0);
        match ed.edit {
            "remove" => e.retain(|x| (x.0, x.1) != pair),
            "add" => e.push((pair.0, pair.1, ed.lat.unwrap_or(0), 0x20)),
            "nsucc" => *nsd.entry(ed.a).or_insert(0) += d,
            _ => {
                for x in e.iter_mut().filter(|x| (x.0, x.1) == pair) {
                    x.2 = (x.2 & !0xffff) | ((x.2 & 0xffff) + d).max(0);
                }
            }
        }
        (e, nsd)
    }

    /// The edits at the first difference (ours x, the original's y); `at` None: every edit.
    fn edits(&self, e: &[E4], at: Option<(i64, i64)>) -> Vec<DagEdit> {
        let g = self.g;
        let has = |t: i64| g.nodes.contains_key(&t);
        let have: HashSet<(i64, i64)> = e.iter().map(|x| (x.0, x.1)).collect();
        let mut nodes: Vec<i64> = g.nodes.keys().copied().collect();
        nodes.sort();
        let new = |edit: &'static str, a: i64, why: String| DagEdit { edit, a, b: None, lat: None, ty: None, d: None, why, prefix: None,
                                                                      pos: None, a_name: None, b_name: None };
        let mut out = vec![];
        for &(a, b, lat, ty) in e {
            if has(a) && has(b) && ty & 1 == 0 && at.is_none_or(|(x, y)| b == y || a == x) {
                out.push(DagEdit { b: Some(b), lat: Some(lat & 0xffff), ty: Some(etype(ty & 0xfffff)), ..new("remove", a, construct(g, a, b, ty)) });
            }
        }
        let ts = match at {
            None => nodes.clone(),
            Some((x, y)) => vec![x, y],
        };
        for t in ts {
            for d in [-1i64, 1, -2, 2] {
                let why = format!("nsucc {:+}: {} use{} of its value in the region", d, if d > 0 { "one more" } else { "one fewer" },
                                  if d.abs() == 1 { "" } else { "s" });
                out.push(DagEdit { d: Some(d), ..new("nsucc", t, why) });
            }
        }
        for &(a, b, lat, ty) in e {
            if has(a) && has(b) && at.is_none_or(|(x, y)| a == x || a == y || b == x || b == y) {
                for d in [-2i64, -1, 1, 2] {
                    let l = lat & 0xffff;
                    if l + d >= 0 {
                        let why = format!("latency {} -> {}: the producer's form (a folded memory operand / another instruction kind)", l, l + d);
                        out.push(DagEdit { b: Some(b), lat: Some(l), d: Some(d), ty: Some(etype(ty & 0xfffff)), ..new("latency", a, why) });
                    }
                }
            }
        }
        let pw = |t: i64| self.pw.get(&t).map_or(-1, |&k| k as i64);
        for &a in &nodes {
            for &b in &nodes {
                if a < b && pw(a) < pw(b) && !have.contains(&(a, b)) && (self.mem.contains(&a) || self.mem.contains(&b))
                    && at.is_none_or(|(x, y)| b == x || a == y)
                {
                    for lat in [0, 1] {
                        out.push(DagEdit { b: Some(b), lat: Some(lat), ty: Some("mem-true".into()), ..new("add", a, construct(g, a, b, 0x20)) });
                    }
                }
            }
        }
        out
    }

    /// The minimal DAG change that gives the original's order. Edits: an edge removed (never a true register
    /// dependence), a latency changed (+-1, +-2), a node's nsucc changed (+-1, +-2: a use more / less in the region), a
    /// memory edge added (a before b in both the IL and the original's order). First every single edit; when none gives
    /// the order, a greedy chain: at the first difference the targeted edits are scored (prefix, positions in place)
    /// and the best one kept, up to 8 edits.
    fn search(&mut self) -> EdgeEdit {
        let e0 = self.g.edges.clone();
        let (mut found, mut chain, mut ok) = (vec![], None, false);
        let capped = self.search_in(&e0, &mut found, &mut chain, &mut ok).is_err();
        EdgeEdit { evals: self.evals, found, chain, chain_ok: ok, capped }
    }

    fn search_in(&mut self, e0: &[E4], found: &mut Vec<DagEdit>, chain: &mut Option<Vec<DagEdit>>, ok: &mut bool)
        -> std::result::Result<(), Capped> {
        let want = self.want;
        for ed in self.edits(e0, None) {
            let (e, n) = self.apply(e0, &Nsd::new(), &ed);
            if self.run(&e, &n)? == want {
                found.push(ed);
            }
        }
        if !found.is_empty() {
            return Ok(());
        }
        let (mut e, mut nsd) = (e0.to_vec(), Nsd::new());
        let c = chain.insert(vec![]);
        let mut o = self.run(&e, &nsd)?;
        let mut cur = self.score(&o);
        for _ in 0..STEPS {
            let p = prefix(&o, want);
            if p >= want.len() {
                *ok = true;
                break;
            }
            let at = o.get(p).map(|&x| (x, want[p]));
            let mut best: Option<(Score, DagEdit, Vec<E4>, Nsd, Vec<i64>)> = None;
            for ed in self.edits(&e, at) {
                let (e2, n2) = self.apply(&e, &nsd, &ed);
                let o2 = self.run(&e2, &n2)?;
                let sc = self.score(&o2);
                if sc > cur && best.as_ref().is_none_or(|b| sc > b.0) {
                    best = Some((sc, ed, e2, n2, o2));
                }
            }
            let Some((sc, ed, e2, n2, o2)) = best else { break };
            (cur, e, nsd, o) = (sc, e2, n2, o2);
            c.push(DagEdit { prefix: Some(sc.0), pos: Some(sc.1), ..ed });
        }
        *ok = *ok || o == want;
        Ok(())
    }
}

/// Python's random.Random(seed): MT19937 and randrange.
struct Random {
    mt: [u32; 624],
    at: usize,
}

impl Random {
    fn new(seed: u32) -> Random {
        let mut mt = [0u32; 624];
        mt[0] = 19650218;
        for i in 1..624 {
            mt[i] = 1812433253u32.wrapping_mul(mt[i - 1] ^ (mt[i - 1] >> 30)).wrapping_add(i as u32);
        }
        let key = [seed];
        let (mut i, mut j) = (1, 0);
        for _ in 0..624 {
            mt[i] = (mt[i] ^ (mt[i - 1] ^ (mt[i - 1] >> 30)).wrapping_mul(1664525)).wrapping_add(key[j]).wrapping_add(j as u32);
            i += 1;
            j = (j + 1) % key.len();
            if i >= 624 {
                mt[0] = mt[623];
                i = 1;
            }
        }
        for _ in 0..623 {
            mt[i] = (mt[i] ^ (mt[i - 1] ^ (mt[i - 1] >> 30)).wrapping_mul(1566083941)).wrapping_sub(i as u32);
            i += 1;
            if i >= 624 {
                mt[0] = mt[623];
                i = 1;
            }
        }
        mt[0] = 0x80000000;
        Random { mt, at: 624 }
    }

    fn word(&mut self) -> u32 {
        if self.at >= 624 {
            for k in 0..624 {
                let y = (self.mt[k] & 0x80000000) | (self.mt[(k + 1) % 624] & 0x7fffffff);
                self.mt[k] = self.mt[(k + 397) % 624] ^ (y >> 1) ^ if y & 1 != 0 { 0x9908b0df } else { 0 };
            }
            self.at = 0;
        }
        let mut y = self.mt[self.at];
        self.at += 1;
        y ^= y >> 11;
        y ^= (y << 7) & 0x9d2c5680;
        y ^= (y << 15) & 0xefc60000;
        y ^ (y >> 18)
    }

    fn below(&mut self, n: u32) -> usize {
        let bits = 32 - n.leading_zeros();
        loop {
            let r = self.word() >> (32 - bits);
            if r < n {
                return r as usize;
            }
        }
    }
}

/// The search's competence on this region: random valid IL orders P (k swaps of our order, repaired), their model issue
/// orders W' = model(P), and whether the search finds an order giving W' from our IL order. -> [found, tried]
fn selftest(g: &Graph64, tables: &Tables, n: usize, budget: usize) -> [usize; 2] {
    let mut rnd = Random::new(1);
    let (mut found, mut tried) = (0, 0);
    let mut base = Search::new(g, tables, &g.order, budget, None);
    for i in 0..n {
        let mut seq = base.seq0.clone();
        if seq.len() < 2 {
            break;
        }
        for _ in 0..1 + i {
            let j = rnd.below(seq.len() as u32 - 1);
            seq.swap(j, j + 1);
        }
        let Some(seq) = base.repair(&seq) else { continue };
        let w = base.run(&seq);
        let ours = base.run(&base.seq0.clone());
        let Some(w) = w.filter(|w| !w.is_empty() && Some(w) != ours.as_ref()) else { continue };
        tried += 1;
        let mut sr = Search::new(g, tables, &w, budget, None);
        for start in starts(&w, &sr.seq0) {
            if sr.climb(&start).1.as_ref() == Some(&w) {
                found += 1;
                break;
            }
        }
    }
    [found, tried]
}

/// Our IL order, then the wanted order itself (with the tuples it lacks behind it).
fn starts(want: &[i64], seq0: &[i64]) -> [Vec<i64>; 2] {
    let mut w = want.to_vec();
    w.extend(seq0.iter().filter(|t| !want.contains(t)));
    [seq0.to_vec(), w]
}

#[derive(Clone, Copy)]
pub struct Opts {
    pub budget: usize,
    pub selftest: usize,
}

/// The verdict for one differing region: `solved`, `prio`, `unsolved` or `nomodel`.
pub fn ilorder(reg: &Reg, want: &[i64], pl: &Placement, o: Opts, out: &mut String) -> Result<Option<Record>> {
    let Reg::X64(g, tables) = reg else { return Ok(None) };
    let (g, tables): (&Graph64, &Tables) = (g, tables);
    let got = g.replay(&g.edges, &Nsd::new());
    let (base, prio) = (got.order, got.prio);
    let mut lexes: Vec<i64> = g.txt.keys().copied().collect();
    lexes.sort();
    let mut rec = Record {
        region: g.tid.keys().min().map(|t| g.tid[t].clone()),
        n: g.nodes.len(),
        how: g.how.text(),
        traced: g.order.clone(),
        wanted: want.to_vec(),
        nodes: lexes.iter().map(|&t| {
            let il = g.txt[&t].clone();
            NodeRow { lex: t, tid: g.tid.get(&t).cloned(), names: names(&il), il, prio: g.nodes.get(&t).map(|n| n.prio),
                      orig: pl.matches.get(&t).copied(), off: pl.offs.get(&t).copied() }
        }).collect(),
        first: None, verdict: String::new(), why: None, selftest: None, evals: None, best_prefix: None, best_pos: None, gamereg: None,
        il_order: None, flips: None, moves: None, edgeedit: None,
    };
    let p0 = prefix(&base, want);
    if p0 < want.len() && p0 < base.len() {
        let (x, y) = (base[p0], want[p0]);
        rec.first = Some(First { pos: p0, ours: x, orig: y, prio_ours: prio.get(&x).copied(), prio_orig: prio.get(&y).copied() });
    }
    if !matches!(g.how, How::Predicted) || g.region.nodes.as_ref().is_none_or(Vec::is_empty) {
        rec.verdict = "nomodel".into();
        rec.why = Some("the region's DAG is not the one predicted from its IL".into());
        let _ = writeln!(out, "   ilorder: nomodel (the region's DAG is not the one predicted from its IL)");
        return Ok(Some(rec));
    }
    if o.selftest > 0 {
        let [f, t] = selftest(g, tables, o.selftest, o.budget);
        rec.selftest = Some([f, t]);
        let _ = writeln!(out, "   selftest: the search finds {} of {} model-made orders", f, t);
    }
    let want_v = want.to_vec();
    let mut sr = Search::new(g, tables, want, o.budget, None);
    let mut sol = None;
    for start in starts(want, &sr.seq0) {
        let (seq, res) = sr.climb(&start);
        if res.as_ref() == Some(&want_v) {
            sol = seq;
            break;
        }
    }
    let best = sr.scores.iter().copied().max().unwrap_or((0, 0));
    (rec.evals, rec.best_prefix, rec.best_pos) = (Some(sr.evals), Some(best.0), Some(best.1));
    // the same model with the ORIGINAL's registers on each matched tuple (its register anti / output / true edges):
    // does the original's allocation alone, or with an IL order, give the original's order? (schedule rows that are
    // register-allocation rows in disguise)
    let regs = Regs::of(tables)?;
    let mut gr = Search::new(g, tables, want, o.budget, Some((&regs, pl)));
    let seq0 = gr.seq0.clone();
    let g0 = gr.run(&seq0);
    let gs = gr.score(g0.as_ref());
    let same = g0.as_ref() == Some(&want_v);
    let mut game = GameReg { renamed: gr.renamed, same_order: same, prefix: gs.0, pos: gs.1, il_order: None, flips: None, moves: None };
    let mut gsol = false;
    if !same && gr.renamed > 0 {
        for start in starts(want, &gr.seq0) {
            let (seq, res) = gr.climb(&start);
            if res.as_ref() == Some(&want_v) {
                if let Some(seq) = seq {
                    let s = gr.minimise(seq);
                    game.flips = Some(gr.flip_pairs(&s));
                    game.moves = Some(gr.moves(&s));
                    game.il_order = Some(s);
                    gsol = true;
                }
                break;
            }
        }
    }
    let what = if same {
        "the model gives the original's order".to_string()
    } else if gsol {
        format!("an IL order gives it ({} flips)", game.flips.as_ref().map_or(0, Vec::len))
    } else {
        format!("prefix {} / {}, {} positions (ours {} / {})", game.prefix, want.len(), game.pos, p0, want.len())
    };
    let _ = writeln!(out, "   gamereg: {} tuples renamed to the original's registers: {}", gr.renamed, what);
    rec.gamereg = Some(game);
    let named = |t: i64| {
        let n = names(g.txt.get(&t).map_or("", String::as_str)).join(", ");
        format!("{} [{}]", reg.name(t), if n.is_empty() { "-".to_string() } else { n })
    };
    if let Some(sol) = sol {
        let sol = sr.minimise(sol);
        let moves = sr.moves(&sol);
        rec.verdict = "solved".into();
        rec.flips = Some(sr.flip_pairs(&sol));
        let row: Vec<String> = sol.iter().map(i64::to_string).collect();
        let _ = writeln!(out, "   ilorder: SOLVED by IL order ({} evals): {}", sr.evals, row.join(" "));
        for m in &moves {
            let nb = |t: Option<i64>| t.map_or("-".to_string(), named);
            let _ = writeln!(out, "     move {} to after {} (before {})", nb(Some(m.tuple)), nb(m.after), nb(m.before));
        }
        rec.il_order = Some(sol);
        rec.moves = Some(moves);
    } else {
        let why = rec.first.as_ref().and_then(|f| {
            let (x, y) = (f.ours, f.orig);
            let (px, py) = (prio.get(&x).copied().unwrap_or(0), prio.get(&y).copied().unwrap_or(0));
            (py < px).then(|| format!("at the first difference the original's tuple {} has priority {:x} < ours {} {:x}", reg.name(y), py, reg.name(x), px))
        });
        rec.verdict = if why.is_some() { "prio" } else { "unsolved" }.into();
        rec.why = Some(why.clone().unwrap_or_else(|| "no IL order found within the budget".into()));
        let mut ed = Editor {
            g, want, pw: want.iter().enumerate().map(|(k, &t)| (t, k)).collect(),
            mem: g.nodes.keys().copied().filter(|t| g.txt.get(t).is_some_and(|x| x.contains('['))).collect(),
            evals: 0,
        };
        let mut ee = ed.search();
        for f in ee.found.iter_mut().chain(ee.chain.iter_mut().flatten()) {
            f.a_name = Some(named(f.a));
            f.b_name = f.b.map(named);
        }
        let chain = match &ee.chain {
            Some(c) => format!("{} edits -> {}", c.len(), if ee.chain_ok { "the order" } else { "partial" }),
            None => "-".into(),
        };
        let _ = writeln!(out, "   edgeedit: {} single DAG edits give the original's order; chain {} ({} evals{})", ee.found.len(), chain,
                         ee.evals, if ee.capped { ", capped" } else { "" });
        let shown = if ee.found.is_empty() { ee.chain.as_deref().unwrap_or(&[]) } else { &ee.found[..] };
        for f in shown.iter().take(8) {
            let arrow = f.b_name.as_ref().map_or(String::new(), |b| format!(" -> {}", b));
            let _ = writeln!(out, "     {} {}{}: {}", f.edit, f.a_name.as_deref().unwrap_or(""), arrow, f.why);
        }
        let tail = why.map_or(String::new(), |w| format!("; {}", w));
        let _ = writeln!(out, "   ilorder: not solved by IL order ({} evals, best prefix {} / {}, {} positions){}", sr.evals, best.0,
                         want.len(), best.1, tail);
        rec.edgeedit = Some(ee);
    }
    Ok(Some(rec))
}
