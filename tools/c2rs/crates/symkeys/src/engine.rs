//! The allocator replay, edits, OptHashNode weights and the pass-2 sort prediction (tools/symkeys.py: stream, replay,
//! FastKeys, apply_edits, op_weight, flips, nary_order, ...), written to give the same numbers.

use crate::model::*;
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

/// Build parameters the model reads (build table keys symkeys_init_used, symkeys_nofree).
#[derive(Clone)]
pub struct Params {
    pub init_used: [i64; 5],
    pub nofree: [bool; 5],
}

impl Params {
    pub fn from_build(b: &c2core::Build) -> Params {
        let mut p = Params { init_used: [0; 5], nofree: [false, false, false, false, true] };
        if let Some(v) = b.get("symkeys_nofree").and_then(|v| v.as_array()) {
            p.nofree = [false; 5];
            for c in v {
                if let Some(c) = c.as_str().and_then(Cls::parse) {
                    p.nofree[c as usize] = true;
                }
            }
        }
        if let Some(v) = b.get("symkeys_init_used").and_then(|v| v.as_object()) {
            for (k, n) in v {
                if let Some(c) = Cls::parse(k) {
                    p.init_used[c as usize] = n.as_i64().unwrap_or(0);
                }
            }
        }
        p
    }
}

/// An error that symkeys.py raises as SystemExit (printed as its message).
#[derive(Debug, Clone)]
pub struct Exit(pub String);

pub type R<T> = Result<T, Exit>;

#[derive(Clone, Copy)]
pub struct AOp {
    pub alloc: bool,
    pub cls: Option<Cls>,
    pub sym: Option<usize>,
    pub key: i64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ORef {
    Orig(usize),
    Ins(Cls),
}

/// SymInit + SymAlloc + SymFree state.
#[derive(Clone)]
pub struct St {
    pub nxt: i64,
    pub cur: [Option<(i64, i64)>; 5],
    pub free: [Vec<i64>; 5],
    pub owner: HashMap<i64, i64>,
}

pub const NONE: i64 = i64::MIN;

pub struct Model<'a> {
    pub f: &'a Func,
    pub p: Params,
    pub ops: Vec<AOp>,
    /// first op index of each sym's allocation
    pub pos: Vec<Option<usize>>,
    pub sortsyms: Vec<bool>,
    pub sortsyms_list: Vec<usize>,
    peers: HashMap<(String, String), Vec<usize>>,
    noted: std::sync::Mutex<HashSet<String>>,
}

impl St {
    pub fn init(p: &Params) -> St {
        let mut nxt = 0;
        let mut cur = [None; 5];
        for c in [Cls::Frame, Cls::Glob, Cls::Tmp, Cls::Other] {
            cur[c as usize] = Some((nxt + p.init_used[c as usize], nxt + 32));
            nxt += 32;
        }
        St { nxt, cur, free: Default::default(), owner: HashMap::new() }
    }
    pub fn copy(&self) -> St {
        St { nxt: self.nxt, cur: self.cur, free: self.free.clone(), owner: HashMap::new() }
    }
    /// One op: the key of an allocation.
    #[inline]
    pub fn step(&mut self, p: &Params, alloc: bool, cls: Option<Cls>, symkey: Option<i64>, fkey: i64) -> Option<i64> {
        if alloc {
            let c = cls.unwrap() as usize;
            let k = if !p.nofree[c] && !self.free[c].is_empty() {
                self.free[c].pop().unwrap()
            } else {
                let cur = match self.cur[c] {
                    Some(x) if x.0 != x.1 => x,
                    _ => {
                        let x = (self.nxt, self.nxt + 32);
                        self.nxt += 32;
                        x
                    }
                };
                self.cur[c] = Some((cur.0 + 1, cur.1));
                cur.0
            };
            if let Some(sk) = symkey {
                self.owner.insert(sk, k);
            }
            Some(k)
        } else {
            let k = self.owner.remove(&fkey).unwrap_or(fkey);
            if let Some(c) = cls {
                self.free[c as usize].push(k);
            }
            None
        }
    }
}

fn rx(cell: &'static OnceLock<Regex>, pat: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pat).unwrap())
}

pub fn h16(key: i64) -> i64 {
    let e = ((key >> 16) ^ (key & 0xffff)) & 0xffffffff;
    ((((e << 5) & 0xffffffff) >> 16) ^ ((e & 0x7ff) << 5)) & 0xffff
}

pub fn shash(s: &Sym, key: i64) -> i64 {
    if matches!(s.cls, Cls::Tmp | Cls::Hash) {
        (key << 6) & 0xffff
    } else {
        h16(key)
    }
}

/// `_g`: the part of an operand's hash a symbol's key gives.
#[inline]
pub fn gk(s: &Sym, key: i64) -> Option<i64> {
    match s.cls {
        Cls::Frame | Cls::Glob => Some(h16(key)),
        Cls::Tmp | Cls::Hash => Some((key << 6) & 0xffff),
        Cls::Other => None,
    }
}

/// A key map: dense, NONE = absent (Python: a dict id(sym) -> key).
pub struct NK(pub Vec<i64>);

impl NK {
    #[inline]
    pub fn get(&self, i: usize) -> Option<i64> {
        let v = self.0[i];
        if v == NONE { None } else { Some(v) }
    }
    #[inline]
    pub fn or(&self, i: usize, d: i64) -> i64 {
        let v = self.0[i];
        if v == NONE { d } else { v }
    }
}

pub fn split_edits(edits: &[String]) -> Vec<String> {
    edits.iter().flat_map(|e| e.split('|').map(|x| x.to_string()).collect::<Vec<_>>()).collect()
}

pub fn py_repr(s: &str) -> String {
    let q = if s.contains('\'') && !s.contains('"') { '"' } else { '\'' };
    let mut o = String::new();
    o.push(q);
    for ch in s.chars() {
        match ch {
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\t' => o.push_str("\\t"),
            '\r' => o.push_str("\\r"),
            c if c == q => {
                o.push('\\');
                o.push(c)
            }
            c => o.push(c),
        }
    }
    o.push(q);
    o
}

pub struct FastKeys {
    pub deps: Vec<bool>,
    pub ndeps: usize,
    pub stop: usize,
    pub snaps: Vec<(usize, St)>,
}

impl<'a> Model<'a> {
    pub fn new(f: &'a Func, p: Params) -> Model<'a> {
        let mut ops = vec![];
        let mut pos = vec![None; f.syms.len()];
        for e in &f.events {
            match e {
                Ev::Alloc(s) => {
                    if pos[*s].is_none() {
                        pos[*s] = Some(ops.len());
                    }
                    ops.push(AOp { alloc: true, cls: Some(f.syms[*s].cls), sym: Some(*s), key: 0 })
                }
                Ev::Free { key, cls } => ops.push(AOp { alloc: false, cls: *cls, sym: None, key: *key }),
                _ => {}
            }
        }
        let mut sortsyms = vec![false; f.syms.len()];
        for so in &f.sorts {
            for o in &so.ops {
                for x in o.syms() {
                    sortsyms[x] = true;
                }
            }
        }
        let sortsyms_list = (0..f.syms.len()).filter(|&i| sortsyms[i]).collect();
        let mut peers: HashMap<(String, String), Vec<usize>> = HashMap::new();
        for (i, s) in f.syms.iter().enumerate() {
            if let Some(b) = &s.inl_base {
                peers.entry((b.clone(), s.name.clone())).or_default().push(i);
            }
        }
        Model { f, p, ops, pos, sortsyms, sortsyms_list, peers, noted: Default::default() }
    }

    pub fn sym(&self, i: usize) -> &Sym {
        &self.f.syms[i]
    }

    // ------------------------------------------------------------ replay

    fn key_of_op(&self, op: &AOp) -> Option<i64> {
        op.sym.map(|s| self.f.syms[s].key)
    }

    pub fn step_ref(&self, st: &mut St, r: ORef) -> Option<i64> {
        match r {
            ORef::Orig(i) => {
                let op = &self.ops[i];
                st.step(&self.p, op.alloc, op.cls, self.key_of_op(op), op.key)
            }
            ORef::Ins(c) => st.step(&self.p, true, Some(c), None, 0),
        }
    }

    /// check_replay: (keys reproduced, allocations)
    pub fn check_replay(&self) -> (usize, usize) {
        let mut st = St::init(&self.p);
        let (mut ok, mut n) = (0, 0);
        for op in &self.ops {
            if let Some(k) = st.step(&self.p, op.alloc, op.cls, self.key_of_op(op), op.key) {
                n += 1;
                if Some(k) == self.key_of_op(op) {
                    ok += 1;
                }
            }
        }
        (ok, n)
    }

    /// keys_after: every allocated symbol's key in the edited stream.
    pub fn keys_after(&self, ed: &[ORef]) -> NK {
        let mut out = vec![NONE; self.f.syms.len()];
        let mut st = St::init(&self.p);
        for r in ed {
            if let Some(k) = self.step_ref(&mut st, *r) {
                if let ORef::Orig(i) = r {
                    if let Some(s) = self.ops[*i].sym {
                        out[s] = k;
                    }
                }
            }
        }
        NK(out)
    }

    pub fn base_keys(&self) -> NK {
        NK(self.f.syms.iter().map(|s| s.key).collect())
    }

    // ------------------------------------------------------------ names

    /// find(): a symbol by label or name, NAME@KEY / #KEY by key.
    pub fn find(&self, name: &str) -> R<usize> {
        let syms = &self.f.syms;
        let mut hits: Vec<usize> = (0..syms.len()).filter(|&i| syms[i].label == name).collect();
        if hits.is_empty() {
            hits = (0..syms.len()).filter(|&i| syms[i].name == name).collect();
        }
        if hits.is_empty() {
            static A: OnceLock<Regex> = OnceLock::new();
            static B: OnceLock<Regex> = OnceLock::new();
            let m = rx(&A, r"^(.*?)@(\d+)$").captures(name).or_else(|| rx(&B, r"^()#(\d+)$").captures(name));
            if let Some(m) = m {
                let g1 = m.get(1).unwrap().as_str();
                let k: i64 = m[2].parse().unwrap_or(-1);
                hits = (0..syms.len())
                    .filter(|&i| syms[i].key == k && (g1.is_empty() || syms[i].label == g1 || syms[i].name == g1))
                    .collect();
            }
        }
        if hits.is_empty() {
            return Err(Exit(format!("no symbol {} (names are as `keys` prints them; NAME@KEY or #KEY selects by key)", name)));
        }
        if hits.len() > 1 && syms[hits[0]].label == name {
            let keys: HashSet<i64> = hits.iter().map(|&i| syms[i].key).collect();
            if keys.len() > 1 {
                let mut n = self.noted.lock().unwrap();
                if n.insert(name.to_string()) {
                    eprintln!("symkeys: {} names {} symbols (keys {}); using key {}, select one with {}@KEY", name, hits.len(),
                              hits.iter().map(|&i| syms[i].key.to_string()).collect::<Vec<_>>().join(", "), syms[hits[0]].key, name);
                }
            }
        }
        Ok(hits[0])
    }

    pub fn anchor_of(&self, i: usize) -> String {
        let s = &self.f.syms[i];
        if self.f.label_count.get(&s.label).copied().unwrap_or(0) == 1 {
            s.label.clone()
        } else {
            format!("{}@{}", s.label, s.key)
        }
    }

    // ------------------------------------------------------------ visibility

    pub fn visible(&self, i: usize, show_all: bool) -> bool {
        let s = &self.f.syms[i];
        if let Some(o) = self.f.optidx {
            if s.idx > o {
                return s.phase == "opt" && self.sortsyms[i];
            }
        }
        if let Some(fr) = s.freed {
            if self.f.optidx.map_or(true, |o| fr < o) {
                return show_all;
            }
        }
        if show_all {
            return true;
        }
        matches!(s.cls, Cls::Frame | Cls::Glob) || s.user
    }

    // ------------------------------------------------------------ edits

    fn op_index_of_event(&self, ei: &str) -> R<usize> {
        let n: usize = ei.parse().map_err(|_| Exit(format!("invalid literal for int() with base 10: {}", py_repr(ei))))?;
        let n = n.min(self.f.events.len());
        Ok(if n == self.f.events.len() { self.ops.len() } else { self.f.ops_before[n] })
    }

    /// _sub_drop: the last n live allocations of cls before op index `at`.
    pub fn sub_drop(&self, at: usize, cls: Cls, n: usize) -> Vec<usize> {
        let at = at.min(self.ops.len());
        let freed: HashSet<i64> = self.ops[..at].iter().filter(|o| !o.alloc).map(|o| o.key).collect();
        let mut out = vec![];
        for i in (0..at).rev() {
            let op = &self.ops[i];
            if op.alloc && op.cls == Some(cls) {
                if let Some(s) = op.sym {
                    if !freed.contains(&self.f.syms[s].key) {
                        out.push(i);
                        if out.len() == n {
                            break;
                        }
                    }
                }
            }
        }
        out.sort();
        out
    }

    /// apply_edits -> the edited op stream.
    /// move_swaps: `move:V,W`, V's declaration statement (every reader allocation of its line) moved before W's.
    pub fn move_swaps(&self, e: &str) -> R<Vec<(usize, usize)>> {
        static RE: OnceLock<Regex> = OnceLock::new();
        let Some(m) = rx(&RE, r"^move:(.+),(.+)$").captures(e) else {
            return Err(Exit(format!("bad edit {} (move:V,W)", py_repr(e))));
        };
        let (v, w) = (self.find(&m[1])?, self.find(&m[2])?);
        let (sv, sw) = (&self.f.syms[v], &self.f.syms[w]);
        let inl = |s: &Sym| s.inl.as_deref().map_or(false, |x| !x.is_empty());
        if inl(sv) || inl(sw) || sv.phase != "reader" || sw.phase != "reader" {
            return Err(Exit(format!("{}: V and W are locals of the function itself (not of an inline helper)", e)));
        }
        if sv.line <= sw.line {
            return Err(Exit(format!("{}: V's statement must come after W's in the source (an earlier one moves later when the statements after it move up: move those)", e)));
        }
        let rows: Vec<usize> = (0..self.f.syms.len()).filter(|&i| {
            let s = &self.f.syms[i];
            s.phase == "reader" && s.creator != "SymInit"
        }).collect();
        let at = *rows.iter().find(|&&i| i == w || self.f.syms[i].line == sw.line).unwrap();
        let at_idx = self.f.syms[at].idx;
        Ok(rows.into_iter().filter(|&i| self.f.syms[i].line == sv.line && self.f.syms[i].idx > at_idx).map(|i| (i, at)).collect())
    }

    /// spelling: the source change a frame edit of the function itself stands for.
    pub fn spelling(&self, e: &str) -> Option<String> {
        static RP: OnceLock<Regex> = OnceLock::new();
        let parts: Vec<_> = e.split('|').filter_map(|x| rx(&RP, r"^add:frame@([^#].*):(\d+)$").captures(x)).collect();
        if parts.len() == e.split('|').count() {
            let at: Vec<&Sym> = parts.iter().filter_map(|m| self.find(&m[1]).ok()).map(|i| &self.f.syms[i]).collect();
            let helper = |x: &Sym| x.inl.as_deref().map_or("", |i| i.rfind('#').map_or(i, |k| &i[..k])).to_string();
            if at.len() == parts.len() && !helper(at[0]).is_empty() && at.iter().all(|x| helper(x) == helper(at[0]))
                && parts.iter().all(|m| m[2] == parts[0][2]) {
                let n: usize = parts[0][2].parse().ok()?;
                let own = self.f.syms.iter().filter(|x| x.inl == at[0].inl && x.cls == Cls::Frame && x.phase != "opt" && x.kind != 5
                    && !x.name.is_empty() && !x.name.contains('+') && !x.name.starts_with('$')).count();
                return Some(format!("`{}` with {} initialised local{} more: it has {} now, {} in total (parameters do not count)",
                                    short(&helper(at[0])), n, if n == 1 { "" } else { "s" }, own, own + n));
            }
        }
        static RH: OnceLock<Regex> = OnceLock::new();
        if let (false, Some(m)) = (e.contains('|'), rx(&RH, r"^(add|sub):hash@([^#].*):(\d+)$").captures(e)) {
            let (n, s): (i64, _) = (m[3].parse().ok()?, &self.f.syms[self.find(&m[2]).ok()?]);
            return Some(format!("{} optimiser temporar{} {} before `{}` (line {}): a value the statements there compute, named, repeated or no longer distinct (docs/c2/symkeys.md 8.2)",
                                n, if n == 1 { "y" } else { "ies" }, if &m[1] == "add" { "more" } else { "fewer" }, s.label, s.line));
        }
        if e.contains('|') {
            return None;
        }
        static RE: OnceLock<Regex> = OnceLock::new();
        static RA: OnceLock<Regex> = OnceLock::new();
        if let Some(m) = rx(&RE, r"^(swap|move):(.+),(.+)$").captures(e) {
            let (v, w) = (&self.f.syms[self.find(&m[2]).ok()?], &self.f.syms[self.find(&m[3]).ok()?]);
            return Some(format!("{} `{}` (line {}) above `{}` (line {})",
                                if &m[1] == "move" { "move the declaration of" } else { "declare and initialise" }, v.label, v.line, w.label, w.line));
        }
        let m = rx(&RA, r"^(add|sub):frame@(#?)(.+):(\d+)$").captures(e)?;
        let n: i64 = m[4].parse().ok()?;
        let pl = if n == 1 { "" } else { "s" };
        if !m[2].is_empty() {
            let Some(Ev::InlPlus { name, cnt, line }) = self.f.events.get(m[3].parse::<usize>().ok()?) else { return None };
            let at = format!("`{}` (line {})", short(&format!("{}#{}", name, cnt)), line);
            return Some(if &m[1] == "add" {
                format!("an inline helper with {} local{} of its own called just before {} (a local of the function takes its key before every inline expansion)", n, pl, at)
            } else {
                format!("{} frame symbol{} fewer from the inline calls before {}", n, pl, at)
            });
        }
        let s = &self.f.syms[self.find(&m[3]).ok()?];
        if s.inl.as_deref().map_or(false, |x| !x.is_empty()) || s.kind == 5 {
            return None;
        }
        let where_ = format!("the first use of `{}` (line {})", s.label, s.line);
        Some(format!("{} named local{} {} before {}{}", n, pl,
                     if &m[1] == "add" { "more" } else { "fewer" }, where_,
                     if &m[1] == "add" { ": a value there kept in a local, or `int d = 0;`" } else { "" }))
    }

    /// ease: how far a frame edit is from an ordinary source change (1000: no spelling).
    pub fn ease(&self, e: &str) -> i64 {
        if e.contains(":hash@") || self.spelling(e).map_or(true, |t| t.ends_with("(parameters do not count)")) {   // (inside a helper: every expansion changes)
            return 1000;
        }
        static RE: OnceLock<Regex> = OnceLock::new();
        if let Some(m) = rx(&RE, r"^(?:swap|move):(.+),(.+)$").captures(e) {
            if let (Ok(v), Ok(w)) = (self.find(&m[1]), self.find(&m[2])) {
                return (self.f.syms[v].line - self.f.syms[w].line).abs();
            }
        }
        e.rsplit(':').next().and_then(|x| x.parse().ok()).unwrap_or(1000) + if e.contains("@#") { 100 } else { 10 }
    }

    /// sort_change: flips()' answer for one sort.
    pub fn sort_change(&self, si: usize, nk: &NK) -> Option<&'static str> {
        let e = &self.f.sorts[si];
        if e.ops.len() > 2 {
            return self.nary_change(&e.ops, nk);
        }
        let (a, b) = (&e.ops[0], &e.ops[1]);
        let (Some(aw), Some(bw)) = (a.w, b.w) else { return None };
        let wa = self.op_weight(a, nk).unwrap();
        let wb = self.op_weight(b, nk).unwrap();
        if wa == aw && wb == bw {
            None
        } else if wa < wb {
            Some("flip")
        } else if wa == wb && aw != bw {
            Some("tie")
        } else {
            None
        }
    }

    pub fn apply_edits(&self, edits: &[String]) -> R<Vec<ORef>> {
        static RE1: OnceLock<Regex> = OnceLock::new();
        static RES: OnceLock<Regex> = OnceLock::new();
        static RED: OnceLock<Regex> = OnceLock::new();
        let re1 = rx(&RE1, r"^([+-])(frame|tmp|glob|other|hash)@(#?)(.+?)(?::(\d+))?$");
        let res = rx(&RES, r"^swap:(.+),(.+)$");
        let red = rx(&RED, r"^-(.+)$");
        let mut ins: Vec<(usize, Vec<ORef>)> = vec![];
        let mut drop: HashSet<usize> = HashSet::new();
        let mut moved: HashSet<usize> = HashSet::new();
        for e0 in split_edits(edits) {
            if e0.starts_with("move:") {
                for (sv, sw) in self.move_swaps(&e0)? {
                    let iv = self.pos[sv].ok_or_else(|| Exit("KeyError".into()))?;
                    let iw = self.pos[sw].ok_or_else(|| Exit("KeyError".into()))?;
                    drop.insert(iv);
                    moved.insert(iv);
                    ins.push((iw, vec![ORef::Orig(iv)]));
                }
                continue;
            }
            let mut e = e0.clone();
            for (a, b) in [("del:", "-"), ("sub:", "-"), ("add:", "+")] {
                if let Some(r) = e.strip_prefix(a) {
                    e = format!("{}{}", b, r);
                }
            }
            if let Some(m) = re1.captures(&e) {
                let cls = Cls::parse(&m[2]).unwrap();
                let n: usize = m.get(5).map_or(1, |x| x.as_str().parse().unwrap_or(1));
                let at = if !m[3].is_empty() {
                    self.op_index_of_event(&m[4])?
                } else {
                    let s = self.find(&m[4])?;
                    self.pos[s].ok_or_else(|| Exit("KeyError".into()))?
                };
                if &m[1] == "+" {
                    ins.push((at, vec![ORef::Ins(cls); n]));
                } else {
                    drop.extend(self.sub_drop(at, cls, n));
                }
                continue;
            }
            if let Some(m) = res.captures(&e) {
                let sv = self.find(&m[1])?;
                let sw = self.find(&m[2])?;
                let iv = self.pos[sv].ok_or_else(|| Exit("KeyError".into()))?;
                let iw = self.pos[sw].ok_or_else(|| Exit("KeyError".into()))?;
                drop.insert(iv);
                moved.insert(iv);
                ins.push((iw, vec![ORef::Orig(iv)]));
                continue;
            }
            if let Some(m) = red.captures(&e) {
                let s = self.find(&m[1])?;
                drop.insert(self.pos[s].ok_or_else(|| Exit("KeyError".into()))?);
                continue;
            }
            return Err(Exit(format!("bad edit {}", py_repr(&e))));
        }
        let dropped: HashSet<i64> = drop.iter().filter(|i| !moved.contains(i))
            .filter_map(|&i| self.ops[i].sym.map(|s| self.f.syms[s].key)).collect();
        let mut insd: HashMap<usize, Vec<ORef>> = HashMap::new();
        for (at, x) in ins {
            insd.entry(at).or_default().extend(x);
        }
        let mut out = Vec::with_capacity(self.ops.len() + 8);
        for (i, op) in self.ops.iter().enumerate() {
            if let Some(x) = insd.get(&i) {
                out.extend_from_slice(x);
            }
            if drop.contains(&i) {
                continue;
            }
            if !op.alloc && dropped.contains(&op.key) {
                continue;
            }
            out.push(ORef::Orig(i));
        }
        if let Some(x) = insd.get(&self.ops.len()) {
            out.extend_from_slice(x);
        }
        Ok(out)
    }

    pub fn keys_for(&self, edits: &[String]) -> R<NK> {
        Ok(self.keys_after(&self.apply_edits(edits)?))
    }

    /// sub_drops: the symbols the sub: edits remove.
    pub fn sub_drops(&self, edits: &[String]) -> R<Vec<usize>> {
        static RE: OnceLock<Regex> = OnceLock::new();
        let re = rx(&RE, r"^sub:(frame|tmp|glob|other|hash)@(#?)(.+?)(?::(\d+))?$");
        let mut out = vec![];
        for e in split_edits(edits) {
            let Some(m) = re.captures(&e) else { continue };
            let cls = Cls::parse(&m[1]).unwrap();
            let n: usize = m.get(4).map_or(1, |x| x.as_str().parse().unwrap_or(1));
            let at = if !m[2].is_empty() {
                self.op_index_of_event(&m[3])?
            } else {
                match self.pos[self.find(&m[3])?] {
                    Some(a) => a,
                    None => continue,
                }
            };
            out.extend(self.sub_drop(at, cls, n).into_iter().filter_map(|i| self.ops[i].sym));
        }
        Ok(out)
    }

    pub fn realizable(&self, edits: &[String], keep: &[usize]) -> R<bool> {
        for s in self.sub_drops(edits)? {
            let x = &self.f.syms[s];
            let used = self.sortsyms[s] || keep.contains(&s);
            if x.creator == "SymInit" || (used && !x.name.is_empty() && !x.name.starts_with('$')) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub fn named_drops(&self, edits: &[String]) -> R<Vec<usize>> {
        Ok(self.sub_drops(edits)?.into_iter().filter(|&s| {
            let n = &self.f.syms[s].name;
            !n.is_empty() && !n.starts_with('$')
        }).collect())
    }

    /// expand_inline: an add/sub edit in an inline helper's body, made in every expansion.
    pub fn expand_inline(&self, e: &str) -> String {
        static RE: OnceLock<Regex> = OnceLock::new();
        let re = rx(&RE, r"^(add|sub):(\w+)@([^#|].*?):(\d+)$");
        let Some(m) = re.captures(e) else { return e.to_string() };
        let Ok(s) = self.find(&m[3]) else { return e.to_string() };
        let sy = &self.f.syms[s];
        let Some(base) = &sy.inl_base else { return e.to_string() };
        let mut seen: HashSet<&str> = HashSet::new();
        let mut peers = vec![];
        for &x in self.peers.get(&(base.clone(), sy.name.clone())).map(|v| v.as_slice()).unwrap_or(&[]) {
            let inl = self.f.syms[x].inl.as_deref().unwrap();
            if seen.insert(inl) {
                peers.push(x);
            }
        }
        if peers.len() < 2 {
            return e.to_string();
        }
        peers.sort_by_key(|&x| self.f.syms[x].idx);
        peers.iter().map(|&x| format!("{}:{}@{}:{}", &m[1], &m[2], self.anchor_of(x), &m[4])).collect::<Vec<_>>().join("|")
    }

    pub fn edit_level(&self, e: &str) -> String {
        let parts = split_edits(&[e.to_string()]);
        if parts.len() > 1 {
            return format!("inline x{} (the helper's body: every expansion gets it)", parts.len());
        }
        static RE: OnceLock<Regex> = OnceLock::new();
        let re = rx(&RE, r"^(?:add|sub):(\w+)@(#?)(.+?)(?::\d+)?$");
        let Some(m) = re.captures(e) else { return "reader (first references reordered)".into() };
        if &m[1] == "hash" {
            return "optimiser".into();
        }
        if !m[2].is_empty() {
            return "inline stage (between two inline expansions)".into();
        }
        if let Ok(s) = self.find(&m[3]) {
            if self.f.syms[s].inl.is_some() {
                return "inline x1 (a helper expanded once)".into();
            }
        }
        "reader".into()
    }

    // ------------------------------------------------------------ FastKeys

    pub fn fastkeys(&self, deps: &[usize]) -> FastKeys {
        let mut dv = vec![false; self.f.syms.len()];
        for &d in deps {
            dv[d] = true;
        }
        let idx: Vec<usize> = (0..self.ops.len()).filter(|&i| self.ops[i].alloc && self.ops[i].sym.map_or(false, |s| dv[s])).collect();
        let stop = idx.iter().max().copied().unwrap_or(self.ops.len().saturating_sub(1));
        let mut snaps = vec![];
        let mut st = St::init(&self.p);
        for i in 0..=stop.min(self.ops.len().saturating_sub(1)) {
            if i % 256 == 0 {
                snaps.push((i, st.copy()));
            }
            self.step_ref(&mut st, ORef::Orig(i));
        }
        if self.ops.is_empty() {
            snaps.push((0, st.copy()));
        }
        let ndeps = dv.iter().filter(|x| **x).count();
        FastKeys { deps: dv, ndeps, stop, snaps }
    }

    /// FastKeys.keys: the deps' keys after the edits (unreached deps absent).
    pub fn fk_keys(&self, fk: &FastKeys, edits: &[String]) -> R<NK> {
        static RE: OnceLock<Regex> = OnceLock::new();
        let re = rx(&RE, r"^add:(frame|tmp|glob|other|hash)@([^#|].*?)(?::(\d+))?$");
        let single = if edits.len() == 1 && !edits[0].contains('|') { re.captures(&edits[0]) } else { None };
        let mut fast = None;
        if let Some(m) = &single {
            if let Ok(s) = self.find(&m[2]) {
                if let Some(p) = self.pos[s] {
                    fast = Some((p, Cls::parse(&m[1]).unwrap(), m.get(3).map_or(1usize, |x| x.as_str().parse().unwrap_or(1))));
                }
            }
        }
        let mut out = vec![NONE; self.f.syms.len()];
        let mut left = fk.ndeps;
        let (p, ed) = match fast {
            Some((p, _, _)) => (p, None),
            None => {
                let ed = self.apply_edits(edits)?;
                let n = ed.len().min(self.ops.len());
                let mut p = 0;
                while p < n && ed[p] == ORef::Orig(p) {
                    p += 1;
                }
                (p, Some(ed))
            }
        };
        let k = fk.snaps.iter().rposition(|(at, _)| *at <= p).unwrap_or(0);
        let (at, snap) = &fk.snaps[k];
        let mut st = snap.copy();
        let mut visit = |r: ORef, st: &mut St| -> bool {
            let key = self.step_ref(st, r);
            if let (Some(key), ORef::Orig(i)) = (key, r) {
                if let Some(s) = self.ops[i].sym {
                    if fk.deps[s] && out[s] == NONE {
                        out[s] = key;
                        left -= 1;
                        if left == 0 {
                            return true;
                        }
                    }
                }
            }
            false
        };
        match (fast, ed) {
            (Some((p, cls, n)), _) => {
                let it = (*at..p).map(ORef::Orig).chain(std::iter::repeat(ORef::Ins(cls)).take(n)).chain((p..self.ops.len()).map(ORef::Orig));
                for r in it {
                    if visit(r, &mut st) {
                        break;
                    }
                }
            }
            (None, Some(ed)) => {
                for &r in &ed[(*at).min(ed.len())..] {
                    if visit(r, &mut st) {
                        break;
                    }
                }
            }
            _ => unreachable!(),
        }
        Ok(NK(out))
    }

    /// _prefix_key: the key of op tidx after n allocations of cls inserted ('+') or removed ('-') at `at`.
    pub fn prefix_key(&self, at: usize, cls: Cls, n: usize, plus: bool, tidx: usize) -> Option<i64> {
        let mut st = St::init(&self.p);
        let mut last = None;
        if plus {
            for i in 0..at {
                if let Some(k) = self.step_ref(&mut st, ORef::Orig(i)) {
                    last = Some(k);
                }
            }
            for _ in 0..n {
                last = self.step_ref(&mut st, ORef::Ins(cls)).or(last);
            }
            for i in at..=tidx {
                if let Some(k) = self.step_ref(&mut st, ORef::Orig(i)) {
                    last = Some(k);
                }
            }
            return last;
        }
        let freed: HashSet<i64> = self.ops[..at].iter().filter(|o| !o.alloc).map(|o| o.key).collect();
        let mut drop = HashSet::new();
        for i in (0..at).rev() {
            let op = &self.ops[i];
            if op.alloc && op.cls == Some(cls) {
                if let Some(s) = op.sym {
                    if !freed.contains(&self.f.syms[s].key) {
                        drop.insert(i);
                        if drop.len() == n {
                            break;
                        }
                    }
                }
            }
        }
        if drop.len() < n {
            return None;
        }
        let gone: HashSet<i64> = drop.iter().map(|&i| self.f.syms[self.ops[i].sym.unwrap()].key).collect();
        for i in 0..=tidx {
            let op = &self.ops[i];
            if drop.contains(&i) || (!op.alloc && gone.contains(&op.key)) {
                continue;
            }
            if let Some(k) = self.step_ref(&mut st, ORef::Orig(i)) {
                last = Some(k);
            }
        }
        last
    }

    /// point_classes: per op index (class counts so far, blocks taken so far) in the unedited replay.
    pub fn point_classes(&self) -> Vec<([u32; 5], u32)> {
        let mut cnt = [0u32; 5];
        let mut nb = 0;
        let mut st = St::init(&self.p);
        let mut out = Vec::with_capacity(self.ops.len() + 1);
        for (i, op) in self.ops.iter().enumerate() {
            out.push((cnt, nb));
            let before = st.nxt;
            self.step_ref(&mut st, ORef::Orig(i));
            if st.nxt != before {
                nb += 1;
            }
            if let Some(c) = op.cls {
                cnt[c as usize] += 1;
            }
        }
        out.push((cnt, nb));
        out
    }

    // ------------------------------------------------------------ weights

    /// op_weight: the operand's sort weight with the new keys.
    pub fn op_weight(&self, o: &Op, nk: &NK) -> Option<i64> {
        let w = o.w?;
        let syms = &self.f.syms;
        let lo = w & 0xffff;
        let hi = w & !0xffff;
        if let Some(i) = o.wt {
            return Some(match self.wt_hash(i, nk) {
                Some(h) => hi | h,
                None => w,
            });
        }
        if let Some(t) = &o.tree {
            let base = NK(vec![NONE; syms.len()]);
            if self.tree_hash(t, &base) == Some(lo) {
                return Some(match self.tree_hash(t, nk) {
                    Some(h) => hi | h,
                    None => w,
                });
            }
        }
        if o.kind == 1 || o.kind == 2 {
            let Some(si) = o.sym else { return Some(w) };
            let s = &syms[si];
            let Some(g0) = gk(s, s.key) else { return Some(w) };
            if !matches!(s.cls, Cls::Frame | Cls::Glob) && lo != g0 {
                return Some(w);
            }
            let g1 = gk(s, nk.or(si, s.key)).unwrap();
            return Some(hi | ((lo - g0 + g1) & 0xffff));
        }
        if o.kind == 6 || o.kind == 13 {
            let keyed = |c: Cls| matches!(c, Cls::Frame | Cls::Glob | Cls::Hash);
            let mut d2 = 0;
            if let Some(m2) = &o.mem2 {
                if let Some(b) = m2.sym {
                    let bs = &syms[b];
                    if keyed(bs.cls) {
                        d2 = ((gk(bs, nk.or(b, bs.key)).unwrap() << 8) - (gk(bs, bs.key).unwrap() << 8)) << 1;
                    }
                }
            }
            if let Some(m) = &o.mem {
                if let Some(b) = m.sym {
                    let bs = &syms[b];
                    if keyed(bs.cls) {
                        let d = (gk(bs, nk.or(b, bs.key)).unwrap() << 8) - (gk(bs, bs.key).unwrap() << 8);
                        return Some(hi | ((lo + d + d2) & 0xffff));
                    }
                }
            }
            if o.kind == 6 {
                return Some(w);
            }
            let mut lo = lo;
            if let Some(si) = o.dsym {
                let s = &syms[si];
                if let Some(g0) = gk(s, s.key) {
                    let tmp_ok = matches!(s.cls, Cls::Frame | Cls::Glob) || ((lo - g0) & 0xffff) < 0x100;
                    if tmp_ok && o.dsym2.is_none() {
                        lo = lo - g0 + gk(s, nk.or(si, s.key)).unwrap();
                    } else if matches!(s.cls, Cls::Frame | Cls::Glob) {
                        lo = lo - g0 + gk(s, nk.or(si, s.key)).unwrap();
                    }
                }
            }
            if let Some(s2i) = o.dsym2 {
                let s2 = &syms[s2i];
                if matches!(s2.cls, Cls::Frame | Cls::Glob) {
                    lo = lo - (gk(s2, s2.key).unwrap() << 1) + (gk(s2, nk.or(s2i, s2.key)).unwrap() << 1);
                }
            }
            return Some(hi | ((lo + d2) & 0xffff));
        }
        Some(w)
    }

    /// wt_hash: the low 16 bits of weight tree node i's hash with the new keys (symkeys.py `wt_hash`).
    pub fn wt_hash(&self, i: usize, nk: &NK) -> Option<i64> {
        let n = &self.f.wn[i];
        match &n.n {
            WNode::Sym { s, f } => {
                let k = nk.or(*s, self.f.syms[*s].key);
                Some(match f {
                    0 => h16(k),
                    1 => (k << 6) & 0xffff,
                    _ => ((k >> 16) ^ k) & 0xffff,
                })
            }
            WNode::Fix => n.w.map(|w| w & 0xffff),
            WNode::Unk => None,
            WNode::Mem { c, a } => Some((c + (self.wt_hash(*a, nk)? << 8)) & 0xffff),
            WNode::Op { c, a, srt } => {
                let mut hs = Vec::with_capacity(a.len());
                for &x in a {
                    hs.push(self.wt_hash(x, nk)?);
                }
                if *srt && hs.len() > 1 {
                    let mut ws = Vec::with_capacity(a.len());
                    for (&x, &h) in a.iter().zip(&hs) {
                        ws.push((self.f.wn[x].w? & !0xffff) | h);
                    }
                    let mut ord: Vec<usize> = (0..hs.len()).collect();
                    ord.sort_by(|&p, &q| ws[q].cmp(&ws[p]));
                    hs = ord.iter().map(|&k| hs[k]).collect();
                }
                let mut h = *c;
                for (k, x) in hs.iter().enumerate() {
                    h += x << (k & 7);
                }
                Some(h & 0xffff)
            }
        }
    }

    /// tree_hash: the low 16 bits OptHashNode gives a def tree with the new keys (a leaf its key's hash, an
    /// instruction Σ hash(src_i) << i + opcode - 0x4f6, a sorted intrinsic's sources in the order its sort gives
    /// them with these keys); None when a part is unknown.
    pub fn tree_hash(&self, t: &Tree, nk: &NK) -> Option<i64> {
        match t {
            Tree::Leaf { sym, .. } => {
                let si = (*sym)?;
                let s = &self.f.syms[si];
                gk(s, nk.or(si, s.key))
            }
            Tree::Node { op, c, args, more, sev, .. } => {
                if *more || op.is_none() {
                    return None;
                }
                let mut ord: Vec<&Tree> = args.iter().collect();
                let sops = sev.and_then(|e| match self.f.events.get(e) {
                    Some(Ev::Sort(si)) => Some(&self.f.sorts[*si].ops),
                    _ => None,
                });
                if let (Some(sops), 2) = (sops, args.len()) {
                    if sops.len() != 2 || args[0].tkey() != sops[0].key || args[1].tkey() != sops[1].key {
                        return None;
                    }
                    let wa = self.op_weight(&sops[0], nk)?;
                    let wb = self.op_weight(&sops[1], nk)?;
                    if wa < wb {
                        ord.reverse();
                    }
                }
                let mut h = *c;
                for (i, a) in ord.iter().enumerate() {
                    h += self.tree_hash(a, nk)? << (i & 7);
                }
                Some(h & 0xffff)
            }
        }
    }

    /// tree_text: a leaf by `name`, OPARG transparent, an intrinsic as (x, y).
    pub fn tree_text(&self, t: &Tree, name: &dyn Fn(usize) -> String) -> String {
        match t {
            Tree::Leaf { key, sym } => match sym {
                Some(s) => name(*s),
                None => key.map_or("?".into(), |k| format!("t{}", k)),
            },
            Tree::Node { op, args, more, .. } => {
                let inner: Vec<String> = args.iter().map(|a| self.tree_text(a, name)).collect();
                if op.as_deref() == Some("OPARG") && inner.len() == 1 {
                    return inner[0].clone();
                }
                format!("({}{})", inner.join(", "), if *more { ", .." } else { "" })
            }
        }
    }

    /// nary_order: (order, weights) of an n-operand sort with the new keys; None when a weight is unknown.
    pub fn nary_order(&self, ops: &[Op], nk: &NK) -> Option<(Vec<usize>, Vec<i64>)> {
        if ops.iter().any(|o| o.w.is_none()) {
            return None;
        }
        let ws: Vec<i64> = ops.iter().map(|o| self.op_weight(o, nk).unwrap()).collect();
        let mut ord: Vec<usize> = (0..ops.len()).collect();
        ord.sort_by_key(|&i| -ws[i]);
        Some((ord, ws))
    }

    fn nary_change(&self, ops: &[Op], nk: &NK) -> Option<&'static str> {
        let (ord, ws) = self.nary_order(ops, nk)?;
        if ord.iter().enumerate().any(|(i, &x)| i != x) {
            return Some("flip");
        }
        for i in 0..ops.len() - 1 {
            if ws[i] == ws[i + 1] && ops[i].w != ops[i + 1].w {
                return Some("tie");
            }
        }
        None
    }

    /// flips: (sort index, 'flip' | 'tie') of the sorts whose order changes.
    pub fn flips(&self, nk: &NK, pass: i64, lines: Option<(i64, i64)>) -> Vec<(usize, &'static str)> {
        let mut out = vec![];
        for (si, e) in self.f.sorts.iter().enumerate() {
            if e.ops.len() < 2 || (pass != 0 && e.pass != pass) {
                continue;
            }
            if let Some((lo, hi)) = lines {
                if !(lo <= e.line && e.line <= hi) {
                    continue;
                }
            }
            if let Some(h) = self.sort_change(si, nk) {
                out.push((si, h));
            }
        }
        out
    }

    // ------------------------------------------------------------ text

    fn symtext(&self, s: usize) -> String {
        let x = &self.f.syms[s];
        format!("{} key {}", x.label, x.key)
    }

    fn shown(&self, s: Option<usize>) -> Option<usize> {
        s.filter(|&i| {
            let x = &self.f.syms[i];
            x.cls != Cls::Tmp || x.phase == "opt"
        })
    }

    pub fn opdesc(&self, o: &Op) -> String {
        let w = o.w.unwrap_or(0);
        let t = format!("SU{} n{} h{:04x}", w >> 24, (w >> 16) & 0xff, w & 0xffff);
        let disp = |d: &Disp| match d {
            Disp::Str(s) => s.clone(),
            Disp::Int(i) => i.to_string(),
            Disp::None => "0".into(),
        };
        let tkey = |k: Option<i64>| format!("t{}", k.map_or("None".into(), |k| k.to_string()));
        let what = if let Some(x) = &o.what {
            x.clone()
        } else if let (true, Some(tr)) = (o.kind == 1 || o.kind == 2, &o.tree) {
            let first = match tr {
                Tree::Node { args, .. } => args.first(),
                _ => None,
            };
            let ok = o.key.map_or("None".into(), |k| k.to_string());
            match first {
                Some(Tree::Leaf { sym: Some(x), .. }) if self.shown(Some(*x)).is_some() => {
                    format!("{} (key {}) {{t{}}}", self.f.syms[*x].label, self.f.syms[*x].key, ok)
                }
                _ => {
                    let nm = |x: usize| {
                        let s = &self.f.syms[x];
                        if self.shown(Some(x)).is_some() { format!("{} key {}", s.label, s.key) } else { format!("t{}", s.key) }
                    };
                    format!("{} {{t{}}}", self.tree_text(tr, &nm), ok)
                }
            }
        } else if o.kind == 1 || o.kind == 2 {
            match self.shown(o.sym) {
                Some(s) => format!("{} (key {})", self.f.syms[s].label, self.f.syms[s].key),
                None => tkey(o.key),
            }
        } else if o.kind == 13 {
            let mut what = if let Some(m) = &o.mem {
                format!("([{}+{}] ..)", self.shown(m.sym).map(|b| self.symtext(b)).unwrap_or_else(|| tkey(m.bkey)), disp(&m.disp))
            } else {
                format!("({} ..)", match self.shown(o.dsym) {
                    Some(d) => self.symtext(d),
                    None => match o.dkey {
                        Some(k) => format!("t{}", k),
                        None => format!("?h{:04x}", w & 0xffff),
                    },
                })
            };
            if let Some(m2) = &o.mem2 {
                if let Some(b) = m2.sym {
                    if self.f.syms[b].cls != Cls::Tmp {
                        let cut: String = what.chars().take(what.chars().count().saturating_sub(4)).collect();
                        what = format!("{} [{}+..] ..)", cut, self.symtext(b));
                    }
                }
            }
            what
        } else if o.kind == 6 && o.mem.is_some() {
            let m = o.mem.as_ref().unwrap();
            format!("[{}+{}]", self.shown(m.sym).map(|b| self.symtext(b)).unwrap_or_else(|| tkey(m.bkey)), disp(&m.disp))
        } else {
            crate::text::LEAFKIND.iter().find(|(k, _)| *k == o.kind).map(|(_, v)| v.to_string())
                .unwrap_or_else(|| format!("kind{}", o.kind))
        };
        format!("{:<46} {}", what, t)
    }

    /// opdesc(o).split("  ")[0]
    pub fn opshort(&self, o: &Op) -> String {
        let d = self.opdesc(o);
        d.split("  ").next().unwrap_or("").to_string()
    }

    /// opname: opdesc(o).split("  ")[0].strip()
    pub fn opname(&self, o: &Op) -> String {
        self.opshort(o).trim().to_string()
    }

    pub fn print_flips(&self, fl: &[(usize, &str)], n: usize, nk: Option<&NK>) {
        for &(si, how) in fl.iter().take(n) {
            let e = &self.f.sorts[si];
            if e.ops.len() > 2 {
                if let Some(nk) = nk {
                    let r = self.nary_order(&e.ops, nk);
                    println!("    {} pass {} line {} {} ({} operands): was {}; now {}", how, e.pass, e.line, e.opn, e.ops.len(),
                             e.ops.iter().map(|o| self.opshort(o)).collect::<Vec<_>>().join(" / "),
                             match r {
                                 Some((ord, _)) => ord.iter().map(|&i| self.opshort(&e.ops[i])).collect::<Vec<_>>().join(" / "),
                                 None => "?".into(),
                             });
                    continue;
                }
            }
            println!("    {} pass {} line {} {}: was 1st {} / 2nd {}{}", how, e.pass, e.line, e.opn, self.opshort(&e.ops[0]),
                     self.opshort(&e.ops[1]),
                     if e.ops.len() > 2 { format!(" / {} more (n-ary)", e.ops.len() - 2) } else { String::new() });
        }
        if fl.len() > n {
            println!("    ... {} more", fl.len() - n);
        }
    }
}
