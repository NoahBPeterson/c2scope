//! The IL side of tools/ncolsim.py: il_parse, the flow graph (il_blocks, _loop_depth, _bc_ctx), NColor's inputs
//! from the IL (il_inputs, _lifetimes) and the processing-time folds (il_proc_folds and its tests).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::{Mutex, OnceLock};

/// A Python exception the caller catches (fold_info's `except (KeyError, IndexError, TypeError)`).
#[derive(Debug, Clone, Copy)]
pub struct PyErr;

pub type R<T> = Result<T, PyErr>;

/// A lifetime key of il_inputs: the root SYM of its leaves, else the leaf's name.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Key {
    Int(i64),
    Str(String),
}

impl Key {
    pub fn is(&self, r: Option<i64>) -> bool {
        matches!((self, r), (Key::Int(a), Some(b)) if *a == b)
    }
}

#[derive(Clone, Debug, Default)]
pub struct Tup {
    pub n: i64,
    pub kind: String,
    pub op: String,
    pub dst: Vec<String>,
    pub src: Vec<String>,
    pub words: Option<Vec<i64>>,
    pub leafwords: Vec<Vec<i64>>,
    pub leafaddr: Vec<i64>,
    pub leafsym: Option<Vec<Option<Vec<i64>>>>,
    pub text: String,
    pub dstk: Vec<Option<i64>>,
    pub srck: Vec<Option<i64>>,
    pub srcw: Vec<Vec<i64>>,
    pub dstr: Vec<Option<i64>>,
    pub srcr: Vec<Option<i64>>,
    pub dstv: Vec<(bool, Option<i64>)>,
}

impl Tup {
    pub fn is_i(&self) -> bool {
        self.kind == "I"
    }
    pub fn words(&self) -> &[i64] {
        self.words.as_deref().unwrap_or(&[])
    }
    pub fn ls(&self) -> &[Option<Vec<i64>>] {
        self.leafsym.as_deref().unwrap_or(&[])
    }
}

pub fn py_space(c: char) -> bool {
    c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)
}

pub fn words(s: &str) -> Vec<&str> {
    s.split(py_space).filter(|x| !x.is_empty()).collect()
}

fn hex(s: &str) -> i64 {
    trace::py_hex(s).unwrap_or_else(|| crate::die(&format!("ValueError: invalid literal for int() with base 16: '{}'", s)))
}

/// ncolsim._ops: an operand list split at blanks outside `[..]` (a `[` opens only at an operand's start or after +).
pub fn ops(t: &str) -> Vec<String> {
    let mut out = vec![];
    let mut cur = String::new();
    let mut lvl = 0i64;
    for ch in t.trim_matches(py_space).chars().chain(std::iter::once(' ')) {
        if ch == '[' && (lvl != 0 || cur.is_empty() || cur.ends_with('+')) {
            lvl += 1;
        } else if ch == ']' && lvl != 0 {
            lvl -= 1;
        }
        if ch == ' ' && lvl == 0 {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    out
}

fn partition<'a>(s: &'a str, sep: &str) -> (&'a str, &'a str, bool) {
    match s.find(sep) {
        Some(k) => (&s[..k], &s[k + sep.len()..], true),
        None => (s, "", false),
    }
}

/// ncolsim.il_parse (Err: the IndexError of an I line with fewer than three words).
pub fn il_parse(lines: &[String]) -> R<Vec<Tup>> {
    let mut tups: Vec<Tup> = vec![];
    let mut cur = false;
    for ln in lines {
        let k: String = ln.chars().take(1).collect();
        if k.is_empty() || "BLKI".contains(k.as_str()) {
            let mut t = Tup { n: tups.len() as i64 + 1, kind: k.clone(), text: ln.clone(), ..Default::default() };
            if k == "I" {
                let (head, o, _) = partition(ln, " | ");
                t.op = words(head).get(2).ok_or(PyErr)?.to_string();
                let (d, sr, _) = partition(o, "<-");
                let sr = sr.strip_suffix(" ->").unwrap_or(sr);
                t.dst = ops(d);
                t.src = ops(sr);
            } else if k == "K" {
                t.op = words(ln).last().ok_or(PyErr)?.to_string();
            }
            tups.push(t);
            cur = true;
        } else if k == "R" && cur {
            let ws = words(ln);
            let w: Vec<i64> = ws.iter().skip(2).map(|x| hex(x)).collect();
            let t = tups.last_mut().unwrap();
            if t.words.is_none() {
                t.words = Some(w);
            } else {
                t.leafwords.push(w);
                t.leafaddr.push(hex(ws.get(1).ok_or(PyErr)?));
                t.leafsym.get_or_insert_with(Vec::new).push(None);
            }
        } else if k == "S" && cur {
            let t = tups.last_mut().unwrap();
            if let Some(ls) = t.leafsym.as_mut().filter(|l| !l.is_empty()) {
                let x: Vec<i64> = words(ln).iter().skip(1).map(|y| hex(y)).collect();
                *ls.last_mut().unwrap() = Some(x);
            }
        }
    }
    for t in tups.iter_mut() {
        let nd = t.dst.len();
        let lw = &t.leafwords;
        let kind = |w: &Vec<i64>| if w.len() > 3 { Some(w[3] & 0xff) } else { None };
        t.dstk = lw.iter().take(nd).map(kind).collect();
        t.srck = lw.iter().skip(nd).map(kind).collect();
        t.srcw = lw.iter().skip(nd).cloned().collect();
        let ls: Vec<Option<Vec<i64>>> = match &t.leafsym {
            Some(l) if !l.is_empty() => l.clone(),
            _ => vec![None; lw.len()],
        };
        let root = |x: &Option<Vec<i64>>| -> Option<i64> {
            match x {
                Some(v) if !v.is_empty() && v.len() > 4 => Some(if v[4] != 0 { v[4] } else { v[0] }),
                Some(v) if !v.is_empty() => Some(v[0]),
                _ => None,
            }
        };
        t.dstr = ls.iter().take(nd).map(root).collect();
        t.srcr = ls.iter().skip(nd).map(root).collect();
        t.dstv = ls.iter().take(nd).map(|x| match x {
            Some(v) if !v.is_empty() && v.len() > 10 => (Some(v[0]) == root(x), Some(v[10])),
            _ => (true, None),
        }).collect();
    }
    Ok(tups)
}

/// _RegName of the selected x64 NColor build (`C2_BUILD`, defaulting to 17.00.61030-x64.json when unset or
/// non-x64-NColor): the names of physical registers.
pub fn regnames() -> &'static HashSet<String> {
    let env = std::env::var("C2_BUILD").unwrap_or_default();
    let sel = if env.trim().is_empty() {
        "17.00.61030-x64".to_string()
    } else {
        c2core::build_name(&env)
    };
    regnames_for(&sel)
}

fn regnames_for(build: &str) -> &'static HashSet<String> {
    static CACHE: OnceLock<Mutex<HashMap<String, &'static HashSet<String>>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let mut map = cache.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(&r) = map.get(build) {
        return r;
    }
    let root = c2core::repo_root().unwrap_or_else(|| crate::die("ncolsim: cannot find the repository (tools/c2builds); set C2_ROOT"));
    let cand = root.join("tools").join("c2builds").join(format!("{}.json", build));
    let load_table = |p: &std::path::Path| -> Option<HashSet<String>> {
        if !p.exists() {
            return None;
        }
        let t = c2core::read_json(&p.to_string_lossy());
        if t.get("arch").and_then(|v| v.as_str()) != Some("x64") {
            return None; // 17.00-x86 has names of its own; ncolsim.py reads the x64 ones there too
        }
        let m = t.get("regnames").and_then(|v| v.as_object())?;
        Some(m.values().filter_map(|v| v.as_str().map(|s| s.to_string())).collect())
    };
    let set = load_table(&cand).unwrap_or_else(|| {
        let def = root.join("tools").join("c2builds").join("17.00.61030-x64.json");
        load_table(&def).unwrap_or_else(|| crate::die("ncolsim: no regnames in the 17.00 table"))
    });
    let leaked: &'static HashSet<String> = Box::leak(Box::new(set));
    map.insert(build.to_string(), leaked);
    leaked
}

/// ncolsim._regleaf: (candidate name or None, preassigned physical register or None)
pub fn regleaf(text: &str) -> (Option<String>, Option<String>) {
    let body = match text.rfind(':') {
        Some(k) => &text[..k],
        None => text,
    };
    let (a, b, eq) = partition(body, "=");
    let _ = b;
    let regs = regnames();
    if eq && regs.contains(a) {
        return (None, Some(a.to_string()));
    }
    if regs.contains(body) {
        return (None, Some(body.to_string()));
    }
    (Some(body.to_string()), None)
}

#[derive(Clone, Debug)]
pub struct Block {
    pub first: i64,
    pub last: i64,
    pub tups: Vec<usize>,
    pub succ: Vec<usize>,
}

fn dedup(v: Vec<usize>) -> Vec<usize> {
    let mut seen = HashSet::new();
    v.into_iter().filter(|x| seen.insert(*x)).collect()
}

/// ncolsim.il_blocks (tups: the parsed IL; Block.tups index into it)
pub fn il_blocks(tups: &[Tup], swcase: bool) -> R<Vec<Block>> {
    let mut blocks: Vec<Block> = vec![];
    for (i, t) in tups.iter().enumerate() {
        if t.kind == "B" {
            blocks.push(Block { first: t.n, last: t.n, tups: vec![i], succ: vec![] });
        } else if let Some(b) = blocks.last_mut() {
            b.tups.push(i);
            b.last = t.n;
        }
    }
    let mut lab: HashMap<i64, usize> = HashMap::new();
    for (i, b) in blocks.iter().enumerate() {
        for &k in &b.tups {
            let t = &tups[k];
            if t.kind == "L" && t.words.as_ref().map(|w| !w.is_empty() && w.len() > 11).unwrap_or(false) {
                lab.insert(t.words()[11], i);
            }
        }
    }
    let mut refd = HashSet::new();
    for b in &blocks {
        for &k in &b.tups {
            let t = &tups[k];
            if t.kind == "I" && t.srck.first() == Some(&Some(4)) && t.op != "call" {
                let w = t.srcw.first().ok_or(PyErr)?;
                if w.len() > 9 {
                    refd.insert(w[9]);
                }
            }
        }
    }
    let cases: Vec<usize> = lab.iter().filter(|(w, _)| !refd.contains(*w)).map(|(_, i)| *i).collect::<BTreeSet<_>>().into_iter().collect();
    let (mut cl, mut sws) = (vec![], vec![]);
    if swcase {
        cl = blocks.iter().enumerate().filter(|(_, b)| b.tups.iter().any(|&k| tups[k].kind == "L" && tups[k].words().len() > 9 && tups[k].words()[9] != 0))
            .map(|(i, _)| i).collect();
        sws = blocks.iter().enumerate().filter(|(_, b)| b.tups.iter().any(|&k| tups[k].kind == "I" && tups[k].op == "OPSWITCH"))
            .map(|(i, _)| i).collect();
    }
    let nb = blocks.len();
    for i in 0..nb {
        let last = blocks[i].tups.iter().rev().find(|&&k| tups[k].kind == "I").map(|&k| &tups[k]);
        let mut succ = vec![];
        let op = last.map(|t| t.op.as_str()).unwrap_or("");
        if let Some(l) = last {
            if l.srck.first() == Some(&Some(4)) && op != "call" {
                let w = l.srcw.first().ok_or(PyErr)?;
                if w.len() > 9 {
                    if let Some(&tg) = lab.get(&w[9]) {
                        succ.push(tg);
                    }
                }
            }
        }
        if op == "OPSWITCH" {
            succ = cases.clone();
            if swcase && !cl.is_empty() {
                succ = cl.iter().cloned().filter(|&k| {
                    let before: Vec<usize> = sws.iter().cloned().filter(|&j| j < k).collect();
                    let m = if before.is_empty() { sws.iter().max() } else { before.iter().max() };
                    m == Some(&i)
                }).collect();
            }
        } else if !matches!(op, "jmp" | "_eret" | "ret") && i + 1 < nb {
            succ.push(i + 1);
        }
        blocks[i].succ = dedup(succ);
    }
    Ok(blocks)
}

fn preds_of(blocks: &[Block]) -> Vec<Vec<usize>> {
    let mut preds = vec![vec![]; blocks.len()];
    for (i, b) in blocks.iter().enumerate() {
        for &s in &b.succ {
            preds[s].push(i);
        }
    }
    preds
}

fn dominators(n: usize, preds: &[Vec<usize>]) -> Vec<HashSet<usize>> {
    let all: HashSet<usize> = (0..n).collect();
    let mut dom = vec![all; n];
    if n > 0 {
        dom[0] = [0].into_iter().collect();
    }
    let mut changed = true;
    while changed {
        changed = false;
        for i in 1..n {
            let mut nd: HashSet<usize> = if preds[i].is_empty() {
                HashSet::new()
            } else {
                let mut it = preds[i].iter();
                let mut acc = dom[*it.next().unwrap()].clone();
                for p in it {
                    acc = acc.intersection(&dom[*p]).cloned().collect();
                }
                acc
            };
            nd.insert(i);
            if nd != dom[i] {
                dom[i] = nd;
                changed = true;
            }
        }
    }
    dom
}

/// The natural loops of the back edges: (header, body) in discovery order (a dict in Python).
fn natural_loops(blocks: &[Block], preds: &[Vec<usize>], dom: &[HashSet<usize>]) -> Vec<(usize, HashSet<usize>)> {
    let mut loops: Vec<(usize, HashSet<usize>)> = vec![];
    for i in 0..blocks.len() {
        for &s in &blocks[i].succ {
            if dom[i].contains(&s) {
                let k = match loops.iter().position(|(h, _)| *h == s) {
                    Some(k) => k,
                    None => {
                        loops.push((s, [s].into_iter().collect()));
                        loops.len() - 1
                    }
                };
                let body = &mut loops[k].1;
                let mut stack = vec![i];
                while let Some(x) = stack.pop() {
                    if !body.contains(&x) {
                        body.insert(x);
                        stack.extend(preds[x].iter().cloned());
                    }
                }
            }
        }
    }
    loops
}

fn by_size_desc(loops: &[(usize, HashSet<usize>)]) -> Vec<&(usize, HashSet<usize>)> {
    let mut v: Vec<&(usize, HashSet<usize>)> = loops.iter().collect();
    v.sort_by(|a, b| b.1.len().cmp(&a.1.len()));
    v
}

pub const ZONE_MAX_BLOCKS: usize = 100;

/// ncolsim._loop_depth -> (depth, zone)
pub fn loop_depth(blocks: &[Block], tups: &[Tup], switch: bool) -> (Vec<i64>, Vec<i64>) {
    let n = blocks.len();
    let preds = preds_of(blocks);
    let dom = dominators(n, &preds);
    let mut depth = vec![0i64; n];
    let loops = natural_loops(blocks, &preds, &dom);
    let mut own: HashMap<usize, usize> = HashMap::new();
    let sorted = by_size_desc(&loops);
    for (hdr, body) in &sorted {
        for &x in body {
            own.insert(x, *hdr);
        }
    }
    let mut inner: HashMap<usize, bool> = HashMap::new();
    for (hdr, body) in &sorted {
        let big = body.len() > ZONE_MAX_BLOCKS && !switch;
        let mut sws = vec![];
        if switch {
            sws = body.iter().cloned().filter(|x| own.get(x) == Some(hdr)
                && blocks[*x].tups.iter().any(|&k| tups[k].kind == "I" && tups[k].op == "OPSWITCH")).collect();
        }
        for &x in body {
            depth[x] += 1;
            let v = (big && x != *hdr) || (own.get(&x) == Some(hdr) && sws.iter().any(|s| *s != x && dom[x].contains(s)));
            inner.insert(x, v);
        }
    }
    let zone: Vec<i64> = (0..n).map(|x| if *inner.get(&x).unwrap_or(&false) { 0 } else { depth[x] }).collect();
    (depth.iter().map(|d| (*d).min(5)).collect(), zone.iter().map(|d| (*d).min(5)).collect())
}

/// _bc_ctx's flow graph.
#[derive(Clone, Debug)]
pub struct BcLoop {
    pub header: usize,
    pub last: usize,
    pub parent: Option<usize>,
}

#[derive(Clone, Debug)]
pub struct Bc {
    pub first: Vec<i64>,
    pub last: Vec<i64>,
    pub succ: Vec<Vec<usize>>,
    pub preds: Vec<Vec<usize>>,
    pub loop_: Vec<Option<(usize, usize)>>,
    pub inner: Vec<Option<usize>>,
    pub loops: Vec<BcLoop>,
    pub ldepth: Vec<i64>,
}

/// ncolsim._bc_ctx (sw: the walk has `swcase`)
pub fn bc_ctx(tups: &[Tup], sw: bool) -> R<Bc> {
    let mut blocks = il_blocks(tups, false)?;
    let n = blocks.len();
    if sw {
        let cl: Vec<usize> = blocks.iter().enumerate().filter(|(_, b)| b.tups.iter().any(|&k| tups[k].kind == "L" && tups[k].words().len() > 9 && tups[k].words()[9] != 0))
            .map(|(i, _)| i).collect();
        let sws: Vec<usize> = blocks.iter().enumerate().filter(|(_, b)| b.tups.iter().any(|&k| tups[k].kind == "I" && tups[k].op == "OPSWITCH"))
            .map(|(i, _)| i).collect();
        for &i in &sws {
            let own: Vec<usize> = cl.iter().cloned().filter(|&k| {
                let before: Vec<usize> = sws.iter().cloned().filter(|&j| j < k).collect();
                let m = if before.is_empty() { sws.iter().max() } else { before.iter().max() };
                m == Some(&i)
            }).collect();
            let mut s = own.clone();
            s.extend(blocks[i].succ.iter().cloned().filter(|k| !cl.contains(k)));
            blocks[i].succ = dedup(s);
        }
    }
    let preds = preds_of(&blocks);
    let dom = dominators(n, &preds);
    let loops = natural_loops(&blocks, &preds, &dom);
    let mut loop_ = vec![None; n];
    let mut inner: Vec<Option<usize>> = vec![None; n];
    let mut lps: Vec<BcLoop> = vec![];
    let mut ldepth = vec![0i64; n];
    for (h, body) in by_size_desc(&loops) {
        let k = lps.len();
        let parent = inner[*h];
        let (mn, mx) = (*body.iter().min().unwrap(), *body.iter().max().unwrap());
        lps.push(BcLoop { header: *h, last: mx, parent });
        for &x in body {
            loop_[x] = Some((mn, mx));
            inner[x] = Some(k);
            ldepth[x] += 1;
        }
    }
    Ok(Bc {
        first: blocks.iter().map(|b| b.first).collect(),
        last: blocks.iter().map(|b| b.last).collect(),
        succ: blocks.iter().map(|b| b.succ.clone()).collect(),
        preds,
        loop_,
        inner,
        loops: lps,
        ldepth: ldepth.iter().map(|d| (*d).min(5)).collect(),
    })
}

// ------------------------------------------------------------------------------------------ il_inputs, lifetimes

#[derive(Clone, Debug)]
pub struct Life {
    pub apps: Vec<i64>,
    pub ranges: Vec<(i64, i64)>,
    pub first: Option<i64>,
    pub last: Option<i64>,
    pub name: Option<String>,
}

pub struct Inputs {
    pub blk: Vec<i64>,
    pub ntup: i64,
    pub blocks: Vec<Block>,
    pub depth: Vec<i64>,
    pub cands: Vec<(Key, Life)>,
    pub live: Vec<i64>,
    pub maxlive: i64,
}

impl Inputs {
    pub fn get(&self, k: &Key) -> Option<&Life> {
        self.cands.iter().find(|(x, _)| x == k).map(|(_, l)| l)
    }
}

pub const DEF_GAP: i64 = 1;

/// ncolsim._lifetimes (partial_live False, def_gap None: the defaults il_inputs uses for the CLI's records)
fn lifetimes(occ: &[(Key, Vec<(i64, bool)>)], blocks: &[Block], blk: &[i64], partial: &HashSet<(Key, i64)>) -> Vec<(Key, Life)> {
    let nb = blocks.len();
    let mut gen: Vec<HashSet<usize>> = vec![HashSet::new(); nb];
    let mut kill: Vec<HashSet<usize>> = vec![HashSet::new(); nb];
    // keys by position in occ
    let mut byblk: HashMap<(i64, usize), Vec<(i64, bool)>> = HashMap::new();
    let mut byorder: Vec<(i64, usize)> = vec![];
    for (ci, (_c, lst)) in occ.iter().enumerate() {
        for &(n, d) in lst {
            let key = (blk[n as usize], ci);
            byblk.entry(key).or_insert_with(|| {
                byorder.push(key);
                vec![]
            }).push((n, d));
        }
    }
    for key in &byorder {
        let lst = byblk.get_mut(key).unwrap();
        lst.sort();
        let b = key.0 as usize;
        if !lst[0].1 {
            gen[b].insert(key.1);
        }
        if lst.iter().any(|x| x.1) {
            kill[b].insert(key.1);
        }
    }
    let mut live_in: Vec<HashSet<usize>> = vec![HashSet::new(); nb];
    let mut live_out: Vec<HashSet<usize>> = vec![HashSet::new(); nb];
    let mut changed = true;
    while changed {
        changed = false;
        for b in (0..nb).rev() {
            let mut lo = HashSet::new();
            for &s in &blocks[b].succ {
                lo.extend(live_in[s].iter().cloned());
            }
            let mut li: HashSet<usize> = gen[b].clone();
            li.extend(lo.difference(&kill[b]).cloned());
            if lo != live_out[b] || li != live_in[b] {
                live_out[b] = lo;
                live_in[b] = li;
                changed = true;
            }
        }
    }
    let preds = preds_of(blocks);
    let mut rin: Vec<HashSet<usize>> = vec![HashSet::new(); nb];
    let mut rout: Vec<HashSet<usize>> = vec![HashSet::new(); nb];
    changed = true;
    while changed {
        changed = false;
        for b in 0..nb {
            let mut ri = HashSet::new();
            for &p in &preds[b] {
                ri.extend(rout[p].iter().cloned());
            }
            let mut ro = ri.clone();
            ro.extend(kill[b].iter().cloned());
            if ri != rin[b] || ro != rout[b] {
                rin[b] = ri;
                rout[b] = ro;
                changed = true;
            }
        }
    }
    let live_in: Vec<HashSet<usize>> = (0..nb).map(|b| live_in[b].intersection(&rin[b]).cloned().collect()).collect();
    let live_out: Vec<HashSet<usize>> = (0..nb).map(|b| live_out[b].intersection(&rout[b]).cloned().collect()).collect();
    let mut out = vec![];
    let empty = vec![];
    for (ci, (c, lst)) in occ.iter().enumerate() {
        let mut segs: Vec<(i64, i64, usize)> = vec![];
        for b in 0..nb {
            let ev = byblk.get(&(b as i64, ci)).unwrap_or(&empty);
            if !live_in[b].contains(&ci) && !live_out[b].contains(&ci) && ev.is_empty() {
                continue;
            }
            let mut pts: std::collections::BTreeMap<i64, (bool, bool)> = std::collections::BTreeMap::new();
            for &(n, d) in ev {
                let e = pts.entry(n).or_insert((false, false));
                *e = (e.0 || !d, e.1 || d);
            }
            let ts: Vec<i64> = pts.keys().cloned().collect();
            let mut start = if live_in[b].contains(&ci) { Some(blocks[b].first) } else { None };
            let mut prev: Option<i64> = None;
            for &n in &ts {
                let (u, _w) = pts[&n];
                if start.is_none() {
                    start = Some(n);
                } else if !u && !partial.contains(&(c.clone(), n)) && prev.is_some() && n > prev.unwrap() + DEF_GAP {
                    segs.push((start.unwrap(), prev.unwrap(), b));
                    start = Some(n);
                }
                prev = Some(n);
            }
            if live_out[b].contains(&ci) {
                segs.push((start.unwrap_or(blocks[b].first), blocks[b].last, b));
            } else if !ts.is_empty() {
                segs.push((start.unwrap(), *ts.last().unwrap(), b));
            }
        }
        let mut ranges: Vec<(i64, i64, usize)> = vec![];
        for (lo, hi, b) in segs {
            let join = match ranges.last() {
                Some(l) => b >= 1 && l.2 == b - 1 && live_out[b - 1].contains(&ci) && live_in[b].contains(&ci)
                    && blocks[b - 1].succ.contains(&b) && l.1 == blocks[b - 1].last,
                None => false,
            };
            if join {
                let l = ranges.last_mut().unwrap();
                l.1 = hi;
                l.2 = b;
            } else {
                ranges.push((lo, hi, b));
            }
        }
        let mut apps: Vec<i64> = lst.iter().map(|x| x.0).collect();
        apps.sort();
        out.push((c.clone(), Life {
            apps,
            ranges: ranges.iter().map(|r| (r.0, r.1)).collect(),
            first: ranges.first().map(|r| r.0),
            last: ranges.last().map(|r| r.1),
            name: None,
        }));
    }
    out
}

/// ncolsim.il_inputs(f) for a record without partlive / defgap / swlive / zoneswitch (the CLI's records)
pub fn il_inputs(lines: &[String]) -> R<Inputs> {
    let tups = il_parse(lines)?;
    let blocks = il_blocks(&tups, false)?;
    let ntup = tups.last().map(|t| t.n).unwrap_or(0);
    let mut blk = vec![0i64; (ntup + 2) as usize];
    for (i, b) in blocks.iter().enumerate() {
        for &k in &b.tups {
            blk[tups[k].n as usize] = i as i64;
        }
    }
    let mut occ: Vec<(Key, Vec<(i64, bool)>)> = vec![];
    let mut names: HashMap<Key, String> = HashMap::new();
    let mut tied: Vec<(Key, Vec<(i64, bool)>)> = vec![];
    let mut partial: HashSet<(Key, i64)> = HashSet::new();
    let mut rsize: HashMap<i64, i64> = HashMap::new();
    fn push(v: &mut Vec<(Key, Vec<(i64, bool)>)>, k: Key, x: (i64, bool)) {
        match v.iter_mut().find(|(a, _)| *a == k) {
            Some(e) => e.1.push(x),
            None => v.push((k, vec![x])),
        }
    }
    for t in &tups {
        for (r, (own, sz)) in t.dstr.iter().zip(t.dstv.iter()) {
            if let (Some(r), true, Some(sz)) = (r, *own, sz) {
                if *r != 0 && *sz != 0 {
                    let e = rsize.entry(*r).or_insert(0);
                    *e = (*e).max(*sz);
                }
            }
        }
    }
    for t in &tups {
        if t.kind != "I" {
            continue;
        }
        for (side, opl, ks, rs) in [('d', &t.dst, &t.dstk, &t.dstr), ('u', &t.src, &t.srck, &t.srcr)] {
            for (i, (k, x)) in ks.iter().zip(opl.iter()).enumerate() {
                if *k != Some(1) {
                    continue;
                }
                let (c, phys) = regleaf(x);
                let ri = rs.get(i).cloned().flatten().filter(|v| *v != 0);
                if let Some(c) = c {
                    let key = match ri {
                        Some(v) => Key::Int(v),
                        None => Key::Str(c.clone()),
                    };
                    push(&mut occ, key.clone(), (t.n, side == 'd'));
                    names.entry(key.clone()).or_insert(c);
                    if side == 'd' {
                        let (own, sz) = t.dstv.get(i).cloned().unwrap_or((true, None));
                        let rsz = match &key {
                            Key::Int(v) => rsize.get(v).cloned().unwrap_or(8),
                            _ => 8,
                        };
                        if let Some(sz) = sz {
                            if !own && sz != 0 && sz < rsz && sz < 4 {
                                partial.insert((key, t.n));
                            }
                        }
                    }
                } else if let Some(ph) = phys {
                    if x.contains('=') && !ph.starts_with("cc") {
                        let key = match ri {
                            Some(v) => Key::Int(v),
                            None => {
                                let after = x.split('=').nth(1).unwrap_or("");
                                let k = match after.rfind(':') { Some(p) => &after[..p], None => after };
                                Key::Str(k.to_string())
                            }
                        };
                        push(&mut tied, key, (t.n, side == 'd'));
                    }
                }
            }
        }
    }
    let mut cands = lifetimes(&occ, &blocks, &blk, &partial);
    let tl = lifetimes(&tied, &blocks, &blk, &HashSet::new());
    let nb = blocks.len();
    let mut live = vec![0i64; nb + 1];
    for (_, x) in cands.iter().chain(tl.iter()) {
        for b in 0..nb {
            if x.ranges.iter().any(|(lo, hi)| *lo <= blocks[b].last && blocks[b].first <= *hi) {
                live[b] += 1;
            }
        }
    }
    for (k, v) in cands.iter_mut() {
        v.name = names.get(k).cloned();
    }
    let (_ld, zone) = loop_depth(&blocks, &tups, false);
    let maxlive = live.iter().cloned().max().unwrap_or(0);
    Ok(Inputs { blk, ntup, blocks, depth: zone, cands, live, maxlive })
}

// ------------------------------------------------------------------------------------------------ the folds

pub const INF: i64 = 0x7fffffff;

/// A memory operand's register field: a lifetime root, or a leaf with no root (its address / its position).
#[derive(Clone, Debug, PartialEq)]
pub enum MRef {
    Root(i64),
    Leaf(i64),
    LeafPos(i64),
}

#[derive(Clone, Debug)]
pub struct Mem {
    pub op: i64,
    pub base: Option<MRef>,
    pub index: Option<MRef>,
    pub scale: i64,
    pub sym: i64,
}

fn mref_is(m: &Option<MRef>, t: &Key) -> bool {
    matches!((m, t), (Some(MRef::Root(a)), Key::Int(b)) if a == b)
}

fn leaf_root(t: &Tup, j: i64) -> Option<i64> {
    let nd = t.dstr.len() as i64;
    if j < 0 {
        return None;
    }
    if j < nd {
        t.dstr[j as usize]
    } else {
        t.srcr.get((j - nd) as usize).cloned().flatten()
    }
}

fn isdigit_py(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_digit())
}

enum Pos {
    Zero,
    At(i64),
}

/// ncolsim._mem_fields -> (base, index, disp != 0, scale) or None
fn mem_fields(t: &Tup, i: usize) -> R<Option<(Pos, Pos, bool, i64)>> {
    let w: &[i64] = t.leafwords.get(i).map(|v| v.as_slice()).unwrap_or(&[]);
    if w.len() >= 15 {
        unreachable!("mem_fields with raw words is handled by mem()");
    }
    let opsl: Vec<&String> = t.dst.iter().chain(t.src.iter()).collect();
    let txt: &str = opsl.get(i).map(|s| s.as_str()).unwrap_or("");
    if !txt.starts_with('[') || !txt.contains(']') {
        return Ok(None);
    }
    let inner = &txt[1..txt.find(']').unwrap()];
    let parts: Vec<&str> = inner.split('+').collect();
    let has_b = !parts.is_empty() && !parts[0].contains('*') && !isdigit_py(parts[0].trim_start_matches('-'));
    let ix = parts.iter().find(|q| q.contains('*')).cloned();
    let sc = match ix {
        Some(x) => match x.rsplit_once('*').map(|p| p.1) { Some("1") => 0, Some("2") => 1, Some("4") => 2, Some("8") => 3, _ => 0 },
        None => 0,
    };
    let d = if parts.len() > 1 && isdigit_py(parts[parts.len() - 1].trim_start_matches('-')) { parts[parts.len() - 1] } else { "0" };
    let nm = |q: &str| -> String { match q.rfind(':') { Some(k) => q[..k].to_string(), None => q.to_string() } };
    let nd = t.dst.len();
    let mut pos: Vec<usize> = (nd..opsl.len()).filter(|&k| k != i).collect();
    if i >= nd {
        pos.retain(|&k| k > i);
    }
    let bn = if has_b { Some(nm(parts[0])) } else { None };
    let inm = ix.map(|x| nm(x.rsplit_once('*').unwrap().0));
    let bpos: Vec<usize> = if has_b { pos.iter().cloned().filter(|&k| Some(nm(opsl[k])) == bn).collect() } else { vec![] };
    let ipos: Vec<usize> = if ix.is_some() { pos.iter().cloned().filter(|&k| Some(nm(opsl[k])) == inm).collect() } else { vec![] };
    let (base, index);
    if i >= nd {
        base = if !bpos.is_empty() { Pos::At(bpos[0] as i64) } else { Pos::Zero };
        index = if !ipos.is_empty() {
            Pos::At(ipos.iter().cloned().find(|&k| bpos.is_empty() || k > bpos[0]).unwrap_or(ipos[0]) as i64)
        } else {
            Pos::Zero
        };
    } else {
        index = if !ipos.is_empty() { Pos::At(*ipos.last().unwrap() as i64) } else { Pos::Zero };
        base = if !bpos.is_empty() {
            Pos::At(bpos.iter().rev().cloned().find(|&k| ipos.is_empty() || k < *ipos.last().unwrap()).unwrap_or(*bpos.last().unwrap()) as i64)
        } else {
            Pos::Zero
        };
    }
    let base = match base { Pos::Zero => if has_b { Pos::At(-1) } else { Pos::Zero }, p => p };
    let index = match index { Pos::Zero => if ix.is_some() { Pos::At(-1) } else { Pos::Zero }, p => p };
    let dv: i64 = d.parse().unwrap_or_else(|_| crate::die("ValueError: int()"));
    Ok(Some((base, index, dv != 0, sc)))
}

/// ncolsim._mem
fn mem(t: &Tup, j: usize) -> R<Option<Mem>> {
    let w: &[i64] = t.leafwords.get(j).map(|v| v.as_slice()).unwrap_or(&[]);
    if w.len() < 12 {
        return Ok(None);
    }
    let (b, ix);
    if w.len() >= 15 {
        let at = |a: i64| -> Option<MRef> {
            if a == 0 {
                return None;
            }
            let k = t.leafaddr.iter().position(|x| *x == a).map(|k| k as i64).unwrap_or(-1);
            match leaf_root(t, k) {
                Some(r) if r != 0 => Some(MRef::Root(r)),
                _ => Some(MRef::Leaf(a)),
            }
        };
        b = at(w[12]);
        ix = at(w[13]);
    } else {
        let m = match mem_fields(t, j)? {
            Some(m) => m,
            None => return Ok(None),
        };
        let pos = |v: &Pos| -> Option<MRef> {
            match v {
                Pos::At(k) => match leaf_root(t, *k) {
                    Some(r) if r != 0 => Some(MRef::Root(r)),
                    _ => Some(MRef::LeafPos(*k)),
                },
                Pos::Zero => None,
            }
        };
        b = pos(&m.0);
        ix = pos(&m.1);
    }
    Ok(Some(Mem { op: w[2], base: b, index: ix, scale: w[7] & 0xf, sym: w[11] }))
}

fn plain_src(t: &Tup, tk: &Key) -> bool {
    let nd = t.dst.len();
    for (j, (k, r)) in t.srck.iter().zip(t.srcr.iter()).enumerate() {
        let w: &[i64] = t.leafwords.get(nd + j).map(|v| v.as_slice()).unwrap_or(&[]);
        if *k == Some(1) && tk.is(*r) && w.len() > 7 && w[7] & 0x80 == 0 {
            return true;
        }
    }
    false
}

fn use_mem(u: &Tup, tk: &Key) -> R<Option<Mem>> {
    let nd = u.dst.len();
    for (j, k) in u.srck.iter().enumerate() {
        if *k == Some(5) || *k == Some(6) {
            if let Some(m) = mem(u, nd + j)? {
                if mref_is(&m.base, tk) || mref_is(&m.index, tk) {
                    return Ok(Some(m));
                }
            }
        }
    }
    if nd > 0 { mem(u, 0) } else { Ok(None) }
}

const LOADFOLD_ALU: [&str; 7] = ["add", "sub", "xor", "and", "or", "adc", "sbb"];
const LOADFOLD_EXT: [&str; 6] = ["movsxd", "movzx", "_movzxw", "movsx", "_movsxw", "test"];

fn count_t(v: &[Option<i64>], tk: &Key) -> usize {
    v.iter().filter(|r| tk.is(**r)).count()
}

/// ncolsim._can_mem
pub fn can_mem(u: &Tup, tk: &Key) -> R<bool> {
    let sr = &u.srcr;
    if count_t(sr, tk) != 1 {
        return Ok(false);
    }
    let pos = sr.iter().position(|r| tk.is(*r)).unwrap();
    let mem_dst = u.dst.iter().any(|o| o.starts_with('['));
    if LOADFOLD_ALU.contains(&u.op.as_str()) {
        let d0 = u.dstr.first().cloned().flatten();
        return Ok(pos == 1 && !mem_dst && d0 == sr[0] && !u.src.first().ok_or(PyErr)?.starts_with('['));
    }
    if LOADFOLD_EXT.contains(&u.op.as_str()) {
        return Ok(pos == 0 && !mem_dst && !u.src.iter().skip(1).any(|o| o.starts_with('[')));
    }
    if u.op == "cmp" {
        let other = if pos < 2 && u.src.len() > 1 { u.src[1 - pos].as_str() } else { "[" };
        return Ok(!other.starts_with('['));
    }
    Ok(false)
}

/// ncolsim.il_nofold_benefit(u, d, T, k=0) (None: not modelled)
fn nofold_benefit(u: &Tup, d: &Tup, tk: &Key) -> R<Option<i64>> {
    let k = 0;
    if d.op == "lea" {
        if plain_src(u, tk) {
            return Ok(Some(INF));
        }
        let m = use_mem(u, tk)?;
        let a = if d.srck.first() == Some(&Some(5)) { mem(d, d.dst.len())? } else { None };
        let (m, a) = match (m, a) {
            (Some(m), Some(a)) => (m, a),
            _ => return Ok(Some(INF)),
        };
        let occ = mref_is(&m.base, tk) as i64 + mref_is(&m.index, tk) as i64;
        if occ > 1 && (a.scale != 0 || a.sym != 0) {
            return Ok(Some(INF));
        }
        let regs = a.base.is_some() as i64 + a.index.is_some() as i64 + (a.op == 0x500) as i64;
        let mut others = 0;
        if m.base.is_some() && !mref_is(&m.base, tk) {
            others = 1;
        } else if mref_is(&m.base, tk) && a.scale != 0 && occ > 1 {
            return Ok(Some(INF));
        }
        if m.index.is_some() {
            if !mref_is(&m.index, tk) {
                others += 1;
            } else if m.scale != 0 && (regs > 1 || a.sym != 0) {
                return Ok(Some(INF));
            }
        }
        others += (m.op == 0x500) as i64;
        if regs * occ + k + others > 2 {
            return Ok(Some(INF));
        }
        if (m.scale != 0 && a.scale != 0) || (m.sym != 0 && a.sym != 0) {
            return Ok(Some(INF));
        }
        return Ok(Some(0));
    }
    if d.op == "mov" && d.srck.first() == Some(&Some(6)) {
        let su: &[i64] = u.srcw.first().map(|v| v.as_slice()).unwrap_or(&[]);
        let sd: &[i64] = d.srcw.first().map(|v| v.as_slice()).unwrap_or(&[]);
        if su.len() > 4 && sd.len() > 4 && (su[4] & 0xfff) > (sd[4] & 0xfff) {
            return Ok(Some(INF));
        }
        return Ok(Some(if can_mem(u, tk)? { 1 } else { INF }));
    }
    Ok(None)
}

fn foldable_def(d: &Tup) -> bool {
    if d.kind != "I" || d.src.is_empty() {
        return false;
    }
    let ty = if d.words().len() > 4 { d.words()[4] } else { 0 };
    if d.op == "lea" {
        return d.srck.first() == Some(&Some(5)) && (ty & 0xfff) == 8;
    }
    if matches!(d.op.as_str(), "mov" | "movapd" | "movaps" | "movdqa") || (matches!(d.op.as_str(), "movsdx" | "movss") && (ty & 0xfff) < 0x10) {
        return d.srck.first() != Some(&Some(1));
    }
    false
}

fn can_recalc(d: &Tup, tk: &Key, lives: &Inputs, by: &[Tup]) -> R<bool> {
    if d.dst.len() != 1 {
        return Ok(false);
    }
    let own = [d.n];
    let y = match lives.get(tk) {
        Some(y) => y,
        None => return Ok(false),
    };
    let tup = |n: i64| -> R<&Tup> { if n >= 1 && (n as usize) <= by.len() { Ok(&by[n as usize - 1]) } else { Err(PyErr) } };
    for (j, (k, r)) in d.srck.iter().zip(d.srcr.iter()).enumerate() {
        if *k == Some(1) {
            let (_c, ph) = regleaf(d.src.get(j).ok_or(PyErr)?);
            if ph.is_some() {
                return Ok(false);
            }
            let q = match r.and_then(|r| lives.get(&Key::Int(r))) {
                Some(q) => q,
                None => continue,
            };
            for &n in &q.apps {
                if !tup(n)?.dstr.contains(r) {
                    continue;
                }
                if !own.contains(&n) && y.ranges.iter().any(|(lo, hi)| *lo < n && n < *hi) {
                    return Ok(false);
                }
            }
        } else if k.is_none() || *k == Some(0) || k.unwrap() > 7 {
            return Ok(false);
        }
    }
    if d.srck.contains(&Some(6)) {
        for (lo, hi) in &y.ranges {
            for n in lo + 1..*hi {
                if n >= 1 && (n as usize) <= by.len() {
                    let t = &by[n as usize - 1];
                    if t.kind == "I" && (t.op == "call" || matches!(t.dstk.first(), Some(Some(5)) | Some(Some(6)))) {
                        return Ok(false);
                    }
                }
            }
        }
    }
    Ok(true)
}

/// ncolsim.il_proc_folds(tups, x) -> [(T, def, uses, srcs)] sorted by the def tuple
pub fn proc_folds(tups: &[Tup], x: &Inputs) -> R<Vec<(Key, i64, Vec<i64>, Vec<i64>)>> {
    let tup = |n: i64| -> R<&Tup> { if n >= 1 && (n as usize) <= tups.len() { Ok(&tups[n as usize - 1]) } else { Err(PyErr) } };
    let zd = |n: i64| -> i64 {
        let b = x.blk[n as usize];
        if (b as usize) < x.depth.len() { x.depth[b as usize] } else { 0 }
    };
    let mut out = vec![];
    for (tk, y) in &x.cands {
        let mut defs = BTreeSet::new();
        let mut uses = BTreeSet::new();
        for &n in &y.apps {
            if tup(n)?.dstr.iter().any(|r| tk.is(*r)) {
                defs.insert(n);
            }
        }
        for &n in &y.apps {
            if tup(n)?.srcr.iter().any(|r| tk.is(*r)) && !defs.contains(&n) {
                uses.insert(n);
            }
        }
        if defs.len() != 1 || uses.is_empty() {
            continue;
        }
        let d = tup(*defs.iter().next().unwrap())?;
        if !foldable_def(d) || !can_recalc(d, tk, x, tups)? {
            continue;
        }
        let lea = d.op == "lea";
        if !lea && d.srck.first() != Some(&Some(6)) {
            continue;
        }
        let mut tot = 0i64;
        for &n in &uses {
            let b = nofold_benefit(tup(n)?, d, tk)?;
            match b {
                None => {
                    tot = INF;
                    break;
                }
                Some(b) if b == INF => {
                    tot = INF;
                    break;
                }
                Some(b) => tot += b << (2 * zd(n)),
            }
        }
        if tot != INF && (1i64 << (2 * zd(d.n))) >= tot {
            let srcs: Vec<i64> = d.srck.iter().zip(d.srcr.iter()).filter(|(k, r)| **k == Some(1) && r.map(|v| v != 0).unwrap_or(false) && !tk.is(**r))
                .map(|(_, r)| r.unwrap()).collect();
            out.push((tk.clone(), d.n, uses.into_iter().collect(), srcs));
        }
    }
    out.sort_by_key(|v| v.1);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regnames_respects_c2_build() {
        let prev = std::env::var_os("C2_BUILD");

        std::env::set_var("C2_BUILD", "19.16");
        let r16 = regnames();
        assert_eq!(r16.len(), 634);
        assert!(r16.contains("fxmm0s"));
        assert!(r16.contains("zmm0"));
        assert!(r16.contains("ymm0"));

        std::env::set_var("C2_BUILD", "19.29");
        let r29 = regnames();
        assert_eq!(r29.len(), 642);
        assert!(r29.contains("fxmm0s"));
        assert!(r29.contains("zmm0"));
        assert!(r29.contains("fcc"));

        // Non-x64-NColor builds fall back cleanly to 17.00.61030-x64
        std::env::set_var("C2_BUILD", "14.00");
        let r17 = regnames();
        assert_eq!(r17.len(), 363);
        std::env::set_var("C2_BUILD", "17.00-x86");
        assert_eq!(regnames().len(), 363);
        assert!(r17.contains("fxmm0s"));

        match prev {
            Some(v) => std::env::set_var("C2_BUILD", v),
            None => std::env::remove_var("C2_BUILD"),
        }
    }
}
