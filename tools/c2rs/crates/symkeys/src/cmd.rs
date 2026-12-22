//! The commands: keys, whatif (--batch), levers (--var / --match / --site), compare. Output as tools/symkeys.py.

use crate::engine::*;
use crate::model::*;
use crate::text;
use indexmap::IndexMap;
use rayon::prelude::*;
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::io::{BufRead, Write};
use std::time::Instant;

#[derive(Default, Clone)]
pub struct Args {
    pub cmd: String,
    pub edits: Vec<String>,
    pub from: Option<String>,
    pub func: String,
    pub all: bool,
    pub brief: bool,
    pub phase: Option<String>,
    pub grep: Option<String>,
    pub show: Option<String>,
    pub var: Option<String>,
    pub to: Option<String>,
    pub above: Option<i64>,
    pub below: Option<i64>,
    pub mod8: Option<i64>,
    pub hash_above: Option<i64>,
    pub hash_below: Option<i64>,
    pub keep: Option<String>,
    pub max: i64,
    pub top: usize,
    pub line: Option<String>,
    pub pass: Option<i64>,
    pub n: Option<String>,
    pub vs: Option<String>,
    pub match_: Option<String>,
    pub no_inline: bool,
    pub per_expansion: bool,
    pub site: Vec<String>,
    pub sites_file: Option<String>,
    pub classes: Option<String>,
    pub depth: i64,
    pub pool: usize,
    pub jobs: Option<usize>,
    pub batch: Option<String>,
    pub compact: bool,
    pub keep_sorts: Option<String>,
    pub free_sorts: Option<String>,
    pub keep_rest: bool,
    pub note: Option<String>,
    pub c2: Option<String>,
}

fn die(e: Exit) -> ! {
    let _ = std::io::stdout().flush();
    eprintln!("{}", e.0);
    std::process::exit(1)
}

trait OrDie<T> {
    fn or_die(self) -> T;
}

impl<T> OrDie<T> for R<T> {
    fn or_die(self) -> T {
        match self {
            Ok(x) => x,
            Err(e) => die(e),
        }
    }
}

fn pyrx(p: &str) -> Regex {
    Regex::new(p).unwrap_or_else(|e| die(Exit(format!("bad regular expression {}: {}", p, e))))
}

fn njobs(a: &Args) -> usize {
    if cfg!(windows) {
        1
    } else {
        a.jobs.filter(|&j| j > 0).unwrap_or_else(|| std::thread::available_parallelism().map_or(1, |n| n.get()).min(8))
    }
}

fn par_map<T: Send, U: Send>(items: Vec<T>, jobs: usize, f: impl Fn(T) -> U + Sync + Send) -> Vec<U> {
    if jobs <= 1 || items.len() <= 50 {
        return items.into_iter().map(f).collect();
    }
    let pool = rayon::ThreadPoolBuilder::new().num_threads(jobs).build().unwrap();
    pool.install(|| items.into_par_iter().map(f).collect())
}

// ---------------------------------------------------------------- keys

fn print_brief(m: &Model) {
    let f = m.f;
    let rows: Vec<String> = (0..f.syms.len()).filter(|&i| m.visible(i, false))
        .map(|i| format!("{}:{}", f.syms[i].label, f.syms[i].key)).collect();
    let mut n = [0usize; 5];
    let mut seen = [false; 5];
    for s in &f.syms {
        if f.optidx.map_or(true, |o| s.idx < o) {
            n[s.cls as usize] += 1;
            seen[s.cls as usize] = true;
        }
    }
    let cnt: Vec<String> = CLASSES.iter().filter(|c| seen[**c as usize]).map(|c| format!("{} {}", c.name(), n[*c as usize])).collect();
    println!("{:<34} {}   [{}]", f.name.as_deref().unwrap_or("None"), rows.join(" "), cnt.join(" "));
}

fn print_keys(m: &Model, a: &Args) {
    if a.brief {
        return print_brief(m);
    }
    let f = m.f;
    let (ok, n) = m.check_replay();
    println!("#### {}  ({} symbols allocated before OptFuncExpr, {} events; replay: {}/{} keys reproduced)",
             f.name.as_deref().unwrap_or("None"), f.syms.iter().filter(|s| f.optidx.map_or(true, |o| s.idx < o)).count(),
             f.events.len(), ok, n);
    let blocks: Vec<String> = f.events.iter().filter_map(|e| if let Ev::Pool(k) = e { Some(k.to_string()) } else { None }).collect();
    println!("# blocks of 32 (first key, in the order taken): {}{}", blocks.iter().take(64).cloned().collect::<Vec<_>>().join(" "),
             if blocks.len() > 64 { " ..." } else { "" });
    println!("{:>5} {:<5} {:<4} {:<28} {:<24} {:>5} {:>6} {:>4} {}", "key", "class", "kind", "symbol", "inline", "line", "hash",
             "mod8", "made by");
    let rx = a.grep.as_deref().map(pyrx);
    let ph = a.phase.as_deref();
    let mut rows: Vec<usize> = (0..f.syms.len()).filter(|&i| {
        let s = &f.syms[i];
        (m.visible(i, a.all) || (ph == Some("opt") && s.phase == "opt" && a.all)) && (ph.is_none() || ph == Some("all") || Some(s.phase.as_str()) == ph)
    }).collect();
    rows.sort_by_key(|&i| (f.syms[i].key, f.syms[i].idx));
    for i in rows {
        let s = &f.syms[i];
        let line = format!("{:>5} {:<5} {:<4} {:<28} {:<24} {:>5} {:>6} {:>4} {}{}{}", s.key, s.cls.name(), s.kind, s.name,
                           s.inl.as_deref().map(short).unwrap_or_default(), s.line, format!("{:04x}", shash(s, s.key)),
                           s.key.rem_euclid(8),
                           format!("{}{}", s.creator, s.hph.as_ref().map(|h| format!("/{}", h)).unwrap_or_default()),
                           if s.freed.is_some() && f.optidx.map_or(true, |o| s.freed.unwrap() < o) { " (freed)" } else { "" },
                           if s.phase == "opt" && m.sortsyms[i] { " (optimiser; in operand sorts)" } else if s.phase == "opt" { " (optimiser)" } else { "" });
        if rx.as_ref().map_or(true, |r| r.is_match(&line)) {
            println!("{}", line);
        }
    }
}

// ---------------------------------------------------------------- whatif

fn whatif_moved(m: &Model, nk: &NK, show: Option<&Regex>) -> Vec<(usize, i64, i64)> {
    let mut out = vec![];
    for (i, s) in m.f.syms.iter().enumerate() {
        let sh = show.map_or(false, |r| r.is_match(&s.label));
        if (!m.visible(i, false) && !sh) || nk.get(i).is_none() {
            continue;
        }
        let k1 = nk.get(i).unwrap();
        if k1 != s.key || sh {
            out.push((i, s.key, k1));
        }
    }
    out
}

fn print_whatif(m: &Model, a: &Args, edits: &[String]) -> R<()> {
    let nk = m.keys_for(edits)?;
    let show = a.show.as_deref().map(pyrx);
    let mut moved = whatif_moved(m, &nk, show.as_ref());
    println!("#### {}  edits: {}", m.f.name.as_deref().unwrap_or("None"), edits.join(" "));
    println!("# {} user-visible symbols change key", moved.iter().filter(|x| x.1 != x.2).count());
    moved.sort_by_key(|x| x.1);
    for (i, k0, k1) in &moved {
        let s = m.sym(*i);
        println!("  {:<30} {:>5} -> {:>5}   hash {:04x} -> {:04x}  mod8 {} -> {}{}", s.label, k0, k1, shash(s, *k0), shash(s, *k1),
                 k0.rem_euclid(8), k1.rem_euclid(8), if k0 != k1 { "" } else { "  (unchanged)" });
    }
    let p = a.pass.filter(|&p| p != 0).unwrap_or(2);
    let fl = m.flips(&nk, p, None);
    println!("# {} operand orders flip (pass {} sorts; weights recomputed as in x87.md rule 2)", fl.len(), p);
    m.print_flips(&fl, 40, Some(&nk));
    Ok(())
}

fn whatif_batch(m: &Model, a: &Args) {
    let src: Box<dyn BufRead> = if a.batch.as_deref() == Some("-") {
        Box::new(std::io::BufReader::new(std::io::stdin()))
    } else {
        let p = a.batch.clone().unwrap();
        Box::new(std::io::BufReader::new(std::fs::File::open(&p).unwrap_or_else(|e| die(Exit(format!("{}: {}", p, e))))))
    };
    let mut k = 0;
    let p = a.pass.filter(|&p| p != 0).unwrap_or(2);
    for ln in src.lines() {
        let Ok(ln) = ln else { break };
        let ln = ln.trim();
        if ln.is_empty() || ln.starts_with('#') {
            continue;
        }
        k += 1;
        let edits: Vec<String> = ln.split_whitespace().map(|x| x.to_string()).collect();
        let r: R<()> = (|| {
            if a.compact {
                let nk = m.keys_for(&edits)?;
                let moved = whatif_moved(m, &nk, None).iter().filter(|x| x.1 != x.2).count();
                let fl = m.flips(&nk, p, None);
                let tail: String = fl.iter().take(8).map(|&(si, h)| {
                    let e = &m.f.sorts[si];
                    format!(" | line {} {} {}", e.line, e.opn, h)
                }).collect();
                println!("set {}: {} | {} keys move, {} orders flip{}{}", k, ln, moved, fl.len(), tail, if fl.len() > 8 { " ..." } else { "" });
            } else {
                println!("## set {}: {}", k, ln);
                print_whatif(m, a, &edits)?;
            }
            Ok(())
        })();
        if let Err(e) = r {
            println!("set {}: {} | error: {}", k, ln, e.0);
        }
        if !a.compact {
            println!("## end");
        }
        let _ = std::io::stdout().flush();
    }
}

// ---------------------------------------------------------------- levers

fn target_ok(a: &Args, k: i64) -> bool {
    if let Some(t) = &a.to {
        let v: Vec<i64> = t.split('-').map(|x| x.trim().parse().unwrap_or_else(|_| die(Exit(format!("bad --to {}", t))))).collect();
        return v[0] <= k && k <= v[1];
    }
    if let Some(x) = a.above {
        return k > x;
    }
    if let Some(x) = a.below {
        return k < x;
    }
    if let Some(x) = a.mod8 {
        return k.rem_euclid(8) == x;
    }
    if let Some(x) = a.hash_above {
        return h16(k) > x;
    }
    if let Some(x) = a.hash_below {
        return h16(k) < x;
    }
    true
}

pub struct Pt {
    anchor: String,
    where_: String,
    at: Option<usize>,
}

/// candidate_points; -> (points, inline starts left out)
fn candidate_points(m: &Model, target: Option<usize>, inline_too: bool, opt_too: bool, per_exp: bool) -> (Vec<Pt>, usize) {
    let f = m.f;
    let mut pts = vec![];
    let mut seen: HashSet<String> = HashSet::new();
    let mut opi = 0;
    let mut skipped = 0;
    let (mut depth, mut prev_line): (i64, Option<i64>) = (0, None);
    for (i, e) in f.events.iter().enumerate() {
        if let (Ev::Alloc(s), Some(t)) = (e, target) {
            if *s == t {
                break;
            }
        }
        match e {
            Ev::Alloc(si) => {
                let s = &f.syms[*si];
                if s.user && matches!(s.cls, Cls::Frame | Cls::Glob) && (s.inl.is_none() || inline_too) && !s.name.starts_with('$') {
                    let k = format!("v\0{}\0{}", s.label, if f.label_count[&s.label] > 1 { s.key } else { 0 });
                    if seen.insert(k) {
                        let w = if s.kind == 5 && s.inl.is_none() {
                            format!("before parameter {} (parameters take keys last to first: a frame symbol here is one more parameter after it)", s.label)
                        } else {
                            format!("before the first reference of {}", s.label)
                        };
                        pts.push(Pt { anchor: format!("@{}", m.anchor_of(*si)), where_: w, at: Some(opi) });
                    }
                }
            }
            Ev::InlPlus { name, cnt, line } if inline_too => {
                let same = depth > 0 || prev_line == Some(*line);
                if !per_exp && same {
                    skipped += 1;
                } else {
                    pts.push(Pt { anchor: format!("@#{}", i), where_: format!("at the start of inline {}", short(&format!("{}#{}", name, cnt))), at: Some(opi) });
                }
            }
            _ => {}
        }
        if let Ev::Alloc(si) = e {
            let s = &f.syms[*si];
            if opt_too && s.phase == "opt" && s.cls == Cls::Hash {
                let k = format!("o\0{}\0{:?}", s.line, s.hph);
                if seen.insert(k) {
                    pts.push(Pt { anchor: format!("@{}", s.label),
                                  where_: format!("in the optimiser, at the first value-numbering temp of line {}{}", s.line,
                                                  s.hph.as_deref().and_then(|h| text::lookup(text::HPH_WHERE, h)).unwrap_or("")),
                                  at: Some(opi) });
                }
            }
        }
        match e {
            Ev::Alloc(_) | Ev::Free { .. } => opi += 1,
            Ev::InlPlus { line, .. } => {
                if depth == 0 {
                    prev_line = Some(*line);
                }
                depth += 1;
            }
            Ev::InlMinus => depth -= 1,
            _ => {}
        }
    }
    (pts, skipped)
}

fn prune_points<'p>(pc: &[([u32; 5], u32)], pts: &'p [Pt], cls: Cls) -> Vec<&'p Pt> {
    let mut keep = vec![];
    let mut seen = HashSet::new();
    for p in pts {
        match p.at {
            Some(at) if at < pc.len() => {
                let (c, nb) = pc[at];
                if seen.insert((c[cls as usize], nb)) {
                    keep.push(p);
                }
            }
            _ => keep.push(p),
        }
    }
    keep
}

fn construct(sign: &str, cls: &str) -> &'static str {
    if sign == "swap" {
        return text::SWAP_CONSTRUCT;
    }
    text::lookup(if sign == "+" || sign == "add" { text::CONSTRUCT } else { text::UNCONSTRUCT }, cls).unwrap_or("")
}

fn parse_ns(a: &Args) -> Vec<usize> {
    match &a.n {
        Some(s) => s.split(',').map(|x| x.trim().parse().unwrap_or_else(|_| die(Exit(format!("bad --n {}", s))))).collect(),
        None => (1..=a.max.max(0) as usize).collect(),
    }
}

/// Python's value equality of two sort events (pass, opcode, line, operand dicts)
fn sort_eq(m: &Model, x: usize, y: usize) -> bool {
    let (a, b) = (&m.f.sorts[x], &m.f.sorts[y]);
    x == y || (a.pass == b.pass && a.opn == b.opn && a.line == b.line && a.raw == b.raw)
}

fn levers(m: &Model, a: &Args) {
    let f = m.f;
    let tgt = m.find(a.var.as_deref().unwrap()).or_die();
    let ts = &f.syms[tgt];
    let k0 = ts.key;
    let want = if let Some(t) = &a.to {
        t.clone()
    } else if let Some(x) = a.above {
        format!("> {}", x)
    } else if let Some(x) = a.below {
        format!("< {}", x)
    } else if let Some(x) = a.mod8 {
        format!("mod8 {}", x)
    } else if let Some(x) = a.hash_above {
        format!("hash > {:#x}", x)
    } else if let Some(x) = a.hash_below {
        format!("hash < {:#x}", x)
    } else {
        "hash < None".into()
    };
    println!("#### {}: {} key {} (hash {:04x}, mod8 {}); want key {}", f.name.as_deref().unwrap_or("None"), ts.label, k0, h16(k0),
             k0.rem_euclid(8), want);
    if target_ok(a, k0) {
        println!("# already there");
    }
    let tidx = m.pos[tgt].unwrap();
    let keep = a.keep.as_deref().map(pyrx);
    let lines = a.line.as_ref().map(|l| {
        let v: Vec<i64> = l.split('-').map(|x| x.trim().parse().unwrap_or(0)).collect();
        if v.len() == 1 { (v[0], v[0]) } else { (v[0], v[1]) }
    });
    let opt = ts.phase == "opt" || a.classes.as_deref().unwrap_or("").contains("hash");
    let (mut pts, skipped) = candidate_points(m, Some(tgt), !a.no_inline, opt, a.per_expansion);
    pts.push(Pt { anchor: format!("@{}", m.anchor_of(tgt)), where_: format!("just before {} itself", ts.label), at: Some(tidx) });
    let ns = parse_ns(a);
    if skipped > 0 {
        println!("# {} inline-expansion start points left out: no statement of the caller falls between them and the previous expansion (--per-expansion keeps them)", skipped);
    }
    if let Some(mf) = &a.match_ {
        return levers_match(m, a, &pts, mf, &ns);
    }
    let lclasses: Vec<Cls> = a.classes.clone().unwrap_or_else(|| if opt { "frame,tmp,other,glob,hash".into() } else { "frame,tmp,other,glob".into() })
        .split(',').map(|c| Cls::parse(c).unwrap_or_else(|| die(Exit(format!("KeyError: {}", py_repr(c)))))).collect();
    let fk = m.fastkeys(&[tgt]);
    // (anchor, where, cls, sign, n, k1) per point, in order
    let per_point: Vec<Vec<(String, String, Cls, &str, usize, i64)>> = par_map(pts.iter().collect(), njobs(a), |p: &Pt| {
        let mut hits = vec![];
        for &cls in &lclasses {
            for sign in ["+", "-"] {
                for &n in &ns {
                    let ex = format!("{}:{}{}:{}", if sign == "+" { "add" } else { "sub" }, cls.name(), p.anchor, n);
                    let ex = if a.per_expansion { ex } else { m.expand_inline(&ex) };
                    let k1 = if ex.contains('|') {
                        m.fk_keys(&fk, &[ex.clone()]).ok().map(|nk| nk.or(tgt, ts.key))
                    } else {
                        m.prefix_key(p.at.unwrap(), cls, n, sign == "+", tidx)
                    };
                    if let Some(k1) = k1 {
                        if target_ok(a, k1) {
                            if sign == "-" && !m.realizable(&[format!("sub:{}{}:{}", cls.name(), p.anchor, n)], &[tgt]).unwrap_or(true) {
                                break;
                            }
                            hits.push((p.anchor.clone(), p.where_.clone(), cls, sign, n, k1));
                            break;
                        }
                    }
                }
            }
        }
        hits
    });
    let mut hits: Vec<(String, String, Cls, &str, usize, i64)> = per_point.into_iter().flatten().collect();
    if ts.user && ts.cls == Cls::Frame && ts.kind == 4 && ts.inl.is_none() {
        for (wi, w) in f.syms.iter().enumerate() {
            if w.idx < ts.idx && w.user && w.cls == Cls::Frame && w.kind == 4 && w.inl.is_none() && !w.name.is_empty() && !w.name.starts_with('$') {
                let Ok(nk) = m.keys_for(&[format!("swap:{},{}", ts.label, w.label)]) else { continue };
                if let Some(k1) = nk.get(tgt) {
                    if target_ok(a, k1) {
                        hits.push((m.anchor_of(wi), format!("{} first referenced just before {}", ts.label, w.label), Cls::Frame, "swap", 1, k1));
                    }
                }
            }
        }
    }
    struct Row {
        no: usize,
        nb: usize,
        nm: usize,
        n: usize,
        e: String,
        where_: String,
        cls: Cls,
        sign: &'static str,
        k1: i64,
        fixed: usize,
        other: Vec<(usize, &'static str)>,
    }
    let mut res: Vec<Row> = vec![];
    let mut done = HashSet::new();
    let p2 = a.pass.filter(|&p| p != 0).unwrap_or(2);
    for (anchor, where_, cls, sign, n, k1) in hits {
        let mut e = if sign == "swap" {
            format!("swap:{},{}", m.anchor_of(tgt), anchor)
        } else {
            format!("{}:{}{}:{}", if sign == "+" { "add" } else { "sub" }, cls.name(), anchor, n)
        };
        if !a.per_expansion {
            e = m.expand_inline(&e);
        }
        if !done.insert(e.clone()) {
            continue;
        }
        let nk = m.keys_for(&[e.clone()]).or_die();
        let mut k1 = k1;
        if e.contains('|') {
            k1 = nk.get(tgt).unwrap_or(k1);
            if !target_ok(a, k1) {
                continue;
            }
        }
        let moved: Vec<usize> = (0..f.syms.len()).filter(|&i| i != tgt && m.visible(i, false) && nk.get(i).map_or(false, |k| k != f.syms[i].key)).collect();
        let fl = m.flips(&nk, p2, None);
        let fixed: Vec<(usize, &str)> = fl.iter().copied().filter(|&(si, _)| {
            let s = &f.sorts[si];
            lines.map_or(true, |(lo, hi)| lo <= s.line && s.line <= hi) && s.ops.iter().any(|o| o.sym == Some(tgt) || o.dsym == Some(tgt))
        }).collect();
        let other: Vec<(usize, &'static str)> = fl.iter().copied().filter(|x| !fixed.iter().any(|y| y.1 == x.1 && sort_eq(m, y.0, x.0))).collect();
        let bad = moved.iter().filter(|&&i| keep.as_ref().map_or(false, |r| r.is_match(&f.syms[i].label))).count();
        res.push(Row { no: other.len(), nb: bad, nm: moved.len(), n, e, where_, cls, sign, k1, fixed: fixed.len(), other });
    }
    res.sort_by_key(|r| (r.no, r.nb, r.nm, r.n));
    if res.is_empty() {
        println!("# no single edit of {} symbols at {} points reaches the target", ns.iter().map(|x| x.to_string()).collect::<Vec<_>>().join("/"), pts.len());
    }
    println!("# {} points x 4 classes x add/sub, n in {}: {} edits reach it; ranked by other order flips, then keys moved",
             pts.len(), ns.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(","), res.len());
    for r in res.iter().take(a.top) {
        println!("{}\n    -> {} key {} (hash {:04x}); {} target sorts change, {} other sorts flip, {} other keys move{}", r.e, ts.label, r.k1,
                 h16(r.k1), r.fixed, r.no, r.nm, if keep.is_some() { format!(", {} of --keep", r.nb) } else { String::new() });
        println!("    level: {}", m.edit_level(&r.e));
        println!("    {}: {}{}", r.where_, construct(r.sign, r.cls.name()), if r.n > 1 { format!(" (x{})", r.n) } else { String::new() });
        if r.sign == "-" {
            let nd = m.named_drops(&[r.e.clone()]).or_die();
            if !nd.is_empty() {
                println!("    removes: {} (each must be an unread local in the source)", nd.iter().map(|&i| f.syms[i].label.clone()).collect::<Vec<_>>().join(", "));
            }
        }
        if !r.other.is_empty() {
            m.print_flips(&r.other, 4, None);
        }
    }
}

// ---------------------------------------------------------------- sort signatures (compare, --match)

#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SigKey {
    opn: String,
    names: Vec<String>,
    k: usize,
}

#[derive(Clone)]
pub struct SigVal {
    first: String,
    line: i64,
    ord: Vec<String>,
}

fn stable_names(m: &Model, nocallee: bool) -> HashMap<usize, String> {
    use std::sync::OnceLock;
    static A: OnceLock<Regex> = OnceLock::new();
    static B: OnceLock<Regex> = OnceLock::new();
    static C: OnceLock<Regex> = OnceLock::new();
    static D: OnceLock<Regex> = OnceLock::new();
    let a = A.get_or_init(|| Regex::new(r"\$T\d+").unwrap());
    let b = B.get_or_init(|| Regex::new(r"^\$o\d+").unwrap());
    let c = C.get_or_init(|| Regex::new(r"#\d+$").unwrap());
    let d = D.get_or_init(|| Regex::new(r"@.*$").unwrap());
    let mut out = HashMap::new();
    let mut cnt: HashMap<String, usize> = HashMap::new();
    for (i, s) in m.f.syms.iter().enumerate() {
        if !m.visible(i, false) {
            continue;
        }
        let mut n = a.replace_all(&s.label, "$$T").into_owned();
        n = b.replace(&n, "$$o").into_owned();
        n = c.replace(&n, "").into_owned();
        if nocallee {
            n = d.replace(&n, "@").into_owned();
        }
        let e = cnt.entry(n.clone()).or_insert(0);
        *e += 1;
        out.insert(i, format!("{}~{}", n, e));
    }
    out
}

fn sort_sig(m: &Model, names: &HashMap<usize, String>, nk: Option<&NK>, pass: i64) -> IndexMap<SigKey, SigVal> {
    sort_sig_ev(m, names, nk, pass, None)
}

/// sort_sig with symkeys.py's `evs`: {key: (sort index, the name of each of its operands)}.
fn sort_sig_ev(m: &Model, names: &HashMap<usize, String>, nk: Option<&NK>, pass: i64,
               mut evs: Option<&mut IndexMap<SigKey, (usize, Vec<String>)>>) -> IndexMap<SigKey, SigVal> {
    let nm = |o: &Op| -> String {
        if let Some(t) = &o.tree {
            return m.tree_text(t, &|x: usize| names.get(&x).cloned().unwrap_or_else(|| "?".into()));
        }
        if let Some(i) = o.wt {
            if matches!(m.f.wn[i].n, WNode::Op { .. }) {
                return wt_name(&m.f.wn, i, names);
            }
        }
        let s = o.sym.or(o.dsym).or(o.mem.as_ref().and_then(|x| x.sym));
        let mut n = match s {
            Some(s) => names.get(&s).cloned().unwrap_or_else(|| "?".into()),
            None => format!("{}/{}", o.kind, o.w.unwrap_or(0) >> 16),
        };
        if o.kind == 13 && (s.is_none() || n == "?") {
            if let Some(s2) = o.dsym2.or(o.mem2.as_ref().and_then(|x| x.sym)) {
                if let Some(x) = names.get(&s2) {
                    n = format!("(.. {})", x);
                }
            }
        }
        n
    };
    let mut out = IndexMap::new();
    let mut cnt: HashMap<(String, Vec<String>), usize> = HashMap::new();
    for (si, e) in m.f.sorts.iter().enumerate() {
        if e.pass != pass || e.ops.len() < 2 {
            continue;
        }
        let mut ops: Vec<&Op> = e.ops.iter().collect();
        if e.ops.len() > 2 {
            if let Some(nk) = nk {
                if let Some((ord, _)) = m.nary_order(&e.ops, nk) {
                    ops = ord.iter().map(|&i| &e.ops[i]).collect();
                }
            }
            let nms: Vec<String> = ops.iter().map(|o| nm(o)).collect();
            let mut sorted = nms.clone();
            sorted.sort();
            let c = cnt.entry((e.opn.clone(), sorted.clone())).or_insert(0);
            *c += 1;
            if let Some(ev) = evs.as_deref_mut() {
                ev.insert(SigKey { opn: e.opn.clone(), names: sorted.clone(), k: *c }, (si, e.ops.iter().map(|o| nm(o)).collect()));
            }
            out.insert(SigKey { opn: e.opn.clone(), names: sorted, k: *c }, SigVal { first: nms[0].clone(), line: e.line, ord: nms });
            continue;
        }
        let (mut a, mut b) = (ops[0], ops[1]);
        let (na, nb) = (nm(a), nm(b));
        let mut sorted = vec![na, nb];
        sorted.sort();
        let c = cnt.entry((e.opn.clone(), sorted.clone())).or_insert(0);
        *c += 1;
        if let Some(ev) = evs.as_deref_mut() {
            ev.insert(SigKey { opn: e.opn.clone(), names: sorted.clone(), k: *c }, (si, vec![nm(a), nm(b)]));
        }
        if let Some(nk) = nk {
            let wa = m.op_weight(a, nk);
            let wb = m.op_weight(b, nk);
            if wa < wb {
                std::mem::swap(&mut a, &mut b);
            }
        }
        let (x, y) = (nm(a), nm(b));
        out.insert(SigKey { opn: e.opn.clone(), names: sorted, k: *c }, SigVal { first: x.clone(), line: e.line, ord: vec![x, y] });
    }
    out
}

/// symkeys.py wt_canon: a weight tree as text independent of the order its commutative nodes' sorts gave.
fn wt_canon(wn: &[WN], i: usize, names: &HashMap<usize, String>) -> String {
    let n = &wn[i];
    match &n.n {
        WNode::Sym { s, .. } => names.get(s).cloned().unwrap_or_else(|| "?".into()),
        WNode::Fix => format!("#{:x}", n.w.unwrap_or(0) & 0xffff),
        WNode::Unk => "?".into(),
        WNode::Mem { c, a } => format!("[{}+{:x}]", wt_canon(wn, *a, names), c),
        WNode::Op { c, a, srt } => {
            let mut v: Vec<String> = a.iter().map(|&x| wt_canon(wn, x, names)).collect();
            if *srt {
                v.sort();
            }
            format!("{:x}({})", c, v.join(","))
        }
    }
}

fn wt_syms(wn: &[WN], i: usize, out: &mut Vec<usize>) {
    match &wn[i].n {
        WNode::Sym { s, .. } => out.push(*s),
        WNode::Mem { a, .. } => wt_syms(wn, *a, out),
        WNode::Op { a, .. } => a.iter().for_each(|&x| wt_syms(wn, x, out)),
        _ => {}
    }
}

/// symkeys.py wt_name: up to three of the subtree's symbols and a 16-bit FNV-1a of its canonical text.
fn wt_name(wn: &[WN], i: usize, names: &HashMap<usize, String>) -> String {
    let mut h: u32 = 0x811c9dc5;
    for b in wt_canon(wn, i, names).bytes() {
        h = (h ^ b as u32).wrapping_mul(0x01000193);
    }
    let mut s = vec![];
    wt_syms(wn, i, &mut s);
    let mut lv: Vec<String> = s.iter().map(|x| names.get(x).cloned().unwrap_or_else(|| "?".into())).collect();
    lv.sort();
    lv.dedup();
    let more = if lv.len() > 3 { ",.." } else { "" };
    lv.truncate(3);
    format!("({}{} {:04x})", lv.join(","), more, (h ^ (h >> 16)) & 0xffff)
}

fn as_set(v: &[String]) -> Vec<&String> {
    let mut s: Vec<&String> = v.iter().collect();
    s.sort();
    s.dedup();
    s
}

fn mismatches(sa: &IndexMap<SigKey, SigVal>, sb: &IndexMap<SigKey, SigVal>) -> Vec<SigKey> {
    sa.iter().filter(|(k, v)| match sb.get(*k) {
        Some(w) => as_set(&v.ord) == as_set(&w.ord) && v.ord != w.ord,
        None => false,
    }).map(|(k, _)| k.clone()).collect()
}

/// symkeys.py shape_mismatch: the first pair of a wanted order (names, first to last) whose (SU, count) say the
/// other way round, as (A, B, weight A, weight B).
fn shape_mismatch(ops: &[Op], names: &[String], want: &[String]) -> Option<(String, String, Option<i64>, Option<i64>)> {
    let mut u: Vec<&String> = names.iter().collect();
    u.sort();
    u.dedup();
    if u.len() != names.len() || want.iter().any(|n| !names.contains(n)) {
        return None;
    }
    let op = |n: &String| &ops[names.iter().position(|x| x == n).unwrap()];
    for (i, x) in want.iter().enumerate() {
        for y in &want[i + 1..] {
            let (a, b) = (op(x), op(y));
            if let (Some(wa), Some(wb)) = (a.w, b.w) {
                if wa >> 16 < wb >> 16 {
                    return Some((x.clone(), y.clone(), a.w, b.w));
                }
            }
        }
    }
    None
}

fn load_funcs(path: &str) -> Vec<Func> {
    load(&c2core::read_json(path))
}

fn levers_match(m: &Model, a: &Args, pts: &[Pt], mf: &str, ns: &[usize]) {
    let f = m.f;
    let refs = load_funcs(mf);
    let Some(rf) = refs.iter().find(|g| g.name == f.name) else {
        die(Exit(format!("--match: {} not in {}", f.name.as_deref().unwrap_or("None"), mf)))
    };
    let rm = Model::new(rf, m.p.clone());
    let sb = sort_sig(&rm, &stable_names(&rm, true), None, 2);
    let names = stable_names(m, true);
    let mut evs = IndexMap::new();
    let sa0 = sort_sig_ev(m, &names, None, 2, Some(&mut evs));
    let base = mismatches(&sa0, &sb);
    println!("# --match {}: {} operand orders differ now:", mf, base.len());
    for k in base.iter().take(12) {
        println!("    line {} {} #{}: now 1st {}, wanted 1st {}", sa0[k].line, k.opn, k.k, sa0[k].first, sb[k].first);
    }
    let shape: Vec<(&SigKey, (String, String, Option<i64>, Option<i64>))> = base.iter()
        .filter_map(|k| { let (si, nms) = &evs[k]; shape_mismatch(&f.sorts[*si].ops, nms, &sb[k].ord).map(|s| (k, s)) })
        .collect();
    if !shape.is_empty() {
        println!("# {} of them are shape mismatches: (SU, count) put the operands the other way round, so no key edit reaches them (they stay in the counts below):", shape.len());
        for (k, (x, y, wa, wb)) in shape.iter().take(12) {
            println!("    line {} {} #{}: wanted {} ({}) before {} ({})", sa0[*k].line, k.opn, k.k, x, wstr(*wa), y, wstr(*wb));
        }
        if shape.len() == base.len() {
            println!("# nothing left for keys to do: no key search");
            return;
        }
    }
    let t0 = Instant::now();
    let mclasses: Vec<String> = a.classes.clone().unwrap_or_else(|| "frame,tmp,hash".into()).split(',').map(|x| x.to_string()).collect();
    let pc = m.point_classes();
    let mut jobs: Vec<(String, usize, String, String, &str)> = vec![];
    for c in &mclasses {
        if c == "hash" {
            continue;
        }
        let cls = Cls::parse(c).unwrap_or_else(|| die(Exit(format!("KeyError: {}", py_repr(c)))));
        for p in prune_points(&pc, pts, cls) {
            for sign in ["add", "sub"] {
                for &n in ns {
                    jobs.push((format!("{}:{}{}:{}", sign, c, p.anchor, n), n, p.where_.clone(), c.clone(), sign));
                }
            }
        }
    }
    if mclasses.iter().any(|c| c == "hash") {
        let (hp, _) = candidate_points(m, None, false, true, false);
        let hp: Vec<Pt> = hp.into_iter().filter(|p| p.where_.contains("value-numbering")).collect();
        for p in prune_points(&pc, &hp, Cls::Hash) {
            for sign in ["add", "sub"] {
                for &n in ns {
                    jobs.push((format!("{}:hash{}:{}", sign, p.anchor, n), n, p.where_.clone(), "hash".into(), sign));
                }
            }
        }
    }
    let fk = m.fastkeys(&m.sortsyms_list);
    let nj = njobs(a);
    println!("# {} edits to try, {} worker processes", jobs.len(), nj);
    let _ = std::io::stdout().flush();
    let got: Vec<Option<usize>> = par_map(jobs.iter().map(|j| j.0.clone()).collect(), nj, |e: String| {
        let nk = m.fk_keys(&fk, &[e]).ok()?;
        Some(mismatches(&sort_sig(m, &names, Some(&nk), 2), &sb).len())
    });
    let mut res: Vec<(usize, usize, &str, &str, &str, &str)> = jobs.iter().zip(got)
        .filter_map(|(j, g)| g.map(|g| (g, j.1, j.0.as_str(), j.2.as_str(), j.3.as_str(), j.4))).collect();
    println!("# {:.1} s", t0.elapsed().as_secs_f64());
    res.sort_by_key(|r| (r.0, r.1));
    println!("# {} edits tried ({} points x {} x add/sub x {} n); best:", res.len(), pts.len(), mclasses.join("/"), ns.len());
    for (nmm, n, e, where_, cls, sign) in res.iter().take(a.top) {
        println!("{:<60} {} orders differ", e, nmm);
        println!("    {}: {}{}", where_, construct(sign, cls), if *n > 1 { format!(" (x{})", n) } else { String::new() });
    }
}

// ---------------------------------------------------------------- levers --site

struct Site {
    text: String,
    lo: i64,
    hi: i64,
    a: String,
    b: String,
    k: Option<i64>,
}

/// An operand by its present place in the sorted list (`K234:2nd>1st`).
const PLACE: [&str; 5] = ["1st", "2nd", "3rd", "4th", "5th"];

/// sort_ordinals: the sorts `swap FUNC K` counts (evaluation-order rows left out), K -> index.
fn ordinals(m: &Model) -> Vec<usize> {
    (0..m.f.sorts.len()).filter(|&i| !m.f.sorts[i].opn.ends_with("/eval")).collect()
}

fn parse_site(t: &str) -> Site {
    let rx = Regex::new(r"^([^:]+):(.+?)>(.+)$").unwrap();
    let Some(m) = rx.captures(t) else {
        die(Exit(format!("bad --site {} (LINE:A>B, e.g. '12:_vs>_p0' or '*:g_scene>t64')", py_repr(t))))
    };
    let ln = &m[1];
    if ln.len() > 1 && ln.starts_with('K') && ln[1..].bytes().all(|c| c.is_ascii_digit()) {
        let (a, b) = (m[2].trim().to_string(), m[3].trim().to_string());
        if !PLACE.contains(&a.as_str()) || !PLACE.contains(&b.as_str()) || a == b {
            die(Exit(format!("bad --site {} (K234:2nd>1st: a sort by its K, two operands by their present place)", py_repr(t))));
        }
        return Site { text: t.to_string(), lo: 0, hi: 1 << 30, a, b, k: ln[1..].parse().ok() };
    }
    let (lo, hi) = if ln == "*" {
        (0, 1 << 30)
    } else {
        let p: Vec<&str> = ln.split('-').collect();
        let pi = |x: &str| x.trim().parse::<i64>().unwrap_or_else(|_| die(Exit(format!("invalid literal for int() with base 10: {}", py_repr(x)))));
        (pi(p[0]), pi(p[p.len() - 1]))
    };
    Site { text: t.to_string(), lo, hi, a: m[2].trim().to_string(), b: m[3].trim().to_string(), k: None }
}

fn op_match(nm: &str, text: &str) -> bool {
    use std::sync::OnceLock;
    static A: OnceLock<Regex> = OnceLock::new();
    static B: OnceLock<Regex> = OnceLock::new();
    let m = A.get_or_init(|| Regex::new(r"^(.*?)@(\d+)$").unwrap()).captures(text)
        .or_else(|| B.get_or_init(|| Regex::new(r"^()#(\d+)$").unwrap()).captures(text));
    if let Some(m) = m {
        return nm.contains(&m[1]) && Regex::new(&format!(r"\bkey {}\b", &m[2])).unwrap().is_match(nm);
    }
    nm.contains(text)
}

fn site_events(m: &Model, st: &Site, pass: i64) -> Vec<(usize, usize, usize)> {
    let mut out = vec![];
    if let Some(k) = st.k {
        let pl = |x: &str| PLACE.iter().position(|p| *p == x).unwrap();
        let (ia, ib) = (pl(&st.a), pl(&st.b));
        if let Some(&si) = ordinals(m).get(k as usize) {
            if ia.max(ib) < m.f.sorts[si].ops.len() {
                out.push((si, ia, ib));
            }
        }
        return out;
    }
    for (si, e) in m.f.sorts.iter().enumerate() {
        if e.pass != pass || !(st.lo <= e.line && e.line <= st.hi) || e.ops.len() < 2 {
            continue;
        }
        let nm: Vec<String> = e.ops.iter().map(|o| m.opname(o)).collect();
        let mut ia: Vec<usize> = (0..nm.len()).filter(|&i| nm[i] == st.a).collect();
        if ia.is_empty() {
            ia = (0..nm.len()).filter(|&i| op_match(&nm[i], &st.a)).collect();
        }
        let ia0 = ia.first().copied();
        let mut ib: Vec<usize> = (0..nm.len()).filter(|&i| nm[i] == st.b && Some(i) != ia0).collect();
        if ib.is_empty() {
            ib = (0..nm.len()).filter(|&i| op_match(&nm[i], &st.b) && Some(i) != ia0).collect();
        }
        if !ia.is_empty() && !ib.is_empty() {
            let sa: HashSet<usize> = (0..nm.len()).filter(|&i| op_match(&nm[i], &st.a)).collect();
            let amb = (0..nm.len()).any(|i| sa.contains(&i) && op_match(&nm[i], &st.b)) && nm[ia[0]] != st.a && nm[ib[0]] != st.b;
            if amb {
                eprintln!("symkeys: --site {} is ambiguous at line {}: {} and {} both match {}; name the operands exactly",
                          st.text, e.line, py_repr(&st.a), py_repr(&st.b), nm.join(", "));
            }
            out.push((si, ia[0], ib[0]));
        }
    }
    out
}

fn site_state(m: &Model, si: usize, ia: usize, ib: usize, nk: &NK) -> &'static str {
    let ops = &m.f.sorts[si].ops;
    if ops.len() > 2 {
        let Some((ord, ws)) = m.nary_order(ops, nk) else { return "no" };
        if ws[ia] == ws[ib] && ops[ia].w != ops[ib].w {
            return "tie";
        }
        let pa = ord.iter().position(|&x| x == ia).unwrap();
        let pb = ord.iter().position(|&x| x == ib).unwrap();
        return if pa < pb { "ok" } else { "no" };
    }
    let (Some(wa), Some(wb)) = (m.op_weight(&ops[ia], nk), m.op_weight(&ops[ib], nk)) else { return "no" };
    if wa == wb {
        return if ia < ib && ops[ia].w == ops[ib].w { "ok" } else { "tie" };
    }
    if wa > wb { "ok" } else { "no" }
}

fn wparts(w: i64) -> (i64, i64, i64) {
    (w >> 24, (w >> 16) & 0xff, w & 0xffff)
}

fn wstr(w: Option<i64>) -> String {
    match w {
        Some(w) => {
            let (a, b, c) = wparts(w);
            format!("SU{} n{} h{:04x}", a, b, c)
        }
        None => "?".into(),
    }
}

fn op_syms(o: &Op) -> Vec<usize> {
    o.syms()
}

fn key_dependent(m: &Model, o: &Op) -> bool {
    let Some(w) = o.w else { return true };
    let syms = op_syms(o);
    for d in [1, 5, 33, 64, 2049] {
        let mut nk = NK(vec![NONE; m.f.syms.len()]);
        for &x in &syms {
            nk.0[x] = m.f.syms[x].key + d;
        }
        if m.op_weight(o, &nk) != Some(w) {
            return true;
        }
    }
    false
}

fn decide(m: &Model, ops: &[Op], ia: usize, ib: usize) -> (&'static str, bool, bool) {
    let (a, b) = (&ops[ia], &ops[ib]);
    let (Some(wa), Some(wb)) = (a.w, b.w) else { return ("?", ia < ib, true) };
    let (sa, na, ha) = wparts(wa);
    let (sb, nb, hb) = wparts(wb);
    let comp = if sa != sb { "SU" } else if na != nb { "count" } else if ha != hb { "hash" } else { "equal" };
    let sat = ia < ib;
    if comp == "SU" || comp == "count" {
        return (comp, sat, false);
    }
    (comp, sat, key_dependent(m, a) || key_dependent(m, b))
}

fn need_lines(a: &Op, b: &Op, comp: &str) -> Vec<String> {
    let (sa, na, _ha) = wparts(a.w.unwrap());
    let (sb, nb, hb) = wparts(b.w.unwrap());
    if comp == "SU" {
        vec![format!("raise A to SU{} (count / hash then decide: B is n{} h{:04x})", sb, nb, hb),
             format!("raise A to SU{} (wins outright)", sb + 1),
             format!("lower B to SU{} (then count: A n{} vs B n{} at the same SU)", sa, na, nb)]
    } else {
        vec![format!("raise A's count to {} or more (or the same count and a larger hash)", nb), format!("lower B's count below {}", na)]
    }
}

fn nsize(x: &str) -> i64 {
    if x.starts_with("swap:") || x.starts_with("move:") {
        1
    } else {
        x.rsplit(':').next().and_then(|v| v.parse().ok()).unwrap_or(0)
    }
}

fn levers_sites(m: &Model, a: &Args) {
    let f = m.f;
    let t0 = Instant::now();
    let pass = a.pass.filter(|&p| p != 0).unwrap_or(2);
    let mut specs = a.site.clone();
    if let Some(sf) = &a.sites_file {
        let text = std::fs::read_to_string(sf).unwrap_or_else(|e| die(Exit(format!("{}: {}", sf, e))));
        specs.extend(text.split('\n').filter(|l| !l.trim().is_empty() && !l.starts_with('#')).map(|l| l.trim().to_string()));
    }
    let sites: Vec<Site> = specs.iter().map(|t| parse_site(t)).collect();
    let mut evs: Vec<(usize, usize, usize, usize)> = vec![]; // (site, sort, ia, ib)
    for (k, st) in sites.iter().enumerate() {
        let hits = site_events(m, st, pass);
        if hits.is_empty() {
            die(Exit(format!("--site {}: no pass-{} sort with operands matching {} and {} (see `sites`)", st.text, pass, py_repr(&st.a), py_repr(&st.b))));
        }
        evs.extend(hits.into_iter().map(|(s, ia, ib)| (k, s, ia, ib)));
    }
    let base = m.base_keys();
    println!("#### {}: {} site constraints, {} sorts", f.name.as_deref().unwrap_or("None"), sites.len(), evs.len());
    println!("{}", line_note(f));
    for &(k, si, ia, ib) in &evs {
        let e = &f.sorts[si];
        println!("  {:<28} line {} {}: {} before {} now: {}", sites[k].text, e.line, e.opn, m.opname(&e.ops[ia]), m.opname(&e.ops[ib]),
                 site_state(m, si, ia, ib, &base));
    }
    let named: HashSet<usize> = evs.iter().map(|x| x.1).collect();
    let klist = |x: &Option<String>| -> HashSet<usize> {
        x.as_deref().unwrap_or("").split(',').filter(|x| !x.is_empty())
            .map(|x| x.trim().parse().unwrap_or_else(|_| die(Exit(format!("invalid literal for int() with base 10: {}", py_repr(x)))))).collect()
    };
    let (want_k, free_k) = (klist(&a.keep_sorts), klist(&a.free_sorts));
    let mut kept: Vec<(usize, usize)> = ordinals(m).into_iter().enumerate().filter(|(k, si)| {
        let e = &f.sorts[*si];
        e.pass == pass && e.ops.len() > 1 && (a.keep_rest || want_k.contains(k)) && !free_k.contains(k) && !named.contains(si)
    }).collect();
    if !kept.is_empty() {
        let nk = kept.len();
        kept.retain(|&(_, si)| f.sorts[si].ops.iter().any(|o| key_dependent(m, o)));
        let ks = kept.iter().map(|x| x.0.to_string()).collect::<Vec<_>>().join(" ");
        println!("# {} other sorts keep their present order{}; {} of them follow a symbol key: K {}", nk,
                 if a.keep_rest { " (--keep-rest)" } else { "" }, kept.len(), if ks.is_empty() { "-" } else { &ks });
    }
    let keeping = !kept.is_empty();
    let mut blocked = vec![];
    for &(k, si, ia, ib) in &evs {
        let (comp, sat, reach) = decide(m, &f.sorts[si].ops, ia, ib);
        if !sat && !reach {
            blocked.push((k, si, ia, ib, comp));
        }
    }
    if !blocked.is_empty() {
        println!("# {} of {} wanted orders cannot be given by symbol keys (the weight is SU << 24 | count << 16 | hash; keys move only the hash):",
                 blocked.len(), evs.len());
        for &(k, si, ia, ib, comp) in &blocked {
            let e = &f.sorts[si];
            let (oa, ob) = (&e.ops[ia], &e.ops[ib]);
            if comp == "SU" || comp == "count" {
                let (wa, wb) = (wparts(oa.w.unwrap()), wparts(ob.w.unwrap()));
                let gap = if comp == "SU" { (wb.0 - wa.0, "SU") } else { (wb.1 - wa.1, "node(s)") };
                println!("#   {} line {} {}: {} ({}) vs {} ({}): shape mismatch, decided by {}, A is {} {} behind", sites[k].text, e.line, e.opn, m.opname(oa),
                         wstr(oa.w), m.opname(ob), wstr(ob.w), comp, gap.0, gap.1);
                for x in need_lines(oa, ob, comp) {
                    println!("#       to change it: {}", x);
                }
            } else {
                println!("#   {} line {} {}: {} ({}) vs {} ({}): decided by the {}, which no symbol key moves (neither operand's hash follows a key: an unnamed subtree, a constant, or a temporary that hashes by its definition)",
                         sites[k].text, e.line, e.opn, m.opname(oa), wstr(oa.w), m.opname(ob), wstr(ob.w), comp);
            }
        }
        println!("#   source rewrites that change the deciding property: tools/sulever.py <SRC | --from EXPORT.json> --func <F> --site '{}' [--spell '<operand text>']",
                 sites[blocked[0].0].text);
        evs.retain(|x| !blocked.iter().any(|b| x.1 == b.1 && x.2 == b.2 && x.3 == b.3));
        if evs.is_empty() {
            println!("# nothing left for keys to do: no key search");
            return;
        }
        println!("# searching keys for the remaining {} sorts", evs.len());
    }
    let mut depv = vec![false; f.syms.len()];
    for &(_, si, ia, ib) in &evs {
        for o in [&f.sorts[si].ops[ia], &f.sorts[si].ops[ib]] {
            for x in op_syms(o) {
                depv[x] = true;
            }
        }
    }
    let deps: Vec<usize> = (0..f.syms.len()).filter(|&i| depv[i]).collect();
    let Some(&last) = deps.iter().max_by_key(|&&i| f.syms[i].idx) else {
        die(Exit("the sites' operands have no symbol whose key an edit can move".into()))
    };
    let mut classes: Vec<String> = a.classes.clone().unwrap_or_else(|| "frame,tmp,glob".into()).split(',').map(|x| x.to_string()).collect();
    let moves = classes.iter().any(|c| c == "move");
    classes.retain(|c| c != "move");
    let (mut pts, skipped) = candidate_points(m, Some(last), !a.no_inline, classes.iter().any(|c| c == "hash"), a.per_expansion);
    pts.push(Pt { anchor: format!("@{}", m.anchor_of(last)), where_: format!("just before {} itself", f.syms[last].label), at: None });
    let ns = parse_ns(a);
    if skipped > 0 {
        println!("# {} inline-expansion start points left out: no statement of the caller falls between them and the previous expansion (--per-expansion keeps them)", skipped);
    }
    let site_ids: HashSet<usize> = evs.iter().map(|x| x.1).chain(kept.iter().map(|x| x.1))
        .chain(ordinals(m).into_iter().enumerate().filter(|(k, _)| free_k.contains(k)).map(|x| x.1)).collect();
    let mut alldep = depv.clone();
    for &(_, si) in &kept {
        for x in f.sorts[si].ops.iter().flat_map(op_syms) {
            alldep[x] = true;
        }
    }
    let fk = m.fastkeys(&(0..f.syms.len()).filter(|&i| alldep[i]).collect::<Vec<_>>());
    println!("# replay snapshots: {} (ops up to the last dependency: {}) in {:.1} s", fk.snaps.len(), fk.stop, t0.elapsed().as_secs_f64());
    // score: (sites satisfied, states, kept orders broken, other flips)
    type Flips = Vec<(usize, &'static str)>;
    let score = |edits: &[String], full: bool| -> Option<(usize, Vec<&'static str>, Flips, Flips)> {
        let nk = if full { m.keys_for(edits).ok()? } else { m.fk_keys(&fk, edits).ok()? };
        let st: Vec<&str> = evs.iter().map(|&(_, si, ia, ib)| site_state(m, si, ia, ib, &nk)).collect();
        let other = if full { m.flips(&nk, pass, None).into_iter().filter(|x| !site_ids.contains(&x.0)).collect() } else { vec![] };
        let brk = kept.iter().filter_map(|&(_, si)| m.sort_change(si, &nk).map(|h| (si, h))).collect();
        Some((st.iter().filter(|x| **x == "ok").count(), st, brk, other))
    };
    let pc = m.point_classes();
    let mut cand: Vec<(String, i64)> = vec![];
    for c in &classes {
        let cls = Cls::parse(c).unwrap_or_else(|| die(Exit(format!("KeyError: {}", py_repr(c)))));
        for p in prune_points(&pc, &pts, cls) {
            for sign in ["add", "sub"] {
                for &n in &ns {
                    cand.push((format!("{}:{}{}:{}", sign, c, p.anchor, n), n as i64));
                }
            }
        }
    }
    if !a.per_expansion {
        let mut seen = HashSet::new();
        let mut c2 = vec![];
        for (e, n) in cand {
            let e = m.expand_inline(&e);
            if seen.insert(e.clone()) {
                c2.push((e, n));
            }
        }
        cand = c2;
    }
    let keep: Vec<usize> = deps.clone();
    let nc = cand.len();
    let flags: Vec<bool> = par_map(cand.iter().map(|c| c.0.clone()).collect(), njobs(a), |e: String| {
        !e.starts_with("sub:") || m.realizable(&[e], &keep).or_die()
    });
    cand = cand.into_iter().zip(flags).filter(|x| x.1).map(|x| x.0).collect();
    let locs: Vec<usize> = (0..f.syms.len()).filter(|&i| {
        let s = &f.syms[i];
        s.user && s.cls == Cls::Frame && s.kind == 4 && s.inl.is_none() && !s.name.is_empty() && !s.name.starts_with('$')
    }).collect();
    for &v in &locs {
        for &w in &locs {
            if f.syms[w].idx < f.syms[v].idx && (depv[v] || depv[w]) {
                cand.push((format!("swap:{},{}", m.anchor_of(v), m.anchor_of(w)), 1));
            }
        }
    }
    if moves {
        for &v in &locs {
            for &w in &locs {
                if (depv[v] || depv[w]) && f.syms[w].line < f.syms[v].line && f.syms[v].phase == "reader" && f.syms[w].phase == "reader" {
                    let e = format!("move:{},{}", m.anchor_of(v), m.anchor_of(w));
                    if m.move_swaps(&e).or_die().len() > 1 {
                        cand.push((e, 1));
                    }
                }
            }
        }
    }
    let mv = |e: &str| e.starts_with("swap:") || e.starts_with("move:");
    if nc != cand.len() {
        println!("# {} sub edits dropped (they remove a symbol the code reads), {} swaps added",
                 nc as i64 - cand.iter().filter(|c| !mv(&c.0)).count() as i64, cand.iter().filter(|c| c.0.starts_with("swap:")).count());
    }
    let nj = njobs(a);
    println!("# {} single edits to try, {} worker processes", cand.len(), nj);
    let _ = std::io::stdout().flush();
    let got = par_map(cand.iter().map(|c| c.0.clone()).collect(), if cand.len() > 50 { nj } else { 1 }, |e: String| score(&[e], false));
    // (sat, -broken, -n, edits, (states, kept sorts broken))
    type Sig = (Vec<&'static str>, Vec<usize>);
    type Cand = (usize, i64, i64, Vec<String>, Sig);
    let sig = |r: &(usize, Vec<&'static str>, Flips, Flips)| -> Sig { (r.1.clone(), r.2.iter().map(|x| x.0).collect()) };
    let mut singles: Vec<Cand> = vec![];
    for ((e, n), r) in cand.iter().zip(got) {
        if let Some(r) = r {
            singles.push((r.0, -(r.2.len() as i64), -n, vec![e.clone()], sig(&r)));
        }
    }
    singles.sort_by(|x, y| (y.0, y.1, y.2).cmp(&(x.0, x.1, x.2)));
    let mut res: Vec<Cand> = singles.clone();
    let pool: Vec<Cand> = singles.iter().take(a.pool).cloned().collect();
    println!("# {} single edits ({} points, pruned per class to those that differ, x {} x add/sub x n in {}) in {:.1} s", singles.len(), pts.len(),
             classes.join("/"), ns.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(","), t0.elapsed().as_secs_f64());
    if a.depth >= 2 && !pool.is_empty() {
        let mut combos: Vec<Vec<String>> = vec![];
        let stem = |x: &str| -> String { match x.rfind(':') { Some(i) => x[..i].to_string(), None => x.to_string() } };
        for i in 0..pool.len() {
            for j in i + 1..pool.len() {
                let (ea, eb) = (&pool[i].3[0], &pool[j].3[0]);
                if !mv(ea) && stem(ea) == stem(eb) {
                    continue; // the same edit with another n (two swaps are two edits)
                }
                let c = vec![ea.clone(), eb.clone()];
                if (ea.starts_with("sub:") || eb.starts_with("sub:")) && !m.realizable(&c, &keep).or_die() {
                    continue;
                }
                combos.push(c);
            }
        }
        if a.depth >= 3 {
            let top3: Vec<&Cand> = pool.iter().take(6.max(a.pool / 3)).collect();
            for i in 0..top3.len() {
                for j in i + 1..top3.len() {
                    for k in j + 1..top3.len() {
                        let c3 = vec![top3[i].3[0].clone(), top3[j].3[0].clone(), top3[k].3[0].clone()];
                        if c3.iter().any(|x| x.starts_with("sub:")) && !m.realizable(&c3, &keep).or_die() {
                            continue;
                        }
                        combos.push(c3);
                    }
                }
            }
        }
        let got = par_map(combos.clone(), nj, |c: Vec<String>| score(&c, false).map(|r| (r.0, -(r.2.len() as i64), sig(&r))));
        for (c, r) in combos.iter().zip(got) {
            if let Some(r0) = r {
                res.push((r0.0, r0.1, -c.iter().map(|x| nsize(x)).sum::<i64>(), c.clone(), r0.2));
            }
        }
        println!("# {} combinations of the {} best singles in {:.1} s", combos.len(), pool.len(), t0.elapsed().as_secs_f64());
    }
    res.sort_by(|x, y| (y.0, y.1, -(y.3.len() as i64), y.2).cmp(&(x.0, x.1, -(x.3.len() as i64), x.2)));
    let now = evs.iter().filter(|&&(_, si, ia, ib)| site_state(m, si, ia, ib, &base) == "ok").count();
    let mut seen0 = HashSet::new();
    let mut same: IndexMap<&Sig, Vec<&Cand>> = IndexMap::new();
    let mut uniq: Vec<&Cand> = vec![];
    for r in &res {
        let mut key = r.3.clone();
        key.sort();
        if !seen0.insert(key) {
            continue;
        }
        if keeping {
            same.entry(&r.4).or_default().push(r);
        } else {
            uniq.push(r);
        }
    }
    let mut cost: HashMap<&str, i64> = HashMap::new();
    for rs in same.values_mut() {
        for e in rs.iter().flat_map(|r| r.3.iter()) {
            if !cost.contains_key(e.as_str()) {
                cost.insert(e, m.ease(e));
            }
        }
        rs.sort_by_key(|r| r.3.iter().map(|e| cost[e.as_str()]).sum::<i64>());
        uniq.push(rs[0]);
    }
    // best: (sat, -broken, -named drops, -other flips, -n, edits, states, broken, other, its fast score)
    type Best = (usize, i64, i64, i64, i64, Vec<String>, Vec<&'static str>, Flips, Flips, Sig);
    let whole = |r: &Cand| -> Option<Best> {
        let rr = score(&r.3, true)?;
        let nd = m.named_drops(&r.3).or_die().len() as i64;
        Some((rr.0, -(rr.2.len() as i64), -nd, -(rr.3.len() as i64), r.2, r.3.clone(), rr.1, rr.2, rr.3, r.4.clone()))
    };
    let mut best: Vec<Best> = vec![];
    for r in &uniq {
        if let Some(x) = whole(r) {
            best.push(x);
        }
        if best.len() >= (3 * a.top).max(30) {
            break;
        }
    }
    let full = res.iter().filter(|r| r.0 == evs.len() && r.1 == 0).count();
    let part = res.iter().filter(|r| r.0 == evs.len() && r.1 < 0).count();
    best.sort_by(|x, y| (y.0, y.1, y.2, y.3, -(y.5.len() as i64), y.4).cmp(&(x.0, x.1, x.2, x.3, -(x.5.len() as i64), x.4)));
    println!("# {} edit sets satisfy all {} sorts{}; best (sites satisfied, then {}fewest named symbols removed, fewest other flips, fewest edits):",
             full, evs.len(),
             if keeping { format!(" and break none of the kept orders ({} more satisfy them and break some)", part) } else { String::new() },
             if keeping { "fewest kept orders broken, " } else { "" });
    let show = |x: &Best| {
        let (sat, _, _, _, _, edits, st, brk, other, sg) = x;
        println!("{}/{} sites  {}{:>3} other flips  {}", sat, evs.len(),
                 if brk.is_empty() { String::new() } else { format!("{} kept BROKEN  ", brk.len()) }, other.len(), edits.join(" "));
        let mut lv: Vec<String> = edits.iter().map(|x| m.edit_level(x)).collect::<HashSet<_>>().into_iter().collect();
        lv.sort();
        if lv != ["reader"] {
            println!("    level: {}", lv.join("; "));
        }
        let sp: Vec<String> = edits.iter().filter_map(|e| m.spelling(e)).collect();
        if !sp.is_empty() {
            println!("    source: {}", sp.join("; "));
        }
        let gone: Vec<String> = m.named_drops(edits).or_die().iter().map(|&i| f.syms[i].label.clone()).collect();
        if !gone.is_empty() {
            println!("    removes: {} (each must be an unread local in the source)", gone.join(", "));
        }
        if keeping && same[sg].len() > 1 {
            let more: Vec<String> = same[sg].iter().skip(1).take(3).map(|r| r.3.iter().map(|e| {
                let n = e.matches('|').count();
                if n > 0 { format!("{}|..(x{})", e.split('|').next().unwrap(), n + 1) } else { e.clone() }
            }).collect::<Vec<_>>().join(" ")).collect();
            println!("    the same effect: {}{}", more.join(" or "),
                     if same[sg].len() > 4 { format!(" (+{} more)", same[sg].len() - 4) } else { String::new() });
        }
        if *sat < evs.len() {
            println!("    unsatisfied: {}", evs.iter().zip(st.iter()).filter(|(_, s)| **s != "ok")
                .map(|(x, s)| format!("{} ({})", sites[x.0].text, s)).collect::<Vec<_>>().join(", "));
        }
        if !brk.is_empty() {
            println!("    BREAKS (kept orders):");
            m.print_flips(brk, 8, Some(&m.keys_for(edits).or_die()));
        }
        if !other.is_empty() {
            m.print_flips(other, 3, None);
        }
    };
    for x in best.iter().take(a.top) {
        show(x);
    }
    if keeping && !best.is_empty() && best.iter().take(a.top).all(|x| x.1 != 0) {
        let clean: Vec<&&Cand> = uniq.iter().filter(|r| r.1 == 0 && r.0 > now).take(3).collect();
        if clean.is_empty() {
            println!("# no edit set tried satisfies one more site ({} of the {} hold without an edit) without breaking a kept order", now, evs.len());
        } else {
            println!("# the best that break no kept order ({} of the {} sites hold without an edit):", now, evs.len());
        }
        for r in clean {
            if let Some(x) = whole(r) {
                show(&x);
            }
        }
    }
    if let Some(n) = &a.note {
        println!("# {}", n);
    }
    let first = a.classes.as_deref().unwrap_or("frame,tmp,glob");
    if full == 0 && (a.classes.is_none() || first == "frame,tmp,glob,move") {        // (temporaries of the optimiser: many more points, so only when needed)
        println!("#\n# no edit of frame, tmp and glob keys gives them all: once more with hash, the optimiser's temporaries");
        let mut b = a.clone();
        b.classes = Some(format!("{first},hash"));
        levers_sites(m, &b);
    }
}

fn line_note(f: &Func) -> String {
    if f.line0 != 0 {
        format!("# line = offset from the function's first line (source line {}): absolute = {} + line", f.line0, f.line0)
    } else {
        "# line = offset from the function's first line (that line was not traced)".into()
    }
}

// ---------------------------------------------------------------- compare

fn pct(a: usize, b: usize) -> String {
    format!("{:.1}", 100.0 * a as f64 / b.max(1) as f64)
}

fn compare(ma: &Model, edits: &[String], mb: &Model) {
    let (fa, fb) = (ma.f, mb.f);
    let nk = if edits.is_empty() { ma.base_keys() } else { ma.keys_for(edits).or_die() };
    let (na, nb) = (stable_names(ma, false), stable_names(mb, false));
    let mut kb: HashMap<&String, i64> = HashMap::new();
    for (i, s) in fb.syms.iter().enumerate() {
        if let Some(n) = nb.get(&i) {
            kb.insert(n, s.key);
        }
    }
    let both: Vec<(&String, i64, i64, i64)> = (0..fa.syms.len()).filter_map(|i| {
        let n = na.get(&i)?;
        let t = *kb.get(n)?;
        Some((n, nk.or(i, fa.syms[i].key), t, fa.syms[i].key))
    }).collect();
    let ok = both.iter().filter(|x| x.1 == x.2).count();
    let moved: Vec<_> = both.iter().filter(|x| x.2 != x.3).collect();
    let okm = moved.iter().filter(|x| x.1 == x.2).count();
    println!("keys: {} symbols in both; predicted = traced for {} ({}%); of the {} whose key really moved, {} predicted exactly",
             both.len(), ok, pct(ok, both.len()), moved.len(), okm);
    for (n, p, t, o) in both.iter().filter(|x| x.1 != x.2).take(12) {
        println!("   {:<40} base {:>5} predicted {:>5} traced {:>5}", n, o, p, t);
    }
    let sa = sort_sig(ma, &na, Some(&nk), 2);
    let sb = sort_sig(mb, &nb, None, 2);
    let common: Vec<&SigKey> = sa.keys().filter(|k| sb.get(*k).map_or(false, |w| as_set(&sa[*k].ord) == as_set(&w.ord))).collect();
    let agree = common.iter().filter(|k| sa[**k].ord == sb[**k].ord).count();
    let base = sort_sig(ma, &na, None, 2);
    let empty: Vec<String> = vec![];
    let changed: Vec<&&SigKey> = common.iter().filter(|k| base.get(**k).map_or(&empty, |v| &v.ord) != &sb[**k].ord).collect();
    let chok = changed.iter().filter(|k| sa[***k].ord == sb[***k].ord).count();
    println!("sorts (pass 2, two or more operands, same operand set in both): {}; predicted order = traced for {} ({}%); {} really changed order, {} of them predicted",
             common.len(), agree, pct(agree, common.len()), changed.len(), chok);
    for k in common.iter().filter(|k| sa[**k].ord != sb[**k].ord).take(12) {
        println!("   line {} {} #{}: predicted 1st {}, traced 1st {}", sa[*k].line, k.opn, k.k, sa[*k].first, sb[*k].first);
    }
}

// ---------------------------------------------------------------- driver

pub fn main(a: Args) -> i32 {
    let build = c2core::Build::select(a.c2.as_deref());
    let p = Params::from_build(&build);
    let Some(from) = &a.from else { die(Exit("c2scope symkeys: needs --from FILE.json (a `symkeys.py export`)".into())) };
    let funcs = load_funcs(from);
    let sel: Vec<&Func> = funcs.iter().filter(|f| f.name.as_deref().map_or(false, |n| !n.is_empty() && c2core::func_match(&a.func, n))).collect();
    if !a.func.is_empty() && sel.is_empty() {
        die(Exit(format!("no function matching {} (compiled: {})", a.func,
                         funcs.iter().map(|f| f.name.clone().filter(|n| !n.is_empty()).unwrap_or_else(|| "?".into())).collect::<Vec<_>>().join(", "))));
    }
    if a.cmd == "compare" {
        let vs = a.vs.clone().unwrap_or_else(|| die(Exit("compare needs --vs VARIANT.json".into())));
        let fbs = load_funcs(&vs);
        let fbs: Vec<&Func> = fbs.iter().filter(|g| g.name.as_deref().map_or(false, |n| !n.is_empty() && c2core::func_match(&a.func, n))).collect();
        let und = Regex::new(r"^\?([^@]+)@.*$").unwrap();
        for f in &sel {
            let mut g: Vec<&&Func> = fbs.iter().filter(|x| x.name == f.name).collect();
            if g.is_empty() {
                let base = und.replace(f.name.as_deref().unwrap(), "$1").into_owned();
                g = fbs.iter().filter(|x| und.replace(x.name.as_deref().unwrap(), "$1") == base).collect();
                if g.len() != 1 {
                    g.clear();
                }
            }
            println!("#### {}  edits: {}{}", f.name.as_deref().unwrap(), if a.edits.is_empty() { "(none)".into() } else { a.edits.join(" ") },
                     match g.first() { Some(x) if x.name != f.name => format!("  (vs {})", x.name.as_deref().unwrap()), _ => String::new() });
            match g.first() {
                Some(x) => compare(&Model::new(f, p.clone()), &a.edits, &Model::new(x, p.clone())),
                None => println!("# {} not in {}", f.name.as_deref().unwrap(), vs),
            }
        }
        return 0;
    }
    for f in sel {
        let m = Model::new(f, p.clone());
        match a.cmd.as_str() {
            "keys" => print_keys(&m, &a),
            "whatif" if a.batch.is_some() => whatif_batch(&m, &a),
            "whatif" => print_whatif(&m, &a, &a.edits).or_die(),
            "levers" if !a.site.is_empty() || a.sites_file.is_some() => levers_sites(&m, &a),
            "levers" => {
                if a.var.is_none() {
                    die(Exit("symkeys.py: error: levers needs --var (or --site LINE:A>B for several orders at once)".into()));
                }
                levers(&m, &a)
            }
            c => die(Exit(format!("c2scope symkeys: {} is not ported (run tools/symkeys.py)", c))),
        }
    }
    let _ = std::io::stdout().flush();
    0
}
