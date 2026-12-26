//! tools/c2sched.py on a traced compile's log: parse, `--verify` (sched.md rules 5-7: heights, static priorities,
//! the selection replayed with the P6 unit / busy model or the 13.00.9044 Pentium model) and the default report.
//! The build parameters (OpSchedInfo rows, _SchmdHWT, sched_delay_cmp, sched_model, sched_ready, sched_cyc_entry)
//! come from c2sched.py in a parameter file (`--params`): the cost table is read from the c2 image there.

use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write;

pub struct Params {
    pub cost: Vec<(i64, i64, i64)>,
    pub hwt: Vec<i64>,
    pub delay_cmp: Vec<i64>,
    pub model: String,
    pub ready: Option<Vec<String>>,
    pub cyc_entry: bool,
    pub packed_flags: bool,
    pub p5_paren: i64,
    pub p5_opmax: i64,
    pub g6_model: Option<String>,
    pub g6_hwt: Option<Vec<i64>>,
}

impl Params {
    pub fn from_value(v: &Value) -> Params {
        let ints = |x: &Value| -> Vec<i64> { x.as_array().map(|a| a.iter().filter_map(|y| y.as_i64()).collect()).unwrap_or_default() };
        let g6 = v.get("g6").filter(|x| x.is_object());
        Params {
            cost: v["cost"].as_array().map(|a| a.iter().map(|r| {
                let r = ints(r);
                (r[0], r[1], r[2])
            }).collect()).unwrap_or_default(),
            hwt: ints(&v["hwt"]),
            delay_cmp: ints(&v["delay_cmp"]),
            model: v["model"].as_str().unwrap_or("").to_string(),
            ready: v["ready"].as_array().map(|a| a.iter().map(|x| x.as_str().unwrap_or("").to_string()).collect()),
            cyc_entry: v["cyc_entry"].as_bool().unwrap_or(false),
            packed_flags: v["packed_flags"].as_bool().unwrap_or(false),
            p5_paren: v["p5_paren"].as_i64().unwrap_or(0x263),
            p5_opmax: v["p5_opmax"].as_i64().unwrap_or(0x246),
            g6_model: g6.and_then(|g| g["model"].as_str()).map(|s| s.to_string()),
            g6_hwt: g6.map(|g| ints(&g["hwt"])).filter(|w| !w.is_empty()),
        }
    }

    fn region_cfg<'a>(&'a self, r: &Region) -> (&'a [i64], &'a str) {
        if r.cpu == Some(6) {
            if let Some(ref hw) = self.g6_hwt {
                return (hw.as_slice(), self.g6_model.as_deref().unwrap_or(""));
            }
        }
        (&self.hwt, &self.model)
    }

    /// c2sched.op_cost
    fn op_cost(&self, op: i64) -> (i64, i64, i64) {
        if op >= 0 && (op as usize) < self.cost.len() { self.cost[op as usize] } else { (0, 0, 0x300) }
    }
}

#[derive(Clone, Debug, Default)]
pub struct N {
    pub prio: i64,
    pub ht: i64,
    pub lex: i64,
    pub ns: i64,
    pub np: i64,
    pub fl: i64,
    pub est: i64,
    pub rdy: i64,
    pub lat: i64,
    pub unit: i64,
    pub op: i64,
    pub x: Option<Vec<i64>>,
}

pub enum Ev {
    Add(i64),
    Sel(i64),
    Iss(i64, Vec<i64>),
}

#[derive(Default)]
pub struct Region {
    pub keys: Vec<i64>,
    pub nodes: HashMap<i64, N>,
    pub issue: Vec<(i64, Vec<i64>)>,
    pub events: Vec<Ev>,
    pub edges: Vec<(i64, i64, i64, i64, i64, i64)>,
    pub cpu: Option<i64>,
    /// the edges carry SchmdDepIsBreakable's break kinds (hook 6)
    pub marked: bool,
}

pub struct Func {
    pub name: String,
    pub pre: Vec<String>,
    pub regions: Vec<Region>,
}

pub struct Fail(pub String);

/// c2trace._split_py
pub fn split(s: &str) -> Vec<String> {
    let mut out = vec![];
    let mut cur = String::new();
    let (mut lvl, mut q) = (0i32, false);
    let t = format!("{} ", s.trim());
    for ch in t.chars() {
        if ch == '"' {
            q = !q;
        } else if ch == '[' && !q {
            lvl += 1;
        } else if ch == ']' && !q {
            lvl -= 1;
        }
        if ch == ' ' && lvl == 0 && !q {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    out
}

/// Python int(x, 16)
pub fn hex(x: &str) -> Result<i64, Fail> {
    let s = x.trim();
    let (neg, b) = match s.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, s.strip_prefix('+').unwrap_or(s)),
    };
    let b = b.strip_prefix("0x").or_else(|| b.strip_prefix("0X")).unwrap_or(b);
    let b = b.replace('_', "");
    let v = i64::from_str_radix(&b, 16).map_err(|_| Fail(format!("ValueError: invalid literal for int() with base 16: {:?}", x)))?;
    Ok(if neg { -v } else { v })
}

fn hq(x: &str) -> Result<i64, Fail> {
    if x == "?" { Ok(0) } else { hex(x) }
}

/// c2sched.parse
pub fn parse(log: &str, funcpat: &str, p: &Params) -> Result<Vec<Func>, Fail> {
    let mut funcs: Vec<Func> = vec![];
    let mut cur: Option<usize> = None;
    let mut il_pre = false; // the T lines go to the current function's pre-schedule IL
    let mut region_on = false;
    let mut pend_edges: Option<Vec<(i64, i64, i64, i64, i64, i64)>> = None;
    let mut pend_marks: Option<HashMap<(i64, i64), i64>> = None;
    let mut sel_cyc: Option<i64> = None;
    // the region pointer: (function, region index) of the last region started (it outlives its function, as in Python)
    let mut rptr: Option<(usize, usize)> = None;
    for ln in log.lines() {
        let ln = ln.strip_suffix('\r').unwrap_or(ln);
        if let Some(rest) = ln.strip_prefix("T ") {
            if il_pre {
                if let Some(c) = cur {
                    funcs[c].pre.push(rest.to_string());
                }
            }
            continue;
        }
        let bar = match ln.find('|') {
            Some(k) if !ln.starts_with('#') => k,
            _ => continue,
        };
        let (head, rest) = (&ln[..bar], &ln[bar + 1..]);
        let f: Vec<&str> = head.split_whitespace().collect();
        if f.len() < 4 {
            return Err(Fail("IndexError: list index out of range".into()));
        }
        let ev = f[0];
        let hk: i64 = f[3].parse().map_err(|_| Fail(format!("ValueError: {:?}", f[3])))?;
        let v = split(rest);
        il_pre = false;
        let v0 = || v.first().cloned().unwrap_or_default();
        if hk == 0 && ev == "E" {
            let name = v0().trim_matches('"').to_string();
            if c2core::func_match(funcpat, &name) {
                funcs.push(Func { name, pre: vec![], regions: vec![] });
                cur = Some(funcs.len() - 1);
                il_pre = true;
            } else {
                cur = None;
            }
        } else if hk == 4 && ev == "E" {
            cur = None;
        } else if cur.is_none() {
            continue;
        } else if hk == 5 {
            let mut x = [0i64; 5];
            for k in 0..5 {
                x[k] = hq(v.get(k).ok_or_else(|| Fail("ValueError: not enough values to unpack".into()))?)?;
            }
            let (a, b, lat, typ, plat) = (x[0], x[1], x[2], x[3], x[4]);
            pend_edges.get_or_insert_with(Vec::new).push((a, b, lat & 0xffff, typ, plat & 0xff, lat >> 16 & 0xff));
        } else if hk == 6 {
            let mut x = [0i64; 3];
            for k in 0..3 {
                x[k] = hq(v.get(k).ok_or_else(|| Fail("ValueError: not enough values to unpack".into()))?)?;
            }
            let m = pend_marks.get_or_insert_with(HashMap::new).entry((x[0], x[1])).or_insert(0);
            if *m == 0 {
                *m = x[2] >> 16 & 0xff;
            }
        } else if hk == 1 {
            let mut edges = pend_edges.take().unwrap_or_default();
            let mut marked = false;
            if let Some(m) = pend_marks.take() {
                if !m.is_empty() {
                    marked = true;
                    edges = edges.into_iter().map(|(a, b, lat, typ, plat, eb)| (a, b, lat, typ, plat, *m.get(&(a, b)).unwrap_or(&eb))).collect();
                }
            }
            let cpu = match v.get(1) {
                Some(s) if s != "?" => Some(hex(s)?),
                _ => None,
            };
            let c = cur.unwrap();
            funcs[c].regions.push(Region { edges, cpu, marked, ..Default::default() });
            rptr = Some((c, funcs[c].regions.len() - 1));
            region_on = true;
        } else if hk == 2 && region_on && p.ready.is_some() {
            let names = p.ready.as_ref().unwrap();
            let mut d: HashMap<&str, i64> = HashMap::new();
            for (k, x) in names.iter().zip(v.iter()) {
                d.insert(k.as_str(), hq(x)?);
            }
            let g = |k: &str| *d.get(k).unwrap_or(&0);
            let t = g("t");
            let n = N {
                prio: g("prio"), ht: g("ht") & 0xffff, lex: g("lex") & 0xffff, ns: g("ns") & 0xffff, np: g("np") & 0xffff,
                fl: g("fl") & 0xff, est: g("est"), rdy: sel_cyc.unwrap_or(g("cyc")), lat: g("lat") & 0xff,
                unit: g("unit"), op: g("op"), x: None,
            };
            let (fi, ri) = rptr.unwrap();
            let r = &mut funcs[fi].regions[ri];
            if r.nodes.insert(t, n).is_none() {
                r.keys.push(t);
            }
            r.events.push(Ev::Add(t));
        } else if hk == 2 && region_on {
            let mut x = [0i64; 9];
            for k in 0..9 {
                x[k] = hq(v.get(k).ok_or_else(|| Fail("ValueError: not enough values to unpack".into()))?)?;
            }
            let (t, prio, hl, pn, fl, est, cyc, lu, op) = (x[0], x[1], x[2], x[3], x[4], x[5], x[6], x[7], x[8]);
            let fl_v = if p.packed_flags { (fl >> 6) & 0xf | (fl >> 11 & 1) << 5 } else { fl & 0xff };
            let unit_v = if p.packed_flags { (lu >> 8) & 7 } else { lu >> 16 };
            let mut n = N { prio, ht: hl & 0xffff, lex: hl >> 16, ns: pn >> 16, np: pn & 0xffff, fl: fl_v, est, rdy: cyc,
                            lat: lu & 0xff, unit: unit_v, op, x: None };
            if v.len() >= 12 {
                n.x = Some(v[9..12].iter().map(|y| hq(y)).collect::<Result<Vec<_>, _>>()?);
            }
            let (fi, ri) = rptr.unwrap();
            let r = &mut funcs[fi].regions[ri];
            if r.nodes.insert(t, n).is_none() {
                r.keys.push(t);
            }
            r.events.push(Ev::Add(t));
        } else if hk == 3 && ev == "E" && region_on {
            let c = hex(&v0())?;
            let (fi, ri) = rptr.unwrap();
            funcs[fi].regions[ri].events.push(Ev::Sel(c));
            if p.cyc_entry {
                sel_cyc = Some(c);
            }
        } else if hk == 3 && ev == "X" && region_on {
            let n = hex(&v0())? as usize;
            let (cyc, tl): (i64, Vec<String>) = if p.cyc_entry {
                (sel_cyc.unwrap_or(0), v.iter().skip(1).take(n).cloned().collect())
            } else {
                (hex(v.get(1).ok_or_else(|| Fail("IndexError".into()))?)?, v.iter().skip(2).take(n).cloned().collect())
            };
            let ts = tl.iter().map(|y| hex(y)).collect::<Result<Vec<_>, _>>()?;
            let (fi, ri) = rptr.unwrap();
            let r = &mut funcs[fi].regions[ri];
            r.issue.push((cyc, ts.clone()));
            r.events.push(Ev::Iss(cyc, ts));
        }
    }
    Ok(funcs)
}

/// c2sched.instr_text
fn instr_text(pre: &[String]) -> HashMap<i64, String> {
    let mut out = HashMap::new();
    for l in pre {
        if l.starts_with("I ") {
            let p: Vec<&str> = l.splitn(2, char::is_whitespace).collect();
            // l.split(None, 2): "I", id, rest
            let rest = p.get(1).map(|s| s.trim_start()).unwrap_or("");
            let mut it = rest.splitn(2, char::is_whitespace);
            let id = it.next().unwrap_or("");
            let txt = it.next().map(|s| s.trim_start()).unwrap_or("");
            if let Ok(i) = hex(id) {
                out.insert(i, txt.to_string());
            }
        }
    }
    out
}

fn flags(fl: i64) -> String {
    let s: String = [(2, 'L'), (3, 'S'), (0, 'C'), (1, 'B')].iter().filter(|(b, _)| fl >> b & 1 == 1).map(|(_, c)| *c).collect();
    if s.is_empty() { "-".into() } else { s }
}

/// c2sched.short
fn short(text: &str) -> String {
    let (op, ops) = match text.find('|') {
        Some(k) => (&text[..k], &text[k + 1..]),
        None => (text, ""),
    };
    format!("{:<7} {}", op.split_whitespace().next().unwrap_or(""), ops.trim())
}

fn pyhex(x: i64) -> String {
    if x < 0 { format!("-{:x}", -x) } else { format!("{:x}", x) }
}

fn sh(x: i64, n: i64) -> i64 {
    if n >= 0 { x << n } else { x >> -n }
}

fn keyf(n: &HashMap<i64, N>, t: i64) -> (i64, i64) {
    (-n[&t].prio, n[&t].lex)
}

fn argmin(n: &HashMap<i64, N>, c: &[i64]) -> Option<i64> {
    let mut best: Option<i64> = None;
    for &t in c {
        if best.map(|b| keyf(n, t) < keyf(n, b)).unwrap_or(true) {
            best = Some(t);
        }
    }
    best
}

fn node<'a>(n: &'a HashMap<i64, N>, t: i64) -> Result<&'a N, Fail> {
    n.get(&t).ok_or_else(|| Fail(format!("KeyError: {}", t)))
}

/// c2sched.verify -> its text
pub fn verify(funcs: &[Func], verbose: bool, p: &Params, out: &mut String) -> Result<(), Fail> {
    let (mut np_, mut nbad_p, mut nsel, mut nbad_sel, mut nbad_noest) = (0, 0, 0, 0, 0);
    let mut snap: Vec<i64> = vec![];
    for f in funcs {
        let txt = instr_text(&f.pre);
        let tx = |t: i64| short(txt.get(&t).map(|s| s.as_str()).unwrap_or("?"));
        for (k, r) in f.regions.iter().enumerate() {
            let w = p.region_cfg(r).0;
            let nn = &r.nodes;
            let nsucc = Dag::new(r).nsucc;
            for &t in &r.keys {
                if t == 0 {
                    continue;
                }
                let n = &nn[&t];
                let fl = n.fl;
                let want = sh(fl >> 1 & 1, w[0]) + sh(n.ht, w[1]) + sh(*nsucc.get(&t).unwrap_or(&n.ns), w[2]) + sh(fl & 1, w[3]) + sh(fl >> 2 & 1, w[5]);
                np_ += 1;
                if n.prio != want && n.prio != want + (1i64 << w[6]) {
                    nbad_p += 1;
                    if verbose {
                        let _ = writeln!(out, "PRIO {} r{} lex {}: {} want {}  {}", f.name, k, n.lex, pyhex(n.prio), pyhex(want), tx(t));
                    }
                }
            }
            let mut ready: Vec<i64> = vec![];
            let mut issued: HashSet<i64> = HashSet::new();
            let mut cyc: Option<i64> = None;
            for e in &r.events {
                match e {
                    Ev::Add(t) => ready.push(*t),
                    Ev::Sel(c) => {
                        cyc = Some(*c);
                        snap = ready.iter().cloned().filter(|t| !issued.contains(t)).collect();
                    }
                    Ev::Iss(_, ts0) => {
                        let ts: Vec<i64> = ts0.iter().cloned().filter(|&t| t != 0).collect();
                        if !ts.is_empty() && cyc.is_some() {
                            let c = cyc.unwrap();
                            let mut cand = vec![];
                            for &t in &snap {
                                if t != 0 && node(nn, t)?.est <= c {
                                    cand.push(t);
                                }
                            }
                            nsel += 1;
                            if let Some(b) = argmin(nn, &cand) {
                                if b != ts[0] {
                                    nbad_sel += 1;
                                    if verbose {
                                        let i = node(nn, ts[0])?;
                                        let _ = writeln!(out, "SEL  {} r{} cyc {}: issued lex {} (prio {}), rule says lex {} (prio {})", f.name, k, c,
                                                         i.lex, pyhex(i.prio), nn[&b].lex, pyhex(nn[&b].prio));
                                    }
                                }
                            }
                            let c2: Vec<i64> = snap.iter().cloned().filter(|&t| t != 0).collect();
                            if let Some(b) = argmin(nn, &c2) {
                                if b != ts[0] {
                                    nbad_noest += 1;
                                }
                            }
                        }
                        issued.extend(ts0.iter().cloned());
                    }
                }
            }
        }
    }
    let (mut nh, mut nbad_h) = (0, 0);
    let mut lat_by_type: BTreeMap<(String, String), i64> = BTreeMap::new();
    for f in funcs {
        let txt = instr_text(&f.pre);
        for (k, r) in f.regions.iter().enumerate() {
            let nn = &r.nodes;
            let mut succ: HashMap<i64, Vec<(i64, i64)>> = HashMap::new();
            for &(a, b, lat, typ, plat, _eb) in &r.edges {
                succ.entry(a).or_default().push((b, lat));
                let kind = if lat == 0 { "0".to_string() } else if lat == plat { "=prod".to_string() } else { format!("prod{:+}", lat - plat) };
                *lat_by_type.entry((format!("type {:x}", typ), kind)).or_insert(0) += 1;
            }
            for &t in &r.keys {
                if t == 0 || !succ.contains_key(&t) {
                    continue;
                }
                let n = &nn[&t];
                let want = 1 + succ[&t].iter().map(|&(b, lat)| nn.get(&b).map(|x| x.ht).unwrap_or(0) + lat).max().unwrap();
                nh += 1;
                if want != n.ht {
                    nbad_h += 1;
                    if verbose {
                        let _ = writeln!(out, "HT   {} r{} lex {}: ht {} want {}  {}", f.name, k, n.lex, n.ht, want,
                                         short(txt.get(&t).map(|s| s.as_str()).unwrap_or("?")));
                    }
                }
            }
        }
    }
    let _ = writeln!(out, "rule 5 (height = 1 + max(succ height + edge latency)): {} of {} nodes match", nh - nbad_h, nh);
    let _ = writeln!(out, "edge latency by dep type (0 / = producer latency / other):");
    let tys: std::collections::BTreeSet<&String> = lat_by_type.keys().map(|(a, _)| a).collect();
    for ty in tys {
        let row: Vec<String> = lat_by_type.iter().filter(|((a, _), _)| a == ty).map(|((_, b), c)| format!("{}:{}", b, c)).collect();
        let _ = writeln!(out, "   {:<12} {}", ty, row.join("  "));
    }
    let _ = writeln!(out, "rule 6 (static priority): {} of {} nodes match", np_ - nbad_p, np_);
    let mut sim = String::new();
    let (mut a, mut b, mut ends, mut nends) = (0i64, 0i64, 0i64, 0i64);
    for f in funcs {
        for (k, r) in f.regions.iter().enumerate() {
            let (ra, rb) = if p.region_cfg(r).1 == "p5" {
                simulate_region_p5(&f.name, k, r, verbose, p, &mut sim)?
            } else {
                let x = simulate_region_p6(&f.name, k, r, verbose, p, &mut sim)?;
                ends += x[2];
                nends += x[3];
                (x[0], x[1])
            };
            a += ra;
            b += rb;
        }
    }
    out.push_str(&sim);
    let _ = writeln!(out, "rule 7 with the unit/busy model (simulate): {} of {} picks match", a, b);
    if nends > 0 {
        let _ = writeln!(out, "        (cycles that end where the model has nothing left to issue: {} of {})", ends, nends);
    }
    let _ = writeln!(out, "rule 7, simplified (pick max (prio, -lex) among ready with est <= cycle): {} of {} picks match", nsel - nbad_sel, nsel);
    let _ = writeln!(out, "        (ignoring est, i.e. latency: {} of {})", nsel - nbad_noest, nsel);
    Ok(())
}

fn p5_pairable(p: &Params, f: &N, s: &N) -> Result<bool, Fail> {
    let fx = f.x.as_ref().ok_or_else(|| Fail("KeyError: 'x'".into()))?;
    if (fx[0] >> 16) & 0xf000 == 0x4000 {
        return Ok(p.op_cost(f.op).2 == 0x102 && s.op == 0x5f);
    }
    let (a, b) = (p.op_cost(f.op).2, p.op_cost(s.op).2);
    Ok((a == 0 || a == 0x100) && (b == 0 || b == 0x200))
}

fn sorted_ready(nn: &HashMap<i64, N>, ready: &[i64]) -> Vec<i64> {
    let mut v = ready.to_vec();
    v.sort_by_key(|&x| keyf(nn, x));
    v
}

/// c2sched.simulate_p5 -> (matches, picks)
fn simulate_region_p5(fname: &str, k: usize, r: &Region, verbose: bool, p: &Params, out: &mut String) -> Result<(i64, i64), Fail> {
    let (mut n, mut bad) = (0i64, 0i64);
    let bidx = |u: i64| -> Result<usize, Fail> { if (0..4).contains(&u) { Ok(u as usize) } else { Err(Fail("IndexError: list index out of range".into())) } };
    {
        {
            let nn = &r.nodes;
            let mut preds: HashMap<i64, Vec<(i64, i64)>> = HashMap::new();
            for &(a, b, _lat, _typ, _plat, eb) in &r.edges {
                preds.entry(b).or_default().push((a, eb & 0x1f));
            }
            let mut busy = [0i64; 4];
            let mut fdiv = 0i64;
            // ready is a set in Python: its iteration order only feeds sorted() (a total order but for equal keys,
            // which a Python set orders by hash): kept as an insertion-ordered list here
            let mut ready: Vec<i64> = vec![];
            let mut added: HashSet<i64> = HashSet::new();
            let mut pending: Vec<i64> = vec![];
            let mut last: Option<i64> = None;
            let mut lastc: Option<i64> = None;
            let mut snap: Vec<i64> = vec![];
            let mut cyc = 0i64;
            let add_all = |ready: &mut Vec<i64>, xs: &[i64]| {
                for &x in xs {
                    if !ready.contains(&x) {
                        ready.push(x);
                    }
                }
            };
            for e in &r.events {
                match e {
                    Ev::Add(t) => {
                        if added.insert(*t) {
                            pending.push(*t);
                        }
                    }
                    Ev::Sel(c) => {
                        add_all(&mut ready, &pending);
                        pending.clear();
                        if let Some(lc) = lastc {
                            for _ in lc..*c {
                                for b in busy.iter_mut() {
                                    *b -= 1;
                                }
                                fdiv -= 1;
                            }
                        }
                        cyc = *c;
                        lastc = Some(*c);
                        snap = sorted_ready(nn, &ready);
                    }
                    Ev::Iss(_, ts0) => {
                        let ts: Vec<i64> = ts0.iter().cloned().filter(|&x| x != 0).collect();
                        let t1 = ts.get(1).cloned();
                        let (mut after0, mut after1) = (vec![], vec![]);
                        for &x in &pending {
                            let late = preds.get(&x).map(|v| v.iter().any(|&(pp, ty)| Some(pp) == t1 && ty == 0)).unwrap_or(false);
                            if late { after1.push(x) } else { after0.push(x) }
                        }
                        pending.clear();
                        let mut first: Option<i64> = None;
                        let mut units: Vec<(i64, i64)> = vec![];
                        for (j, &t) in ts.iter().enumerate() {
                            let pool = if j == 0 { snap.clone() } else { sorted_ready(nn, &ready) };
                            let unit = |x: i64, busy: &[i64; 4], first: Option<i64>| -> Result<Option<i64>, Fail> {
                                let xn = node(nn, x)?;
                                if xn.op == 0x46 && fdiv > 0 {
                                    return Ok(None);
                                }
                                let u = xn.unit & 0xffff;
                                if u >= 4 {
                                    return Ok(if busy.iter().all(|&b| b < 1) { Some(0) } else { None });
                                }
                                if j == 0 {
                                    return Ok(if busy[bidx(u)?] < 1 && busy[bidx(u + 1)?] < 1 { Some(u) } else { None });
                                }
                                let fnode = node(nn, first.ok_or_else(|| Fail("KeyError: None".into()))?)?;
                                Ok(if p5_pairable(p, fnode, xn)? { Some(u + 1) } else { None })
                            };
                            let agi = |x: i64| -> Result<bool, Fail> {
                                if let Some(v) = preds.get(&x) {
                                    for &(pp, ty) in v {
                                        if ty >= 0x10 && ready.contains(&pp) && node(nn, pp)?.est <= cyc + 1 {
                                            return Ok(true);
                                        }
                                    }
                                }
                                Ok(false)
                            };
                            let badfp = |x: i64, busy: &[i64; 4]| -> Result<bool, Fail> {
                                let l = match last {
                                    None => return Ok(false),
                                    Some(l) => node(nn, l)?,
                                };
                                let lx = l.x.as_ref();
                                if !(l.op == 0x5f || (l.op == p.p5_paren && lx.ok_or_else(|| Fail("KeyError: 'x'".into()))?[2] == 0x5f)) {
                                    return Ok(false);
                                }
                                let x0 = node(nn, x)?.x.as_ref().ok_or_else(|| Fail("KeyError: 'x'".into()))?[0];
                                let s = x0 >> 28;
                                if (if (0..63).contains(&s) { 1i64 << s } else { 0 }) & 0xe == 0 {
                                    return Ok(false);
                                }
                                if busy[2] > 1 {
                                    return Ok(false);
                                }
                                for &y in &pool {
                                    if y == 0 {
                                        continue;
                                    }
                                    let yn = node(nn, y)?;
                                    if (yn.x.as_ref().ok_or_else(|| Fail("KeyError: 'x'".into()))?[0] >> 16) & 0xf000 == 0x4000 && yn.est <= cyc + 1 {
                                        return Ok(true);
                                    }
                                }
                                Ok(false)
                            };
                            let mut best: Option<i64> = None;
                            for &x in &pool {
                                if x == 0 {
                                    break;
                                }
                                let u = match unit(x, &busy, first)? {
                                    Some(u) => u,
                                    None => continue,
                                };
                                if agi(x)? || badfp(x, &busy)? || node(nn, x)?.est > cyc + busy[bidx(u)?].max(0) {
                                    continue;
                                }
                                best = Some(x);
                                break;
                            }
                            n += 1;
                            if best != Some(t) {
                                bad += 1;
                                if verbose {
                                    let tn = node(nn, t)?;
                                    let says = match best {
                                        Some(b) => format!("lex {} (prio {})", nn[&b].lex, pyhex(nn[&b].prio)),
                                        None => "nothing".into(),
                                    };
                                    let _ = writeln!(out, "SIM  {} r{} cyc {} slot {}: issued lex {} (prio {}), model says {}", fname, k, cyc, j,
                                                     tn.lex, pyhex(tn.prio), says);
                                }
                            }
                            let u = unit(t, &busy, first)?.unwrap_or(if j == 0 { 0 } else { 1 });
                            ready.retain(|&y| y != t);
                            units.push((t, u));
                            if j == 0 {
                                first = Some(t);
                                add_all(&mut ready, &after0);
                            }
                        }
                        add_all(&mut ready, &after1);
                        for &(t, u) in &units {
                            let op = node(nn, t)?.op;
                            if 0 < op && op < p.p5_opmax {
                                let ui = bidx(u)?;
                                busy[ui] = busy[ui].max(0) + p.op_cost(op).1;
                                if op == 0x46 {
                                    fdiv = 2;
                                }
                            }
                            last = Some(t);
                        }
                    }
                }
            }
        }
    }
    Ok((n - bad, n))
}

const ISSUE_RATE: usize = 3;
pub const CONTROL: i64 = 0x20;
pub const K_CONTROL: i64 = 0x80000;

/// One DAG edge: from, to, latency, kind bits, break kind; `on` until it is broken.
#[derive(Clone)]
struct Edge {
    a: i64,
    b: i64,
    lat: i64,
    kind: i64,
    mark: i64,
    on: bool,
}

/// c2sched.dag_state: the DAG after SchComputeStaticPriority (SchmdDepIsBreakable's edits made)
struct Dag {
    edges: Vec<Edge>,
    succs: HashMap<i64, Vec<usize>>,
    preds: HashMap<i64, Vec<usize>>,
    nsucc: HashMap<i64, i64>,
    order: Vec<i64>,
}

impl Dag {
    fn edge(&mut self, a: i64, b: i64, lat: i64, kind: i64, mark: i64) {
        self.edges.push(Edge { a, b, lat, kind, mark, on: true });
        let k = self.edges.len() - 1;
        self.succs.entry(a).or_default().push(k);
        self.preds.entry(b).or_default().push(k);
    }

    fn succs_of(&self, t: i64) -> Vec<usize> {
        self.succs.get(&t).map(|v| v.iter().cloned().filter(|&k| self.edges[k].on).collect()).unwrap_or_default()
    }

    fn preds_of(&self, t: i64) -> Vec<usize> {
        self.preds.get(&t).map(|v| v.iter().cloned().filter(|&k| self.edges[k].on).collect()).unwrap_or_default()
    }

    fn update(&mut self, a: i64, b: i64, kind: i64) {
        match self.preds_of(b).into_iter().find(|&k| self.edges[k].a == a) {
            Some(k) => self.edges[k].kind |= kind,
            None => self.edge(a, b, 0, kind, 0),
        }
    }

    fn new(r: &Region) -> Dag {
        let nn = &r.nodes;
        let mut icyc: HashMap<i64, (usize, usize)> = HashMap::new();
        if !r.marked {
            for (k, (_, ts)) in r.issue.iter().enumerate() {
                for (j, &t) in ts.iter().enumerate() {
                    icyc.insert(t, (k, j));
                }
            }
        }
        let mut order: Vec<i64> = r.keys.iter().cloned().filter(|&t| t != 0).collect();
        order.sort_by_key(|t| nn[t].lex);
        let mut d = Dag { edges: vec![], succs: HashMap::new(), preds: HashMap::new(), nsucc: HashMap::new(), order };
        for &(a, b, lat, typ, _, eb) in &r.edges {
            if a != 0 && nn.contains_key(&a) && (b == 0 || nn.contains_key(&b)) {
                let ic = |t: i64| *icyc.get(&t).unwrap_or(&(0, 0));
                let m = if r.marked { eb & 0x1f } else { (b != 0 && ic(b) < ic(a)) as i64 };
                d.edge(a, b, lat, typ, m);
            }
        }
        for i in 0..d.order.len() {
            let t = d.order[i];
            for k in d.succs_of(t) {
                let e = d.edges[k].clone();
                if e.mark == 0 || e.kind & 1 == 0 || e.mark >= 0x10 {
                    continue;
                }
                if e.kind & 6 != 0 {
                    d.edge(t, e.b, (e.kind & 4 != 0) as i64, e.kind & !1, 0);
                    d.edges[k].kind = 1;
                    continue;
                }
                for q in d.preds_of(t) {
                    let (qa, qk) = (d.edges[q].a, d.edges[q].kind);
                    if qk & 1 != 0 {
                        if !d.preds_of(e.b).iter().any(|&x| d.edges[x].a == qa) {
                            d.edge(qa, e.b, e.lat, 1, 0);
                        } else if qk & K_CONTROL != 0 {
                            d.update(qa, e.b, K_CONTROL);
                        }
                    } else if qk & K_CONTROL != 0 {
                        d.update(qa, e.b, K_CONTROL);
                    }
                }
            }
            if d.preds_of(t).iter().all(|&k| d.edges[k].mark != 0) {
                let cp = d.order[..i].iter().rev().cloned().find(|x| nn[x].fl & CONTROL != 0).unwrap_or(0);
                if cp != 0 {
                    d.update(cp, t, K_CONTROL);
                }
            }
            let ns = d.succs_of(t).len() as i64;
            d.nsucc.insert(t, ns);
        }
        d
    }
}

/// c2sched.P6: SchSchedGraph / SchSelectInstrs / SchmdBreakDep as a state machine over the DAG alone
struct P6<'a> {
    nn: &'a HashMap<i64, N>,
    p: &'a Params,
    d: Dag,
    np: HashMap<i64, i64>,
    nc: HashMap<i64, i64>,
    est: HashMap<i64, i64>,
    ready: Vec<i64>,
    issued: HashSet<i64>,
    busy: [i64; 4],
    cyc: i64,
    used: Vec<i64>,
    costs: Vec<(i64, i64)>,
}

impl<'a> P6<'a> {
    fn new(r: &'a Region, p: &'a Params, d: Dag) -> P6<'a> {
        let (mut np, mut nc) = (HashMap::new(), HashMap::new());
        for &t in d.order.iter().chain(std::iter::once(&0)) {
            let es = d.preds_of(t);
            np.insert(t, es.len() as i64);
            nc.insert(t, es.iter().filter(|&&k| d.edges[k].mark != 0).count() as i64);
        }
        let ready = d.order.iter().cloned().filter(|t| np[t] == nc[t]).collect();
        P6 { nn: &r.nodes, p, d, np, nc, est: HashMap::new(), ready, issued: HashSet::new(), busy: [0; 4], cyc: 0, used: vec![], costs: vec![] }
    }

    /// SchmdShouldDelayCmp (cl 15.00)
    fn delayed(&self, x: i64) -> bool {
        let dly = &self.p.delay_cmp;
        let xn = &self.nn[&x];
        if dly.is_empty() || !(xn.op == dly[0] || xn.op == dly[1]) {
            return false;
        }
        let out = self.d.succs_of(x);
        if out.len() != 1 {
            return false;
        }
        let j = self.d.edges[out[0]].b;
        let jn = match self.nn.get(&j) {
            Some(jn) if j != 0 && jn.op == dly[2] => jn,
            _ => return false,
        };
        if let (Some(xx), Some(jx)) = (&xn.x, &jn.x) {
            if !xx.is_empty() && !jx.is_empty() {
                if !(xx[1] & 0xff == 1 || xx[2] & 0xff == 1) {
                    return false;
                }
                if xn.op == dly[0] && ![1, 2, 7, 8, 9, 10].contains(&(jx[0] >> 16 & 0x1f)) {
                    return false;
                }
            }
        }
        self.np[&j] != 1
    }

    fn unit(&self, x: i64) -> Option<i64> {
        let u = self.nn[&x].unit & 0xff;
        if u >= 4 {
            return if self.busy.iter().all(|&b| b < 3) { Some(0) } else { None };
        }
        if !self.used.contains(&u) && self.busy[u as usize] < 3 { Some(u) } else { None }
    }

    fn pick(&self) -> Option<i64> {
        if self.costs.len() >= ISSUE_RATE {
            return None;
        }
        let mut l = self.ready.clone();
        l.sort_by_key(|x| (-self.nn[x].prio, self.nn[x].lex));
        l.into_iter().find(|&x| match self.unit(x) {
            Some(u) => *self.est.get(&x).unwrap_or(&0) <= self.cyc + self.busy[u as usize].max(0) && !self.delayed(x),
            None => false,
        })
    }

    fn issue(&mut self, t: i64) {
        let u = self.unit(t).unwrap_or(0);
        let at = self.cyc + self.busy[u as usize].max(0);
        self.used.push(u);
        self.costs.push((u, self.p.op_cost(self.nn[&t].op).1));
        self.issued.insert(t);
        self.ready.retain(|&x| x != t);
        for k in self.d.preds_of(t) {
            let a = self.d.edges[k].a;
            if self.issued.contains(&a) {
                continue;
            }
            self.d.edges[k].on = false;
            if self.d.succs_of(a).is_empty() {
                let lex = self.nn[&a].lex;
                let cp = self.d.order.iter().cloned().find(|x| self.nn[x].lex > lex && self.nn[x].fl & CONTROL != 0).unwrap_or(0);
                self.d.edge(a, cp, 0, K_CONTROL, 0);
                *self.np.get_mut(&cp).unwrap() += 1;
            }
        }
        for k in self.d.succs_of(t) {
            let (b, lat, mark) = (self.d.edges[k].b, self.d.edges[k].lat, self.d.edges[k].mark);
            let e = self.est.entry(b).or_insert(0);
            *e = (*e).max(at + lat);
            let (np, nc) = (self.np[&b], self.nc[&b]);
            let nc2 = nc - (mark != 0) as i64;
            self.nc.insert(b, nc2);
            self.np.insert(b, np - 1);
            if np != nc && np - 1 == nc2 && b != 0 {
                self.ready.push(b);
            }
        }
    }

    fn next_cycle(&mut self) {
        for &(u, c) in &self.costs {
            self.busy[u as usize] = self.busy[u as usize].max(0) + c;
        }
        for b in self.busy.iter_mut() {
            *b -= 1;
        }
        self.cyc += 1;
        self.used.clear();
        self.costs.clear();
    }
}

/// schedwant.Region.replay's P6 part: `r` is the region with a perturbed (connected) edge list and the break kinds as marks;
/// `static_prio(node, successors at the priority computation)` gives each priority. -> the issue order
pub fn replay_p6(r: &mut Region, p: &Params, static_prio: &dyn Fn(i64, i64) -> i64) -> Vec<i64> {
    let d = Dag::new(r);
    for (t, n) in r.nodes.iter_mut() {
        n.prio = static_prio(*t, d.nsucc.get(t).cloned().unwrap_or(0));
    }
    let k = r.nodes.len();
    let mut m = P6::new(r, p, d);
    let mut out = vec![];
    while out.len() < k && m.cyc < 100000 {
        match m.pick() {
            Some(t) => {
                m.issue(t);
                out.push(t);
            }
            None => m.next_cycle(),
        }
    }
    out
}

/// The successor counts when the priorities are computed (c2sched.dag_state's third part)
pub fn nsucc(r: &Region) -> HashMap<i64, i64> {
    Dag::new(r).nsucc
}

/// c2sched._simulate_region_p6 -> (matches, picks, cycles that end as modelled, cycles)
fn simulate_region_p6(fname: &str, k: usize, r: &Region, verbose: bool, p: &Params, out: &mut String) -> Result<[i64; 4], Fail> {
    let (mut n, mut bad, mut nend, mut badend) = (0i64, 0i64, 0i64, 0i64);
    let nn = &r.nodes;
    let mut m = P6::new(r, p, Dag::new(r));
    let says = |best: Option<i64>| match best {
        Some(b) => format!("lex {} (prio {})", nn[&b].lex, pyhex(nn[&b].prio)),
        None => "nothing".into(),
    };
    for (cyc, ts) in &r.issue {
        while m.cyc < *cyc {
            m.next_cycle();
        }
        let slots: Vec<i64> = ts.iter().cloned().filter(|&x| x != 0).collect();
        for &t in &slots {
            let best = m.pick();
            n += 1;
            let tn = node(nn, t)?;
            if best != Some(t) {
                bad += 1;
                if verbose {
                    let _ = writeln!(out, "SIM  {} r{} cyc {}: issued lex {} (prio {}), model says {}", fname, k, m.cyc, tn.lex, pyhex(tn.prio), says(best));
                }
            }
            m.issue(t);
        }
        if slots.len() < ISSUE_RATE {
            nend += 1;
            let best = m.pick();
            if best.is_some() {
                badend += 1;
                if verbose {
                    let _ = writeln!(out, "SIM  {} r{} cyc {}: ends after {} issue(s), model says {}", fname, k, m.cyc, slots.len(), says(best));
                }
            }
        }
    }
    Ok([n - bad, n, nend - badend, nend])
}

/// c2sched.report
pub fn report(funcs: &[Func], show_all: bool, out: &mut String) {
    let mut seen: HashMap<&str, i64> = HashMap::new();
    for f in funcs {
        *seen.entry(f.name.as_str()).or_insert(0) += 1;
        let many = funcs.iter().filter(|g| g.name == f.name).count() > 1;
        let _ = writeln!(out, "== {}{}: {} regions scheduled", f.name,
                         if many { format!(" (Schedule run {})", seen[f.name.as_str()]) } else { String::new() }, f.regions.len());
        let txt = instr_text(&f.pre);
        for (k, r) in f.regions.iter().enumerate() {
            let nn = &r.nodes;
            let mut tups: Vec<i64> = r.keys.iter().cloned().filter(|&t| t != 0).collect();
            tups.sort_by_key(|t| nn[t].lex);
            let issued: Vec<(i64, i64)> = r.issue.iter().flat_map(|(c, ts)| ts.iter().filter(|&&t| t != 0).map(move |&t| (*c, t))).collect();
            let moved = issued.iter().zip(tups.iter()).any(|((_, t), u)| t != u);
            if !moved && !show_all {
                continue;
            }
            let _ = writeln!(out, "-- region {} ({} instrs){}", k, tups.len(), if moved { "" } else { "  [unchanged]" });
            let _ = writeln!(out, "   {:>3} {:>3} {:>3} {:<4} {:>7} {:>3} {:>3}  {}", "lex", "ht", "ns", "fl", "prio", "rdy", "est", "instr");
            let tx = |t: i64| match txt.get(&t) {
                Some(s) => short(s),
                None => short(&format!("?{}", pyhex(t))),
            };
            for &t in &tups {
                let n = &nn[&t];
                let _ = writeln!(out, "   {:>3} {:>3} {:>3} {:<4} {:>7} {:>3} {:>3}  {}", n.lex, n.ht, n.ns, flags(n.fl), pyhex(n.prio), n.rdy, n.est, tx(t));
            }
            let _ = writeln!(out, "   issued:");
            for ((c, t), u) in issued.iter().zip(tups.iter()) {
                let lex = nn.get(t).map(|n| n.lex);
                let _ = writeln!(out, "   cyc {:>2} {} lex {:>2}  {}", c, if t != u { "*" } else { " " },
                                 lex.map(|l| l.to_string()).unwrap_or_default(), tx(*t));
            }
        }
    }
}
