//! bdiff and its parts (with the addend check), rdiff and its parts and regdiff: the scores every tool that ranks a
//! variant uses (tools/tsweep.py's). Also c2force's readings of two listings that are made of them.
use regex::Regex;
use serde::{Serialize, Serializer};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::OnceLock;

const X64REG: &str = r"r[abcd]x|r[sd]i|r[sb]p|r(?:[89]|1[0-5])[dwb]?|[sd]il|[sb]pl|";

struct Cx {
    x64: bool,
    reg: Regex,      // REG
    reg_full: Regex, // REG.fullmatch
    rreg: Regex,     // _RREG
    rreg_full: Regex,
}

impl Cx {
    fn new(x64: bool) -> Cx {
        let reg = if x64 {
            format!(r"(?:{}e?[abcd]x|[abcd][lh]|e?si|e?di|e?bp|e?sp|st\(\d\)|[xy]mm\d+)", X64REG)
        } else {
            r"(?:e?[abcd]x|[abcd][lh]|e?si|e?di|e?bp|e?sp|st\(\d\))".to_string()
        };
        let rreg = if x64 {
            r"(?:r[abcd]x|e?[abcd]x|[abcd][lh]|r[sd]i|e?[sd]i|[sd]il|r[b]p|e?bp|bpl|r(?:[89]|1[0-5])[dwb]?)"
        } else {
            r"(?:e?[abcd]x|[abcd][lh]|e?si|e?di|e?bp)"
        };
        Cx {
            x64,
            reg: Regex::new(&format!(r"\b({})\b", reg)).unwrap(),
            reg_full: Regex::new(&format!(r"\A\b({})\b\z", reg)).unwrap(),
            rreg: Regex::new(&format!(r"\b({})\b", rreg)).unwrap(),
            rreg_full: Regex::new(&format!(r"\A\b({})\b\z", rreg)).unwrap(),
        }
    }
    fn regs(&self, t: &str) -> Vec<String> {
        self.reg.captures_iter(t).map(|c| c[1].to_string()).collect()
    }
}

/// tsweep._num: a number as the listings write it, in 32 bits; None where Python raises ValueError.
fn num(t: &str) -> Option<i64> {
    let t = t.trim().to_lowercase();
    let neg = t.starts_with('-');
    let t = t.trim_start_matches(['+', '-']).trim();
    let v: i128 = if let Some(h) = t.strip_prefix("0x") {
        i128::from_str_radix(h, 16).ok()?
    } else if let Some(h) = t.strip_suffix('h') {
        i128::from_str_radix(h, 16).ok()?
    } else {
        t.parse::<i128>().ok()?
    };
    Some(((if neg { -v } else { v }) & 0xffff_ffff) as i64)
}

fn split_ops(ops: &str) -> Vec<String> {
    let (mut out, mut depth, mut cur) = (vec![], 0i32, String::new());
    for ch in ops.chars() {
        if ch == ',' && depth == 0 {
            out.push(std::mem::take(&mut cur));
            continue;
        }
        depth += (ch == '[') as i32;
        depth -= (ch == ']') as i32;
        cur.push(ch);
    }
    if !cur.trim().is_empty() {
        out.push(cur);
    }
    out
}

/// tsweep._key: (mnemonic, registers); ("npad", ()) for an alignment pad.
fn key(cx: &Cx, mn: &str, ops: &str) -> (String, Vec<String>) {
    if mn == "rep" || mn == "repe" || mn == "repne" {
        return (mn.to_string(), vec![ops.split_whitespace().next().unwrap_or("").to_lowercase()]);
    }
    let low = ops.to_lowercase();
    if rx!(r"\A(?:movs|stos|lods|scas|cmps)[bwd]\z").is_match(mn) && !low.contains("xmm") {
        return (mn.to_string(), vec![]);
    }
    let mut regs = cx.regs(&rx!(r"[\w?@$]*[?@$][\w?@$]*").replace_all(ops, " ").to_lowercase());
    if mn == "imul" && regs.len() == 2 && regs[0] == regs[1] && ops.matches(',').count() == 2 {
        regs.truncate(1);
    }
    if mn == "npad"
        || (mn == "lea" && regs.len() == 2 && regs[0] == regs[1]
            && rx!(r"\A\s*\w+\s*,\s*(?:dword ptr\s*)?\[\s*\w+\s*(?:\+\s*0x0*0?\s*|\+\s*0\s*)?\]\s*\z").is_match(&low))
    {
        return ("npad".to_string(), vec![]);
    }
    if mn == "nop" || (mn == "mov" && regs.len() == 2 && regs[0] == "edi" && regs[1] == "edi" && !ops.contains('[')) {
        return ("npad".to_string(), vec![]);
    }
    let m = match mn {
        "fcompi" => "fcomip",
        "fucompi" => "fucomip",
        x => x,
    };
    (m.to_string(), regs)
}

struct Rng {
    lo: i64,
    hi: i64,
    known: HashSet<i64>,
}

fn is_addr(v: i64, r: &Rng) -> bool {
    r.lo <= v && v < r.hi && !r.known.contains(&v)
}

fn addr_range(va0: Option<i64>) -> (i64, i64) {
    match va0 {
        Some(v) if v >= 0x0400_0000 => (v & 0xff00_0000, (v & 0xff00_0000) + 0x0400_0000),
        _ => (0x0040_0000, 0x0400_0000),
    }
}

struct Side {
    dec: Vec<(String, String, bool, bool)>,
    addrs: Vec<Option<i64>>,
    relocs: bool,
    has_dec: bool,
    has_addrs: bool,
    raw_addrs: Vec<i64>,
    symat: Option<HashMap<i64, (Option<String>, Option<String>)>>,
    cs: Vec<(String, String)>,
}

fn side(v: &Value) -> Side {
    let s = |x: &Value| x.as_str().unwrap_or("").to_string();
    let dec: Vec<_> = v["dec"].as_array().into_iter().flatten()
        .map(|d| (s(&d[0]), s(&d[1]), d[2].as_bool().unwrap_or(false), d[3].as_bool().unwrap_or(false))).collect();
    let addrs: Vec<Option<i64>> = match v["addrs"].as_array() {
        Some(a) if !a.is_empty() => a.iter().map(|x| x.as_i64()).collect(),
        _ => vec![None; dec.len()],
    };
    let symat = v["symat"].as_array().map(|a| {
        a.iter().map(|r| (r[0].as_i64().unwrap_or(0), (r[1].as_str().map(String::from), r[2].as_str().map(String::from)))).collect()
    });
    Side {
        dec,
        addrs,
        relocs: v["relocs"].as_bool().unwrap_or(false),
        has_dec: v["has_dec"].as_bool().unwrap_or(false),
        has_addrs: v["addrs"].as_array().map_or(false, |a| !a.is_empty()),
        raw_addrs: v["addrs"].as_array().map(|a| a.iter().map(|x| x.as_i64().unwrap_or(0)).collect()).unwrap_or_default(),
        symat,
        cs: v["cs"].as_array().into_iter().flatten().map(|d| (s(&d[0]), s(&d[1]))).collect(),
    }
}

fn address_range(ours: &Side, va0: Option<i64>) -> Rng {
    let (lo, hi) = addr_range(va0);
    let mut known = HashSet::new();
    if ours.relocs {
        for (mn, ops, imm_sym, mem_sym) in &ours.dec {
            if mn == "db" || mn.starts_with('j') || mn.starts_with("call") || mn.starts_with("loop") {
                continue;
            }
            let mem = rx!(r"\[(.*)\]").captures(ops).map(|c| c[1].to_string()).unwrap_or_default();
            let rest = rx!(r"\[.*\]").replace_all(ops, "").to_string();
            for (text, sym) in [(mem, *mem_sym), (rest, *imm_sym)] {
                if !sym {
                    for m in rx!(r"\b0x[0-9a-f]+\b").find_iter(&text) {
                        if let Some(v) = num(m.as_str()) {
                            if lo <= v && v < hi {
                                known.insert(v);
                            }
                        }
                    }
                }
            }
        }
    }
    Rng { lo, hi, known }
}

fn is_number(t: &str) -> bool {
    rx!(r"\A(?:0x[0-9a-f]+|\d+)\z").is_match(t)
}

fn bop(cx: &Cx, o: &str, mn: &str, imm_sym: bool, mem_sym: bool, rng: &Rng) -> String {
    let o = o.trim();
    let mut mem_sym = mem_sym;
    if let Some(m) = rx!(r"\A((?:\w+ ptr )?(?:[cdefgs]s:)?)\[(.*)\]\z").captures(o) {
        let (mut regs, mut disp): (Vec<String>, i64) = (vec![], 0);
        for c in rx!(r"([+-]?)\s*([^+-]+)").captures_iter(&m[2]) {
            let t = c[2].trim();
            if is_number(t) {
                let v = num(t).unwrap_or(0);
                disp = (disp + if &c[1] == "-" { -v } else { v }) & 0xffff_ffff;
            } else {
                regs.push(t.replace(' ', ""));
            }
        }
        let scaled = |r: &str| rx!(r"\A\w+\*\d\z").is_match(r);
        if regs.iter().any(|r| r == "rip")
            || regs.iter().any(|r| rx!(r"[A-Za-z_?@$][\w?@$]*").is_match(r) && !cx.reg_full.is_match(r) && !scaled(r))
        {
            regs.retain(|r| r != "rip" && (cx.reg_full.is_match(r) || scaled(r)));
            mem_sym = true;
        }
        let d = if mem_sym || regs.is_empty() || is_addr(disp, rng) {
            if regs.is_empty() { "A".to_string() } else { "+A".to_string() }
        } else if disp != 0 {
            format!("{:+}", if disp & 0x8000_0000 != 0 { disp - (1i64 << 32) } else { disp })
        } else {
            String::new()
        };
        return format!("{}[{}{}]", &m[1], regs.join("+"), d);
    }
    if (mn == "call" || mn == "jmp") && rx!(r"\A[A-Za-z_?@$][\w?@$:<>.]*\z").is_match(o) && !cx.reg_full.is_match(o) {
        return "T".to_string();
    }
    if rx!(r"\A-?(?:0x[0-9a-f]+|\d+)\z").is_match(o) {
        if mn == "call" {
            return "T".to_string();
        }
        if mn.starts_with('j') || mn.starts_with("loop") {
            return "L".to_string();
        }
        let v = num(o).unwrap_or(0);
        return if imm_sym || is_addr(v, rng) { "A".to_string() } else { format!("{:#x}", v) };
    }
    o.to_string()
}

const PREFIXES: [&str; 6] = ["rep", "repe", "repne", "repz", "repnz", "lock"];

fn bkey(cx: &Cx, d: &(String, String, bool, bool), rng: &Rng) -> Vec<String> {
    let (mut mn, mut ops) = (d.0.clone(), d.1.clone());
    if PREFIXES.contains(&mn.as_str()) && !ops.is_empty() {
        let (w, rest) = match ops.find(' ') {
            Some(k) => (ops[..k].to_string(), ops[k + 1..].to_string()),
            None => (ops.clone(), String::new()),
        };
        mn = format!("{} {}", mn, w);
        ops = rest;
    }
    if rx!(r"\A(?:rep\w* )?(?:movs|stos|lods|scas|cmps)[bwd]\z").is_match(&mn) {
        return vec![mn];
    }
    let k = key(cx, &mn, &ops);
    if (k.0 == "npad" && k.1.is_empty()) || (mn == "add" && rx!(r"\Aeax,\s*0(?:x0+)?\z").is_match(&ops)) {
        return vec!["npad".to_string()];
    }
    let mut out = vec![mn.clone()];
    out.extend(split_ops(&ops).iter().map(|o| bop(cx, o, &mn, d.2, d.3, rng)));
    out
}

type Keys = Vec<Vec<String>>;

/// A relocated field that reads another offset of its symbol than the original's. In JSON a list:
/// [symbol, our address, the original's, our addend, the original's or null, exchanged].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Addend {
    pub symbol: String,
    pub our_va: i64,
    pub orig_va: i64,
    pub ours: i64,
    pub orig: Option<i64>,
    pub exchanged: bool,
}

impl Serialize for Addend {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        (&self.symbol, self.our_va, self.orig_va, self.ours, self.orig, self.exchanged).serialize(s)
    }
}

/// bdiff and its parts: n (the score), fields (aligned pairs differing in a field), jumps (aligned jumps to another
/// target), shifts (changes of the byte offset between aligned pairs), moved (aligned pairs at another byte offset than
/// the original's; not part of n), addends (among fields), why (their rows).
#[derive(Clone, Debug, Default, Serialize)]
pub struct BParts {
    pub n: usize,
    pub fields: usize,
    pub jumps: usize,
    pub shifts: usize,
    pub moved: usize,
    pub addends: usize,
    pub why: Vec<Addend>,
}

/// A read that disagrees with the value binding: (our index, the original's, our name, the original's, what ours was
/// bound to, what the original's was bound to). In JSON a list.
#[derive(Clone, Debug)]
pub struct Why {
    ours: usize,
    orig: usize,
    x: N,
    y: N,
    fw: Option<N>,
    bw: Option<N>,
}

impl Serialize for Why {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        (self.ours, self.orig, &self.x, &self.y, &self.fw, &self.bw).serialize(s)
    }
}

/// rdiff and its parts: unmatched, moved, fields, reads (register and frame-slot reads that disagree with the value
/// binding), order, renamed (aligned value definitions in another register or slot: not part of n).
#[derive(Clone, Debug, Default, Serialize)]
pub struct RParts {
    pub n: usize,
    pub unmatched: usize,
    pub moved: usize,
    pub fields: usize,
    pub reads: usize,
    pub order: usize,
    pub renamed: usize,
    pub why: Vec<Why>,
}

/// tsweep._bside: (keys, {address: key index}, {key index: jump target address})
fn bside(cx: &Cx, s: &Side, rng: &Rng) -> (Keys, BTreeMap<i64, usize>, HashMap<usize, i64>) {
    let (mut out, mut at, mut tg): (Keys, BTreeMap<i64, usize>, HashMap<usize, i64>) = (vec![], BTreeMap::new(), HashMap::new());
    let pad = vec!["npad".to_string()];
    for (d, va) in s.dec.iter().zip(s.addrs.iter()) {
        if d.0 == "db" {
            continue;
        }
        let k = bkey(cx, d, rng);
        let is_l = k.last().map_or(false, |x| x == "L");
        if !(k == pad && out.last() == Some(&k)) {
            out.push(k);
        }
        if let Some(va) = va {
            at.entry(*va).or_insert(out.len() - 1);
            if is_l {
                let t = if cx.x64 {
                    let t = d.1.trim();
                    match t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
                        Some(h) => i64::from_str_radix(h, 16).ok(),
                        None => t.parse::<i64>().ok(),
                    }
                } else {
                    num(&d.1)
                };
                if let Some(t) = t {
                    tg.insert(out.len() - 1, t);
                }
            }
        }
    }
    while out.len() > 1 && out.last() == Some(&pad) {
        out.pop();
    }
    (out, at, tg)
}

fn bshape(cx: &Cx, k: &[String]) -> String {
    let mut s = k[0].clone();
    for o in &k[1..] {
        s.push('\x1f');
        s.push_str(&cx.regs(o).join("\x1e"));
    }
    s
}

/// The matching blocks of SequenceMatcher(None, a, b, autojunk=False), without the empty one at the end.
fn blocks(a: &[String], b: &[String]) -> Vec<(usize, usize, usize)> {
    let (x, y) = metrics::intern(a, b);
    metrics::opcodes(&x, &y).into_iter().filter(|o| matches!(o.0, metrics::Tag::Equal)).map(|o| (o.1, o.3, o.2 - o.1)).collect()
}

fn joined(k: &[String]) -> String {
    k.join("\x1f")
}

fn signed(v: i64) -> i64 {
    if v & 0x8000_0000 != 0 { v - (1i64 << 32) } else { v }
}

/// tsweep._bfields: (immediate, displacement)
fn bfields(d: &(String, String, bool, bool)) -> [Option<i64>; 2] {
    let (mut mn, mut ops) = (d.0.as_str(), d.1.as_str());
    if PREFIXES.contains(&mn) && !ops.is_empty() {
        match ops.find(' ') {
            Some(k) => {
                mn = &ops[..k];
                ops = &ops[k + 1..];
            }
            None => {
                mn = ops;
                ops = "";
            }
        }
    }
    let (mut imm, mut disp) = (None, None);
    for o in split_ops(ops) {
        let o = o.trim();
        if let Some(m) = rx!(r"\A(?:\w+ ptr )?(?:[cdefgs]s:)?\[(.*)\]\z").captures(o) {
            let mut dv = 0i64;
            for c in rx!(r"([+-]?)\s*([^+-]+)").captures_iter(&m[1]) {
                let t = c[2].trim();
                if is_number(t) {
                    let v = num(t).unwrap_or(0);
                    dv = (dv + if &c[1] == "-" { -v } else { v }) & 0xffff_ffff;
                }
            }
            disp = Some(dv);
        } else if rx!(r"\A-?(?:0x[0-9a-f]+|\d+)\z").is_match(o) && !(mn.starts_with('j') || mn.starts_with("call") || mn.starts_with("loop")) {
            imm = num(o);
        }
    }
    [imm, disp]
}

#[allow(clippy::too_many_arguments)]
fn addend_diffs(cx: &Cx, ours: &Side, orig: &Side, a: &Keys, b: &Keys, amap: &BTreeMap<usize, usize>, ka: &HashMap<usize, i64>,
                kb: &HashMap<usize, i64>) -> Vec<Addend> {
    let Some(sym) = &ours.symat else { return vec![] };
    if cx.x64 || sym.is_empty() || !ours.relocs || !orig.has_dec || !orig.has_addrs {
        return vec![];
    }
    let mk = |s: &Side| -> HashMap<i64, usize> {
        s.addrs.iter().zip(0..s.dec.len()).filter_map(|(a, k)| a.map(|a| (a, k))).collect()
    };
    let (da, db) = (mk(ours), mk(orig));
    // our symbol -> [((the original's symbol, number), our va, the original's va, our field, the original's field)]
    type Row = ((Option<String>, i64), i64, i64, i64, i64);
    let mut names: Vec<String> = vec![];
    let mut seen: HashMap<String, Vec<Row>> = HashMap::new();
    for (&i, &j) in amap {
        let (Some(&va), Some(&vb)) = (ka.get(&i), kb.get(&j)) else { continue };
        let Some(nm) = sym.get(&va) else { continue };
        if (nm.0.is_none() && nm.1.is_none()) || a[i] != b[j] || !da.contains_key(&va) || !db.contains_key(&vb) {
            continue;
        }
        let (fa, fb) = (bfields(&ours.dec[da[&va]]), bfields(&orig.dec[db[&vb]]));
        let nb = orig.symat.as_ref().and_then(|s| s.get(&vb)).cloned().unwrap_or((None, None));
        for q in 0..2 {
            let name = if q == 0 { &nm.0 } else { &nm.1 };
            if let (Some(name), Some(x), Some(y)) = (name, fa[q], fb[q]) {
                if !seen.contains_key(name) {
                    names.push(name.clone());
                }
                let nbq = if q == 0 { nb.0.clone() } else { nb.1.clone() };
                seen.entry(name.clone()).or_default().push(((nbq, (y - x) & 0xffff_ffff), va, vb, x, y));
            }
        }
    }
    let mut out: Vec<Addend> = vec![];
    for name in &names {
        let rows = &seen[name];
        let mut count: HashMap<&(Option<String>, i64), usize> = HashMap::new();
        for r in rows {
            *count.entry(&r.0).or_insert(0) += 1;
        }
        if count.len() < 2 {
            continue;
        }
        let top = *count.values().max().unwrap();
        let base = &rows.iter().find(|r| count[&r.0] == top).unwrap().0;
        if top == 1 && rows.iter().all(|r| r.0 .0 == rows[0].0 .0) {
            let total: i64 = rows.iter().map(|r| r.4).sum::<i64>() - rows.iter().map(|r| signed(r.3)).sum::<i64>();
            let n = rows.len() as i64;
            let (d, rem) = (total.div_euclid(n), total.rem_euclid(n));
            let mut x: Vec<i64> = rows.iter().map(|r| signed((r.4 - d) & 0xffff_ffff)).collect();
            let mut y: Vec<i64> = rows.iter().map(|r| signed(r.3)).collect();
            x.sort();
            y.sort();
            if rem == 0 && x == y {
                for r in rows {
                    if (r.4 - d - r.3) & 0xffff_ffff != 0 {
                        out.push(Addend { symbol: name.clone(), our_va: r.1, orig_va: r.2, ours: signed(r.3), orig: Some(signed((r.4 - d) & 0xffff_ffff)), exchanged: true });
                    }
                }
                continue;
            }
        }
        for r in rows {
            if &r.0 != base {
                let o = (r.0 .0 == base.0).then(|| signed((r.4 - base.1) & 0xffff_ffff));
                out.push(Addend { symbol: name.clone(), our_va: r.1, orig_va: r.2, ours: signed(r.3), orig: o, exchanged: false });
            }
        }
    }
    out.sort_by_key(|r| r.our_va);
    out
}

fn bparts(cx: &Cx, ours: &Side, orig: &Side, va0: Option<i64>) -> BParts {
    let rng = address_range(ours, va0);
    let (a, at_a, tg_a) = bside(cx, ours, &rng);
    let (b, at_b, tg_b) = bside(cx, orig, &rng);
    let sa: Vec<String> = a.iter().map(|k| bshape(cx, k)).collect();
    let sb: Vec<String> = b.iter().map(|k| bshape(cx, k)).collect();
    let bl = blocks(&sa, &sb);
    if bl.is_empty() {
        return BParts { n: a.len() + b.len(), ..BParts::default() };
    }
    let last = bl[bl.len() - 1];
    let matched: usize = bl.iter().map(|m| m.2).sum();
    let n = (last.0 + last.2 - matched) + (b.len() - matched);
    let amap: BTreeMap<usize, usize> = bl.iter().flat_map(|m| (0..m.2).map(move |k| (m.0 + k, m.1 + k))).collect();
    let back: HashMap<usize, usize> = amap.iter().map(|(i, j)| (*j, *i)).collect();
    let mut jumps = 0;
    for (i, j) in &amap {
        if let (Some(ta), Some(tb)) = (tg_a.get(i), tg_b.get(j)) {
            if let (Some(ti), Some(tj)) = (at_a.get(ta), at_b.get(tb)) {
                if amap.contains_key(ti) && back.contains_key(tj) && amap[ti] != *tj {
                    jumps += 1;
                }
            }
        }
    }
    // {key index: the lowest address with it}
    let low = |at: &BTreeMap<i64, usize>| -> HashMap<usize, i64> {
        let mut m = HashMap::new();
        for (va, k) in at.iter().rev() {
            m.insert(*k, *va);
        }
        m
    };
    let (ka, kb) = (low(&at_a), low(&at_b));
    let (mut shifts, mut moved, mut prev): (usize, usize, Option<i64>) = (0, 0, None);
    for (i, j) in &amap {
        if let (Some(x), Some(y)) = (ka.get(i), kb.get(j)) {
            let dlt = x - (y - va0.unwrap_or(0));
            shifts += (prev.is_some() && Some(dlt) != prev) as usize;
            moved += (dlt != 0) as usize;
            prev = Some(dlt);
        }
    }
    let why = addend_diffs(cx, ours, orig, &a, &b, &amap, &ka, &kb);
    let addends = why.iter().map(|r| r.our_va).collect::<HashSet<_>>().len();
    let fields = amap.iter().filter(|(i, j)| a[**i] != b[**j]).count() + addends;
    BParts { n: n + fields + jumps + shifts, fields, jumps, shifts, moved, addends, why }
}

fn regdiff(cx: &Cx, ours: &Side, orig: &Side) -> usize {
    regdiff_rows(cx, &ours.cs, &orig.cs)
}

fn regdiff_rows(cx: &Cx, ours: &[(String, String)], orig: &[(String, String)]) -> usize {
    let keys = |rows: &[(String, String)]| -> Vec<String> {
        let mut out: Vec<String> = vec![];
        for (mn, ops) in rows {
            let k = key(cx, mn, ops);
            let s = format!("{}\x1f{}", k.0, k.1.join("\x1e"));
            if !(k.0 == "npad" && k.1.is_empty() && out.last() == Some(&s)) {
                out.push(s);
            }
        }
        out
    };
    let (a, b) = (keys(ours), keys(orig));
    let bl = blocks(&a, &b);
    if bl.is_empty() {
        return a.len() + b.len();
    }
    let last = bl[bl.len() - 1];
    let matched: usize = bl.iter().map(|m| m.2).sum();
    (last.0 + last.2 - matched) + (b.len() - matched)
}

// ------------------------------------------------------------------------------------------------------------ rdiff

/// A value's name in rdiff's bindings: a register family, an unscaled base + index pair, a frame slot.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
enum N {
    R(String),
    P(String, String),
    S(char, i64),
}

impl Serialize for N {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            N::R(r) => r.serialize(s),
            N::P(a, b) => (a, b).serialize(s),
            N::S(c, d) => (c, d).serialize(s),
        }
    }
}

fn rfam(cx: &Cx, r: &str) -> String {
    let f = match r {
        "eax" | "ax" | "al" | "ah" => "a",
        "ecx" | "cx" | "cl" | "ch" => "c",
        "edx" | "dx" | "dl" | "dh" => "d",
        "ebx" | "bx" | "bl" | "bh" => "b",
        "esi" | "si" => "si",
        "edi" | "di" => "di",
        "ebp" | "bp" => "bp",
        _ => "",
    };
    if !f.is_empty() {
        return f.to_string();
    }
    if cx.x64 {
        let f = match r {
            "rax" => "a",
            "rcx" => "c",
            "rdx" => "d",
            "rbx" => "b",
            "rsi" | "sil" => "si",
            "rdi" | "dil" => "di",
            "rbp" | "bpl" => "bp",
            _ => "",
        };
        if !f.is_empty() {
            return f.to_string();
        }
        return r.trim_end_matches(['d', 'w', 'b']).to_string();     // r8 .. r15 and their parts
    }
    r.to_string()
}

fn rwidth(cx: &Cx, r: &str) -> &'static str {
    let (first, last) = (r.chars().next().unwrap_or(' '), r.chars().last().unwrap_or(' '));
    let low8 = matches!(r, "sil" | "dil" | "bpl");
    if ((last == 'l' || last == 'h') && !low8) || (last == 'b' && first == 'r') || low8 {
        return "r8";
    }
    let mid = if r.len() >= 2 { &r[1..r.len() - 1] } else { "" };
    if r.len() == 2 || (last == 'w' && first == 'r' && !mid.is_empty() && mid.chars().all(|c| c.is_ascii_digit())) {
        return "r16";
    }
    let tail = &r[1.min(r.len())..];
    if cx.x64 && ((first == 'r' && !matches!(last, 'd' | 'w' | 'b')) || (first == 'r' && !tail.is_empty() && tail.chars().all(|c| c.is_ascii_digit()))) {
        return "r64";
    }
    "r"
}

struct View {
    shape: Vec<String>,
    wreg: Option<N>,
    rregs: Vec<N>,
    wslot: Option<N>,
    slots: Vec<N>,
    call: bool,
}

const RPURE: [&str; 6] = ["mov", "lea", "movzx", "movsx", "movsxd", "pop"];
const RSTORE: [&str; 26] = ["mov", "fstp", "fst", "fistp", "fist", "movss", "movsd", "movq", "movd", "movaps", "movups", "movapd", "movupd",
    "vmovss", "vmovsd", "vmovq", "vmovd", "vmovaps", "vmovups", "vmovapd", "vmovupd", "vmovdqa", "vmovdqu", "\x00", "\x00", "\x00"];

fn rview(cx: &Cx, keys: &Keys) -> Vec<View> {
    let frame = keys.iter().take(8).any(|k| k.len() >= 3 && k[0] == "mov" && ((k[1] == "ebp" && k[2] == "esp") || (k[1] == "rbp" && k[2] == "rsp")));
    let (fp, word): (&str, i64) = if cx.x64 { ("rbp", 8) } else { ("ebp", 4) };
    let saved = |f: &str| matches!(f, "b" | "si" | "di" | "bp") || (cx.x64 && matches!(f, "r12" | "r13" | "r14" | "r15"));
    let rslot = rx!(r"\[(esp|ebp|rsp|rbp)([+-]\d+)?\]");
    let (mut out, mut depth, mut written): (Vec<View>, i64, HashSet<String>) = (vec![], 0, HashSet::new());
    for k in keys {
        let mut slots: Vec<N> = vec![];
        let mut ops: Vec<String> = vec![];
        for o in &k[1..] {
            let (mut s, mut at) = (String::new(), 0);
            for c in rslot.captures_iter(o) {
                let m = c.get(0).unwrap();
                s.push_str(&o[at..m.start()]);
                at = m.end();
                let (base, d) = (&c[1], c.get(2).map_or(0, |x| x.as_str().parse::<i64>().unwrap_or(0)));
                let bp = base == "ebp" || base == "rbp";
                if bp && !frame {
                    s.push_str(m.as_str());
                    continue;
                }
                let name = if bp { ('b', d) } else { ('s', d - depth) };
                if name.1 > 0 {
                    s.push_str(&format!("[arg{:+}]", if bp { d } else { d - depth + word }));
                } else {
                    slots.push(N::S(name.0, name.1));
                    s.push_str("[slot]");
                }
            }
            s.push_str(&o[at..]);
            ops.push(s);
        }
        let mn = k[0].as_str();
        let mut shape: Vec<String> = vec![mn.to_string()];
        for o in &ops {
            shape.push(if frame && o == fp { o.clone() } else { cx.rreg.replace_all(o, |c: &regex::Captures| rwidth(cx, &c[1])).to_string() });
        }
        let mut regs: Vec<Vec<N>> = vec![];
        for o in &ops {
            let fams: Vec<String> = cx.rreg.captures_iter(o).map(|c| c[1].to_string()).filter(|r| !(frame && r == fp)).map(|r| rfam(cx, &r)).collect();
            if fams.len() == 2 && !o.contains('*') && o.contains('[') {
                regs.push(vec![N::P(fams[0].clone(), fams[1].clone())]);
            } else {
                regs.push(fams.into_iter().map(N::R).collect());
            }
        }
        let mut wreg: Option<N> = None;
        let m: Option<String> = ops.first().and_then(|o| cx.rreg_full.captures(o.trim()).map(|c| c[1].to_string()));
        if let Some(r) = m.as_ref().filter(|r| !(frame && r.as_str() == fp)) {
            let w = rwidth(cx, r);
            if (RPURE.contains(&mn) && (w == "r" || w == "r64" || matches!(mn, "movzx" | "movsx" | "movsxd"))) || mn.starts_with("set") {
                wreg = Some(N::R(rfam(cx, r)));
            } else if (mn == "xor" || mn == "sub") && ops.len() == 2 && ops[0].trim() == ops[1].trim() {
                wreg = Some(N::R(rfam(cx, r)));
                regs.clear();
            }
        }
        let mut rregs: Vec<N> = regs.iter().skip(if wreg.is_some() { 1 } else { 0 }).flatten().cloned().collect();
        let first_saved = match rregs.first() {
            Some(N::R(f)) => saved(f) && !written.contains(f),
            _ => false,
        };
        if mn == "push" && first_saved {
            rregs.clear();
            shape = vec!["push".to_string(), format!("save {}", k[1])];
        } else if cx.x64 && mn == "mov" && depth == 0 && ops.len() == 2 && shape[1].contains("[arg") && first_saved {
            rregs.clear();
            shape = vec!["mov".to_string(), shape[1].clone(), format!("save {}", k[2])];
            slots.clear();
        }
        if let Some(r) = &m {
            if !matches!(mn, "push" | "cmp" | "test") {
                written.insert(rfam(cx, r));
            }
        }
        let mut wslot = None;
        if !slots.is_empty() && !ops.is_empty() && ops[0].contains("[slot]") && RSTORE.contains(&mn) && !(ops.len() > 1 && ops[1].contains("[slot]")) {
            wslot = Some(slots.remove(0));
        }
        out.push(View { shape, wreg, rregs, wslot, slots, call: mn == "call" });
        if mn == "push" {
            depth += word;
        } else if mn == "pop" {
            depth -= word;
        } else if (mn == "sub" || mn == "add") && k.len() == 3 && (k[1] == "esp" || k[1] == "rsp") && is_number(&k[2]) {
            let v = match k[2].strip_prefix("0x") {
                Some(h) => i64::from_str_radix(h, 16).unwrap_or(0),
                None => k[2].parse::<i64>().unwrap_or(0),
            };
            depth += if mn == "sub" { v } else { -v };
        }
    }
    out
}

fn rparts1(cx: &Cx, ka: &Keys, kb: &Keys, win: i64, keyed: bool) -> RParts {
    let (va, vb) = (rview(cx, ka), rview(cx, kb));
    let sa: Vec<String> = va.iter().map(|x| joined(&x.shape)).collect();
    let sb: Vec<String> = vb.iter().map(|x| joined(&x.shape)).collect();
    let bl = if keyed {
        blocks(&ka.iter().map(|k| bshape(cx, k)).collect::<Vec<_>>(), &kb.iter().map(|k| bshape(cx, k)).collect::<Vec<_>>())
    } else {
        blocks(&sa, &sb)
    };
    if bl.is_empty() {
        let n = sa.len() + sb.len();
        return RParts { n, unmatched: n, ..RParts::default() };
    }
    let last = bl[bl.len() - 1];
    let mut amap: BTreeMap<usize, usize> = bl.iter().flat_map(|m| (0..m.2).map(move |k| (m.0 + k, m.1 + k))).collect();
    let aligned_fields = amap.iter().filter(|(i, j)| sa[**i] != sb[**j]).count();
    let keys: Vec<usize> = amap.keys().cloned().collect();
    let first: BTreeMap<usize, usize> = amap.clone();
    let mut ua: Vec<usize> = (0..last.0 + last.2).filter(|i| !amap.contains_key(i)).collect();
    let taken: HashSet<usize> = amap.values().cloned().collect();
    let mut ub: Vec<usize> = (0..sb.len()).filter(|j| !taken.contains(j)).collect();
    let rnum = rx!(r"[+-]?(?:0x[0-9a-f]+|\d+)\b");
    let same_fields = |x: &[String], y: &[String]| -> bool {
        x.len() == y.len() && x[0] == y[0] && x[1..].iter().zip(y[1..].iter()).all(|(p, q)| rnum.replace_all(p, "#") == rnum.replace_all(q, "#"))
    };
    let pair = |exact: bool, ua: &mut Vec<usize>, ub: &mut Vec<usize>, amap: &mut BTreeMap<usize, usize>| -> usize {
        let mut n = 0;
        for i in ua.clone() {
            let p = keys.partition_point(|x| *x < i);
            let p = if p > 0 { first[&keys[p - 1]] as i64 } else { 0 };
            let j = ub.iter().cloned().find(|&j| (j as i64 - p).abs() <= win
                && if exact { sa[i] == sb[j] } else { same_fields(&va[i].shape, &vb[j].shape) });
            if let Some(j) = j {
                ua.retain(|x| *x != i);
                ub.retain(|x| *x != j);
                amap.insert(i, j);
                n += 1;
            }
        }
        n
    };
    let moved = pair(true, &mut ua, &mut ub, &mut amap);
    let fields = aligned_fields + pair(false, &mut ua, &mut ub, &mut amap);
    let (mut fw, mut bw): (HashMap<N, N>, HashMap<N, N>) = (HashMap::new(), HashMap::new());
    fn bind(fw: &mut HashMap<N, N>, bw: &mut HashMap<N, N>, x: &N, y: &N) {
        if let Some(v) = fw.get(x).cloned() {
            bw.remove(&v);
        }
        if let Some(v) = bw.get(y).cloned() {
            fw.remove(&v);
        }
        fw.insert(x.clone(), y.clone());
        bw.insert(y.clone(), x.clone());
    }
    fn drop_(fw: &mut HashMap<N, N>, bw: &mut HashMap<N, N>, x: &N) {
        if let Some(v) = fw.remove(x) {
            bw.remove(&v);
        }
        if let Some(v) = bw.remove(x) {
            fw.remove(&v);
        }
    }
    let (mut reads, mut renamed, mut order) = (0usize, 0usize, 0usize);
    let mut why = vec![];
    let mut seq: Vec<(usize, usize)> = amap.iter().map(|(i, j)| (*i, *j)).collect();
    seq.sort_by_key(|x| x.1);
    let r = |s: &str| N::R(s.to_string());
    for (i, j) in seq {
        let (a, b) = (&va[i], &vb[j]);
        let mut pairs: Vec<(N, N)> = vec![];
        for (x, y) in a.rregs.iter().zip(b.rregs.iter()) {
            match (x, y) {
                (N::P(x0, x1), N::P(y0, y1)) => {
                    let (mut y0, mut y1) = (y0.clone(), y1.clone());
                    let (f0, f1) = (fw.get(&r(x0)), fw.get(&r(x1)));
                    if f0 != Some(&r(&y0)) && (f0 == Some(&r(&y1)) || f1 == Some(&r(&y0))) {
                        std::mem::swap(&mut y0, &mut y1);
                        order += 1;
                    }
                    pairs.push((r(x0), r(&y0)));
                    pairs.push((r(x1), r(&y1)));
                }
                (N::P(x0, _), y) => pairs.push((r(x0), y.clone())),
                (x, N::P(y0, _)) => pairs.push((x.clone(), r(y0))),
                (x, y) => pairs.push((x.clone(), y.clone())),
            }
        }
        pairs.extend(a.slots.iter().cloned().zip(b.slots.iter().cloned()));
        for (x, y) in &pairs {
            if fw.get(x) == Some(y) || (x == y && !fw.contains_key(x) && !bw.contains_key(y)) {
                fw.entry(x.clone()).or_insert_with(|| y.clone());
                bw.entry(y.clone()).or_insert_with(|| x.clone());
                continue;
            }
            reads += 1;
            why.push(Why { ours: i, orig: j, x: x.clone(), y: y.clone(), fw: fw.get(x).cloned(), bw: bw.get(y).cloned() });
            bind(&mut fw, &mut bw, x, y);
        }
        for (x, y) in [(&a.wreg, &b.wreg), (&a.wslot, &b.wslot)] {
            if let (Some(x), Some(y)) = (x, y) {
                renamed += (x != y) as usize;
                bind(&mut fw, &mut bw, x, y);
            }
        }
        if a.call && b.call {
            drop_(&mut fw, &mut bw, &r("c"));
            drop_(&mut fw, &mut bw, &r("d"));
            bind(&mut fw, &mut bw, &r("a"), &r("a"));
        }
    }
    let unmatched = ua.len() + ub.len();
    RParts { n: unmatched + moved + fields + reads + order, unmatched, moved, fields, reads, order, renamed, why }
}

/// Aligned register-blind, and as bdiff aligns: the lower score.
fn rscore(cx: &Cx, ka: &Keys, kb: &Keys, win: i64) -> RParts {
    let r0 = rparts1(cx, ka, kb, win, false);
    let r1 = rparts1(cx, ka, kb, win, true);
    if r1.n < r0.n { r1 } else { r0 }
}

/// c2force.py's pad_diffs: the alignment pads one listing has and the other not (or of another length).
/// -> {pads: [[our offset, our pad bytes, the original's]], other: the number of other differing stretches}
fn pad_diffs(cx: &Cx, ours: &Side, orig: &Side) -> Value {
    let p = pad_alignment(cx, ours, orig);
    json!({"pads": p.pads.iter().map(|x| (x.offset, x.ours, x.orig)).collect::<Vec<_>>(), "other": p.other})
}

/// An alignment pad one side has and the other not, or of another length (bytes; 0: none).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PadDiff {
    /// Where it is in our code.
    pub offset: i64,
    pub ours: i64,
    pub orig: i64,
}

/// Two listings aligned on their instructions with the pads taken out.
#[derive(Clone, Debug)]
pub struct PadAlignment {
    pub pads: Vec<PadDiff>,
    /// Our instruction (its index in the listing) -> the original's.
    pub aligned: HashMap<usize, usize>,
    /// The stretches that differ otherwise.
    pub other: usize,
}

/// An instruction of the original's listing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodeLine {
    pub addr: i64,
    pub mnemonic: String,
}

/// Our listing against the original's, for `c2trace.py loopheads`.
#[derive(Clone, Debug)]
pub struct Compared {
    pub pads: PadAlignment,
    /// Empty when the original's listing has no addresses.
    pub orig: Vec<CodeLine>,
    pub bdiff: usize,
}

/// `text`: {x64, va0, ours, orig}, the listings as tsweep._rs_side writes them.
pub fn compare(text: &str) -> Result<Compared, String> {
    let inp: Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
    let cx = Cx::new(inp["x64"].as_bool().unwrap_or(false));
    let (ours, orig) = (side(&inp["ours"]), side(&inp["orig"]));
    let bdiff = if ours.has_dec {
        bparts(&cx, &ours, &orig, inp["va0"].as_i64()).n
    } else {
        regdiff(&cx, &ours, &orig)
    };
    let lines = orig.raw_addrs.iter().zip(&orig.cs).map(|(a, c)| CodeLine { addr: *a, mnemonic: c.0.clone() }).collect();
    Ok(Compared { pads: pad_alignment(&cx, &ours, &orig), orig: lines, bdiff })
}

fn pad_alignment(cx: &Cx, ours: &Side, orig: &Side) -> PadAlignment {
    type Real = Vec<(usize, String)>;
    let keys = |s: &Side| -> Vec<(String, bool)> {
        s.cs.iter().map(|(mn, ops)| {
            let k = key(cx, mn, ops);
            let pad = k.0 == "npad" && k.1.is_empty();
            (format!("{}\x1f{}", k.0, k.1.join("\x1e")), pad)
        }).collect()
    };
    let strip = |keys: &[(String, bool)], at: Option<&Vec<i64>>| -> (Real, BTreeMap<usize, (usize, i64)>) {
        let (mut real, mut pads, mut run): (Real, BTreeMap<usize, (usize, i64)>, Option<(usize, i64)>) = (vec![], BTreeMap::new(), None);
        for (k, (key, pad)) in keys.iter().enumerate() {
            if *pad {
                let r = run.unwrap_or((k, 0));
                let n = match at {
                    Some(at) if k + 1 < at.len() => at[k + 1] - at[k],
                    _ => 1,
                };
                run = Some((r.0, r.1 + n));
                continue;
            }
            if let Some(r) = run.take() {
                pads.insert(real.len(), r);
            }
            real.push((k, key.clone()));
        }
        if let Some(r) = run {
            pads.insert(real.len(), r);
        }
        (real, pads)
    };
    let (ka, kb) = (keys(ours), keys(orig));
    let (at_a, at_b) = (&ours.raw_addrs, &orig.raw_addrs);
    let (ra, pa) = strip(&ka, if at_a.len() == ka.len() && !at_a.is_empty() { Some(at_a) } else { None });
    let (rb, pb) = strip(&kb, if at_b.len() == kb.len() && !at_b.is_empty() { Some(at_b) } else { None });
    let xa: Vec<String> = ra.iter().map(|x| x.1.clone()).collect();
    let xb: Vec<String> = rb.iter().map(|x| x.1.clone()).collect();
    let (ia, ib) = metrics::intern(&xa, &xb);
    let (mut amap, mut other): (BTreeMap<usize, usize>, usize) = (BTreeMap::new(), 0);
    for (tag, i1, i2, j1, j2) in metrics::opcodes(&ia, &ib) {
        if matches!(tag, metrics::Tag::Equal) {
            for d in 0..i2 - i1 {
                amap.insert(i1 + d, j1 + d);
            }
        } else if !((i1 >= ra.len() || j1 >= rb.len()) && (i1 == i2 || j1 == j2)) {
            other += 1;
        }
    }
    let back: HashMap<usize, usize> = amap.iter().map(|(i, j)| (*j, *i)).collect();
    let off = |k: usize| -> i64 {
        if at_a.len() == ka.len() && !at_a.is_empty() { at_a[k.min(at_a.len() - 1)] - at_a[0] } else { k as i64 }
    };
    let mut out: Vec<(i64, i64, i64)> = vec![];
    for (i, (k, n)) in &pa {
        let j = amap.get(i).cloned().or(if *i >= ra.len() { Some(rb.len()) } else { None });
        if let Some(j) = j {
            let nb = pb.get(&j).map_or(0, |x| x.1);
            if nb != *n {
                out.push((off(*k), *n, nb));
            }
        }
    }
    for (j, (_k, n)) in &pb {
        if let Some(i) = back.get(j) {
            if !pa.contains_key(i) {
                out.push((off(ra[*i].0), 0, *n));
            }
        }
    }
    out.sort();
    PadAlignment {
        pads: out.into_iter().map(|(offset, ours, orig)| PadDiff { offset, ours, orig }).collect(),
        aligned: amap.iter().map(|(i, j)| (ra[*i].0, rb[*j].0)).collect(),
        other,
    }
}

/// c2force.py's diff_keys: our bdiff key index per listing instruction (null: data), and the key indices of ours
/// that bdiff's alignment leaves unmatched or pairs with a differing instruction.
fn diff_keys(cx: &Cx, ours: &Side, orig: &Side, va0: Option<i64>) -> (Vec<Option<usize>>, Vec<i64>) {
    let (lo, hi) = addr_range(va0);
    let rng = Rng { lo, hi, known: HashSet::new() };
    let pad = vec!["npad".to_string()];
    let (mut a, mut kidx): (Keys, Vec<Option<usize>>) = (vec![], vec![]);
    for d in &ours.dec {
        if d.0 == "db" {
            kidx.push(None);
            continue;
        }
        let k = bkey(cx, d, &rng);
        if !(k == pad && a.last() == Some(&k)) {
            a.push(k);
        }
        kidx.push(Some(a.len() - 1));
    }
    let b = bside(cx, orig, &rng).0;
    let (ia, ib) = metrics::intern(&a.iter().map(|k| bshape(cx, k)).collect::<Vec<_>>(), &b.iter().map(|k| bshape(cx, k)).collect::<Vec<_>>());
    let mut bad: std::collections::BTreeSet<i64> = std::collections::BTreeSet::new();
    for (tag, i1, i2, j1, _j2) in metrics::opcodes(&ia, &ib) {
        if matches!(tag, metrics::Tag::Equal) {
            bad.extend((0..i2 - i1).filter(|q| a[i1 + q] != b[j1 + q]).map(|q| (i1 + q) as i64));
        } else if i2 > i1 {
            bad.extend((i1..i2).map(|x| x as i64));
        } else {
            bad.insert((i1 as i64).min(a.len() as i64 - 1));
        }
    }
    (kidx, bad.into_iter().filter(|x| *x >= 0).collect())
}

const RESIDUAL_CLASSES: [&str; 9] = ["frame", "frame-kind", "icount", "layout", "order", "register", "slot", "fields", "pad"];
const FRAME_WHY: &str = "an EBP frame comes from _alloca, a stack aligned beyond 4 (`and esp, -8`: an 8-byte or __declspec(align) \
local), __try / setjmp, inline asm that names ebp, or /Oy-; c2force cannot change the frame kind \
(docs/c2/frame.md; the source construct is the lever), except the double-aligned frame on cl 17.00 x86: \
`frame FUNC align on|off|pad`, and on 14.00 / 15.00 a frame rounded up to a multiple of 8 (one unused \
4-byte slot, push ecx / pop ecx): `frame FUNC align pad` (docs/c2/c2force.md \"Frame alignment\")";

/// c2force.py's residual and residual_class: what is left after forcing, as [class, line] rows, and the --json
/// summary {class, classes, detail}. frame_point: the build has a `frame` force point.
fn residual(cx: &Cx, ours: &Side, orig: &Side, va0: Option<i64>, win: i64, frame_point: bool) -> Value {
    let frame = |x: &[(String, String)]| -> i64 {
        for i in x.iter().take(12) {
            if i.0 != "sub" {
                continue;
            }
            let t = i.1.trim();
            if let Some(r) = t.strip_prefix("esp,") {
                let r = r.trim_start();
                let v = match r.strip_prefix("0x") {
                    Some(h) if !h.is_empty() && h.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) => i64::from_str_radix(h, 16).ok(),
                    None if !r.is_empty() && r.bytes().all(|c| c.is_ascii_digit()) => r.parse::<i64>().ok(),
                    _ => None,
                };
                if let Some(v) = v {
                    return v;
                }
            }
        }
        0
    };
    let pcx = |x: &[(String, String)]| x.iter().take(6).any(|i| i.0 == "push" && i.1.trim() == "ecx") && x.iter().any(|i| i.0 == "pop" && i.1.trim() == "ecx");
    let ebp = |x: &[(String, String)]| x.iter().take(8).any(|i| {
        i.0 == "mov" && i.1.trim().strip_prefix("ebp,").map_or(false, |r| r.trim_start() == "esp")
    });
    let (a, b) = (&ours.cs, &orig.cs);
    let (fa, fb) = (frame(a), frame(b));
    let pad = if frame_point && (fb == fa + 4 || (pcx(b) && !pcx(a))) {
        "; 4 bytes more in the original may be c2's whole-program pad: `--force frame:align=pad`"
    } else {
        ""
    };
    let mut out: Vec<(&str, String)> = vec![];
    if fa != fb {
        out.push(("frame", format!("frame size: ours {} bytes, the original {} (an element more or fewer, or another size): \
`slotwant.py SRC --func F --asm-vs ORIG --diag` then `--want` (scope, share, size levers); \
elements c2 made but coloured apart or together are `csplit` / `cjoin` (`--derive colour`){}", fa, fb, pad)));
    } else if !pad.is_empty() {
        out.push(("frame", format!("the original has push ecx / pop ecx around the body and ours not{}", pad)));
    }
    let (ea, eb) = (ebp(a), ebp(b));
    if ea != eb {
        out.push(("frame-kind", format!("frame kind: {} uses ebp as its frame pointer and {} does not: {}",
            if ea { "ours" } else { "the original" }, if ea { "the original" } else { "ours" }, FRAME_WHY)));
    }
    let bp = bparts(cx, ours, orig, va0);
    let rng = address_range(ours, va0);
    let rp = rscore(cx, &bside(cx, ours, &rng).0, &bside(cx, orig, &rng).0, win);
    let pads = pad_diffs(cx, ours, orig);
    if rp.unmatched != 0 {
        out.push(("icount", format!("{} instruction(s) on one side only (instruction selection, an extra or missing load / \
store / compare, a hoisted or sunk value, a value kept in memory in one stretch: a spill split): \
`icount.py SRC --func F --asm-vs ORIG` names each one's pass and lever; a dead store kept or \
dropped: `realize.py edit SRC --func F keep:VAR`; a split: `c2trace.py regs` / `rasim want`", rp.unmatched)));
    }
    if bp.jumps != 0 {
        out.push(("layout", format!("block layout: {} aligned jump(s) to another target (the block order, a tail merged or \
copied, jump threading): `c2trace.py il --diff` for the pass, docs/c2/layout.md; post-allocation \
merges and copies: `--derive ...,flow`, `c2trace.py merges SRC --func F --pairs`", bp.jumps)));
    }
    if rp.moved != 0 {
        out.push(("order", format!("issue order: {} instruction(s) moved within a region and no order line applies: \
`schedwant.py SRC --func F --asm-vs ORIG` (the original's order per region, and --dagdiff for \
the edge that blocks it)", rp.moved)));
    }
    if rp.reads != 0 {
        out.push(("register", format!("registers: {} read(s) of another register than the value's binding, no reg / \
scratch line derived for them (the `skip` lines above say why per value): `c2trace.py regmap`, \
`rasim want`; eax/ecx/edx picks: `c2trace.py scratch --why`", rp.reads)));
    }
    if rp.fields != 0 && fa == fb {
        out.push(("fields", format!("{} aligned instruction(s) differ in a displacement or immediate (a frame offset: \
`c2trace.py slots SRC --func F --orig ORIG`; a constant or a member offset: the source's types, \
`framefields.py`)", rp.fields)));
    }
    if bp.addends != 0 {
        let mut names: Vec<&str> = vec![];
        for r in &bp.why {
            let nm = r.symbol.as_str();
            if !names.contains(&nm) {
                names.push(nm);
            }
        }
        let sg = |v: i64| format!("{}{}", if v < 0 { "-" } else { "+" }, v.abs());
        let mut cl: Vec<String> = names.iter().take(4).map(|nm| {
            let rs: Vec<&Addend> = bp.why.iter().filter(|r| r.symbol == *nm).collect();
            format!("{} {} against the original's {}{} at {}", nm,
                rs.iter().map(|r| sg(r.ours)).collect::<Vec<_>>().join("/"),
                rs.iter().map(|r| r.orig.map_or("another symbol".to_string(), sg)).collect::<Vec<_>>().join("/"),
                if rs[0].exchanged { " (exchanged)" } else { "" },
                rs.iter().map(|r| { let v = r.our_va; if v < 0 { format!("-{:#x}", -v) } else { format!("{:#x}", v) } }).collect::<Vec<_>>().join("/"))
        }).collect();
        if names.len() > 4 {
            cl.push(format!("{} more symbol(s)", names.len() - 4));
        }
        out.push(("fields", format!("{} relocated field(s) read another offset of the same symbol than the original's: {} \
(another member of the global in the source; exchanged: two loads of one global the other way \
round, their registers traded: two `scratch` / `reg` lines, or the order the source mentions \
the members in)", bp.addends, cl.join("; "))));
    }
    let pl: Vec<String> = pads["pads"].as_array().into_iter().flatten().take(4).map(|p| {
        let o = p[0].as_i64().unwrap_or(0);
        if o < 0 { format!("+0x-{:x}", -o) } else { format!("+0x{:x}", o) }
    }).collect();
    if !pl.is_empty() {
        out.push(("pad", format!("alignment pads at {}: `c2trace.py loopheads SRC --func F --orig ORIG`", pl.join(" "))));
    }
    let lines: Vec<Value> = out.iter().map(|(c, l)| json!([c, l])).collect();
    // residual_class
    let class = if bp.n == 0 {
        json!({"class": null, "classes": [], "detail": []})
    } else {
        let mut ks = out.clone();
        if rp.n == 0 && !ks.iter().any(|x| x.0 == "register") && bp.addends == 0 {
            if regdiff(cx, ours, orig) == 0 {
                ks.push(("slot", "frame slots only (rdiff 0, regdiff 0): the same instructions and registers, other \
[esp+N] / [ebp+N] offsets: elements paired or ordered another way: `slotwant.py SRC --func F \
--asm-vs ORIG` (its wants; `--emit-c2force` writes them as cjoin / csplit lines), \
`--derive slot,colour`".to_string()));
            } else {
                ks.push(("register", "registers only (rdiff 0): the same instructions, other registers: a reg or \
scratch choice not forced or refused (the lines above), or an XMM scratch (not forced)".to_string()));
            }
        }
        let ix = |c: &str| RESIDUAL_CLASSES.iter().position(|x| *x == c).unwrap_or(99);
        let mut cls: Vec<&str> = ks.iter().map(|x| x.0).collect();
        let first = cls.iter().min_by_key(|c| ix(c)).map_or("other", |c| *c);
        cls.sort_by_key(|c| ix(c));
        cls.dedup();
        json!({"class": first, "classes": cls, "detail": ks.iter().map(|x| x.1.clone()).collect::<Vec<_>>()})
    };
    json!({"lines": lines, "class": class})
}

/// One listing for the typed entry points below (crates/neartriage).
pub struct Listing<'a> {
    /// per instruction: capstone's mnemonic and operands, and whether the immediate / displacement is relocated
    pub dec: &'a [(String, String, bool, bool)],
    pub addrs: Option<&'a [i64]>,
    pub relocs: bool,
    pub symat: Option<&'a [(i64, Option<String>, Option<String>)]>,
}

fn typed(s: &Listing) -> Side {
    Side {
        dec: s.dec.to_vec(),
        addrs: match s.addrs {
            Some(a) if !a.is_empty() => a.iter().map(|x| Some(*x)).collect(),
            _ => vec![None; s.dec.len()],
        },
        relocs: s.relocs,
        has_dec: true,
        has_addrs: s.addrs.is_some_and(|a| !a.is_empty()),
        raw_addrs: s.addrs.map(<[i64]>::to_vec).unwrap_or_default(),
        symat: s.symat.map(|a| a.iter().map(|r| (r.0, (r.1.clone(), r.2.clone()))).collect()),
        cs: vec![],
    }
}

/// The image addresses (low, high) and the constants of that range `ours` holds (tsweep.address_range).
pub fn range_of(x64: bool, ours: &Listing, va0: Option<i64>) -> (i64, i64, HashSet<i64>) {
    let r = address_range(&typed(ours), va0);
    let _ = x64;
    (r.lo, r.hi, r.known)
}

/// (keys, {address: key index}, {key index: jump target address}) of one side (tsweep._bside).
pub fn keys_of(x64: bool, s: &Listing, lo: i64, hi: i64, known: &HashSet<i64>) -> (Vec<Vec<String>>, BTreeMap<i64, usize>, HashMap<usize, i64>) {
    bside(&Cx::new(x64), &typed(s), &Rng { lo, hi, known: known.clone() })
}

/// (bdiff, its addend rows).
pub fn bdiff_of(x64: bool, ours: &Listing, orig: &Listing, va0: Option<i64>) -> (i64, Vec<Addend>) {
    let p = bparts_of(x64, ours, orig, va0);
    (p.n as i64, p.why)
}

/// bdiff and its parts of two listings.
pub fn bparts_of(x64: bool, ours: &Listing, orig: &Listing, va0: Option<i64>) -> BParts {
    bparts(&Cx::new(x64), &typed(ours), &typed(orig), va0)
}

/// rdiff and its parts of two listings' keys (`keys_of` under one address range).
pub fn rparts_of(x64: bool, ka: &[Vec<String>], kb: &[Vec<String>], win: i64) -> RParts {
    rscore(&Cx::new(x64), &ka.to_vec(), &kb.to_vec(), win)
}

/// regdiff: (mnemonic, operands) rows in capstone's form, aligned on mnemonic and registers.
pub fn regdiff_of(x64: bool, ours: &[(String, String)], orig: &[(String, String)]) -> usize {
    regdiff_rows(&Cx::new(x64), ours, orig)
}

/// (mnemonic, registers) of one instruction, ("npad", []) for an alignment pad (tsweep._key).
pub fn key_of(x64: bool, mn: &str, ops: &str) -> (String, Vec<String>) {
    static CX: [OnceLock<Cx>; 2] = [OnceLock::new(), OnceLock::new()];
    key(CX[usize::from(x64)].get_or_init(|| Cx::new(x64)), mn, ops)
}

/// The registers each operand of a bdiff key names (tsweep._bshape).
pub fn shape_of(x64: bool, k: &[String]) -> (String, Vec<Vec<String>>) {
    let cx = Cx::new(x64);
    (k.first().cloned().unwrap_or_default(), k.iter().skip(1).map(|o| cx.regs(o)).collect())
}

/// tsweep.rdiff: bdiff up to register and frame-slot choice and the scheduler's moves.
pub fn rdiff_of(x64: bool, ours: &Listing, orig: &Listing, va0: Option<i64>) -> i64 {
    let (cx, a, b) = (Cx::new(x64), typed(ours), typed(orig));
    let rng = address_range(&a, va0);
    rscore(&cx, &bside(&cx, &a, &rng).0, &bside(&cx, &b, &rng).0, 8)["n"].as_i64().unwrap_or(0)
}

/// Where our code differs: the key's index per instruction of ours (None: data), and the keys the alignment leaves alone or
/// pairs with another instruction (the original's extra ones by where they would sit), sorted.
pub fn differing(x64: bool, ours: &Listing, orig: &Listing, va0: Option<i64>) -> (Vec<Option<usize>>, Vec<i64>) {
    diff_keys(&Cx::new(x64), &typed(ours), &typed(orig), va0)
}

/// What kind of difference is left between two listings.
#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct Residual {
    /// the first of RESIDUAL_CLASSES that applies, `other`, or None at bdiff 0
    pub class: Option<String>,
    pub classes: Vec<String>,
    /// one line per class, with the tool for it
    pub detail: Vec<String>,
    /// the lines a report prints: `detail` without what only the class says (registers only, slots only)
    #[serde(skip)]
    pub lines: Vec<String>,
}

/// cs: each side's instructions as text (regdiff's rows); frame_point: the build can force a frame's alignment.
pub fn residual_of(x64: bool, ours: (&Listing, &[(String, String)]), orig: (&Listing, &[(String, String)]), va0: Option<i64>, frame_point: bool) -> Residual {
    let with = |s: (&Listing, &[(String, String)])| Side { cs: s.1.to_vec(), ..typed(s.0) };
    let v = residual(&Cx::new(x64), &with(ours), &with(orig), va0, 8, frame_point);
    let strs = |v: &Value| v.as_array().into_iter().flatten().filter_map(|x| x.as_str().map(String::from)).collect::<Vec<_>>();
    let c = &v["class"];
    Residual {
        class: c["class"].as_str().map(String::from),
        classes: strs(&c["classes"]),
        detail: strs(&c["detail"]),
        lines: v["lines"].as_array().into_iter().flatten().filter_map(|x| x[1].as_str().map(String::from)).collect(),
    }
}

/// An alignment pad one side has: (our offset, our bytes, the original's bytes).
pub type Pad = (i64, i64, i64);
/// The pads that differ, and the number of other differing stretches.
pub fn pads_of(x64: bool, ours: &Listing, orig: &Listing) -> (Vec<Pad>, i64) {
    let v = pad_diffs(&Cx::new(x64), &typed(ours), &typed(orig));
    let n = |v: &Value| v.as_i64().unwrap_or(0);
    (v["pads"].as_array().into_iter().flatten().map(|p| (n(&p[0]), n(&p[1]), n(&p[2]))).collect(), n(&v["other"]))
}

/// IN {x64, va0, win, want: [b | r | reg ..], ours: SIDE, orig: SIDE} or {x64, win, ka: [[key ..]], kb} (_rscore)
/// SIDE {dec: [[mnemonic, operands, imm_sym, mem_sym]], addrs: [..] | null, relocs, has_dec, symat: [[address, imm
/// symbol, disp symbol]] | null, cs: [[mnemonic, operands]] (regdiff's rows)}
pub fn answer(inp: &Value) -> Result<Value, String> {
    let cx = Cx::new(inp["x64"].as_bool().unwrap_or(false));
    let win = inp["win"].as_i64().unwrap_or(8);
    if inp["ka"].is_array() {
        let keys = |v: &Value| -> Keys {
            v.as_array().into_iter().flatten().map(|k| k.as_array().into_iter().flatten().map(|x| x.as_str().unwrap_or("").to_string()).collect()).collect()
        };
        let (ka, kb) = (keys(&inp["ka"]), keys(&inp["kb"]));
        if ka.iter().chain(kb.iter()).any(|k| k.is_empty()) {
            return Err("an empty key".to_string());
        }
        return Ok(json!({"r": rscore(&cx, &ka, &kb, win)}));
    }
    let (ours, orig) = (side(&inp["ours"]), side(&inp["orig"]));
    let va0 = inp["va0"].as_i64();
    let want: Vec<&str> = inp["want"].as_array().into_iter().flatten().filter_map(|x| x.as_str()).collect();
    let mut out = json!({});
    if want.contains(&"residual") {
        out["residual"] = residual(&cx, &ours, &orig, va0, win, inp["frame_point"].as_bool().unwrap_or(false));
    }
    if want.contains(&"pads") {
        out["pads"] = pad_diffs(&cx, &ours, &orig);
    }
    if want.contains(&"diffkeys") {
        let (kidx, bad) = diff_keys(&cx, &ours, &orig, va0);
        out["diffkeys"] = json!({"kidx": kidx, "bad": bad});
    }
    if want.contains(&"b") {
        out["b"] = json!(bparts(&cx, &ours, &orig, va0));
    }
    if want.contains(&"r") {
        let rng = address_range(&ours, va0);
        out["r"] = json!(rscore(&cx, &bside(&cx, &ours, &rng).0, &bside(&cx, &orig, &rng).0, win));
    }
    if want.contains(&"reg") {
        out["reg"] = json!(regdiff(&cx, &ours, &orig));
    }
    Ok(out)
}
