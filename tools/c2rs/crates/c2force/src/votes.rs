//! What the original's code says about values our compile keeps elsewhere, and which inline decisions may differ: the
//! derive's candidates that need no compile.

use serde_json::{json, Value};
use std::collections::BTreeMap;

type Ins = (String, String);

/// Constants (`k<value>`) the original holds in a register where ours has an immediate, in aligned instructions: (constant,
/// register, votes), in the order first seen.
pub fn unspill(ours: &[Ins], orig: &[Ins]) -> Vec<(String, String, u64)> {
    let two = regex::Regex::new(r"^\s*(st\(\d\))\s*,\s*(st\(\d\))\s*$").unwrap();
    let side = |v: &[Ins]| -> Vec<(String, Vec<String>)> {
        v.iter().map(|x| {
            let (mn, mut ops) = (x.0.to_lowercase(), x.1.to_lowercase());
            if let Some(m) = two.captures(&ops).filter(|_| mn.starts_with('f')) {
                ops = if &m[1] == "st(0)" { m[2].to_string() } else { m[1].to_string() };
            }
            let l = if ops.trim().is_empty() { vec![] } else { ops.split(',').map(|o| o.trim().to_string()).collect() };
            (mn, l)
        }).collect()
    };
    let (ours, orig) = (side(ours), side(orig));
    let key = |x: &(String, Vec<String>)| format!("{}\x1f{}", x.0, x.1.iter().map(|o| if o.contains('[') { "M" } else { "V" }).collect::<Vec<_>>().join("\x1f"));
    let (a, b): (Vec<String>, Vec<String>) = (ours.iter().map(key).collect(), orig.iter().map(key).collect());
    let (x, y) = metrics::intern(&a, &b);
    let imm = regex::Regex::new(r"^-?(?:0x[0-9a-f]+|\d+)$").unwrap();
    let reg = regex::Regex::new(r"^(?:e?[abcd]x|[abcd][lh]|e?si|e?di|e?bp|e?sp)$").unwrap();
    let mut votes: Vec<(String, String, u64)> = vec![];
    for (tag, i1, i2, j1, j2) in metrics::opcodes(&x, &y) {
        if !matches!(tag, metrics::Tag::Equal | metrics::Tag::Replace) || i2 - i1 != j2 - j1 {
            continue;
        }
        for (i, j) in (i1..i2).zip(j1..j2) {
            if a[i] != b[j] {
                continue;
            }
            for (p, q) in ours[i].1.iter().zip(orig[j].1.iter()) {
                if !(imm.is_match(p) && reg.is_match(q)) {
                    continue;
                }
                let (neg, t) = match p.strip_prefix('-') { Some(t) => (true, t), None => (false, p.as_str()) };
                let v = match t.strip_prefix("0x") {
                    Some(h) => i128::from_str_radix(h, 16),
                    None => t.parse::<i128>(),
                };
                let Ok(v) = v else { continue };
                let v = if neg { -v } else { v };
                let w: u32 = match q.as_str() {
                    "al" | "bl" | "cl" | "dl" | "ah" | "bh" | "ch" | "dh" => 8,
                    "ax" | "bx" | "cx" | "dx" | "si" | "di" | "bp" => 16,
                    _ => 32,
                };
                let mut v = v & ((1i128 << w) - 1);
                if v >= 1i128 << (w - 1) {
                    v -= 1i128 << w;
                }
                let wide = match q.as_str() {
                    "al" | "ah" | "ax" => "eax", "bl" | "bh" | "bx" => "ebx", "cl" | "ch" | "cx" => "ecx", "dl" | "dh" | "dx" => "edx",
                    "si" => "esi", "di" => "edi", "bp" => "ebp", r => r,
                };
                let k = format!("k{}", v);
                match votes.iter_mut().find(|e| e.0 == k && e.1 == wide) {
                    Some(e) => e.2 += 1,
                    None => votes.push((k, wide.to_string(), 1)),
                }
            }
        }
    }
    votes
}

/// A value's register read as memory in the original, per aligned instruction. ours, orig: normalised (regmap); ops: the
/// values in each instruction's registers; pairs: the alignment, with our instruction's offset. -> (value, memory votes,
/// register votes)
pub fn spill(ours: &[Ins], orig: &[Ins], ops: &BTreeMap<i64, Vec<(String, String)>>, pairs: &[(usize, usize, i64)]) -> Vec<(String, u64, u64)> {
    let reg = regex::Regex::new(r"^(?:\b(?:e?[abcd]x|[abcd][lh]|e?si|e?di|e?bp|e?sp|xmm[0-7]|mm[0-7])\b|\bst\(\d\))$").unwrap();
    let stack = regex::Regex::new(r"^(?:\w+ ptr )?\[(?:esp|ebp)(?: [+-] (?:0x)?[0-9a-f]+)?\]$").unwrap();
    let base = regex::Regex::new(r"\[(e[a-d]x|e[sd]i|ebp)(?: [+-] |\])").unwrap();
    fn wide(r: &str) -> String {
        let r = r.to_lowercase();
        if r.starts_with("xmm") {
            return r.chars().take(4).collect();
        }
        match r.as_str() {
            "al" | "ah" | "ax" => "eax", "bl" | "bh" | "bx" => "ebx", "cl" | "ch" | "cx" => "ecx", "dl" | "dh" | "dx" => "edx",
            "si" => "esi", "di" => "edi", "bp" => "ebp", x => x,
        }.to_string()
    }
    let int = |r: &str| !(r.starts_with("xmm") || r.starts_with("mm") || r.starts_with("st("));
    fn reloaded(seq: &[(String, String)], j: usize, r: &str, reg: &regex::Regex, stack: &regex::Regex) -> bool {
        let lo = j.saturating_sub(6);
        for q in (lo..j).rev() {
            let (mn, ops) = &seq[q];
            let dst = ops.split(',').next().unwrap_or("").trim();
            if reg.is_match(dst) && wide(dst) == r {
                let src = ops.split_once(',').map_or("", |x| x.1.trim());
                if mn == "mov" && reg.is_match(src) {
                    return reloaded(seq, q, &wide(src), reg, stack);
                }
                return mn == "mov" && stack.is_match(src);
            }
        }
        false
    }
    let mut votes: Vec<(String, u64, u64)> = vec![];
    let mut vote = |name: &str, mem: bool| {
        let k = match votes.iter().position(|e| e.0 == name) {
            Some(k) => k,
            None => { votes.push((name.to_string(), 0, 0)); votes.len() - 1 }
        };
        if mem { votes[k].1 += 1 } else { votes[k].2 += 1 }
    };
    for &(i, j, off) in pairs {
        let (Some(a), Some(b), Some(vars)) = (ours.get(i), orig.get(j), ops.get(&off)) else { continue };
        if a.0 != b.0 {
            continue;
        }
        let (xa, xb): (Vec<&str>, Vec<&str>) = (a.1.split(',').map(|x| x.trim()).collect(), b.1.split(',').map(|x| x.trim()).collect());
        if xa.len() != xb.len() {
            continue;
        }
        for (k, x) in xa.iter().enumerate() {
            if let (Some(ma), Some(mb)) = (base.captures(x), base.captures(xb[k])) {
                for v in vars {
                    let (r, name) = (v.0.as_str(), v.1.as_str());
                    if r == &ma[1] && int(r) {
                        vote(name, reloaded(orig, j, &mb[1], &reg, &stack) && !reloaded(ours, i, r, &reg, &stack));
                    }
                }
                continue;
            }
            if !reg.is_match(x) {
                continue;
            }
            for v in vars {
                let (r, name) = (v.0.as_str(), v.1.as_str());
                if r != wide(x) || !int(r) {
                    continue;
                }
                if stack.is_match(xb[k]) {
                    vote(name, true);
                } else if reg.is_match(xb[k]) {
                    let used = k > 0 || !["mov", "lea", "movzx", "movsx", "pop", "setne", "sete"].contains(&a.0.as_str());
                    vote(name, used && reloaded(orig, j, &wide(xb[k]), &reg, &stack) && !reloaded(ours, i, r, &reg, &stack));
                }
            }
        }
    }
    votes
}

/// A call site the inliner weighed, for the inline derive.
#[derive(Clone, Debug, Default)]
pub struct Weighed {
    pub callee: String,
    pub inlined: bool,
    /// the cost model said no
    pub refused: bool,
    pub depth: i64,
    pub seq: i64,
    /// how far its body's size and its line are from the nearest call only the original makes
    pub fit: (i64, i64),
    /// instructions of its out-of-line copy (0: none)
    pub size: i64,
}

/// What the alignment says about calls.
#[derive(Clone, Debug, Default)]
pub struct Gaps {
    /// the original makes calls ours does not
    pub near: bool,
    /// callees only ours calls
    pub names: Vec<String>,
    /// stretches where ours is longer, shorter
    pub more: bool,
    pub less: bool,
    /// instructions ours has more than the original
    pub net: i64,
}

/// A trial: this site (or, plain, every site of its callee) inlined or not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Trial {
    pub site: usize,
    pub plain: bool,
    pub yes: bool,
}

/// The inline derive's trials, best first.
pub fn inline(sites: &[Weighed], g: &Gaps) -> Vec<Trial> {
    let of = |want: bool| -> Vec<usize> { (0..sites.len()).filter(|&k| if want { sites[k].inlined } else { !sites[k].inlined && sites[k].refused }).collect() };
    let (inl, kept) = (of(true), of(false));
    let mut out = vec![];
    if g.near {
        let mut v = inl.clone();
        v.sort_by_key(|&k| (sites[k].fit, sites[k].depth, sites[k].seq));
        out.extend(v.into_iter().map(|site| Trial { site, plain: false, yes: false }));
    }
    out.extend(kept.iter().filter(|&&k| g.names.contains(&sites[k].callee)).map(|&site| Trial { site, plain: false, yes: true }));
    let no = g.net > 0 || g.more;
    let from: &[usize] = if no { &inl } else if g.net < 0 || g.less { &kept } else { &[] };
    let mut plain: Vec<usize> = vec![];
    for &k in from {
        if sites[k].size >= 3 && !plain.iter().any(|&p| sites[p].callee == sites[k].callee) {
            plain.push(k);
        }
    }
    plain.sort_by_key(|&k| ((sites[k].size - g.net.abs()).abs(), -sites[k].size, sites[k].seq));
    out.extend(plain.into_iter().take(4).map(|site| Trial { site, plain: true, yes: !no }));
    if no {
        let mut top: Vec<usize> = inl.iter().copied().filter(|&k| sites[k].depth == 1 && sites[k].size >= 3).collect();
        top.sort_by_key(|&k| (-sites[k].size, sites[k].seq));
        out.extend(top.into_iter().take(4).map(|site| Trial { site, plain: false, yes: false }));
    }
    out
}

fn rows(v: &Value) -> Result<Vec<Ins>, String> {
    v.as_array().ok_or("no listing")?.iter().map(|x| Ok((x[0].as_str().ok_or("mn")?.to_string(), x[1].as_str().ok_or("ops")?.to_string()))).collect()
}

/// The saved questions' form of each; tools/c2force.py's x64 run asks the last one.
pub fn unspill_json(inp: &Value) -> Result<Value, String> {
    Ok(json!(unspill(&rows(&inp["ours"])?, &rows(&inp["orig"])?)))
}

pub fn spill_json(inp: &Value) -> Result<Value, String> {
    let offs: Vec<i64> = inp["offs"].as_array().ok_or("offs")?.iter().filter_map(Value::as_i64).collect();
    let mut pairs = vec![];
    for p in inp["pairs"].as_array().ok_or("pairs")? {
        let (i, j) = (p[0].as_u64().ok_or("pair")? as usize, p[1].as_u64().ok_or("pair")? as usize);
        pairs.push((i, j, *offs.get(i).ok_or("a pair outside the listings")?));
    }
    let ops = inp["ops"].as_object().into_iter().flatten().filter_map(|(o, l)| Some((o.parse().ok()?, rows(l).ok()?))).collect();
    Ok(json!(spill(&rows(&inp["ours"])?, &rows(&inp["orig"])?, &ops, &pairs)))
}

pub fn inline_json(inp: &Value) -> Value {
    let (b, i) = (|v: &Value| v.as_bool().unwrap_or(false), |v: &Value| v.as_i64().unwrap_or(0));
    let sites: Vec<Weighed> = inp["sites"].as_array().into_iter().flatten().map(|s| {
        let callee = s["callee"].as_str().unwrap_or("").to_string();
        Weighed { inlined: b(&s["inlined"]), refused: b(&s["costfalse"]), depth: i(&s["depth"]), seq: i(&s["seq"]), fit: (i(&s["fit"][0]), i(&s["fit"][1])), size: i(&inp["size"][&callee]), callee }
    }).collect();
    let g = Gaps { near: b(&inp["near"]), names: inp["names"].as_array().into_iter().flatten().filter_map(|x| x.as_str().map(String::from)).collect(), more: b(&inp["more"]),
        less: b(&inp["less"]), net: i(&inp["net"]) };
    json!(inline(&sites, &g).iter().map(|t| json!([t.site, t.plain, if t.yes { "yes" } else { "no" }])).collect::<Vec<_>>())
}
