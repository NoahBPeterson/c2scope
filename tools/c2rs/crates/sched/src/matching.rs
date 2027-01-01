//! Where the original has a region's instructions (schedwant.py): our /FAsc listing aligned with the original's
//! `VA mnemonic operands` rows, and each scheduled tuple placed in ours by its offset in the final IL.

use crate::x86log::Tid;
use indexmap::IndexMap;
use neartriage::util::matched;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::LazyLock;

/// (mnemonic, operands)
pub type Ins = (String, String);

const REG: &str = r"\b(e[a-d]x|e[sd]i|ebp|[a-d][lhx]|[sd]il?|bp|xmm\d+|mm\d|st\(?\d?\)?|r[a-d]x|r[sd]i|rbp|r(?:8|9|1[0-5])[dwb]?|bpl)\b";
static REG_RX: LazyLock<Regex> = LazyLock::new(|| Regex::new(REG).expect("a constant pattern"));
static TKEY_RX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(e[a-d]x|e[sd]i|ebp|[a-d][lhx]|xmm\d+|r[a-d]x|r[sd]i|rbp|r(?:8|9|1[0-5])[dwb]?|[sd]il|bpl)[=:]").expect("a constant pattern")
});
static ESP_RX: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\[esp \+ (?:0x)?[0-9a-f]+\]|\[esp\]").expect("a constant pattern"));
static ESPF_RX: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\[esp(?: \+ ((?:0x)?[0-9a-f]+))?\]").expect("a constant pattern"));
static SPACE_RX: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\s+").expect("a constant pattern"));
static DIGITS_END: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\d+$").expect("a constant pattern"));

pub type Key = (String, BTreeSet<String>);

/// (mnemonic, registers) of a pre-schedule tuple's text.
pub fn tkey(text: &str) -> Key {
    let (op, ops) = text.split_once('|').unwrap_or((text, ""));
    let mn = op.split_whitespace().next().unwrap_or("?");
    let mn = match mn {
        "_epop" => "pop",
        "_epush" => "push",
        x => x,
    };
    let regs = if mn == "call" { BTreeSet::new() } else { TKEY_RX.captures_iter(ops).map(|c| c[1].to_string()).collect() };
    (mn.to_string(), regs)
}

pub fn okey(ins: &Ins) -> Key {
    let regs = if ins.0 == "call" {
        BTreeSet::new()
    } else {
        REG_RX.captures_iter(&ins.1).map(|c| c[1].to_string()).filter(|r| r != "esp" && r != "rsp").collect()
    };
    (ins.0.clone(), regs)
}

/// An instruction with its registers masked and its esp offsets too (the same push depth is not the same esp offset
/// once a pop or push issues elsewhere); other displacements and immediates kept: `mov [r+4], r`.
fn oshape(ins: &Ins) -> Ins {
    let ops = ins.1.to_lowercase();
    let ops = ESP_RX.replace_all(&ops, "[esp+N]");
    (ins.0.clone(), REG_RX.replace_all(&ops, "r").replace("[esp+n]", "[esp+N]"))
}

fn num(s: &str) -> i64 {
    let s = s.trim();
    match s.strip_prefix("0x") {
        Some(h) => i64::from_str_radix(h, 16).unwrap_or(0),
        None => s.parse().unwrap_or(0),
    }
}

/// The push depth before each instruction of a listing, walked in listing order: push / pop, sub / add esp; after a
/// ret the most common depth so far. Only an estimate across branches, but the same estimate on both sides.
fn esp_depths(instrs: &[Ins]) -> Vec<i64> {
    let mut d = 0i64;
    let mut seen: IndexMap<i64, usize> = IndexMap::new();
    let mut out = vec![];
    for (mn, ops) in instrs {
        out.push(d);
        *seen.entry(d).or_insert(0) += 1;
        let o = ops.to_lowercase().replace(' ', "");
        let imm = o.strip_prefix("esp,").filter(|x| {
            x.strip_prefix("0x").map_or(!x.is_empty() && x.bytes().all(|c| c.is_ascii_digit()), |h| !h.is_empty() && h.bytes().all(|c| c.is_ascii_hexdigit()))
        });
        match (mn.as_str(), imm) {
            ("push", _) => d += 4,
            ("pop", _) => d -= 4,
            ("sub", Some(i)) => d += num(i),
            ("add", Some(i)) => d -= num(i),
            ("ret", _) => d = first_max(seen.iter().map(|(k, v)| (*k, *v))).unwrap_or(0),
            _ => {}
        }
    }
    out
}

/// The most common key, the first one among equals.
fn first_max<K>(it: impl Iterator<Item = (K, usize)>) -> Option<K> {
    let mut best: Option<(K, usize)> = None;
    for (k, v) in it {
        if best.as_ref().is_none_or(|b| v > b.1) {
            best = Some((k, v));
        }
    }
    best.map(|b| b.0)
}

fn norm(ins: &Ins) -> Ins {
    (ins.0.to_lowercase(), SPACE_RX.replace_all(&ins.1.to_lowercase(), " ").trim().to_string())
}

/// norm's text with each esp offset read as a frame offset (offset - push depth); registers kept.
fn ftext(ins: &Ins, depth: i64) -> Ins {
    let (mn, ops) = norm(ins);
    let ops = ESPF_RX.replace_all(&ops, |c: &regex::Captures| format!("[f{}]", c.get(1).map_or(0, |m| num(m.as_str())) - depth));
    (mn, ops.into_owned())
}

/// oshape with each esp offset read as a frame offset: the same stack slot reads the same when a pop or push issues
/// elsewhere ([esp+0x28] after two pops is [esp+0x30] before them).
fn fshape(ins: &Ins, depth: i64) -> Ins {
    let ops = ins.1.to_lowercase();
    let ops = ESPF_RX.replace_all(&ops, |c: &regex::Captures| format!("[f{}]", c.get(1).map_or(0, |m| num(m.as_str())) - depth));
    (ins.0.clone(), REG_RX.replace_all(&ops, "r").into_owned())
}

/// What want_from_listing compares of a whole listing, made once per listing.
pub struct Keys {
    norm: Vec<Ins>,
    depths: Vec<i64>,
    ftext: Vec<Ins>,
    fshape: Vec<Ins>,
    oshape: Vec<Ins>,
    okey: Vec<Key>,
}

impl Keys {
    pub fn of(instrs: &[Ins]) -> Keys {
        let n: Vec<Ins> = instrs.iter().map(norm).collect();
        let d = esp_depths(instrs);
        Keys {
            ftext: instrs.iter().zip(&d).map(|(x, &d)| ftext(x, d)).collect(),
            fshape: instrs.iter().zip(&d).map(|(x, &d)| fshape(x, d)).collect(),
            oshape: n.iter().map(oshape).collect(),
            okey: n.iter().map(okey).collect(),
            norm: n,
            depths: d,
        }
    }
}

/// {our listing index: orig index} over the equal blocks of an alignment on (mnemonic, registers); `text`: on the
/// whole instruction text first, the gaps between its blocks then on (mnemonic, registers) (x64: in a short function
/// `mov [rcx], r8d` and `mov [rcx+4], r8d` have one key, and a store moved past them anchors wrongly).
pub fn anchor_map(ours: &[Ins], orig: &[Ins], text: bool) -> std::collections::BTreeMap<usize, usize> {
    let a: Vec<Key> = ours.iter().map(okey).collect();
    let b: Vec<Key> = orig.iter().map(okey).collect();
    if !text {
        return matched(&a, &b).into_iter().collect();
    }
    let ta: Vec<Ins> = ours.iter().map(norm).collect();
    let tb: Vec<Ins> = orig.iter().map(norm).collect();
    let mut m = std::collections::BTreeMap::new();
    let (mut pi, mut pj) = (0, 0);
    let pairs = matched(&ta, &tb);
    let mut k = 0;
    while k <= pairs.len() {
        let (i, j) = pairs.get(k).copied().unwrap_or((a.len(), b.len()));
        if i >= pi && j >= pj {
            for (x, y) in matched(&a[pi..i], &b[pj..j]) {
                m.insert(pi + x, pj + y);
            }
        }
        if k == pairs.len() {
            break;
        }
        m.insert(i, j);
        (pi, pj) = (i + 1, j + 1);
        k += 1;
    }
    m
}

/// A region as the matching reads it.
pub struct Matchable<'a> {
    /// the nodes in the trace's order of first readiness
    pub nodes: Vec<Tid>,
    pub lex: &'a dyn Fn(Tid) -> i64,
    pub text: &'a dyn Fn(Tid) -> Option<String>,
    /// the issued order
    pub order: &'a [Tid],
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Wanted {
    pub order: Vec<Tid>,
    /// the original window's start
    pub start: usize,
    pub matched: usize,
}

/// What want_from_listing also learns of a region.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Placement {
    /// instructions of our stretch and of the original's between the aligned instructions at its ends
    pub window: Option<(usize, usize)>,
    /// each matched node's (our instruction, the original's)
    pub pair: IndexMap<Tid, (Ins, Ins)>,
    /// {node: original listing index}
    pub matches: IndexMap<Tid, usize>,
    /// {node: our code offset}
    pub offs: IndexMap<Tid, i64>,
}

fn counts(v: &[Key]) -> HashMap<&Key, usize> {
    let mut c = HashMap::new();
    for k in v {
        *c.entry(k).or_insert(0) += 1;
    }
    c
}

fn common(window: &[Key], want: &HashMap<&Key, usize>) -> usize {
    counts(window).iter().map(|(k, n)| (*n).min(want.get(k).copied().unwrap_or(0))).sum()
}

/// The original's order of this region's instructions by (mnemonic, registers). With our listing (`ours`, `amap`) the
/// region is found in our code (its issued order) and the window is the original's code aligned with it; otherwise the
/// closest window by multiset.
pub fn want_from_orig(reg: &Matchable, orig: &[Ins], ours: Option<(&[Ins], &std::collections::BTreeMap<usize, usize>)>) -> Option<Wanted> {
    let keys: IndexMap<Tid, Key> = reg.nodes.iter().map(|&t| (t, tkey(&(reg.text)(t).unwrap_or_else(|| "?".into())))).collect();
    let n = keys.len();
    let ok: Vec<Key> = orig.iter().map(okey).collect();
    let vals: Vec<Key> = keys.values().cloned().collect();
    let want = counts(&vals);
    let mut starts: Vec<usize> = (0..(ok.len() as i64 - n as i64 + 1).max(1) as usize).collect();
    if let Some((ours, amap)) = ours {
        let seq: Vec<&Key> = reg.order.iter().filter_map(|t| keys.get(t)).collect();
        let ko: Vec<Key> = ours.iter().map(okey).collect();
        let mut cand = vec![];
        for s in 0..(ko.len() + 1).saturating_sub(n) {
            if common(&ko[s..s + n], &want) + 1 >= n {
                cand.push((ko[s..s + n].iter().zip(&seq).filter(|(x, y)| x == *y).count(), s));
            }
        }
        cand.sort_by(|a, b| b.cmp(a));
        let &(best, s0) = cand.first()?;
        if cand.get(1).is_some_and(|x| x.0 == best) {
            return None; // two equally good places in our code: ambiguous
        }
        let near: Vec<i64> = (s0.saturating_sub(8)..ko.len().min(s0 + n + 8))
            .filter_map(|k| amap.get(&k).map(|&v| v as i64 - (k as i64 - s0 as i64)))
            .collect();
        let mut c: IndexMap<i64, usize> = IndexMap::new();
        for x in near {
            *c.entry(x).or_insert(0) += 1;
        }
        let c = first_max(c.into_iter())?;
        starts = (c - 2..c + 3).filter(|&x| x >= 0 && x <= ok.len() as i64 - n as i64).map(|x| x as usize).collect();
    }
    let window = |s: usize| &ok[s.min(ok.len())..(s + n).min(ok.len())];
    let mut best: Option<(usize, usize)> = None;
    for s in starts {
        let sc = common(window(s), &want);
        if best.is_none_or(|b| sc > b.0) {
            best = Some((sc, s));
        }
    }
    let unknown = keys.values().filter(|k| k.0 == "?").count(); // nodes without IL text (labels, pseudo-ops)
    let (sc, s) = best.filter(|b| b.0 + unknown >= n)?;
    let mut pool: Vec<Tid> = reg.nodes.clone();
    pool.sort_by_key(|&t| (reg.lex)(t));
    let mut order: Vec<Tid> = vec![];
    for k in window(s) {
        if let Some(&m) = pool.iter().find(|&&t| &keys[&t] == k && !order.contains(&t)) {
            order.push(m);
        }
    }
    let rest: Vec<Tid> = pool.iter().copied().filter(|t| !order.contains(t)).collect();
    order.extend(rest);
    Some(Wanted { order, start: s, matched: sc })
}

/// Our listing as the matching reads it: capstone's text of each instruction and its offset.
pub struct Ours<'a> {
    pub cs: &'a [Ins],
    pub addrs: &'a [i64],
    pub keys: Keys,
}

impl<'a> Ours<'a> {
    pub fn new(cs: &'a [Ins], addrs: &'a [i64]) -> Ours<'a> {
        Ours { cs, addrs, keys: Keys::of(cs) }
    }
}

const NEAR: i64 = 8;

/// The original's order of this region's instructions, read through our listing: each node's tuple is placed at its
/// offset in our final code (offmap, from @Encode@4) and that instruction is matched to one of the original's, around
/// the place anchor_map aligns it with (the nearest anchored neighbour's diagonal): the same text there; else the same
/// text at most 8 instructions away (an instruction the original issues elsewhere); else the instruction there when it
/// has the same mnemonic (other registers: an allocation difference, not the order); else the same mnemonic and
/// registers nearby. The matched nodes are put in the original's order in the slots they have in the traced order;
/// nodes the final code dropped or changed (a load folded into a cmp, a label) keep their slot. None: the region
/// cannot be placed. `loose` (x64): the same mnemonic nearby too.
pub fn want_from_listing(reg: &Matchable, offmap: &HashMap<Tid, i64>, ours: &Ours, orig: &Keys, orig_rows: &[Ins],
                         amap: &std::collections::BTreeMap<usize, usize>, loose: bool) -> (Option<Wanted>, Placement) {
    let mut pl = Placement::default();
    let at: HashMap<i64, usize> = ours.addrs.iter().enumerate().map(|(i, &o)| (o, i)).collect();
    let mut pos: IndexMap<Tid, usize> = reg.order.iter().filter_map(|&t| Some((t, *at.get(offmap.get(&t)?)?))).collect();
    // a node with no code of its own (an x87 OPPAREN, a pseudo-op) has the offset of the next instruction: when another
    // node of that offset is the instruction (its mnemonic), only that one is matched there, and the pseudo node keeps
    // its slot like any unmatched node. Matched too, it took a second original instruction of the same text (M&B
    // 0x49ebd0, 0x4dc350)
    let mut grp: IndexMap<usize, Vec<Tid>> = IndexMap::new();
    for (&t, &p) in &pos {
        grp.entry(p).or_default().push(t);
    }
    let mn = |t: Tid| -> String {
        match (reg.text)(t).filter(|x| !x.is_empty()) {
            Some(x) => DIGITS_END.replace(&x.split_whitespace().next().unwrap_or("").trim_start_matches('_').to_lowercase(), "").into_owned(),
            None => "?".into(),
        }
    };
    for (p, ts) in &grp {
        if ts.len() > 1 {
            let real: Vec<Tid> = ts.iter().copied().filter(|&t| mn(t) == ours.cs[*p].0.to_lowercase()).collect();
            if let [r] = real[..] {
                for &t in ts.iter().filter(|&&t| t != r) {
                    pos.shift_remove(&t);
                }
            }
        }
    }
    if pos.len() < 2 || amap.is_empty() {
        return (None, pl);
    }
    let anchors: Vec<usize> = amap.keys().copied().collect();
    let diag = |p: usize| -> Option<i64> {
        let k = anchors.partition_point(|&x| x < p);
        let a = [k.checked_sub(1), Some(k)].into_iter().flatten().filter_map(|i| anchors.get(i).copied())
            .min_by_key(|&x| (x as i64 - p as i64).abs())?;
        ((a as i64 - p as i64).abs() <= 2 * NEAR).then(|| p as i64 + amap[&a] as i64 - a as i64)
    };
    let on = &orig.norm;
    let len = on.len() as i64;
    let mine: HashMap<Tid, Ins> = pos.iter().map(|(&t, &p)| (t, norm(&ours.cs[p]))).collect();
    let dj: HashMap<Tid, Option<i64>> = pos.iter().map(|(&t, &p)| (t, diag(p))).collect();
    let mut used: HashSet<i64> = HashSet::new();
    let mut found: IndexMap<Tid, i64> = IndexMap::new();
    // text compared with each esp offset read as a frame offset (offset minus the push depth): where ours issues a pop
    // or push elsewhere, [esp+0x28] after two pops is the original's [esp+0x30], and an equal raw text can be another
    // slot (M&B 0x43f560)
    let tm: HashMap<Tid, Ins> = pos.iter().map(|(&t, &p)| (t, ftext(&ours.cs[p], ours.keys.depths[p]))).collect();
    let fm: HashMap<Tid, Ins> = pos.iter().map(|(&t, &p)| (t, fshape(&ours.cs[p], ours.keys.depths[p]))).collect();
    let om: HashMap<Tid, Ins> = pos.keys().map(|&t| (t, oshape(&mine[&t]))).collect();
    let mut ts: Vec<Tid> = pos.keys().copied().filter(|t| dj[t].is_some()).collect();
    ts.sort_by_key(|t| pos[t]);
    let nearby = |j: i64| (j - NEAR).max(0)..len.min(j + NEAR + 1);
    // one step: in place (`far` false) or nearby, by equality of `same(t, j)`
    let step = |far: bool, same: &dyn Fn(Tid, usize) -> bool, found: &mut IndexMap<Tid, i64>, used: &mut HashSet<i64>| {
        for &t in &ts {
            if found.contains_key(&t) {
                continue;
            }
            let Some(d) = dj[&t] else { continue };
            let pick = if far {
                nearby(d).filter(|j| !used.contains(j) && same(t, *j as usize)).min_by_key(|j| (j - d).abs())
            } else {
                (0 <= d && d < len && !used.contains(&d) && same(t, d as usize)).then_some(d)
            };
            if let Some(j) = pick {
                found.insert(t, j);
                used.insert(j);
            }
        }
    };
    let text = |t: Tid, j: usize| orig.ftext[j] == tm[&t];
    // 1. the same text in place; 2. nearby
    step(false, &text, &mut found, &mut used);
    step(true, &text, &mut found, &mut used);
    if found.len() >= 2 {
        // 3. the same text anywhere in the stretch of the original the region spans, when only one unused instruction
        // there has it: an instruction the original issues further away than 8 (M&B 0x4dc350, 0x43f560)
        let m0 = found.values().copied().min().unwrap_or(0);
        let m1 = found.values().copied().max().unwrap_or(0);
        let (lo, hi) = (m0 - NEAR, m1.max(m0 + reg.nodes.len() as i64) + NEAR);
        let mut rest: Vec<Tid> = pos.keys().copied().collect();
        rest.sort_by_key(|t| pos[t]);
        for t in rest {
            if found.contains_key(&t) {
                continue;
            }
            let js: Vec<i64> = (lo.max(0)..len.min(hi + 1)).filter(|j| !used.contains(j) && orig.ftext[*j as usize] == tm[&t]).collect();
            if let [j] = js[..] {
                found.insert(t, j);
                used.insert(j);
            }
        }
    }
    // 4. the frame shape (registers masked) in place, 5. nearby: another allocation; 6. / 7. the shape with esp offsets
    // masked; 8. the same mnemonic in place; 9. the same mnemonic and registers nearby
    let shape_f = |t: Tid, j: usize| orig.fshape[j] == fm[&t];
    let shape_o = |t: Tid, j: usize| orig.oshape[j] == om[&t];
    let mnem = |t: Tid, j: usize| on[j].0 == mine[&t].0;
    let key = |t: Tid, j: usize| orig.okey[j] == okey(&mine[&t]);
    step(false, &shape_f, &mut found, &mut used);
    step(true, &shape_f, &mut found, &mut used);
    step(false, &shape_o, &mut found, &mut used);
    step(true, &shape_o, &mut found, &mut used);
    step(false, &mnem, &mut found, &mut used);
    step(true, &key, &mut found, &mut used);
    if loose {
        // 10. (x64) the same mnemonic nearby: another allocation (edx / r8d) in a reordered stretch
        step(true, &mnem, &mut found, &mut used);
    }
    if found.len() < 2 {
        return (None, pl);
    }
    // the instruction count of the region's stretch of our listing against the original's stretch the alignment pairs it
    // with (between the nearest anchors at or outside its ends): a count that differs is an instruction one side has and
    // the other not (M&B 0x43bdb0), which no issue order explains
    let p0 = pos.values().copied().min().unwrap_or(0);
    let p1 = pos.values().copied().max().unwrap_or(0);
    let k0 = anchors.partition_point(|&x| x <= p0);
    let k1 = anchors.partition_point(|&x| x < p1);
    if k0 > 0 && k1 < anchors.len() {
        let (a0, a1) = (anchors[k0 - 1], anchors[k1]);
        if p0 - a0 <= 4 && a1 >= p1 && a1 - p1 <= 4 {
            pl.window = Some((a1 - a0 + 1, amap[&a1] - amap[&a0] + 1));
        }
    }
    for (&t, &j) in &found {
        pl.pair.insert(t, (ours.cs[pos[&t]].clone(), orig_rows[j as usize].clone()));
        pl.matches.insert(t, j as usize);
    }
    pl.offs = pos.iter().map(|(&t, &p)| (t, ours.addrs[p])).collect();
    let slots: Vec<usize> = reg.order.iter().enumerate().filter(|(_, t)| found.contains_key(*t)).map(|x| x.0).collect();
    let mut order = reg.order.to_vec();
    let mut by_orig: Vec<Tid> = found.keys().copied().collect();
    by_orig.sort_by_key(|t| found[t]);
    for (k, t) in slots.into_iter().zip(by_orig) {
        order[k] = t;
    }
    let start = found.values().copied().min().unwrap_or(0) as usize;
    (Some(Wanted { order, start, matched: found.len() }), pl)
}

/// "region has N fewer / more instructions than the original's window" when the two stretches differ in count. The
/// perturbation search can only reorder: with a count that differs it finds nothing.
pub fn window_note(window: Option<(usize, usize)>) -> Option<String> {
    let (a, b) = window.filter(|w| w.0 != w.1)?;
    let d = b as i64 - a as i64;
    Some(format!("region has {} {} instruction{} than the original's window (ours {}, the original's {}, between the aligned instructions at its ends; check icount)",
                 d.abs(), if d > 0 { "fewer" } else { "more" }, if d.abs() > 1 { "s" } else { "" }, a, b))
}

/// {tuple id: code offset} from the final IL at @Encode@4 (hook number `hk`) of the function `func` selects; the log may
/// interleave worker threads (`# thread N`).
pub fn final_offsets(log: &str, func: &str, hk: usize, threads: bool) -> HashMap<Tid, i64> {
    let mut last: IndexMap<i64, Vec<String>> = IndexMap::new();
    let mut on: HashSet<i64> = HashSet::new();
    let mut th = 0;
    for ln in log.lines() {
        if let Some(rest) = ln.strip_prefix("# thread ") {
            if threads {
                th = rest.split_whitespace().next().and_then(|x| x.parse().ok()).unwrap_or(th);
                continue;
            }
        }
        if let Some(rest) = ln.strip_prefix("T ") {
            if on.contains(&th) {
                last.entry(th).or_default().push(rest.to_string());
            }
            continue;
        }
        if ln.starts_with('#') {
            continue;
        }
        let Some((head, rest)) = ln.split_once('|') else { continue };
        let f: Vec<&str> = head.split_whitespace().collect();
        on.remove(&th);
        if f.first() == Some(&"E") && f.get(3).and_then(|x| x.parse::<usize>().ok()) == Some(hk) {
            let name = trace::split(rest).first().map(|s| s.trim_matches('"').to_string()).unwrap_or_default();
            if c2core::func_match(func, &name) {
                on.insert(th);
                last.insert(th, vec![]);
            }
        }
    }
    let mut out = HashMap::new();
    for lines in last.values() {
        out.extend(trace::final_il::places(lines).into_iter().map(|(a, p)| (a.0, p.off)));
    }
    out
}

/// {listing offset: source line} of func's PROC in a /FAsc listing.
pub fn offset_lines(asm: &str, func: &str) -> HashMap<i64, i64> {
    let Ok(bytes) = std::fs::read(asm) else { return HashMap::new() };
    let text = String::from_utf8_lossy(&bytes);
    let mut out = HashMap::new();
    let mut name: Option<&str> = None;
    let (mut line, mut body): (Option<i64>, Vec<(i64, i64)>) = (None, vec![]);
    for l in text.lines() {
        let w: Vec<&str> = l.split_whitespace().collect();
        if w.get(1) == Some(&"PROC") && !l.starts_with(char::is_whitespace) {
            (name, line) = (Some(w[0]), None);
            body.clear();
            continue;
        }
        let Some(n) = name else { continue };
        if w.first() == Some(&n) && w.get(1) == Some(&"ENDP") {
            if n.contains(func) {
                for (o, ln) in &body {
                    out.entry(*o).or_insert(*ln);
                }
                break;
            }
            name = None;
            continue;
        }
        if let Some(rest) = l.strip_prefix("; ") {
            if let Some((d, _)) = rest.split_once(':') {
                if let Ok(n) = d.trim_end().parse() {
                    line = Some(n);
                }
            }
        }
        if let (Some(rest), Some(ln)) = (l.strip_prefix("  "), line) {
            if let Some((o, _)) = rest.split_once('\t') {
                if o.len() == 5 {
                    if let Ok(o) = i64::from_str_radix(o, 16) {
                        body.push((o, ln));
                    }
                }
            }
        }
    }
    out
}
