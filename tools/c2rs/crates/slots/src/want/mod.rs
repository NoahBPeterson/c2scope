//! slotwant (docs/c2/slotwant.md): the frame-colouring inverse. This module: the wants, how they are derived from the
//! original, and the original's frame read the ways slotwant reads it.

pub mod drive;
pub mod levers;
pub mod search;
pub mod source;

use crate::listing;
use crate::model::align4;
use crate::orig::{hexnum, orig_map, CalleePop, Insn, OrigInfo, OrigMap};
use crate::types::*;
use indexmap::IndexMap;
use regex::Regex;
use std::collections::{BTreeMap, HashMap};
use std::sync::LazyLock;
use trace::regmap::{self, Asm, Counts};

/// Element -> offset, as a model run or the trace gives it.
pub type Offs = HashMap<ElemId, Option<i64>>;

pub fn off(o: &Offs, i: ElemId) -> Option<i64> {
    o.get(&i).copied().flatten()
}

/// {colour size: number of colours} from element offsets (a colour = the elements at one offset; its size the largest
/// member's, rounded up to 4).
pub fn ncols(offs: &Offs, sizes: &HashMap<ElemId, i64>) -> BTreeMap<i64, i64> {
    let mut by: HashMap<i64, i64> = HashMap::new();
    for (i, o) in offs {
        if let (Some(o), Some(z)) = (o, sizes.get(i)) {
            let e = by.entry(*o).or_insert(0);
            *e = (*e).max(*z);
        }
    }
    let mut out = BTreeMap::new();
    for z in by.values() {
        *out.entry(align4(*z)).or_insert(0) += 1;
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Kind {
    /// A shares B's slot
    With(ElemId, ElemId),
    /// A and B in different slots
    Apart(ElemId, ElemId),
    /// A at packer offset OFF
    At(ElemId, i64),
    /// the frame is N bytes
    Frame(i64),
    /// N colours of SIZE bytes
    Ncol(i64, i64),
}

#[derive(Clone, Debug)]
pub struct Want {
    pub kind: Kind,
    pub w: i64,
    pub text: Option<String>,
}

/// Python int(x, 0).
fn int0(t: &str) -> R<i64> {
    let t = t.trim();
    let (sign, b) = match t.strip_prefix('-') {
        Some(b) => (-1, b),
        None => (1, t.strip_prefix('+').unwrap_or(t)),
    };
    let v = match b.get(..2) {
        Some("0x" | "0X") => i64::from_str_radix(&b[2..], 16).ok(),
        Some("0o" | "0O") => i64::from_str_radix(&b[2..], 8).ok(),
        Some("0b" | "0B") => i64::from_str_radix(&b[2..], 2).ok(),
        _ => b.parse().ok(),
    };
    v.map(|v| sign * v).ok_or_else(|| Error(format!("not a number: '{t}'")))
}

impl Want {
    pub fn new(kind: Kind, w: i64) -> Want {
        Want { kind, w, text: None }
    }

    pub fn parse(s: &Snapshot, text: &str) -> R<Want> {
        let (kind, arg) = text.split_once(':').unwrap_or((text, ""));
        let usage = || Error(format!("want '{text}': with:A,B apart:A,B at:A=OFF (or A@OFF) frame=N ncol:SIZE=N"));
        let size = |i: ElemId| s.elems.get(&i).map_or(0, |e| e.size);
        if let Some(v) = text.strip_prefix("frame=") {
            return Ok(Want::new(Kind::Frame(int0(v)?), 4));
        }
        // NAME@OFF, as the slots report prints an element: at:NAME=OFF
        if let Some((nm, v)) = text.rsplit_once('@').filter(|_| !text.contains(':')) {
            if let (Ok(a), Ok(v)) = (s.resolve(nm.trim()), int0(v)) {
                return Ok(Want::new(Kind::At(a, v), size(a).max(4)));
            }
        }
        match kind {
            "ncol" => {
                let (z, n) = arg.split_once('=').ok_or_else(usage)?;
                let (z, n) = (int0(z)?, int0(n)?);
                Ok(Want::new(Kind::Ncol(z, n), z.max(4)))
            }
            "with" | "apart" => {
                let (a, b) = arg.split_once(',').ok_or_else(usage)?;
                let (a, b) = (s.resolve(a.trim())?, s.resolve(b.trim())?);
                let k = if kind == "with" { Kind::With(a, b) } else { Kind::Apart(a, b) };
                Ok(Want::new(k, size(a).min(size(b)).max(4)))
            }
            "at" => {
                let (nm, v) = arg.split_once('=').ok_or_else(usage)?;
                let a = s.resolve(nm)?;
                Ok(Want::new(Kind::At(a, int0(v)?), size(a).max(4)))
            }
            _ => Err(usage()),
        }
    }

    pub fn met(&self, offs: &Offs, frame: Option<i64>, sizes: &HashMap<ElemId, i64>) -> bool {
        match self.kind {
            Kind::With(a, b) => off(offs, a).is_some() && off(offs, a) == off(offs, b),
            Kind::Apart(a, b) => off(offs, a) != off(offs, b),
            Kind::At(a, v) => off(offs, a) == Some(v),
            Kind::Frame(v) => frame == Some(v),
            Kind::Ncol(z, n) => ncols(offs, sizes).get(&z).copied().unwrap_or(0) == n,
        }
    }

    pub fn label(&self, s: &Snapshot) -> String {
        if let Some(t) = &self.text {
            return t.clone();
        }
        match self.kind {
            Kind::With(a, b) => format!("with:{},{}", s.ename(a), s.ename(b)),
            Kind::Apart(a, b) => format!("apart:{},{}", s.ename(a), s.ename(b)),
            Kind::At(a, v) => format!("at:{}={v}", s.ename(a)),
            Kind::Frame(v) => format!("frame={v}"),
            Kind::Ncol(z, n) => format!("ncol:{z}={n}"),
        }
    }

    /// The same want on a variant's snapshot (elements matched by key); None when an element is gone.
    pub fn remap(&self, base: &KeyMap, s_base: &Snapshot, var: &KeyMap) -> Option<Want> {
        let m = |i: ElemId| base.iter().find(|x| *x.1 == i).and_then(|x| var.get(x.0).copied());
        let kind = match self.kind {
            Kind::With(a, b) => Kind::With(m(a)?, m(b)?),
            Kind::Apart(a, b) => Kind::Apart(m(a)?, m(b)?),
            Kind::At(a, v) => Kind::At(m(a)?, v),
            k @ (Kind::Frame(_) | Kind::Ncol(..)) => k,
        };
        Some(Want { kind, w: self.w, text: Some(self.label(s_base)) })
    }

    /// The elements it names.
    pub fn elems(&self) -> Vec<ElemId> {
        match self.kind {
            Kind::With(a, b) | Kind::Apart(a, b) => vec![a, b],
            Kind::At(a, _) => vec![a],
            Kind::Frame(_) | Kind::Ncol(..) => vec![],
        }
    }
}

// ---------------------------------------------------------------- element identity across compiles
/// `_hbuf$117756` -> `_hbuf`, `$T183410` -> `$T`, `tv3489` -> `tv`.
pub fn stem(lname: &str) -> String {
    static TV: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^tv\d+$").unwrap());
    if lname.starts_with("$T") {
        "$T".into()
    } else if TV.is_match(lname) {
        "tv".into()
    } else {
        lname.split('$').next().unwrap_or("").to_string()
    }
}

/// (name stem, first source line, k): the same element in two compiles of sources with the same lines (a size lever
/// changes the size, so the size is not part of it); k numbers elements that share the first two, in size order.
pub type Key = (String, Option<i64>, usize);
pub type KeyMap = IndexMap<Key, ElemId>;

pub fn keymap(s: &Snapshot) -> KeyMap {
    let mut ids: Vec<ElemId> = s.elems.keys().copied().collect();
    ids.sort_by_key(|i| (s.elems[i].size, *i));
    let mut seen: HashMap<(String, Option<i64>), usize> = HashMap::new();
    let mut out = KeyMap::new();
    for i in ids {
        let l = s.listing.get(&i);
        let name = l.map(|l| l.lname.clone()).filter(|n| !n.is_empty()).unwrap_or_else(|| s.ename(i));
        let k = (stem(&name), l.and_then(|l| l.line));
        let n = seen.entry(k.clone()).or_insert(0);
        out.insert((k.0, k.1, *n), i);
        *n += 1;
    }
    out
}

// ---------------------------------------------------------------- frames
static EAXNUM: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^eax,\s*(0x[0-9a-f]+|\d+)").unwrap());
static EAXWORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^eax,\s*(\w+)").unwrap());

/// A MASM (`5cH`) or capstone number.
fn masm(v: &str) -> Option<i64> {
    match v.strip_suffix('h') {
        Some(h) => i64::from_str_radix(h, 16).ok(),
        None => hexnum(v),
    }
}

/// The prologue's frame allocation in bytes: `sub esp, N` or `mov eax, N; call __chkstk`.
pub fn frame_alloc(ins: &[Asm]) -> Option<i64> {
    for (k, Asm(mn, ops)) in ins.iter().take(24).enumerate() {
        if mn == "mov" && ins.get(k + 1).is_some_and(|n| n.0 == "call" && n.1.to_lowercase().contains("chkstk")) {
            if let Some(m) = EAXNUM.captures(&ops.to_lowercase()) {
                return hexnum(&m[1]);
            }
        }
        if mn == "sub" && ops.replace(' ', "").starts_with("esp,") {
            return masm(&ops.split_once(',')?.1.trim().to_lowercase());
        }
        if mn == "call" && k > 0 && ins[k - 1].0 == "mov" && ins[k - 1].1.contains("eax") {
            if let Some(m) = EAXWORD.captures(&ins[k - 1].1.to_lowercase()) {
                return masm(&m[1]);
            }
        }
    }
    None
}

pub fn asm_of(ins: &[Insn]) -> Vec<Asm> {
    ins.iter().map(|i| Asm(i.1.clone(), i.2.clone())).collect()
}

/// Our frame's size, from the listing.
pub fn our_frame(asm: &str, func: &str, x64: bool) -> Option<i64> {
    let l = listing::instrs(asm, func, x64).ok()?;
    frame_alloc(&l.rows.into_iter().map(|r| Asm(r.0, r.1)).collect::<Vec<_>>())
}

/// Callee-saved registers the prologue pushes (before the first call / frame use).
fn saved_regs(ins: &[Asm]) -> i64 {
    let mut n = 0;
    for Asm(mn, ops) in ins.iter().take(12) {
        if mn == "push" && matches!(ops.trim().to_lowercase().as_str(), "ebx" | "ebp" | "esi" | "edi") {
            n += 1;
        } else if mn == "call" || (mn == "mov" && ops.contains("ebp") && ops.contains("esp")) {
            break;
        }
    }
    n
}

static ESPSYM: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"([_$A-Za-z0-9?@]+)\[esp\s*\+\s*(\d+)\]").unwrap());
static ESPOP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\[esp(?:\s*\+\s*e[a-z]{2}(?:\s*\*\s*\d)?)?(?:\s*([+-])\s*(0x[0-9a-f]+|\d+))?\]").unwrap()
});

/// {element: votes per key}: the original's slots with OUR push depth at each aligned instruction (the listing's
/// `name$[esp+K]` gives it exactly) instead of the original's walked depth: a walk that loses a push (a cdecl cleanup
/// merged across calls, a by-value argument) shifts a whole stretch by 4; aligned code has the same pushes on both
/// sides almost everywhere. x86 ESP frames only.
pub fn orig_keys_ourdepth(s: &Snapshot, asm: &str, ins: &[Insn]) -> R<IndexMap<ElemId, Counts<i64>>> {
    let text = listing::read_text(asm)?;
    let raw: Vec<String> = listing::listing_offsets(&text, &s.func)?.into_values().collect();
    let ourins: Vec<Asm> = raw.iter().map(|t| {
        let mn = t.split_whitespace().next().unwrap_or("");
        Asm(mn.to_string(), t.split_once(' ').map_or("", |x| x.1.trim_start()).to_string())
    }).collect();
    let ours: Vec<Asm> = ourins.iter().map(|x| {
        let (mn, ops) = neartriage::listing::canon_listing(&x.0, &x.1);
        Asm(mn, ops).norm()
    }).collect();
    let orig = asm_of(ins);
    let pairs = regmap::align(&ours, &orig);
    let adj = (frame_alloc(&ourins).unwrap_or(0) + 4 * saved_regs(&ourins))
        - (frame_alloc(&orig).unwrap_or(0) + 4 * saved_regs(&orig));
    let name2i: HashMap<&str, ElemId> = s.listing.iter().map(|(i, l)| (l.lname.as_str(), *i)).collect();
    let mut votes: IndexMap<ElemId, Counts<i64>> = IndexMap::new();
    for (i, j) in pairs {
        let us: Vec<regex::Captures> = ESPSYM.captures_iter(&raw[i]).collect();
        let them: Vec<regex::Captures> = ESPOP.captures_iter(&orig[j].1).collect();
        if us.is_empty() || us.len() != them.len() {
            continue;
        }
        for (u, m) in us.iter().zip(&them) {
            let Some(&e) = name2i.get(&u[1]) else { continue };
            let v = m.get(2).and_then(|x| hexnum(x.as_str())).unwrap_or(0);
            let d = if m.get(1).is_some_and(|x| x.as_str() == "-") { -v } else { v };
            let k: i64 = u[2].parse().unwrap_or(0);
            votes.entry(e).or_default().add(d - k + adj);
        }
    }
    Ok(votes)
}

/// Per element the map whose top key has the larger share of its votes (ties: the walked depth).
pub fn merge_orig(om: &OrigMap, votes: &IndexMap<ElemId, Counts<i64>>) -> OrigMap {
    let mut out = om.clone();
    for (&i, c) in votes {
        let Some(&(k2, n2)) = c.ranked().first() else { continue };
        let t2 = c.total();
        match om.get(&i) {
            Some(&(_, n1, t1)) if n2 * t1 < n1 * t2 => {}
            _ => {
                out.insert(i, (k2, n2, t2));
            }
        }
    }
    out
}

/// The original's slot of each of our elements seen in aligned code, in the packer's coordinates. x86 ESP frames: the
/// key relative to the return-address slot IS the packer offset (no shift is fitted: frames of different sizes keep
/// the top of the frame in place); EBP frames and x64: orig_map's.
pub fn orig_keys(s: &Snapshot, asm: &str, ins: &[Insn], callee_pop: Option<&mut CalleePop>, x64: bool)
                 -> R<(OrigMap, OrigInfo)> {
    let (mut om, oi) = orig_map(s, asm, ins, callee_pop, x64)?;
    if !(x64 || s.f.is_ebp()) {
        for v in om.values_mut() {
            v.0 += if v.0 > 0 { oi.pshift } else { oi.shift };
        }
    }
    Ok((om, oi))
}

/// Pair wants from the original's map: well-voted elements of min_size bytes or more that share a slot in one listing
/// and not in the other.
pub fn derive_wants(s: &Snapshot, offs: &Offs, om: &OrigMap, min_size: i64, cap: usize) -> Vec<Want> {
    let mut good: Vec<(ElemId, i64)> = om.iter()
        .filter(|(i, &(_, n, t))| n >= 2 && 2 * n > t && s.elems.get(*i).is_some_and(|e| e.size >= min_size && !e.param))
        .map(|(i, v)| (*i, v.0))
        .collect();
    good.sort_unstable();
    let size = |i: ElemId| s.elems.get(&i).map_or(0, |e| e.size);
    let mut out = vec![];
    for (k, &(a, oa)) in good.iter().enumerate() {
        for &(b, ob) in &good[k + 1..] {
            let (same_o, same_u) = (oa == ob, off(offs, a) == off(offs, b));
            if same_o != same_u {
                let kind = if same_o { Kind::With(a, b) } else { Kind::Apart(a, b) };
                out.push((Want::new(kind, size(a).min(size(b))), a, b));
            }
        }
    }
    out.sort_by_key(|x| (-x.0.w, x.1, x.2));
    out.into_iter().take(cap).map(|x| x.0).collect()
}

/// derive_wants, and when no pair of min_size bytes differs, once more for every size: a frame whose 4-byte
/// temporaries (a `this` spill, a float) are paired another way has only those. -> (wants, the size used).
pub fn derive_auto(s: &Snapshot, offs: &Offs, om: &OrigMap, min_size: i64, cap: usize) -> (Vec<Want>, i64) {
    let out = derive_wants(s, offs, om, min_size, cap);
    if out.is_empty() && min_size > 1 {
        let out = derive_wants(s, offs, om, 1, cap);
        if !out.is_empty() {
            return (out, 1);
        }
    }
    (out, min_size)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// No 8-byte element paired differently: the 4-byte ones' pairs are derived instead (min size 1).
    #[test]
    fn small_elements_pairs_when_no_large_one_differs() {
        let mut s = Snapshot::default();
        s.elems = (1..5).map(|i| (i, Elem { size: 4, ..Default::default() })).collect();
        let offs: Offs = [(1, 16), (2, 24), (3, 24), (4, 16)].into_iter().map(|(i, o)| (i, Some(o))).collect();
        let om: OrigMap = [(1, (20, 3, 3)), (2, (20, 2, 2)), (3, (16, 2, 2)), (4, (16, 2, 2))].into_iter().collect();
        let (wants, size) = derive_auto(&s, &offs, &om, 8, 24);
        let got: Vec<(Kind, i64)> = wants.iter().map(|w| (w.kind, w.w)).collect();
        assert_eq!(size, 1);
        assert_eq!(got, [(Kind::With(1, 2), 4), (Kind::Apart(1, 4), 4), (Kind::Apart(2, 3), 4), (Kind::With(3, 4), 4)]);
    }
}
