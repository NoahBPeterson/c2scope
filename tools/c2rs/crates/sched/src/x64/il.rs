//! The IL of the --il probe as tuples and leaves, and the register model DagBuildGraph compares.

use super::tables::Tables;
use super::types::NodeRec;
use crate::build::Result;

pub const CC: i64 = 353;
pub const RSP: i64 = 5;
pub const RSI: i64 = 7;
pub const RDI: i64 = 8;

/// Register SYM fields DagBuildGraph compares (read off the live register SYMs): (family, size, offset): +0xc (the
/// containing register), +0x24, +0x28. Sizes in bits; the flags are five one-unit fields s o p z c (cc 5, cc_sozp 4
/// at 0, ..., cc_zc 2 at 3, cc_cf 1 at 4).
pub fn reginfo(r: i64) -> (i64, i64, i64) {
    match r {
        1..=16 => (r, 64, 0),
        17..=64 => ((r - 1) % 16 + 1, [32, 16, 8][((r - 17) / 16) as usize], 0),
        65..=68 => (r - 64, 8, 8),
        112..=127 => (r, 256, 0),
        128..=143 => (r - 16, 128, 128),
        144..=351 => {
            let n = 112 + (r - 144) % 16;
            let g = ((r - 144) / 16) as usize; // x/dx/ix, x/dx/ix h, x/dx/ix l, x/ix s, fx l, fx s
            let size = [128, 128, 128, 64, 64, 64, 64, 64, 64, 32, 32, 64, 32][g];
            (n, size, [0, 0, 0, 64, 64, 64].get(g).copied().unwrap_or(0))
        }
        353..=362 => {
            let k = (r - 353) as usize;
            (353, [5, 4, 3, 2, 1, 1, 1, 2, 1, 1][k], [0, 0, 0, 0, 0, 1, 2, 3, 3, 4][k])
        }
        _ => (r, 0, 0),
    }
}

pub fn overlap(a: i64, b: i64) -> bool {
    let ((fa, sa, oa), (fb, sb, ob)) = (reginfo(a), reginfo(b));
    fa == fb && (a == b || (ob < oa + sa && oa < ob + sb))
}

/// ItfSymsTotalInterf(a, b): a's range holds b's.
pub fn covers(a: i64, b: i64) -> bool {
    let ((fa, sa, oa), (fb, sb, ob)) = (reginfo(a), reginfo(b));
    fa == fb && oa <= ob && oa + sa >= ob + sb
}

/// One operand. kinds: 1 register, 2 variable, 3 address, 5 address form, 6 memory, 7 constant, 10 register set,
/// 11 memory set.
#[derive(Clone, Debug, Default)]
pub struct Leaf {
    pub kind: i64,
    pub flags: i64,
    pub text: String,
    pub ty: i64,
    /// the physical register number of a REG leaf
    pub reg: Option<i64>,
    pub sym: Option<String>,
    /// a memory leaf's points-at set
    pub pas: Option<i64>,
    pub disp: String,
    pub base: Option<i64>,
    pub index: Option<i64>,
    pub scale: i64,
    pub w24: Option<i64>,
    pub w28: Option<i64>,
    pub w2c: Option<i64>,
    pub w8: Option<i64>,
    pub symid: Option<i64>,
    pub symkind: Option<i64>,
    pub addrtaken: bool,
    pub root: Option<i64>,
    pub size: i64,
    pub off: i64,
}

impl Leaf {
    /// (register, variable) of a REG leaf's text `reg=var:type`.
    pub fn rvar(&self) -> (&str, Option<&str>) {
        rvar(&self.text)
    }
}

pub fn rvar(text: &str) -> (&str, Option<&str>) {
    let head = text.split(':').next().unwrap_or("");
    match head.split_once('=') {
        Some((r, v)) => (r, Some(v)),
        None => (head, None),
    }
}

/// The operands of an IL line (memory leaves are bracketed; a name may contain '[' but not start with one).
fn split_ops(t: &str) -> Vec<String> {
    let mut out = vec![];
    let (mut cur, mut lvl) = (String::new(), 0);
    for ch in t.trim().chars().chain([' ']) {
        if ch == '[' && (lvl > 0 || cur.is_empty() || cur.ends_with('+')) {
            lvl += 1;
        } else if ch == ']' && lvl > 0 {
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

pub fn leaf(tables: &Tables, text: &str, kind: Option<i64>, flags: i64) -> Result<Leaf> {
    let regs = tables.leafnames()?;
    let (body, ty) = match text.rsplit_once(':') {
        Some((b, t)) => (b, t),
        None => ("", text),
    };
    let ty = if !ty.is_empty() && ty.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) {
        i64::from_str_radix(ty, 16).unwrap_or(0)
    } else {
        0
    };
    let mut op = Leaf { flags, text: text.to_string(), ty, ..Default::default() };
    let kind = match kind {
        Some(k) => k,
        None => {
            // beyond the walker's 8 leaves: from the text
            // (/LTCG: a call lists every ymmNh its callee changes, so its pas and regset come after the eighth)
            let pas = body.strip_prefix("pas").and_then(|d| d.parse::<i64>().ok());
            let k = if body.starts_with('[') {
                6
            } else if body == "regset" {
                10
            } else if regs.contains_key(body.split('=').next().unwrap_or("")) {
                1
            } else if pas.is_some() {
                op.pas = pas;
                11
            } else {
                0
            };
            k
        }
    };
    op.kind = kind;
    if kind == 1 {
        match body.split_once('=') {
            Some((a, b)) if regs.contains_key(a) => {
                op.reg = regs.get(a).copied();
                op.sym = Some(b.to_string());
            }
            _ => {
                op.reg = regs.get(body).copied();
                op.sym = Some(body.to_string());
            }
        }
    } else if matches!(kind, 5 | 6) && body.starts_with('[') {
        let (inner, pas) = body[1..].split_once(']').unwrap_or((&body[1..], ""));
        op.pas = pas.strip_prefix('@').and_then(|p| i64::from_str_radix(p, 16).ok());
        let parts: Vec<&str> = inner.split('+').collect();
        op.disp = parts.last().copied().unwrap_or("").to_string();
        for x in &parts[..parts.len().saturating_sub(1)] {
            if let Some((r, sc)) = x.rsplit_once('*') {
                op.index = leaf(tables, r, Some(1), 0)?.reg;
                op.scale = match sc {
                    "2" => 1,
                    "4" => 2,
                    "8" => 3,
                    _ => 0,
                };
            } else if x.contains(':') {
                op.base = leaf(tables, x, Some(1), 0)?.reg;
            }
        }
    } else {
        op.sym = Some(body.to_string());
    }
    Ok(op)
}

#[derive(Clone, Debug, Default)]
pub struct IlTuple {
    pub opc: i64,
    pub kind: i64,
    pub instr: bool,
    pub op: String,
    pub dst: Vec<Leaf>,
    pub src: Vec<Leaf>,
    pub cc: Option<i64>,
    pub ty: i64,
    pub widen: bool,
    pub pro: bool,
}

impl IlTuple {
    /// SchmdHasMemoryAccesses: a leaf of kind 6, 3, 4 or 2.
    pub fn has_mem(&self, dst: bool, src: bool) -> bool {
        let empty: &[Leaf] = &[];
        let d = if dst { &self.dst[..] } else { empty };
        let s = if src { &self.src[..] } else { empty };
        d.iter().chain(s).any(|l| matches!(l.kind, 2 | 3 | 4 | 6))
    }
}

/// A node of the --il probe as a tuple.
pub fn il_tuple(tables: &Tables, n: &NodeRec) -> Result<IlTuple> {
    let mut t = IlTuple { opc: n.opc, kind: n.kind, instr: n.tflags & 1 != 0, cc: n.cc, ty: n.ty, widen: n.widen.unwrap_or(false),
                          pro: n.pro, ..Default::default() };
    let Some(il) = n.il.as_deref().filter(|il| !il.is_empty() && *il != "L") else { return Ok(t) };
    let (head, ops) = il.split_once(" | ").unwrap_or((il, ""));
    t.op = head.split_whitespace().nth(2).ok_or_else(|| format!("IL line {:?}", il))?.to_string();
    let (d, sr) = ops.split_once("<-").unwrap_or((ops, ""));
    let sr = sr.strip_suffix(" ->").unwrap_or(sr);
    for side in 0..2 {
        let (txt, kinds) = if side == 0 { (d, &n.dst) } else { (sr, &n.src) };
        let mut leaves = vec![];
        for (i, x) in split_ops(txt).iter().enumerate() {
            leaves.push(leaf(tables, x, kinds.get(i).map(|k| k.0), kinds.get(i).map_or(0, |k| k.1))?);
        }
        let w = if side == 0 { n.dst2.as_deref() } else { n.src2.as_deref() }.unwrap_or(&[]);
        let w3 = if side == 0 { n.dst3.as_deref() } else { n.src3.as_deref() }.unwrap_or(&[]);
        // symw: sources 0..2, then destinations 0..1
        let sw = n.symw.as_deref().unwrap_or(&[]);
        let sw = if side == 0 { sw.get(3..).unwrap_or(&[]) } else { sw.get(..3).unwrap_or(sw) };
        for (i, l) in leaves.iter_mut().enumerate() {
            if let Some(&(a, b)) = w.get(i) {
                l.w24 = Some(a);
                l.w28 = Some(b);
                if l.kind == 11 {
                    l.pas = Some(a); // a memory-set leaf: its PAS at +0x24
                }
                if l.kind == 2 {
                    l.symid = Some(a);
                }
            }
            if let (Some(&(a, b)), 5 | 6) = (w3.get(i), l.kind) {
                l.w2c = Some(a); // a memory / address leaf's symbol part and form
                l.w8 = Some(b);
            }
            if l.kind != 2 {
                continue;
            }
            let Some(Some(s)) = sw.get(i) else { continue };
            if s.len() >= 11 {
                if let (Some(k), Some(root), Some(size), Some(off)) = (s[2], s[3], s[9], s[10]) {
                    l.symkind = Some(k & 0xff);
                    l.addrtaken = k & 0x200 != 0;
                    l.root = Some(root);
                    l.size = size;
                    l.off = off;
                }
            }
        }
        if side == 0 {
            t.dst = leaves;
        } else {
            t.src = leaves;
        }
    }
    Ok(t)
}

/// An ICONST leaf's value: leaf +0x28 (the plain dump prints +0x24, which is 0 on x64), sign-extended.
pub fn imm(l: &Leaf) -> Option<i64> {
    if l.kind != 7 {
        return None;
    }
    match l.w28 {
        Some(v) => Some((v as u32) as i32 as i64),
        None => l.sym.as_deref()?.trim().parse().ok(),
    }
}
