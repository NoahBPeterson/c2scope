//! Which register each of our variables has in the original (`c2trace.py regmap`).
//!
//! The final IL writes every allocated operand `reg=var`, so an instruction of our listing (placed by its offset) says
//! which variable each register holds there. Our listing is aligned to the original's disassembly, and at every aligned
//! pair the register the original has in the position of `var`'s register is a vote for `var`. Two differences are no
//! votes: the same registers of an address in the other base / index order, and two nearby instructions the original
//! issues the other way round.

use crate::final_il::{operands, placed};
use crate::scratch::{How, Trace};
use crate::scratch_origin::{riscify_calls, unmodelled, GivenBy};
use crate::x86reg::{Reg, RegClass};
use indexmap::IndexMap;
use regex::Regex;
use serde::{Deserialize, Serialize, Serializer};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::hash::Hash;
use std::sync::LazyLock;

fn rx(p: &str) -> Regex {
    Regex::new(p).expect("a constant pattern")
}

/// Every register an operand's text names: integer (any part), XMM, MMX, x87 stack position.
static REG: LazyLock<Regex> = LazyLock::new(|| rx(r"\b(?:e?[abcd]x|[abcd][lh]|e?si|e?di|e?bp|e?sp|xmm[0-7]|mm[0-7])\b|\bst\(\d\)"));
static WHOLE_REG: LazyLock<Regex> = LazyLock::new(|| rx(r"^(?:e?[abcd]x|[abcd][lh]|e?si|e?di|e?bp|e?sp|xmm[0-7]|mm[0-7]|st\(\d\))$"));
static SIZE: LazyLock<Regex> = LazyLock::new(|| rx(r"\b(?:xmmword|mmword|tbyte|dword|qword|word|byte|short)\s+ptr\b|\bshort\b|\boffset\b"));
static ADDRESS: LazyLock<Regex> = LazyLock::new(|| rx(r"\[([^\]]*)\]"));
static X87_TWO: LazyLock<Regex> = LazyLock::new(|| rx(r"^\s*(st\(\d\))\s*,\s*(st\(\d\))\s*$"));

/// Counts, in the order first seen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Counts<K: Hash + Eq>(pub IndexMap<K, usize>);

impl<K: Hash + Eq> Default for Counts<K> {
    fn default() -> Self {
        Counts(IndexMap::new())
    }
}

impl<K: Hash + Eq + Clone> Counts<K> {
    pub fn add(&mut self, k: K) {
        *self.0.entry(k).or_insert(0) += 1;
    }
    pub fn total(&self) -> usize {
        self.0.values().sum()
    }
    /// The most frequent first, equal ones in the order seen.
    pub fn ranked(&self) -> Vec<(K, usize)> {
        let mut v: Vec<(K, usize)> = self.0.iter().map(|(k, n)| (k.clone(), *n)).collect();
        v.sort_by_key(|x| std::cmp::Reverse(x.1));
        v
    }
}

impl<K: Hash + Eq> FromIterator<K> for Counts<K> {
    fn from_iter<I: IntoIterator<Item = K>>(it: I) -> Self {
        let mut c = Counts(IndexMap::new());
        it.into_iter().for_each(|k| *c.0.entry(k).or_insert(0) += 1);
        c
    }
}

/// As a list of (key, count).
impl<K: Hash + Eq + Serialize> Serialize for Counts<K> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.0.iter())
    }
}

/// An instruction's mnemonic and operands.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Asm(pub String, pub String);

impl Asm {
    /// `mnemonic operands`
    pub fn of(text: &str) -> Asm {
        let (mn, ops) = text.trim().split_once(char::is_whitespace).unwrap_or((text.trim(), ""));
        Asm(mn.to_string(), ops.trim_start().to_string())
    }
    /// In lower case. An x87 instruction with two stack operands keeps only the one that is not ST(0): MASM writes
    /// `faddp ST(1), ST(0)` / `fmul ST(0), ST(2)`, capstone `faddp st(1)` / `fmul st(2)`.
    pub fn norm(&self) -> Asm {
        let (mn, mut ops) = (self.0.to_lowercase(), self.1.to_lowercase());
        if mn.starts_with('f') {
            let kept = X87_TWO.captures(&ops).map(|m| if &m[1] == "st(0)" { m[2].to_string() } else { m[1].to_string() });
            ops = kept.unwrap_or(ops);
        }
        Asm(mn, ops)
    }
    /// The registers its operands name, in order.
    pub fn regs(&self) -> Vec<Reg> {
        regs_in(&self.1)
    }
    pub fn shape(&self) -> Shape {
        let ops = SIZE.replace_all(&self.1.to_lowercase(), "").into_owned();
        // A global without brackets in listing text (`DWORD PTR _g`) stays Other although a disassembly writes the
        // original's as [0x..]: calling it Memory aligned fewer instructions on the one large function tried (Spore
        // 0x00f7d9d0: 1800 against 2068 of 8379). Our side is a disassembly of the listing's bytes, with brackets.
        let one = |o: &str| {
            let o = o.trim();
            let memory = o.find('[').is_some_and(|k| o[k..].contains(']'));
            if memory { Operand::Memory } else if o.is_empty() { Operand::Nothing } else if WHOLE_REG.is_match(o) { Operand::Register } else { Operand::Other }
        };
        Shape { mnemonic: self.0.clone(), operands: ops.split(',').map(one).collect() }
    }
}

impl fmt::Display for Asm {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{} {}", self.0, self.1)
    }
}

fn regs_in(text: &str) -> Vec<Reg> {
    REG.find_iter(text).filter_map(|m| Reg::of_part(m.as_str())).collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Operand {
    Register,
    Memory,
    /// an immediate, a symbol, a jump target
    Other,
    Nothing,
}

/// What aligned instructions have in common.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Shape {
    pub mnemonic: String,
    pub operands: Vec<Operand>,
}

impl Shape {
    /// A two-address operation on two registers whose operands can be written in either order for the same value:
    /// `add ebp, eax` and `add eax, ebp` differ only in where the result goes.
    pub fn commutes(&self) -> bool {
        matches!(self.mnemonic.as_str(), "add" | "adc" | "and" | "or" | "xor" | "imul" | "test") && self.operands == [Operand::Register, Operand::Register]
    }
}

/// (our index, the original's) of the aligned instructions with the same mnemonic and operand shape.
pub fn align(ours: &[Asm], orig: &[Asm]) -> Vec<(usize, usize)> {
    let mut ids: HashMap<Shape, u32> = HashMap::new();
    let mut seq = |x: &[Asm]| x.iter().map(|i| {
        let n = ids.len() as u32;
        *ids.entry(i.shape()).or_insert(n)
    }).collect::<Vec<u32>>();
    let (a, b) = (seq(ours), seq(orig));
    metrics::opcodes(&a, &b).into_iter().filter(|(t, i1, i2, j1, j2)| match t {
        metrics::Tag::Equal => true,
        metrics::Tag::Replace => i2 - i1 == j2 - j1,
        _ => false,
    }).flat_map(|(_, i1, i2, j1, j2)| (i1..i2).zip(j1..j2)).filter(|(i, j)| a[*i] == b[*j]).collect()
}

/// Two aligned pairs at most `window` pairs apart whose instructions are each other's (with registers; others may sit
/// between them): the same two instructions issued in the other order. They are paired crosswise, so that their
/// registers vote as equal. -> the pairs, and our index of the first of each two.
pub fn reorder(mut pairs: Vec<(usize, usize)>, ours: &[Asm], orig: &[Asm], window: usize) -> (Vec<(usize, usize)>, Vec<usize>) {
    let (mut used, mut swapped) = (HashSet::new(), vec![]);
    for k in 0..pairs.len() {
        let (i, j) = pairs[k];
        if used.contains(&k) || ours[i] == orig[j] {
            continue;
        }
        for k2 in k + 1..pairs.len().min(k + 1 + window) {
            let (i2, j2) = pairs[k2];
            if !used.contains(&k2) && ours[i2] != orig[j2] && ours[i] == orig[j2] && ours[i2] == orig[j] {
                (pairs[k], pairs[k2]) = ((i, j2), (i2, j));
                used.extend([k, k2]);
                swapped.push(i);
                break;
            }
        }
    }
    (pairs, swapped)
}

/// The original's registers with each address's put in our order when both name the same registers in another order
/// (`[edx + edi + 0x30]` against our `[edi + edx + 0x30]`): which value is the base is the IL's operand order, not a
/// register choice. -> those registers, and the ones whose vote was such a difference.
pub fn addr_order(ours: &str, orig: &str, regs: &[Reg]) -> (Vec<Reg>, Vec<Reg>) {
    let (ours, orig) = (ours.to_lowercase(), orig.to_lowercase());
    let (ma, mb): (Vec<_>, Vec<_>) = (ADDRESS.captures_iter(&ours).collect(), ADDRESS.captures_iter(&orig).collect());
    let (mut out, mut flipped) = (regs.to_vec(), vec![]);
    if ma.len() != mb.len() {
        return (out, flipped);
    }
    for (x, y) in ma.iter().zip(&mb) {
        let (ra, ry) = (regs_in(&x[1]), regs_in(&y[1]));
        let sorted = |v: &[Reg]| { let mut v = v.to_vec(); v.sort(); v };
        if ra == ry || sorted(&ra) != sorted(&ry) {
            continue;
        }
        let from = regs_in(&orig[..y.get(0).map_or(0, |m| m.start())]).len();     // the registers before the bracket
        if let Some(part) = out.get_mut(from..from + ry.len()) {
            part.copy_from_slice(&ra);
        }
        flipped.extend(ra.iter().zip(&ry).filter(|(r, s)| r != s).map(|x| *x.0));
    }
    (out, flipped)
}

static CONSTANT: LazyLock<Regex> = LazyLock::new(|| rx(r"\b(e[abcd]x|e[sd]i|ebp|[abcd][lhx]|[sd]i|bp)=k(\d+):"));
static LITERAL: LazyLock<Regex> = LazyLock::new(|| rx(r"^\s*(-?\d+|0x[0-9a-fA-F]+):\S+\s*$"));

fn literal(s: &str) -> Option<i64> {
    let m = LITERAL.captures(s)?;
    match m[1].strip_prefix("0x") {
        Some(h) => i64::from_str_radix(h, 16).ok(),
        None => m[1].parse().ok(),
    }
}

/// The final IL with every constant's register operand named by its value: `edi=k0:` for the zero, `ebx=k1:` for the
/// one, `ecx=k-1:` for minus one (the IL's own key is 0 for all of them): the name c2force's `reg FUNC k<value> REG`
/// gives the web. The value is read off the web's definition (GrgRewriteImmedAsReg's load) and carried to the later
/// uses of the register in layout order; a use with no definition before it keeps the regs name imm<key>. `segments`:
/// each definition starts a new name `k0@1`, `k0@2`, so the votes of the stretches that two webs of one constant cover
/// can be told apart.
pub fn name_constants(final_il: &[String], segments: bool) -> Vec<String> {
    let mut held: HashMap<Reg, String> = HashMap::new();
    let mut loads: HashMap<i64, usize> = HashMap::new();
    let mut out = Vec::with_capacity(final_il.len());
    for ln in final_il {
        let Some((head, body)) = ln.split_once('|').filter(|_| ln.starts_with("I ") && ln.contains("=k")) else {
            out.push(ln.clone());
            continue;
        };
        let (dst, src) = body.split_once("<-").map_or((body, None), |(d, s)| (d, Some(s)));
        let def = src.and_then(|s| loaded_constant(head, dst, s));
        if let Some((reg, v)) = def {                       // before the sources: xor r, r reads the web it defines
            let v = if v >= 1 << 31 { v - (1 << 32) } else { v };
            let n = loads.entry(v).or_insert(0);
            *n += 1;
            held.insert(reg, if segments { format!("k{v}@{n}") } else { format!("k{v}") });
        }
        let rename = |s: &str| CONSTANT.replace_all(s, |m: &regex::Captures| {
            let name = Reg::of_part(&m[1]).and_then(|r| held.get(&r).cloned()).unwrap_or_else(|| format!("imm{}", &m[2]));
            format!("{}={name}:", &m[1])
        }).into_owned();
        out.push(match src {
            Some(s) => format!("{head}|{}<-{}", rename(dst), rename(s)),
            None => format!("{head}|{}", rename(dst)),
        });
    }
    out
}

/// The register a tuple loads a constant into, as LoFinalLower left it (`mov r, V`; `xor r, r`; `or r, -1`), and V.
fn loaded_constant(head: &str, dst: &str, src: &str) -> Option<(Reg, i64)> {
    let m = CONSTANT.captures(dst)?;
    let words: Vec<&str> = src.split_whitespace().collect();
    let v = match (head.split_whitespace().nth(2)?, words[..].as_ref()) {
        ("mov", _) if literal(src).is_some() => literal(src)?,
        ("xor" | "sub", [a, b]) if a == b && a.starts_with(&m[0]) => 0,
        ("or", [a, b]) if a.starts_with(&m[0]) => literal(b)?,
        _ => return None,
    };
    Some((Reg::of_part(&m[1])?, v))
}

/// The registers and variables of the instructions at each offset of the final code, each pair once.
pub type FinalOps = BTreeMap<i64, Vec<(Reg, String)>>;

pub fn final_ops(final_il: &[String]) -> FinalOps {
    let mut out = FinalOps::new();
    for (off, i) in placed(final_il) {
        for o in operands(i.body).filter(|o| !o.name.starts_with("ST(")) {            // 13.10 writes `ST(1)=ST(0)`
            let v = out.entry(off).or_default();
            if !v.iter().any(|x| x.0 == o.reg && x.1 == o.name) {
                v.push((o.reg, o.name.to_string()));
            }
        }
    }
    out
}

/// The variables the instructions at each offset write.
fn final_dsts(final_il: &[String]) -> HashMap<i64, HashSet<String>> {
    let mut out: HashMap<i64, HashSet<String>> = HashMap::new();
    for (off, i) in placed(final_il) {
        out.entry(off).or_default().extend(operands(i.dsts()).map(|o| o.name.to_string()));
    }
    out
}

/// Our function's instructions with their offsets, and the original's: both as a disassembler writes them.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct Sides {
    pub listing: Vec<(i64, String)>,
    pub orig: Vec<Asm>,
}

/// An aligned instruction where the original has another register than ours.
#[derive(Clone, Debug, Serialize)]
pub struct Differs {
    pub off: i64,
    pub ours: String,
    pub orig: String,
    pub mine: Reg,
    pub theirs: Reg,
}

/// What the aligned instructions say about one variable in one register class. (A name can be an int value in one place
/// and an XMM value in another.)
#[derive(Clone, Debug, Default, Serialize)]
pub struct Ballot {
    /// our registers
    pub have: Counts<Reg>,
    /// the original's
    pub votes: Counts<Reg>,
    #[serde(rename = "where")]
    pub differs: Vec<Differs>,
    pub agree: usize,
    /// result votes on a commutative operation with the same operands in the other order
    pub order: usize,
}

#[derive(Clone, Debug, Default)]
pub struct Votes {
    pub by: IndexMap<(String, RegClass), Ballot>,
    /// votes that were an address's operand order, per variable
    pub addr: Counts<String>,
    /// our indices of the instructions the original issues the other way round
    pub swapped: Vec<usize>,
}

/// The votes of every aligned instruction. A commutative two-address operation votes by role: the result by the
/// destination's position; a source by its own register when the original has it in either position.
pub fn analyse(final_il: &[String], sides: &Sides, segments: bool) -> Votes {
    let final_il = name_constants(final_il, segments);
    let (ops, dsts) = (final_ops(&final_il), final_dsts(&final_il));
    let ours: Vec<Asm> = sides.listing.iter().map(|x| Asm::of(&x.1).norm()).collect();
    let orig: Vec<Asm> = sides.orig.iter().map(Asm::norm).collect();
    let (pairs, swapped) = reorder(align(&ours, &orig), &ours, &orig, 4);
    let mut out = Votes { swapped, ..Default::default() };
    for (i, j) in pairs {
        let off = sides.listing[i].0;
        let Some(named) = ops.get(&off) else { continue };
        let (ra, rb) = (ours[i].regs(), orig[j].regs());
        if ra.len() != rb.len() {
            continue;
        }
        let (rb, flipped) = addr_order(&ours[i].1, &orig[j].1, &rb);
        for r in flipped {
            named.iter().filter(|n| n.0 == r).for_each(|n| out.addr.add(n.1.clone()));
        }
        let commutes = ours[i].shape().commutes() && orig[j].shape().commutes();
        let same_operands = { let s = |v: &[Reg]| { let mut v = v.to_vec(); v.sort(); v }; s(&ra) == s(&rb) };
        for (reg, var) in named {
            let class = reg.class();
            let at = |k: &usize| ra[*k] == *reg && rb[*k].class() == class;
            let places: Vec<usize> = (0..ra.len()).filter(at).take(if commutes { 1 } else { usize::MAX }).collect();
            if places.is_empty() && class == RegClass::X87 {
                continue;               // an x87 operand the listing leaves implicit (ST(0)) is not a sighting
            }
            let b = out.by.entry((var.clone(), class)).or_default();
            for k in places {
                let mut vote = rb[k];
                if commutes {
                    let written = dsts.get(&off).is_some_and(|d| d.contains(var));
                    if !written && rb[1 - k] == *reg {
                        vote = *reg;        // a source the original has in the other position: the same operands
                    } else if vote != *reg && same_operands {
                        b.order += 1;       // the result went to the other operand's register
                    }
                }
                b.votes.add(vote);
                if vote == *reg {
                    b.agree += 1;
                } else {
                    b.differs.push(Differs { off, ours: sides.listing[i].1.clone(), orig: sides.orig[j].to_string(), mine: *reg, theirs: vote });
                }
            }
            b.have.add(*reg);
        }
    }
    out
}

/// What the votes say. A vote disagrees when the original's register differs from ours at that same instruction (so a
/// name shared by several inlined locals, or a split range, is judged instruction by instruction).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    Ok,
    /// every differing vote moves our register `ours` to `theirs`, and they are at least as many as the agreeing ones
    Wants { ours: Reg, theirs: Reg },
    Mixed,
}

impl Ballot {
    /// The differing votes by (our register, the original's).
    pub fn moves(&self) -> Counts<(Reg, Reg)> {
        self.differs.iter().map(|d| (d.mine, d.theirs)).collect()
    }
    /// None: no aligned instruction to judge by.
    pub fn verdict(&self) -> Option<Verdict> {
        if self.votes.0.is_empty() {
            return None;
        }
        let moves = self.moves();
        Some(match moves.0.first() {
            None => Verdict::Ok,
            Some(((ours, theirs), n)) if moves.0.len() == 1 && *n >= self.agree => Verdict::Wants { ours: *ours, theirs: *theirs },
            Some(_) => Verdict::Mixed,
        })
    }
}

/// Where a value got its register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Color,
    Pick(usize, How),
    Riscify(usize),
    Other(GivenBy),
}

impl Source {
    /// For the value `var` (`%s`: a text c2regs' callers fill in).
    pub fn text(self, var: &str) -> String {
        match self {
            Source::Color => "Color (a globreg: `regs --why`, `rasim want` on a regs --export snapshot)".into(),
            Source::Pick(n, how) => {
                let how = match how {
                    How::Rotation => "rotation",
                    How::Preference => "preferred register",
                    How::FirstFit | How::CallResult => "first fit",
                };
                format!("scratch pick {n} (RegAssign: {how}; `rasim scratch` on a scratch --export snapshot, want:{var}=REG)")
            }
            Source::Riscify(n) => format!("Riscify, GetReg call R{n} (cl 13.10, after RegSimpleAssign; `rasim scratch` on a scratch --export snapshot, want:{var}=REG)"),
            Source::Other(p) => format!("{p} (not modelled by rasim)"),
        }
    }
}

/// Where each IL temp or variable of the function's body got its register.
pub fn sources(t: Trace) -> (IndexMap<String, Source>, Vec<String>) {
    let (t, body) = t.with_picks();
    let mut out: IndexMap<String, Source> = IndexMap::new();
    let Some(run) = body.map(|k| &t.runs[k]) else { return (out, t.final_il) };
    for n in run.color.keys() {
        out.insert(format!("_{n}"), Source::Color);
        out.insert(n.clone(), Source::Color);
    }
    let mut known: HashSet<String> = run.color.keys().cloned().collect();
    for p in &run.picks {
        let s = Source::Pick(p.n, p.how);
        for t in [p.temp_name(), p.il_temp().map(str::to_string)].into_iter().flatten() {
            out.entry(t.clone()).or_insert(s);
            known.insert(t);
        }
    }
    for c in riscify_calls(&run.origin, &crate::final_il::places(&t.final_il), &t.final_il) {
        for t in c.made {
            out.entry(t.clone()).or_insert(Source::Riscify(c.n));
            known.insert(t);
        }
    }
    for u in unmodelled(&run.origin, &t.final_il, &known) {
        out.entry(u.tmp).or_insert(Source::Other(u.phase));
    }
    (out, t.final_il)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn il(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }
    #[test]
    fn constants_by_value() {
        let l = il(&["I 1 xor 1 2 | edi=k0:1004 <- edi=k0:1004 edi=k0:1004", "I 2 mov 1 5 | ebx=k0:1004 <- 1:1004", "I 3 or 1 3 | ecx=k0:1004 <- ecx=k0:1004 -1:1004",
                     "I 4 mov 1 2 | [eax=t1:1004]:1004 <- edi=k0:1004", "I 5 mov 1 1 | t1:1001 <- bl=k0:1001 edx=k0:1004", "I 6 xor 1 2 | edi=k0:1004 <- edi=k0:1004 edi=k0:1004"]);
        let n = name_constants(&l, true);
        assert_eq!([n[0].as_str(), n[2].as_str()], ["I 1 xor 1 2 | edi=k0@1:1004 <- edi=k0@1:1004 edi=k0@1:1004", "I 3 or 1 3 | ecx=k-1@1:1004 <- ecx=k-1@1:1004 -1:1004"]);
        assert!(n[3].ends_with("edi=k0@1:1004") && n[4].ends_with("bl=k1@1:1001 edx=imm0:1004") && n[5].contains("edi=k0@2:"));
    }
    #[test]
    fn a_source_in_the_other_position_agrees() {
        let l = il(&["I 1 add 1 2 | eax=t2:1004 <- eax=t1:1004 ebp=_b:1004"]);
        let s = Sides { listing: vec![(0, "add eax, ebp".into())], orig: vec![Asm("add".into(), "ebp, eax".into())] };
        let v = analyse(&l, &s, false);
        let b = |n: &str| &v.by[&(n.to_string(), RegClass::Int)];
        assert_eq!((b("_b").verdict(), b("t2").verdict().unwrap(), b("t2").order), (Some(Verdict::Ok),
                   Verdict::Wants { ours: Reg::of_part("eax").unwrap(), theirs: Reg::of_part("ebp").unwrap() }, 1));
    }
    #[test]
    fn shapes() {
        let s = |a: &str| Asm::of(a).norm().shape().operands;
        use Operand::*;
        assert_eq!(s("mov DWORD PTR [esi+4], eax"), [Memory, Register]);
        assert_eq!((s("fmul ST(0), ST(2)"), s("push offset _x"), s("ret")), (vec![Register], vec![Other], vec![Nothing]));
    }
}
