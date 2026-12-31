//! PowerPC aligner by alliebyte (LSC4), adapted from alliebyte/c2scope research/6251/alignment (aligner.py, commit
//! 0f6be228, MIT: the same license as this repository). The placing, matching and comparing rules (steps 1-5) are
//! theirs; c2scope's changes are marked `c2scope:` (8153's listing forms, an unmoved relocated word that reaches
//! another target). Around them: the code-less opcode boundary and the opcode names come from the build table, the
//! object is read here, and `regions_of` takes the regions of a c2sched trace (without 8153's superseded repeats).
//!
//! Place the scheduling regions of an Xbox 360 c2 trace (14.00.6251, 15.00.8153) in the emitted code, and compare
//! their issue order with the original's bytes. Anything that is not certain is an abstention with a reason.
//! Steps, each of which can abstain:
//!   1. listing   c2's PowerPC /FAsc listing: offset, code word, mnemonic, operands
//!   2. nodes     a node whose opcode is past the machine opcodes (>= the build table's sched_xenon.rows: 0x293 on
//!                6251, 0x295 on 8153) emits nothing. It keeps its issue slot and is never matched to an instruction
//!   3. match     opcode name, every register in its place, immediates, displacement, symbol
//!   4. place     the region's whole issue sequence at one place only ('unique'), or at one place once the regions are
//!                kept in trace order without overlap ('order')
//!   5. compare   the differing words inside the region must be one permutation, with no repeated word, checkable
//!                relocated fields, and no data dependence turned round

use crate::build::{hex, read_pe, Result, Sched};
use crate::x86log::{Region as TraceRegion, Tid};
use indexmap::IndexMap;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::LazyLock;

macro_rules! rx {
    ($name:ident, $p:expr) => {
        static $name: LazyLock<Regex> = LazyLock::new(|| Regex::new($p).expect("a constant pattern"));
    };
}
rx!(ROW, r"^\s+([0-9a-f]{5})\t([0-9a-f]{8})\t\s*(\S+)\s*(.*)$");
rx!(PROC, r"^(\S+)\s+PROC\b");
rx!(ENDP, r"^\S+\s+ENDP\b");
rx!(OFFROW, r"^\s+[0-9a-f]{5}\b");
rx!(OREG, r"^(?:(r|fp|vr|cr)(\d+)|(sp|ctr|lr))(?:=[^\s:]*)?:[0-9a-f]+$");
rx!(TOKEN, r"\[[^]]*\]:[0-9a-f]+|\S+");
rx!(CONST, r"^(-?\d+):[0-9a-f]+$");
rx!(IGNORED, r"^(?:pas\d+|regset|ca(=\S*)?):|^s0:0$|^->$");
rx!(NOTE, r"(\w+)=(\S+)");
rx!(NUMBER, r"(?:^|,)(-?\d[0-9A-F]*h|-?\d+)");
rx!(REGFIELD, r"^(?:r|fr|vr|cr)\d+$");
rx!(SYMBOL, r"(?:^|,)\|?([?$_A-Za-z][^,|(+]*)");
rx!(HAVE, r"\b(?:r|fr|vr|cr)\d+\b");
rx!(VEC128, r"^(v.*|lv.*|stv.*)128$");
rx!(VEC128L, r"^(v.*|[sl]tv.*|lv.*|stv.*)128$");
rx!(XFORM, r"^(?:(l|st).*x$|l?v?(lvlx|lvrx|stvlx|stvrx|lvx|stvx|lvxl|stvxl|lvsl|lvsr)$)");
rx!(MEMDISP, r"^(?:([^\[]*?)\+)?(?:sp|r\d+)[^+]*\+(-?\d+)$");
rx!(FRAME31, r"^r31,r1,-\d+$");
rx!(VMADD, r"^v(n?m)(add|sub)c?fp");
rx!(SARG, r"^s\d$");
rx!(FUNVA, r"^\??(?:[A-Za-z]\w*?)_([0-9A-F]{8})(?:@|$)");
rx!(OPNUM, r"^op([0-9a-f]{2,3})\b");
rx!(OPNUMF, r"^op[0-9a-f]{1,3}$");
rx!(DUMP, r"^\s*(?:0x)?([0-9a-fA-F]{8})\s*:?\s+([0-9a-fA-F]{8})\b");

/// c2's own names of the machine opcodes c2scope's tables name after their mnemonic and number (the address forms: lea =
/// a frame slot's address, loffs / lau / lal = a global's offset / high / low half, lcarry), per build variant. (8153's
/// 0x282: a frame slot's address plus a constant, `addi r10,r1,local$-4`; one number more than 6251 from there)
fn c2names(variant: &str) -> &'static [(i64, &'static str)] {
    match variant {
        "6251" => &[(0x281, "lea"), (0x282, "loffs"), (0x285, "lau"), (0x286, "lal"), (0x28a, "lcarry")],
        "8153" => &[(0x281, "lea"), (0x282, "lea"), (0x283, "loffs"), (0x286, "lau"), (0x287, "lal"), (0x28c, "lcarry")],
        _ => &[],
    }
}

/// The opcodes of the selected Xbox 360 build.
pub struct Table {
    /// the first opcode past the scheduler's table: emits no word
    pub pseudo: i64,
    pub names: HashMap<i64, String>,
}

impl Table {
    pub fn of(b: &Sched) -> Result<Table> {
        let Some(x) = b.xenon_keys() else {
            return Ok(Table { pseudo: 0x293, names: HashMap::new() }); // not an Xbox 360 build: 6251's boundary
        };
        let var = c2names(x.variant.as_deref().unwrap_or(""));
        let mut names = HashMap::new();
        for (k, v) in b.opnames() {
            if v.ends_with('?') {
                continue; // `op276?`: a number the table could not name
            }
            let k = hex(k)?;
            names.insert(k, var.iter().find(|x| x.0 == k).map_or_else(|| v.clone(), |x| x.1.to_string()));
        }
        Ok(Table { pseudo: hex(&x.rows)?, names })
    }
}

// ---------------------------------------------------------------- 1. our code: c2's listing and object

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Ins {
    pub off: i64,
    pub word: u32,
    pub mn: String,
    pub ops: String,
}

/// The instructions of one function of a /FAsc listing. A code row that cannot be read is an error, never skipped.
pub fn listing(text: &str, func: &str) -> Result<Vec<Ins>> {
    let mut out: Vec<Ins> = vec![];
    let mut on = false;
    for ln in text.lines() {
        if let Some(m) = PROC.captures(ln) {
            on = &m[1] == func || m[1].starts_with(&format!("?{}@", func));
        } else if ENDP.is_match(ln) {
            on = false;
        } else if let Some(m) = ROW.captures(ln).filter(|_| on) {
            out.push(Ins {
                off: hex(&m[1])?,
                word: u32::from_str_radix(&m[2], 16).map_err(|e| e.to_string())?,
                mn: m[3].to_string(),
                ops: m[4].split('\t').next().unwrap_or("").trim().to_string(),
            });
        } else if on && OFFROW.is_match(ln) {
            return Err(format!("unread listing row: {:?}", ln));
        }
    }
    if out.iter().enumerate().any(|(k, i)| i.off != 4 * k as i64) {
        return Err("listing rows are not consecutive words".into());
    }
    Ok(out)
}

/// The words of a function and its relocations {word index: (relocation type, symbol)}.
pub type Code = (Vec<u32>, BTreeMap<usize, (u32, String)>);

const PAIR: u16 = 0x12;

/// The function `func` of a PowerPC COFF object.
pub fn coff(path: &str, func: &str) -> Result<Code> {
    let d = std::fs::read(path).map_err(|e| format!("{}: {}", path, e))?;
    let cut = || format!("{}: not a COFF object (cut short)", path);
    let le = |o: usize, n: usize| -> Result<u64> {
        let s = o.checked_add(n).and_then(|e| d.get(o..e)).ok_or_else(cut)?;
        Ok(s.iter().rev().fold(0, |a, c| a << 8 | *c as u64))
    };
    let (machine, nsec) = (le(0, 2)?, le(2, 2)? as usize);
    if machine != 0x1f2 {
        return Err(format!("{}: not an Xbox 360 (POWERPCBE) object: machine 0x{:x}", path, machine));
    }
    let (symoff, nsym, opt) = (le(8, 4)? as usize, le(12, 4)? as usize, le(16, 2)? as usize);
    let strtab = symoff + 18 * nsym;
    let name8 = |o: usize| -> Result<String> {
        let raw = d.get(o..o + 8).ok_or_else(cut)?;
        let bytes = if raw[..4] == [0; 4] {
            let s = strtab + le(o + 4, 4)? as usize;
            let t = d.get(s..).ok_or_else(cut)?;
            &t[..t.iter().position(|&c| c == 0).ok_or_else(cut)?]
        } else {
            let n = raw.iter().rposition(|&c| c != 0).map_or(0, |k| k + 1);
            &raw[..n]
        };
        Ok(bytes.iter().map(|&c| c as char).collect())
    };
    struct Sec {
        data: (usize, usize),
        reloc: (usize, usize),
        flags: u64,
    }
    let mut secs = vec![];
    for k in 0..nsec {
        let h = 20 + opt + 40 * k;
        secs.push(Sec { data: (le(h + 20, 4)? as usize, le(h + 16, 4)? as usize), reloc: (le(h + 24, 4)? as usize, le(h + 32, 2)? as usize),
                        flags: le(h + 36, 4)? });
    }
    let mut syms: HashMap<usize, String> = HashMap::new();
    let mut defs: Vec<(String, usize, usize)> = vec![];
    let mut k = 0;
    while k < nsym {
        let o = symoff + 18 * k;
        let name = name8(o)?;
        let (val, sec, typ, class, naux) = (le(o + 8, 4)? as usize, le(o + 12, 2)? as u16 as i16, le(o + 14, 2)?, le(o + 16, 1)?, le(o + 17, 1)? as usize);
        if sec > 0 && matches!(class, 2 | 3) && typ & 0x20 != 0 && secs.get(sec as usize - 1).is_some_and(|s| s.flags & 0x20 != 0) {
            defs.push((name.clone(), sec as usize - 1, val));
        }
        syms.insert(k, name);
        k += 1 + naux;
    }
    let mut c: Vec<&(String, usize, usize)> = defs.iter().filter(|f| f.0.contains(func)).collect();
    if c.is_empty() && defs.len() == 1 {
        c = defs.iter().filter(|f| f.2 == 0).collect();
    }
    let [&(_, sec, off)] = c[..] else {
        let names: Vec<&str> = defs.iter().map(|f| f.0.as_str()).collect();
        return Err(format!("{}: {} candidate functions in the object ({}) for {:?}", path, c.len(), names.join(", "), func));
    };
    let s = &secs[sec];
    let data = if s.data.0 != 0 { d.get(s.data.0..s.data.0 + s.data.1).ok_or_else(cut)?.to_vec() } else { vec![0; s.data.1] };
    let code = data.get(off..).ok_or_else(cut)?;
    let words = code.chunks_exact(4).map(|w| u32::from_be_bytes([w[0], w[1], w[2], w[3]])).collect();
    let mut rel = BTreeMap::new();
    for j in 0..s.reloc.1 {
        let o = s.reloc.0 + 10 * j;
        let (at, si, typ) = (le(o, 4)? as usize, le(o + 4, 4)? as usize, le(o + 8, 2)? as u16);
        if typ == PAIR {
            continue;
        }
        let at = at - at % 4;
        if at >= off {
            rel.insert((at - off) / 4, (typ as u32 & 0xff, syms.get(&si).cloned().unwrap_or_else(|| "?".into())));
        }
    }
    Ok((words, rel))
}

/// The bits of a word that are not filled in by the linker.
pub fn mask(reloc: Option<&(u32, String)>) -> u32 {
    match reloc.map(|r| r.0) {
        None => 0xffffffff,
        Some(0x06) => 0xfc000003,
        Some(0x07) => 0xffff0003,
        Some(0x02) => 0,
        Some(_) => 0xffff0000,
    }
}

/// (words, base) of the original: `size` bytes at `va` of a game image (x360img.py pe), or a file: a /FAsc listing of
/// `func` (base `va` or 0: a relocated word that moved cannot be checked), else rows `ADDRESS WORD ...`.
pub fn orig_words(path: Option<&str>, func: &str, image: Option<&str>, va: Option<i64>, size: usize) -> Result<(Vec<u32>, i64)> {
    if let Some(image) = image {
        let va = va.ok_or("--image needs --va VA")?;
        // a XEX's PE (x360img.py pe) is the loaded image itself: every byte sits at its RVA, whatever the section
        // headers' PointerToRawData say, so an Xbox 360 (POWERPCBE) image is read flat
        let d = std::fs::read(image).map_err(|e| format!("{}: {}", image, e))?;
        let le = |o: usize, n: usize| d.get(o..o + n).map(|x| x.iter().rev().fold(0u64, |a, c| a << 8 | *c as u64));
        let h = le(0x3c, 4).ok_or_else(|| format!("{}: not a PE image", image))? as usize;
        let data = if le(h + 4, 2) == Some(0x1f2) {
            let base = le(h + 24 + 28, 4).ok_or_else(|| format!("{}: not a PE image", image))? as i64;
            usize::try_from(va - base).ok().and_then(|o| d.get(o..o.checked_add(size)?)).map(<[u8]>::to_vec)
        } else {
            let pe = read_pe(image)?;
            u32::try_from(va).ok().map(|v| pe.read(v, size).to_vec())
        };
        let data = data.filter(|x| x.len() == size && size % 4 == 0)
            .ok_or_else(|| format!("{:#x} + {} is not inside the image or not whole words", va, size))?;
        return Ok((data.chunks_exact(4).map(|w| u32::from_be_bytes([w[0], w[1], w[2], w[3]])).collect(), va));
    }
    let path = path.ok_or("no original")?;
    let text = std::fs::read(path).map_err(|e| format!("{}: {}", path, e))?;
    let text = String::from_utf8_lossy(&text).replace("\r\n", "\n");
    if text.lines().any(|l| PROC.is_match(l)) {
        let code = listing(&text, func)?;
        if !code.is_empty() {
            return Ok((code.iter().map(|i| i.word).collect(), va.unwrap_or(0)));
        }
    }
    let rows: Vec<(i64, u32)> = text.lines().filter_map(|l| DUMP.captures(l))
        .filter_map(|m| Some((hex(&m[1]).ok()?, u32::from_str_radix(&m[2], 16).ok()?)))
        .collect();
    if rows.is_empty() || rows.iter().enumerate().any(|(k, r)| r.0 != rows[0].0 + 4 * k as i64) {
        return Err(format!("{}: no listing of {} and no consecutive ADDRESS WORD rows", path, func));
    }
    Ok((rows.iter().map(|r| r.1).collect(), rows[0].0))
}

// ---------------------------------------------------------------- 2. the trace: regions of the last Schedule run

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Node {
    pub lex: i64,
    /// None for a text-only trace
    pub op: Option<i64>,
    /// None without IL
    pub text: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Region {
    pub index: usize,
    pub nodes: IndexMap<i64, Node>,
    pub order: Vec<i64>,
    /// (lex, lex, type)
    pub edges: Vec<(i64, i64, i64)>,
}

/// The regions (two or more nodes) of one Schedule run of c2sched's parse, with its instr_text. The region index is the
/// run's region number, as c2sched and schedwant print it.
pub fn regions_of(regions: &[TraceRegion], txt: &HashMap<Tid, String>) -> Vec<Region> {
    let mut out = vec![];
    for (k, r) in regions.iter().enumerate() {
        let nodes: Vec<(Tid, &crate::x86log::Node)> = r.nodes.iter().filter(|(&t, _)| t != 0).map(|(&t, n)| (t, n)).collect();
        if nodes.len() < 2 {
            continue;
        }
        let ids: HashSet<Tid> = nodes.iter().map(|x| x.0).collect();
        if regions.get(k + 1).is_some_and(|n| n.nodes.keys().copied().filter(|&t| t != 0).collect::<HashSet<_>>() == ids) {
            continue; // 8153 schedules some regions again in the same run: the same tuples, the last emitted
        }
        let lex: HashMap<Tid, i64> = nodes.iter().map(|(t, n)| (*t, n.lex)).collect();
        out.push(Region {
            index: k,
            nodes: nodes.iter().map(|(t, n)| (n.lex, Node { lex: n.lex, op: Some(n.op), text: txt.get(t).cloned() })).collect(),
            order: r.issue.iter().flat_map(|(_, ts)| ts).filter_map(|t| lex.get(t).copied()).collect(),
            edges: r.edges.iter().filter_map(|e| Some((*lex.get(&e.from)?, *lex.get(&e.to)?, e.typ))).collect(),
        });
    }
    out
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum NodeKind {
    Code,
    Codeless,
    /// the trace does not say
    Unknown,
}

pub fn kind(t: &Table, n: &Node) -> NodeKind {
    match (n.op, &n.text) {
        (Some(op), text) => {
            if op >= t.pseudo {
                NodeKind::Codeless
            } else if text.as_ref().is_some_and(|x| !x.is_empty()) && t.names.contains_key(&op) {
                NodeKind::Code
            } else {
                NodeKind::Unknown
            }
        }
        (None, None) => NodeKind::Unknown, // text-only trace: "?" may or may not be an instruction
        (None, Some(x)) => match OPNUM.captures(x) {
            Some(m) if i64::from_str_radix(&m[1], 16).is_ok_and(|v| v >= t.pseudo) => NodeKind::Codeless,
            _ => NodeKind::Code,
        },
    }
}

// ---------------------------------------------------------------- 3. one node against one instruction

fn same(name: &str) -> &str {
    match name {
        "lea" => "addi",
        "loffs" => "li",
        "lau" => "lis",
        "lal" => "addi",
        "lcarry" => "subfe",
        "ret" => "blr",
        "vmr" => "vor",
        x => x,
    }
}

// c2scope: one c2 opcode is emitted as the AltiVec form or the VMX128 one by its registers, and four VMX128 forms have
// names of their own (vcsxwfp128 is vcfsx with vr32 and up): the AltiVec name for both
fn vmx_base(mn: &str) -> &str {
    match mn {
        "vcsxwfp" => "vcfsx",
        "vcuxwfp" => "vcfux",
        "vcfpsxws" => "vctsxs",
        "vcfpuxws" => "vctuxs",
        x => x,
    }
}

/// The base name of a listing mnemonic: slwi. -> rlwinm., beq -> bc, vspltw128 -> vspltw.
pub fn listed(mn: &str) -> String {
    let dot = if mn.ends_with('.') { "." } else { "" };
    let mn = mn.trim_end_matches('.');
    if mn.starts_with("tw") && mn != "tw" {
        return if mn.ends_with('i') { "twi" } else { "tw" }.into();
    }
    let base = match mn {
        "slwi" | "srwi" | "clrlwi" | "clrrwi" | "rotlwi" | "rotrwi" | "extlwi" | "extrwi" | "clrlslwi" => "rlwinm",
        "cmpwi" | "cmpdi" => "cmpi",
        "cmplwi" | "cmpldi" => "cmpli",
        "cmpw" | "cmpd" => "cmp",
        "cmplw" | "cmpld" => "cmpl",
        "mtctr" | "mtlr" => "mtspr",
        "mfctr" | "mflr" => "mfspr",
        "beq" | "bne" | "blt" | "ble" | "bgt" | "bge" | "bso" | "bns" | "bun" | "bnu" => "bc",
        x => x,
    };
    let base = VEC128L.replace(base, "$1");
    format!("{}{}", vmx_base(&base), dot)
}

fn condition(cc: &str) -> Option<&'static str> {
    Some(match cc {
        "e" => "beq",
        "ne" => "bne",
        "l" => "blt",
        "le" => "ble",
        "g" => "bgt",
        "ge" => "bge",
        _ => return None,
    })
}

fn text_name(n: &str) -> Option<&'static str> {
    Some(match n {
        "cmpw" => "cmp",
        "cmpwi" => "cmpi",
        "cmplw" => "cmpl",
        "cmplwi" => "cmpli",
        "mflr" => "mfspr",
        "tw" => "twi",
        "addi_281" => "lea",
        "lis_285" => "lau",
        "addi_286" => "lal",
        "subfe_28a" => "lcarry",
        "op282" => "loffs",
        _ => return None,
    })
}

/// c2's own name of a node's opcode. A text-only trace has c2scope's name, or opNNN where it has none.
fn traced_name(t: &Table, n: &Node) -> String {
    if let Some(name) = n.op.and_then(|o| t.names.get(&o)) {
        return text_name(name).map_or_else(|| name.clone(), String::from); // some are named as the listing does
    }
    let Some(text) = &n.text else {
        return format!("op{:x}", n.op.unwrap_or(0)); // an opcode the table does not name: no mnemonic is equal to it
    };
    let mn = text.split_whitespace().next().unwrap_or("");
    if let Some(x) = text_name(mn) {
        return x.into();
    }
    if OPNUMF.is_match(mn) {
        if let Some(v) = i64::from_str_radix(&mn[2..], 16).ok().and_then(|v| t.names.get(&v)) {
            return v.clone();
        }
    }
    mn.to_string()
}

fn reg(tok: &str) -> Option<String> {
    let m = OREG.captures(tok)?;
    Some(match m.get(3).map(|x| x.as_str()) {
        Some("sp") => "r1".into(),
        Some(x) => x.into(),
        None => format!("{}{}", if &m[1] == "fp" { "fr" } else { &m[1] }, &m[2]),
    })
}

#[derive(Default)]
struct Ops {
    dst: Vec<String>,
    src: Vec<String>,
    mem: Option<String>,
    consts: Vec<i64>,
    name: Option<String>,
    extra: IndexMap<String, String>,
}

/// The trace text of a node, split: registers written and read, [memory operand], constants, a plain name (frame slot,
/// variable or global), and the '; s0=... cc=...' suffix.
fn operands(text: &str) -> Ops {
    let rest = text.split_once('|').map_or("", |x| x.1);
    let (body, tail) = rest.split_once(" ; ").unwrap_or((rest, ""));
    let body = format!(" {} ", body);
    let (left, right) = body.split_once(" <- ").unwrap_or((&body, ""));
    let mut o = Ops::default();
    for (side, s) in [left, right].into_iter().enumerate() {
        let mut regs = vec![];
        for tok in TOKEN.find_iter(s).map(|m| m.as_str()) {
            if tok.starts_with('[') {
                o.mem = tok.get(1..tok.find(']').unwrap_or(tok.len())).map(String::from);
            } else if let Some(r) = reg(tok) {
                regs.push(r);
            } else if let Some(m) = CONST.captures(tok) {
                o.consts.push(m[1].parse().unwrap_or(0));
            } else if !IGNORED.is_match(tok) {
                o.name = Some(tok.rsplit_once(':').map_or(tok, |x| x.0).to_string());
            }
        }
        if side == 0 {
            o.dst = regs;
        } else {
            o.src = regs;
        }
    }
    o.extra = NOTE.captures_iter(tail).map(|m| (m[1].to_string(), m[2].to_string())).collect();
    o
}

/// The immediate fields of an instruction, from its word; from its text for the forms not decoded here.
fn numbers(i: &Ins) -> Vec<i64> {
    let (w, p) = (i.word as i64, i.word >> 26);
    match p {
        20 | 21 => vec![w >> 11 & 31, w >> 6 & 31, w >> 1 & 31],
        3 => vec![w >> 21 & 31, w & 0xffff],
        58 | 62 => vec![w & 0xfffc],
        30 => vec![w >> 11 & 31 | (w & 2) << 4, w >> 6 & 31 | w & 32],
        7 | 8 | 10..=15 | 24..=29 | 32..=55 => vec![w & 0xffff],
        _ => i.ops.split(',').filter_map(|x| {
            let m = NUMBER.captures(x).filter(|m| m.get(0).map_or("", |a| a.as_str()) == x)?;
            let x = &m[1];
            match x.strip_suffix('h') {
                Some(h) => i64::from_str_radix(h, 16).ok(),
                None => x.parse().ok(),
            }
        }).collect(),
    }
}

/// The symbol an operand of the listing names, without its offset.
fn symbol_in(i: &Ins) -> Option<String> {
    let blanked: Vec<&str> = i.ops.split(',').map(|x| if REGFIELD.is_match(x) { "" } else { x }).collect();
    SYMBOL.captures(&blanked.join(",")).map(|m| m[1].to_string())
}

/// The trace cuts a name at 79 characters.
fn same_symbol(traced: Option<&str>, printed: Option<&str>) -> bool {
    traced == printed
        || matches!((traced, printed), (Some(t), Some(p)) if !t.is_empty() && !p.is_empty() && t.len() == 79 && p.starts_with(t))
}

/// The register frame slots are addressed from. Some functions set r31 to the new frame just before stwu moves r1.
pub fn frame_register(code: &[Ins]) -> &'static str {
    if code.iter().any(|i| i.mn == "addi" && FRAME31.is_match(&i.ops)) { "r31" } else { "r1" }
}

/// None when the instruction can be this node, else what differs. frame: the register of frame_register().
pub fn mismatch(t: &Table, node: &Node, i: &Ins, frame: &str) -> Option<&'static str> {
    let name = traced_name(t, node);
    let base = VEC128.replace(&name, "$1").into_owned();
    let want_mn = same(&name);
    let want_mn = if want_mn == name { vmx_base(&base) } else { want_mn };
    if want_mn != listed(&i.mn) {
        return Some("opcode");
    }
    if matches!(name.as_str(), "blr" | "ret" | "bctr" | "bctrl") {
        return None;
    }
    let o = operands(node.text.as_deref().unwrap_or(""));
    let sym = symbol_in(i);
    let sym = sym.as_deref();
    if name == "b" || name == "bl" {
        let want = o.extra.get("s0").map(String::as_str).filter(|x| !x.is_empty()); // labels have other names there
        return (name == "bl" && want.is_some() && !same_symbol(want, sym)).then_some("symbol");
    }
    if name == "bdnz" {
        return None;
    }
    let have: Vec<String> = HAVE.find_iter(&i.ops).map(|m| m.as_str().to_string()).collect();
    let mut dst: Vec<String> = o.dst.iter().filter(|r| *r != "ctr" && *r != "lr").cloned().collect();
    if name.ends_with('.') {
        dst.retain(|r| !r.starts_with("cr")); // the record forms' implicit cr0 / cr6
    }
    if name == "bc" {
        let want: Vec<&String> = o.src.iter().filter(|r| r.starts_with("cr")).collect();
        if have.iter().collect::<Vec<_>>() != want && !(want.len() == 1 && want[0] == "cr0" && have.is_empty()) {
            return Some("registers");
        }
        let cc = o.extra.get("cc").and_then(|c| condition(c));
        return cc.filter(|&c| c != i.mn).map(|_| "condition");
    }
    if name == "mtspr" || name == "mfspr" {
        let spr = if name == "mtspr" { &o.dst } else { &o.src };
        let want = if name == "mtspr" { &o.src } else { &dst };
        let ok = spr.first().map(String::as_str) == i.mn.get(2..) && !spr.is_empty() && &have == want;
        return (!ok).then_some("registers");
    }
    let mut consts = o.consts.clone();
    let mut disp: Option<i64> = None;
    let want: Vec<String>;
    let loads = (name.starts_with('l') || name.starts_with("st")) && !["lea", "loffs", "lau", "lal", "li", "lis"].contains(&name.as_str());
    let first = |v: &[String]| v.iter().take(1).cloned().collect::<Vec<_>>();
    let cat = |a: &[String], b: &[String]| a.iter().chain(b).cloned().collect::<Vec<_>>();
    let src1: Vec<String> = o.src.iter().skip(1).cloned().collect();
    if o.mem.is_some() || (o.name.as_deref().is_some_and(|n| !n.is_empty()) && loads) {
        let store = name.starts_with("st");
        let value = if store { first(&o.src) } else { first(&dst) };
        let rest = if store { src1.clone() } else { o.src.clone() };
        match &o.mem {
            None => {
                // a frame slot: the base is implied, its offset is not in the trace
                want = cat(&value, &[frame.to_string()]);
                if !rest.is_empty() {
                    return Some("registers");
                }
            }
            Some(mem) => {
                let mut w = cat(&value, &rest);
                if XFORM.is_match(name.strip_suffix("128").unwrap_or(&name)) {
                    if rest.len() == 1 {
                        w = cat(&cat(&value, &["r0".to_string()]), &rest);
                    }
                } else if let Some(m) = MEMDISP.captures(mem) {
                    disp = m[2].parse().ok();
                    match m.get(1).map(|x| x.as_str()).filter(|x| !x.is_empty()) {
                        Some(s) => {
                            if !same_symbol(Some(s), sym) {
                                return Some("symbol");
                            }
                        }
                        None => {
                            if sym.is_some_and(|s| !s.is_empty() && !s.ends_with('$')) {
                                return Some("symbol");
                            }
                        }
                    }
                } else {
                    return Some("memory operand not understood");
                }
                want = w;
            }
        }
    } else if name == "lea" {
        want = cat(&dst, &[frame.to_string()]);
        if !o.src.is_empty() {
            return Some("registers");
        }
        consts.clear(); // c2scope: added to the slot's offset (8153's 0x282)
    } else if matches!(name.as_str(), "lau" | "lal" | "loffs") {
        want = cat(&dst, &o.src);
        // c2scope: a function's address (8153) names its symbol in the s0= / s1= note, the operand is `s0`
        let note = o.extra.iter().find(|(k, _)| SARG.is_match(k)).map(|x| x.1.as_str()).or(o.name.as_deref());
        let named = if o.name.as_deref().is_some_and(|n| SARG.is_match(n)) { note } else { o.name.as_deref() };
        if !same_symbol(named, sym) {
            return Some("symbol");
        }
    } else if matches!(name.as_str(), "lcarry" | "vmr" | "vmr128") {
        want = cat(&dst, &cat(&o.src, &o.src));
    } else if matches!(name.as_str(), "rlwimi" | "rldimi" | "vrlimi128") {
        let last: Vec<String> = o.src.last().into_iter().cloned().collect();
        if last == first(&dst) && first(&o.src) != first(&dst) {
            // c2scope: 8153 lists the written source last
            want = cat(&first(&dst), &o.src[..o.src.len().saturating_sub(1)]);
        } else if first(&o.src) != first(&dst) {
            return Some("registers"); // the source is sometimes listed as written as well
        } else {
            want = cat(&first(&dst), &src1);
        }
    } else if VMADD.is_match(&name) && o.src.len() == 3 {
        // the listing has the encoding's order: d, a, c, b
        want = cat(&dst, &[o.src[0].clone(), o.src[2].clone(), o.src[1].clone()]);
    } else if matches!(name.as_str(), "vspltisw" | "vspltisw128") {
        // the listing prints an unused vr0 (c2scope: 8153's does not, `vr63,0`)
        let zero = i.mn.ends_with("128") && have.len() == 2 && have[1] == "vr0";
        want = cat(&dst, &if zero { vec!["vr0".to_string()] } else { vec![] });
    } else if matches!(name.as_str(), "mfocrf" | "mfcr") {
        want = dst;
    } else if matches!(name.as_str(), "lwsync" | "mftb") {
        // c2scope: a constant the listing does not print (a barrier's kind, the time base's register number)
        want = dst;
        consts.clear();
    } else {
        want = cat(&dst, &o.src);
        if o.name.as_deref().is_some_and(|n| !n.is_empty()) {
            return Some("operand not understood");
        }
    }
    if have != want {
        return Some("registers");
    }
    if let Some(d) = disp {
        let last = numbers(i).last().copied().unwrap_or(0);
        if (last ^ d) & 0xfffc != 0 {
            return Some("displacement");
        }
        return (!matches!(i.word >> 26, 58 | 62) && (last ^ d) & 3 != 0).then_some("displacement");
    }
    let low = |v: &[i64]| v.iter().map(|c| c & 0xffff).collect::<Vec<_>>();
    (!consts.is_empty() && low(&consts) != low(&numbers(i))).then_some("immediate")
}

// ---------------------------------------------------------------- 4. the region in our code

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Place {
    /// {lex: 0-based word}; None: abstained
    pub lines: Option<IndexMap<i64, usize>>,
    /// 'unique' / 'order'
    pub how: Option<String>,
    pub why: Option<String>,
}

impl Place {
    fn not(why: &str) -> Place {
        Place { lines: None, how: None, why: Some(why.into()) }
    }
}

/// {region index: Place}. Regions in trace order.
pub fn place(t: &Table, regs: &[Region], code: &[Ins]) -> IndexMap<usize, Place> {
    let mut out: IndexMap<usize, Place> = IndexMap::new();
    let mut found: Vec<(usize, Vec<i64>, Vec<usize>, usize)> = vec![];
    let frame = frame_register(code);
    for r in regs {
        let set: HashSet<i64> = r.order.iter().copied().collect();
        if set.len() != r.nodes.len() || !set.iter().all(|x| r.nodes.contains_key(x)) || r.order.len() != r.nodes.len() {
            out.insert(r.index, Place::not("issue order is not the node list"));
            continue;
        }
        let kinds: HashMap<i64, NodeKind> = r.nodes.iter().map(|(&x, n)| (x, kind(t, n))).collect();
        let seq: Vec<i64> = r.order.iter().copied().filter(|x| kinds[x] != NodeKind::Codeless).collect();
        if kinds.values().any(|&k| k == NodeKind::Unknown) {
            out.insert(r.index, Place::not("a node of unknown kind"));
        } else if seq.len() < 2 {
            out.insert(r.index, Place::not("fewer than two instructions"));
        } else {
            let at: Vec<usize> = (0..(code.len() + 1).saturating_sub(seq.len()))
                .filter(|&s| seq.iter().enumerate().all(|(k, x)| mismatch(t, &r.nodes[x], &code[s + k], frame).is_none()))
                .collect();
            if at.is_empty() {
                out.insert(r.index, Place::not("fits nowhere"));
            } else {
                let n = at.len();
                found.push((r.index, seq, at, n));
            }
        }
    }
    let nowhere = out.values().filter(|p| p.why.as_deref() == Some("fits nowhere")).count();
    if nowhere > found.len() {
        // a trace of other code can still fit in a common sequence
        for f in found {
            out.insert(f.0, Place::not("most of the trace does not fit this listing"));
        }
        return out;
    }
    // the scheduler walks the function front to back: a place that leaves no room for an earlier or later region is out
    for forward in [true, false] {
        let mut edge: Option<usize> = None;
        let order: Vec<usize> = if forward { (0..found.len()).collect() } else { (0..found.len()).rev().collect() };
        for k in order {
            let n = found[k].1.len();
            found[k].2.retain(|&s| edge.is_none_or(|e| if forward { s >= e } else { s + n <= e }));
            let Some(&first) = found[k].2.first() else {
                for f in &found {
                    out.insert(f.0, Place::not("the regions do not fit in trace order"));
                }
                return out;
            };
            edge = Some(if forward { first + n } else { found[k].2[found[k].2.len() - 1] });
        }
    }
    for (k, seq, at, total) in found {
        let p = if at.len() == 1 {
            Place {
                lines: Some(seq.iter().enumerate().map(|(j, &x)| (x, at[0] + j)).collect()),
                how: Some(if total == 1 { "unique" } else { "order" }.into()),
                why: None,
            }
        } else {
            Place::not(if at.len() == 2 { "fits at 2 places" } else { "fits at 3 or more places" })
        };
        out.insert(k, p);
    }
    out
}

// ---------------------------------------------------------------- 5. the original's order

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Same,
    Reordered,
    Abstain,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Verdict {
    pub status: Status,
    pub why: Option<String>,
    pub lines: Vec<usize>,
    pub wanted: Option<Vec<i64>>,
    pub pairs: Option<Vec<(i64, i64)>>,
}

/// Does the original's relocated word at word `at` go where our symbol says? None when the name has no address.
pub fn target_ok(word: u32, at: usize, reloc: &(u32, String), base: i64, addend: i64) -> Option<bool> {
    let (typ, sym) = reloc;
    let m = FUNVA.captures(sym)?;
    if addend != 0 {
        return None;
    }
    let addr = i64::from_str_radix(&m[1], 16).ok()?;
    let word = word as i64;
    match typ {
        0x06 => {
            let li = (word & 0x3fffffc) - if word & 0x2000000 != 0 { 0x4000000 } else { 0 };
            Some(base + 4 * at as i64 + li == addr)
        }
        0x10 => Some(word & 0xffff == ((addr + 0x8000) >> 16) & 0xffff),
        0x11 => Some(word & 0xffff == addr & 0xffff),
        _ => None,
    }
}

/// The order in which the original has this region's instructions.
pub fn compare(r: &Region, p: &Place, words: &[u32], relocs: &BTreeMap<usize, (u32, String)>, orig: &[u32], base: i64) -> Verdict {
    let no = |why: &str, lines: &[usize]| {
        let mut l = lines.to_vec();
        l.sort();
        Verdict { status: Status::Abstain, why: Some(why.into()), lines: l, wanted: None, pairs: None }
    };
    if words.len() != orig.len() {
        return no("different word counts", &[]);
    }
    let Some(lines) = &p.lines else { return no(&format!("not placed: {}", p.why.as_deref().unwrap_or("None")), &[]) };
    let at: BTreeMap<usize, i64> = lines.iter().map(|(&x, &i)| (i, x)).filter(|x| x.0 < words.len()).collect();
    let differs = |i: usize, j: usize| (words[i] ^ orig[j]) & mask(relocs.get(&i)) != 0;
    let bad: Vec<usize> = (0..words.len()).filter(|&i| differs(i, i) && at.contains_key(&i)).collect();
    let addend = |i: usize| if relocs[&i].0 == 6 { 0 } else { (words[i] & 0xffff) as i64 };
    // c2scope: a relocated word whose unmasked bits agree can still be another call (two `bl`s swapped differ only in
    // the displacement the mask hides): where the original's word resolves, it must reach our symbol
    for &i in at.keys() {
        if let Some(rel) = relocs.get(&i) {
            if !bad.contains(&i) && words[i] != orig[i] && target_ok(orig[i], i, rel, base, addend(i)) == Some(false) {
                return no("a relocated word has another target", &[i]);
            }
        }
    }
    if bad.is_empty() {
        return Verdict { status: Status::Same, why: None, lines: vec![], wanted: Some(r.order.clone()), pairs: Some(vec![]) };
    }
    let mut dest: BTreeMap<usize, usize> = BTreeMap::new();
    for &i in &bad {
        let to: Vec<usize> = bad.iter().copied().filter(|&j| !differs(i, j)).collect();
        if to.len() != 1 {
            return no(if to.is_empty() { "not a permutation inside the region" } else { "repeated word" }, &bad);
        }
        dest.insert(i, to[0]);
    }
    if dest.values().collect::<HashSet<_>>().len() != bad.len() {
        return no("repeated word", &bad);
    }
    // its twin stayed put: which of the two moved is unknown
    if bad.iter().any(|&i| at.keys().any(|&j| i != j && words[i] == words[j] && relocs.get(&i) == relocs.get(&j))) {
        return no("repeated word", &bad);
    }
    for &i in &bad {
        if let Some(rel) = relocs.get(&i) {
            match target_ok(orig[dest[&i]], dest[&i], rel, base, addend(i)) {
                Some(true) => {}
                None => return no("a moved relocated word cannot be checked", &bad),
                Some(false) => return no("a moved word has another target", &bad),
            }
        }
    }
    let mut moved: Vec<i64> = lines.keys().copied().collect();
    moved.sort_by_key(|x| dest.get(&lines[x]).copied().unwrap_or(lines[x]));
    let mut new = moved.into_iter();
    // a codeless node keeps its traced slot
    let wanted: Vec<i64> = r.order.iter().map(|x| if lines.contains_key(x) { new.next().unwrap_or(*x) } else { *x }).collect();
    let pos: HashMap<i64, usize> = wanted.iter().enumerate().map(|(k, &x)| (x, k)).collect();
    let placed: Vec<i64> = r.order.iter().copied().filter(|x| lines.contains_key(x)).collect();
    let mut pairs = vec![];
    for (i, &a) in placed.iter().enumerate() {
        for &b in &placed[i + 1..] {
            if pos[&a] > pos[&b] {
                pairs.push((a, b));
            }
        }
    }
    if r.edges.iter().any(|&(a, b, y)| y & 1 != 0 && pairs.contains(&(a, b))) {
        return no("the original order would break a data dependence", &bad);
    }
    Verdict { status: Status::Reordered, why: None, lines: bad, wanted: Some(wanted), pairs: Some(pairs) }
}

/// {region index: (Place, Verdict)}
pub fn align(t: &Table, regs: &[Region], code: &[Ins], words: &[u32], relocs: &BTreeMap<usize, (u32, String)>, orig: &[u32], base: i64)
    -> IndexMap<usize, (Place, Verdict)> {
    let places = place(t, regs, code);
    regs.iter()
        .filter_map(|r| {
            let p = places.get(&r.index)?;
            Some((r.index, (p.clone(), compare(r, p, words, relocs, orig, base))))
        })
        .collect()
}

/// A hook spec whose IL dump is c2trace's extended one (`%+`: notes after ` ; `, s0= the call target or label, cc= the
/// branch condition, and the P lines of code-less tuples), which step 3 checks symbols and conditions with.
pub fn extended(spec: &str) -> String {
    match spec.strip_suffix('%') {
        Some(s) => format!("{}%+", s),
        None => spec.to_string(),
    }
}
