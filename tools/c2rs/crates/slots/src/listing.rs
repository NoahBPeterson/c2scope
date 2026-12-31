//! Our /FAsc listing: the frame symbols of a function (`name$ = -12 ; size = 4` and the instructions naming them),
//! their pairing with the packer's elements, and the instruction texts.

use crate::parse::FuncTrace;
use crate::types::*;
use indexmap::IndexMap;
use neartriage::listing::{listing_proc, Listing};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::LazyLock;

/// A frame symbol of one function's listing.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Slot {
    pub off: i64,
    pub size: Option<i64>,
    pub refs: i64,
    pub line: Option<i64>,
    /// the first instruction that references it, and the first call after (within 12 instructions)
    pub first: Option<String>,
    pub call: Option<String>,
}

pub type Slots = IndexMap<String, Slot>;

static SYMLINE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(\S+) = (-?\d+)\s*(?:; size = (\d+))?\s*$").unwrap());
pub static OPSYM: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"([_$A-Za-z0-9?@]+)\[(?:esp|ebp|rsp|rbp|r1[0-5]\b)").unwrap());
static LINE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^; (\d+)\s*:").unwrap());
static BYTES: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*[0-9a-f]{5}\s+(?:[0-9a-f]{2}\s)+\s*").unwrap());
static SPACES: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\s+").unwrap());

pub fn read_text(path: &str) -> R<String> {
    let b = std::fs::read(path).map_err(|e| Error(format!("{path}: {e}")))?;
    Ok(String::from_utf8_lossy(&b).replace("\r\n", "\n"))
}

fn proc_text<'a>(text: &'a str, func: &str) -> R<(usize, &'a str)> {
    let (i, j) = listing_proc(text, func).map_err(Error)?;
    Ok((i, &text[i..j]))
}

/// The frame symbols of `func`; None when the listing has no such PROC.
pub fn listing_slots(text: &str, func: &str) -> Option<Slots> {
    let (i, body) = proc_text(text, func).ok()?;
    let head: Vec<&str> = text[..i].lines().collect();
    let mut syms = Slots::new();
    for ln in head.iter().rev().take(4000) {
        if let Some(m) = SYMLINE.captures(ln) {
            let (Ok(off), size) = (m[2].parse(), m.get(3).and_then(|s| s.as_str().parse().ok())) else { continue };
            syms.insert(m[1].to_string(), Slot { off, size, ..Default::default() });
            continue;
        }
        if !syms.is_empty() || ln.trim().is_empty() || ln.starts_with(';') || ln.contains("PROC") || ln.contains("ENDP") {
            if !syms.is_empty() && !ln.starts_with('_') && !ln.starts_with('$') && !ln.starts_with("tv") {
                break;
            }
            continue;
        }
        break;
    }
    let mut line = None;
    // (symbol, instructions still looked through for its call)
    let mut pending: Vec<(usize, i32)> = vec![];
    for ln in body.lines() {
        if let Some(m) = LINE.captures(ln) {
            line = m[1].parse().ok();
            continue;
        }
        let code = ln.split(';').next().unwrap_or("");
        let ins = BYTES.replace(code, "").trim().to_string();
        let ins = SPACES.replace_all(&ins, " ").into_owned();
        if ins.starts_with("call") && !ins[4..].starts_with(|c: char| c.is_alphanumeric() || c == '_') {
            for (k, _) in pending.drain(..) {
                syms[k].call = Some(ins.split_once(' ').map_or("", |x| x.1).to_string());
            }
        } else if !ins.is_empty() && !ins.ends_with(':') {
            for p in &mut pending {
                p.1 -= 1;
            }
            pending.retain(|p| p.1 > 0);
        }
        for m in OPSYM.captures_iter(code) {
            let Some(k) = syms.get_index_of(&m[1]) else { continue };
            let s = &mut syms[k];
            s.refs += 1;
            s.line = s.line.or(line);
            if s.first.is_none() && !ins.is_empty() {
                s.first = Some(ins.clone());
                pending.push((k, 12));
            }
        }
    }
    Some(syms)
}

/// (locals, parameter homes): what MdmInsertEntryExit and the listing add to a packed offset / a home (8 + 8i).
/// Locals: + A when their frame register (FUNC+0x74) is rsp and B == A, else + A - B (alloca frames: rbp = rsp + B;
/// dynamic alignment: the aligned rbp, so + 0). Homes: + F + pushed bytes, - B when the parameters' frame register
/// (FUNC+0x78) is not rsp (alloca: rbp, or r13 next to a dynamically aligned rbp), - F when
/// TryRemoveArgumentAreaFromStackFrame deleted the `sub rsp, F` (F = 0 at encoding). Frame records without the
/// registers: the rsp rule.
pub fn frame_deltas(fr: &Frame) -> (i64, i64) {
    let (lrsp, prsp) = (fr.lrsp.unwrap_or(true), fr.prsp.unwrap_or(true));
    let gone = if fr.fend == Some(0) { fr.f } else { 0 };
    (if lrsp && fr.b == fr.a { fr.a } else { fr.a - fr.b }, fr.f + fr.pushed - if prsp { 0 } else { fr.b } - gone)
}

/// The listing's entry for each element, by name stem (or tv<key>) and final offset.
pub fn attach(f: &FuncTrace, s: &Snapshot, syms: &Slots) -> IndexMap<ElemId, Listed> {
    let mut offs: HashMap<ElemId, i64> = HashMap::new();
    for c in &s.obs.cols {
        for &(i, off) in &c.members {
            let Some(off) = off else { continue };
            let d = f.frame.as_ref().map_or(0, |fr| {
                let d = frame_deltas(fr);
                if (c.c as usize) < s.params.len() { d.1 } else { d.0 }
            });
            offs.insert(i, off + d);
        }
    }
    let stem = |n: &str| if n.starts_with('$') { n.to_string() } else { n.split('$').next().unwrap_or(n).to_string() };
    let mut by: HashMap<String, Vec<&str>> = HashMap::new();
    for n in syms.keys() {
        by.entry(stem(n)).or_default().push(n);
    }
    let mut used: BTreeSet<&str> = BTreeSet::new();
    let mut out = IndexMap::new();
    for (&i, e) in &s.elems {
        let cands: Vec<&str> = match e.name.as_deref().filter(|n| !n.is_empty()) {
            Some(nm) => {
                let st = stem(nm);
                let under = format!("_{st}");
                by.get(&st).into_iter().chain(by.get(&under)).flatten().copied()
                    .chain(syms.get_key_value(nm).map(|(k, _)| k.as_str()))
                    .filter(|n| !used.contains(n)).collect()
            }
            None => {
                let t = format!("tv{}", e.key.filter(|k| *k != 0).unwrap_or(-1));
                syms.get_key_value(&t).map(|(k, _)| k.as_str()).into_iter().collect()
            }
        };
        // several locals of one name (`_q$113435`, `_q$113440`, ..): the listing's number is the element's tnum.
        // Only then the final offset (elements of one colour share it) or a single candidate
        let exact = cands.iter().find(|n| {
            e.tnum.is_some_and(|t| n.split('$').next_back() == Some(&t.to_string()) && n.get(1..).is_some_and(|r| r.contains('$')))
        });
        let pick = exact
            .or_else(|| cands.iter().find(|n| offs.get(&i) == Some(&syms[**n].off)))
            .or_else(|| (cands.len() == 1).then(|| &cands[0]))
            .copied();
        if let Some(n) = pick {
            used.insert(n);
            let x = &syms[n];
            out.insert(i, Listed { lname: n.to_string(), loff: Some(x.off), lsize: x.size, lrefs: Some(x.refs), line: x.line,
                                   first: x.first.clone(), call: x.call.clone() });
        }
    }
    out
}

static OFFS_HEAD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s+([0-9a-f]{5})\t[0-9a-f ]+(?:\t+ (\w+)\s*(.*))?$").unwrap());
static OFFS_CONT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\t[0-9a-f ]+\t+ (\w+)\s*(.*)").unwrap());
static COMMENT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\s*;.*").unwrap());

/// {offset: 'mnemonic operands'} of our listing of func, the operands with their symbol names.
pub fn listing_offsets(text: &str, func: &str) -> R<BTreeMap<i64, String>> {
    let (_, body) = proc_text(text, func)?;
    let (mut out, mut pend) = (BTreeMap::new(), None);
    let join = |mn: &str, ops: &str| format!("{mn} {}", COMMENT.replace_all(ops, "")).trim().to_string();
    for ln in body.lines() {
        if let Some(m) = OFFS_HEAD.captures(ln) {
            let at = i64::from_str_radix(&m[1], 16).map_err(|e| Error(e.to_string()))?;
            match m.get(2) {
                Some(mn) => {
                    out.insert(at, join(mn.as_str(), m.get(3).map_or("", |g| g.as_str())));
                    pend = None;
                }
                None => pend = Some(at),
            }
        } else if let (Some(c), Some(at)) = (OFFS_CONT.captures(ln), pend) {
            out.insert(at, join(&c[1], &c[2]));
            pend = None;
        }
    }
    Ok(out)
}

/// The names some `lea` of the function takes the address of (address-taken elements: only their scope and first
/// definition change their lifetime).
pub fn lea_names(text: &str, func: &str) -> R<BTreeSet<String>> {
    Ok(listing_offsets(text, func)?.values().filter(|t| t.starts_with("lea "))
        .flat_map(|t| OPSYM.captures_iter(t).map(|m| m[1].to_string()).collect::<Vec<_>>()).collect())
}

/// The listing's instructions with their decoding (neartriage's reader).
pub fn instrs(asm: &str, func: &str, x64: bool) -> R<Listing> {
    neartriage::listing::listing_instrs(asm, func, x64).map_err(Error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn several_locals_of_one_name_are_paired_by_number() {
        let e = |tnum, key| Elem { name: Some("_q".into()), key: Some(key), tnum: Some(tnum), ..Default::default() };
        let mut s = Snapshot::default();
        s.elems = [(1, e(300, 5)), (2, e(100, 6)), (3, e(200, 7))].into_iter().collect();
        s.obs.cols = vec![ObsCol { c: 0, base: None, members: vec![(1, Some(-140)), (2, Some(-140)), (3, Some(-112))] }];
        let slot = |off| Slot { off, size: Some(16), refs: 1, line: Some(1), ..Default::default() };
        let syms: Slots = [("_q$100".into(), slot(-140)), ("_q$200".into(), slot(-112)), ("_q$300".into(), slot(-140))].into();
        let got = attach(&FuncTrace::default(), &s, &syms);
        let names: Vec<(ElemId, &str)> = got.iter().map(|(i, l)| (*i, l.lname.as_str())).collect();
        assert_eq!(names, [(1, "_q$300"), (2, "_q$100"), (3, "_q$200")]);
    }

    /// rsp frame / alloca (rbp = rsp + B) / dynamic alignment / argument area removed.
    #[test]
    fn frame_deltas_by_kind() {
        let fr = Frame { a: 32, f: 64, pushed: 8, b: 32, ..Default::default() };
        let alloca = Frame { lrsp: Some(false), prsp: Some(false), ..fr.clone() };
        let dynamic = Frame { lrsp: Some(false), ..fr.clone() };
        let removed = Frame { a: 32, f: 40, pushed: 0, b: 32, fend: Some(0), ..Default::default() };
        assert_eq!([frame_deltas(&fr), frame_deltas(&alloca), frame_deltas(&dynamic), frame_deltas(&removed)],
                   [(32, 72), (0, 40), (0, 72), (32, 0)]);
    }
}
