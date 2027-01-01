//! How far a compiled function is from the original, from two listings in the spelling of tools/x64check.py's (64-bit
//! register names; x86 rows are widened first): tools/x64metrics.py's `metrics`.
use crate::{intern, lev, opcodes, Tag};
use regex::{Captures, Regex};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::hash::Hash;

macro_rules! rx {
    ($t:expr) => {{
        static R: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
        R.get_or_init(|| Regex::new($t).expect("a pattern of this file"))
    }};
}

fn regs() -> &'static Regex {
    rx!(r"\b(?:[re]?(?:ax|bx|cx|dx|si|di|bp|sp)|[abcd]l|[abcd]h|sil|dil|bpl|spl|r(?:8|9|1[0-5])[dwb]?|[xy]mm1[0-5]|[xy]mm[0-9])\b")
}
fn slot() -> &'static Regex {
    rx!(r"\[(rsp|rbp)(?: ([+-]) (0x[0-9a-f]+|\d+))?\]")
}

/// The 64-bit register a general register's name is a part of; None for any other name.
pub fn full(name: &str) -> Option<&'static str> {
    const LEGACY: [(&str, [&str; 4]); 8] = [
        ("rax", ["eax", "ax", "al", "ah"]), ("rbx", ["ebx", "bx", "bl", "bh"]), ("rcx", ["ecx", "cx", "cl", "ch"]), ("rdx", ["edx", "dx", "dl", "dh"]),
        ("rsi", ["esi", "si", "sil", "sil"]), ("rdi", ["edi", "di", "dil", "dil"]), ("rbp", ["ebp", "bp", "bpl", "bpl"]), ("rsp", ["esp", "sp", "spl", "spl"]),
    ];
    const NEW: [&str; 8] = ["r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];
    LEGACY.iter().find(|(f, parts)| *f == name || parts.contains(&name)).map(|x| x.0)
        .or_else(|| NEW.into_iter().find(|f| name.strip_prefix(f).is_some_and(|w| matches!(w, "" | "d" | "w" | "b"))))
}

/// What the rows are compared by: a jump inside the function without its target (the order says where), a direct call as one key
/// (its displacement is 0 in an object).
pub fn keys<S: AsRef<str>>(rows: &[S]) -> Vec<String> {
    rows.iter().map(|k| {
        let k = k.as_ref();
        if rx!(r"^call (\+0x[0-9a-f]+|<target>)$").is_match(k) {
            return "call <target>".into();
        }
        rx!(r"^(j\w+|loop\w*) (?:\+0x[0-9a-f]+|<target>)$").captures(k).map_or_else(|| k.into(), |m| format!("{} +L", &m[1]))
    }).collect()
}

/// Every register R, every stack slot [S].
pub fn shape<S: AsRef<str>>(keys: &[S]) -> Vec<String> {
    keys.iter().map(|k| regs().replace_all(&slot().replace_all(k.as_ref(), "[S]"), "R").into_owned()).collect()
}

/// A stack slot: its base register, its offset.
pub type Slot = (String, i128);

/// The registers (64-bit names) and the stack slots of one key, in order.
pub fn operands(key: &str) -> (Vec<String>, Vec<Slot>) {
    let r = regs().find_iter(&slot().replace_all(key, "[S]")).map(|m| full(m.as_str()).unwrap_or(m.as_str()).to_string()).collect();
    let off = |m: &Captures| {
        let v = m.get(3).map_or(0, |x| x.as_str().strip_prefix("0x").map_or_else(|| x.as_str().parse(), |h| i128::from_str_radix(h, 16)).unwrap_or(0));
        (m[1].to_string(), if m.get(2).is_some_and(|s| s.as_str() == "-") { -v } else { v })
    };
    (r, slot().captures_iter(key).map(|m| off(&m)).collect())
}

/// How often each item came, the most frequent first, equals in the order they came.
fn counted<T: Hash + Eq + Clone>(items: impl IntoIterator<Item = T>) -> Vec<(T, usize)> {
    let (mut at, mut out): (HashMap<T, usize>, Vec<(T, usize)>) = Default::default();
    for x in items {
        let k = *at.entry(x.clone()).or_insert(out.len());
        if k == out.len() {
            out.push((x, 0));
        }
        out[k].1 += 1;
    }
    out.sort_by_key(|x| std::cmp::Reverse(x.1));
    out
}

/// Pairs that break the majority's mapping plus mappings that are not the identity, and the mapping (original -> ours).
fn mapping<T: Hash + Eq + Clone>(pairs: Vec<(T, T)>) -> (usize, Vec<(T, T)>) {
    let pairs = counted(pairs);
    let mut best: Vec<(T, T)> = vec![];
    let mut cost = 0;
    for ((x, y), n) in pairs {
        match best.iter().find(|b| b.0 == x) {
            None => best.push((x, y)),
            Some(b) if b.1 != y => cost += n,
            Some(_) => {}
        }
    }
    (cost + best.iter().filter(|(x, y)| x != y).count(), best)
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Metrics {
    /// Levenshtein distance over the instructions
    pub edits: usize,
    /// the same over their shapes: what is left when registers and the frame's layout cost nothing
    pub edits_noreg: usize,
    /// register choice and frame layout as a mapping: about 1 per different choice
    pub mapcost: usize,
    /// our register -> the original's, over the instructions whose shape aligns
    pub regpairs: BTreeMap<String, String>,
    pub n_orig: usize,
    pub n_ours: usize,
    /// the original's rows that differ, by number
    pub bad: Vec<usize>,
    /// the most common shape edits (`orig => ours`)
    pub ops: Vec<(String, usize)>,
}

pub fn metrics<S: AsRef<str>>(orig: &[S], mine: &[S]) -> Metrics {
    let (a, b) = (keys(orig), keys(mine));
    let (sa, sb) = (shape(&a), shape(&b));
    let ((ka, kb), (na, nb)) = (intern(&a, &b), intern(&sa, &sb));
    let mut bad: Vec<usize> = vec![];
    for (t, i1, i2, ..) in opcodes(&ka, &kb) {
        if t != Tag::Equal {
            bad.extend((i1..i2.max(i1 + 1)).filter(|i| *i < orig.len()));
        }
    }
    bad.truncate(3000);
    let cut = |v: &[String], k: usize, end: usize| if k < end { v[k].chars().take(48).collect() } else { "-".to_string() };
    let (mut ops, mut rs, mut ss) = (vec![], vec![], vec![]);
    for (t, i1, i2, j1, j2) in opcodes(&na, &nb) {
        if t != Tag::Equal {
            ops.extend((0..(i2 - i1).max(j2 - j1)).map(|k| format!("{} => {}", cut(&sa, i1 + k, i2), cut(&sb, j1 + k, j2))));
            continue;
        }
        for k in 0..i2 - i1 {
            let ((ra, oa), (rb, ob)) = (operands(&a[i1 + k]), operands(&b[j1 + k]));
            rs.extend(ra.into_iter().zip(rb));
            ss.extend(oa.into_iter().zip(ob));
        }
    }
    let ((rcost, best), (scost, _)) = (mapping(rs), mapping(ss));
    let mut ops = counted(ops);
    ops.truncate(60);
    Metrics {
        edits: lev(&ka, &kb), edits_noreg: lev(&na, &nb), mapcost: rcost + scost, regpairs: best.into_iter().map(|(x, y)| (y, x)).collect(),
        n_orig: a.len(), n_ours: b.len(), bad, ops,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_shapes() {
        assert_eq!((full("r10d"), full("sil"), full("r16"), full("xmm3"), full("r8")), (Some("r10"), Some("rsi"), None, None, Some("r8")));
        assert_eq!(shape(&["vmovups ymmword ptr [rsp + 0x20], ymm3", "mov rax, qword ptr [rbp - 8]"]), ["vmovups ymmword ptr [S], R", "mov R, qword ptr [S]"]);
        assert_eq!(operands("mov eax, dword ptr [rbp - 0x10]"), (vec!["rax".to_string()], vec![("rbp".to_string(), -16)]));
        assert_eq!(keys(&["je +0x12", "call +0x5", "jmp rax"]), ["je +L", "call <target>", "jmp rax"]);
    }

    #[test]
    fn one_other_register() {
        let m = metrics(&["mov rbx, rcx", "add rbx, 1", "ret"], &["mov rsi, rcx", "add rsi, 1", "ret"]);
        assert_eq!((m.edits, m.edits_noreg, m.mapcost, m.regpairs["rsi"].as_str(), m.bad.len()), (2, 0, 1, "rbx", 2));
        let m = metrics(&["mov rbx, rcx", "ret"], &["mov rbx, rcx", "nop", "ret"]);
        assert_eq!((m.edits, m.edits_noreg, m.mapcost, m.ops), (1, 1, 0, vec![("- => nop".to_string(), 1)]));
    }
}
