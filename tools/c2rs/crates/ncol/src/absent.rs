//! --absent: every local and parameter with no row in the candidate table, and why, from GrgIdentifyCandidates' leaf walk
//! (what it refused; the candidates it made that NColor never saw) and the IL at dop2_PreLowerGlobalOpts' entry (the
//! references GlobalOptimize removed). The two are joined by the base name: NColor's names carry $N.
use crate::record::{Early, Function};
use indexmap::{IndexMap, IndexSet};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;

/// (name, kind, reason)
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Absent(pub String, pub String, pub String);

/// Why a name has no row.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Why<'a> {
    /// GrgIdentifyCandidates made it a candidate; NColor's row is another symbol's
    Replaced { carrier: Option<String> },
    Volatile { flag: u32 },
    NotEnregisterable,
    CandidateTest,
    OptimizerGates,
    OnlyItsAddress { name: &'a str },
    Removed { defs: &'a [Def<'a>], uses: usize, carrier: Option<String> },
}

/// Where the IL before GlobalOptimize defines a name.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Def<'a> {
    line: &'a str,
    op: &'a str,
}

/// How that IL uses a name.
#[derive(Default)]
struct Mentions<'a> {
    defs: Vec<Def<'a>>,
    uses: usize,
    /// uses of its address
    addrs: usize,
    /// names on the other side of its tuples
    partners: BTreeSet<&'a str>,
}

impl fmt::Display for Why<'_> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Why::Replaced { carrier } => {
                f.write_str("a register candidate before NColor whose references NColor never saw (NColCanon's replacement syms, or a copy \
                    into it was coalesced)")?;
                carrier.iter().try_for_each(|c| write!(f, "; its value lives in {c}"))
            }
            Why::Volatile { flag } => write!(f, "volatile (leaf flag {flag:#x}): GrgIdentifyCandidates leaves it in memory"),
            Why::NotEnregisterable => f.write_str("its type is not enregisterable (TyMdCanEnReg refused it)"),
            Why::CandidateTest => f.write_str("the candidate test refused it (sym kind 0xa)"),
            Why::OptimizerGates => f.write_str("the optimizer gates refused it (TLS+0x123f4, or global optimisation is off)"),
            Why::OnlyItsAddress { name } => write!(f, "only its address is used (&{name}, or an aggregate whose fields are separate \
                locals): it lives in memory"),
            Why::Removed { defs, uses, carrier } => {
                f.write_str("every reference was removed before GrgIdentifyCandidates, by GlobalOptimize (copy or constant propagation, \
                    CSE, dead stores)")?;
                if !defs.is_empty() {
                    let at: Vec<&str> = defs.iter().map(|d| d.line).collect();
                    write!(f, " (defs at +{}; {uses} use(s) also removed)", at.join(", +"))?;
                }
                match carrier {
                    Some(c) => write!(f, "; its value lives in {c}")?,
                    None => f.write_str(": its value lives in the values it was copied into")?,
                }
                let op = |names: &[&str]| defs.iter().any(|d| names.contains(&d.op.to_uppercase().as_str()));
                // a shift or division whose single use was the zero test is the mask fold (`test reg,-2/-4`) or the sdiv idiom; an
                // original with a bare `sub; sar 1; jne` needs a use without code to keep the idiom's sar
                let shifted = op(&["OPSHR", "OPSHL"]);
                if shifted || op(&["OPDIV"]) {
                    write!(f, "; a removed {} whose only use was the compare is the mask fold (test reg,-2/-4) or the sdiv idiom \
                        (cdq;sub;sar): to reproduce a bare `sub; sar 1; jne`, keep the pointer-difference idiom and add a zero-code use - \
                        `__assume(v >= 0)` on a named local of the difference (library L0550)", if shifted { "shift" } else { "division" })?;
                }
                Ok(())
            }
        }
    }
}

/// A name without NColor's `$N` (`p$1`: the next SSR slot of `p`).
pub fn base_name(n: &str) -> &str {
    match n.rfind('$') {
        Some(k) if k + 1 < n.len() && n[k + 1..].bytes().all(|b| b.is_ascii_digit()) => &n[..k],
        _ => n,
    }
}

fn is_word(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c >= 0x80
}

/// The names in an operand: `NAME:TYPE`.
fn names(t: &str) -> impl Iterator<Item = &str> {
    let b = t.as_bytes();
    let mut i = 0;
    std::iter::from_fn(move || {
        while i < b.len() {
            let s = i;
            let starts = (is_word(b[s]) && !b[s].is_ascii_digit() || b[s] == b'$') && (s == 0 || !(is_word(b[s - 1]) || b"?@$".contains(&b[s - 1])));
            i += 1;
            if !starts {
                continue;
            }
            while i < b.len() && (is_word(b[i]) || b[i] == b'$') {
                i += 1;
            }
            if b.get(i) == Some(&b':') && b.get(i + 1).is_some_and(u8::is_ascii_hexdigit) {
                return Some(&t[s..i]);
            }
        }
        None
    })
}

/// t/s/k<N> temporaries and immediates, pas<N> (the extended dump's marks), and the compiler's own names.
fn internal(n: &str) -> bool {
    let digits = |t: &str| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit());
    n.starts_with("__") || n.strip_prefix("pas").or_else(|| n.strip_prefix(['s', 't', 'k'])).is_some_and(digits)
}

/// The operands whose address flows: the `s0=&` / `d1=&` notes of the extended dump, (is a source, index).
fn address_notes(ops: &str) -> Vec<(bool, usize)> {
    ops.match_indices("=&").filter_map(|(k, _)| {
        let t = &ops[..k];
        let d = t.trim_end_matches(|c: char| c.is_ascii_digit());
        let side = d.chars().last()?;
        (matches!(side, 's' | 'd')).then(|| Some((side == 's', t[d.len()..].parse().ok()?)))?
    }).collect()
}

fn mentions(il: &[String]) -> IndexMap<&str, Mentions<'_>> {
    let mut out: IndexMap<&str, Mentions> = IndexMap::new();
    for ln in il.iter().filter(|l| l.starts_with("I ")) {
        let (head, ops) = ln.split_once('|').unwrap_or((ln, ""));
        let hf: Vec<&str> = head.split_whitespace().collect();
        let [_, _, op, line, ..] = hf[..] else { continue };
        let (dst, src) = ops.split_once("<-").unwrap_or((ops, ""));
        let (dst, src): (Vec<&str>, Vec<&str>) = (dst.split_whitespace().collect(), src.split_whitespace().collect());
        let taken: HashSet<&str> = address_notes(ops).into_iter()
            .filter_map(|(s, i)| if s { src.get(i) } else { dst.get(i) }).flat_map(|t| names(t)).map(base_name).collect();
        let call = op.to_lowercase().contains("call");
        for (is_src, toks) in [(false, &dst), (true, &src)] {
            for (i, tok) in toks.iter().enumerate() {
                for n in names(tok).filter(|n| !internal(n) && !(call && is_src && i == 0)) {
                    let e = out.entry(n).or_default();
                    if is_src {
                        e.uses += 1;
                        e.addrs += taken.contains(n) as usize;
                    } else {
                        e.defs.push(Def { line, op });
                        e.partners.extend(src.iter().filter_map(|t| names(t).next()).map(base_name));
                    }
                    e.partners.extend(dst.iter().filter_map(|t| names(t).next()).map(base_name));
                }
            }
        }
    }
    out
}

fn kind(k: u32) -> String {
    match k {
        3 => "temp".into(),
        4 => "local".into(),
        5 => "param".into(),
        0xd => "imm".into(),
        k => format!("kind {k}"),
    }
}

/// vol_flag: the leaf flag of a volatile operand (17.00: 0x100).
pub fn absent(f: &Function, vol_flag: u32) -> Vec<Absent> {
    let e: &Early = &f.early;
    let mut rows: HashMap<&str, &str> = HashMap::new();
    for c in &f.cands {
        rows.entry(base_name(&c.name)).or_insert(&c.name);
    }
    let src = mentions(&e.il_pg);
    // the candidates the value lives in: what defines it and what it is copied to
    let carrier = |n: &str| {
        let got: Vec<&str> = src.get(n)?.partners.iter().filter(|p| **p != base_name(n)).filter_map(|p| rows.get(p)).copied().collect();
        (1..=3).contains(&got.len()).then(|| got.join(", "))
    };
    let (made, typed): (HashSet<u32>, HashSet<u32>) = (e.cstore.iter().copied().collect(), e.ctype.iter().copied().collect());
    let mut by_sym: IndexMap<u32, (&str, u32, u32)> = IndexMap::new(); // name, kind word, every leaf's flags
    for l in &e.cand {
        by_sym.entry(l.sym).or_insert((&l.name, l.kw, 0)).2 |= l.flags;
    }
    let mut leaves: IndexMap<&str, (u32, u32, u32)> = IndexMap::new();
    for (sym, (name, kw, flags)) in &by_sym {
        leaves.entry(base_name(name)).or_insert((*sym, *kw, *flags));
    }
    let (mut out, mut seen) = (vec![], IndexSet::new());
    let mut emit = |n: &str, kind: String, why: Why| {
        if !rows.contains_key(base_name(n)) && seen.insert(base_name(n).to_string()) {
            out.push(Absent(n.into(), kind, why.to_string()));
        }
    };
    for (n, (sym, kw, flags)) in &leaves {
        let why = if made.contains(sym) {
            Why::Replaced { carrier: carrier(n) }
        } else if flags & vol_flag != 0 {
            Why::Volatile { flag: vol_flag }
        } else if !typed.contains(sym) {
            Why::NotEnregisterable
        } else if kw & 0xff == 0xa {
            Why::CandidateTest
        } else {
            Why::OptimizerGates
        };
        emit(n, kind(kw & 0xff), why);
    }
    for (n, m) in src.iter().filter(|(n, _)| !leaves.contains_key(base_name(n))) {
        let why = if m.addrs > 0 { Why::OnlyItsAddress { name: n } } else { Why::Removed { defs: &m.defs, uses: m.uses, carrier: carrier(n) } };
        emit(n, "?".into(), why);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operands() {
        assert_eq!(names("[p:8+i$2:4]").collect::<Vec<_>>(), ["p", "i$2"]);
        assert_eq!(names("?f@@YAXXZ:8").collect::<Vec<_>>(), [""; 0]);
        assert_eq!((base_name("p$12"), base_name("p$"), base_name("$")), ("p", "p$", "$"));
        assert_eq!(address_notes("a:4 <- b:8 c:8 s0=& d1=&"), [(true, 0), (false, 1)]);
        assert!(internal("t12") && internal("pas3") && internal("__x") && !internal("tab"));
    }

    #[test]
    fn a_propagated_local() {
        let mut f = Function::default();
        f.cands.push(crate::Candidate { name: "p$1".into(), ..Default::default() });
        f.early.il_pg = vec!["I 0 mov 7 | found:8 <- p:8".into(), "I 0 OPSHR 8 | n:4 <- found:8 k1:4".into()];
        let a = absent(&f, 0x100);
        assert_eq!(a.iter().map(|x| x.0.as_str()).collect::<Vec<_>>(), ["found", "n"]);
        assert!(a[0].2.contains("defs at +7; 1 use(s)") && a[0].2.contains("lives in p$1"));
        assert!(a[1].2.contains("a removed shift"));
    }
}
