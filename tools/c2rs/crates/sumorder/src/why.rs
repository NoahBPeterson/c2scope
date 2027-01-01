//! Why a sort comes out in the wrong order: the weights in both passes, the part that decides, and which symbol's key
//! would have to differ.

use crate::stream::{judge_keys, Verdict, Want};
use std::collections::BTreeMap;
use std::fmt::Write;
use symkeys::cmd::ordinals;
use symkeys::engine::{Model, NK};
use symkeys::model::{Cls, Op};

fn parts(w: i64) -> (i64, i64, i64) {
    (w >> 24, (w >> 16) & 0xff, w & 0xffff)
}

fn wtext(o: &Op) -> String {
    o.w.map_or("?".into(), |w| {
        let (s, n, h) = parts(w);
        format!("SU{s} n{n} h{h:04x}")
    })
}

/// Which part puts operand a before b, given both weights.
fn decides(a: &Op, b: &Op) -> &'static str {
    let (Some(x), Some(y)) = (a.w, b.w) else { return "unknown" };
    let (p, q) = (parts(x), parts(y));
    match () {
        () if p.0 != q.0 => "SU",
        () if p.1 != q.1 => "count",
        () if p.2 != q.2 => "hash",
        () => "tie",
    }
}

/// The pass-1 sort of the same tuple.
pub fn first_pass(m: &Model, ptrs: &[Option<u64>], si: usize) -> Option<usize> {
    let p = ptrs.get(si).copied().flatten()?;
    let of = |i: usize| &m.f.sorts[i];
    (0..si).rev().find(|&i| of(i).pass == 1 && of(i).ops.len() == of(si).ops.len() && of(i).opn == of(si).opn && ptrs[i] == Some(p))
}

/// A wanted order's `first` (stream::Want).
pub fn in_first(m: &Model, ptrs: &[Option<u64>], si: usize) -> Option<(usize, Vec<Option<usize>>)> {
    let one = first_pass(m, ptrs, si)?;
    let names: Vec<String> = m.f.sorts[one].ops.iter().map(|o| m.opname(o)).collect();
    let place = |o: &Op| {
        let n = m.opname(o);
        names.iter().position(|x| *x == n).filter(|_| names.iter().filter(|x| **x == n).count() == 1)
    };
    Some((one, m.f.sorts[si].ops.iter().map(place).collect()))
}

/// A set of keys 0..2048 in words: a residue where it is one, else the ranges.
pub fn key_set(good: &[bool]) -> String {
    for m in [4usize, 8, 64] {
        let r: Vec<usize> = (0..m).filter(|&r| good[r]).collect();
        if !r.is_empty() && good.iter().enumerate().all(|(i, g)| *g == good[i % m]) {
            return format!("key mod {} = {}", m, r.iter().map(usize::to_string).collect::<Vec<_>>().join(" or "));
        }
    }
    let (mut out, mut i) = (vec![], 0);
    while i < good.len() {
        if good[i] {
            let a = i;
            while i + 1 < good.len() && good[i + 1] {
                i += 1;
            }
            out.push(if a == i { a.to_string() } else { format!("{a}..{i}") });
        }
        i += 1;
    }
    let more = out.len().saturating_sub(12);
    out.truncate(12);
    format!("key mod 2048 in {}{}", out.join(", "), if more > 0 { format!(" and {more} more ranges") } else { String::new() })
}

/// (sorts of `wants` that would be wrong, right) with one symbol's key changed.
fn with_key(m: &Model, wants: &[Want], nk: &mut NK, s: usize, k: i64) -> (usize, usize) {
    let old = std::mem::replace(&mut nk.0[s], k);
    let mut n = (0, 0);
    for w in wants {
        match judge_keys(m, w, nk) {
            Verdict::Right => {}
            Verdict::Wrong | Verdict::Open => if w.wrong { n.0 += 1 } else { n.1 += 1 },
        }
    }
    nk.0[s] = old;
    n
}

pub fn report(m: &Model, wants: &[Want], ptrs: &[Option<u64>]) -> String {
    let mut t = String::new();
    let k_of: BTreeMap<usize, usize> = ordinals(m).into_iter().enumerate().map(|(k, si)| (si, k)).collect();
    let wrong: Vec<&Want> = wants.iter().filter(|w| w.wrong).collect();
    for w in &wrong {
        let s = &m.f.sorts[w.si];
        let _ = writeln!(t, "K {} line {} {}: the original takes our operands in the order {}", k_of.get(&w.si).copied().unwrap_or(0), s.line, s.opn,
                         w.want.iter().map(|i| (i + 1).to_string()).collect::<Vec<_>>().join(", "));
        let one = first_pass(m, ptrs, w.si);
        for (title, si) in [("pass 1", one), ("pass 2", Some(w.si))] {
            let Some(si) = si else {
                let _ = writeln!(t, "  {title}: no sort of this tuple in the trace (the optimiser made the tuple anew)");
                continue;
            };
            let _ = writeln!(t, "  {title} (K {}):", k_of.get(&si).copied().unwrap_or(0));
            let ops = &m.f.sorts[si].ops;
            for (i, o) in ops.iter().enumerate() {
                let by = ops.get(i + 1).map_or(String::new(), |n| format!("   before the next by {}", decides(o, n)));
                let _ = writeln!(t, "    {} {:<18} {}{}", i + 1, wtext(o), m.opname(o), by);
            }
        }
        for p in w.want.windows(2).filter(|p| p[0] > p[1]) {
            let (a, b) = (&s.ops[p[0]], &s.ops[p[1]]);
            let need = match decides(a, b) {
                "SU" | "count" => "no key moves that: the operand needs another shape (tools/sulever.py)",
                "tie" => "equal weights: the sort is stable and keeps the order the list came in, pass 1's",
                "hash" => "a key can turn it round",
                _ => "not modelled",
            };
            let _ = writeln!(t, "  wanted: {} before {}, decided by {}: {}", p[0] + 1, p[1] + 1, decides(a, b), need);
        }
    }
    let base = m.base_keys();
    let mut nk = NK(base.0.clone(), vec![]);
    let mut syms: Vec<usize> = wrong.iter().flat_map(|w| m.f.sorts[w.si].ops.iter().flat_map(|o| o.syms())).collect();
    syms.sort_unstable();
    syms.dedup();
    let (mut whole, mut part) = (vec![], vec![]);
    for s in syms {
        let k0 = m.f.syms[s].key;
        let hi = k0 & !2047;
        let r: Vec<(usize, usize)> = (0..2048).map(|t| with_key(m, wants, &mut nk, s, hi | t)).collect();
        let good: Vec<bool> = r.iter().map(|x| *x == (0, 0)).collect();
        if good.iter().any(|g| *g) {
            whole.push((s, good));
        } else if let Some(best) = r.iter().filter(|x| x.0 < wrong.len()).min_by_key(|x| (x.0, x.1)) {
            part.push((s, *best));
        }
    }
    let _ = writeln!(t, "what one symbol's key alone would do ({} wrong, {} right orders to keep):", wrong.len(), wants.len() - wrong.len());
    for (s, good) in &whole {
        let y = &m.f.syms[*s];
        let _ = writeln!(t, "  {} (key {}, mod 8 = {}): {} gives every wanted order", y.label, y.key, y.key.rem_euclid(8), key_set(good));
    }
    for (s, (w, b)) in &part {
        let y = &m.f.syms[*s];
        let _ = writeln!(t, "  {} (key {}): at best {} still wrong, {} right ones broken", y.label, y.key, w, b);
    }
    if whole.is_empty() {
        let _ = writeln!(t, "  no single key does it: several symbols have to move, or the operands need another shape");
    }
    // the same variable in the other expansions: what each of them has to keep
    for (s, _) in &whole {
        let y = &m.f.syms[*s];
        for (i, z) in m.f.syms.iter().enumerate() {
            if i == *s || z.name != y.name || z.inl_base != y.inl_base || z.inl_base.is_none() || z.cls != Cls::Frame || !m.sortsyms[i] {
                continue;
            }
            let good: Vec<bool> = (0..2048).map(|k| with_key(m, wants, &mut nk, i, (z.key & !2047) | k).1 == 0).collect();
            let _ = writeln!(t, "  {} (key {}, mod 8 = {}) has to stay at {}", z.label, z.key, z.key.rem_euclid(8), key_set(&good));
        }
    }
    t
}

#[cfg(test)]
mod tests {
    use super::key_set;

    #[test]
    fn sets_in_words() {
        assert_eq!(key_set(&(0..2048).map(|i| i % 8 == 7).collect::<Vec<_>>()), "key mod 8 = 7");
        assert_eq!(key_set(&(0..2048).map(|i| i % 4 == 1 || i % 4 == 3).collect::<Vec<_>>()), "key mod 4 = 1 or 3");
        assert_eq!(key_set(&(0..2048).map(|i| (946..954).contains(&i)).collect::<Vec<_>>()), "key mod 2048 in 946..953");
    }
}
