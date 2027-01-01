//! tools/jumptables.py: which instructions read a jump table, where it lies, and which rows of a disassembly are table
//! bytes read as code.
use crate::fam;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

pub type Row<'a> = (Option<i64>, &'a str, &'a str);
pub const MAX_CASES: i64 = 0x10000;
const N: &str = r"(?:0x[0-9a-f]+|\d+)";

fn re(cell: &'static std::sync::OnceLock<Regex>, pat: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(&pat.replace("NUM", N)).unwrap())
}

macro_rules! rxn {
    ($p:expr) => {{
        static R: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
        re(&R, $p)
    }};
}

/// A name of jumptables.FAM: a general register but the stack pointer.
fn in_fam(r: &str) -> bool {
    rx!(r"\A(?:[re]?[abcd]x|[abcd][lh]|[re]?(?:si|di|bp)|sil|dil|bpl|r(?:[89]|1[0-5])[dwb]?)\z").is_match(r)
}

/// One switch: `row` the indirect jump, `jt` / `bt` the addresses its operands name, `n` the indices the bounds check
/// lets through, `first` the first of them, `bias` the switch value of index 0, `default` where the check jumps.
pub struct Use {
    pub row: usize,
    pub jt: i64,
    pub bt: Option<i64>,
    pub rows: Vec<usize>,
    pub n: Option<i64>,
    pub default: Option<i64>,
    pub first: i64,
    pub bias: i64,
    pub base: Option<i64>,
}

/// The value of an immediate operand (`0x1234`, `7`).
pub fn number(t: &str) -> Option<i64> {
    let t = t.trim();
    if !rx!(r"\A-?(?:0x[0-9a-f]+|0|[1-9]\d*)\z").is_match(t) {
        return None;
    }
    crate::pyint(t)
}

pub fn is_jump(mn: &str) -> bool {
    mn.starts_with('j') || mn.starts_with("loop")
}

/// Nothing falls through this instruction.
pub fn ends(mn: &str) -> bool {
    matches!(mn, "jmp" | "ret" | "retn" | "int3")
}

pub fn is_fill(mn: &str, ops: &str) -> bool {
    if matches!(mn, "int3" | "nop" | "npad") || mn == "mov" && ops == "edi, edi" {
        return true;
    }
    mn == "lea" && rx!(r"\A(\w+), (?:dword ptr )?\[(\w+)(?: \+ 0)?\]\z").captures(ops).is_some_and(|c| c[1] == c[2])
}

fn reg_def(ops: &str) -> &str {
    fam(ops.split(',').next().unwrap_or("").trim())
}

fn guard(rows: &[Row], u: &mut Use, k: usize, idx: &str) {
    let mut lo = k;
    let mut jcc: Option<usize> = None;
    let mut q = k as i64 - 1;
    while q > (k as i64 - 17).max(-1) {
        let mn = rows[q as usize].1;
        if matches!(mn, "ja" | "jae") {
            jcc = Some(q as usize);
            break;
        }
        if ends(mn) || matches!(mn, "jbe" | "jb") {
            break;
        }
        lo = q as usize;
        q -= 1;
    }
    let jcc = match jcc {
        None => {
            // the lookup is the branch's target: `cmp r, N; jbe LOOKUP`
            let here: HashSet<i64> = (lo..=u.row).filter_map(|q| rows[q].0).collect();
            let found = rows.iter().position(|r| matches!(r.1, "jbe" | "jb") && number(r.2).is_some_and(|t| here.contains(&t)));
            let Some(j) = found else { return bias(rows, u, k, idx, idx) };
            u.default = rows.get(j + 1).and_then(|r| r.0);
            j
        }
        Some(j) => {
            u.default = number(rows[j].2);
            j
        }
    };
    let mut c = None;
    let mut q = jcc as i64 - 1;
    while q > (jcc as i64 - 6).max(-1) {
        if rows[q as usize].1 == "cmp" {
            c = Some(q as usize);
            break;
        }
        q -= 1;
    }
    let m = c.and_then(|c| rx!(r"\A(\w+), (\w+)\z").captures(rows[c].2));
    let mut n = m.as_ref().and_then(|m| number(&m[2]));
    if let (Some(m), None, Some(c)) = (&m, n, c) {
        // `mov eax, 3; ..; cmp edx, eax`
        let mut q = c as i64 - 1;
        while q > (c as i64 - 9).max(-1) {
            let r = rows[q as usize];
            if reg_def(r.2) == fam(&m[2]) && !matches!(r.1, "cmp" | "test" | "push") {
                if r.1 == "mov" {
                    n = r.2.split(',').nth(1).and_then(number);
                }
                break;
            }
            q -= 1;
        }
    }
    let (Some(mut n), Some(m), Some(c)) = (n, m, c) else { return bias(rows, u, c.unwrap_or(k), idx, idx) };
    n += matches!(rows[jcc].1, "ja" | "jbe") as i64;
    if !(0 < n && n <= MAX_CASES) {
        return;
    }
    u.n = Some(n);
    bias(rows, u, c, fam(&m[1]), idx);
    // a 64-bit switch value: both halves are checked against the lowest and the highest case, and the lowest is
    // subtracted behind the checks (`cmp esi, 4; ja DEFAULT; dec esi; jmp [esi*4+T]`)
    if fam(&m[1]) == idx && matches!(rows[jcc].1, "ja" | "jae") {
        let late: i64 = rows[jcc + 1..u.row].iter().filter(|r| reg_def(r.2) == idx).map(|r| match r.1 {
            "dec" => 1,
            "sub" => r.2.split(',').nth(1).and_then(number).unwrap_or(0),
            _ => 0,
        }).sum();
        if 0 < late && late < n {
            u.n = Some(n - late);
            u.bias += late;
        }
    }
}

/// u's bias / first from what was subtracted from the switch value before row c (r: the family it is in).
fn bias(rows: &[Row], u: &mut Use, c: usize, r: &str, idx: &str) {
    let mut low = 0i64;
    let mut q = c as i64 - 1;
    while q > (c as i64 - 9).max(-1) {
        let (mn, ops) = (rows[q as usize].1, rows[q as usize].2);
        q -= 1;
        if ends(mn) || mn == "call" {
            break;
        }
        if ops.is_empty() || reg_def(ops) != r || matches!(mn, "cmp" | "test" | "push") || is_jump(mn) {
            continue;
        }
        let m = rxn!(r"\A\w+(?:, (-?NUM))?\z").captures(ops);
        let val = m.as_ref().and_then(|m| m.get(1)).and_then(|g| crate::pyint(g.as_str()));
        if mn == "dec" {
            low += 1;
        } else if mn == "inc" {
            low -= 1;
        } else if matches!(mn, "add" | "sub") && val.is_some() {
            let mut v = val.unwrap_or(0);
            if v > 0 {
                v -= (v >> 31) << 32; // `add eax, 0xfffffffc`
            }
            low += if mn == "sub" { v } else { -v };
        } else {
            let m = if mn == "lea" { rxn!(r"\A\w+, \[(\w+) ([+-]) (NUM)\]\z").captures(ops) } else { None };
            if let Some(m) = m {
                let v = crate::pyint(&m[3]).unwrap_or(0);
                low += v * if &m[2] == "-" { 1 } else { -1 };
                if fam(&m[1]) == idx && idx != r {
                    u.first = low;
                    u.bias = 0;
                    return;
                }
            }
        }
        break;
    }
    u.bias = low;
}

/// The image base a `lea REG, [rip +- N]` before row k put into reg.
fn image_base(rows: &[Row], k: usize, reg: &str) -> Option<i64> {
    let n = rows.len();
    for q in (0..k).rev().chain(k + 1..n.saturating_sub(1)) {
        if rows[q].1 != "lea" {
            continue;
        }
        if let Some(m) = rxn!(r"\A(\w+), \[rip ([+-]) (NUM)\]\z").captures(rows[q].2) {
            if let (true, Some(_), Some(Some(next))) = (&m[1] == reg, rows[q].0, rows.get(q + 1).map(|r| r.0)) {
                let d = crate::pyint(&m[3]).unwrap_or(0);
                let v = next + d * if &m[2] == "+" { 1 } else { -1 };
                if v.rem_euclid(0x10000) == 0 {
                    return Some(v);
                }
            }
        }
    }
    let va = rows[k].0?;
    [0x1_4000_0000i64, 0x1_8000_0000].into_iter().find(|b| *b <= va && va < b + 0x4000_0000)
}

/// The switches of the rows, in their order. refs: {row: the table address its operand names} where the text does not
/// hold it.
pub fn uses(rows: &[Row], x64: bool, refs: &HashMap<usize, i64>) -> Vec<Use> {
    let mut out = vec![];
    for (k, &(_va, mn, ops)) in rows.iter().enumerate() {
        if mn != "jmp" {
            continue;
        }
        let new = |row, jt, bt_rows: usize| Use { row, jt, bt: None, rows: vec![bt_rows], n: None, default: None, first: 0, bias: 0, base: Some(0) };
        if !x64 {
            let Some(m) = rxn!(r"\A(?:dword ptr )?(?:[cd]s:)?\[(\w+)\*4(?: \+ (NUM))?\]\z").captures(ops) else { continue };
            let jt = refs.get(&k).copied().or_else(|| m.get(2).and_then(|g| crate::pyint(g.as_str())));
            let Some(jt) = jt else { continue };
            let mut u = new(k, jt, k);
            let (mut first, mut idx) = (k, fam(&m[1]).to_string());
            let mut q = k as i64 - 1;
            while q > (k as i64 - 7).max(-1) {
                let qu = q as usize;
                let b = if matches!(rows[qu].1, "movzx" | "mov") {
                    rxn!(r"\A(\w+), byte ptr (?:[cd]s:)?\[(\w+)(?: \+ (NUM))?\]\z").captures(rows[qu].2)
                } else {
                    None
                };
                if let Some(b) = b {
                    let disp = b.get(3).and_then(|g| crate::pyint(g.as_str()));
                    if fam(&b[1]) == idx && (refs.contains_key(&qu) || disp.is_some_and(|d| (d - jt).abs() < 0x10000)) {
                        u.bt = refs.get(&qu).copied().or(disp);
                        first = qu;
                        idx = fam(&b[2]).to_string();
                        u.rows.push(qu);
                        break;
                    }
                }
                if ends(rows[qu].1) {
                    break;
                }
                q -= 1;
            }
            guard(rows, &mut u, first, &idx);
            out.push(u);
        } else {
            if !in_fam(ops) {
                continue;
            }
            let mut j = None;
            let mut q = k as i64 - 1;
            while q > (k as i64 - 9).max(-1) {
                let qu = q as usize;
                if matches!(rows[qu].1, "mov" | "movsxd") && reg_def(rows[qu].2) == fam(ops) {
                    j = Some(qu);
                    break;
                }
                q -= 1;
            }
            let Some(j) = j else { continue };
            let Some(m) = rxn!(r"\A(\w+), dword ptr \[(\w+) \+ (\w+)\*4(?: \+ (NUM))?\]\z").captures(rows[j].2) else { continue };
            let mut base = None;
            let rva = |q: usize, disp: Option<i64>, breg: &str, base: &mut Option<i64>| -> Option<i64> {
                if let Some(r) = refs.get(&q) {
                    return Some(*r);
                }
                *base = image_base(rows, q, breg);
                Some((*base)? + disp?)
            };
            let disp = m.get(4).and_then(|g| crate::pyint(g.as_str()));
            let Some(jt) = rva(j, disp, &m[2], &mut base) else { continue };
            let mut u = new(k, jt, j);
            u.base = base;
            let (mut first, mut idx) = (j, fam(&m[3]).to_string());
            let mut q = j as i64 - 1;
            while q > (j as i64 - 7).max(-1) {
                let qu = q as usize;
                q -= 1;
                let b = if rows[qu].1 == "movzx" {
                    rxn!(r"\A(\w+), byte ptr \[(\w+) \+ (\w+)(?: \+ (NUM))?\]\z").captures(rows[qu].2)
                } else {
                    None
                };
                if let Some(b) = b {
                    if fam(&b[1]) == idx {
                        let (mut breg, mut ireg) = (b[2].to_string(), b[3].to_string());
                        if breg != m[2] && ireg == m[2] {
                            std::mem::swap(&mut breg, &mut ireg);
                        }
                        let d = b.get(4).and_then(|g| crate::pyint(g.as_str()));
                        let mut tmp = None;
                        u.bt = rva(qu, d, &breg, &mut tmp);
                        if u.bt.is_some() {
                            first = qu;
                            idx = fam(&ireg).to_string();
                            u.rows.push(qu);
                        }
                        break;
                    }
                }
            }
            guard(rows, &mut u, first, &idx);
            out.push(u);
        }
    }
    out
}

/// [(start, end or None)] of the tables of `uses`, sorted.
pub fn ranges(us: &[Use]) -> Vec<(i64, Option<i64>)> {
    let mut out: BTreeSet<(i64, i64, Option<i64>)> = BTreeSet::new();
    let mut put = |a: i64, b: Option<i64>| {
        out.insert((a, b.unwrap_or(0), b));
    };
    for u in us {
        let Some(bt) = u.bt else {
            let s = u.jt + 4 * u.first;
            put(s, u.n.map(|n| s + 4 * n));
            continue;
        };
        let s = bt + u.first;
        let biased = s <= u.jt;
        put(u.jt, if biased { None } else { Some(s) });
        if !biased {
            put(s, u.n.map(|n| s + n));
        }
    }
    out.into_iter().map(|x| (x.0, x.2)).collect()
}

/// strip's answer: the rows kept, the rows left out as code of another function, whether every table's end is known.
#[derive(Default)]
pub struct Strip {
    pub keep: Vec<usize>,
    pub over: usize,
    pub at: Option<i64>,
    pub known: bool,
}

impl Strip {
    pub fn note(&self) -> Option<String> {
        if self.over == 0 {
            return None;
        }
        Some(format!("{} row(s) from {:#x} on, behind the function's jump table, are not read: {}", self.over, self.at.unwrap_or(0),
            if self.known {
                "no jump links them with the function (the next function? else give the tables as `#table ADDR` lines)"
            } else {
                "the table's end is not known (give the tables as `#table ADDR T1 T2 ..` lines and leave their bytes out)"
            }))
    }
}

/// Which rows of a linear disassembly are the function's code (tools/jumptables.py strip).
pub fn strip(rows: &[Row], rng: &[(i64, Option<i64>)], entries: &[i64], first: Option<usize>) -> Strip {
    let n = rows.len();
    let mut s = Strip { keep: (0..n).collect(), over: 0, at: None, known: true };
    if rng.is_empty() && first.is_none() || rows.iter().any(|r| r.0.is_none()) {
        return s;
    }
    let vas: Vec<i64> = rows.iter().map(|r| r.0.unwrap_or(0)).collect();
    let mut place: HashMap<i64, usize> = HashMap::new();
    for (k, v) in vas.iter().enumerate() {
        place.entry(*v).or_insert(k);
    }
    let far = |k: usize| k > 0 && (vas[k] < vas[k - 1] || vas[k] - vas[k - 1] >= 0x1000);
    let target = |k: usize| if is_jump(rows[k].1) { number(rows[k].2) } else { None };
    let first = first.or_else(|| {
        vas.iter().position(|v| rng.iter().any(|(a, b)| *a <= *v && *v < b.filter(|b| *b != 0).unwrap_or(a + 16)))
    });
    let Some(first) = first else { return s };
    let mut tg: BTreeSet<i64> = (0..first).filter_map(target).collect();
    tg.extend(entries.iter().filter(|t| place.contains_key(t)));
    let mut table: BTreeSet<usize> = BTreeSet::new();
    for &(a, b) in rng {
        let Some(k) = vas.iter().position(|v| a <= *v && *v < b.filter(|b| *b != 0).unwrap_or(a + 16)) else { continue };
        let inside: Vec<i64> = tg.iter().copied().filter(|t| place.contains_key(t) && *t >= a && b.is_none_or(|b| *t < b)).collect();
        if b.is_some() && !inside.is_empty() {
            continue; // code lies there: a base below the table itself
        }
        let end = b.or_else(|| inside.iter().copied().chain(rng.iter().filter(|x| x.0 > a).map(|x| x.0)).min());
        s.known &= b.is_some() || end.is_some_and(|e| inside.contains(&e));
        let mut q = k;
        while q < n && vas[q] >= a && end.is_none_or(|e| vas[q] < e) && (q == k || !far(q)) {
            table.insert(q);
            q += 1;
        }
    }
    let mut run_of: HashMap<usize, i64> = HashMap::new();
    let mut runs: Vec<Vec<usize>> = vec![];
    for k in first..n {
        if table.contains(&k) {
            continue;
        }
        let new = runs.last().is_none_or(|r: &Vec<usize>| *r.last().unwrap_or(&0) + 1 != k) || ends(rows[k - 1.min(k)].1) || far(k);
        if new {
            runs.push(vec![]);
        }
        if let Some(r) = runs.last_mut() {
            r.push(k);
        }
        run_of.insert(k, runs.len() as i64 - 1);
    }
    let foreign = |k: usize| {
        k > 0 && rows[k - 1].1 == "int3" || k + 1 < n && (rows[k].1, rows[k].2) == ("push", "ebp")
            && (rows[k + 1].1, rows[k + 1].2) == ("mov", "ebp, esp")
    };
    let mut linked: HashSet<i64> = HashSet::new();
    let mut edges: BTreeMap<i64, BTreeSet<i64>> = BTreeMap::new();
    let mut back: Vec<(i64, i64, usize)> = vec![];
    for k in 0..n {
        let t = if table.contains(&k) { None } else { target(k).and_then(|t| place.get(&t).copied()) };
        let Some(t) = t else { continue };
        if table.contains(&t) || rows[k].1 == "jmp" && (t == 0 || foreign(t)) {
            continue;
        }
        let (a, b) = (run_of.get(&k).copied().unwrap_or(-1), run_of.get(&t).copied().unwrap_or(-1));
        edges.entry(a).or_default().insert(b);
        if a >= 0 && b != a {
            back.push((a, b, t));
        }
    }
    let mut todo: Vec<i64> = vec![-1];
    todo.extend(entries.iter().filter_map(|t| place.get(t).and_then(|k| run_of.get(k).copied())));
    // a cold part only the unread table's entries reach still jumps back
    if entries.is_empty() && back.iter().filter(|x| x.1 < 0).map(|x| x.2).collect::<HashSet<_>>().len() > 1 {
        for &(a, b, _) in &back {
            edges.entry(b).or_default().insert(a);
        }
    }
    let mut part = HashMap::new();
    let mut cur = 0;
    for k in first..n {
        cur += (k > first && far(k)) as i32;
        part.insert(k, cur);
    }
    todo.extend(runs.iter().enumerate().filter(|(_, r)| part[&r[0]] > 0).map(|(i, _)| i as i64));
    while let Some(i) = todo.pop() {
        if !linked.insert(i) {
            continue;
        }
        todo.extend(edges.get(&i).into_iter().flatten().copied());
        if i >= 0 {
            let iu = i as usize;
            if iu + 1 < runs.len() && runs[iu + 1][0] == runs[iu][runs[iu].len() - 1] + 1 && !ends(rows[runs[iu][runs[iu].len() - 1]].1) {
                todo.push(i + 1);
            }
        }
    }
    let last = if runs.is_empty() { -1 } else { linked.iter().copied().max().unwrap_or(-1) };
    s.keep = (0..n).filter(|k| *k < first || !table.contains(k) && run_of.get(k).is_some_and(|r| *r <= last)).collect();
    let mut lost: Vec<usize> = runs.iter().enumerate().filter(|(i, _)| *i as i64 > last).flat_map(|(_, r)| r.iter().copied())
        .filter(|k| !is_fill(rows[*k].1, rows[*k].2)).collect();
    if !s.known && last < 0 && lost.is_empty() {
        lost = table.iter().copied().filter(|k| !is_fill(rows[*k].1, rows[*k].2)).collect();
    }
    s.over = lost.len();
    s.at = lost.first().map(|k| vas[*k]);
    s
}

/// {switch value: target} of one Use from the tables' contents.
pub fn cases(u: &Use, jt: &BTreeMap<i64, i64>, bt: &BTreeMap<i64, i64>) -> Option<BTreeMap<i64, i64>> {
    let mut out = BTreeMap::new();
    let mut i = u.first;
    while u.n.is_none_or(|n| i < u.first + n) {
        let q = match u.bt {
            Some(b) => bt.get(&(b + i)).copied(),
            None => Some(i),
        };
        let t = q.and_then(|q| jt.get(&(u.jt + 4 * q)).copied());
        let Some(t) = t else { return if u.n.is_some() || out.is_empty() { None } else { Some(out) } };
        out.insert(i + u.bias, t);
        i += 1;
        if i - u.first > MAX_CASES {
            return None;
        }
    }
    Some(out)
}
