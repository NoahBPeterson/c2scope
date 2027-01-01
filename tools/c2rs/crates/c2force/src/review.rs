//! The two reviews of a forced compile (tools/c2force.py "return values" and "register arguments at a call"): a
//! forced pick can leave a value in an ABI output register at a `ret`, or in an argument register at a call, that our
//! source does not return or pass; byte equality then hides a missing return value or argument.
//!
//! IN = {"op": .., "arch": "x86"|"x64", ..}:
//!   pre        {forced}                                   -> {"ret": bool, "sites": N, "call": bool}
//!   il_return  {il: [line]}                               -> [kind|null, how]
//!   ret        {kind, how, forced, orig, unforced, lines} -> [[severity, register, text]]
//!   il_calls   {il: [line]}                               -> [[callee key, [slot], [register name]]]
//!   call       {calls, how, forced, orig, unforced, lines} -> {"review": [[severity, register, text]],
//!                                                             "helpers": [key], "lost": [key]}
//! rows (forced / orig / unforced; null when absent): {"rows": [[address, mnemonic, operands]], "text": {address:
//! text}|null, "callee": {address: key}|null}; lines: the directive lines as text (directive_text).

use regex::Regex;
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};
use std::sync::OnceLock;

macro_rules! rx {
    ($p:expr) => {{
        static R: OnceLock<Regex> = OnceLock::new();
        R.get_or_init(|| Regex::new($p).unwrap())
    }};
}

type WS = BTreeSet<String>;

pub struct Rows {
    pub r: Vec<(i64, String, String)>,
    pub text: HashMap<i64, String>,
    pub callee: HashMap<i64, String>,
}

fn load_rows(v: &Value) -> Option<Rows> {
    let o = v.as_object()?;
    let imap = |k: &str| -> HashMap<i64, String> {
        o.get(k).and_then(|x| x.as_object()).map(|m| m.iter().filter_map(|(a, t)| Some((a.parse().ok()?, t.as_str()?.to_string()))).collect()).unwrap_or_default()
    };
    Some(Rows {
        r: o.get("rows")?.as_array()?.iter().map(|x| (x[0].as_i64().unwrap_or(0), x[1].as_str().unwrap_or("").to_string(),
                                                      x[2].as_str().unwrap_or("").to_string())).collect(),
        text: imap("text"),
        callee: imap("callee"),
    })
}

struct Arch {
    x64: bool,
}

impl Arch {
    fn ret_regs(&self) -> Vec<(&'static str, Vec<&'static str>)> {
        if self.x64 {
            vec![("rax", vec!["rax", "eax", "ax", "al", "ah"]), ("xmm0", vec!["xmm0", "ymm0"])]
        } else {
            vec![("eax", vec!["eax", "ax", "al", "ah"]), ("edx", vec!["edx", "dx", "dl", "dh"])]
        }
    }
    fn ret_uses(&self, kind: &str) -> Vec<&'static str> {
        match (self.x64, kind) {
            (false, "int") => vec!["eax"],
            (false, "int64") | (false, "other") => vec!["eax", "edx"],
            (true, "int") | (true, "int64") => vec!["rax"],
            (true, "xmm") => vec!["xmm0"],
            (true, "other") => vec!["rax", "xmm0"],
            _ => vec![],
        }
    }
    fn arg_regs(&self) -> Vec<(&'static str, Vec<&'static str>, i64)> {
        if self.x64 {
            vec![("rcx", vec!["rcx", "ecx", "cx", "cl", "ch"], 0), ("rdx", vec!["rdx", "edx", "dx", "dl", "dh"], 1),
                 ("r8", vec!["r8", "r8d", "r8w", "r8b"], 2), ("r9", vec!["r9", "r9d", "r9w", "r9b"], 3),
                 ("xmm0", vec!["xmm0", "ymm0"], 0), ("xmm1", vec!["xmm1", "ymm1"], 1), ("xmm2", vec!["xmm2", "ymm2"], 2),
                 ("xmm3", vec!["xmm3", "ymm3"], 3)]
        } else {
            vec![("ecx", vec!["ecx", "cx", "cl", "ch"], 0), ("edx", vec!["edx", "dx", "dl", "dh"], 1)]
        }
    }
    fn arg_slot(&self, name: &str) -> Option<i64> {
        let n = name.to_lowercase();
        self.arg_regs().into_iter().find(|(_, fam, _)| fam.contains(&n.as_str())).map(|x| x.2)
    }
}

const READ_FIRST: &[&str] = &["cmp", "test", "bt", "push", "ucomiss", "ucomisd", "comiss", "comisd", "ptest", "out", "call", "jmp",
    "nop", "npad", "prefetcht0", "prefetcht1", "prefetcht2", "prefetchnta", "fst", "fstp", "fist", "fistp", "fisttp", "fnstcw",
    "fstcw", "fldcw", "fbstp", "movntps", "movnti", "clflush", "ret", "retn", "int3"];

fn implicit(mn: &str) -> Option<(bool, bool)> {
    Some(match mn {
        "mul" | "div" | "idiv" | "rdtsc" | "cpuid" | "cmpxchg8b" => (true, true),
        "cdq" | "cwd" | "cqo" => (false, true),
        "cbw" | "cwde" | "cdqe" | "lahf" | "xlatb" | "lodsb" | "lodsw" | "lodsd" | "lodsq" | "cmpxchg" => (true, false),
        _ => return None,
    })
}

fn jcc(mn: &str) -> bool {
    rx!(r"^(?:j[a-z]+|loop\w*|jecxz|jrcxz)$").is_match(mn)
}

fn ops_of(ops: &str) -> Vec<String> {
    let (mut out, mut d, mut cur) = (vec![], 0i32, String::new());
    for ch in ops.chars() {
        if ch == '[' {
            d += 1;
        }
        if ch == ']' {
            d -= 1;
        }
        if ch == ',' && d == 0 {
            out.push(cur.trim().to_string());
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

fn target(ops: &str) -> Option<i64> {
    let l = ops.trim().to_lowercase();
    let m = rx!(r"^(?:short\s+)?\+?(0x[0-9a-f]+|[0-9a-f]+h?)$").captures(&l)?;
    let t = &m[1];
    let t = t.strip_suffix('h').unwrap_or(t);
    i64::from_str_radix(t.strip_prefix("0x").unwrap_or(t), 16).ok()
}

fn insn_writes(mn: &str, ops: &str, fam: &[&str], edx_fam: bool, ecx_fam: bool) -> bool {
    let mn = mn.to_lowercase();
    let ops_ = ops_of(&ops.to_lowercase());
    let mut imp = implicit(&mn);
    if ecx_fam {
        if mn.starts_with("rep") || mn.starts_with("loop") || mn == "cpuid" || mn == "rdtscp" {
            return true;
        }
        imp = None;
    }
    if let Some(i) = imp {
        if if edx_fam { i.1 } else { i.0 } {
            return true;
        }
    }
    if mn == "imul" && ops_.len() == 1 {
        return !ecx_fam;
    }
    if mn == "xchg" || mn == "xadd" {
        return ops_.iter().any(|o| fam.contains(&o.as_str()));
    }
    if READ_FIRST.contains(&mn.as_str()) || jcc(&mn) || ops_.is_empty() {
        return false;
    }
    fam.contains(&ops_[0].as_str())
}

fn tail_jump(ops: &str) -> bool {
    let s = ops.trim();
    ops.contains("<target>") || (rx!(r"^\w+$").is_match(s) && !rx!(r"^(?:[re]?[a-d]x|[re]?[sd]i|r\d+)$").is_match(s))
}

fn ends(mn: &str) -> bool {
    mn.starts_with("ret") || mn == "int3" || mn == "hlt" || mn == "ud2"
}

/// _flow: per instruction index the writer set on entry, and the indices of the rets.
fn flow(rows: &Rows, fam: &[&str], edx_fam: bool, ecx_fam: bool, pop_junk: bool) -> (HashMap<usize, WS>, Vec<usize>) {
    let r = &rows.r;
    let at: HashMap<i64, usize> = r.iter().enumerate().map(|(k, x)| (x.0, k)).collect();
    let mut starts: BTreeSet<i64> = BTreeSet::new();
    for k in 0..r.len().saturating_sub(1) {
        let m = r[k].1.to_lowercase();
        if m.starts_with("ret") || m.starts_with("jmp") || m == "int3" || m == "hlt" || m == "ud2" {
            starts.insert(r[k + 1].0);
        }
    }
    for (_a, m, o) in r {
        let m = m.to_lowercase();
        if m == "jmp" || jcc(&m) {
            if let Some(t) = target(o).filter(|t| at.contains_key(t)) {
                starts.insert(t);
            }
        }
    }
    let succ = |k: usize| -> Vec<i64> {
        let mn = r[k].1.to_lowercase();
        let nxt: Vec<i64> = if k + 1 < r.len() { vec![r[k + 1].0] } else { vec![] };
        if ends(&mn) {
            return vec![];
        }
        if mn == "jmp" {
            return match target(&r[k].2) {
                Some(t) => if at.contains_key(&t) { vec![t] } else { vec![] },
                None => if tail_jump(&r[k].2) { vec![] } else { starts.iter().copied().collect() },
            };
        }
        if jcc(&mn) {
            let mut v = nxt;
            if let Some(t) = target(&r[k].2).filter(|t| at.contains_key(t)) {
                v.push(t);
            }
            return v;
        }
        nxt
    };
    let mut state: HashMap<usize, WS> = HashMap::new();
    if r.is_empty() {
        return (state, vec![]);
    }
    state.insert(0, ["entry".to_string()].into_iter().collect());
    let mut work = vec![0usize];
    let mut rets: BTreeSet<usize> = BTreeSet::new();
    while let Some(k) = work.pop() {
        let mn = r[k].1.to_lowercase();
        if mn.starts_with("ret") {
            rets.insert(k);
        }
        let out: WS = if mn == "call" {
            ["call".to_string()].into_iter().collect()
        } else if insn_writes(&r[k].1, &r[k].2, fam, edx_fam, ecx_fam) {
            [if pop_junk && mn == "pop" { "pop".to_string() } else { format!("set@{:x}", r[k].0) }].into_iter().collect()
        } else {
            state[&k].clone()
        };
        for t in succ(k) {
            let j = at[&t];
            let cur = state.get(&j);
            let new: WS = cur.map(|c| c.union(&out).cloned().collect()).unwrap_or_else(|| out.clone());
            if cur != Some(&new) {
                state.insert(j, new);
                work.push(j);
            }
        }
    }
    (state, rets.into_iter().collect())
}

fn ret_writers(rows: &Rows, fam: &[&str], edx_fam: bool) -> Vec<(i64, WS)> {
    let (state, rets) = flow(rows, fam, edx_fam, false, false);
    rets.into_iter().map(|k| (rows.r[k].0, state[&k].clone())).collect()
}

fn writer_text(rows: Option<&Rows>, ws: &WS) -> Vec<String> {
    let mut at: HashMap<String, String> = HashMap::new();
    if let Some(rows) = rows {
        for (a, m, o) in &rows.r {
            let t = rows.text.get(a).filter(|t| !t.is_empty()).cloned()
                .unwrap_or_else(|| format!("{} {}", m, o.to_lowercase().split_whitespace().collect::<Vec<_>>().join(" ")));
            at.insert(format!("set@{:x}", a), t);
        }
    }
    let mut v: Vec<String> = ws.iter().map(|w| at.get(w).cloned().unwrap_or_else(|| w.clone())).collect();
    v.sort();
    v
}

fn is_set(ws: &WS) -> bool {
    !ws.is_empty() && ws.iter().all(|w| w.starts_with("set@"))
}

/// Python's str.split(None, n): at most n splits; the rest keeps its trailing blanks.
fn split_n(s: &str, n: usize) -> Vec<&str> {
    let mut out = vec![];
    let mut rest = s.trim_start();
    while !rest.is_empty() && out.len() < n {
        match rest.find(char::is_whitespace) {
            Some(k) => {
                out.push(&rest[..k]);
                rest = rest[k..].trim_start();
            }
            None => {
                out.push(rest);
                rest = "";
            }
        }
    }
    if !rest.is_empty() {
        out.push(rest);
    }
    out
}

fn partition<'a>(s: &'a str, sep: &str) -> (&'a str, &'a str) {
    match s.find(sep) {
        Some(k) => (&s[..k], &s[k + sep.len()..]),
        None => (s, ""),
    }
}

pub fn il_return(il: &[String]) -> (Option<String>, String) {
    let mut kinds: Vec<(String, String)> = vec![];
    let mut exit_ = false;
    for ln in il {
        let f = split_n(ln, 5);
        exit_ |= f.len() >= 3 && f[2] == "OPEXIT";
        if f.len() < 3 || f[2] != "OPRET" {
            continue;
        }
        let rest = if f.len() > 5 && f[5].contains('|') { partition(f[5], "|").1 } else { "" };
        let rest = partition(rest, " ; ").0;
        let src = partition(rest, "<-").1.trim();
        if src.is_empty() {
            kinds.push(("void".into(), "OPRET without an operand".into()));
            continue;
        }
        let ty = rx!(r":([0-9a-f]{4})\b").captures(src).map(|m| m[1].to_string()).unwrap_or_default();
        let c = ty.chars().next();
        let k = match c {
            Some('4') | Some('5') => "x87",
            Some('e') => "xmm",
            Some('1') | Some('2') => if &ty[1..] == "008" { "int64" } else { "int" },
            _ => "other",
        };
        kinds.push((k.into(), format!("OPRET {}", src.chars().take(60).collect::<String>())));
    }
    if kinds.is_empty() {
        return if exit_ { (Some("void".into()), "no OPRET, an OPEXIT: a void function".into()) } else { (None, "no OPRET and no OPEXIT in the IL".into()) };
    }
    let ks: BTreeSet<&str> = kinds.iter().map(|k| k.0.as_str()).collect();
    if ks.len() == 1 {
        return (Some(kinds[0].0.clone()), kinds[0].1.clone());
    }
    let ts: BTreeSet<&str> = kinds.iter().map(|k| k.1.as_str()).collect();
    (Some(if ks.contains("void") { "mixed" } else { "other" }.into()), ts.into_iter().collect::<Vec<_>>().join("; "))
}

fn line_targets(lines: &[String], regs: &[&str]) -> Vec<String> {
    lines.iter().filter(|x| {
        let f: Vec<&str> = x.split_whitespace().collect();
        f.len() >= 4 && (f[0] == "reg" || f[0] == "scratch") && regs.contains(&f[3].to_lowercase().as_str())
    }).cloned().collect()
}

fn moved(lines: &[String]) -> bool {
    lines.iter().any(|x| matches!(x.split_whitespace().next(), Some("slot") | Some("sswap") | Some("corder") | Some("cwidth") | Some("csplit") | Some("cjoin")))
}

fn ticks(v: &[String], n: usize, sep: &str) -> String {
    v.iter().take(n).map(|t| format!("`{}`", t)).collect::<Vec<_>>().join(sep)
}

pub fn return_review(arch: &Arch_, kind: Option<&str>, how: &str, forced: Option<&Rows>, orig: Option<&Rows>, unforced: Option<&Rows>,
                     lines: &[String]) -> Vec<(String, String, String)> {
    let mut out = vec![];
    let (Some(kind), Some(forced)) = (kind, forced) else { return out };
    if kind == "mixed" {
        return out;
    }
    let a = Arch { x64: arch.x64 };
    let uses = a.ret_uses(kind);
    let regs = a.ret_regs();
    for (r, fam) in &regs {
        if uses.contains(r) {
            continue;
        }
        let edx = *r == "edx" || *r == "rdx";
        let mut wf = ret_writers(forced, fam, edx);
        let wo = orig.map(|o| ret_writers(o, fam, edx));
        let wu = unforced.map(|u| ret_writers(u, fam, edx)).unwrap_or_default();
        if *r == "edx" {
            if kind != "int" {
                continue;
            }
            let ea = ret_writers(forced, &regs[0].1, false);
            wf = wf.into_iter().map(|(ad, w)| {
                if ea.iter().any(|(b, v)| *b == ad && is_set(v)) { (ad, w) } else { (ad, ["entry".to_string()].into_iter().collect()) }
            }).collect();
        }
        let mut hits: Vec<(i64, WS, Option<String>)> = vec![];
        for (k, (ad, w)) in wf.iter().enumerate() {
            if !is_set(w) {
                continue;
            }
            if let Some(wo) = &wo {
                let o = if wo.len() == wf.len() { Some(&wo[k]) } else { wo.iter().find(|x| is_set(&x.1)) };
                if !o.map_or(false, |o| is_set(&o.1)) {
                    continue;
                }
            }
            let u = if wu.len() == wf.len() { Some(&wu[k]) } else { None };
            let made = match u {
                None => Some("the unforced compile has no ret to compare".to_string()),
                Some(u) if !is_set(&u.1) => Some(format!("the unforced compile leaves no value of its own in {} there", r)),
                Some(u) => {
                    let (tf, tu) = (writer_text(Some(forced), w), writer_text(unforced, &u.1));
                    if tf != tu {
                        Some(format!("the unforced compile leaves another value there ({}; forced: {})", tu.join("; "), tf.join("; ")))
                    } else {
                        None
                    }
                }
            };
            hits.push((*ad, w.clone(), made));
        }
        if hits.is_empty() {
            continue;
        }
        let tg = line_targets(lines, fam);
        let forced_made = hits.iter().any(|h| h.2.is_some()) || (!tg.is_empty() && moved(lines));
        let rets = hits.iter().take(4).map(|(ad, w, _)| {
            let mut x: Vec<&str> = w.iter().map(|x| &x[4..]).collect();
            x.sort();
            format!("ret at +0x{:x} (last written at {})", ad, x.join(","))
        }).collect::<Vec<_>>().join(", ");
        let ours = match kind {
            "void" => "returns void",
            "int" => "returns a 32-bit value (eax)",
            "int64" => "returns a 64-bit value",
            "x87" => "returns a float on the x87 stack",
            "xmm" => "returns a float in xmm0",
            "other" => "returns another kind",
            k => k,
        };
        let what = format!("retail returns a value in {}; our source {}", if *r != "edx" || kind == "void" { r } else { "edx:eax" }, ours);
        let no_orig = orig.is_none();
        if forced_made {
            let made = hits.iter().find_map(|h| h.2.clone());
            let mut why = vec![];
            if !tg.is_empty() {
                why.push(format!("{} gives {}", ticks(&tg, 3, "; "), r));
            }
            if let Some(m) = made {
                why.push(format!("{}: a forced choice put it there", m));
            }
            out.push(("REVIEW".to_string(), r.to_string(), format!(
                "{} ({}; {}{}). Byte equality can hide a missing return value: check retail's callers (do they read {} after the call?) \
                 and add the return to the source, or show the value is a dead temporary.",
                what, rets, why.join("; "), if no_orig { "; no --asm-vs: whether retail leaves it there too is not checked" } else { "" }, r)));
        } else if *r != "edx" {
            out.push(("NOTE".to_string(), r.to_string(), format!(
                "{} at {}, as the unforced compile does too, by the same instructions (a temporary's last write, not a forced choice{}; how: {})",
                if no_orig { format!("the forced code leaves a value written in {}", r) } else { format!("the forced code and the original leave a value written in {}", r) },
                rets, if tg.is_empty() { String::new() } else { format!("; {} give {} elsewhere", ticks(&tg, 3, ", "), r) }, how)));
        }
    }
    out
}

pub struct Arch_ {
    pub x64: bool,
}

pub type Call = (String, BTreeSet<i64>, Vec<String>);

pub fn il_calls(il: &[String], arch: &Arch_) -> Vec<Call> {
    let a = Arch { x64: arch.x64 };
    let mut out = vec![];
    for ln in il {
        let f = split_n(ln, 5);
        if f.len() < 6 || f[0] != "I" || !(f[2] == "call" || f[2] == "jmp") {
            continue;
        }
        let (body, notes) = partition(f[5], " ; ");
        let s0 = rx!(r"(?:^| )s0=(\S+)").captures(notes).map(|m| m[1].to_string());
        if f[2] == "jmp" && s0.is_none() {
            continue;
        }
        let srcs: Vec<&str> = partition(body, "<-").1.split_whitespace().collect();
        let key = match s0 {
            Some(k) => k,
            None => {
                let m = srcs.first().and_then(|s| rx!(r"^([^\[\]:\s=]+):[0-9a-f]+$").captures(s)).map(|m| m[1].to_string());
                match m {
                    Some(n) if !rx!(r"^[tks]\d+$").is_match(&n) => format!("mem:{}", n),
                    _ => "indirect".to_string(),
                }
            }
        };
        let names: Vec<String> = srcs.iter().filter_map(|t| rx!(r"^(\w+)=").captures(t).map(|m| m[1].to_string())).collect();
        let slots: BTreeSet<i64> = names.iter().filter_map(|n| a.arg_slot(n)).collect();
        out.push((key, slots, names));
    }
    out
}

fn call_sites(rows: &Rows) -> Vec<usize> {
    let at: BTreeSet<i64> = rows.r.iter().map(|x| x.0).collect();
    let mut out = vec![];
    for (k, (_a, mn, ops)) in rows.r.iter().enumerate() {
        let m = mn.to_lowercase();
        if m == "call" {
            out.push(k);
        } else if m == "jmp" {
            match target(ops) {
                Some(t) => if !at.contains(&t) { out.push(k) },
                None => if tail_jump(ops) { out.push(k) },
            }
        }
    }
    out
}

fn call_writers(rows: &Rows, fam: &[&str], edx: bool, ecx: bool) -> HashMap<usize, WS> {
    let (state, _) = flow(rows, fam, edx, ecx, true);
    call_sites(rows).into_iter().map(|k| (k, state.get(&k).cloned().unwrap_or_default())).collect()
}

fn arg_consumed(rows: &Rows, k: usize, fam: &[&str], edx: bool, ecx: bool) -> bool {
    let r = &rows.r;
    let low = r[k].2.to_lowercase();
    if rx!(r"[a-z]\w*").find_iter(&low).any(|m| fam.contains(&m.as_str())) {
        return true;
    }
    let targets: BTreeSet<i64> = r.iter().filter(|x| {
        let m = x.1.to_lowercase();
        m == "jmp" || jcc(&m)
    }).filter_map(|x| target(&x.2)).collect();
    for j in (0..k).rev() {
        let m = r[j].1.to_lowercase();
        if m == "push" && fam.contains(&r[j].2.trim().to_lowercase().as_str()) {
            return true;
        }
        if m == "call" || m.starts_with("ret") || m.starts_with("jmp") || jcc(&m) || insn_writes(&r[j].1, &r[j].2, fam, edx, ecx) {
            return false;
        }
        if targets.contains(&r[j].0) {
            return false;
        }
    }
    false
}

fn half_of_64(rows: &Rows, k: usize, w: &WS) -> bool {
    let r = &rows.r;
    let at: HashMap<i64, usize> = r.iter().enumerate().map(|(j, x)| (x.0, j)).collect();
    for x in w {
        let Some(j) = x.strip_prefix("set@").and_then(|h| i64::from_str_radix(h, 16).ok()).and_then(|a| at.get(&a).copied()) else { continue };
        let m = r[j].1.to_lowercase();
        if m == "adc" || m == "sbb" {
            return true;
        }
        if (m == "add" || m == "sub") && j < k && (j + 1..k).any(|i| matches!(r[i].1.to_lowercase().as_str(), "adc" | "sbb")) {
            return true;
        }
    }
    false
}

fn thiscall_callee(key: Option<&str>, passed: &BTreeSet<i64>) -> bool {
    match key {
        Some(k) if !k.is_empty() => (rx!(r"@@[ABEFIJMNQRUV][A-D]E").is_match(k) && k.starts_with('?')) || (k == "indirect" && passed.len() == 1 && passed.contains(&0)),
        _ => false,
    }
}

type Occ = (Option<String>, usize);

fn occurrences(rows: &Rows, sites: &[usize]) -> Vec<(usize, Occ)> {
    let mut seen: HashMap<Option<String>, usize> = HashMap::new();
    sites.iter().map(|&k| {
        let key = rows.callee.get(&rows.r[k].0).cloned();
        let n = seen.entry(key.clone()).and_modify(|x| *x += 1).or_insert(0);
        (k, (key, *n))
    }).collect()
}

fn call_passed(calls: &[Call], keys: &[(usize, Occ)]) -> HashMap<usize, Option<BTreeSet<i64>>> {
    let mut by: HashMap<&str, Vec<&BTreeSet<i64>>> = HashMap::new();
    for (key, slots, _) in calls {
        by.entry(key.as_str()).or_default().push(slots);
    }
    let nind = keys.iter().filter(|(_, (k, _))| k.as_deref() == Some("indirect")).count();
    keys.iter().map(|(k, (key, occ))| {
        let got = key.as_deref().and_then(|x| by.get(x));
        (*k, match (key.as_deref(), got) {
            (Some(key), Some(got)) if !got.is_empty() => Some(if key == "indirect" && got.len() == nind {
                got[*occ].clone()
            } else {
                got.iter().flat_map(|s| s.iter().copied()).collect()
            }),
            _ => None,
        })
    }).collect()
}

pub fn call_review(arch: &Arch_, calls: &[Call], how: &str, forced: Option<&Rows>, orig: Option<&Rows>, unforced: Option<&Rows>,
                   lines: &[String]) -> Vec<(String, String, String)> {
    let mut out = vec![];
    let Some(forced) = forced else { return out };
    let a = Arch { x64: arch.x64 };
    let sf = call_sites(forced);
    let so = orig.map(call_sites);
    let su = unforced.map(call_sites).unwrap_or_default();
    let kf = occurrences(forced, &sf);
    let ku = unforced.map(|u| occurrences(u, &su)).unwrap_or_default();
    let kfm: HashMap<usize, Occ> = kf.iter().cloned().collect();
    let upair: HashMap<Occ, usize> = ku.iter().map(|(k, v)| (v.clone(), *k)).collect();
    let passed = call_passed(calls, &kf);
    for (r, fam, slot) in a.arg_regs() {
        let (edx, ecx) = (r == "edx" || r == "rdx", r == "ecx" || r == "rcx");
        let sites: Vec<usize> = sf.iter().copied().filter(|k| passed.get(k).and_then(|p| p.as_ref()).map_or(false, |p| !p.contains(&slot))).collect();
        if sites.is_empty() {
            continue;
        }
        let wf = call_writers(forced, &fam, edx, ecx);
        let wo = orig.map(|o| call_writers(o, &fam, edx, ecx));
        let wu = unforced.map(|u| call_writers(u, &fam, edx, ecx)).unwrap_or_default();
        // (address, writers, made, callee key, weak)
        let mut hits: Vec<(i64, WS, Option<String>, Option<String>, bool)> = vec![];
        for &k in &sites {
            let w = wf.get(&k).cloned().unwrap_or_default();
            if !is_set(&w) || arg_consumed(forced, k, &fam, edx, ecx) || (!arch.x64 && half_of_64(forced, k, &w)) {
                continue;
            }
            if let (Some(wo), Some(so)) = (&wo, &so) {
                let j = if so.len() == sf.len() { sf.iter().position(|&x| x == k).map(|i| so[i]) } else { None };
                if !j.and_then(|j| wo.get(&j)).map_or(false, is_set) {
                    continue;
                }
            }
            let u = upair.get(&kfm[&k]).and_then(|ku_| wu.get(ku_));
            let made = match u {
                None => Some("the unforced compile has no such call to compare".to_string()),
                Some(u) if !is_set(u) => Some(format!("the unforced compile leaves no value of its own in {} there", r)),
                Some(u) => {
                    let (tf, tu) = (writer_text(Some(forced), &w), writer_text(unforced, u));
                    if tf != tu {
                        Some(format!("the unforced compile leaves another value there ({}; forced: {})", tu.join("; "), tf.join("; ")))
                    } else {
                        None
                    }
                }
            };
            let key = kfm[&k].0.clone();
            let weak = !arch.x64 && edx && thiscall_callee(key.as_deref(), passed[&k].as_ref().unwrap());
            hits.push((forced.r[k].0, w, made, key, weak));
        }
        if hits.is_empty() {
            continue;
        }
        let tg = line_targets(lines, &fam);
        let mv = moved(lines);
        let where_ = |hs: &[&(i64, WS, Option<String>, Option<String>, bool)]| -> String {
            hs.iter().take(3).map(|(ad, w, _m, key, _w)| {
                format!("call `{}` at +0x{:x} ({} last written by {})", match key.as_deref() { Some("indirect") => "(indirect)", Some(k) => k, None => "None" },
                        ad, r, ticks(&writer_text(Some(forced), w), usize::MAX, "; "))
            }).collect::<Vec<_>>().join(", ") + &if hs.len() > 3 { format!(" and {} more", hs.len() - 3) } else { String::new() }
        };
        let is_weak = |h: &(i64, WS, Option<String>, Option<String>, bool)| h.4 && (h.2.is_some() || (!tg.is_empty() && mv));
        let strong: Vec<&_> = hits.iter().filter(|h| !h.4).collect();
        let weak: Vec<&_> = hits.iter().filter(|h| is_weak(h)).collect();
        let mut rest: Vec<&_> = hits.iter().collect();
        if !weak.is_empty() {
            out.push(("NOTE".to_string(), r.to_string(), format!(
                "a forced choice put a value in {} at {} call(s) to a __thiscall member of our source ({}; {}): retail's callee reads {} only if it \
                 is a __fastcall method, which our declaration says it is not. Worth a look at retail's callee if it is a guess.",
                r, weak.len(), where_(&weak), weak.iter().find_map(|h| h.2.clone()).unwrap_or_else(|| "a kept line gives it".into()), r)));
            rest = hits.iter().filter(|h| !is_weak(h)).collect();
            if rest.is_empty() {
                continue;
            }
        }
        let forced_made = strong.iter().any(|h| h.2.is_some()) || (!tg.is_empty() && mv && !strong.is_empty());
        let shown: Vec<&_> = if forced_made && rest.iter().any(|h| h.2.is_some()) { rest.iter().copied().filter(|h| h.2.is_some()).collect() } else { rest.clone() };
        let at = where_(&shown);
        let no_orig = orig.is_none();
        if forced_made {
            let made = rest.iter().find_map(|h| h.2.clone());
            let mut why = vec![];
            if !tg.is_empty() {
                why.push(format!("{} gives {}", ticks(&tg, 3, "; "), r));
            }
            if let Some(m) = made {
                why.push(format!("{}: a forced choice put it there", m));
            }
            out.push(("REVIEW".to_string(), r.to_string(), format!(
                "retail's call may pass a value in {}; our source's callee takes nothing there ({}; {}{}). Byte equality can hide a missing \
                 argument: check retail's callee (does it read {}: {}?) and declare it so in the source, or show the value is a dead temporary.",
                r, at, why.join("; "), if no_orig { "; no --asm-vs: whether retail's call has it there too is not checked" } else { "" }, r,
                if arch.x64 { "a missing parameter, a method's this" } else { "a __thiscall / __fastcall function, a method, a missing parameter" })));
        } else {
            out.push(("NOTE".to_string(), r.to_string(), format!(
                "{} at {} call(s) whose callee takes nothing there in our source ({}), as the unforced compile does too, by the same instructions \
                 (a temporary's last write, not a forced choice{}; how: {})",
                if no_orig { format!("the forced code leaves a value written in {}", r) } else { format!("the forced code and the original leave a value written in {}", r) },
                rest.len(), at, if tg.is_empty() { String::new() } else { format!("; {} give {} elsewhere", ticks(&tg, 3, ", "), r) }, how)));
        }
    }
    out
}

fn unpaired_calls(calls: &[Call], keys: &[(usize, Occ)]) -> Vec<String> {
    let mut have: HashMap<Option<&str>, i64> = HashMap::new();
    for (_, (key, _)) in keys {
        *have.entry(key.as_deref()).or_insert(0) += 1;
    }
    let ind = calls.iter().filter(|c| c.0 == "indirect").count() as i64 - have.get(&Some("indirect")).copied().unwrap_or(0);
    let mut out: Vec<String> = calls.iter().filter(|c| (c.0.is_empty() || c.0.starts_with(['_', '?', '@'])) && !have.contains_key(&Some(c.0.as_str())))
        .map(|c| c.0.clone()).collect();
    out.extend(std::iter::repeat("indirect".to_string()).take(ind.max(0) as usize));
    out
}

fn strs(v: &Value) -> Vec<String> {
    v.as_array().map(|a| a.iter().map(|x| x.as_str().unwrap_or("").to_string()).collect()).unwrap_or_default()
}

fn triples(v: Vec<(String, String, String)>) -> Value {
    json!(v.into_iter().map(|(a, b, c)| json!([a, b, c])).collect::<Vec<_>>())
}

/// What there is to review in the forced code: a ret that leaves an output register written, its calls, a call with an
/// argument register written before it.
pub struct Pre {
    pub ret: bool,
    pub sites: usize,
    pub call: bool,
}

pub fn pre(x64: bool, f: &Rows) -> Pre {
    let a = Arch { x64 };
    let ret = a.ret_regs().iter().any(|(r, fam)| ret_writers(f, fam, *r == "edx" || *r == "rdx").iter().any(|x| is_set(&x.1)));
    let sites = call_sites(f).len();
    let call = sites > 0 && a.arg_regs().iter().any(|(r, fam, _)| {
        call_writers(f, fam, *r == "edx" || *r == "rdx", *r == "ecx" || *r == "rcx").values().any(is_set)
    });
    Pre { ret, sites, call }
}

/// (the callees of calls c2 added after lowering, the IL's calls that pair with none of the listing)
pub fn call_pairs(f: &Rows, calls: &[Call]) -> (Vec<String>, Vec<String>) {
    let kf = occurrences(f, &call_sites(f));
    let passed = call_passed(calls, &kf);
    let helpers: BTreeSet<String> = kf.iter().filter(|(k, _)| passed[k].is_none())
        .map(|(_, (key, _))| key.clone().filter(|s| !s.is_empty()).unwrap_or_else(|| "?".into())).collect();
    (helpers.into_iter().collect(), unpaired_calls(calls, &kf))
}

pub fn answer(inp: &Value) -> Value {
    let arch = Arch_ { x64: inp["arch"] == "x64" };
    let forced = load_rows(&inp["forced"]);
    let orig = load_rows(&inp["orig"]);
    let unforced = load_rows(&inp["unforced"]);
    let lines = strs(&inp["lines"]);
    match inp["op"].as_str().unwrap_or("") {
        "pre" => {
            let Some(f) = &forced else { return json!({"ret": false, "sites": 0, "call": false}) };
            let p = pre(arch.x64, f);
            json!({"ret": p.ret, "sites": p.sites, "call": p.call})
        }
        "il_return" => {
            let (k, h) = il_return(&strs(&inp["il"]));
            json!([k, h])
        }
        "ret" => triples(return_review(&arch, inp["kind"].as_str(), inp["how"].as_str().unwrap_or(""), forced.as_ref(), orig.as_ref(),
                                       unforced.as_ref(), &lines)),
        "il_calls" => json!(il_calls(&strs(&inp["il"]), &arch).into_iter().map(|(k, s, n)| json!([k, s.into_iter().collect::<Vec<_>>(), n])).collect::<Vec<_>>()),
        "call" => {
            let calls: Vec<Call> = inp["calls"].as_array().map(|c| c.iter().map(|x| {
                (x[0].as_str().unwrap_or("").to_string(), x[1].as_array().map(|s| s.iter().filter_map(|v| v.as_i64()).collect()).unwrap_or_default(), strs(&x[2]))
            }).collect()).unwrap_or_default();
            let Some(f) = &forced else { return json!({"review": [], "helpers": [], "lost": []}) };
            let (helpers, lost) = call_pairs(f, &calls);
            json!({"review": triples(call_review(&arch, &calls, inp["how"].as_str().unwrap_or(""), Some(f), orig.as_ref(), unforced.as_ref(), &lines)),
                   "helpers": helpers, "lost": lost})
        }
        op => json!({"error": format!("unknown op {}", op)}),
    }
}
