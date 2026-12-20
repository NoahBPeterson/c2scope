//! c2regs.parse and c2regs.export (tools/c2regs.py): a regs trace (the hooks c2regs.HOOKS lists for the selected
//! build) -> one record per register-allocated function -> the rasim snapshot JSON, as `c2trace.py regs --export`
//! writes it. Only what the snapshot holds is kept (the report's own tables are not built).
//!
//! The hook layout comes from the build table exactly as c2regs.py computes it at import (`Layout::of`).

use crate::jobj;
use crate::pyjson::J;
use crate::{split, sval, Val};
use c2core::Build;
use indexmap::IndexMap;
use regex::Regex;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::OnceLock;

fn die(msg: &str) -> ! {
    eprintln!("c2scope trace regs: {}", msg);
    std::process::exit(1)
}

/// Where each event family sits in the hook list (c2regs.py's module constants for the selected build).
#[derive(Clone, Debug, Default)]
pub struct Layout {
    pub dec0: Option<i64>,
    pub decx: HashMap<i64, i64>,
    /// a regs_dec list with "-" entries (no such code in this build): hook index -> decision event (c2regs.DECK)
    pub deck: HashMap<i64, i64>,
    /// the avail set's second SBV chunk: regs hook index -> position of its base (c2regs.AVAIL2, regs_avail2)
    pub avail2: HashMap<i64, usize>,
    pub fp0: Option<i64>,
    pub cand0: Option<i64>,
    pub pc0: Option<i64>,
    pub immpos: HashMap<i64, usize>,
    pub fpev: HashMap<i64, (String, J, J)>,
    pub ops: IndexMap<String, i64>,
    pub cand_xclass: i64,
    pub build: String,
    pub nhooks: usize,
    /// Spillcosts' preference sites by hook index (x86: 21..26; a build table's regs_pref_sites names its own)
    pub pref_sites: BTreeMap<i64, String>,
    /// hook 3 is a probe after ChoosePhysReg (the Xbox 360 builds): choice events 13..17 come before it
    pub postchoice: bool,
    /// another target's registers (build table regs_model): names by number, the order per class, the call-clobbered
    pub regmodel: Option<serde_json::Value>,
}

// 14.00's hooks 2, 9, 10, 11 (c2regs.HOOKS), the ones _imm_specs extends
const GR14: &str = "ebp>0xc,ebp>0x40,ebp>0x24,ebp>0x44,ebp>0x1c,ebp>0>0x1c,ebp>0>4,ebp>0>0>4$,ebx";
const H14_9: &str = "10b11495=eax,eax>0x18,esi,eax>0>0>4$,eax>0>0x1c,eax>0>4";
const H14_10: &str = "10b114c4=eax,eax>0x18,esi,eax>0>0>4$,eax>0>0x1c,eax>0>4";
const H14_11: &str = "10b114d2=eax,esi,eax>0>0>4$,eax>0>0x1c,eax>0>4";
const N14_REGS: usize = 13 + 14; // HOOKS + CHOICE_HOOKS
const N14_DEC: usize = 28;
const N14_CAND: usize = 2;

fn py_truthy(v: &serde_json::Value) -> bool {
    match v {
        serde_json::Value::Null => false,
        serde_json::Value::Bool(b) => *b,
        serde_json::Value::Number(n) => n.as_f64().map(|x| x != 0.0).unwrap_or(true),
        serde_json::Value::String(s) => !s.is_empty(),
        serde_json::Value::Array(a) => !a.is_empty(),
        serde_json::Value::Object(m) => !m.is_empty(),
    }
}

fn strs(v: Option<&serde_json::Value>) -> Vec<String> {
    v.and_then(|x| x.as_array()).map(|a| a.iter().map(|s| s.as_str().unwrap_or("").to_string()).collect())
        .unwrap_or_default()
}

fn jv(v: &serde_json::Value) -> J {
    match v {
        serde_json::Value::Null => J::Null,
        serde_json::Value::Bool(b) => J::Bool(*b),
        serde_json::Value::Number(n) => J::Int(n.as_i64().unwrap_or(0)),
        serde_json::Value::String(s) => J::Str(s.clone()),
        serde_json::Value::Array(a) => J::List(a.iter().map(jv).collect()),
        serde_json::Value::Object(m) => J::Obj(m.iter().map(|(k, x)| (k.clone(), jv(x))).collect()),
    }
}

impl Layout {
    /// c2regs.py's import-time layout for build `b`; `pieces`: main's --pieces (PC0 = the hook count before the
    /// three piece hooks).
    pub fn of(b: &Build, pieces: bool) -> Layout {
        let mut l = Layout { build: b.name.clone(), cand_xclass: 0x5000, ..Default::default() };
        let hooks = b.get("hooks");
        let hk = |k: &str| hooks.and_then(|h| h.get(k)).filter(|v| !v.is_null());
        let mut list: Vec<String>;
        let default = b.table.is_none();
        if default {
            list = vec![String::new(); N14_REGS];
            list[2] = format!("@Color@4+0x401=ebp,{}", GR14);
            list[9] = H14_9.into();
            list[10] = H14_10.into();
            list[11] = H14_11.into();
        } else if let Some(r) = hk("regs") {
            list = strs(Some(r));
        } else if b.get("partial").map(py_truthy).unwrap_or(false) {
            list = vec![];
        } else {
            die(&format!("c2 {}: no 'regs' hooks in the build table (not ported; see docs/c2/port-1310.md)", b.name));
        }
        let nregs = list.len();
        l.postchoice = list.len() > 3 && !list[3].is_empty() && !list[3].starts_with("@ChoosePhysReg");
        l.pref_sites = ["mov G,gr", "lea G,[gr]", "mov G,reg", "lea gr,[G]", "mov gr,G", "mov reg,G"]
            .iter().enumerate().map(|(i, s)| (21 + i as i64, s.to_string())).collect();
        if let Some(ps) = b.get("regs_pref_sites").and_then(|v| v.as_object()) {
            l.pref_sites = ps.iter().map(|(k, v)| (k.parse().unwrap_or(-1), v.as_str().unwrap_or("").to_string())).collect();
        }
        l.regmodel = b.get("regs_model").filter(|v| !v.is_null()).cloned();
        if let Some(a) = b.get("regs_avail2").and_then(|v| v.as_object()) {
            l.avail2 = a.iter().map(|(k, v)| (k.parse().unwrap_or(-1), v.as_u64().unwrap_or(0) as usize)).collect();
        }
        if default {
            l.dec0 = Some(nregs as i64);
            list.extend(std::iter::repeat(String::new()).take(N14_DEC));
        } else if let Some(d) = hk("regs_dec").filter(|d| d.as_array().map(|a| !a.is_empty()).unwrap_or(false)) {
            l.dec0 = Some(nregs as i64);
            let all = strs(Some(d));
            if all.iter().any(|h| h == "-") {
                let mut j = nregs as i64;
                for (k, h) in all.iter().enumerate() {
                    if h != "-" {
                        l.deck.insert(j, k as i64);
                        j += 1;
                    }
                }
            }
            list.extend(all.into_iter().filter(|h| h != "-"));
            if let Some(x) = hk("regs_dec_exit").and_then(|x| x.as_object()) {
                for (k, v) in x {
                    l.decx.insert(k.parse().unwrap_or(-1), v.as_i64().unwrap_or(0));
                }
            }
        }
        if let Some(f) = hk("regs_fp").filter(|d| d.as_array().map(|a| !a.is_empty()).unwrap_or(false)) {
            l.fp0 = Some(list.len() as i64);
            list.extend(strs(Some(f)));
        }
        let cand = if default { N14_CAND } else { strs(hk("regs_cand")).len() };
        if cand > 0 && !list.is_empty() {
            l.cand0 = Some(list.len() as i64);
            list.extend(std::iter::repeat(String::new()).take(cand + 1));
        }
        if let Some(x) = b.get("regs_cand_xclass").and_then(|v| v.as_str()) {
            if !x.is_empty() {
                l.cand_xclass = i64::from_str_radix(x, 16).unwrap_or(0x5000);
            }
        }
        let imm = match b.table.as_ref().and_then(|t| t.get("regs_imm")) {
            None => true,
            Some(v) => py_truthy(v),
        };
        if imm {
            for (ev, full) in [(2usize, false), (9, true), (10, true), (11, true)] {
                if ev >= list.len() || list[ev].contains("/x") {
                    continue;
                }
                let specs = list[ev].splitn(2, '=').nth(1).unwrap_or("");
                let sp: Vec<&str> = specs.split(',').collect();
                if !sp.iter().any(|x| x.ends_with(">0>4")) {
                    continue;
                }
                let add = if full { 5 } else { 2 };
                if sp.len() + add > 12 {
                    continue;
                }
                l.immpos.insert(ev as i64, sp.len());
            }
        }
        if let Some(e) = b.get("regs_events").and_then(|v| v.as_object()) {
            for (k, v) in e {
                let a = v.as_array().cloned().unwrap_or_default();
                let g = |i: usize| a.get(i).map(jv).unwrap_or(J::Null);
                l.fpev.insert(k.parse().unwrap_or(-1), (g(0).as_str().unwrap_or("").to_string(), g(1), g(2)));
            }
        }
        if let Some(o) = b.get("regs_ops").and_then(|v| v.as_object()) {
            for (k, v) in o {
                l.ops.insert(k.clone(), i64::from_str_radix(v.as_str().unwrap_or("0"), 16).unwrap_or(0));
            }
        }
        if pieces {
            l.pc0 = Some(list.len() as i64);
        }
        l.nhooks = list.len() + if pieces { 3 } else { 0 };
        l
    }
}

// ---------------------------------------------------------------------------------------------- value helpers

fn vj(v: &Val) -> J {
    match v {
        Val::Int(i) => J::Int(*i),
        Val::Str(s) => J::Str(s.clone()),
    }
}

fn at(v: &[Val], i: usize) -> &Val {
    v.get(i).unwrap_or_else(|| die("IndexError: list index out of range (an event with fewer values than c2regs reads)"))
}

fn int(v: &Val) -> i64 {
    v.int().unwrap_or_else(|| die("TypeError: a value c2regs uses as a number is not one"))
}

fn hexs(v: &Val) -> String {
    format!("{:x}", int(v))
}

fn s32(x: i64) -> i64 {
    if x & 0x8000_0000 != 0 { x - (1i64 << 32) } else { x }
}

fn s32v(v: &Val) -> J {
    match v {
        Val::Int(i) => J::Int(s32(*i)),
        o => vj(o),
    }
}

fn opt_int(v: &Val) -> J {
    v.int().map(J::Int).unwrap_or(J::Null)
}

fn floordiv(a: i64, b: i64) -> i64 {
    let q = a / b;
    if (a % b != 0) && ((a < 0) != (b < 0)) { q - 1 } else { q }
}

fn truthy(v: &Val) -> bool {
    match v {
        Val::Int(i) => *i != 0,
        Val::Str(s) => !s.is_empty(),
    }
}

fn strip_q(s: &str) -> &str {
    s.trim_matches('"')
}

fn kind_name(k: Option<i64>) -> Option<&'static str> {
    match k {
        Some(3) => Some("temp"),
        Some(4) => Some("local"),
        Some(5) => Some("param"),
        Some(0xd) => Some("imm"),
        _ => None,
    }
}

fn kstr(k: Option<i64>) -> String {
    match k {
        Some(k) => k.to_string(),
        None => "None".into(),
    }
}

/// c2regs._grname
fn grname(sn: &Val, key: &Val, knd: &Val) -> String {
    let mut nm = match sn {
        Val::Str(s) if s.starts_with('"') => {
            let x = strip_q(s);
            x.strip_prefix('_').unwrap_or(x).to_string()
        }
        _ => String::new(),
    };
    if nm.is_empty() {
        if let Val::Int(key) = key {
            let k = knd.int().map(|x| x & 0xff);
            nm = if k == Some(3) {
                format!("t{}", key)
            } else {
                format!("{}{}", kind_name(k).map(|s| s.to_string()).unwrap_or_else(|| format!("k{}_", kstr(k))), key)
            };
        }
    }
    if nm.is_empty() { "?".into() } else { nm }
}

fn grname3(v: &[Val], i: usize) -> String {
    if v.len() < i + 3 {
        die("TypeError: _grname() missing arguments");
    }
    grname(&v[i], &v[i + 1], &v[i + 2])
}

/// c2regs._bits(*v[i:i+3])
fn bits(v: &[Val], i: usize) -> J {
    if v.len() < i + 3 {
        die("TypeError: _bits() missing arguments");
    }
    let base = match v[i].int() {
        Some(b) => b,
        None => return J::List(vec![]),
    };
    let lo = v[i + 1].int().unwrap_or(0) as i128;
    let hi = v[i + 2].int().unwrap_or(0) as i128;
    let w = lo | (hi << 32);
    J::List((0..64).filter(|k| w >> k & 1 != 0).map(|k| J::Int(base + k as i64)).collect())
}

/// c2regs._avail: the first chunk at v[2..5], a second one where the layout's avail2 says
fn avail(v: &[Val], hk: i64, l: &Layout) -> J {
    let mut out = bits(v, 2);
    if let Some(&o) = l.avail2.get(&hk) {
        if v.len() >= o + 3 && v[o] != v[2] {
            if let (J::List(a), J::List(b)) = (&mut out, bits(v, o)) {
                for x in b {
                    if !a.contains(&x) {
                        a.push(x);
                    }
                }
            }
        }
    }
    out
}

/// c2regs._prefs
fn prefs(v: &[Val]) -> Vec<J> {
    let mut out = vec![];
    let mut i = 0;
    while i + 1 < v.len() {
        match (v[i].int(), v[i + 1].int()) {
            (Some(a), Some(b)) => out.push(J::List(vec![J::Int(a), J::Int(s32(b))])),
            _ => break,
        }
        i += 2;
    }
    out
}

/// c2regs._sbvset
fn sbvset(v: &[Val]) -> J {
    let mut out = vec![];
    let mut i = 0;
    while i + 1 < v.len() {
        match (v[i].int(), v[i + 1].int()) {
            (Some(a), Some(b)) => {
                for k in 0..32 {
                    if b >> k & 1 != 0 {
                        out.push(J::Int(a + k));
                    }
                }
            }
            _ => break,
        }
        i += 2;
    }
    J::List(out)
}

fn strlit(nm: &str) -> Option<String> {
    static RX: OnceLock<Regex> = OnceLock::new();
    static PLAIN: OnceLock<Regex> = OnceLock::new();
    let m = RX.get_or_init(|| Regex::new(r"^\?\?_C@_0(?:[0-9]|[A-P]+@)[A-P]+@(.*)@$").unwrap()).captures(nm)?;
    let mut t = m.get(1).unwrap().as_str();
    if let Some(x) = t.strip_suffix("?$AA") {
        t = x;
    }
    if PLAIN.get_or_init(|| Regex::new(r"^[A-Za-z0-9_ ]*$").unwrap()).is_match(t) {
        Some(format!("\"{}\"", t))
    } else {
        None
    }
}

/// c2regs.immtext (names: the function's immnames, or None)
fn immtext(val: &Val, kw: &Val, names: Option<&HashMap<i64, String>>, nm: Option<String>) -> Option<J> {
    let (val, kw) = (val.int()?, kw.int()?);
    let (kind, size) = (kw & 0xff, (kw >> 16) & 0xfff);
    if kind == 7 {
        let sv = s32(val);
        let text = if -4096 < sv && sv < 4096 { format!("{}", sv) } else { format!("0x{:x}", val) };
        return Some(jobj! {"text" => J::Str(text), "kind" => J::Str("const".into()), "size" => J::Int(size), "value" => J::Int(sv)});
    }
    if kind == 3 || kind == 4 {
        let mut nm = nm;
        if nm.is_none() {
            if let Some(n) = names {
                nm = n.get(&val).cloned();
            }
        }
        let nm = nm.unwrap_or_else(|| format!("sym@{:x}", val));
        return Some(jobj! {"text" => J::Str(format!("&{}", nm)), "kind" => J::Str(if kind == 3 { "addr" } else { "code" }.into()),
                           "size" => J::Int(size), "sym" => J::Str(format!("{:x}", val))});
    }
    Some(jobj! {"text" => J::Str(format!("leaf{}@{:x}", kind, val)), "kind" => J::Str(format!("k{}", kind)), "size" => J::Int(size)})
}

/// c2regs._immname(v[i:i+3])
fn immname(v: &[Val]) -> Option<String> {
    let g = |k: usize| v.get(k);
    let (dn, cn, off) = (g(0), g(1), g(2));
    for (k, x) in [(0, dn), (1, cn)] {
        if let Some(Val::Str(s)) = x {
            if s.starts_with('"') && !strip_q(s).is_empty() {
                let nm = strip_q(s);
                let nm = strlit(nm).unwrap_or_else(|| nm.strip_prefix('_').unwrap_or(nm).to_string());
                let suf = match off {
                    Some(Val::Int(o)) if k == 0 && *o > 0 && *o < 1i64 << 31 => format!("+{}", o),
                    _ => String::new(),
                };
                return Some(nm + &suf);
            }
        }
    }
    None
}

// ------------------------------------------------------------------------------------------------- the parse

#[derive(Default)]
struct Early {
    name: String,
    il: Vec<String>,
    leaves: Vec<Leaf>,
    conv: HashSet<Val>,
}

struct Leaf {
    flags: i64,
    ty: Option<i64>,
    sym: Val,
    kw: i64,
    ssr: Val,
    key: Val,
    name: String,
}

struct Term {
    b: i64,
    w: J,
    cost: J,
    delta: i64,
    kind: String,
    succ: J,
    num: J,
    op: J,
    dies: J,
}

struct FpPass {
    n: i64,
    blocks: BTreeMap<i64, (J, String)>,
}

#[derive(Default)]
struct Fp {
    n: i64,
    passes: Vec<FpPass>,
    terms: HashMap<Val, (i64, usize)>,
    lists: Vec<Vec<Term>>,
    byp: IndexMap<i64, IndexMap<Val, usize>>,
    ev: Vec<J>,
    pops: Vec<usize>,
    blk: Option<(i64, J, String)>,
    ils: Option<Vec<Vec<String>>>,
    il0: Option<usize>,
}

struct Blk {
    n: i64,
    w: i64,
    p: i64,
    bb: Option<String>,
}

#[derive(Default)]
pub struct Func {
    pub name: String,
    rows: Vec<J>,
    bb: Option<String>,
    bborder: Vec<String>,
    border: HashMap<String, i64>,
    ilb: IndexMap<String, Vec<String>>,
    cand: Option<Early>,
    gdumps: Vec<J>,
    refcosts: Vec<J>,
    npass_dec: Option<i64>,
    fp: Option<Fp>,
    dec: Option<Vec<J>>,
    inserts: Option<Vec<J>>,
    pcls: IndexMap<i64, J>,
    blkp: BTreeMap<(i64, i64), (i64, i64)>,
    blkbb: HashMap<(i64, i64), Option<String>>,
    bbnum1: HashMap<String, i64>,
    immnames: Option<HashMap<i64, String>>,
    immdup: HashMap<String, Vec<i64>>,
    immof: HashMap<(i64, Val), J>,
    byblock: IndexMap<(i64, i64), Vec<(String, Val, J, i64)>>,
    splitrm: BTreeMap<i64, Vec<Val>>,
    prefev: Vec<J>,
}

/// Python str.splitlines (the line boundaries it knows).
pub fn py_lines(s: &str) -> Vec<&str> {
    let mut out = vec![];
    let b = s.as_bytes();
    let mut start = 0;
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        let (is, len) = match c {
            b'\n' | 0x0b | 0x0c | 0x1c | 0x1d | 0x1e => (true, 1),
            b'\r' => (true, if i + 1 < b.len() && b[i + 1] == b'\n' { 2 } else { 1 }),
            0xc2 if i + 1 < b.len() && b[i + 1] == 0x85 => (true, 2),
            0xe2 if i + 2 < b.len() && b[i + 1] == 0x80 && (b[i + 2] == 0xa8 || b[i + 2] == 0xa9) => (true, 3),
            _ => (false, 1),
        };
        if is {
            out.push(&s[start..i]);
            i += len;
            start = i;
        } else {
            i += 1;
        }
    }
    if start < b.len() {
        out.push(&s[start..]);
    }
    out
}

fn py_words(s: &str) -> Vec<&str> {
    s.split(crate::py_space).filter(|x| !x.is_empty()).collect()
}

fn from(s: &str, n: usize) -> String {
    s.chars().skip(n).collect()
}

fn dec_t(e: &J) -> Option<&str> {
    e.get("t").and_then(|t| t.as_str())
}

fn decision(cur: &mut Func, ev: &str, k: i64, f: &[&str], v: &[Val]) {
    let nrows = cur.rows.len() as i64;
    let npass = cur.npass_dec.unwrap_or(0);
    let dec = cur.dec.get_or_insert_with(Vec::new);
    let mk = |extra: Vec<(&str, J)>| {
        let mut o = jobj! {"npass" => J::Int(npass), "after_pop" => J::Int(nrows)};
        for (k, x) in extra {
            o.set(k, x);
        }
        o
    };
    let s = |x: &str| J::Str(x.to_string());
    if k == 27 {
        if ev == "X" && at(v, 0).is_int() {
            dec.push(mk(vec![("t", s("new")), ("gr", vj(&v[0])), ("num", vj(at(v, 1)))]));
        }
        return;
    }
    if ev == "X" {
        let ret = f.get(4).and_then(|x| crate::py_hex(x)).unwrap_or_else(|| die("ValueError: exit eax"));
        let t = match k {
            2 => Some("subst"),
            4 => Some("restrict"),
            7 => Some("btd"),
            8 => Some("fold"),
            _ => None,
        };
        let t = match t {
            Some(t) => t,
            None => return,
        };
        for idx in (0..dec.len()).rev() {
            if dec_t(&dec[idx]) == Some(t) && !dec[idx].has("ret") {
                dec[idx].set("ret", J::Int(ret));
                if t == "subst" {
                    let first = dec.iter().position(|x| *x == dec[idx]).unwrap();
                    let gr = dec[idx].get("gr").cloned();
                    let ok = dec[first..].iter().any(|r| dec_t(r) == Some("remove") && r.get("gr").cloned() == gr);
                    dec[idx].set("ok", J::Bool(ok));
                }
                break;
            }
        }
        return;
    }
    let gr = || vj(at(v, 0));
    match k {
        0 => {
            let fl5 = v.get(5).map(|x| x.int().map(|w| J::Int(w >> 8 & 0xff)).unwrap_or(J::Null));
            dec.push(mk(vec![("t", s("so")), ("gr", gr()), ("num", vj(at(v, 1))), ("nrefs", vj(at(v, 2))),
                                  ("ben", s32v(at(v, 3))), ("lastop", opt_int(at(v, 4))),
                                  ("fl5", fl5.unwrap_or_else(|| die("IndexError"))), ("name", J::Str(grname3(v, 6)))]));
        }
        1 | 3 => dec.push(mk(vec![("t", s(if k == 1 { "spill" } else { "remove" })), ("gr", gr()), ("num", vj(at(v, 1)))])),
        2 | 4 | 5 | 6 | 8 | 14 => {
            let t = match k { 2 => "subst", 4 => "restrict", 5 => "force1", 6 => "forceair", 8 => "fold", _ => "recalc" };
            dec.push(mk(vec![("t", s(t)), ("gr", gr())]));
        }
        7 => dec.push(mk(vec![("t", s("btd")), ("gr", gr()), ("cls", vj(at(v, 1)))])),
        9 | 10 | 11 | 15 => {
            let site = match k { 9 => "isp", 10 => "nbr8", 11 => "nbr", _ => "needlives" };
            dec.push(mk(vec![("t", s("mark")), ("site", s(site)), ("gr", gr())]));
        }
        17 if v.len() == 3 => {
            // Xbox 360: logged before CmdUpdateCost's _Speed test; counts only when _Speed is 0 (else event 16)
            if *at(v, 1) == Val::Int(0) {
                dec.push(mk(vec![("t", s("bencost")), ("gr", gr()), ("delta", J::Int(1))]));
            }
        }
        28 => dec.push(mk(vec![("t", s("loadcost")), ("gr", gr()), ("delta", s32v(at(v, 1)))])),
        29 => {
            let d = at(v, 1).int().map(|w| w >> 8 & 0xff).unwrap_or(0);
            dec.push(mk(vec![("t", s("nofold")), ("gr", gr()), ("delta", J::Int(d))]));
        }
        16..=19 => {
            let delta = if k == 18 { J::Int(2) } else if k == 17 && v.len() < 2 { J::Int(1) } else { s32v(at(v, 1)) };
            dec.push(mk(vec![("t", s("bencost")), ("gr", gr()), ("delta", delta)]));
        }
        20 | 21 => dec.push(mk(vec![("t", s("bytepress")), ("gr", gr()), ("regs", bits(v, 1))])),
        22..=24 => {
            let site = match k { 22 => "nlr", 23 => "use", _ => "def" };
            let parent = if at(v, 2).is_int() { J::Str(hexs(&v[2])) } else { J::Null };
            dec.push(mk(vec![("t", s("piece")), ("site", s(site)), ("gr", gr()), ("num", vj(at(v, 1))),
                                  ("parent", parent), ("pnum", vj(at(v, 3)))]));
        }
        25 => {
            let tup = if at(v, 2).is_int() { J::Str(hexs(&v[2])) } else { J::Null };
            dec.push(mk(vec![("t", s("reload")), ("gr", gr()), ("num", vj(at(v, 1))), ("tup", tup)]));
        }
        26 => {
            let mut ids = vec![];
            for x in v.iter().skip(1) {
                match x.int() {
                    Some(i) => ids.push(J::Int(i)),
                    None => break,
                }
            }
            let full = (ids.len() as i64) < v.len() as i64 - 1;
            dec.push(mk(vec![("t", s("freelist")), ("gr", J::Int(0)), ("next", gr()), ("ids", J::List(ids)),
                                  ("full", J::Bool(full))]));
        }
        12 => {
            if let Some(ins) = cur.inserts.as_mut() {
                if let Some(last) = ins.last_mut() {
                    if last.get("gr").cloned() == Some(vj(at(v, 0))) {
                        let mut x = gx(v, 1);
                        x.set("prio", s32v(at(v, 6)));
                        x.set("defOrd", vj(at(v, 7)));
                        x.set("lastop", opt_int(at(v, 8)));
                        x.set("name", J::Str(grname3(v, 9)));
                        x.set("kind", match v[11].int() {
                            Some(w) => J::Str(kind_name(Some(w & 0xff)).map(|s| s.to_string()).unwrap_or_else(|| format!("k{}", w & 0xff))),
                            None => J::Null,
                        });
                        last.set("x", x);
                    }
                }
            }
        }
        13 => {
            if let Some(last) = cur.rows.last_mut() {
                if last.get("gr").cloned() == Some(vj(at(v, 0))) {
                    let mut x = gx(v, 1);
                    x.set("avail_empty", J::Bool(*at(v, 6) == Val::Int(0)));
                    x.set("lastop", opt_int(at(v, 7)));
                    x.set("dope", opt_int(at(v, 8)));
                    x.set("dst10", opt_int(at(v, 9)));
                    x.set("speed", opt_int(at(v, 10)));
                    last.set("x", x);
                }
            }
        }
        _ => {}
    }
}

/// c2regs._gx(v[i:i+5])
fn gx(v: &[Val], i: usize) -> J {
    let w = at(v, i).int().unwrap_or(0);
    jobj! {"fl5" => J::Int(w >> 8 & 0xff), "fl6" => J::Int(w >> 16 & 0xff), "nrefs" => opt_int(at(v, i + 1)),
           "single" => J::Bool(at(v, i + 2) == at(v, i + 3)), "nenter" => at(v, i + 4).int().map(|x| J::Int(x & 0xff)).unwrap_or(J::Null)}
}

const FPEVN: [&str; 19] = ["blk", "edge", "use", "enter", "def", "ins", "pass", "split", "check", "ce_end", "ce_join",
    "ce_post", "ce_ext", "press", "init", "rm", "keep", "csp", "fsp"];

fn fpev(cur: &mut Func, ev: &str, k: i64, v: &[Val], grs: &mut HashMap<Val, usize>, l: &Layout) {
    let nrows = cur.rows.len();
    if cur.fp.is_none() {
        cur.fp = Some(Fp::default());
    }
    let name0 = *FPEVN.get(k as usize).unwrap_or_else(|| die("IndexError: FPEVN"));
    let border = &cur.border;
    let bnum = |bb: &Val| -> Option<i64> { bb.int().and_then(|b| border.get(&format!("{:x}", b)).cloned()) };
    let npass_dec = cur.npass_dec;
    let fp = cur.fp.as_mut().unwrap();
    let ap = |fp: &Fp| J::Int(fp.pops.len() as i64);
    let s = |x: &str| J::Str(x.to_string());
    let mut name = name0.to_string();
    match name0 {
        "pass" => {
            fp.n += 1;
            fp.passes.push(FpPass { n: fp.n, blocks: BTreeMap::new() });
            fp.blk = None;
            let e = jobj! {"t" => s("pass"), "n" => J::Int(fp.n), "after_pop" => ap(fp)};
            fp.ev.push(e);
        }
        "blk" => {
            let b = match bnum(at(v, 0)) {
                Some(b) => b,
                None => match fp.passes.last() {
                    Some(p) => 1000 + border.len() as i64 + p.blocks.len() as i64,
                    None => 0,
                },
            };
            let bb = hexs(&v[0]);
            fp.blk = Some((b, vj(at(v, 1)), bb.clone()));
            if let Some(p) = fp.passes.last_mut() {
                p.blocks.insert(b, (vj(&v[1]), bb));
            }
        }
        "edge" | "use" | "enter" | "def" => {
            let g = at(v, 0).clone();
            if !g.is_int() || fp.blk.is_none() {
                return;
            }
            let (b, _w, _bb) = fp.blk.clone().unwrap();
            let w;
            let mut succ = J::Null;
            let (cost, delta);
            if name0 == "edge" {
                w = vj(at(v, 2));
                cost = J::Null;
                delta = -int(&v[2]);
                succ = bnum(at(v, 4)).map(J::Int).unwrap_or(J::Null);
            } else if name0 == "use" {
                delta = s32(int(at(v, 3))) - s32(int(at(v, 2)));
                let d4 = int(at(v, 4));
                cost = J::Int(if d4 != 0 { floordiv(delta, d4) } else { delta });
                w = vj(&v[4]);
            } else {
                let c = if name0 == "enter" { -s32(int(at(v, 2))) } else { s32(int(at(v, 2))) };
                cost = J::Int(c);
                delta = c * int(at(v, 3));
                w = vj(&v[3]);
            }
            let li = match fp.terms.get(&g) {
                Some((p, li)) if *p == fp.n => *li,
                _ => {
                    fp.lists.push(vec![]);
                    let li = fp.lists.len() - 1;
                    fp.terms.insert(g.clone(), (fp.n, li));
                    fp.byp.entry(fp.n).or_default().insert(g.clone(), li);
                    li
                }
            };
            let num = vj(at(v, 1));
            let (mut op, mut dies) = (J::Null, J::Null);
            if name0 == "use" {
                op = opt_int(at(v, 6));
                dies = at(v, 7).int().map(|x| J::Bool(x >> 12 & 1 != 0)).unwrap_or(J::Null);
            } else if name0 != "edge" {
                op = opt_int(at(v, 5));
            }
            if name0 == "use" {
                if let (Some(o), Some(el)) = (op.as_i64(), l.ops.get("enterload")) {
                    if o == el + 1 {
                        name = "store".into();
                    }
                }
            }
            fp.lists[li].push(Term { b, w, cost, delta, kind: name, succ, num, op, dies });
        }
        "ins" => {
            let head = if truthy(at(v, 6)) { J::Str(hexs(&v[6])) } else { J::Null };
            let kind = match at(v, 9).int() {
                Some(w) => J::Str(kind_name(Some(w & 0xff)).map(|s| s.to_string()).unwrap_or_else(|| format!("k{}", w & 0xff))),
                None => J::Null,
            };
            let e = jobj! {"t" => s("ins"), "npass" => J::Int(fp.n), "gr" => J::Str(hexs(at(v, 0))), "num" => vj(at(v, 1)),
                "prio" => s32v(at(v, 2)), "ben" => s32v(at(v, 3)), "defOrd" => vj(at(v, 4)), "nrefs" => vj(at(v, 5)),
                "head" => head, "name" => J::Str(grname3(v, 7)), "kind" => kind, "after_pop" => ap(fp)};
            fp.ev.push(e);
        }
        "split" => {
            let e = jobj! {"t" => s("split"), "set" => sbvset(v), "after_pop" => ap(fp)};
            fp.ev.push(e);
        }
        "rm" | "keep" => {
            let gs = hexs(at(v, 0));
            let e = jobj! {"t" => s(name0), "gr" => J::Str(gs.clone()), "num" => vj(at(v, 1)), "name" => J::Str(grname3(v, 2)),
                "after_pop" => ap(fp)};
            fp.ev.push(e);
            if name0 == "rm" {
                let k = fp.ev.iter().enumerate().filter(|(_, e)| dec_t(e) == Some("ins") && e.get("gr").and_then(|g| g.as_str()) == Some(&gs))
                    .map(|(i, _)| i).max();
                if let Some(k) = k {
                    let popped = fp.ev[k..].iter().any(|e| matches!(dec_t(e), Some("pop") | Some("drop"))
                        && e.get("gr").and_then(|g| g.as_str()) == Some(&gs));
                    if !popped {
                        let e = fp.ev[k].clone();
                        let prev: Vec<&str> = fp.ev[..fp.ev.len() - 1].iter().filter_map(dec_t)
                            .filter(|t| matches!(*t, "pop" | "press" | "init" | "kept" | "nocolor")).collect();
                        let why = if !prev.iter().any(|t| *t == "pop") {
                            "call"
                        } else if prev.last().map(|t| *t == "press" || *t == "kept").unwrap_or(false) {
                            "depth"
                        } else {
                            "?"
                        };
                        let g = |k: &str| e.get(k).cloned().unwrap_or(J::Null);
                        let row = jobj! {"gr" => vj(&v[0]), "cls" => J::Int(1), "name" => g("name"), "kind" => g("kind"),
                            "prio" => g("prio"), "ben" => g("ben"), "refs" => g("nrefs"), "dord" => g("defOrd"), "id" => vj(&v[1]),
                            "out" => J::Str(format!("split ({})", why)), "pop" => J::Int(nrows as i64 + 1), "npass" => J::Int(0),
                            "fpass" => g("npass")};
                        cur.rows.push(row);
                        grs.insert(v[0].clone(), cur.rows.len() - 1);
                    }
                }
            }
        }
        "csp" | "fsp" => {
            if ev == "E" && npass_dec.unwrap_or(0) == 0 && (!fp.ev.is_empty() || fp.il0.is_some()) {
                let k = if name0 == "csp" { 4 } else { 3 };
                let e = jobj! {"t" => s(name0), "tup" => if at(v, 0).is_int() { J::Str(hexs(&v[0])) } else { J::Null },
                    "op" => opt_int(at(v, 1)), "line" => at(v, 2).int().map(|x| J::Int(x & 0xffff)).unwrap_or(J::Null),
                    "set" => sbvset(if v.len() > k { &v[k..] } else { &[] }), "after_pop" => ap(fp)};
                fp.ev.push(e);
            }
        }
        _ if name0 == "init" && ev == "E" && v.contains(&Val::Str("FP".into())) => {
            let ils = fp.ils.get_or_insert_with(Vec::new);
            ils.push(vec![]);
            fp.il0 = Some(ils.len() - 1);
        }
        "press" | "init" => {
            if ev == "X" {
                let set = if !v.is_empty() && truthy(&v[0]) { sbvset(&v[1..]) } else { J::List(vec![]) };
                let e = jobj! {"t" => s(name0), "set" => set, "after_pop" => ap(fp)};
                fp.ev.push(e);
            }
        }
        "check" => {
            if ev == "E" {
                let mut e = jobj! {"t" => s("check"), "gr" => if at(v, 0).is_int() { J::Str(hexs(&v[0])) } else { J::Null },
                    "num" => vj(at(v, 1)), "why" => J::List(vec![]), "after_pop" => ap(fp)};
                if v.contains(&Val::Str("FP".into())) {
                    let ils = fp.ils.get_or_insert_with(Vec::new);
                    ils.push(vec![]);
                    e.set("il", J::Int(ils.len() as i64 - 1));
                }
                fp.ev.push(e);
            } else {
                for e in fp.ev.iter_mut().rev() {
                    if dec_t(e) == Some("check") {
                        e.set("ok", vj(at(v, 0)));
                        break;
                    }
                }
            }
        }
        _ if name0.starts_with("ce_") => {
            let chk = match fp.ev.iter_mut().rev().find(|e| dec_t(e) == Some("check")) {
                Some(c) => c,
                None => return,
            };
            if chk.has("ok") {
                return;
            }
            let test = &name0[3..];
            if ev == "E" {
                let w = if name0 == "ce_end" && v.len() >= 8 {
                    let c = v[3].int().filter(|x| *x != 0);
                    jobj! {"test" => s("end"), "at" => if v[0].is_int() { J::Str(hexs(&v[0])) } else { J::Null },
                        "line" => v[1].int().map(|x| J::Int(x & 0xffff)).unwrap_or(J::Null), "web" => vj(&v[2]),
                        "c" => c.map(|x| J::Str(format!("{:x}", x))).unwrap_or(J::Null),
                        "cnum" => if c.is_some() { vj(&v[4]) } else { J::Null },
                        "cname" => if c.is_some() { J::Str(grname3(v, 5)) } else { J::Null }}
                } else {
                    jobj! {"test" => s(test)}
                };
                chk.get_mut("why").unwrap().list_mut().push(w);
                return;
            }
            for w in chk.get_mut("why").unwrap().list_mut().iter_mut().rev() {
                if w.get("test").and_then(|t| t.as_str()) == Some(test) && !w.has("ret") {
                    w.set("ret", vj(at(v, 0)));
                    break;
                }
            }
        }
        _ => {}
    }
}

/// c2regs.parse(log, funcpat) for what the snapshot needs.
pub fn parse(log: &str, funcpat: &str, l: &Layout) -> Vec<Func> {
    let mut funcs: Vec<Func> = vec![];
    let mut cur: Option<usize> = None;
    let mut cls = J::Null;
    let mut grs: HashMap<Val, usize> = HashMap::new();
    let mut ch: Option<(usize, usize)> = None;
    let mut npass: i64 = 0;
    let mut nblk: i64 = 0;
    let mut blk: Option<Blk> = None;
    let mut early: Option<Early> = None;
    let mut etl = false;
    for ln in py_lines(log) {
        if etl && ln.starts_with("T ") {
            let f = py_words(ln);
            if f.get(1) == Some(&"I") {
                if let Some(e) = early.as_mut() {
                    e.il.push(from(ln, 2));
                }
            }
            continue;
        }
        etl = false;
        if ln.starts_with("T ") && cur.is_some() {
            let c = &mut funcs[cur.unwrap()];
            let f = py_words(ln);
            match f.get(1).copied() {
                Some("G") => {
                    if let Some(d) = c.gdumps.last_mut() {
                        d.get_mut("lines").unwrap().list_mut().push(J::Str(from(ln, 4)));
                    }
                }
                Some("X") => {
                    if let Some(fp) = c.fp.as_mut() {
                        if let Some(ils) = fp.ils.as_mut() {
                            if let Some(last) = ils.last_mut() {
                                last.push(from(ln, 4));
                            }
                        }
                    }
                }
                Some("B") => {
                    let b = f.get(2).unwrap_or_else(|| die("IndexError: T B")).to_string();
                    c.bb = Some(b.clone());
                    c.bborder.push(b.clone());
                    let n = c.bborder.len() as i64;
                    c.border.insert(b, n);
                }
                Some("I") => {
                    if let Some(bb) = c.bb.clone().filter(|b| !b.is_empty()) {
                        c.ilb.entry(bb).or_default().push(from(ln, 2));
                    }
                }
                _ => {}
            }
            continue;
        }
        if !ln.contains('|') || ln.starts_with('#') || ln.starts_with("T ") {
            continue;
        }
        let (head, rest) = ln.split_once('|').unwrap();
        let f = py_words(head);
        let ev = *f.first().unwrap_or_else(|| die("IndexError: event line"));
        let hk: i64 = f.get(3).and_then(|x| x.parse().ok()).unwrap_or_else(|| die("ValueError: hook index"));
        let v: Vec<Val> = split(rest).iter().map(|x| sval(x).unwrap_or_else(|| die(&format!("ValueError: invalid literal for int() with base 16: {:?}", x)))).collect();
        if let Some(c0) = l.cand0 {
            if c0 <= hk && hk < c0 + 3 && ev == "E" {
                let k = hk - c0;
                if k == 2 {
                    let name = match at(&v, 0) {
                        Val::Str(s) => strip_q(s).to_string(),
                        _ => "?".into(),
                    };
                    early = Some(Early { name, ..Default::default() });
                    etl = true;
                } else if k == 0 && early.is_some() && v.len() >= 8 {
                    let lf = Leaf {
                        flags: v[1].int().unwrap_or(0),
                        ty: v[2].int().map(|x| x & 0xffff),
                        sym: v[3].clone(),
                        kw: v[4].int().unwrap_or(0),
                        ssr: v[5].clone(),
                        key: v[6].clone(),
                        name: grname(&v[7], &v[6], &v[4]),
                    };
                    early.as_mut().unwrap().leaves.push(lf);
                } else if k == 1 {
                    if let Some(e) = early.as_mut() {
                        e.conv.insert(at(&v, 0).clone());
                    }
                }
                continue;
            }
        }
        if ev == "E" && hk == 0 {
            let name = match at(&v, 0) {
                Val::Str(s) => strip_q(s).to_string(),
                _ => "?".into(),
            };
            cur = None;
            if c2core::func_match(funcpat, &name) {
                let mut fnc = Func { name: name.clone(), ..Default::default() };
                if let Some(e) = early.take() {
                    if e.name == name {
                        fnc.cand = Some(e);
                    }
                }
                funcs.push(fnc);
                cur = Some(funcs.len() - 1);
            }
            early = None;
            grs.clear();
            npass = 0;
            continue;
        }
        let ci = match cur {
            Some(c) => c,
            None => continue,
        };
        let ch_ok = ch.map(|(cf, cr)| funcs[cf].rows[cr].has("choice")).unwrap_or(false);
        let ch_pend = ch.map(|(cf, cr)| funcs[cf].rows[cr].has("_ch")).unwrap_or(false);
        let c = &mut funcs[ci];
        if let Some(p0) = l.pc0 {
            if hk == p0 && ev == "E" {
                let d = jobj! {"npass" => J::Int(npass), "cls" => cls.clone(), "after_pop" => J::Int(c.rows.len() as i64),
                               "lines" => J::List(vec![])};
                c.gdumps.push(d);
                continue;
            }
            if (hk == p0 + 1 || hk == p0 + 2) && ev == "E" {
                c.refcosts.push(J::List(vec![J::Int(npass), J::Str(hexs(at(&v, 2))), vj(&v[1]), s32v(&v[0]),
                                             J::Str(if hk == p0 + 1 { "s" } else { "d" }.into())]));
                continue;
            }
        }
        if ev == "X" {
            if let Some(&k) = l.decx.get(&hk) {
                c.npass_dec = Some(npass);
                decision(c, "E", k, &f, &v);
                continue;
            }
        }
        if let Some(fp0) = l.fp0 {
            if hk >= fp0 {
                fpev(c, ev, hk - fp0, &v, &mut grs, l);
                continue;
            }
        }
        if let Some(d0) = l.dec0 {
            if hk >= d0 && (l.deck.is_empty() || l.deck.contains_key(&hk)) {
                c.npass_dec = Some(npass);
                decision(c, ev, l.deck.get(&hk).copied().unwrap_or(hk - d0), &f, &v);
                continue;
            }
        }
        let x = if ev == "E" { l.fpev.get(&hk).cloned() } else { None };
        let mut hk = hk;
        if let Some((ref xk, ref x1, _)) = x {
            if xk == "out" {
                if let Some(&ri) = grs.get(at(&v, 0)) {
                    c.rows[ri].set("out", x1.clone());
                }
                if let Some(fp) = c.fp.as_mut() {
                    let t = if x1.as_str() == Some("x87 stack") { "kept" } else { "nocolor" };
                    let e = jobj! {"t" => J::Str(t.into()), "gr" => J::Str(hexs(&v[0])), "after_pop" => J::Int(fp.pops.len() as i64)};
                    fp.ev.push(e);
                }
                continue;
            }
            cls = x1.clone();
            hk = 2;
        }
        if ev == "E" && hk == 1 {
            cls = vj(at(&v, 0));
            c.pcls.insert(npass, cls.clone());
        } else if ev == "E" && hk == 2 {
            if v.len() < 9 {
                die(&format!("ValueError: not enough values to unpack (expected 9, got {})", v.len()));
            }
            let (gp, prio, ben, refs, dord, gid, skey, skind, sname) = (&v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &v[6], &v[7], &v[8]);
            let kind = skind.int().map(|k| k & 0xff);
            let nm = match sname {
                Val::Str(s) if s.starts_with('"') && !strip_q(s).is_empty() => {
                    let n = strip_q(s);
                    n.strip_prefix('_').unwrap_or(n).to_string()
                }
                _ => match skey {
                    Val::Int(k) => {
                        if kind == Some(3) {
                            format!("t{}", k)
                        } else {
                            format!("{}{}", kind_name(kind).map(|s| s.to_string()).unwrap_or_else(|| format!("k{}_", kstr(kind))), k)
                        }
                    }
                    _ => "?".into(),
                },
            };
            let kname = kind_name(kind).map(|s| s.to_string()).unwrap_or_else(|| format!("k{}", kstr(kind)));
            let mut row = jobj! {"gr" => vj(gp), "cls" => cls.clone(), "name" => J::Str(nm), "kind" => J::Str(kname),
                "prio" => s32v(prio), "ben" => s32v(ben), "refs" => vj(refs), "dord" => vj(dord), "id" => vj(gid),
                "out" => J::Null, "pop" => J::Int(c.rows.len() as i64 + 1), "npass" => J::Int(npass)};
            if let Some(&ip) = l.immpos.get(&2) {
                if kind == Some(0xd) && x.is_none() && v.len() > ip + 1 {
                    let names = c.immnames.get_or_insert_with(HashMap::new);
                    if let Some(im) = immtext(&v[ip], &v[ip + 1], Some(names), None) {
                        row.set("imm", im);
                    }
                }
            }
            if let Some(&fi) = grs.get(gp) {
                if c.rows[fi].get("out").and_then(|o| o.as_str()) == Some("spill/defer") {
                    row.set("note", J::Str("re-popped".into()));
                }
            }
            c.rows.push(row);
            let ri = c.rows.len() - 1;
            grs.insert(gp.clone(), ri);
            if l.postchoice {
                ch = Some((ci, ri));
                c.rows[ri].set("_ch", jobj! {"nbrs" => J::List(vec![]), "prefs" => J::List(vec![]),
                                             "partners" => J::List(vec![]), "avail" => J::Null});
            }
            if let Some((_, _, ref x2)) = x {
                if let Some(fp) = c.fp.as_mut() {
                    c.rows[ri].set("fpass", J::Int(fp.n));
                    let e = jobj! {"t" => J::Str(if x2.truthy() { "drop" } else { "pop" }.into()), "gr" => J::Str(hexs(gp)),
                                   "num" => vj(gid), "after_pop" => J::Int(fp.pops.len() as i64)};
                    fp.ev.push(e);
                    fp.pops.push(ri);
                }
                if x2.truthy() {
                    c.rows[ri].set("out", x2.clone());
                }
            }
        } else if ev == "E" && hk == 7 {
            npass += 1;
            nblk = 0;
            c.pcls.insert(npass, cls.clone());
        } else if ev == "E" && hk == 8 {
            nblk += 1;
            let w = int(at(&v, 1));
            let p = if w != 0 { floordiv(int(at(&v, 0)), w) } else { 0 };
            let bb = if v.len() > 2 && v[2].is_int() { Some(hexs(&v[2])) } else { None };
            let b = Blk { n: nblk, w, p, bb };
            c.blkp.insert((npass, nblk), (b.w, b.p));
            c.blkbb.insert((npass, nblk), b.bb.clone());
            if npass == 1 {
                if let Some(bb) = b.bb.clone() {
                    c.bbnum1.entry(bb).or_insert(nblk);
                }
            }
            blk = Some(b);
        } else if ev == "E" && (hk == 9 || hk == 10 || hk == 11) && blk.is_some() {
            let b = blk.as_ref().unwrap();
            let g = at(&v, 0).clone();
            let delta = if hk != 11 { s32(int(at(&v, 1))) * int(at(&v, 2)) } else { -int(at(&v, 1)) };
            let cost = if hk != 11 { J::Int(s32(int(&v[1]))) } else { J::Null };
            let ip = l.immpos.get(&hk).cloned().unwrap_or(v.len());
            let idx = |k: usize| -> &Val {
                if ip >= k { at(&v, ip - k) } else { at(&v, (v.len() + ip).wrapping_sub(k)) }
            };
            let (sn, key, knd) = (idx(3).clone(), idx(2).clone(), idx(1).clone());
            if knd.int().map(|k| k & 0xff == 0xd).unwrap_or(false) && v.len() >= ip + 5 {
                let mut inm = immname(&v[ip + 2..ip + 5]);
                if let (Some(n), Some(sv)) = (inm.clone(), v[ip].int()) {
                    let names = c.immnames.get_or_insert_with(HashMap::new);
                    if !names.contains_key(&sv) {
                        let dup = c.immdup.entry(n.clone()).or_default();
                        dup.push(sv);
                        let nm = if dup.len() > 1 { format!("{}#{}", n, dup.len()) } else { n };
                        names.insert(sv, nm);
                    }
                    inm = names.get(&sv).cloned();
                }
                if let Some(im) = immtext(&v[ip], &v[ip + 1], None, inm) {
                    c.immof.insert((npass, g.clone()), im);
                }
            }
            let nm = match &sn {
                Val::Str(s) if s.starts_with('"') => {
                    let x = strip_q(s);
                    x.strip_prefix('_').unwrap_or(x).to_string()
                }
                _ => String::new(),
            };
            let nm = if nm.is_empty() {
                match key {
                    Val::Int(k) => {
                        let kk = knd.int().map(|x| x & 0xff);
                        if kk == Some(3) {
                            format!("t{}", k)
                        } else {
                            format!("{}{}", kind_name(kk).map(|s| s.to_string()).unwrap_or_else(|| format!("k{}_", kstr(kk))), k)
                        }
                    }
                    _ => String::new(),
                }
            } else {
                nm
            };
            c.byblock.entry((npass, b.n)).or_default().push((if nm.is_empty() { "?".into() } else { nm }, g, cost, delta));
        } else if ev == "E" && hk == 12 {
            c.splitrm.entry(npass).or_default().push(at(&v, 0).clone());
        } else if ev == "E" && hk == 3 {
            ch = grs.get(at(&v, 0)).map(|&r| (ci, r));
            if let Some(&r) = grs.get(&v[0]) {
                if l.postchoice {
                    let done = c.rows[r].get("_ch").map(|p| p.get("avail").map_or(false, |a| *a != J::Null)).unwrap_or(false);
                    if done {
                        let p = c.rows[r].remove("_ch").unwrap();
                        c.rows[r].set("choice", p);
                    }
                } else {
                    c.rows[r].set("choice", jobj! {"nbrs" => J::List(vec![]), "prefs" => J::List(vec![]),
                                                   "partners" => J::List(vec![]), "avail" => J::Null});
                }
                if let Some(Val::Str(s)) = v.get(1) {
                    if s.starts_with('"') {
                        c.rows[r].set("out", J::Str(strip_q(s).to_string()));
                    }
                }
            }
        } else if ev == "E" && (13..=17).contains(&hk) && (ch_ok || (l.postchoice && ch_pend)) {
            let (cf, cr) = ch.unwrap();
            let choice = funcs[cf].rows[cr].get_mut(if l.postchoice { "_ch" } else { "choice" }).unwrap();
            match hk {
                13 => {
                    let n = jobj! {"gr" => vj(at(&v, 0)), "num" => vj(at(&v, 1)), "avail" => avail(&v, 13, l), "ben" => s32v(at(&v, 5)),
                        "coloured" => at(&v, 6).int().map(|x| J::Bool(x != 0)).unwrap_or(J::Null), "name" => J::Str(grname3(&v, 7)),
                        "prefs" => J::List(vec![])};
                    choice.get_mut("nbrs").unwrap().list_mut().push(n);
                }
                14 => {
                    let nbrs = choice.get_mut("nbrs").unwrap().list_mut();
                    if !nbrs.is_empty() {
                        if let (Some(a), Some(b)) = (at(&v, 1).int(), at(&v, 2).int()) {
                            nbrs.last_mut().unwrap().get_mut("prefs").unwrap().list_mut().push(J::List(vec![J::Int(a), J::Int(s32(b))]));
                        }
                    }
                }
                15 => choice.set("avail", avail(&v, 15, l)),
                16 => {
                    if let (Some(a), Some(b)) = (at(&v, 0).int(), at(&v, 1).int()) {
                        choice.get_mut("prefs").unwrap().list_mut().push(J::List(vec![J::Int(a), J::Int(s32(b))]));
                    }
                }
                _ => {
                    let p = jobj! {"gr" => vj(at(&v, 0)), "num" => vj(at(&v, 1)),
                        "coloured" => at(&v, 2).int().map(|x| J::Bool(x != 0)).unwrap_or(J::Null)};
                    choice.get_mut("partners").unwrap().list_mut().push(p);
                }
            }
        } else if ev == "E" && (13..=17).contains(&hk) {
            // a choice event without its colouring: nothing (c2regs' elif chain stops at these tests)
        } else if ev == "E" && (hk == 18 || hk == 19) {
            let nrows = c.rows.len() as i64;
            let ins = c.inserts.get_or_insert_with(Vec::new);
            if hk == 18 {
                let p = prefs(if v.len() > 6 { &v[6..v.len().min(12)] } else { &[] });
                let more = p.len() == 3;
                ins.push(jobj! {"npass" => J::Int(npass), "after_pop" => J::Int(nrows), "gr" => vj(at(&v, 0)), "num" => vj(at(&v, 1)),
                    "avail" => avail(&v, 18, l), "ben" => s32v(at(&v, 5)), "prefs" => J::List(p), "_more" => J::Bool(more)});
            } else if let Some(last) = ins.last_mut() {
                let g = last.get("gr").cloned().unwrap_or_else(|| die("KeyError: 'gr'"));
                if g == vj(at(&v, 0)) && last.remove("_more").map(|m| m.truthy()).unwrap_or(false) {
                    let more = prefs(&v[1..]);
                    last.get_mut("prefs").unwrap().list_mut().extend(more);
                }
            }
        } else if ev == "E" && l.pref_sites.contains_key(&hk) {
            let notgr = v.len() > 7 && !matches!(v[7], Val::Int(x) if x & 0xff == 2);
            if !notgr && *at(&v, 6) == Val::Int(0) && at(&v, 2).is_int() {
                let k = v[4].int().map(|x| x & 0xff);
                let site = l.pref_sites[&hk].as_str();
                c.prefev.push(jobj! {"npass" => J::Int(npass), "after_pop" => J::Int(c.rows.len() as i64), "gr" => vj(&v[0]),
                    "num" => vj(at(&v, 1)), "reg" => vj(&v[2]), "site" => J::Str(site.into()),
                    "src" => if k == Some(2) { vj(&v[3]) } else { J::Null }, "src_num" => if k == Some(2) { vj(&v[5]) } else { J::Null }});
            }
        } else if ev == "E" && hk == 20 {
            let nrows = c.rows.len() as i64;
            c.inserts.get_or_insert_with(Vec::new).push(jobj! {"npass" => J::Int(npass), "after_pop" => J::Int(nrows), "deferred" => J::Bool(true)});
        } else if ev == "E" && hk == 4 {
            // a candidate register of the pop (report only)
        } else if ev == "X" && hk == 3 {
            if let Some(&r) = grs.get(at(&v, 0)) {
                let o = at(&v, 1).str().map(|s| strip_q(s).to_string()).unwrap_or_else(|| die("AttributeError: strip"));
                c.rows[r].set("out", J::Str(o));
            }
        } else if ev == "E" && (hk == 5 || hk == 6) {
            if let Some(&r) = grs.get(at(&v, 0)) {
                c.rows[r].set("out", J::Str(if hk == 5 { "spill/defer" } else { "uncolourable" }.into()));
            }
        }
    }
    funcs
}

// ------------------------------------------------------------------------------------------------ the export

fn hexj(g: &J) -> J {
    match g {
        J::Int(i) => J::Str(format!("{:x}", i)),
        _ => die("TypeError: %x format: a number is required"),
    }
}

fn fpexport(fp: &Fp, rows: &[J]) -> J {
    let mut passes = vec![];
    for p in &fp.passes {
        let mut grs: IndexMap<String, J> = IndexMap::new();
        if let Some(m) = fp.byp.get(&p.n) {
            for (g, &li) in m {
                let key = hexs(g);
                let e = grs.entry(key).or_insert_with(|| jobj! {"name" => J::Null, "num" => J::Null, "terms" => J::List(vec![])});
                for t in &fp.lists[li] {
                    e.set("num", t.num.clone());
                    e.get_mut("terms").unwrap().list_mut().push(jobj! {"b" => J::Int(t.b), "kind" => J::Str(t.kind.clone()),
                        "cost" => t.cost.clone(), "w" => t.w.clone(), "delta" => J::Int(t.delta), "succ" => t.succ.clone(),
                        "op" => t.op.clone(), "dies" => t.dies.clone()});
                }
            }
        }
        for e in &fp.ev {
            if dec_t(e) == Some("ins") && e.get("npass") == Some(&J::Int(p.n)) {
                if let Some(gs) = e.get("gr").and_then(|g| g.as_str()) {
                    if let Some(x) = grs.get_mut(gs) {
                        x.set("name", e.get("name").cloned().unwrap_or(J::Null));
                    }
                }
            }
        }
        let blocks = p.blocks.iter().map(|(b, (w, bb))| jobj! {"b" => J::Int(*b), "w" => w.clone(), "bb" => J::Str(bb.clone())}).collect();
        passes.push(jobj! {"n" => J::Int(p.n), "blocks" => J::List(blocks), "grs" => J::Obj(grs)});
    }
    let pops = fp.pops.iter().enumerate().map(|(k, &ri)| {
        let r = &rows[ri];
        let g = |k: &str| r.get(k).cloned().unwrap_or(J::Null);
        jobj! {"pop" => J::Int(k as i64 + 1), "name" => g("name"), "gr" => hexj(&g("gr")), "prio" => g("prio"), "ben" => g("ben"),
               "defOrd" => g("dord"), "num" => g("id"), "kind" => g("kind"), "out" => g("out"), "fpass" => g("fpass")}
    }).collect();
    let mut out = jobj! {"passes" => J::List(passes), "events" => J::List(fp.ev.clone()), "pops" => J::List(pops)};
    if let Some(ils) = fp.ils.as_ref().filter(|x| !x.is_empty()) {
        let mut at: IndexMap<&str, i64> = IndexMap::new();
        let mut li = vec![];
        for d in ils {
            let mut row = vec![];
            for x in d {
                let n = at.len() as i64;
                row.push(J::Int(*at.entry(x.as_str()).or_insert(n)));
            }
            li.push(J::List(row));
        }
        out.set("ils", J::List(li));
        out.set("ilpool", J::List(at.keys().map(|k| J::Str(k.to_string())).collect()));
        if let Some(i0) = fp.il0 {
            out.set("il0", J::Int(i0 as i64));
        }
    }
    out
}

/// Python's re `(?<![\w?@$])` before byte offset p of s.
fn lb_ok(s: &str, p: usize) -> bool {
    match s[..p].chars().next_back() {
        None => true,
        Some(c) => !(c.is_alphanumeric() || c == '_' || c == '?' || c == '@' || c == '$' || is_py_word_extra(c)),
    }
}

/// Characters Python's \w matches beyond is_alphanumeric (combining marks etc. are rare in decorated names: none).
fn is_py_word_extra(_c: char) -> bool {
    false
}

/// Matches of (?<![\w?@$])PAT, non-overlapping, left to right (Python finditer with that lookbehind).
fn lb_find<'a>(rx: &Regex, s: &'a str) -> Vec<regex::Captures<'a>> {
    let mut out = vec![];
    let mut pos = 0;
    while pos <= s.len() {
        let m = match rx.captures_at(s, pos) {
            Some(m) => m,
            None => break,
        };
        let m0 = m.get(0).unwrap();
        if lb_ok(s, m0.start()) {
            pos = if m0.end() > m0.start() { m0.end() } else { m0.end() + 1 };
            out.push(m);
        } else {
            pos = m0.start() + s[m0.start()..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
        }
    }
    out
}

fn count_sym(text: &str, nm: &str) -> usize {
    let needle = format!("_{}:", nm);
    let mut n = 0;
    let mut pos = 0;
    while let Some(k) = text[pos..].find(&needle) {
        let p = pos + k;
        if lb_ok(text, p) {
            n += 1;
            pos = p + needle.len();
        } else {
            pos = p + 1;
        }
    }
    n
}

/// c2regs.missing (fn with its rows already filtered to the int passes, as export passes it)
fn missing(f: &Func, rows: &[&J], l: &Layout) -> Option<Vec<(String, String, String)>> {
    static ILSYM: OnceLock<Regex> = OnceLock::new();
    static ANON: OnceLock<Regex> = OnceLock::new();
    let c = f.cand.as_ref()?;
    let rget = |r: &J, k: &str| r.get(k).cloned().unwrap_or(J::Null);
    let rownames: HashSet<String> = rows.iter().map(|r| rget(r, "name").py_str()).collect();
    let mut rowname: HashMap<i64, &J> = HashMap::new();
    for r in rows {
        if let Some(p) = r.get("pop").and_then(|p| p.as_i64()) {
            rowname.insert(p, r);
        }
    }
    struct Sym<'a> { kind: &'static str, at: bool, leaves: Vec<&'a Leaf>, conv: bool, alias: Option<String> }
    let mut syms: IndexMap<String, Sym> = IndexMap::new();
    for lf in &c.leaves {
        let k = lf.kw & 0xff;
        if k != 4 && k != 5 {
            continue;
        }
        let kn = if k == 4 { "local" } else { "param" };
        let e = syms.entry(lf.name.clone()).or_insert_with(|| Sym {
            kind: kn, at: lf.kw >> 8 & 2 != 0, leaves: vec![], conv: false,
            alias: lf.key.int().map(|key| format!("{}{}", kn, key)),
        });
        e.leaves.push(lf);
        e.conv |= c.conv.contains(&lf.sym);
    }
    let ilsym = ILSYM.get_or_init(|| Regex::new(r"(_[A-Za-z]\w*):[0-9a-f]+").unwrap());
    let mut early: Vec<String> = vec![];
    for ln in &c.il {
        let (head, ops) = match ln.split_once('|') { Some((h, o)) => (h, o), None => (ln.as_str(), "") };
        let hf = py_words(head);
        let call = hf.len() > 2 && hf[2].to_lowercase().contains("call");
        let srcs: Vec<&str> = match ops.split_once("<-") { Some((_, s)) => py_words(s), None => vec![] };
        for m in lb_find(ilsym, ops) {
            let nm = m.get(1).unwrap().as_str();
            if nm.starts_with("__") || (call && !srcs.is_empty() && srcs[0].starts_with(&format!("{}:", nm))) {
                continue;
            }
            let nm = nm[1..].to_string();
            if !early.contains(&nm) {
                early.push(nm);
            }
        }
    }
    let color_il = f.ilb.values().map(|v| v.join(" ")).collect::<Vec<_>>().join(" ");
    let empty = vec![];
    let dec = f.dec.as_ref().unwrap_or(&empty);
    let ins = f.inserts.as_ref().unwrap_or(&empty);
    let mut out: Vec<(String, String, String)> = vec![];
    let mut names: Vec<String> = syms.keys().cloned().collect();
    names.extend(early.iter().filter(|n| !syms.contains_key(*n)).cloned());
    for nm in names {
        let e = syms.get(&nm);
        if rownames.contains(&nm) {
            continue;
        }
        if let Some(e) = e {
            if let Some(a) = &e.alias {
                if rownames.contains(a) && *a != nm {
                    out.push((nm.clone(), e.kind.into(), format!("= {} in the table (its symbol has no name record by Color)", a)));
                    continue;
                }
            }
        }
        let nref = count_sym(&color_il, &nm);
        let incolor = nref > 0;
        let e = match e {
            None => {
                if incolor {
                    out.push((nm.clone(), "?".into(), format!("only its address is used (&{}, or an aggregate whose fields are separate locals): it lives in memory", nm)));
                } else {
                    out.push((nm.clone(), "?".into(), "every reference was removed before GrgIdentifyCandidates, by GlobalOptimize (copy or constant propagation, CSE, dead stores): its value lives in the values it was copied into".into()));
                }
                continue;
            }
            Some(e) => e,
        };
        let mut note = if e.at { " (address-taken)" } else { "" };
        if !e.conv {
            let lf = e.leaves[0];
            let why = if e.leaves.iter().any(|l| l.flags & 0x40 != 0) {
                "volatile (leaf flag 0x40): GrgIdentifyCandidates leaves it in memory".to_string()
            } else if !truthy(&lf.ssr) {
                "no SSR (not a user variable): not a candidate".to_string()
            } else if lf.ty.map(|t| t & 0xf000 == l.cand_xclass).unwrap_or(false) {
                format!("its type (word {:04x}, class {:04x}) is excluded by GrgIdentifyCandidates' type-class test", lf.ty.unwrap(), l.cand_xclass)
            } else {
                format!("not a register candidate: its type (word {}) is not enregisterable (a struct, array or a size the type table rejects), or global optimisation is off",
                        lf.ty.map(|t| format!("{:04x}", t)).unwrap_or_else(|| "?".into()))
            };
            out.push((nm.clone(), e.kind.into(), why + note));
            continue;
        }
        let mut grs: Vec<J> = ins.iter().filter(|x| x.get("x").and_then(|y| y.get("name")).and_then(|n| n.as_str()) == Some(nm.as_str()) && x.has("gr"))
            .map(|x| x.get("gr").unwrap().clone()).collect();
        let before = grs.clone();
        grs.extend(dec.iter().filter(|d| dec_t(d) == Some("so") && d.get("name").and_then(|n| n.as_str()) == Some(nm.as_str())
            && !before.contains(d.get("gr").unwrap())).map(|d| d.get("gr").unwrap().clone()));
        if grs.is_empty() {
            let why = if e.at {
                note = "";
                "address-taken: a candidate in the aliased set (_GrgBvAliasedCands) that no globreg was made for, so it lives in memory".to_string()
            } else if incolor {
                format!("a register candidate left in memory before Color: no globreg was made ({} reference{} left at Color; a cheap symbol, GrgSpillCheapSyms [I])",
                        nref, if nref == 1 { "" } else { "s" })
            } else {
                "a register candidate whose references were all gone by Color (folded into other instructions or removed as dead after GrgIdentifyCandidates)".to_string()
            };
            out.push((nm.clone(), e.kind.into(), why + note));
            continue;
        }
        let mut why: Option<String> = None;
        for g in &grs {
            let mut ev: Vec<&J> = vec![];
            for d in dec {
                if d.get("gr") != Some(g) {
                    continue;
                }
                let dn = d.get("name");
                if dec_t(d) == Some("so") && !(dn.is_none() || dn == Some(&J::Null) || dn.and_then(|x| x.as_str()) == Some(nm.as_str())) && !ev.is_empty() {
                    break;
                }
                ev.push(d);
                if dec_t(d) == Some("remove") {
                    break;
                }
            }
            let ts: Vec<&str> = ev.iter().map(|d| dec_t(d).unwrap_or("")).collect();
            let so = ev.iter().find(|d| dec_t(d) == Some("so"));
            let pos = |t: &str| ts.iter().position(|x| *x == t);
            if ev.iter().any(|d| dec_t(d) == Some("subst") && d.get("ok").map(|o| o.truthy()).unwrap_or(false)) {
                let nr = so.map(|s| s.get("nrefs").cloned().unwrap_or(J::Str("?".into())).py_str()).unwrap_or_else(|| "?".into());
                why = Some(format!("a globreg with {} references; SpillObvious folded its def into its use (CmdSubstDef)", nr));
            } else if ts.contains(&"spill") && so.is_some() && pos("spill").unwrap() <= pos("so").unwrap() + 2 {
                let s = so.unwrap();
                why = Some(format!("a globreg; SpillObvious spilled it before colouring (nrefs {}, benefit {}: no gain from a register)",
                                   s.get("nrefs").cloned().unwrap_or(J::Null).py_str(), s.get("ben").cloned().unwrap_or(J::Null).py_str()));
            } else if ts.contains(&"remove") {
                let rm = ev[pos("remove").unwrap()];
                let mk: Vec<&&J> = ev.iter().filter(|d| dec_t(d) == Some("mark")).collect();
                let ap = rm.get("after_pop").and_then(|a| a.as_i64()).unwrap_or(0);
                let by = rowname.get(&ap);
                let site = |d: &J| d.get("site").and_then(|s| s.as_str()).map(|s| s.to_string()).unwrap_or_default();
                if !mk.is_empty() && mk.iter().any(|d| matches!(site(d).as_str(), "nbr" | "nbr8")) && by.is_some() {
                    let by = by.unwrap();
                    let out_ = by.get("out").filter(|o| o.truthy()).map(|o| o.py_str()).unwrap_or_else(|| "?".into());
                    why = Some(format!("a globreg; left without a register when pop {} gave {} {} (UpdateAffectedGlobregs, {}neighbour): taken off the list before its turn, so it lives in memory",
                                       rget(by, "pop").py_str(), rget(by, "name").py_str(), out_,
                                       if mk.iter().any(|d| site(d) == "nbr8") { "byte-register " } else { "" }));
                } else if ts.contains(&"spill") {
                    why = Some(format!("a globreg; spilled after pop {} (it stays in memory)", ap));
                } else {
                    why = Some(format!("a globreg; its record was retired after pop {} ({})", ap, ts.join(" ")));
                }
            }
            if why.is_some() {
                break;
            }
        }
        let why = why.unwrap_or_else(|| format!("a globreg that was never popped (events: {})",
            dec.iter().filter(|d| d.get("gr").map(|g| grs.contains(g)).unwrap_or(false)).map(|d| dec_t(d).unwrap_or("")).collect::<Vec<_>>().join(" ")));
        out.push((nm.clone(), e.kind.into(), why + note));
    }
    let anon_rx = ANON.get_or_init(|| Regex::new(r"^(?:local|param)\d+$").unwrap());
    let mut named: Vec<(String, String, String)> = out.iter().filter(|m| !anon_rx.is_match(&m.0)).cloned().collect();
    let anon: Vec<&(String, String, String)> = out.iter().filter(|m| !named.contains(m)).collect();
    if !anon.is_empty() {
        let mut by: IndexMap<String, Vec<String>> = IndexMap::new();
        for (nm, _, why) in anon {
            by.entry(why.clone()).or_default().push(nm.clone());
        }
        for (why, nms) in by {
            named.push((nms.join(" "), String::new(), format!("unnamed locals (aggregate fields or compiler-made), {}", why)));
        }
    }
    Some(named)
}

const REGNUM: [(&str, &str); 8] = [("1", "eax"), ("2", "ecx"), ("3", "edx"), ("4", "ebx"), ("5", "esp"), ("6", "ebp"), ("7", "esi"), ("8", "edi")];

/// c2regs.export(fn): the rasim snapshot.
pub fn export(f: &Func, l: &Layout) -> J {
    let nfp = f.rows.iter().filter(|r| !r.get("npass").map(|x| x.truthy()).unwrap_or(false)).count() as i64;
    let rows: Vec<&J> = f.rows.iter().filter(|r| r.get("npass").map(|x| x.truthy()).unwrap_or(false)).collect();
    let mut passes = vec![];
    let nps: std::collections::BTreeSet<i64> = f.blkp.keys().map(|k| k.0).collect();
    for np in nps {
        let mut blocks = vec![];
        for (&(pp, b), &(w, p)) in &f.blkp {
            if pp != np {
                continue;
            }
            let mut d = jobj! {"b" => J::Int(b), "w" => J::Int(w), "P" => J::Int(p)};
            if let Some(Some(bb)) = f.blkbb.get(&(np, b)) {
                if !bb.is_empty() {
                    d.set("bb", J::Str(bb.clone()));
                    if let Some(&b1) = f.bbnum1.get(bb) {
                        d.set("b1", J::Int(b1));
                    }
                }
            }
            blocks.push(d);
        }
        let mut grs: IndexMap<String, J> = IndexMap::new();
        for (&(pp, b), lst) in &f.byblock {
            if pp != np {
                continue;
            }
            for (nm, g, cost, d) in lst {
                let e = grs.entry(hexs(g)).or_insert_with(|| jobj! {"name" => J::Str(nm.clone()), "terms" => J::List(vec![])});
                e.get_mut("terms").unwrap().list_mut().push(jobj! {"b" => J::Int(b), "cost" => cost.clone(), "delta" => J::Int(*d)});
                if let Some(im) = f.immof.get(&(np, g.clone())) {
                    if im.truthy() {
                        e.set("imm", im.clone());
                    }
                }
            }
        }
        for e in grs.values_mut() {
            e.get_mut("terms").unwrap().list_mut().sort_by_key(|t| t.get("b").and_then(|b| b.as_i64()).unwrap_or(0));
        }
        let sr = f.splitrm.get(&np).map(|l| l.iter().map(|g| J::Str(hexs(g))).collect()).unwrap_or_default();
        passes.push(jobj! {"n" => J::Int(np), "cls" => f.pcls.get(&np).cloned().unwrap_or(J::Null), "blocks" => J::List(blocks),
                           "grs" => J::Obj(grs), "split_removed" => J::List(sr)});
    }
    let g = |r: &J, k: &str| r.get(k).cloned().unwrap_or(J::Null);
    let mut pops: Vec<J> = rows.iter().map(|r| {
        jobj! {"pop" => J::Int(g(r, "pop").as_i64().unwrap_or(0) - nfp), "name" => g(r, "name"), "gr" => hexj(&g(r, "gr")),
               "prio" => g(r, "prio"), "defOrd" => g(r, "dord"), "reg" => g(r, "out"), "npass" => g(r, "npass"), "cls" => g(r, "cls"),
               "ben" => g(r, "ben"), "kind" => g(r, "kind"), "num" => g(r, "id")}
    }).collect();
    for (r, q) in rows.iter().zip(pops.iter_mut()) {
        if let Some(im) = r.get("imm").filter(|x| x.truthy()) {
            q.set("imm", im.clone());
        }
    }
    let mut snap = jobj! {"func" => J::Str(f.name.clone()), "passes" => J::List(passes)};
    let mut extra: Vec<(&str, J)> = vec![];
    if let Some(fp) = &f.fp {
        extra.push(("fp", fpexport(fp, &f.rows)));
    }
    let inserts = f.inserts.clone().unwrap_or_default();
    let mut decided = false;
    if rows.iter().any(|r| r.has("choice")) || !inserts.is_empty() {
        for (r, q) in rows.iter().zip(pops.iter_mut()) {
            if let Some(c) = r.get("choice") {
                let regr = |l: &J| J::List(l.list().iter().map(|n| { let mut n = n.clone(); let gg = hexj(&g(&n, "gr")); n.set("gr", gg); n }).collect());
                q.set("choice", jobj! {"avail" => g(c, "avail"), "prefs" => g(c, "prefs"), "nbrs" => regr(&g(c, "nbrs")),
                                       "partners" => regr(&g(c, "partners"))});
            }
        }
        let mut ins: Vec<J> = inserts.iter().map(|e| {
            if e.has("gr") {
                let mut x = e.clone();
                x.remove("_more");
                let gg = hexj(&g(e, "gr"));
                x.set("gr", gg);
                x
            } else {
                e.clone()
            }
        }).collect();
        let mut pe: Vec<J> = f.prefev.iter().map(|e| {
            let mut x = e.clone();
            x.set("gr", hexj(&g(e, "gr")));
            let src = g(e, "src");
            x.set("src", if src == J::Null { J::Null } else { hexj(&src) });
            x
        }).collect();
        for e in ins.iter_mut().chain(pe.iter_mut()) {
            let a = g(e, "after_pop").as_i64().unwrap_or(0);
            e.set("after_pop", J::Int(a - nfp));
        }
        extra.push(("inserts", J::List(ins)));
        extra.push(("pref_events", J::List(pe)));
        match l.regmodel.as_ref() {
            Some(m) => {
                let names: Vec<String> = m.get("names").and_then(|n| n.as_array())
                    .map(|a| a.iter().map(|x| x.as_str().unwrap_or("").to_string()).collect()).unwrap_or_default();
                extra.push(("regnames", J::Obj(names.iter().enumerate().skip(1)
                    .map(|(k, v)| (k.to_string(), J::Str(v.clone()))).collect())));
                extra.push(("regorder", m.get("order").map(jv).unwrap_or(J::Null)));
                extra.push(("regclobber", m.get("clobber").map(jv).unwrap_or(J::List(vec![]))));
            }
            None => extra.push(("regnames", J::Obj(REGNUM.iter().map(|(k, v)| (k.to_string(), J::Str(v.to_string()))).collect()))),
        }
        decided = true;
    }
    let _ = decided;
    if f.dec.is_some() || rows.iter().any(|r| r.has("x")) {
        let ds = f.dec.clone().unwrap_or_default().into_iter().map(|e| {
            let mut x = e.clone();
            x.set("gr", hexj(&g(&e, "gr")));
            let a = g(&e, "after_pop").as_i64().unwrap_or(0);
            x.set("after_pop", J::Int((a - nfp).max(0)));
            x
        }).collect();
        extra.push(("decisions", J::List(ds)));
        for (r, q) in rows.iter().zip(pops.iter_mut()) {
            if let Some(x) = r.get("x") {
                q.set("x", x.clone());
            }
        }
        extra.push(("split_rounds", J::List(f.splitrm.iter().map(|(n, lst)| jobj! {"npass" => J::Int(*n),
            "removed" => J::List(lst.iter().map(|g| J::Str(hexs(g))).collect())}).collect())));
        extra.push(("npasses", J::Int(f.pcls.keys().cloned().max().unwrap_or(0))));
        if !l.ops.is_empty() {
            extra.push(("c2", jobj! {"build" => J::Str(l.build.clone()),
                "ops" => J::Obj(l.ops.iter().map(|(k, v)| (k.clone(), J::Int(*v))).collect())}));
        }
    }
    if !f.gdumps.is_empty() {
        extra.push(("gdumps", J::List(f.gdumps.iter().map(|d| {
            let mut x = d.clone();
            let a = g(d, "after_pop").as_i64().unwrap_or(0);
            x.set("after_pop", J::Int((a - nfp).max(0)));
            x
        }).collect())));
    }
    if !f.refcosts.is_empty() {
        extra.push(("refcosts", J::List(f.refcosts.clone())));
    }
    if let Some(ms) = missing(f, &rows, l) {
        extra.push(("missing", J::List(ms.into_iter().map(|(n, k, r)| jobj! {"name" => J::Str(n), "kind" => J::Str(k), "reason" => J::Str(r)}).collect())));
    }
    if !f.ilb.is_empty() {
        let order = f.bborder.iter().filter(|b| f.ilb.contains_key(*b)).map(|b| J::Str(b.clone())).collect();
        let blocks = f.ilb.iter().map(|(b, l)| (b.clone(), J::List(l.iter().map(|x| J::Str(x.clone())).collect()))).collect();
        extra.push(("il", jobj! {"order" => J::List(order), "blocks" => J::Obj(blocks)}));
    }
    snap.set("pops", J::List(pops));
    for (k, v) in extra {
        snap.set(k, v);
    }
    snap
}
